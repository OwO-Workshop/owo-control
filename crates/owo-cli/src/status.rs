use std::path::{Path, PathBuf};

use owo_config::{ConfigDiagnostic, LkgConfigStore, PolicyTier};
use serde::Serialize;

use crate::ctl_client::{
    FleetProtocolReport, OwodClientConfig, OwodOutcome, build_fleet_protocol_report,
    owod_probe_status, resolve_owod_socket_path,
};
use crate::discovery::{DiscoverySnapshot, discover_system};
use crate::ui_approvals::allowed_policy_services;

/// Serializable report emitted by `owo status --json`.
#[derive(Debug, Serialize)]
pub struct StatusReport {
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub active_profile: String,
    pub loaded_config_files: Vec<String>,
    pub mcp_policy_valid: bool,
    pub mcp_tiers: Vec<(String, String)>,
    pub config_diagnostics: Vec<ConfigDiagnostic>,
    pub discovery: DiscoverySnapshot,
    pub fleet_protocol: FleetProtocolReport,
}

/// Builds a full `StatusReport` using OS-native discovery and live `0600` socket probes.
pub fn build_status_report(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
) -> Result<StatusReport, String> {
    let discovery = discover_system(config_dir, runtime_dir, app_search_dirs);
    let owod_probe = resolve_owod_socket_path(runtime_dir).ok().and_then(|sock| {
        match owod_probe_status(&OwodClientConfig::for_socket(sock)) {
            OwodOutcome::Ok(probe) => Some(probe),
            OwodOutcome::Fallback(_) | OwodOutcome::FailClosed(_) => None,
        }
    });
    let fleet_protocol = build_fleet_protocol_report(owod_probe.as_ref(), &discovery);
    let lkg = LkgConfigStore::new(config_dir, None);
    let effective = lkg.current().map_err(|e| e.to_string())?;
    let diagnostics = lkg.diagnostics().map_err(|e| e.to_string())?;

    let mcp_tiers = allowed_policy_services()
        .into_iter()
        .map(|svc| {
            let tier = if effective.mcp_policy_valid {
                effective.mcp_policy.effective_tier(&svc, None)
            } else {
                PolicyTier::Off
            };
            (svc, tier.as_str().to_string())
        })
        .collect();

    Ok(StatusReport {
        config_dir: config_dir.to_path_buf(),
        runtime_dir: runtime_dir.to_path_buf(),
        active_profile: effective.active_profile.clone(),
        loaded_config_files: effective.loaded_files.clone(),
        mcp_policy_valid: effective.mcp_policy_valid,
        mcp_tiers,
        config_diagnostics: diagnostics,
        discovery,
        fleet_protocol,
    })
}

/// Renders a human-readable `owo status` view.
#[must_use]
pub fn render_status_text(report: &StatusReport) -> String {
    let mut out = String::new();
    out.push_str("OwO Control Status (aarch64-apple-darwin, zero-network)\n");
    out.push_str(&format!(
        "  Config dir   : {}\n",
        report.config_dir.display()
    ));
    out.push_str(&format!(
        "  Runtime dir  : {}\n",
        report.runtime_dir.display()
    ));
    out.push_str(&format!("  Profile      : {}\n", report.active_profile));
    if report.loaded_config_files.is_empty() {
        out.push_str("  Loaded files : (defaults only)\n");
    } else {
        out.push_str(&format!(
            "  Loaded files : {}\n",
            report.loaded_config_files.join(", ")
        ));
    }
    let policy_file_loaded = report
        .loaded_config_files
        .iter()
        .any(|f| f == "mcp-policy.toml");
    out.push_str(&format!(
        "  MCP policy   : {}\n",
        if !report.mcp_policy_valid {
            "fail-closed (all services deny)"
        } else if policy_file_loaded {
            "valid (0600)"
        } else {
            "default-open (allow all; create 0600 mcp-policy.toml to restrict)"
        }
    ));

    match &report.discovery.owo_home {
        Some(home) => out.push_str(&format!(
            "  $OWO_HOME    : {} ({})\n",
            home.display(),
            if report.discovery.owo_home_exists {
                "present"
            } else {
                "not found"
            }
        )),
        None => out.push_str("  $OWO_HOME    : unset\n"),
    }

    out.push_str("\nInstalled macOS Apps (Info.plist OwOComponent):\n");
    if report.discovery.apps.is_empty() {
        out.push_str("  (none discovered in /Applications or ~/Applications)\n");
    } else {
        for app in &report.discovery.apps {
            let ver = app.version.as_deref().unwrap_or("?");
            let sig = if app.code_signed {
                "signed"
            } else {
                "unsigned"
            };
            let pid = app.product_id.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "  - {} v{} [{}] product={} ({})\n",
                app.name,
                ver,
                sig,
                pid,
                app.path.display()
            ));
        }
    }

    out.push_str("\nLocal Services (0600 AF_UNIX + getpeereid probes):\n");
    for sock in &report.discovery.sockets {
        let state = if sock.reachable {
            format!(
                "live (pid={})",
                sock.peer_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "?".into())
            )
        } else if sock.exists && !sock.permissions_ok {
            format!(
                "INSECURE ({})",
                sock.error.as_deref().unwrap_or("mode error")
            )
        } else if sock.exists {
            "stale/offline".to_string()
        } else {
            "not running".to_string()
        };
        out.push_str(&format!(
            "  - {:<10} {:<20} [{}] {}\n",
            sock.service,
            state,
            sock.source,
            sock.socket_path.display()
        ));
    }

    out.push_str(&format!(
        "\nProtocol Compatibility (owo-ctl {} min={}, owod={}):\n",
        report.fleet_protocol.protocol_version,
        report.fleet_protocol.min_protocol_version,
        if report.fleet_protocol.owod_running {
            "running"
        } else {
            "offline"
        }
    ));
    if report.fleet_protocol.components.is_empty() {
        out.push_str("  (no components discovered)\n");
    } else {
        for comp in &report.fleet_protocol.components {
            let ver = comp.protocol_version.as_deref().unwrap_or("-");
            let state = if comp.online { "online" } else { "offline" };
            out.push_str(&format!(
                "  - {:<12} {:<12} {:<12} [{} / {}]\n",
                comp.service_id, ver, comp.protocol_status, state, comp.transport
            ));
            if let Some(ref hint) = comp.upgrade_hint {
                out.push_str(&format!("      hint: {hint}\n"));
            }
        }
    }

    if !report.config_diagnostics.is_empty() {
        out.push_str("\nDiagnostics:\n");
        for d in &report.config_diagnostics {
            out.push_str(&format!("  ! {}: {}\n", d.file, d.message));
        }
    }
    out
}
