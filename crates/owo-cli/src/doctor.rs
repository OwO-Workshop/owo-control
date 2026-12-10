//! Top-level read-only `owo doctor` aggregating config validation, `0600` socket/app
//! discovery, and `owo mcp doctor` checks (`ADR-0004` compliant).

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use owo_config::{
    ConfigStore, PolicyMigrationReport, discover_config_files_in_dir, migrate_legacy_mcp_policy,
    verify_dir_permissions,
};
use owo_ctl::{MAX_SUN_PATH_BYTES, verify_socket_dir, verify_socket_file};
use serde::Serialize;

use crate::ctl_client::{
    ComponentProtocolStatus, OwodClientConfig, OwodOutcome, build_fleet_protocol_report,
    owod_probe_status,
};
use crate::daemon::{
    DaemonPaths, PlistInspection, default_libexec_search_dirs, inspect_owod_plist,
    resolve_libexec_binary,
};
use crate::discovery::{DiscoverySnapshot, discover_system};
use crate::mcp_doctor::{DoctorReport as McpDoctorReport, run_doctor as run_mcp_doctor};

/// Single config validation failure entry.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigCheckError {
    pub file: String,
    pub error: String,
}

/// Summary of Zone 1 declarative config directory & TOML schema checks.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigCheckReport {
    pub config_dir: PathBuf,
    pub config_dir_ok: bool,
    pub validated_files: Vec<String>,
    pub errors: Vec<ConfigCheckError>,
    pub ok: bool,
}

/// Health check for a single `owod` runtime socket (`owod.sock` or `ui.sock`).
#[derive(Debug, Clone, Serialize)]
pub struct OwodSocketCheck {
    pub name: String,
    pub path: PathBuf,
    pub sun_len_bytes: usize,
    pub sun_len_ok: bool,
    pub exists: bool,
    pub permissions_ok: bool,
    pub error: Option<String>,
}

/// Presence check for a `libexec/` helper binary (`owod`, `owo-fetch`, `owo-hw-broker`).
#[derive(Debug, Clone, Serialize)]
pub struct LibexecHelperCheck {
    pub name: String,
    pub found: bool,
    pub path: Option<PathBuf>,
}

/// `owod` daemon, LaunchAgent, socket, and `libexec/` health summary.
#[derive(Debug, Clone, Serialize)]
pub struct OwodDoctorReport {
    pub state: String,
    pub note: String,
    pub launch_agent: PlistInspection,
    pub owod_socket: OwodSocketCheck,
    pub ui_socket: OwodSocketCheck,
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_protocol_version: Option<String>,
    pub pid: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub connected_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components_protocol: Vec<ComponentProtocolStatus>,
    pub libexec_helpers: Vec<LibexecHelperCheck>,
    pub ok: bool,
}

/// Aggregated read-only report emitted by top-level `owo doctor`.
#[derive(Debug, Serialize)]
pub struct SystemDoctorReport {
    pub healthy: bool,
    pub config: ConfigCheckReport,
    pub runtime_dir: PathBuf,
    pub runtime_dir_ok: bool,
    pub discovery: DiscoverySnapshot,
    pub owod: OwodDoctorReport,
    pub mcp: McpDoctorReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_migration: Option<PolicyMigrationReport>,
    pub recommendations: Vec<String>,
}

fn inspect_owod_socket(name: &str, path: &Path) -> OwodSocketCheck {
    let sun_len_bytes = path.as_os_str().as_bytes().len();
    let sun_len_ok = sun_len_bytes <= MAX_SUN_PATH_BYTES;
    let mut exists = false;
    let mut permissions_ok = true;
    let mut error = if !sun_len_ok {
        Some(format!(
            "socket path is {sun_len_bytes} bytes, exceeding 103-byte sun_path limit"
        ))
    } else {
        None
    };

    if let Some(parent) = path.parent()
        && fs::symlink_metadata(parent).is_ok()
        && let Err(e) = verify_socket_dir(parent)
    {
        permissions_ok = false;
        error = Some(e.to_string());
    }

    match fs::symlink_metadata(path) {
        Ok(_) => {
            exists = true;
            if let Err(e) = verify_socket_file(path) {
                permissions_ok = false;
                error = Some(e.to_string());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            exists = true;
            permissions_ok = false;
            error = Some(format!("cannot inspect socket: {e}"));
        }
    }

    OwodSocketCheck {
        name: name.to_string(),
        path: path.to_path_buf(),
        sun_len_bytes,
        sun_len_ok,
        exists,
        permissions_ok,
        error,
    }
}

fn inspect_owod_health(
    daemon_paths: &DaemonPaths,
    ctl_cfg: &OwodClientConfig,
    libexec_dirs: &[PathBuf],
    discovery: &DiscoverySnapshot,
    recommendations: &mut Vec<String>,
) -> OwodDoctorReport {
    let launch_agent = inspect_owod_plist(&daemon_paths.plist_path);
    let owod_socket = inspect_owod_socket("owod.sock", &daemon_paths.owod_socket);
    let ui_socket = inspect_owod_socket("ui.sock", &daemon_paths.ui_socket);

    if launch_agent.error.is_some()
        || (launch_agent.installed && (!launch_agent.sock_path_mode_ok || launch_agent.is_symlink))
    {
        recommendations.push(format!(
            "Reinstall owod LaunchAgent plist (`owo daemon install`): {}",
            launch_agent
                .error
                .as_deref()
                .unwrap_or("invalid SockPathMode or symlink")
        ));
    }
    for sock in [&owod_socket, &ui_socket] {
        if !sock.sun_len_ok {
            recommendations.push(format!(
                "{} exceeds 103-byte sun_path limit ({} bytes); use _CS_DARWIN_USER_TEMP_DIR fallback",
                sock.name, sock.sun_len_bytes
            ));
        } else if !sock.permissions_ok {
            recommendations.push(format!(
                "{} has insecure permissions ({}): {}",
                sock.name,
                sock.path.display(),
                sock.error.as_deref().unwrap_or("must be 0600 in 0700 dir")
            ));
        }
    }

    let libexec_helpers: Vec<LibexecHelperCheck> = ["owod", "owo-fetch", "owo-hw-broker"]
        .iter()
        .map(|name| {
            let path = resolve_libexec_binary(name, libexec_dirs);
            LibexecHelperCheck {
                name: (*name).to_string(),
                found: path.is_some(),
                path,
            }
        })
        .collect();

    let mut live_probe = None;
    let (state, note, version, pid, uptime_secs, connected_services, probe_ok) =
        match owod_probe_status(ctl_cfg) {
            OwodOutcome::Ok(probe) => {
                let version = probe.daemon_version.clone();
                let pid = probe.daemon_pid;
                let uptime_secs = probe.daemon_uptime_secs;
                let status = probe.daemon_status.clone();
                let connected = probe.connected_services.clone();
                live_probe = Some(probe);
                (
                    "running".to_string(),
                    format!("live ({status})"),
                    Some(version),
                    pid,
                    Some(uptime_secs),
                    connected,
                    true,
                )
            }
            OwodOutcome::Fallback(_) => {
                if launch_agent.installed {
                    (
                        "stopped".to_string(),
                        "optional daemon stopped (on-demand launchd socket activation)".to_string(),
                        None,
                        None,
                        None,
                        Vec::new(),
                        true,
                    )
                } else {
                    (
                        "not_installed".to_string(),
                        "optional daemon not installed (Pillar 1 standalone mode healthy)"
                            .to_string(),
                        None,
                        None,
                        None,
                        Vec::new(),
                        true,
                    )
                }
            }
            OwodOutcome::FailClosed(err) => {
                recommendations.push(format!("Fix owod.sock security/auth error: {err}"));
                (
                    "error".to_string(),
                    format!("fail-closed probe error: {err}"),
                    None,
                    None,
                    None,
                    Vec::new(),
                    false,
                )
            }
        };

    let fleet = build_fleet_protocol_report(live_probe.as_ref(), discovery);
    let mut protocol_ok = true;
    for comp in &fleet.components {
        match comp.protocol_status.as_str() {
            "incompatible" => {
                protocol_ok = false;
                let hint = comp
                    .upgrade_hint
                    .as_deref()
                    .unwrap_or("Run `owo update` to upgrade this component.");
                recommendations.push(format!(
                    "Incompatible owo-ctl protocol for '{}' ({}): {hint}",
                    comp.service_id,
                    comp.protocol_version.as_deref().unwrap_or("unknown")
                ));
            }
            "outdated" => {
                let hint = comp
                    .upgrade_hint
                    .as_deref()
                    .unwrap_or("Run `owo update` to align this component.");
                recommendations.push(format!(
                    "Outdated owo-ctl protocol for '{}' ({}): {hint}",
                    comp.service_id,
                    comp.protocol_version.as_deref().unwrap_or("legacy")
                ));
            }
            _ => {}
        }
    }

    let plist_ok = launch_agent.error.is_none()
        && (!launch_agent.installed
            || (!launch_agent.is_symlink && launch_agent.sock_path_mode_ok));
    let sockets_ok = owod_socket.sun_len_ok
        && ui_socket.sun_len_ok
        && owod_socket.permissions_ok
        && ui_socket.permissions_ok;

    OwodDoctorReport {
        state,
        note,
        launch_agent,
        owod_socket,
        ui_socket,
        version,
        protocol_version: Some(fleet.protocol_version),
        min_protocol_version: Some(fleet.min_protocol_version),
        pid,
        uptime_secs,
        connected_services,
        components_protocol: fleet.components,
        libexec_helpers,
        ok: plist_ok && sockets_ok && probe_ok && protocol_ok,
    }
}

/// Runs all read-only system health checks across config, sockets/discovery, `owod`, and MCP.
#[must_use]
pub fn run_system_doctor(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
) -> SystemDoctorReport {
    let home_dir = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| runtime_dir.to_path_buf());
    let env_ctl_sock = std::env::var_os("OWO_CTL_SOCK").map(PathBuf::from);
    let darwin_tmp = owo_ctl::darwin_user_temp_dir();
    let daemon_paths = DaemonPaths::resolve_with(
        env_ctl_sock.as_deref(),
        Some(runtime_dir),
        &home_dir,
        darwin_tmp.as_deref(),
    )
    .unwrap_or_else(|_| {
        let launch_agents_dir = home_dir.join("Library").join("LaunchAgents");
        DaemonPaths {
            plist_path: launch_agents_dir
                .join(format!("{}.plist", crate::daemon::OWOD_LAUNCH_AGENT_LABEL)),
            launch_agents_dir,
            runtime_dir: runtime_dir.to_path_buf(),
            owod_socket: runtime_dir.join("owod.sock"),
            ui_socket: runtime_dir.join("ui.sock"),
            log_dir: home_dir.join("Library").join("Logs").join("owo"),
        }
    });
    let mut ctl_cfg = OwodClientConfig::for_socket(daemon_paths.owod_socket.clone());
    ctl_cfg.version_heal_retry_delay = std::time::Duration::ZERO;
    run_system_doctor_with_owod(
        config_dir,
        runtime_dir,
        app_search_dirs,
        &daemon_paths,
        &ctl_cfg,
        &default_libexec_search_dirs(),
    )
}

/// Runs all read-only system health checks with explicit `owod` paths and `libexec/` dirs.
#[must_use]
pub fn run_system_doctor_with_owod(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    daemon_paths: &DaemonPaths,
    ctl_cfg: &OwodClientConfig,
    libexec_dirs: &[PathBuf],
) -> SystemDoctorReport {
    let mut recommendations: Vec<String> = Vec::new();

    // 1. Zone 1 config directory + schema validation.
    let mut validated_files: Vec<String> = Vec::new();
    let mut config_errors: Vec<ConfigCheckError> = Vec::new();
    let config_dir_ok = match fs::symlink_metadata(config_dir) {
        Ok(_) => match verify_dir_permissions(config_dir) {
            Ok(()) => true,
            Err(e) => {
                config_errors.push(ConfigCheckError {
                    file: config_dir.display().to_string(),
                    error: e.to_string(),
                });
                recommendations.push(format!(
                    "Fix config dir permissions (chmod 700 {}): {e}",
                    config_dir.display()
                ));
                false
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            recommendations.push(format!(
                "Create Zone 1 config dir with mode 0700: mkdir -m 700 -p {}",
                config_dir.display()
            ));
            false
        }
        Err(e) => {
            config_errors.push(ConfigCheckError {
                file: config_dir.display().to_string(),
                error: e.to_string(),
            });
            recommendations.push(format!(
                "Cannot inspect config dir {}: {e}",
                config_dir.display()
            ));
            false
        }
    };

    if config_dir_ok {
        crate::discovery::ensure_manifest_schemas_registered(config_dir);
        let store = ConfigStore::new(config_dir);
        for file in discover_config_files_in_dir(config_dir) {
            match store.load_file_json(&file) {
                Ok(Some(_)) => validated_files.push(file.filename()),
                Ok(None) => {}
                Err(e) => {
                    recommendations.push(format!("Fix config file {}: {e}", file.filename()));
                    config_errors.push(ConfigCheckError {
                        file: file.filename(),
                        error: e.to_string(),
                    });
                }
            }
        }
        if config_errors.is_empty()
            && let Err(e) = store.load_strict(None)
        {
            recommendations.push(format!("Fix effective config resolution: {e}"));
            config_errors.push(ConfigCheckError {
                file: "effective".to_string(),
                error: e.to_string(),
            });
        }
    }

    let config = ConfigCheckReport {
        config_dir: config_dir.to_path_buf(),
        config_dir_ok,
        validated_files,
        ok: config_dir_ok && config_errors.is_empty(),
        errors: config_errors,
    };

    // 2. Zone 2 runtime directory + OS-native discovery & 0600 socket probes.
    let runtime_dir_ok = match fs::symlink_metadata(runtime_dir) {
        Ok(_) => match verify_dir_permissions(runtime_dir) {
            Ok(()) => true,
            Err(e) => {
                recommendations.push(format!(
                    "Fix runtime dir permissions (chmod 700 {}): {e}",
                    runtime_dir.display()
                ));
                false
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(e) => {
            recommendations.push(format!(
                "Cannot inspect runtime dir {}: {e}",
                runtime_dir.display()
            ));
            false
        }
    };

    let discovery = discover_system(config_dir, runtime_dir, app_search_dirs);
    let sockets_ok = discovery
        .sockets
        .iter()
        .all(|s| !s.exists || s.permissions_ok);
    for s in &discovery.sockets {
        if s.exists && !s.permissions_ok {
            recommendations.push(format!(
                "Socket {} has insecure permissions: {}",
                s.socket_path.display(),
                s.error.as_deref().unwrap_or("must be 0600 non-symlink")
            ));
        }
    }

    // 3. `owod` LaunchAgent, sockets (`0600`/`0700` & `SUN_LEN <= 103`), live health, and `libexec/`.
    let owod = inspect_owod_health(
        daemon_paths,
        ctl_cfg,
        libexec_dirs,
        &discovery,
        &mut recommendations,
    );

    // 4. MCP doctor (fail-closed policy + ADR-0004 read-only agent config inspection).
    let mcp = run_mcp_doctor(config_dir, runtime_dir);
    for rec in &mcp.recommendations {
        if !recommendations.contains(rec) {
            recommendations.push(rec.clone());
        }
    }

    let healthy = config.ok && runtime_dir_ok && sockets_ok && owod.ok && mcp.healthy;

    SystemDoctorReport {
        healthy,
        config,
        runtime_dir: runtime_dir.to_path_buf(),
        runtime_dir_ok,
        discovery,
        owod,
        mcp,
        policy_migration: None,
        recommendations,
    }
}

/// Renders a human-readable top-level `owo doctor` report.
#[must_use]
pub fn render_system_doctor_text(report: &SystemDoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "OwO Doctor (read-only; ADR-0004 compliant)\n  Overall      : {}\n\nConfig (Zone 1):\n  Directory    : {} ({})",
        if report.healthy {
            "HEALTHY"
        } else {
            "ATTENTION REQUIRED (fail-closed)"
        },
        report.config.config_dir.display(),
        if report.config.config_dir_ok {
            "0700 ok"
        } else {
            "check needed"
        },
    );
    if report.config.validated_files.is_empty() {
        out.push_str("  Files        : (none present; defaults valid)\n");
    } else {
        let _ = writeln!(
            out,
            "  Files        : {}",
            report.config.validated_files.join(", ")
        );
    }
    for err in &report.config.errors {
        let _ = writeln!(out, "  ! {}: {}", err.file, err.error);
    }

    let _ = writeln!(
        out,
        "\nRuntime & Sockets (Zone 2):\n  Runtime dir  : {} ({})",
        report.runtime_dir.display(),
        if report.runtime_dir_ok {
            "0700 ok"
        } else {
            "check needed"
        }
    );
    for s in &report.discovery.sockets {
        let state = if s.reachable {
            "live"
        } else if s.exists && !s.permissions_ok {
            "INSECURE"
        } else if s.exists {
            "offline/stale"
        } else {
            "absent"
        };
        let _ = writeln!(
            out,
            "  - {:<10} : {:<14} {}",
            s.service,
            state,
            s.socket_path.display()
        );
    }

    out.push_str("\nOwO Daemon (owod):\n");
    let _ = writeln!(
        out,
        "  Daemon       : {} — {}",
        report.owod.state, report.owod.note
    );
    if let Some(ref ver) = report.owod.version {
        let _ = writeln!(
            out,
            "  Version      : {ver} (pid={}, uptime={}s)",
            report
                .owod
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into()),
            report.owod.uptime_secs.unwrap_or(0)
        );
    }
    if let Some(ref pv) = report.owod.protocol_version {
        let _ = writeln!(
            out,
            "  Protocol     : owo-ctl {pv} (min={})",
            report.owod.min_protocol_version.as_deref().unwrap_or("-")
        );
    }
    if !report.owod.components_protocol.is_empty() {
        out.push_str("  Fleet Compat :\n");
        for comp in &report.owod.components_protocol {
            let _ = writeln!(
                out,
                "    - {:<12} {:<10} {:<12} [{}]",
                comp.service_id,
                comp.protocol_version.as_deref().unwrap_or("-"),
                comp.protocol_status,
                comp.transport
            );
        }
    }
    let _ = writeln!(
        out,
        "  LaunchAgent  : {} ({})",
        report.owod.launch_agent.path.display(),
        if !report.owod.launch_agent.installed {
            "not installed"
        } else if report.owod.launch_agent.sock_path_mode_ok && !report.owod.launch_agent.is_symlink
        {
            "installed; SockPathMode=384 ok"
        } else {
            "check needed"
        }
    );
    for sock in [&report.owod.owod_socket, &report.owod.ui_socket] {
        let state = if !sock.sun_len_ok {
            "SUN_LEN > 103"
        } else if !sock.permissions_ok {
            "INSECURE"
        } else if sock.exists {
            "0600 ok"
        } else {
            "absent"
        };
        let _ = writeln!(
            out,
            "  - {:<10} : {:<14} ({} B) {}",
            sock.name,
            state,
            sock.sun_len_bytes,
            sock.path.display()
        );
    }
    out.push_str("  Helpers      : ");
    for (idx, h) in report.owod.libexec_helpers.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}={}", h.name, if h.found { "ok" } else { "missing" });
    }
    let _ = writeln!(
        out,
        "\n\nMCP Policy & Gateways:\n  Policy       : {} ({})",
        report.mcp.policy_path.display(),
        if report.mcp.policy_valid {
            "valid 0600"
        } else {
            "fail-closed -> deny"
        }
    );
    for (svc, tier) in &report.mcp.service_tiers {
        let _ = writeln!(out, "  - {svc:<10} : {tier}");
    }

    if !report.recommendations.is_empty() {
        out.push_str("\nRecommendations:\n");
        for r in &report.recommendations {
            let _ = writeln!(out, "  * {r}");
        }
    }
    out
}

/// CLI entrypoint for top-level `owo doctor`.
pub fn run_doctor_command(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    args: &[String],
) -> Result<String, String> {
    let mut as_json = false;
    let mut fix = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            "--fix" => fix = true,
            "-h" | "--help" | "help" => {
                return Ok("Usage:\n  owo doctor [--fix] [--json]\n".to_string());
            }
            other => return Err(format!("unknown doctor flag '{other}'")),
        }
    }

    let migration = if fix {
        Some(
            migrate_legacy_mcp_policy(config_dir)
                .map_err(|e| format!("doctor --fix failed: {e}"))?,
        )
    } else {
        None
    };

    let mut report = run_system_doctor(config_dir, runtime_dir, app_search_dirs);
    report.policy_migration = migration;
    if as_json {
        serde_json::to_string_pretty(&report)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else {
        let mut out = String::new();
        if let Some(ref mig) = report.policy_migration
            && mig.migrated
        {
            let _ = writeln!(
                out,
                "Fixed: {} (backup: {})\n",
                mig.reason,
                mig.backup_path
                    .as_ref()
                    .map_or_else(|| "none".to_string(), |p| p.display().to_string())
            );
        }
        out.push_str(&render_system_doctor_text(&report));
        Ok(out)
    }
}
