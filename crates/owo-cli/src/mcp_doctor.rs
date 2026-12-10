use std::fs;
use std::path::{Path, PathBuf};

use owo_config::{
    ConfigFile, ConfigStore, PolicyTier, resolve_owo_home_env, verify_dir_permissions,
};
use serde::Serialize;

use crate::ctl_client::{
    ComponentProtocolStatus, OwodClientConfig, OwodOutcome, build_fleet_protocol_report,
    owod_probe_status, resolve_owod_socket_path,
};
use crate::discovery::{SocketProbe, collect_service_sockets, discover_system, probe_socket};
use crate::ui_approvals::allowed_policy_services;

/// Read-only status of a single known third-party agent config file (ADR-0004: never modified).
#[derive(Debug, Serialize)]
pub struct AgentConfigCheck {
    pub agent: String,
    pub path: PathBuf,
    pub exists: bool,
    pub mentions_owo: bool,
}

/// Complete read-only `owo mcp doctor` report.
#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub config_dir: PathBuf,
    pub config_dir_ok: bool,
    pub policy_path: PathBuf,
    pub policy_valid: bool,
    pub policy_error: Option<String>,
    pub service_tiers: Vec<(String, String)>,
    pub owo_home: Option<PathBuf>,
    pub owo_home_exists: bool,
    pub sockets: Vec<SocketProbe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components_protocol: Vec<ComponentProtocolStatus>,
    pub agent_configs: Vec<AgentConfigCheck>,
    pub recommendations: Vec<String>,
}

/// Runs strictly read-only MCP security and policy checks (`ADR-0004` compliant).
#[must_use]
pub fn run_doctor(config_dir: &Path, runtime_dir: &Path) -> DoctorReport {
    let mut recommendations = Vec::new();

    let config_dir_ok = match fs::symlink_metadata(config_dir) {
        Ok(_) => match verify_dir_permissions(config_dir) {
            Ok(()) => true,
            Err(e) => {
                recommendations.push(format!(
                    "Fix config dir permissions (chmod 700 {}): {e}",
                    config_dir.display()
                ));
                false
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            recommendations.push(format!(
                "Cannot inspect config dir {}: {e}",
                config_dir.display()
            ));
            false
        }
    };

    let policy_path = ConfigFile::mcp_policy().path_in(config_dir);
    let store = ConfigStore::new(config_dir);
    let (policy, policy_valid, diag) = store.load_mcp_policy_fail_closed();
    let policy_error = diag.map(|d| d.message);
    if !policy_valid {
        if policy_error
            .as_deref()
            .is_some_and(|m| m.contains("legacy v1"))
        {
            recommendations.push(format!(
                "Migrate legacy v1 {} via `owo doctor --fix` or `owo config policy reset`; failing closed to 'deny' until valid.",
                policy_path.display()
            ));
        } else {
            recommendations.push(format!(
                "Fix or remove invalid {} (must be 0600 non-symlink); failing closed to 'deny' until valid.",
                policy_path.display()
            ));
        }
    }

    let service_tiers: Vec<(String, String)> = allowed_policy_services()
        .into_iter()
        .map(|s| {
            let tier = if policy_valid {
                policy.effective_tier(&s, None)
            } else {
                PolicyTier::Off
            };
            (s, tier.as_str().to_string())
        })
        .collect();

    let owo_home = resolve_owo_home_env();
    let owo_home_exists = owo_home.as_ref().is_some_and(|p| p.is_dir());

    let sock_map = collect_service_sockets(config_dir, runtime_dir, &[]);
    let sockets: Vec<SocketProbe> = sock_map
        .into_iter()
        .map(|(svc, (path, src))| probe_socket(&svc, &path, &src))
        .collect();
    for s in &sockets {
        if s.exists && !s.permissions_ok {
            recommendations.push(format!(
                "Socket {} has insecure permissions: {}",
                s.socket_path.display(),
                s.error.as_deref().unwrap_or("must be 0600 non-symlink")
            ));
        }
    }

    let discovery = discover_system(config_dir, runtime_dir, &[]);
    let owod_probe = resolve_owod_socket_path(runtime_dir).ok().and_then(|sock| {
        match owod_probe_status(&OwodClientConfig::for_socket(sock)) {
            OwodOutcome::Ok(probe) => Some(probe),
            OwodOutcome::Fallback(_) | OwodOutcome::FailClosed(_) => None,
        }
    });
    let fleet = build_fleet_protocol_report(owod_probe.as_ref(), &discovery);
    let mut protocol_ok = true;
    for comp in &fleet.components {
        let exposed = service_tiers
            .iter()
            .find(|(svc, _)| svc == &comp.service_id)
            .is_some_and(|(_, tier)| tier != "off" && tier != "deny");
        if !exposed {
            continue;
        }
        match comp.protocol_status.as_str() {
            "incompatible" => {
                if comp.online {
                    protocol_ok = false;
                }
                let hint = comp
                    .upgrade_hint
                    .as_deref()
                    .unwrap_or("Run `owo update` to upgrade this service.");
                recommendations.push(format!(
                    "MCP-exposed service '{}' has incompatible owo-ctl protocol ({}): {hint}",
                    comp.service_id,
                    comp.protocol_version.as_deref().unwrap_or("unknown")
                ));
            }
            "outdated" => {
                let hint = comp
                    .upgrade_hint
                    .as_deref()
                    .unwrap_or("Run `owo update` to align this service.");
                recommendations.push(format!(
                    "MCP-exposed service '{}' has outdated owo-ctl protocol ({}): {hint}",
                    comp.service_id,
                    comp.protocol_version.as_deref().unwrap_or("legacy")
                ));
            }
            _ => {}
        }
    }

    let agent_configs = inspect_agent_configs_readonly();
    let healthy = config_dir_ok
        && policy_valid
        && protocol_ok
        && sockets.iter().all(|s| !s.exists || s.permissions_ok);

    DoctorReport {
        healthy,
        config_dir: config_dir.to_path_buf(),
        config_dir_ok,
        policy_path,
        policy_valid,
        policy_error,
        service_tiers,
        owo_home,
        owo_home_exists,
        sockets,
        components_protocol: fleet.components,
        agent_configs,
        recommendations,
    }
}

fn inspect_agent_configs_readonly() -> Vec<AgentConfigCheck> {
    let Some(home) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
    else {
        return Vec::new();
    };

    let candidates: [(&str, PathBuf); 6] = [
        ("claude", home.join(".claude.json")),
        ("codex", home.join(".codex").join("config.toml")),
        (
            "agy",
            home.join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
        ),
        (
            "opencode",
            home.join(".config").join("opencode").join("opencode.json"),
        ),
        (
            "goose",
            home.join(".config").join("goose").join("config.yaml"),
        ),
        ("cursor", home.join(".cursor").join("mcp.json")),
    ];

    candidates
        .into_iter()
        .map(|(agent, path)| {
            let exists = path.is_file();
            let mentions_owo = if exists {
                fs::read_to_string(&path)
                    .map(|body| {
                        body.contains("\"owo\"")
                            || body.contains("mcp_servers.owo")
                            || body.contains("owo mcp")
                    })
                    .unwrap_or(false)
            } else {
                false
            };
            AgentConfigCheck {
                agent: agent.to_string(),
                path,
                exists,
                mentions_owo,
            }
        })
        .collect()
}

/// Formats `DoctorReport` for human reading.
#[must_use]
pub fn render_doctor_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str("OwO MCP Doctor (read-only; ADR-0004 compliant)\n");
    out.push_str(&format!(
        "  Overall      : {}\n",
        if report.healthy {
            "HEALTHY"
        } else {
            "ATTENTION REQUIRED (fail-closed)"
        }
    ));
    out.push_str(&format!(
        "  Config dir   : {} ({})\n",
        report.config_dir.display(),
        if report.config_dir_ok {
            "0700 ok"
        } else {
            "check needed"
        }
    ));
    out.push_str(&format!(
        "  MCP policy   : {} ({})\n",
        report.policy_path.display(),
        if !report.policy_valid {
            "fail-closed -> deny"
        } else if report.policy_path.exists() {
            "valid 0600"
        } else {
            "default-open (allow all; create 0600 mcp-policy.toml to restrict)"
        }
    ));
    if let Some(ref err) = report.policy_error {
        out.push_str(&format!("    reason     : {err}\n"));
    }

    out.push_str("\nEffective Service Policy Tiers:\n");
    for (svc, tier) in &report.service_tiers {
        out.push_str(&format!("  - {:<10} : {tier}\n", svc));
    }

    out.push_str("\nLocal Sockets:\n");
    for s in &report.sockets {
        let state = if s.reachable {
            "live"
        } else if s.exists && !s.permissions_ok {
            "INSECURE"
        } else if s.exists {
            "offline/stale"
        } else {
            "absent"
        };
        out.push_str(&format!(
            "  - {:<10} : {:<14} {}\n",
            s.service,
            state,
            s.socket_path.display()
        ));
    }

    if !report.components_protocol.is_empty() {
        out.push_str("\nProtocol Compatibility:\n");
        for comp in &report.components_protocol {
            out.push_str(&format!(
                "  - {:<10} : {:<10} {:<12} [{}]\n",
                comp.service_id,
                comp.protocol_version.as_deref().unwrap_or("-"),
                comp.protocol_status,
                comp.transport
            ));
        }
    }

    out.push_str("\nAgent Configs (read-only check; run `owo mcp print` for snippets):\n");
    for a in &report.agent_configs {
        let state = if !a.exists {
            "not present"
        } else if a.mentions_owo {
            "present (owo referenced)"
        } else {
            "present (no owo entry)"
        };
        out.push_str(&format!(
            "  - {:<10} : {:<24} {}\n",
            a.agent,
            state,
            a.path.display()
        ));
    }

    if !report.recommendations.is_empty() {
        out.push_str("\nRecommendations:\n");
        for r in &report.recommendations {
            out.push_str(&format!("  * {r}\n"));
        }
    }
    out
}
