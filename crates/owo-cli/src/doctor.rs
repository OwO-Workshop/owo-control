//! Top-level read-only `owo doctor` aggregating config validation, `0600` socket/app
//! discovery, and `owo mcp doctor` checks (`ADR-0004` compliant).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use owo_config::{ConfigStore, discover_config_files_in_dir, verify_dir_permissions};
use serde::Serialize;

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

/// Aggregated read-only report emitted by top-level `owo doctor`.
#[derive(Debug, Serialize)]
pub struct SystemDoctorReport {
    pub healthy: bool,
    pub config: ConfigCheckReport,
    pub runtime_dir: PathBuf,
    pub runtime_dir_ok: bool,
    pub discovery: DiscoverySnapshot,
    pub mcp: McpDoctorReport,
    pub recommendations: Vec<String>,
}

/// Runs all read-only system health checks across config, sockets/discovery, and MCP.
#[must_use]
pub fn run_system_doctor(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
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

    // 3. MCP doctor (fail-closed policy + ADR-0004 read-only agent config inspection).
    let mcp = run_mcp_doctor(config_dir, runtime_dir);
    for rec in &mcp.recommendations {
        if !recommendations.contains(rec) {
            recommendations.push(rec.clone());
        }
    }

    let healthy = config.ok && runtime_dir_ok && sockets_ok && mcp.healthy;

    SystemDoctorReport {
        healthy,
        config,
        runtime_dir: runtime_dir.to_path_buf(),
        runtime_dir_ok,
        discovery,
        mcp,
        recommendations,
    }
}

/// Renders a human-readable top-level `owo doctor` report.
#[must_use]
pub fn render_system_doctor_text(report: &SystemDoctorReport) -> String {
    let mut out = String::new();
    out.push_str("OwO Doctor (read-only; ADR-0004 compliant)\n");
    out.push_str(&format!(
        "  Overall      : {}\n",
        if report.healthy {
            "HEALTHY"
        } else {
            "ATTENTION REQUIRED (fail-closed)"
        }
    ));

    out.push_str("\nConfig (Zone 1):\n");
    out.push_str(&format!(
        "  Directory    : {} ({})\n",
        report.config.config_dir.display(),
        if report.config.config_dir_ok {
            "0700 ok"
        } else {
            "check needed"
        }
    ));
    if report.config.validated_files.is_empty() {
        out.push_str("  Files        : (none present; defaults valid)\n");
    } else {
        out.push_str(&format!(
            "  Files        : {}\n",
            report.config.validated_files.join(", ")
        ));
    }
    for err in &report.config.errors {
        out.push_str(&format!("  ! {}: {}\n", err.file, err.error));
    }

    out.push_str("\nRuntime & Sockets (Zone 2):\n");
    out.push_str(&format!(
        "  Runtime dir  : {} ({})\n",
        report.runtime_dir.display(),
        if report.runtime_dir_ok {
            "0700 ok"
        } else {
            "check needed"
        }
    ));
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
        out.push_str(&format!(
            "  - {:<10} : {:<14} {}\n",
            s.service,
            state,
            s.socket_path.display()
        ));
    }

    out.push_str("\nMCP Policy & Gateways:\n");
    out.push_str(&format!(
        "  Policy       : {} ({})\n",
        report.mcp.policy_path.display(),
        if report.mcp.policy_valid {
            "valid 0600"
        } else {
            "fail-closed -> off"
        }
    ));
    for (svc, tier) in &report.mcp.service_tiers {
        out.push_str(&format!("  - {:<10} : {tier}\n", svc));
    }

    if !report.recommendations.is_empty() {
        out.push_str("\nRecommendations:\n");
        for r in &report.recommendations {
            out.push_str(&format!("  * {r}\n"));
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
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            "-h" | "--help" | "help" => return Ok("Usage:\n  owo doctor [--json]\n".to_string()),
            other => return Err(format!("unknown doctor flag '{other}'")),
        }
    }

    let report = run_system_doctor(config_dir, runtime_dir, app_search_dirs);
    if as_json {
        serde_json::to_string_pretty(&report)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else {
        Ok(render_system_doctor_text(&report))
    }
}
