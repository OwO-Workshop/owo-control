//! Quick-Open CLI (`owo open <tool|suite> [--workspace <dir>]`) and shared `mux.open_suite`
//! dispatcher used by both `owo open` and `owo_control_open_suite` MCP tool.

use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_config::{LkgConfigStore, effective_suites, is_valid_suite_slug, validate_suite_workspace};
use owo_ctl::{CommandInvokeParams, CommandInvokeResult};
use serde_json::{Map, Value, json};

use crate::ctl_client::{
    connect_owod_client, format_ctl_error, is_fallback_eligible, owod_call_typed,
};
use crate::discovery::discover_validated_manifests;
use crate::ui_api::{dynamic_surfaces_from_manifests, require_signed_components_in};
use crate::ui_guard::{UiTarget, is_allowed_surface, unknown_surface_error};
use crate::ui_http::{StandaloneSuiteOptions, open_standalone_surfaces, run_ui_command};

const DEFAULT_IDLE_SECS: u64 = 600;
const MUX_OPEN_SUITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Returns usage text for `owo open`.
#[must_use]
pub const fn open_usage() -> &'static str {
    "Usage:\n  owo open <tool|suite> [--workspace <dir>] [--detach] [--json] [--browser] [--no-open] [--idle-timeout-secs <n>]\n"
}

/// Dispatches `mux.open_suite` via `owod.sock` (`command.invoke`).
///
/// Returns:
/// - `Ok(Some(result))` when `OwO Mux` handled `mux.open_suite`.
/// - `Ok(None)` when `owod` is absent or `mux` is offline (eligible for standalone fallback).
/// - `Err(msg)` fail-closed on validation, security, or policy denials.
pub fn try_open_suite_in_mux(
    suite: &str,
    workspace: Option<&str>,
    folder_name: Option<&str>,
    runtime_dir: &Path,
    client_name: &str,
    origin: &str,
) -> Result<Option<CommandInvokeResult>, String> {
    if !is_valid_suite_slug(suite) {
        return Err(format!("invalid suite slug '{suite}'"));
    }
    let mut args = Map::new();
    args.insert("suite".to_owned(), Value::String(suite.to_owned()));
    if let Some(ws) = workspace {
        let validated = validate_suite_workspace(ws).map_err(|e| e.to_string())?;
        args.insert("workspace".to_owned(), Value::String(validated));
    }
    if let Some(folder) = folder_name {
        if folder.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("suite folder_name must not contain control characters".to_string());
        }
        let trimmed = folder.trim();
        if trimmed.len() > 64 {
            return Err("suite folder_name must be at most 64 bytes".to_string());
        }
        if !trimmed.is_empty() {
            args.insert("folder_name".to_owned(), Value::String(trimmed.to_owned()));
        }
    }

    let owod_res = connect_owod_client(runtime_dir, client_name, origin, MUX_OPEN_SUITE_TIMEOUT)
        .and_then(|mut client| {
            let params = CommandInvokeParams {
                command: "mux.open_suite".to_owned(),
                arguments: args,
                timeout_ms: Some(2_000),
                approval_token: None,
            };
            owod_call_typed::<_, CommandInvokeResult>(&mut client, "command.invoke", &params)
        });

    match owod_res {
        Ok(res) => Ok(Some(res)),
        Err(err) if is_fallback_eligible(&err) => Ok(None),
        Err(err) => Err(format_ctl_error(&err)),
    }
}

/// Filters a suite's session slugs into ordered, deduplicated standalone UI surface names.
///
/// Skips `"terminal"` (PTY-only) and maps `"control"` -> `"overview"`.
#[must_use]
pub fn suite_standalone_surfaces(sessions: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in sessions {
        let mapped = match raw.as_str() {
            "terminal" => continue,
            "control" => "overview",
            other => other,
        };
        if !out.iter().any(|s| s == mapped) {
            out.push(mapped.to_string());
        }
    }
    out
}

/// Executes `owo open <tool|suite> [--workspace <dir>] ...`.
pub fn run_open_command(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    args: &[String],
) -> Result<(), String> {
    if let Some(first) = args.first().map(String::as_str)
        && matches!(first, "-h" | "--help" | "help")
    {
        print!("{}", open_usage());
        return Ok(());
    }

    let mut target: Option<String> = None;
    let mut workspace: Option<String> = None;
    let mut force_browser = false;
    let mut no_open = false;
    let mut detach = false;
    let mut as_json = false;
    let mut idle_secs = DEFAULT_IDLE_SECS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{}", open_usage());
                return Ok(());
            }
            "--workspace" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| {
                    format!("--workspace requires a directory\n\n{}", open_usage())
                })?;
                workspace = Some(validate_suite_workspace(raw).map_err(|e| e.to_string())?);
            }
            "--browser" => force_browser = true,
            "--no-open" => no_open = true,
            "--detach" => detach = true,
            "--json" => as_json = true,
            "--idle-timeout-secs" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--idle-timeout-secs requires a non-negative integer")?;
                idle_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --idle-timeout-secs '{raw}'"))?;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown open flag '{flag}'\n\n{}", open_usage()));
            }
            pos => {
                if target.is_some() {
                    return Err(format!(
                        "unexpected open argument '{pos}'\n\n{}",
                        open_usage()
                    ));
                }
                target = Some(pos.to_string());
            }
        }
        i += 1;
    }

    let Some(raw_target) = target else {
        return Err(format!("missing <tool|suite> argument\n\n{}", open_usage()));
    };

    let effective = LkgConfigStore::new(config_dir, None)
        .current()
        .unwrap_or_default();
    let normalized = raw_target.trim().to_ascii_lowercase();

    // 1. Suite resolution (user-defined `[suites.<slug>]` first, then built-ins `game`, `hardware`, `print`).
    if let Some(suite_def) = effective.resolve_suite(&normalized) {
        let effective_ws = workspace.as_deref().or(suite_def.workspace.as_deref());
        if !force_browser
            && !no_open
            && let Some(res) = try_open_suite_in_mux(
                &normalized,
                effective_ws,
                suite_def.folder_name.as_deref(),
                runtime_dir,
                "owo-open",
                "origin:cli",
            )?
        {
            if as_json {
                let text = serde_json::to_string(&json!({
                    "opened_in": "mux",
                    "suite": normalized,
                    "workspace": effective_ws,
                    "result": res.output,
                }))
                .map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!("Opened suite '{normalized}' in OwO Mux");
            }
            return Ok(());
        }

        let manifests =
            discover_validated_manifests(app_search_dirs, require_signed_components_in(config_dir));
        let dynamic_surfaces = dynamic_surfaces_from_manifests(&manifests);
        let surfaces: Vec<String> = suite_standalone_surfaces(&suite_def.sessions)
            .into_iter()
            .filter(|s| is_allowed_surface(s, &dynamic_surfaces))
            .collect();
        return open_standalone_surfaces(
            config_dir,
            runtime_dir,
            app_search_dirs,
            &normalized,
            &surfaces,
            StandaloneSuiteOptions {
                detach,
                no_open,
                as_json,
                idle_secs,
            },
        );
    }

    // 2. Single-tool slug routing to `owo ui <tool>`.
    let mapped_target = if normalized == "control" {
        "overview".to_string()
    } else if let Some(rest) = normalized.strip_prefix("control/") {
        format!("overview/{rest}")
    } else {
        raw_target.clone()
    };

    let manifests =
        discover_validated_manifests(app_search_dirs, require_signed_components_in(config_dir));
    let dynamic_surfaces = dynamic_surfaces_from_manifests(&manifests);
    if UiTarget::parse_with_surfaces(&mapped_target, &dynamic_surfaces).is_err() {
        let suites: Vec<String> = effective_suites(&effective.owo.suites)
            .into_keys()
            .collect();
        return Err(format!(
            "unknown tool or suite '{raw_target}' (suites: {}; {})",
            suites.join(", "),
            unknown_surface_error(&raw_target, &dynamic_surfaces)
        ));
    }

    let mut ui_args = vec![mapped_target];
    if force_browser {
        ui_args.push("--browser".to_string());
    }
    if no_open {
        ui_args.push("--no-open".to_string());
    }
    if detach {
        ui_args.push("--detach".to_string());
    }
    if as_json {
        ui_args.push("--json".to_string());
    }
    if idle_secs != DEFAULT_IDLE_SECS {
        ui_args.push("--idle-timeout-secs".to_string());
        ui_args.push(idle_secs.to_string());
    }

    run_ui_command(config_dir, runtime_dir, app_search_dirs, &ui_args)
}
