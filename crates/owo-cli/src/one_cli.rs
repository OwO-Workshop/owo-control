//! One-CLI control-plane subcommands (`abilities`, `health`, `run`) and schema-driven
//! dynamic service dispatch (`owo <service> <action> [--flag val]`).

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, CommandInvokeParams, CommandInvokeResult, CommandSpec,
    HealthGetParams, MIN_PROTOCOL_VERSION, PROTOCOL_VERSION, ProductAbilitiesRecord,
    classify_compat, is_valid_approval_id, is_valid_command_name, is_valid_service_id,
};
use serde_json::{Map, Value};

use crate::ctl_client::{
    OWOD_CONNECT_TIMEOUT, OwodClientConfig, OwodOutcome, abilities_result_to_value,
    fallback_abilities, fallback_health, fallback_invoke, format_ctl_error, owod_abilities_get,
    owod_command_invoke, owod_health_get, protocol_status_label, read_cached_ability,
};
use crate::discovery::{DiscoveredApp, discover_app_bundles, discover_validated_manifests};
use crate::schema_cli::{
    DispatchOptions, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS, ParsedActionArgs, action_name,
    parse_action_args, parse_json_object_arg, render_action_help, render_service_help,
    risk_tier_label,
};
use crate::ui_api::require_signed_components_in;

/// Built-in top-level `owo` subcommands that take precedence over dynamic `<service>` dispatch.
pub const BUILTIN_COMMANDS: &[&str] = &[
    "status",
    "config",
    "ui",
    "open",
    "mcp",
    "setup",
    "update",
    "install",
    "uninstall",
    "doctor",
    "abilities",
    "health",
    "state",
    "run",
    "daemon",
    "monitor",
    "help",
];

/// Returns `true` if `cmd` is a reserved built-in `owo` subcommand.
#[must_use]
pub fn is_builtin_command(cmd: &str) -> bool {
    BUILTIN_COMMANDS.contains(&cmd)
}

/// Runtime context for One-CLI commands (injectable for integration tests).
#[derive(Debug, Clone)]
pub struct OneCliContext {
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub app_dirs: Vec<PathBuf>,
    pub owod: OwodClientConfig,
    /// Optional launchd / app cold-start enabled flag (disabled in unit tests if needed).
    pub allow_cold_start: bool,
}

impl OneCliContext {
    /// Constructs a production context from default macOS paths and `SPEC.md` §2.1 `owod.sock`.
    pub fn from_defaults(
        config_dir: PathBuf,
        runtime_dir: PathBuf,
        app_dirs: Vec<PathBuf>,
    ) -> Result<Self, String> {
        Ok(Self {
            config_dir,
            runtime_dir,
            app_dirs,
            owod: OwodClientConfig::from_defaults()?,
            allow_cold_start: true,
        })
    }
}

/// Runs `owo abilities [--service <id>] [--offline] [--json]`.
pub fn run_abilities_command(ctx: &OneCliContext, args: &[String]) -> Result<String, String> {
    let mut service_id: Option<String> = None;
    let mut include_offline = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Ok("Usage: owo abilities [--service <id>] [--offline] [--json]\n".into());
            }
            "--service" => {
                i += 1;
                let val = args.get(i).ok_or("--service requires a service id")?;
                if !is_valid_service_id(val) {
                    return Err(format!("invalid service id '{val}'"));
                }
                service_id = Some(val.clone());
            }
            "--offline" => include_offline = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown flag '{other}' for `owo abilities`")),
        }
        i += 1;
    }

    let params = AbilitiesGetParams {
        service_id: service_id.clone(),
        include_offline,
    };
    let result = match owod_abilities_get(&ctx.owod, &params) {
        OwodOutcome::Ok(res) => res,
        OwodOutcome::Fallback(_) => fallback_abilities(
            &ctx.config_dir,
            &ctx.runtime_dir,
            &ctx.app_dirs,
            service_id.as_deref(),
            include_offline,
        ),
        OwodOutcome::FailClosed(err) => return Err(format_ctl_error(&err)),
    };

    if as_json {
        let val = abilities_result_to_value(&result);
        let text = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
        Ok(format!("{text}\n"))
    } else {
        Ok(render_abilities_text(&result))
    }
}

/// Runs `owo health [--service <id>] [--probe-live] [--json]`.
pub fn run_health_command(ctx: &OneCliContext, args: &[String]) -> Result<String, String> {
    let mut service_id: Option<String> = None;
    let mut probe_live = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Ok("Usage: owo health [--service <id>] [--probe-live] [--json]\n".into());
            }
            "--service" => {
                i += 1;
                let val = args.get(i).ok_or("--service requires a service id")?;
                if !is_valid_service_id(val) {
                    return Err(format!("invalid service id '{val}'"));
                }
                service_id = Some(val.clone());
            }
            "--probe-live" => probe_live = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown flag '{other}' for `owo health`")),
        }
        i += 1;
    }

    let params = HealthGetParams {
        service_id: service_id.clone(),
        probe_live,
    };
    let result = match owod_health_get(&ctx.owod, &params) {
        OwodOutcome::Ok(res) => res,
        OwodOutcome::Fallback(_) => fallback_health(
            &ctx.config_dir,
            &ctx.runtime_dir,
            &ctx.app_dirs,
            service_id.as_deref(),
        ),
        OwodOutcome::FailClosed(err) => return Err(format_ctl_error(&err)),
    };

    if as_json {
        let text = serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?;
        Ok(format!("{text}\n"))
    } else {
        Ok(render_health_text(&result))
    }
}

/// Runs `owo run <service>.<command> [--args '<json>'] [--approval-token <apr_...>] [--timeout-ms <n>] [--json]`.
pub fn run_invoke_command(ctx: &OneCliContext, args: &[String]) -> Result<String, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(
            "usage: owo run <service>.<command> [--args '<json>'] [--approval-token <apr_...>] [--timeout-ms <n>] [--json]"
                .into(),
        );
    };
    if first == "-h" || first == "--help" {
        return Ok(
            "Usage: owo run <service>.<command> [--args '<json>'] [--approval-token <apr_...>] [--timeout-ms <n>] [--json]\n"
                .into(),
        );
    }
    if !is_valid_command_name(first) {
        return Err(format!(
            "invalid command '{first}': expected <service>.<action> (lowercase letters, digits, underscores)"
        ));
    }
    let Some((service_id, action)) = first.split_once('.') else {
        return Err(format!("invalid command '{first}'"));
    };

    let mut arguments = Map::new();
    let mut opts = DispatchOptions::default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--args" => {
                i += 1;
                let raw = args.get(i).ok_or("--args requires a JSON object")?;
                arguments = parse_json_object_arg("--args", raw)?;
            }
            "--approval-token" => {
                i += 1;
                let tok = args
                    .get(i)
                    .ok_or("--approval-token requires an apr_... token")?;
                if !is_valid_approval_id(tok) {
                    return Err(format!("invalid --approval-token '{tok}'"));
                }
                opts.approval_token = Some(tok.clone());
            }
            "--timeout-ms" => {
                i += 1;
                let raw = args.get(i).ok_or("--timeout-ms requires an integer")?;
                let ms: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --timeout-ms '{raw}'"))?;
                if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&ms) {
                    return Err(format!(
                        "--timeout-ms {ms} outside {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"
                    ));
                }
                opts.timeout_ms = Some(ms);
            }
            "--json" => opts.as_json = true,
            "--no-start" => opts.no_start = true,
            other => return Err(format!("unknown flag '{other}' for `owo run`")),
        }
        i += 1;
    }

    let res = dispatch_command(ctx, service_id, action, arguments, &opts)?;
    format_invoke_output(&res, opts.as_json)
}

/// Runs schema-driven dynamic dispatch: `owo <service> [--help] | <action> [--help | --flag val ...]`.
pub fn run_dynamic_service_command(
    ctx: &OneCliContext,
    service_id: &str,
    args: &[String],
) -> Result<String, String> {
    if !is_valid_service_id(service_id) {
        return Err(format!(
            "unknown command '{service_id}'. Run `owo --help` to see available commands."
        ));
    }

    let Some(mut record) = resolve_service_abilities(ctx, service_id)? else {
        return Err(format!(
            "unknown command or service '{service_id}'. Run `owo abilities --offline` to list installed services, or `owo --help` for built-in commands."
        ));
    };

    let Some(first) = args.first().map(String::as_str) else {
        return Ok(render_service_help(&record));
    };
    if first == "-h" || first == "--help" || first == "help" {
        return Ok(render_service_help(&record));
    }

    let action = first;
    let rest = &args[1..];
    let Some(spec) = find_action_spec(&record, service_id, action).cloned() else {
        return Err(format!(
            "unknown action '{action}' for service '{service_id}'. Run `owo {service_id} --help` to see available actions."
        ));
    };

    match parse_action_args(&spec, rest)? {
        ParsedActionArgs::Help => Ok(render_action_help(service_id, &spec, record.online)),
        ParsedActionArgs::Invoke { arguments, options } => {
            if !record.online {
                if options.no_start || !ctx.allow_cold_start {
                    return Err(format!(
                        "service '{service_id}' is offline (and cold-start activation is disabled). Start it first and retry."
                    ));
                }
                attempt_cold_start_activation(&ctx.config_dir, &ctx.app_dirs, service_id)?;
                // Re-resolve after cold-start activation attempt.
                if let Some(refreshed) = resolve_service_abilities(ctx, service_id)? {
                    record = refreshed;
                }
                if !record.online {
                    return Err(format!(
                        "service '{service_id}' is still offline after activation attempt. Launch the app or service and retry."
                    ));
                }
            }

            let res = dispatch_command(ctx, service_id, action, arguments, &options)?;
            format_invoke_output(&res, options.as_json)
        }
    }
}

/// Resolves one service's [`ProductAbilitiesRecord`] in normative precedence order:
/// 1. `owod.sock` `abilities.get` (`include_offline: true`)
/// 2. Direct `0600` `control.sock` `service/describe` (ONLY on `ENOENT`/`ECONNREFUSED`/`UNAVAILABLE`)
/// 3. Cached `0600` non-symlink `cache/abilities/<service_id>.json`
fn resolve_service_abilities(
    ctx: &OneCliContext,
    service_id: &str,
) -> Result<Option<ProductAbilitiesRecord>, String> {
    let params = AbilitiesGetParams {
        service_id: Some(service_id.to_string()),
        include_offline: true,
    };
    match owod_abilities_get(&ctx.owod, &params) {
        OwodOutcome::Ok(res) => {
            if let Some(found) = res
                .products
                .into_iter()
                .find(|p| p.service_id == service_id)
            {
                return Ok(Some(found));
            }
            // Fall back to local offline cache if owod didn't have it cached.
            Ok(read_cached_ability(&ctx.runtime_dir, service_id))
        }
        OwodOutcome::Fallback(_) => {
            let res = fallback_abilities(
                &ctx.config_dir,
                &ctx.runtime_dir,
                &ctx.app_dirs,
                Some(service_id),
                true,
            );
            Ok(res
                .products
                .into_iter()
                .find(|p| p.service_id == service_id))
        }
        OwodOutcome::FailClosed(err) => Err(format_ctl_error(&err)),
    }
}

fn find_action_spec<'a>(
    record: &'a ProductAbilitiesRecord,
    service_id: &str,
    action: &str,
) -> Option<&'a CommandSpec> {
    let qualified = format!("{service_id}.{action}");
    record
        .abilities
        .commands
        .iter()
        .find(|c| c.name == qualified || action_name(service_id, &c.name) == action)
}

fn dispatch_command(
    ctx: &OneCliContext,
    service_id: &str,
    action: &str,
    arguments: Map<String, Value>,
    opts: &DispatchOptions,
) -> Result<CommandInvokeResult, String> {
    let params = CommandInvokeParams {
        command: format!("{service_id}.{action}"),
        arguments: arguments.clone(),
        timeout_ms: opts.timeout_ms,
        approval_token: opts.approval_token.clone(),
    };
    match owod_command_invoke(&ctx.owod, &params) {
        OwodOutcome::Ok(res) => Ok(res),
        OwodOutcome::Fallback(_) => {
            let timeout = opts
                .timeout_ms
                .map(Duration::from_millis)
                .unwrap_or(OWOD_CONNECT_TIMEOUT);
            fallback_invoke(
                &ctx.config_dir,
                &ctx.runtime_dir,
                &ctx.app_dirs,
                service_id,
                action,
                &arguments,
                opts.approval_token.as_deref(),
                timeout,
            )
        }
        OwodOutcome::FailClosed(err) => Err(format_ctl_error(&err)),
    }
}

/// Resolves the LaunchAgent label for `service_id`, honoring `cold_start.label` from a
/// discovered component manifest before falling back to `dev.constdecimalserrno.owo-<service>`.
#[must_use]
fn resolve_cold_start_launchd_label(
    manifests: &[owo_config::DiscoveredManifest],
    service_id: &str,
) -> String {
    manifests
        .iter()
        .find(|m| m.manifest.service_id == service_id)
        .and_then(|m| m.manifest.cold_start.as_ref())
        .and_then(|cs| cs.label.as_deref())
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("dev.constdecimalserrno.owo-{service_id}"))
}

/// Attempts bounded cold-start activation for an installed-but-stopped OwO service:
/// 1. Manifest `cold_start` (`launchctl kickstart gui/<uid>/<label>`, `open -g -a <app>`, or libexec)
/// 2. Fallback `launchctl kickstart gui/<uid>/dev.constdecimalserrno.owo-<service>`
/// 3. Fallback `open -g -a <app_bundle>` if a signed `OwO *.app` declares `product_id == service_id`
/// 4. Plain-English guidance if none succeed.
fn attempt_cold_start_activation(
    config_dir: &std::path::Path,
    app_dirs: &[PathBuf],
    service_id: &str,
) -> Result<(), String> {
    let manifests =
        discover_validated_manifests(app_dirs, require_signed_components_in(config_dir));
    let uid = current_uid();
    let launchd_label = resolve_cold_start_launchd_label(&manifests, service_id);
    let target = format!("gui/{uid}/{launchd_label}");
    if let Ok(status) = Command::new("/bin/launchctl")
        .arg("kickstart")
        .arg(&target)
        .status()
        && status.success()
    {
        thread::sleep(Duration::from_millis(200));
        return Ok(());
    }

    let apps = discover_app_bundles(app_dirs);
    if let Some(app) = find_discovered_app(&apps, service_id) {
        let status = Command::new("/usr/bin/open")
            .arg("-g")
            .arg("-a")
            .arg(&app.path)
            .status()
            .map_err(|e| format!("failed to launch '{}': {e}", app.name))?;
        if status.success() {
            thread::sleep(Duration::from_millis(300));
            return Ok(());
        }
    }

    Err(format!(
        "service '{service_id}' is offline and could not be cold-started automatically. \
         Launch the owning OwO app or daemon and retry (or pass `--no-start` to skip activation)."
    ))
}

fn find_discovered_app<'a>(
    apps: &'a [DiscoveredApp],
    service_id: &str,
) -> Option<&'a DiscoveredApp> {
    apps.iter()
        .find(|app| app.product_id.as_deref() == Some(service_id))
}

fn current_uid() -> u32 {
    // SAFETY: `geteuid()` is thread-safe and infallible.
    unsafe { libc::geteuid() }
}

fn format_invoke_output(res: &CommandInvokeResult, as_json: bool) -> Result<String, String> {
    if as_json {
        let mut obj = Map::new();
        obj.insert("command".into(), Value::String(res.command.clone()));
        obj.insert("service_id".into(), Value::String(res.service_id.clone()));
        if let Some(ms) = res.duration_ms {
            obj.insert("duration_ms".into(), Value::from(ms));
        }
        obj.insert("output".into(), Value::Object(res.output.clone()));
        let text = serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())?;
        return Ok(format!("{text}\n"));
    }

    if let Some(Value::Array(items)) = res.output.get("content")
        && res.output.len() == 1
        && items.iter().all(Value::is_string)
    {
        let mut out = String::new();
        for item in items {
            if let Some(s) = item.as_str() {
                let _ = writeln!(out, "{s}");
            }
        }
        return Ok(out);
    }

    let text = serde_json::to_string_pretty(&res.output).map_err(|e| e.to_string())?;
    Ok(format!("{text}\n"))
}

fn render_abilities_text(res: &AbilitiesGetResult) -> String {
    if res.products.is_empty() {
        return "No active OwO services found. Pass `--offline` to include cached manifests.\n"
            .to_string();
    }
    let mut out = String::new();
    for prod in &res.products {
        let state = if prod.online { "online" } else { "offline" };
        let pid_str = prod.pid.map(|p| format!(" pid={p}")).unwrap_or_default();
        let compat = prod.protocol_compat.unwrap_or_else(|| {
            classify_compat(
                prod.protocol_version.as_deref(),
                PROTOCOL_VERSION,
                MIN_PROTOCOL_VERSION,
            )
        });
        let proto_status = protocol_status_label(compat, prod.transport);
        let proto_ver = prod.protocol_version.as_deref().unwrap_or("-");
        let caps = if prod.capabilities.is_empty() {
            String::new()
        } else {
            format!(" caps=[{}]", prod.capabilities.join(","))
        };
        let _ = writeln!(
            out,
            "{} v{} ({state}{pid_str}, owo-ctl={proto_ver} [{proto_status}]{caps})",
            prod.service_id, prod.version
        );
        for cmd in &prod.abilities.commands {
            let act = action_name(&prod.service_id, &cmd.name);
            let tier = risk_tier_label(cmd.risk_tier);
            let appr = if cmd.requires_approval {
                ", approval"
            } else {
                ""
            };
            let _ = writeln!(out, "  {act}  [{tier}{appr}] — {}", cmd.description);
        }
    }
    out
}

fn render_health_text(res: &Map<String, Value>) -> String {
    let mut out = String::new();
    let daemon_status = res
        .get("daemon_status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let daemon_uptime = res
        .get("daemon_uptime_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let _ = writeln!(out, "owod: {daemon_status} (uptime {daemon_uptime}s)");
    let services = res
        .get("services")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if services.is_empty() {
        let _ = writeln!(out, "services: (none)");
        return out;
    }
    for svc in services {
        let id = svc
            .get("service_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let st = svc
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let ver = svc
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let up = svc.get("uptime_secs").and_then(Value::as_u64).unwrap_or(0);
        let _ = writeln!(out, "  {id:<12} {st:<10} v{ver} (uptime {up}s)");
    }
    out
}

#[cfg(test)]
mod cold_start_label_tests {
    use super::*;
    use owo_config::{
        ColdStartKind, ColdStartManifest, ComponentManifest, DiscoveredManifest,
        ManifestSourceKind, PolicyTier, PurgeMetadata,
    };

    #[test]
    fn resolve_cold_start_launchd_label_uses_manifest_label_for_hardware() {
        let hw = DiscoveredManifest {
            manifest: ComponentManifest {
                schema_version: 1,
                protocol_version: None,
                min_protocol_version: None,
                spec_version: None,
                service_id: "hardware".into(),
                display_name: "OwO Hardware".into(),
                binary_path: "libexec/owo-hw-broker".into(),
                direct_socket: None,
                config_file: None,
                config_schema_path: None,
                ui_surface: None,
                csp_opt_in: Vec::new(),
                supports_mux_metal_stage: false,
                default_policy_tier: PolicyTier::Allow,
                purge_metadata: PurgeMetadata {
                    runtime_dir: "hardware".into(),
                    bundle_id: None,
                    keychain_service: None,
                    tcc_reset: false,
                },
                cold_start: Some(ColdStartManifest {
                    kind: ColdStartKind::Launchd,
                    label: Some("dev.constdecimalserrno.owo-hw-broker".into()),
                }),
            },
            manifest_path: PathBuf::from("/opt/homebrew/share/owo/components/hardware.json"),
            root_dir: PathBuf::from("/opt/homebrew/share/owo/components"),
            source_kind: ManifestSourceKind::ShareDir,
            code_signed: false,
            resolved_schema_path: None,
        };
        assert_eq!(
            resolve_cold_start_launchd_label(&[hw], "hardware"),
            "dev.constdecimalserrno.owo-hw-broker"
        );
        assert_eq!(
            resolve_cold_start_launchd_label(&[], "speak"),
            "dev.constdecimalserrno.owo-speak"
        );
    }
}
