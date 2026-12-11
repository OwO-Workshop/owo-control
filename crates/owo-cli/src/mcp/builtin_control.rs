use std::collections::BTreeMap;
use std::path::PathBuf;

use owo_config::{
    ActionDecision, EffectiveConfig, MuxAppPreset, PolicyTier, get_effective_key,
    scan_json_for_secrets,
};
use owo_ctl::{
    AbilitiesGetParams, HealthGetParams, PROTOCOL_VERSION_STR, ProtocolCompat, ProtocolTransport,
    StateEntry, StateGetParams, StateGetResult, is_valid_service_id, is_valid_state_key,
    is_valid_surface_id,
};
use owo_ipc::{ToolCallResult, ToolContent};
use serde_json::{Map, Value, json};

use crate::ctl_client::{
    OwodClientConfig, OwodOutcome, abilities_result_to_value, build_fleet_protocol_report,
    connect_owod_client, fallback_abilities, fallback_health, format_ctl_error,
    is_fallback_eligible, owod_abilities_get, owod_call_typed, owod_health_get, owod_probe_status,
    protocol_status_label, resolve_owod_socket_path,
};
use crate::daemon::{DaemonPaths, daemon_status, default_libexec_search_dirs};
use crate::discovery::{
    SOCKET_PROBE_TIMEOUT, collect_service_sockets, default_app_search_dirs, discover_system,
};
use crate::doctor::run_system_doctor_with_owod;
use crate::install::{InstallPaths, RealSystemOps};
use crate::mcp_doctor::run_doctor as run_mcp_doctor;
use crate::setup::{UpdateOptions, build_setup_status, lookup_persona_suite, run_update};
use crate::state_cmd::query_state_entries_in_memory;
use crate::status::build_status_report;
use crate::ui_api::{MAX_WORKSPACE_LABEL_CHARS, UiAppState, validate_workspace_slug};
use crate::ui_approvals::{
    ApprovalKind, ApprovalStatus, ApprovalStore, allowed_policy_services, execute_direct_action,
    summarize_service_args,
};
use crate::ui_assets::normalize_theme_preset;
use crate::ui_guard::{
    DEFAULT_SURFACE, is_allowed_surface, unknown_surface_error, validate_subpath,
};
use crate::ui_http::try_open_in_mux_path;

use super::catalog::staged_approval_reply;
use super::ipc::{
    api_reply_err_msg, api_reply_to_tool_result, ok_json, ok_val, opt_bool, opt_str,
    opt_valid_service_id, req_str,
};
use super::{McpGateway, RemoveMuxAppArgs, SetMuxAppArgs};

const EMBEDDED_SPEC_VERSION: &str = include_str!("../../../../.owo-spec/SPEC_VERSION");

include!(concat!(env!("OUT_DIR"), "/embedded_spec_docs.rs"));

fn read_embedded_spec_doc(offset: usize, len: usize) -> Result<String, String> {
    static SOLID_CACHE: std::sync::OnceLock<Result<Vec<u8>, String>> = std::sync::OnceLock::new();
    let buf = SOLID_CACHE
        .get_or_init(|| {
            crate::ui_assets::decompress_zlib(
                EMBEDDED_SPEC_DOCS_SOLID.1,
                EMBEDDED_SPEC_DOCS_SOLID.0,
            )
        })
        .as_ref()
        .map_err(Clone::clone)?;
    let slice = buf
        .get(offset..offset + len)
        .ok_or_else(|| "embedded spec doc slice out of bounds".to_string())?;
    String::from_utf8(slice.to_vec()).map_err(|e| format!("embedded spec doc utf-8 error: {e}"))
}

impl McpGateway {
    pub(super) fn exec_builtin_control(
        &self,
        action: &str,
        tier: PolicyTier,
        effective: &EffectiveConfig,
        args: &Value,
    ) -> Result<ToolCallResult, String> {
        let approvals = ApprovalStore::new(self.opts.runtime_dir.join("approvals"))
            .with_config_dir(self.opts.config_dir.clone());
        match action {
            "list_services" => {
                let sockets =
                    collect_service_sockets(&self.opts.config_dir, &self.opts.runtime_dir, &[]);
                let discovery = discover_system(&self.opts.config_dir, &self.opts.runtime_dir, &[]);
                let owod_probe = resolve_owod_socket_path(&self.opts.runtime_dir)
                    .ok()
                    .and_then(|sock| {
                        match owod_probe_status(&OwodClientConfig::for_socket(sock)) {
                            OwodOutcome::Ok(probe) => Some(probe),
                            OwodOutcome::Fallback(_) | OwodOutcome::FailClosed(_) => None,
                        }
                    });
                let fleet = build_fleet_protocol_report(owod_probe.as_ref(), &discovery);
                let proto_by_svc: BTreeMap<String, _> = fleet
                    .components
                    .into_iter()
                    .map(|c| (c.service_id.clone(), c))
                    .collect();

                let services: Vec<Value> = allowed_policy_services()
                    .into_iter()
                    .map(|svc| {
                        let eff_tier = effective
                            .mcp_policy
                            .effective_tier(&svc, self.opts.profile.as_deref());
                        let socket = sockets.get(&svc).map(|(p, src)| {
                            json!({
                                "path": p,
                                "source": src,
                                "exists": p.exists(),
                            })
                        });
                        let (protocol_version, protocol_compat, protocol_status, upgrade_hint) =
                            if let Some(comp) = proto_by_svc.get(&svc) {
                                (
                                    comp.protocol_version.clone(),
                                    comp.protocol_compat.as_str().to_owned(),
                                    comp.protocol_status.clone(),
                                    comp.upgrade_hint.clone(),
                                )
                            } else if matches!(svc.as_str(), "control" | "config" | "harness") {
                                (
                                    Some(PROTOCOL_VERSION_STR.to_owned()),
                                    ProtocolCompat::Current.as_str().to_owned(),
                                    "in-date".to_owned(),
                                    None,
                                )
                            } else {
                                (
                                    None,
                                    ProtocolCompat::Unknown.as_str().to_owned(),
                                    protocol_status_label(
                                        ProtocolCompat::Unknown,
                                        Some(ProtocolTransport::Offline),
                                    )
                                    .to_owned(),
                                    None,
                                )
                            };
                        json!({
                            "service": svc,
                            "tier": eff_tier.as_str(),
                            "socket": socket,
                            "protocol_version": protocol_version,
                            "protocol_compat": protocol_compat,
                            "protocol_status": protocol_status,
                            "upgrade_hint": upgrade_hint,
                        })
                    })
                    .collect();
                ok_val(&json!({
                    "owo_ctl_protocol_version": fleet.protocol_version,
                    "owo_ctl_min_protocol_version": fleet.min_protocol_version,
                    "services": services
                }))
            }
            "get_status" => {
                let report = build_status_report(
                    &self.opts.config_dir,
                    &self.opts.runtime_dir,
                    &default_app_search_dirs(),
                )?;
                ok_json(&report)
            }
            "state_get" | "state_list" => {
                let service_id = opt_valid_service_id(args, "service_id")?;
                if action == "state_get" && service_id.is_none() {
                    return Err(
                        "argument 'service_id' is required for owo_control_state_get".to_string(),
                    );
                }
                let key = if action == "state_get" {
                    match args.get("key") {
                        None | Some(Value::Null) => None,
                        Some(Value::String(k)) => {
                            let trimmed = k.trim();
                            if !is_valid_state_key(trimmed) {
                                return Err(format!("invalid state key '{trimmed}'"));
                            }
                            Some(trimmed.to_string())
                        }
                        Some(_) => return Err("argument 'key' must be a string".to_string()),
                    }
                } else {
                    None
                };

                let (owod_running, entries) =
                    self.fetch_filtered_state_entries(effective, service_id, key)?;
                ok_val(&json!({ "owod_running": owod_running, "entries": entries }))
            }
            "state_query" => {
                let sql = req_str(args, "sql")?;
                let (owod_running, entries) =
                    self.fetch_filtered_state_entries(effective, None, None)?;
                let res = query_state_entries_in_memory(&entries, sql)?;
                ok_val(&json!({
                    "owod_running": owod_running,
                    "columns": res.columns,
                    "rows": res.rows,
                }))
            }
            "read_spec" => match args.get("doc") {
                None | Some(Value::Null) => {
                    let docs: Vec<Value> = EMBEDDED_SPEC_DOCS
                        .iter()
                        .map(|(key, title, _, bytes)| {
                            json!({ "doc": key, "title": title, "bytes": bytes })
                        })
                        .collect();
                    ok_val(&json!({
                        "spec_version": EMBEDDED_SPEC_VERSION.trim(),
                        "docs": docs,
                    }))
                }
                Some(Value::String(key)) => {
                    let Some((_, title, offset, bytes)) =
                        EMBEDDED_SPEC_DOCS.iter().find(|(k, _, _, _)| k == key)
                    else {
                        return Err(format!(
                            "unknown spec doc '{key}'; omit 'doc' to list available spec docs"
                        ));
                    };
                    let content = read_embedded_spec_doc(*offset, *bytes)?;
                    ok_val(&json!({
                        "doc": key,
                        "title": title,
                        "bytes": content.len(),
                        "content": content,
                    }))
                }
                Some(_) => Err("argument 'doc' must be a string or null".to_string()),
            },
            "get_config" => {
                let val = match args.get("key").and_then(Value::as_str) {
                    Some(key) => get_effective_key(effective, key).map_err(|e| e.to_string())?,
                    None => serde_json::to_value(effective).map_err(|e| e.to_string())?,
                };
                ok_val(&val)
            }
            "list_themes" => api_reply_to_tool_result(self.ui_state().handle_theme_get()),
            "set_theme" => {
                let raw = req_str(args, "preset")?;
                let preset = normalize_theme_preset(raw)
                    .ok_or_else(|| format!("unknown theme preset '{raw}'"))?;
                if self.should_stage_mutation("control", "set_theme", tier, effective, false)? {
                    let card = approvals.stage(ApprovalKind::ConfigSet {
                        file: "owo".into(),
                        key: "theme.preset".into(),
                        value: preset.into(),
                    })?;
                    staged_approval_reply(&card)
                } else {
                    self.ui_state()
                        .apply_theme_preset_as(preset, "owo-mcp", "origin:mcp")
                        .map_err(|r| api_reply_err_msg(&r))?;
                    self.reload_lkg("set_theme");
                    ok_json(&json!({ "status": "applied", "preset": preset }))
                }
            }
            "open_ui" => {
                let raw_surface = args
                    .get("surface")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_SURFACE);
                let subpath = match args.get("path") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(p)) => Some(validate_subpath(p)?),
                    Some(_) => return Err("argument 'path' must be a string or null".to_string()),
                };
                let manifests = crate::discovery::discover_validated_manifests(
                    &crate::discovery::default_app_search_dirs(),
                    crate::ui_api::require_signed_components_in(&self.opts.config_dir),
                );
                let dynamic_surfaces = crate::ui_api::dynamic_surfaces_from_manifests(&manifests);
                if !is_allowed_surface(raw_surface, &dynamic_surfaces) {
                    return Err(unknown_surface_error(raw_surface, &dynamic_surfaces));
                }
                let dry_run = args
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || matches!(tier, PolicyTier::ReadOnly);
                let opened_in_mux = if dry_run {
                    false
                } else {
                    try_open_in_mux_path(raw_surface, subpath, &self.opts.runtime_dir)
                };
                let ui_command = match subpath {
                    Some(p) => format!("owo ui {raw_surface}/{p}"),
                    None => format!("owo ui {raw_surface}"),
                };
                ok_json(&json!({
                    "surface": raw_surface,
                    "path": subpath,
                    "opened_in_mux": opened_in_mux,
                    "transport": if opened_in_mux { "owo-ui-af-unix" } else { "standalone-cli" },
                    "ui_command": ui_command,
                }))
            }
            "open_suite" => {
                let raw_suite = req_str(args, "suite")?.trim().to_ascii_lowercase();
                let Some(suite_def) = effective.resolve_suite(&raw_suite) else {
                    let known: Vec<String> = owo_config::effective_suites(&effective.owo.suites)
                        .into_keys()
                        .collect();
                    return Err(format!(
                        "unknown suite '{raw_suite}' (expected one of: {})",
                        known.join(", ")
                    ));
                };
                let workspace_override = match args.get("workspace") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(ws)) => {
                        Some(owo_config::validate_suite_workspace(ws).map_err(|e| e.to_string())?)
                    }
                    Some(_) => {
                        return Err("argument 'workspace' must be a string or null".to_string());
                    }
                };
                let effective_ws = workspace_override
                    .as_deref()
                    .or(suite_def.workspace.as_deref());
                let dry_run = args
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || matches!(tier, PolicyTier::ReadOnly);
                let mux_result = if dry_run {
                    None
                } else {
                    crate::open::try_open_suite_in_mux(
                        &raw_suite,
                        effective_ws,
                        suite_def.folder_name.as_deref(),
                        &self.opts.runtime_dir,
                        "owo-mcp",
                        "origin:mcp",
                    )?
                };
                let cli_command = match effective_ws {
                    Some(ws) => format!("owo open {raw_suite} --workspace {ws}"),
                    None => format!("owo open {raw_suite}"),
                };
                let opened_in_mux = mux_result.is_some();
                ok_json(&json!({
                    "suite": raw_suite,
                    "workspace": effective_ws,
                    "folder_name": suite_def.folder_name,
                    "sessions": suite_def.sessions,
                    "opened_in_mux": opened_in_mux,
                    "transport": if opened_in_mux { "owod-command-invoke" } else { "standalone-cli" },
                    "cli_command": cli_command,
                    "result": mux_result.map(|r| r.output),
                }))
            }
            "close_windows" => {
                let surface = opt_str(args, "surface");
                let all = args.get("all").and_then(Value::as_bool);
                match (surface, all) {
                    (Some(s), None | Some(false)) if is_valid_surface_id(s) => {}
                    (None, Some(true)) => {}
                    _ => {
                        return Err(
                            "close_windows requires either valid 'surface' or 'all: true'".into(),
                        );
                    }
                }
                if self.should_stage_mutation("control", action, tier, effective, false)? {
                    let card = approvals.stage(ApprovalKind::ServiceCall {
                        service: "mux".into(),
                        tool: action.into(),
                        arguments: args.clone(),
                        args_summary: summarize_service_args(args),
                    })?;
                    return staged_approval_reply(&card);
                }
                let mut map = Map::new();
                if let Some(s) = surface {
                    map.insert("surface".into(), Value::String(s.into()));
                }
                if let Some(a) = all {
                    map.insert("all".into(), Value::Bool(a));
                }
                self.call_owod_lifecycle(
                    "ui.close",
                    map,
                    json!({ "owod_running": false, "closed_count": 0 }),
                )
            }
            "stop_service" | "restart_service" => {
                let service_id = req_str(args, "service_id")?;
                if !is_valid_service_id(service_id) {
                    return Err(format!("invalid service_id '{service_id}'"));
                }
                let timeout_ms = args.get("timeout_ms").and_then(Value::as_u64);
                if let Some(t) = timeout_ms
                    && !(500..=60_000).contains(&t)
                {
                    return Err(format!("timeout_ms {t} outside 500..=60000"));
                }
                let svc_tier = effective
                    .mcp_policy
                    .effective_tier(service_id, self.opts.profile.as_deref());
                if matches!(svc_tier, PolicyTier::Off | PolicyTier::ReadOnly) {
                    return Err(format!(
                        "mcp-policy.toml denies {action} for service '{service_id}' (tier: {})",
                        svc_tier.as_str()
                    ));
                }
                if self.should_stage_mutation("control", action, tier, effective, false)?
                    || svc_tier == PolicyTier::PromptUser
                {
                    let card = approvals.stage(ApprovalKind::ServiceCall {
                        service: service_id.into(),
                        tool: action.into(),
                        arguments: args.clone(),
                        args_summary: summarize_service_args(args),
                    })?;
                    return staged_approval_reply(&card);
                }
                let mut map = Map::new();
                map.insert("service_id".into(), Value::String(service_id.into()));
                if let Some(t) = timeout_ms {
                    map.insert("timeout_ms".into(), Value::from(t));
                }
                if let Some(f) = args.get("force").and_then(Value::as_bool) {
                    map.insert("force".into(), Value::Bool(f));
                }
                let method = if action == "stop_service" {
                    "component.stop"
                } else {
                    "component.restart"
                };
                self.call_owod_lifecycle(
                    method,
                    map,
                    json!({ "owod_running": false, "service_id": service_id, "state": "unknown" }),
                )
            }
            "install_component" => {
                let component = req_str(args, "component")?;
                self.exec_or_stage_mutation(
                    "control",
                    "install_component",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::InstallComponent {
                        component: component.to_string(),
                        from_file: opt_str(args, "from_file").map(String::from),
                        url: opt_str(args, "url").map(String::from),
                        sha256: opt_str(args, "sha256").map(String::from),
                        sha256sums: opt_str(args, "sha256sums").map(String::from),
                        verify_codesign: opt_bool(args, "verify_codesign"),
                        slsa_bundle: opt_str(args, "slsa_bundle").map(String::from),
                    },
                    false,
                )
            }
            "setup_status" => {
                let suite = match args.get("suite").and_then(Value::as_str) {
                    Some(raw) => {
                        let found = lookup_persona_suite(raw).ok_or_else(|| {
                            format!(
                                "unknown Persona Suite '{raw}' (expected one of: dev, maker, hardware)"
                            )
                        })?;
                        Some(found.id)
                    }
                    None => None,
                };
                let paths = InstallPaths::from_defaults(
                    self.opts.config_dir.clone(),
                    self.opts.runtime_dir.clone(),
                )?;
                let report = build_setup_status(
                    &self.opts.config_dir,
                    &self.opts.runtime_dir,
                    &default_app_search_dirs(),
                    &paths,
                    suite,
                );
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "check_updates" => {
                let component = opt_str(args, "component").map(String::from);
                let online = opt_bool(args, "online");
                let all = args
                    .get("all")
                    .and_then(Value::as_bool)
                    .unwrap_or(component.is_none());
                let channel = opt_str(args, "channel").map(String::from);
                if let Some(ref ch) = channel
                    && !matches!(ch.as_str(), "release" | "homebrew" | "dev")
                {
                    return Err(format!(
                        "invalid channel '{ch}' (expected: release, homebrew, dev)"
                    ));
                }
                let paths = InstallPaths::from_defaults(
                    self.opts.config_dir.clone(),
                    self.opts.runtime_dir.clone(),
                )?;
                let opts = UpdateOptions {
                    component,
                    all,
                    check_only: true,
                    dry_run: !online,
                    channel,
                    force: opt_bool(args, "force"),
                    sha256sums: opt_str(args, "sha256sums").map(PathBuf::from),
                    ..UpdateOptions::default()
                };
                let report = run_update(
                    &opts,
                    &self.opts.config_dir,
                    &self.opts.runtime_dir,
                    &default_app_search_dirs(),
                    &paths,
                    &RealSystemOps,
                )?;
                ok_json(&report)
            }
            "apply_update" => {
                let all = opt_bool(args, "all");
                let component = match opt_str(args, "component") {
                    Some(c) => c.to_string(),
                    None if all => String::new(),
                    None => {
                        return Err(
                            "missing required string argument 'component' (or set all=true)"
                                .to_string(),
                        );
                    }
                };
                self.exec_or_stage_mutation(
                    "control",
                    "apply_update",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::ApplyUpdate {
                        component,
                        version: opt_str(args, "version").map(String::from),
                        from_file: opt_str(args, "from_file").map(String::from),
                        url: opt_str(args, "url").map(String::from),
                        sha256: opt_str(args, "sha256").map(String::from),
                        sha256sums: opt_str(args, "sha256sums").map(String::from),
                        channel: opt_str(args, "channel").map(String::from),
                        all,
                        force: opt_bool(args, "force"),
                    },
                    false,
                )
            }
            "update_status" => {
                let mut map = Map::new();
                if let Some(svc) = opt_valid_service_id(args, "service_id")? {
                    map.insert("service_id".into(), Value::String(svc));
                }
                match connect_owod_client(
                    &self.opts.runtime_dir,
                    "owo-mcp",
                    "origin:mcp",
                    SOCKET_PROBE_TIMEOUT,
                )
                .and_then(|mut c| c.call("update.status", map))
                {
                    Ok(res) => {
                        ok_val(&json!({ "owod_running": true, "status": Value::Object(res) }))
                    }
                    Err(err) if is_fallback_eligible(&err) => {
                        ok_val(&json!({ "owod_running": false, "components": [] }))
                    }
                    Err(err) => Err(format!("owod update.status failed: {err}")),
                }
            }
            "update_prepare" => {
                let mut map = Map::new();
                map.insert(
                    "target_version".into(),
                    Value::String(
                        opt_str(args, "target_version")
                            .unwrap_or(env!("CARGO_PKG_VERSION"))
                            .to_string(),
                    ),
                );
                if let Some(force) = args.get("force").and_then(Value::as_bool) {
                    map.insert("force".into(), Value::Bool(force));
                }
                match connect_owod_client(
                    &self.opts.runtime_dir,
                    "owo-mcp",
                    "origin:mcp",
                    SOCKET_PROBE_TIMEOUT,
                )
                .and_then(|mut c| c.call("update.prepare", map))
                {
                    Ok(res) => {
                        ok_val(&json!({ "owod_running": true, "prepare": Value::Object(res) }))
                    }
                    Err(err) if is_fallback_eligible(&err) => ok_val(&json!({
                        "owod_running": false,
                        "ready": false,
                        "busy_reason": "owod_offline",
                    })),
                    Err(err) => Err(format!("owod update.prepare failed: {err}")),
                }
            }
            "uninstall_component" => {
                let component = req_str(args, "component")?;
                self.exec_or_stage_mutation(
                    "control",
                    "uninstall_component",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::UninstallComponent {
                        component: component.to_string(),
                        purge_data: opt_bool(args, "purge_data"),
                    },
                    false,
                )
            }
            "update_mcp_policy" => {
                let service = req_str(args, "service")?;
                let mode = req_str(args, "mode")?;
                let res = self.exec_or_stage_mutation(
                    "control",
                    "update_mcp_policy",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::UpdateMcpPolicy {
                        service: service.to_string(),
                        mode: mode.to_string(),
                    },
                    effective.mcp_policy.immutable_via_mcp,
                )?;
                self.reload_lkg("control_mutation");
                Ok(res)
            }
            "list_approvals" => {
                let filter = opt_str(args, "status");
                let status_filter = match filter {
                    None => None,
                    Some("pending") => Some(ApprovalStatus::Pending),
                    Some("approved") => Some(ApprovalStatus::Approved),
                    Some("denied") => Some(ApprovalStatus::Denied),
                    Some("expired") => Some(ApprovalStatus::Expired),
                    Some(other) => {
                        return Err(format!(
                            "invalid approval status '{other}' (expected: pending, approved, denied, expired)"
                        ));
                    }
                };
                let mut cards = approvals.list()?;
                if let Some(sf) = status_filter {
                    cards.retain(|c| c.status == sf);
                }
                ok_json(&json!({
                    "approvals": cards,
                    "can_agent_self_approve": false,
                    "ui_command": "owo ui approve",
                }))
            }
            "confirm_approval" => {
                // Fail-closed: agents can inspect approval status via MCP but NEVER self-approve!
                let id = req_str(args, "id")?;
                let card = approvals.get(id)?;
                ok_json(&json!({
                    "id": card.id,
                    "status": card.status,
                    "can_agent_self_approve": false,
                    "ui_command": "owo ui approve",
                    "result_message": card.result_message,
                    "card": card,
                }))
            }
            "daemon_status" => {
                let paths = self.daemon_paths()?;
                let ctl_cfg = self.owod_client_cfg()?;
                let report = daemon_status(&paths, &ctl_cfg)?;
                ok_json(&report)
            }
            "daemon_action" => {
                let act = req_str(args, "action")?;
                self.exec_or_stage_mutation(
                    "control",
                    "daemon_action",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::DaemonAction {
                        action: act.to_string(),
                    },
                    false,
                )
            }
            "doctor" => {
                let paths = self.daemon_paths()?;
                let ctl_cfg = self.owod_client_cfg()?;
                let report = run_system_doctor_with_owod(
                    &self.opts.config_dir,
                    &self.opts.runtime_dir,
                    &default_app_search_dirs(),
                    &paths,
                    &ctl_cfg,
                    &default_libexec_search_dirs(),
                );
                ok_json(&report)
            }
            "mcp_doctor" => {
                let report = run_mcp_doctor(&self.opts.config_dir, &self.opts.runtime_dir);
                ok_json(&report)
            }
            "health" => {
                let service_id = opt_valid_service_id(args, "service_id")?;
                let probe_live = opt_bool(args, "probe_live");
                let cfg = self.owod_client_cfg()?;
                let params = HealthGetParams {
                    service_id: service_id.clone(),
                    probe_live,
                };
                let result = match owod_health_get(&cfg, &params) {
                    OwodOutcome::Ok(r) => r,
                    OwodOutcome::Fallback(_) => fallback_health(
                        &self.opts.config_dir,
                        &self.opts.runtime_dir,
                        &default_app_search_dirs(),
                        service_id.as_deref(),
                    ),
                    OwodOutcome::FailClosed(e) => return Err(format_ctl_error(&e)),
                };
                ok_json(&result)
            }
            "abilities" => {
                let service_id = opt_valid_service_id(args, "service_id")?;
                let include_offline = opt_bool(args, "offline");
                let cfg = self.owod_client_cfg()?;
                let params = AbilitiesGetParams {
                    service_id: service_id.clone(),
                    include_offline,
                };
                let result = match owod_abilities_get(&cfg, &params) {
                    OwodOutcome::Ok(r) => r,
                    OwodOutcome::Fallback(_) => fallback_abilities(
                        &self.opts.config_dir,
                        &self.opts.runtime_dir,
                        &default_app_search_dirs(),
                        service_id.as_deref(),
                        include_offline,
                    ),
                    OwodOutcome::FailClosed(e) => return Err(format_ctl_error(&e)),
                };
                ok_json(&abilities_result_to_value(&result))
            }
            "list_workspaces" => {
                api_reply_to_tool_result(self.ui_state().handle_mux_workspaces_list())
            }
            "save_workspace" => {
                let slug = validate_workspace_slug(req_str(args, "slug")?.trim())?.to_string();
                let label = opt_str(args, "label")
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(l) = label
                    && l.chars().count() > MAX_WORKSPACE_LABEL_CHARS
                {
                    return Err(format!(
                        "workspace preset label exceeds {MAX_WORKSPACE_LABEL_CHARS} characters"
                    ));
                }
                let body_val = match label {
                    Some(l) => json!({ "slug": slug, "label": l }),
                    None => json!({ "slug": slug }),
                };
                if self.should_stage_mutation(
                    "control",
                    "save_workspace",
                    tier,
                    effective,
                    false,
                )? {
                    let card = approvals.stage(ApprovalKind::ServiceCall {
                        service: "mux".into(),
                        tool: "save_preset".into(),
                        args_summary: summarize_service_args(&body_val),
                        arguments: body_val,
                    })?;
                    staged_approval_reply(&card)
                } else {
                    let bytes = serde_json::to_vec(&body_val).map_err(|e| e.to_string())?;
                    api_reply_to_tool_result(self.ui_state().handle_mux_workspaces_save(&bytes))
                }
            }
            "launch_workspace" => {
                let slug = validate_workspace_slug(req_str(args, "slug")?.trim())?.to_string();
                let body_val = json!({ "slug": slug });
                if self.should_stage_mutation(
                    "control",
                    "launch_workspace",
                    tier,
                    effective,
                    false,
                )? {
                    let card = approvals.stage(ApprovalKind::ServiceCall {
                        service: "mux".into(),
                        tool: "launch_preset".into(),
                        args_summary: summarize_service_args(&body_val),
                        arguments: body_val,
                    })?;
                    staged_approval_reply(&card)
                } else {
                    let bytes = serde_json::to_vec(&body_val).map_err(|e| e.to_string())?;
                    api_reply_to_tool_result(self.ui_state().handle_mux_workspaces_launch(&bytes))
                }
            }
            "delete_workspace" => {
                let slug = validate_workspace_slug(req_str(args, "slug")?.trim())?.to_string();
                self.exec_or_stage_mutation(
                    "control",
                    "delete_workspace",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::DeleteWorkspace { slug },
                    false,
                )
            }
            "shell_nav" => api_reply_to_tool_result(self.ui_state().handle_shell_nav()),
            "console_stream" => api_reply_to_tool_result(self.ui_state().handle_console_stream()),
            "list_mux_apps" => {
                let apps = effective
                    .mux()
                    .map(|m| m.apps().clone())
                    .unwrap_or_default();
                ok_json(&json!({ "apps": apps }))
            }
            "set_mux_app" => {
                let parsed: SetMuxAppArgs = serde_json::from_value(args.clone())
                    .map_err(|e| format!("invalid set_mux_app arguments: {e}"))?;
                let preset = MuxAppPreset {
                    title: parsed.title,
                    command: parsed.command,
                    args: parsed.args,
                    bundle_id: parsed.bundle_id,
                    app_name: parsed.app_name,
                    folder: parsed.folder,
                    dock: parsed.dock,
                };
                let res = self.exec_or_stage_mutation(
                    "control",
                    "set_mux_app",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::SetMuxApp {
                        id: parsed.id,
                        preset,
                    },
                    false,
                )?;
                self.reload_lkg("control_mutation");
                Ok(res)
            }
            "remove_mux_app" => {
                let parsed: RemoveMuxAppArgs = serde_json::from_value(args.clone())
                    .map_err(|e| format!("invalid remove_mux_app arguments: {e}"))?;
                let res = self.exec_or_stage_mutation(
                    "control",
                    "remove_mux_app",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::RemoveMuxApp { id: parsed.id },
                    false,
                )?;
                self.reload_lkg("control_mutation");
                Ok(res)
            }
            other => Err(format!("unknown control action '{other}'")),
        }
    }

    pub(super) fn ui_state(&self) -> UiAppState {
        UiAppState::new(
            self.opts.config_dir.clone(),
            self.opts.runtime_dir.clone(),
            default_app_search_dirs(),
        )
    }

    pub(super) fn daemon_paths(&self) -> Result<DaemonPaths, String> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.opts.runtime_dir.clone());
        DaemonPaths::resolve_with(None, Some(&self.opts.runtime_dir), &home, None)
    }

    pub(super) fn owod_client_cfg(&self) -> Result<OwodClientConfig, String> {
        let sock = resolve_owod_socket_path(&self.opts.runtime_dir).map_err(|e| e.to_string())?;
        Ok(OwodClientConfig::for_socket(sock))
    }

    pub(super) fn fetch_filtered_state_entries(
        &self,
        effective: &EffectiveConfig,
        service_id: Option<String>,
        key: Option<String>,
    ) -> Result<(bool, Vec<StateEntry>), String> {
        let params = StateGetParams { service_id, key };
        let owod_res = connect_owod_client(
            &self.opts.runtime_dir,
            "owo-mcp",
            "origin:mcp",
            SOCKET_PROBE_TIMEOUT,
        )
        .and_then(|mut client| {
            owod_call_typed::<_, StateGetResult>(&mut client, "state.get", &params)
        });
        let (owod_running, raw_entries) = match owod_res {
            Ok(res) => (true, res.entries),
            Err(err) if is_fallback_eligible(&err) => (false, Vec::new()),
            Err(err) => return Err(format!("owod state.get failed: {err}")),
        };
        let mut entries = Vec::with_capacity(raw_entries.len());
        for mut entry in raw_entries {
            if effective
                .mcp_policy
                .effective_tier(&entry.service_id, self.opts.profile.as_deref())
                == PolicyTier::Off
            {
                continue;
            }
            let payload_val = Value::Object(entry.payload.clone());
            if scan_json_for_secrets("state.get", &payload_val).is_err() {
                let mut redacted = Map::new();
                redacted.insert("redacted".into(), Value::Bool(true));
                redacted.insert(
                    "reason".into(),
                    Value::String("RULE-036 secret redacted".into()),
                );
                entry.payload = redacted;
            }
            entries.push(entry);
        }
        Ok((owod_running, entries))
    }

    pub(super) fn should_stage_mutation(
        &self,
        service: &str,
        action: &str,
        tier: PolicyTier,
        effective: &EffectiveConfig,
        force_stage: bool,
    ) -> Result<bool, String> {
        if !matches!(tier, PolicyTier::PromptUser | PolicyTier::Allow) {
            return Err(format!(
                "POLICY_DENIED: '{service}.{action}' is not permitted at tier '{}'",
                tier.as_str()
            ));
        }
        let action_override = effective.mcp_policy.effective_action_override(
            service,
            action,
            self.opts.profile.as_deref(),
        );
        match action_override {
            Some(ActionDecision::Deny) => Err(format!(
                "POLICY_DENIED: '{service}.{action}' is denied by mcp-policy.toml"
            )),
            Some(ActionDecision::PromptUser) => Ok(true),
            Some(ActionDecision::Allow) => Ok(force_stage),
            None => Ok(force_stage
                || matches!(tier, PolicyTier::PromptUser)
                || effective
                    .mcp_policy
                    .requires_opt_in_approval(service, true, false)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn exec_or_stage_mutation(
        &self,
        service: &str,
        action: &str,
        tier: PolicyTier,
        effective: &EffectiveConfig,
        approvals: &ApprovalStore,
        kind: ApprovalKind,
        force_stage: bool,
    ) -> Result<ToolCallResult, String> {
        if self.should_stage_mutation(service, action, tier, effective, force_stage)? {
            let card = approvals.stage(kind)?;
            staged_approval_reply(&card)
        } else {
            let message = execute_direct_action(kind, &self.opts.config_dir)?;
            ok_json(&json!({
                "ok": true,
                "status": "applied",
                "action": action,
                "message": message,
            }))
        }
    }

    fn call_owod_lifecycle(
        &self,
        method: &str,
        params: Map<String, Value>,
        offline_fallback: Value,
    ) -> Result<ToolCallResult, String> {
        match connect_owod_client(
            &self.opts.runtime_dir,
            "owo-mcp",
            "origin:mcp",
            SOCKET_PROBE_TIMEOUT,
        )
        .and_then(|mut c| c.call(method, params))
        {
            Ok(mut res) => {
                res.insert("owod_running".into(), Value::Bool(true));
                ok_val(&Value::Object(res))
            }
            Err(err) if is_fallback_eligible(&err) => ok_val(&offline_fallback),
            Err(err) => Err(format!("owod {method} failed: {err}")),
        }
    }
}
