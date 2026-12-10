use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_config::{
    ActionDecision, ConfigFile, ConfigStore, ConfigWatcher, EffectiveConfig, ExportFormat,
    HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME, LkgConfigStore, MuxAppPreset, PolicyTier,
    build_env_map, discover_config_files_in_dir, ensure_secure_dir, expand_config_path,
    format_env_exports, get_effective_key, get_file_key, read_helper_actions, read_helper_hotkeys,
    resolve_owo_home_env, scan_json_for_secrets, validate_no_traversal, verify_dir_permissions,
};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, CommandInvokeParams, CommandInvokeResult, CtlError,
    Envelope, ErrorCode, EventSubscribeParams, HealthGetParams, MIN_PROTOCOL_VERSION,
    PROTOCOL_VERSION, PROTOCOL_VERSION_STR, PollInterest, ProtocolCompat, ProtocolTransport,
    RiskTier, StateEntry, StateGetParams, StateGetResult, UpdatePrepareParams, UpdatePrepareResult,
    UpdateStatusParams, UpdateStatusResult, classify_compat, is_valid_service_id,
    is_valid_state_key, wait_ready,
};
use owo_ipc::{RpcClient, ToolCallResult, ToolContent, read_frame_bytes, write_frame};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::config_cmd::split_optional_file_prefix;
use crate::ctl_client::{
    OwodClientConfig, OwodOutcome, abilities_result_to_value, build_fleet_protocol_report,
    connect_owod_client, fallback_abilities, fallback_health, format_ctl_error,
    is_fallback_eligible, owod_abilities_get, owod_call_typed, owod_health_get, owod_probe_status,
    protocol_status_label, protocol_upgrade_hint, resolve_owod_socket_path,
};
use crate::daemon::{DaemonPaths, daemon_status, default_libexec_search_dirs};
use crate::discovery::{
    SOCKET_PROBE_TIMEOUT, collect_service_sockets, default_app_search_dirs, discover_system,
    ensure_manifest_schemas_registered, is_allowed_safety_kill_switch, is_hard_denied_with_safety,
    normalize_wire_tool_name,
};
use crate::doctor::run_system_doctor_with_owod;
use crate::install::{InstallPaths, RealSystemOps, known_component_specs};
use crate::mcp_doctor::run_doctor as run_mcp_doctor;
use crate::setup::{UpdateOptions, build_setup_status, lookup_persona_suite, run_update};
use crate::state_cmd::query_state_entries_in_memory;
use crate::status::build_status_report;
use crate::ui_api::{ApiReply, MAX_WORKSPACE_LABEL_CHARS, UiAppState, validate_workspace_slug};
use crate::ui_approvals::{
    ALLOWED_POLICY_MODES, ApprovalCard, ApprovalKind, ApprovalStatus, ApprovalStore,
    allowed_policy_services, execute_direct_action, summarize_service_args,
};
use crate::ui_assets::{CANONICAL_THEME_PRESETS, normalize_theme_preset};
use crate::ui_guard::{
    BUNDLED_PRODUCT_SURFACES, CORE_SURFACES, DEFAULT_SURFACE, is_allowed_surface,
    is_valid_surface_name, unknown_surface_error, validate_subpath,
};
use crate::ui_http::try_open_in_mux_path;

const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_HARNESS_DOC_BYTES: usize = 64 * 1024;
const EXTERNAL_CALL_TIMEOUT: Duration = Duration::from_secs(5);
const EMBEDDED_SPEC_VERSION: &str = include_str!("../../../.owo-spec/SPEC_VERSION");

include!(concat!(env!("OUT_DIR"), "/embedded_spec_docs.rs"));

fn decompress_spec_doc(compressed: &[u8], expected_len: usize) -> Result<String, String> {
    let out = crate::ui_assets::decompress_zlib(compressed, expected_len)?;
    String::from_utf8(out).map_err(|e| format!("embedded spec doc utf-8 error: {e}"))
}

/// Options configuring an `owo mcp` gateway instance.
#[derive(Debug, Clone)]
pub struct McpOptions {
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub services_filter: Vec<String>,
    pub profile: Option<String>,
    pub watch_kqueue: bool,
}

#[derive(Debug, Clone, Serialize)]
struct McpToolDescriptor {
    name: String,
    description: String,
    #[serde(rename = "inputSchema")]
    input_schema: Value,
}

#[derive(Debug, Clone)]
enum ToolBackend {
    BuiltinControl {
        action: &'static str,
        tier: PolicyTier,
    },
    BuiltinConfig {
        action: &'static str,
        tier: PolicyTier,
    },
    BuiltinHarness(&'static str),
    OwodCommand {
        command: String,
        action: String,
        max_window_bytes: Option<usize>,
        stage_approval: bool,
        legacy_fallback: Option<(PathBuf, String)>,
    },
    ExternalUnix {
        socket_path: PathBuf,
        remote_action: String,
        action: String,
        max_window_bytes: Option<usize>,
        stage_approval: bool,
    },
}

#[derive(Debug, Clone)]
struct ResolvedTool {
    wire_name: String,
    service: String,
    descriptor: McpToolDescriptor,
    backend: ToolBackend,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetMuxAppArgs {
    id: String,
    title: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    bundle_id: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default = "default_dock_true")]
    dock: bool,
}

const fn default_dock_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveMuxAppArgs {
    id: String,
}

#[derive(Debug, Deserialize)]
struct IncomingJsonRpc {
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Standalone, zero-network MCP JSON-RPC 2.0 gateway.
pub struct McpGateway {
    opts: McpOptions,
    lkg: LkgConfigStore,
    filter_set: HashSet<String>,
}

impl McpGateway {
    /// Creates a new gateway backed by an `LkgConfigStore`.
    #[must_use]
    pub fn new(opts: McpOptions) -> Self {
        ensure_manifest_schemas_registered(&opts.config_dir);
        let lkg = LkgConfigStore::new(&opts.config_dir, None);
        let filter_set = opts.services_filter.iter().cloned().collect();
        Self {
            opts,
            lkg,
            filter_set,
        }
    }

    /// Returns a handle to the live `LkgConfigStore`.
    #[must_use]
    pub fn lkg(&self) -> LkgConfigStore {
        self.lkg.clone()
    }

    /// Runs the JSON-RPC 2.0 NDJSON loop over `reader` and `writer`, optionally starting the
    /// `kqueue` watcher on `QOS_CLASS_UTILITY` to emit `notifications/tools/list_changed`.
    pub fn serve<R, W>(&self, mut reader: R, writer: W) -> Result<(), String>
    where
        R: BufRead,
        W: Write + Send + 'static,
    {
        let shared_writer = Arc::new(Mutex::new(writer));

        let _watcher = if self.opts.watch_kqueue && self.opts.config_dir.exists() {
            let writer_cb = Arc::clone(&shared_writer);
            ConfigWatcher::start(self.lkg.clone(), move || {
                let note = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                });
                if let Ok(mut guard) = writer_cb.lock() {
                    let _ = write_frame(&mut *guard, &note);
                }
            })
            .ok()
        } else {
            None
        };

        let stop_owod_events = Arc::new(AtomicBool::new(false));
        let mut owod_event_thread: Option<thread::JoinHandle<()>> = None;

        loop {
            let raw = match read_frame_bytes(&mut reader) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => break,
                Err(err) => {
                    let resp = jsonrpc_error(Value::Null, -32700, &err.to_string());
                    send_json(&shared_writer, &resp)?;
                    continue;
                }
            };

            if raw.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }

            let req: IncomingJsonRpc = match serde_json::from_slice(&raw) {
                Ok(r) => r,
                Err(err) => {
                    let resp = jsonrpc_error(Value::Null, -32700, &format!("parse error: {err}"));
                    send_json(&shared_writer, &resp)?;
                    continue;
                }
            };

            let is_init = req.method == "initialize";
            if let Some(reply) = self.handle_request(req) {
                send_json(&shared_writer, &reply)?;
            }
            if is_init && owod_event_thread.is_none() {
                owod_event_thread = spawn_owod_event_listener(
                    self.opts.runtime_dir.clone(),
                    Arc::clone(&shared_writer),
                    Arc::clone(&stop_owod_events),
                );
            }
        }

        stop_owod_events.store(true, Ordering::Relaxed);
        if let Some(handle) = owod_event_thread {
            let _ = handle.join();
        }

        Ok(())
    }

    fn handle_request(&self, req: IncomingJsonRpc) -> Option<Value> {
        let Some(id) = req.id else {
            // JSON-RPC notification (e.g. notifications/initialized): no response.
            return None;
        };

        let response = match req.method.as_str() {
            "initialize" => {
                let proto = req
                    .params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": {
                            "tools": {
                                "listChanged": true
                            }
                        },
                        "serverInfo": {
                            "name": "owo-mcp",
                            "version": env!("CARGO_PKG_VERSION"),
                            "owoCtlProtocolVersion": PROTOCOL_VERSION_STR
                        }
                    }
                })
            }
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "tools/list" => {
                let _ = self.lkg.reload();
                let tools: Vec<McpToolDescriptor> = self
                    .resolve_allowed_tools()
                    .into_values()
                    .map(|t| t.descriptor)
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": tools
                    }
                })
            }
            "tools/call" => {
                let _ = self.lkg.reload();
                self.handle_tools_call(id, &req.params)
            }
            other => jsonrpc_error(id, -32601, &format!("method not found: {other}")),
        };

        Some(response)
    }

    fn handle_tools_call(&self, id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "tools/call requires string 'name'");
        };
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let arg_bytes = serde_json::to_vec(&arguments).map(|b| b.len()).unwrap_or(0);

        let effective = self
            .lkg
            .current()
            .unwrap_or_else(|_| Arc::new(EffectiveConfig::default()));
        let allowed = self.resolve_allowed_tools();
        let Some(tool) = allowed.get(name) else {
            if let Some((svc, hint)) = self.find_incompatible_service_for_tool(name) {
                self.write_audit(&effective, name, &svc, "incompatible_protocol", arg_bytes);
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32004,
                        "message": format!("INCOMPATIBLE_PROTOCOL: service '{svc}' is incompatible with owo-ctl {PROTOCOL_VERSION_STR}. {hint}"),
                        "data": {
                            "code": "INCOMPATIBLE_PROTOCOL",
                            "service": svc,
                            "upgrade_hint": hint,
                        }
                    }
                });
            }
            self.write_audit(&effective, name, "unknown", "denied", arg_bytes);
            return jsonrpc_error(
                id,
                -32003,
                &format!("tool '{name}' is not permitted by active mcp-policy.toml"),
            );
        };

        let mut audit_decision = "allow";
        let result = match &tool.backend {
            ToolBackend::BuiltinControl { action, tier } => {
                self.exec_builtin_control(action, *tier, &effective, &arguments)
            }
            ToolBackend::BuiltinConfig { action, tier } => {
                self.exec_builtin_config(action, *tier, &effective, &arguments)
            }
            ToolBackend::BuiltinHarness(action) => self.exec_builtin_harness(action, &arguments),
            ToolBackend::OwodCommand {
                command,
                action,
                max_window_bytes,
                stage_approval,
                legacy_fallback,
            } => {
                let approval_token = params
                    .get("approval_token")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        arguments
                            .as_object()
                            .and_then(|m| m.get("approval_token"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned);
                let mut args_map = arguments.as_object().cloned().unwrap_or_default();
                if approval_token.is_some() {
                    let _ = args_map.remove("approval_token");
                }
                self.exec_owod_command(
                    &tool.service,
                    command,
                    action,
                    args_map,
                    approval_token,
                    *max_window_bytes,
                    *stage_approval,
                    legacy_fallback.as_ref(),
                    &mut audit_decision,
                )
            }
            ToolBackend::ExternalUnix {
                action,
                stage_approval: true,
                ..
            } => {
                audit_decision = "prompt_user";
                let approvals = ApprovalStore::new(self.opts.runtime_dir.join("approvals"))
                    .with_config_dir(self.opts.config_dir.clone());
                approvals
                    .stage(ApprovalKind::ServiceCall {
                        service: tool.service.clone(),
                        tool: action.clone(),
                        args_summary: summarize_service_args(&arguments),
                        arguments: arguments.clone(),
                    })
                    .and_then(|card| staged_approval_reply(&card))
            }
            ToolBackend::ExternalUnix {
                socket_path,
                remote_action,
                max_window_bytes,
                stage_approval: false,
                ..
            } => self.exec_external_unix(socket_path, remote_action, &arguments, *max_window_bytes),
        };

        match result {
            Ok(call_res) => {
                self.write_audit(&effective, name, &tool.service, audit_decision, arg_bytes);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": call_res
                })
            }
            Err(err_msg) => {
                let err_decision = if audit_decision == "allow" {
                    "error"
                } else {
                    audit_decision
                };
                self.write_audit(&effective, name, &tool.service, err_decision, arg_bytes);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": ToolCallResult {
                        content: vec![ToolContent::text(err_msg)],
                        is_error: true,
                    }
                })
            }
        }
    }

    /// Dynamically discovers and filters all currently permitted tools.
    ///
    /// Fail-closed invariants:
    /// - Missing, malformed, symlinked, or insecure-mode `mcp-policy.toml` => zero tools.
    /// - `--service` filter only intersects (narrows), never widens beyond policy.
    /// - `speak` defaults strictly to `off`.
    /// - `config` and `harness` expose strictly read-only tools (zero writes, zero execution).
    /// - Non-overridable hard denials strip forbidden speak/mux/maker actions, while privileged
    ///   hardware actions (`system_factory_wipe`, `espflash`, Vial writes) always stage `prompt-user`
    ///   high-risk Micro-Approval Cards.
    fn resolve_allowed_tools(&self) -> BTreeMap<String, ResolvedTool> {
        let mut tools = BTreeMap::new();
        let Ok(effective) = self.lkg.current() else {
            return tools;
        };
        if !effective.mcp_policy_valid {
            return tools;
        }

        let policy = &effective.mcp_policy;
        let profile = self.opts.profile.as_deref();
        if profile.is_some_and(|p| !policy.has_profile(p)) {
            // Unknown profile fails closed to empty tool set.
            return tools;
        }
        let profile_cfg = profile.and_then(|p| policy.profiles.get(p));

        let service_permitted = |svc: &str| -> PolicyTier {
            if !self.filter_set.is_empty() && !self.filter_set.contains(svc) {
                return PolicyTier::Off;
            }
            policy.effective_tier(svc, profile)
        };

        // 0. Built-in `control` adapter (executes directly under `allow`, stages Micro-Approval Cards under `prompt-user`).
        let control_tier = service_permitted("control");
        if control_tier.is_enabled() {
            for t in builtin_control_tools(control_tier) {
                let action_name = match &t.backend {
                    ToolBackend::BuiltinControl { action, .. } => *action,
                    _ => "",
                };
                if matches!(
                    policy.effective_action_override("control", action_name, profile),
                    Some(ActionDecision::Deny)
                ) {
                    continue;
                }
                if passes_profile_lists(&t.wire_name, profile_cfg) {
                    tools.insert(t.wire_name.clone(), t);
                }
            }
        }

        // 1. Built-in `config` adapter.
        let config_tier = service_permitted("config");
        if config_tier.is_enabled() {
            for t in builtin_config_tools(config_tier) {
                let action_name = match &t.backend {
                    ToolBackend::BuiltinConfig { action, .. } => *action,
                    _ => "",
                };
                if matches!(
                    policy.effective_action_override("config", action_name, profile),
                    Some(ActionDecision::Deny)
                ) {
                    continue;
                }
                if passes_profile_lists(&t.wire_name, profile_cfg) {
                    tools.insert(t.wire_name.clone(), t);
                }
            }
        }

        // 2. Built-in `harness` adapter.
        if service_permitted("harness").is_enabled() {
            for t in builtin_harness_tools() {
                let action_name = match &t.backend {
                    ToolBackend::BuiltinHarness(action) => *action,
                    _ => "",
                };
                if matches!(
                    policy.effective_action_override("harness", action_name, profile),
                    Some(ActionDecision::Deny)
                ) {
                    continue;
                }
                if passes_profile_lists(&t.wire_name, profile_cfg) {
                    tools.insert(t.wire_name.clone(), t);
                }
            }
        }

        // 3. Primary path: query live `owod.sock` (`abilities.get`, `include_offline: false`).
        // Fall back to legacy per-service `control.sock` ONLY on `ENOENT`, `ECONNREFUSED`, or
        // `UNAVAILABLE` (NEVER on security/peer/permission denials).
        let discovered =
            collect_service_sockets(&self.opts.config_dir, &self.opts.runtime_dir, &[]);
        let mux_allow_orch = policy
            .services
            .mux
            .as_ref()
            .is_none_or(|m| m.allow_orchestrate);
        let mut owod_services: HashSet<String> = HashSet::new();

        match query_owod_abilities(&self.opts.runtime_dir) {
            Ok(abilities) => {
                for prod in abilities.products {
                    if !prod.online {
                        continue;
                    }
                    let svc = prod.service_id;
                    if matches!(svc.as_str(), "control" | "config") {
                        continue;
                    }
                    let compat = prod.protocol_compat.unwrap_or_else(|| {
                        classify_compat(
                            prod.protocol_version.as_deref(),
                            PROTOCOL_VERSION,
                            MIN_PROTOCOL_VERSION,
                        )
                    });
                    if compat == ProtocolCompat::Incompatible {
                        owod_services.insert(svc);
                        continue;
                    }
                    let drift_suffix =
                        if protocol_status_label(compat, prod.transport) == "outdated" {
                            protocol_upgrade_hint(&svc, compat, prod.transport)
                                .map(|h| format!(" [owo-ctl outdated: {h}]"))
                        } else {
                            None
                        };
                    let tier = service_permitted(&svc);
                    if !tier.is_enabled() {
                        continue;
                    }
                    let speak_cap = if svc == "speak" {
                        Some(
                            policy
                                .services
                                .speak
                                .as_ref()
                                .map_or(16384, |s| s.max_window_bytes.min(16384)),
                        )
                    } else {
                        None
                    };
                    let legacy_sock = discovered.get(&svc).map(|(p, _)| p.clone());
                    owod_services.insert(svc.clone());

                    for cmd in prod.abilities.commands {
                        let Some((cmd_svc, raw_action)) = cmd.name.split_once('.') else {
                            continue;
                        };
                        if cmd_svc != svc {
                            continue;
                        }
                        let Some((wire_name, action)) = normalize_wire_tool_name(&svc, raw_action)
                        else {
                            continue;
                        };
                        let read_only = cmd.risk_tier == RiskTier::ReadOnly;
                        let destructive =
                            matches!(cmd.risk_tier, RiskTier::Privileged | RiskTier::Physical);
                        let safety_kill_switch = !cmd.requires_approval
                            && is_allowed_safety_kill_switch(&svc, &action, false, destructive);
                        let hard_deny_destructive =
                            matches!(svc.as_str(), "speak" | "maker") && destructive;
                        if is_hard_denied_with_safety(
                            &svc,
                            &action,
                            read_only,
                            hard_deny_destructive,
                            safety_kill_switch,
                            tier,
                            mux_allow_orch,
                        ) {
                            continue;
                        }
                        let action_override =
                            policy.effective_action_override(&svc, &action, profile);
                        if matches!(action_override, Some(ActionDecision::Deny)) {
                            continue;
                        }
                        if !passes_profile_lists(&wire_name, profile_cfg) {
                            continue;
                        }
                        let stage_approval = match action_override {
                            Some(ActionDecision::PromptUser) => true,
                            Some(ActionDecision::Allow) => false,
                            Some(ActionDecision::Deny) => unreachable!(),
                            None => {
                                !safety_kill_switch
                                    && (tier == PolicyTier::PromptUser
                                        || policy.requires_opt_in_approval(
                                            &svc,
                                            !read_only,
                                            matches!(cmd.risk_tier, RiskTier::Physical),
                                        ))
                            }
                        };
                        let legacy_fallback =
                            legacy_sock.as_ref().map(|p| (p.clone(), action.clone()));
                        if svc == "harness" && tools.contains_key(&wire_name) {
                            continue;
                        }
                        tools.insert(
                            wire_name.clone(),
                            ResolvedTool {
                                wire_name: wire_name.clone(),
                                service: svc.clone(),
                                descriptor: McpToolDescriptor {
                                    name: wire_name,
                                    description: match &drift_suffix {
                                        Some(suffix) => format!("{}{suffix}", cmd.description),
                                        None => cmd.description,
                                    },
                                    input_schema: Value::Object(cmd.input_schema),
                                },
                                backend: ToolBackend::OwodCommand {
                                    command: cmd.name,
                                    action,
                                    max_window_bytes: speak_cap,
                                    stage_approval,
                                    legacy_fallback,
                                },
                            },
                        );
                    }
                }
            }
            Err(err) if is_fallback_eligible(&err) => {
                // Pillar 1 standalone fallback: `owod` absent/draining -> probe legacy sockets.
            }
            Err(_) => {
                // Fail-closed: security/peer/permission error on `owod.sock` MUST NOT fall back.
                return tools;
            }
        }

        // 4. Dual-stack fallback for services not registered in `owod` (or when `owod` is absent).
        for (svc, (sock_path, _source)) in discovered {
            // Built-in `control`/`config` cannot be shadowed by external socket descriptors.
            if matches!(svc.as_str(), "control" | "config") || owod_services.contains(&svc) {
                continue;
            }
            let tier = service_permitted(&svc);
            if !tier.is_enabled() {
                continue;
            }
            let Ok(mut client) = RpcClient::connect(&sock_path, SOCKET_PROBE_TIMEOUT) else {
                continue;
            };
            let Ok(desc) = client.describe() else {
                continue;
            };

            let speak_cap = if svc == "speak" {
                Some(
                    policy
                        .services
                        .speak
                        .as_ref()
                        .map_or(16384, |s| s.max_window_bytes.min(16384)),
                )
            } else {
                None
            };

            for raw_tool in desc.tools {
                let Some((wire_name, action)) = normalize_wire_tool_name(&svc, &raw_tool.name)
                else {
                    continue;
                };
                let safety_kill_switch = is_allowed_safety_kill_switch(
                    &svc,
                    &action,
                    raw_tool.safety_kill_switch,
                    raw_tool.destructive,
                );
                if is_hard_denied_with_safety(
                    &svc,
                    &action,
                    raw_tool.read_only,
                    raw_tool.destructive,
                    safety_kill_switch,
                    tier,
                    mux_allow_orch,
                ) {
                    continue;
                }
                let action_override = policy.effective_action_override(&svc, &action, profile);
                if matches!(action_override, Some(ActionDecision::Deny)) {
                    continue;
                }
                if !passes_profile_lists(&wire_name, profile_cfg) {
                    continue;
                }

                let stage_approval = match action_override {
                    Some(ActionDecision::PromptUser) => true,
                    Some(ActionDecision::Allow) => false,
                    Some(ActionDecision::Deny) => unreachable!(),
                    None => {
                        !safety_kill_switch
                            && (tier == PolicyTier::PromptUser
                                || policy.requires_opt_in_approval(
                                    &svc,
                                    !raw_tool.read_only,
                                    raw_tool.destructive,
                                ))
                    }
                };
                if svc == "harness" && tools.contains_key(&wire_name) {
                    continue;
                }
                tools.insert(
                    wire_name.clone(),
                    ResolvedTool {
                        wire_name: wire_name.clone(),
                        service: svc.clone(),
                        descriptor: McpToolDescriptor {
                            name: wire_name,
                            description: raw_tool.description,
                            input_schema: raw_tool.input_schema,
                        },
                        backend: ToolBackend::ExternalUnix {
                            socket_path: sock_path.clone(),
                            remote_action: raw_tool.name,
                            action,
                            max_window_bytes: speak_cap,
                            stage_approval,
                        },
                    },
                );
            }
        }

        tools
    }

    fn find_incompatible_service_for_tool(&self, wire_name: &str) -> Option<(String, String)> {
        if !wire_name.starts_with("owo_") {
            return None;
        }
        let abilities = query_owod_abilities(&self.opts.runtime_dir).ok()?;
        for prod in abilities.products {
            if !prod.online {
                continue;
            }
            let prefix = format!("owo_{}_", prod.service_id);
            if !wire_name.starts_with(&prefix) {
                continue;
            }
            let compat = prod.protocol_compat.unwrap_or_else(|| {
                classify_compat(
                    prod.protocol_version.as_deref(),
                    PROTOCOL_VERSION,
                    MIN_PROTOCOL_VERSION,
                )
            });
            if compat == ProtocolCompat::Incompatible {
                let hint = protocol_upgrade_hint(&prod.service_id, compat, prod.transport)
                    .unwrap_or_else(|| "Run `owo update` to upgrade this service.".into());
                return Some((prod.service_id, hint));
            }
        }
        None
    }

    fn exec_builtin_control(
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
                let text = serde_json::to_string_pretty(&json!({
                    "owo_ctl_protocol_version": fleet.protocol_version,
                    "owo_ctl_min_protocol_version": fleet.min_protocol_version,
                    "services": services
                }))
                .map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "get_status" => {
                let report = build_status_report(
                    &self.opts.config_dir,
                    &self.opts.runtime_dir,
                    &default_app_search_dirs(),
                )?;
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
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
                ok_json(&json!({ "owod_running": owod_running, "entries": entries }))
            }
            "state_query" => {
                let sql = req_str(args, "sql")?;
                let (owod_running, entries) =
                    self.fetch_filtered_state_entries(effective, None, None)?;
                let res = query_state_entries_in_memory(&entries, sql)?;
                ok_json(&json!({
                    "owod_running": owod_running,
                    "columns": res.columns,
                    "rows": res.rows,
                }))
            }
            "read_spec" => match args.get("doc") {
                None | Some(Value::Null) => {
                    let docs: Vec<Value> = EMBEDDED_SPEC_DOCS
                        .iter()
                        .map(|(key, title, bytes, _)| {
                            json!({
                                "doc": key,
                                "title": title,
                                "bytes": bytes,
                            })
                        })
                        .collect();
                    let payload = json!({
                        "spec_version": EMBEDDED_SPEC_VERSION.trim(),
                        "docs": docs,
                    });
                    let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                    Ok(ToolCallResult {
                        content: vec![ToolContent::text(text)],
                        is_error: false,
                    })
                }
                Some(Value::String(key)) => {
                    let Some((_, title, bytes, compressed)) =
                        EMBEDDED_SPEC_DOCS.iter().find(|(k, _, _, _)| k == key)
                    else {
                        return Err(format!(
                            "unknown spec doc '{key}'; omit 'doc' to list available spec docs"
                        ));
                    };
                    let content = decompress_spec_doc(compressed, *bytes)?;
                    let payload = json!({
                        "doc": key,
                        "title": title,
                        "bytes": content.len(),
                        "content": content,
                    });
                    let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                    Ok(ToolCallResult {
                        content: vec![ToolContent::text(text)],
                        is_error: false,
                    })
                }
                Some(_) => Err("argument 'doc' must be a string or null".to_string()),
            },
            "get_config" => {
                let val = match args.get("key").and_then(Value::as_str) {
                    Some(key) => get_effective_key(effective, key).map_err(|e| e.to_string())?,
                    None => serde_json::to_value(effective).map_err(|e| e.to_string())?,
                };
                let text = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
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
                    let _ = self.lkg.reload();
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
                let service_id = opt_valid_service_id(args, "service_id")?;
                let params = UpdateStatusParams { service_id };
                match connect_owod_client(
                    &self.opts.runtime_dir,
                    "owo-mcp",
                    "origin:mcp",
                    SOCKET_PROBE_TIMEOUT,
                )
                .and_then(|mut c| {
                    owod_call_typed::<_, UpdateStatusResult>(&mut c, "update.status", &params)
                }) {
                    Ok(res) => ok_json(&json!({ "owod_running": true, "status": res })),
                    Err(err) if is_fallback_eligible(&err) => {
                        ok_json(&json!({ "owod_running": false, "components": [] }))
                    }
                    Err(err) => Err(format!("owod update.status failed: {err}")),
                }
            }
            "update_prepare" => {
                let target_version = opt_str(args, "target_version")
                    .unwrap_or(env!("CARGO_PKG_VERSION"))
                    .to_string();
                let force = args.get("force").and_then(Value::as_bool);
                let params = UpdatePrepareParams {
                    target_version,
                    force,
                };
                match connect_owod_client(
                    &self.opts.runtime_dir,
                    "owo-mcp",
                    "origin:mcp",
                    SOCKET_PROBE_TIMEOUT,
                )
                .and_then(|mut c| {
                    owod_call_typed::<_, UpdatePrepareResult>(&mut c, "update.prepare", &params)
                }) {
                    Ok(res) => ok_json(&json!({ "owod_running": true, "prepare": res })),
                    Err(err) if is_fallback_eligible(&err) => ok_json(&json!({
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
                let _ = self.lkg.reload();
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
                let _ = self.lkg.reload();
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
                let _ = self.lkg.reload();
                Ok(res)
            }
            other => Err(format!("unknown control action '{other}'")),
        }
    }

    fn ui_state(&self) -> UiAppState {
        UiAppState::new(
            self.opts.config_dir.clone(),
            self.opts.runtime_dir.clone(),
            default_app_search_dirs(),
        )
    }

    fn daemon_paths(&self) -> Result<DaemonPaths, String> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.opts.runtime_dir.clone());
        DaemonPaths::resolve_with(None, Some(&self.opts.runtime_dir), &home, None)
    }

    fn owod_client_cfg(&self) -> Result<OwodClientConfig, String> {
        let sock = resolve_owod_socket_path(&self.opts.runtime_dir).map_err(|e| e.to_string())?;
        Ok(OwodClientConfig::for_socket(sock))
    }

    fn fetch_filtered_state_entries(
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

    fn should_stage_mutation(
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
    fn exec_or_stage_mutation(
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

    fn exec_builtin_config(
        &self,
        action: &str,
        tier: PolicyTier,
        effective: &EffectiveConfig,
        args: &Value,
    ) -> Result<ToolCallResult, String> {
        let approvals = ApprovalStore::new(self.opts.runtime_dir.join("approvals"))
            .with_config_dir(self.opts.config_dir.clone());
        match action {
            "get" => {
                let raw_key = req_str(args, "key")?;
                let file_opt = match opt_str(args, "file") {
                    Some(name) => Some(
                        ConfigFile::from_name(name)
                            .ok_or_else(|| format!("unknown config file '{name}'"))?,
                    ),
                    None => None,
                };
                let profile = opt_str(args, "profile");
                let (prefix_file, stripped_key) = split_optional_file_prefix(raw_key);
                let val = if let Some(file) = file_opt {
                    get_file_key(&self.opts.config_dir, &file, raw_key)
                        .map_err(|e| e.to_string())?
                } else if let Some(file) = prefix_file.as_ref()
                    && !file.is_owo()
                {
                    get_file_key(&self.opts.config_dir, file, stripped_key)
                        .map_err(|e| e.to_string())?
                } else {
                    let lookup_key = if prefix_file.as_ref().is_some_and(ConfigFile::is_owo) {
                        stripped_key
                    } else {
                        raw_key
                    };
                    if let Some(prof) = profile {
                        let (eff, _) = ConfigStore::new(&self.opts.config_dir)
                            .load_strict(Some(prof))
                            .map_err(|e| e.to_string())?;
                        get_effective_key(&eff, lookup_key)
                            .or_else(|_| {
                                get_file_key(&self.opts.config_dir, &ConfigFile::owo(), lookup_key)
                            })
                            .map_err(|e| e.to_string())?
                    } else {
                        get_effective_key(effective, lookup_key)
                            .or_else(|_| {
                                get_file_key(&self.opts.config_dir, &ConfigFile::owo(), lookup_key)
                            })
                            .map_err(|e| e.to_string())?
                    }
                };
                ok_json(&val)
            }
            "set" => {
                let raw_key = req_str(args, "key")?;
                let raw_val = match args.get("value") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Bool(b)) => b.to_string(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(_) => {
                        return Err("argument 'value' must be a string, number, or boolean".into());
                    }
                    None => return Err("missing required argument 'value'".into()),
                };
                let (file, key_path) = if let Some(name) = opt_str(args, "file") {
                    let f = ConfigFile::from_name(name)
                        .ok_or_else(|| format!("unknown config file '{name}'"))?;
                    (f, raw_key)
                } else {
                    let (pref, stripped) = split_optional_file_prefix(raw_key);
                    match pref {
                        Some(f) => (f, stripped),
                        None => (ConfigFile::owo(), raw_key),
                    }
                };
                let value_to_set = if file.is_owo() && key_path == "theme.preset" {
                    normalize_theme_preset(&raw_val)
                        .unwrap_or(raw_val.as_str())
                        .to_string()
                } else {
                    raw_val
                };
                let res = self.exec_or_stage_mutation(
                    "config",
                    "set",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::ConfigSet {
                        file: file.filename().trim_end_matches(".toml").to_string(),
                        key: key_path.to_string(),
                        value: value_to_set,
                    },
                    false,
                )?;
                let _ = self.lkg.reload();
                Ok(res)
            }
            "list_profiles" => ok_json(&json!({
                "active_profile": effective.active_profile,
                "profiles": effective.owo.profiles.keys().collect::<Vec<_>>(),
            })),
            "show_profile" => {
                let target = opt_str(args, "name");
                let (eff, _) = ConfigStore::new(&self.opts.config_dir)
                    .load_strict(target)
                    .map_err(|e| e.to_string())?;
                ok_json(&eff)
            }
            "use_profile" => {
                let name = req_str(args, "name")?.trim();
                if name.is_empty() {
                    return Err("profile name must not be empty".into());
                }
                let res = self.exec_or_stage_mutation(
                    "config",
                    "use_profile",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::ConfigSet {
                        file: "owo".into(),
                        key: "active_profile".into(),
                        value: name.to_string(),
                    },
                    false,
                )?;
                let _ = self.lkg.reload();
                Ok(res)
            }
            "validate" => {
                let file_opt = match opt_str(args, "file") {
                    Some(name) => Some(
                        ConfigFile::from_name(name)
                            .ok_or_else(|| format!("unknown config file '{name}'"))?,
                    ),
                    None => None,
                };
                let store = ConfigStore::new(&self.opts.config_dir);
                let mut valid_files = Vec::new();
                let mut errors = Vec::new();
                if self.opts.config_dir.exists()
                    && let Err(e) = verify_dir_permissions(&self.opts.config_dir)
                {
                    errors.push(json!({
                        "file": self.opts.config_dir.display().to_string(),
                        "error": e.to_string(),
                    }));
                }
                let files_to_check = match &file_opt {
                    Some(f) => vec![f.clone()],
                    None => discover_config_files_in_dir(&self.opts.config_dir),
                };
                if errors.is_empty() {
                    for f in files_to_check {
                        match store.load_file_json(&f) {
                            Ok(Some(_)) => valid_files.push(f.filename()),
                            Ok(None) => {}
                            Err(e) => {
                                errors.push(json!({"file": f.filename(), "error": e.to_string()}))
                            }
                        }
                    }
                    if file_opt.is_none() {
                        match read_helper_hotkeys(&self.opts.config_dir) {
                            Ok(Some(_)) => valid_files.push(HELPER_HOTKEYS_FILENAME.to_string()),
                            Ok(None) => {}
                            Err(e) => errors.push(
                                json!({"file": HELPER_HOTKEYS_FILENAME, "error": e.to_string()}),
                            ),
                        }
                        match read_helper_actions(&self.opts.config_dir) {
                            Ok(Some(_)) => valid_files.push(HELPER_ACTIONS_FILENAME.to_string()),
                            Ok(None) => {}
                            Err(e) => errors.push(
                                json!({"file": HELPER_ACTIONS_FILENAME, "error": e.to_string()}),
                            ),
                        }
                        if errors.is_empty()
                            && let Err(e) = store.load_strict(None)
                        {
                            errors.push(json!({"file": "effective", "error": e.to_string()}));
                        }
                    }
                }
                ok_json(&json!({
                    "ok": errors.is_empty(),
                    "validated": valid_files,
                    "errors": errors,
                }))
            }
            "status" => ok_json(&json!({
                "active_profile": effective.active_profile,
                "loaded_files": effective.loaded_files,
                "mcp_policy_valid": effective.mcp_policy_valid,
                "theme_preset": effective.theme.preset,
            })),
            "export_env" => {
                let fmt_str = opt_str(args, "format").unwrap_or("env");
                let format = match fmt_str {
                    "sh" | "bash" | "zsh" => ExportFormat::Sh,
                    "env" | "dotenv" | "plain" => ExportFormat::Env,
                    other => {
                        return Err(format!(
                            "unsupported export-env format '{other}' (expected sh or env)"
                        ));
                    }
                };
                let profile = opt_str(args, "profile");
                let (eff, _) = ConfigStore::new(&self.opts.config_dir)
                    .load_strict(profile)
                    .map_err(|e| e.to_string())?;
                let vars = build_env_map(&eff);
                let rendered = format_env_exports(&vars, format).map_err(|e| e.to_string())?;
                ok_json(&json!({
                    "format": fmt_str,
                    "profile": eff.active_profile,
                    "vars": vars,
                    "rendered": rendered,
                }))
            }
            other => Err(format!("unknown config action '{other}'")),
        }
    }

    fn exec_builtin_harness(&self, action: &str, args: &Value) -> Result<ToolCallResult, String> {
        let owo_home = resolve_owo_home_env()
            .ok_or_else(|| "cannot resolve $OWO_HOME (HOME and OWO_HOME unset)".to_string())?;

        match action {
            "info" => {
                let payload = json!({
                    "owo_home": owo_home,
                    "exists": owo_home.is_dir(),
                    "has_harness": owo_home.join("harness").is_dir(),
                    "has_extensions": owo_home.join("extensions").is_dir(),
                    "has_audits": owo_home.join("audits").is_dir(),
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "list_skills" => {
                let mut skills = Vec::new();
                for rel in ["harness/skills", "extensions/skills"] {
                    let dir = owo_home.join(rel);
                    if let Ok(entries) = fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            if let Some(name) = entry.file_name().to_str() {
                                skills.push(format!("{rel}/{name}"));
                            }
                        }
                    }
                }
                skills.sort();
                let text = serde_json::to_string_pretty(&json!({ "skills": skills }))
                    .map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "read_doc" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'path'".to_string())?;
                if rel.starts_with('/') || rel.starts_with('~') {
                    return Err("path must be relative to $OWO_HOME".into());
                }
                let rel_path = Path::new(rel);
                validate_no_traversal(rel_path).map_err(|e| e.to_string())?;

                let canonical_root = fs::canonicalize(&owo_home)
                    .map_err(|e| format!("$OWO_HOME unavailable: {e}"))?;
                let candidate = canonical_root.join(rel_path);
                let meta = fs::symlink_metadata(&candidate).map_err(|e| e.to_string())?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err("refusing symlink or non-regular file inside $OWO_HOME".into());
                }
                let canonical_file = fs::canonicalize(&candidate).map_err(|e| e.to_string())?;
                if !canonical_file.starts_with(&canonical_root) {
                    return Err("path escapes $OWO_HOME root".into());
                }
                if meta.len() > MAX_HARNESS_DOC_BYTES as u64 {
                    return Err(format!(
                        "document exceeds {MAX_HARNESS_DOC_BYTES}-byte read cap"
                    ));
                }
                let body = fs::read_to_string(&canonical_file).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(body)],
                    is_error: false,
                })
            }
            other => Err(format!("unknown read-only harness action '{other}'")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_owod_command(
        &self,
        service: &str,
        command: &str,
        action: &str,
        arguments: Map<String, Value>,
        approval_token: Option<String>,
        max_window_bytes: Option<usize>,
        stage_approval: bool,
        legacy_fallback: Option<&(PathBuf, String)>,
        audit_decision: &mut &'static str,
    ) -> Result<ToolCallResult, String> {
        let invoke_res = connect_owod_client(
            &self.opts.runtime_dir,
            "owo-mcp",
            "origin:mcp",
            EXTERNAL_CALL_TIMEOUT,
        )
        .and_then(|mut client| {
            let params = CommandInvokeParams {
                command: command.to_owned(),
                arguments: arguments.clone(),
                timeout_ms: Some(EXTERNAL_CALL_TIMEOUT.as_millis() as u64),
                approval_token,
            };
            owod_call_typed::<_, CommandInvokeResult>(&mut client, "command.invoke", &params)
        });

        match invoke_res {
            Ok(res) => {
                let mut text =
                    serde_json::to_string_pretty(&res.output).map_err(|e| e.to_string())?;
                if let Some(cap) = max_window_bytes
                    && text.len() > cap
                {
                    let mut end = cap;
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.truncate(end);
                }
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            Err(CtlError::Remote(err)) if err.code == ErrorCode::ApprovalRequired => {
                *audit_decision = "prompt_user";
                let payload = json!({
                    "status": "approval_required",
                    "code": "APPROVAL_REQUIRED",
                    "approval_id": err.approval_id,
                    "ui_surface": "approve",
                    "ui_command": "owo ui approve",
                    "message": err.message,
                    "data": err.data,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            Err(err) if is_fallback_eligible(&err) => {
                if stage_approval {
                    *audit_decision = "prompt_user";
                    let args_val = Value::Object(arguments);
                    let approvals = ApprovalStore::new(self.opts.runtime_dir.join("approvals"))
                        .with_config_dir(self.opts.config_dir.clone());
                    return approvals
                        .stage(ApprovalKind::ServiceCall {
                            service: service.to_owned(),
                            tool: action.to_owned(),
                            args_summary: summarize_service_args(&args_val),
                            arguments: args_val,
                        })
                        .and_then(|card| staged_approval_reply(&card));
                }
                if let Some((sock, remote_action)) = legacy_fallback {
                    self.exec_external_unix(
                        sock,
                        remote_action,
                        &Value::Object(arguments),
                        max_window_bytes,
                    )
                } else {
                    Err(format!("UNAVAILABLE: {err}"))
                }
            }
            Err(CtlError::Remote(err)) => {
                // Fail closed: NEVER fall back to legacy sockets on security/policy/schema denials.
                *audit_decision = "denied";
                Err(format!("{}: {}", err.code.as_str(), err.message))
            }
            Err(err) => {
                // Fail closed on peer/permission/protocol errors.
                *audit_decision = "denied";
                Err(err.to_string())
            }
        }
    }

    fn exec_external_unix(
        &self,
        socket_path: &Path,
        remote_action: &str,
        arguments: &Value,
        max_window_bytes: Option<usize>,
    ) -> Result<ToolCallResult, String> {
        let mut client =
            RpcClient::connect(socket_path, EXTERNAL_CALL_TIMEOUT).map_err(|e| e.to_string())?;
        let mut res = client
            .call_tool(remote_action, arguments.clone())
            .map_err(|e| e.to_string())?;

        if let Some(cap) = max_window_bytes {
            let mut remaining = cap;
            for item in &mut res.content {
                if item.text.len() > remaining {
                    let mut end = remaining;
                    while end > 0 && !item.text.is_char_boundary(end) {
                        end -= 1;
                    }
                    item.text.truncate(end);
                    remaining = 0;
                } else {
                    remaining -= item.text.len();
                }
            }
        }
        Ok(res)
    }

    fn write_audit(
        &self,
        effective: &EffectiveConfig,
        tool: &str,
        service: &str,
        decision: &str,
        arg_bytes: usize,
    ) {
        if !effective.mcp_policy.audit.enabled {
            return;
        }
        let Ok(path) = expand_config_path(&effective.mcp_policy.audit.log_path) else {
            return;
        };
        if let Some(parent) = path.parent()
            && ensure_secure_dir(parent).is_err()
        {
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return;
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = json!({
            "ts": ts,
            "pid": std::process::id(),
            "service": service,
            "tool": tool,
            "decision": decision,
            "arg_bytes": arg_bytes,
            "redacted": effective.mcp_policy.audit.redact_arguments,
        });
        let Ok(mut line) = serde_json::to_vec(&entry) else {
            return;
        };
        line.push(b'\n');

        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            let _ = f.write_all(&line);
        }
    }
}

fn query_owod_abilities(runtime_dir: &Path) -> Result<AbilitiesGetResult, CtlError> {
    let mut client =
        connect_owod_client(runtime_dir, "owo-mcp", "origin:mcp", SOCKET_PROBE_TIMEOUT)?;
    let params = AbilitiesGetParams {
        service_id: None,
        include_offline: false,
    };
    owod_call_typed(&mut client, "abilities.get", &params)
}

fn spawn_owod_event_listener<W: Write + Send + 'static>(
    runtime_dir: PathBuf,
    writer: Arc<Mutex<W>>,
    stop: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    use std::os::fd::AsRawFd;

    let Ok(mut client) = connect_owod_client(
        &runtime_dir,
        "owo-mcp-events",
        "origin:mcp",
        SOCKET_PROBE_TIMEOUT,
    ) else {
        return None;
    };
    let sub = EventSubscribeParams {
        topics: vec!["registry.*".to_owned()],
    };
    if owod_call_typed::<_, owo_ctl::EventSubscribeResult>(&mut client, "event.subscribe", &sub)
        .is_err()
    {
        return None;
    }
    let max_frame_bytes = client.max_frame_bytes();
    let mut stream = client.into_inner();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

    Some(thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let ready = match wait_ready(
                stream.as_raw_fd(),
                PollInterest::Readable,
                Duration::from_millis(50),
            ) {
                Ok(r) => r,
                Err(_) => break,
            };
            if ready.hangup && !ready.readable {
                break;
            }
            if !ready.readable {
                continue;
            }
            match owo_ctl::read_frame(&mut stream, max_frame_bytes) {
                Ok(Envelope::Notify { method, params, .. }) => {
                    let is_registry_change =
                        matches!(method.as_str(), "registry.changed" | "config.changed")
                            || (method == "event.emit"
                                && params
                                    .get("topic")
                                    .and_then(Value::as_str)
                                    .is_some_and(|t| t.starts_with("registry.")));
                    if is_registry_change {
                        let note = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed"
                        });
                        if let Ok(mut guard) = writer.lock() {
                            let _ = write_frame(&mut *guard, &note);
                        }
                    }
                }
                Ok(Envelope::Ping { ts_ms }) => {
                    let _ = owo_ctl::write_frame(
                        &mut stream,
                        &Envelope::Pong { ts_ms },
                        max_frame_bytes,
                    );
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }))
}

fn send_json<W: Write>(writer: &Arc<Mutex<W>>, val: &Value) -> Result<(), String> {
    let mut guard = writer
        .lock()
        .map_err(|_| "MCP stdout writer lock poisoned".to_string())?;
    write_frame(&mut *guard, val).map_err(|e| e.to_string())
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn passes_profile_lists(wire_name: &str, profile: Option<&owo_config::McpProfilePolicy>) -> bool {
    let Some(prof) = profile else {
        return true;
    };
    // Denylist always wins over allowlist.
    if prof.tool_denylist.iter().any(|d| d == wire_name) {
        return false;
    }
    if let Some(ref allow) = prof.tool_allowlist {
        return allow.iter().any(|a| a == wire_name);
    }
    true
}

fn ok_json<T: Serialize>(val: &T) -> Result<ToolCallResult, String> {
    let text = serde_json::to_string_pretty(val).map_err(|e| e.to_string())?;
    Ok(ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: false,
    })
}

fn api_reply_err_msg(reply: &ApiReply) -> String {
    reply
        .body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("request failed")
        .to_string()
}

fn api_reply_to_tool_result(reply: ApiReply) -> Result<ToolCallResult, String> {
    if reply.status < 400 {
        ok_json(&reply.body)
    } else {
        Err(api_reply_err_msg(&reply))
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing required string argument '{key}'"))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn opt_bool(args: &Value, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn opt_valid_service_id(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if !is_valid_service_id(trimmed) {
                return Err(format!("invalid {key} '{trimmed}'"));
            }
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn empty_schema() -> Value {
    json!({ "type": "object", "properties": {}, "additionalProperties": false })
}

fn ctrl_tool(action: &'static str, tier: PolicyTier, desc: &str, schema: Value) -> ResolvedTool {
    let name = format!("owo_control_{action}");
    ResolvedTool {
        wire_name: name.clone(),
        service: "control".into(),
        descriptor: McpToolDescriptor {
            name,
            description: desc.into(),
            input_schema: schema,
        },
        backend: ToolBackend::BuiltinControl { action, tier },
    }
}

fn cfg_tool(action: &'static str, tier: PolicyTier, desc: &str, schema: Value) -> ResolvedTool {
    let name = format!("owo_config_{action}");
    ResolvedTool {
        wire_name: name.clone(),
        service: "config".into(),
        descriptor: McpToolDescriptor {
            name,
            description: desc.into(),
            input_schema: schema,
        },
        backend: ToolBackend::BuiltinConfig { action, tier },
    }
}

fn harness_tool(action: &'static str, desc: &str, schema: Value) -> ResolvedTool {
    let name = format!("owo_harness_{action}");
    ResolvedTool {
        wire_name: name.clone(),
        service: "harness".into(),
        descriptor: McpToolDescriptor {
            name,
            description: desc.into(),
            input_schema: schema,
        },
        backend: ToolBackend::BuiltinHarness(action),
    }
}

fn staged_approval_reply(card: &ApprovalCard) -> Result<ToolCallResult, String> {
    ok_json(&json!({
        "status": "prompt_user_required",
        "approval_id": card.id,
        "ui_surface": "approve",
        "ui_command": "owo ui approve",
        "card": card,
    }))
}

fn builtin_control_tools(tier: PolicyTier) -> Vec<ResolvedTool> {
    let specs = known_component_specs();
    let mut surfaces: Vec<String> = CORE_SURFACES
        .iter()
        .chain(BUNDLED_PRODUCT_SURFACES.iter())
        .map(|s| (*s).to_string())
        .collect();
    for spec in &specs {
        let svc = spec.id.strip_prefix("owo-").unwrap_or(spec.id.as_str());
        if is_valid_surface_name(svc) && svc != "mcp" && !surfaces.iter().any(|s| s == svc) {
            surfaces.push(svc.to_string());
        }
    }
    let comp_enum: Vec<String> = specs.iter().map(|s| s.id.clone()).collect();
    let mut uninstall_enum = comp_enum.clone();
    uninstall_enum.push("all".to_string());
    let mut policy_svc_set: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from(["config".to_string()]);
    for spec in &specs {
        let svc = spec.id.strip_prefix("owo-").unwrap_or(spec.id.as_str());
        if crate::discovery::is_valid_service_name(svc) && svc != "mcp" {
            policy_svc_set.insert(svc.to_string());
        }
    }
    let policy_svc_enum: Vec<String> = policy_svc_set.into_iter().collect();
    let opt_svc_schema = json!({
        "type": "object",
        "properties": { "service_id": { "type": ["string", "null"] } },
        "additionalProperties": false
    });

    let mut tools = vec![
        ctrl_tool(
            "list_services",
            tier,
            "List OwO Line services, effective MCP policy tiers, and local 0600 AF_UNIX socket coordinates (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "get_status",
            tier,
            "Return full OwO Control status snapshot across config, apps, and live 0600 sockets (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "state_get",
            tier,
            "Read retained live StateTable entries for a service (and optional key) from owod (read-only).",
            json!({
                "type": "object",
                "properties": {
                    "service_id": { "type": "string" },
                    "key": { "type": ["string", "null"] }
                },
                "required": ["service_id"],
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "state_list",
            tier,
            "List retained live StateTable entries across visible OwO services from owod (read-only).",
            opt_svc_schema.clone(),
        ),
        ctrl_tool(
            "state_query",
            tier,
            "Run a read-only SQL SELECT query over an ephemeral :memory: SQLite snapshot of visible StateTable entries.",
            json!({
                "type": "object",
                "properties": { "sql": { "type": "string" } },
                "required": ["sql"],
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "read_spec",
            tier,
            "List or read compile-time embedded .owo-spec ecosystem docs (read-only).",
            json!({
                "type": "object",
                "properties": { "doc": { "type": ["string", "null"] } },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "get_config",
            tier,
            "Read effective non-secret OwO configuration or a dotted key path (read-only).",
            json!({
                "type": "object",
                "properties": { "key": { "type": "string" } },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "list_themes",
            tier,
            "List canonical OwO theme presets and the active theme preset (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "open_ui",
            tier,
            "Open a strict enum owo ui local WebView surface (config|mux|speak|hardware|macros|maker|harness|install|setup|approve|print) with optional subpath deep-link inside OwO Mux or return the standalone CLI command.",
            json!({
                "type": "object",
                "properties": {
                    "surface": { "type": "string", "enum": surfaces },
                    "path": { "type": ["string", "null"] },
                    "dry_run": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "list_approvals",
            tier,
            "List Concept C Micro-Approval Cards with optional status filter (read-only; agents never self-approve).",
            json!({
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["pending", "approved", "denied", "expired"] }
                },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "confirm_approval",
            tier,
            "Check status of a staged Concept C Micro-Approval Card (read-only from MCP; human approval occurs in `owo ui approve`).",
            json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"],
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "daemon_status",
            tier,
            "Inspect owod LaunchAgent plist, launchctl state, socket permissions, and live daemon health (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "doctor",
            tier,
            "Run aggregated OwO system doctor across config, owod, LaunchAgent, libexec helpers, and MCP (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "mcp_doctor",
            tier,
            "Run ADR-0004 read-only MCP doctor checking policy validity and coding-agent client configs.",
            empty_schema(),
        ),
        ctrl_tool(
            "health",
            tier,
            "Query owod health.get across OwO services with optional live probe (read-only).",
            json!({
                "type": "object",
                "properties": {
                    "service_id": { "type": ["string", "null"] },
                    "probe_live": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "abilities",
            tier,
            "Query owod abilities.get (including optional offline cached abilities and full CommandSpec/events/surfaces metadata, read-only).",
            json!({
                "type": "object",
                "properties": {
                    "service_id": { "type": ["string", "null"] },
                    "offline": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "list_workspaces",
            tier,
            "List saved OwO Mux workspace presets from ~/.config/owo/workspaces/*.toml (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "shell_nav",
            tier,
            "Return Master UI Shell navigation metadata, discovered component manifests, and 6-state badges (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "console_stream",
            tier,
            "Return redacted Control Console stream entries and live owod command catalog (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "list_mux_apps",
            tier,
            "List configured declarative [mux.apps.*] external app presets from ~/.config/owo/mux.toml (read-only).",
            empty_schema(),
        ),
        ctrl_tool(
            "setup_status",
            tier,
            "Inspect OwO setup readiness, installed components, Zone B3 signatures, Persona Suites, and MCP status (read-only).",
            json!({
                "type": "object",
                "properties": { "suite": { "type": "string", "enum": ["dev", "maker", "hardware"] } },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "check_updates",
            tier,
            "Check available updates for OwO components (read-only; offline dry-run unless online=true).",
            json!({
                "type": "object",
                "properties": {
                    "component": { "type": "string", "enum": comp_enum },
                    "online": { "type": "boolean" },
                    "channel": { "type": "string", "enum": ["release", "homebrew", "dev"] },
                    "all": { "type": "boolean" },
                    "force": { "type": "boolean" },
                    "sha256sums": { "type": "string" }
                },
                "additionalProperties": false
            }),
        ),
        ctrl_tool(
            "update_status",
            tier,
            "Query owod fleet update.status across connected components (read-only).",
            opt_svc_schema,
        ),
        ctrl_tool(
            "update_prepare",
            tier,
            "Query owod fleet update.prepare readiness check across connected components (read-only).",
            json!({
                "type": "object",
                "properties": {
                    "target_version": { "type": ["string", "null"] },
                    "force": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        ),
    ];

    if matches!(tier, PolicyTier::PromptUser | PolicyTier::Allow) {
        tools.extend([
            ctrl_tool(
                "set_theme",
                tier,
                "Set canonical shared theme preset in owo.toml and fan out via owod theme.set (executes under 'allow', stages card under 'prompt-user').",
                json!({
                    "type": "object",
                    "properties": { "preset": { "type": "string", "enum": CANONICAL_THEME_PRESETS } },
                    "required": ["preset"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "daemon_action",
                tier,
                "Manage the local owod LaunchAgent (install|uninstall|restart|drain; executes under 'allow', stages card under 'prompt-user').",
                json!({
                    "type": "object",
                    "properties": { "action": { "type": "string", "enum": ["install", "uninstall", "restart", "drain"] } },
                    "required": ["action"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "save_workspace",
                tier,
                "Save current OwO Mux workspace layout as a named preset (executes under 'allow', stages card under 'prompt-user').",
                json!({
                    "type": "object",
                    "properties": {
                        "slug": { "type": "string" },
                        "label": { "type": "string" }
                    },
                    "required": ["slug"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "launch_workspace",
                tier,
                "Launch a saved OwO Mux workspace preset by slug (executes under 'allow', stages card under 'prompt-user').",
                json!({
                    "type": "object",
                    "properties": { "slug": { "type": "string" } },
                    "required": ["slug"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "delete_workspace",
                tier,
                "Delete a saved OwO Mux workspace preset from ~/.config/owo/workspaces/<slug>.toml (executes under 'allow', stages card under 'prompt-user').",
                json!({
                    "type": "object",
                    "properties": { "slug": { "type": "string" } },
                    "required": ["slug"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "install_component",
                tier,
                "Install or stage a Concept C Micro-Approval Card to install an OwO component (Zone B2/B3 verified).",
                json!({
                    "type": "object",
                    "properties": {
                        "component": { "type": "string", "enum": comp_enum },
                        "from_file": { "type": "string" },
                        "url": { "type": "string" },
                        "sha256": { "type": "string" },
                        "sha256sums": { "type": "string" },
                        "verify_codesign": { "type": "boolean" },
                        "slsa_bundle": { "type": "string" }
                    },
                    "required": ["component"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "apply_update",
                tier,
                "Apply or stage a Concept C Micro-Approval Card for a verified Zone B2/B3 OwO component update.",
                json!({
                    "type": "object",
                    "properties": {
                        "component": { "type": "string", "enum": comp_enum },
                        "version": { "type": "string" },
                        "from_file": { "type": "string" },
                        "url": { "type": "string" },
                        "sha256": { "type": "string" },
                        "sha256sums": { "type": "string" },
                        "channel": { "type": "string", "enum": ["release", "homebrew", "dev"] },
                        "all": { "type": "boolean" },
                        "force": { "type": "boolean" }
                    },
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "uninstall_component",
                tier,
                "Uninstall or stage a Concept C Micro-Approval Card for Tier-1 or Tier-2 (--purge-data) removal of an OwO component.",
                json!({
                    "type": "object",
                    "properties": {
                        "component": { "type": "string", "enum": uninstall_enum },
                        "purge_data": { "type": "boolean" }
                    },
                    "required": ["component"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "update_mcp_policy",
                tier,
                "Update or stage a Concept C Micro-Approval Card for a service tier in ~/.config/owo/mcp-policy.toml.",
                json!({
                    "type": "object",
                    "properties": {
                        "service": { "type": "string", "enum": policy_svc_enum },
                        "mode": { "type": "string", "enum": ALLOWED_POLICY_MODES }
                    },
                    "required": ["service", "mode"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "set_mux_app",
                tier,
                "Add or update a declarative [mux.apps.<id>] external app preset in ~/.config/owo/mux.toml.",
                json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "title": { "type": "string" },
                        "command": { "type": "string" },
                        "args": { "type": "array", "items": { "type": "string" } },
                        "bundle_id": { "type": "string" },
                        "app_name": { "type": "string" },
                        "folder": { "type": "string" },
                        "dock": { "type": "boolean" }
                    },
                    "required": ["id", "title", "command"],
                    "additionalProperties": false
                }),
            ),
            ctrl_tool(
                "remove_mux_app",
                tier,
                "Remove a declarative [mux.apps.<id>] preset from ~/.config/owo/mux.toml.",
                json!({
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }),
            ),
        ]);
    }

    tools
}

fn builtin_config_tools(tier: PolicyTier) -> Vec<ResolvedTool> {
    let mut tools = vec![
        cfg_tool(
            "get",
            tier,
            "Read a non-secret OwO configuration value by dotted key, with optional file and profile (read-only).",
            json!({
                "type": "object",
                "properties": {
                    "key": { "type": "string" },
                    "file": { "type": "string" },
                    "profile": { "type": "string" }
                },
                "required": ["key"],
                "additionalProperties": false
            }),
        ),
        cfg_tool(
            "list_profiles",
            tier,
            "List active and named configuration profiles in owo.toml (read-only).",
            empty_schema(),
        ),
        cfg_tool(
            "show_profile",
            tier,
            "Show effective configuration resolved for the active or named profile (read-only).",
            json!({
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "additionalProperties": false
            }),
        ),
        cfg_tool(
            "validate",
            tier,
            "Validate Zone 1 ~/.config/owo/*.toml files (or a single file) against schemas/v1/*.schema.json plus effective load_strict check (read-only).",
            json!({
                "type": "object",
                "properties": { "file": { "type": "string" } },
                "additionalProperties": false
            }),
        ),
        cfg_tool(
            "status",
            tier,
            "Inspect loaded config files, active profile, and MCP policy validity (read-only).",
            empty_schema(),
        ),
        cfg_tool(
            "export_env",
            tier,
            "Export non-secret OWO_* environment variables in 'env' or 'sh' format for the active or named profile (read-only).",
            json!({
                "type": "object",
                "properties": {
                    "format": { "type": "string", "enum": ["env", "sh"] },
                    "profile": { "type": "string" }
                },
                "additionalProperties": false
            }),
        ),
    ];

    if matches!(tier, PolicyTier::PromptUser | PolicyTier::Allow) {
        tools.extend([
            cfg_tool(
                "set",
                tier,
                "Set a non-secret configuration key in ~/.config/owo/<file>.toml (executes under 'allow', stages ApprovalKind::ConfigSet under 'prompt-user').",
                json!({
                    "type": "object",
                    "properties": {
                        "file": { "type": "string" },
                        "key": { "type": "string" },
                        "value": { "type": ["string", "number", "boolean"] }
                    },
                    "required": ["key", "value"],
                    "additionalProperties": false
                }),
            ),
            cfg_tool(
                "use_profile",
                tier,
                "Switch active_profile in ~/.config/owo/owo.toml (executes under 'allow', stages ApprovalKind::ConfigSet under 'prompt-user').",
                json!({
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }),
            ),
        ]);
    }

    tools
}

fn builtin_harness_tools() -> Vec<ResolvedTool> {
    vec![
        harness_tool(
            "info",
            "Inspect resolved $OWO_HOME Trust Zone A directory coordinates (read-only).",
            empty_schema(),
        ),
        harness_tool(
            "list_skills",
            "List available read-only skill entries under $OWO_HOME (zero execution).",
            empty_schema(),
        ),
        harness_tool(
            "read_doc",
            "Read a relative documentation file inside $OWO_HOME (strict path containment, read-only).",
            json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"],
                "additionalProperties": false
            }),
        ),
    ]
}
