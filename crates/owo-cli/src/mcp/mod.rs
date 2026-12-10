mod builtin_control;
mod builtin_other;
mod catalog;
mod ipc;

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use owo_config::{ActionDecision, ConfigWatcher, EffectiveConfig, LkgConfigStore, PolicyTier};
use owo_ctl::{
    MIN_PROTOCOL_VERSION, PROTOCOL_VERSION, PROTOCOL_VERSION_STR, ProtocolCompat, RiskTier,
    classify_compat,
};
use owo_ipc::{RpcClient, ToolCallResult, ToolContent, read_frame_bytes, write_frame};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ctl_client::{is_fallback_eligible, protocol_status_label, protocol_upgrade_hint};
use crate::discovery::{
    SOCKET_PROBE_TIMEOUT, collect_service_sockets, ensure_manifest_schemas_registered,
    is_allowed_safety_kill_switch, is_hard_denied_with_safety, normalize_wire_tool_name,
};
use crate::ui_approvals::{ApprovalKind, ApprovalStore, summarize_service_args};

use catalog::{
    builtin_config_tools, builtin_control_tools, builtin_harness_tools, staged_approval_reply,
};
use ipc::{
    jsonrpc_error, passes_profile_lists, query_owod_abilities, send_json, spawn_owod_event_listener,
};

const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub(super) const MAX_HARNESS_DOC_BYTES: usize = 64 * 1024;
pub(super) const EXTERNAL_CALL_TIMEOUT: Duration = Duration::from_secs(5);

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
pub(super) struct McpToolDescriptor {
    name: String,
    description: String,
    #[serde(rename = "inputSchema")]
    input_schema: Value,
}

#[derive(Debug, Clone)]
pub(super) enum ToolBackend {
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
pub(super) struct ResolvedTool {
    wire_name: String,
    service: String,
    descriptor: McpToolDescriptor,
    backend: ToolBackend,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SetMuxAppArgs {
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
pub(super) struct RemoveMuxAppArgs {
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
                self.reload_lkg("jsonrpc");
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
                self.reload_lkg("jsonrpc");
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
    /// Default-open & fail-closed invariants:
    /// - Absent `mcp-policy.toml` resolves to default-open (`allow`); existing malformed,
    ///   symlinked, or insecure-mode `mcp-policy.toml` fails closed to zero tools.
    /// - `--service` filter only intersects (narrows), never widens beyond policy.
    /// - Every service defaults to `allow` unless restricted by `mcp-policy.toml` or `--profile`.
    /// - Opt-in `read-only`, `prompt-user`, `deny`, and per-action overrides are enforced per
    ///   `mcp-policy.schema.json`.
    /// - Non-overridable Pillar 2 / ADR-0014 hard denials strip forbidden `speak` (raw audio /
    ///   vault keys / destructive) and `maker` (cloud upload / remote fab / destructive) actions.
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

    pub(super) fn reload_lkg(&self, context: &str) {
        if let Err(err) = self.lkg.reload() {
            eprintln!("owo-mcp: LKG config reload failed ({context}): {err}");
        }
    }
}
