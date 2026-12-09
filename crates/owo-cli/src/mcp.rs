use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_config::{
    ConfigFile, ConfigStore, ConfigWatcher, EffectiveConfig, HELPER_ACTIONS_FILENAME,
    HELPER_HOTKEYS_FILENAME, HelperActionsWriteOutcome, LkgConfigStore, MuxAppPreset, PolicyTier,
    discover_config_files_in_dir, ensure_secure_dir, expand_config_path, get_effective_key,
    parse_and_validate_helper_actions, parse_and_validate_helper_hotkeys, read_helper_actions,
    read_helper_hotkeys, resolve_owo_home_env, scan_json_for_secrets, set_config_key,
    try_write_helper_actions_if_ungated, validate_no_traversal, write_helper_hotkeys,
};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, ClientIdentity, CommandInvokeParams,
    CommandInvokeResult, CtlClient, CtlError, Envelope, ErrorCode, EventSubscribeParams,
    HelloParams, MAX_FRAME_BYTES, PROTOCOL_NAME, PROTOCOL_VERSION, PeerRole, PollInterest,
    RiskTier, StateGetParams, StateGetResult, darwin_user_temp_dir, is_valid_service_id,
    is_valid_state_key, resolve_socket_path_with, wait_ready,
};
use owo_ipc::{RpcClient, ToolCallResult, ToolContent, read_frame_bytes, write_frame};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::discovery::{
    SOCKET_PROBE_TIMEOUT, collect_service_sockets, default_app_search_dirs,
    ensure_manifest_schemas_registered,
};
use crate::install::{InstallPaths, RealSystemOps, known_component_specs};
use crate::setup::{UpdateOptions, build_setup_status, lookup_persona_suite, run_update};
use crate::status::build_status_report;
use crate::ui_approvals::{
    ALLOWED_POLICY_MODES, ApprovalCard, ApprovalKind, ApprovalStore, allowed_policy_services,
    summarize_service_args,
};
use crate::ui_assets::{CANONICAL_THEME_PRESETS, normalize_theme_preset};
use crate::ui_guard::{
    BUNDLED_PRODUCT_SURFACES, CORE_SURFACES, DEFAULT_SURFACE, is_allowed_surface,
    is_valid_surface_name, unknown_surface_error,
};
use crate::ui_http::try_open_in_mux;

const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_HARNESS_DOC_BYTES: usize = 64 * 1024;
const EXTERNAL_CALL_TIMEOUT: Duration = Duration::from_secs(5);
const EMBEDDED_SPEC_VERSION: &str = include_str!("../../../.owo-spec/SPEC_VERSION");

include!(concat!(env!("OUT_DIR"), "/embedded_spec_docs.rs"));

fn decompress_spec_doc(compressed: &[u8], expected_len: usize) -> Result<String, String> {
    let out = crate::ui_assets::decompress_zlib(compressed, expected_len)?;
    String::from_utf8(out).map_err(|e| format!("embedded spec doc utf-8 error: {e}"))
}

/// Resolves the `owod.sock` path for `runtime_dir` per `SPEC.md` §2.1 (`SUN_LEN <= 103`).
fn resolve_owod_socket_path(runtime_dir: &Path) -> Result<PathBuf, CtlError> {
    let env_sock = std::env::var_os("OWO_CTL_SOCK").map(PathBuf::from);
    let darwin_tmp = darwin_user_temp_dir();
    resolve_socket_path_with(
        env_sock.as_deref(),
        Some(runtime_dir),
        None,
        darwin_tmp.as_deref(),
    )
}

/// Returns `true` ONLY for clean dual-stack fallback triggers (`ENOENT`, `ECONNREFUSED`,
/// `ErrorCode::Unavailable`). Security denials (`POLICY_DENIED`, `APPROVAL_REQUIRED`,
/// `SECRET_REJECTED`, `UNAUTHORIZED`, `PTY_ANCESTRY_DENIED`, peer/permission failures)
/// ALWAYS return `false` so callers fail closed without downgrading to legacy sockets.
#[must_use]
pub(crate) fn is_clean_owod_fallback(err: &CtlError) -> bool {
    match err {
        CtlError::Io { source, .. } => {
            matches!(
                source.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            )
        }
        CtlError::Remote(remote) => remote.code == ErrorCode::Unavailable,
        _ => false,
    }
}

/// Connects to `owod.sock` and completes the mandatory `hello` handshake with `origin_cap`.
pub(crate) fn connect_owod_client(
    runtime_dir: &Path,
    client_name: &str,
    origin_cap: &str,
    timeout: Duration,
) -> Result<CtlClient<UnixStream>, CtlError> {
    let sock_path = resolve_owod_socket_path(runtime_dir)?;
    let mut client = CtlClient::connect(&sock_path, timeout)?;
    let hello = HelloParams {
        protocol: PROTOCOL_NAME.to_owned(),
        protocol_version: PROTOCOL_VERSION,
        min_version: PROTOCOL_VERSION,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Client,
        client: ClientIdentity {
            service_id: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
            instance_id: format!("{client_name}-{}", std::process::id()),
        },
        capabilities: if origin_cap.is_empty() {
            Vec::new()
        } else {
            vec![origin_cap.to_owned()]
        },
    };
    let _ = client.handshake(&hello)?;
    Ok(client)
}

/// Performs a typed `owo-ctl/v1` RPC call over an already-handshaken [`CtlClient`].
pub(crate) fn owod_call_typed<P: Serialize, R: DeserializeOwned>(
    client: &mut CtlClient<UnixStream>,
    method: &str,
    params: &P,
) -> Result<R, CtlError> {
    let params_val = serde_json::to_value(params)
        .map_err(|e| CtlError::InvalidFrame(format!("serialize {method}: {e}")))?;
    let Value::Object(params_map) = params_val else {
        return Err(CtlError::InvalidFrame(format!(
            "{method} params did not serialize to JSON object"
        )));
    };
    let res_map = client.call(method, params_map)?;
    serde_json::from_value(Value::Object(res_map))
        .map_err(|e| CtlError::InvalidFrame(format!("decode {method} result: {e}")))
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
    BuiltinConfig(&'static str),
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
    #[allow(dead_code)]
    jsonrpc: Option<String>,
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
                            "version": env!("CARGO_PKG_VERSION")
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
            ToolBackend::BuiltinConfig(action) => {
                self.exec_builtin_config(action, &effective, &arguments)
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

        // 0. Built-in Pillar 5 `control` adapter (safe actions direct; privileged mutations ALWAYS stage Micro-Approval Cards).
        let control_tier = service_permitted("control");
        if control_tier.is_enabled() {
            for t in builtin_control_tools(control_tier) {
                if passes_profile_lists(&t.wire_name, profile_cfg) {
                    tools.insert(t.wire_name.clone(), t);
                }
            }
        }

        // 1. Built-in strictly read-only `config` adapter (ZERO write tools).
        if service_permitted("config").is_enabled() {
            for t in builtin_config_tools() {
                if passes_profile_lists(&t.wire_name, profile_cfg) {
                    tools.insert(t.wire_name.clone(), t);
                }
            }
        }

        // 2. Built-in strictly read-only `harness` adapter (ZERO script execution).
        if service_permitted("harness").is_enabled() {
            for t in builtin_harness_tools() {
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
            .is_some_and(|m| m.allow_orchestrate);
        let mut owod_services: HashSet<String> = HashSet::new();

        match query_owod_abilities(&self.opts.runtime_dir) {
            Ok(abilities) => {
                for prod in abilities.products {
                    if !prod.online {
                        continue;
                    }
                    let svc = prod.service_id;
                    if matches!(svc.as_str(), "control" | "config" | "harness") {
                        continue;
                    }
                    let tier = service_permitted(&svc);
                    if !tier.is_enabled() {
                        continue;
                    }
                    if svc == "hardware"
                        && policy.services.hardware.as_ref().is_some_and(|h| {
                            h.allow_factory_wipe
                                || h.allow_firmware_flash
                                || h.allow_vial_eeprom_write
                        })
                    {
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
                        let hard_deny_destructive =
                            matches!(svc.as_str(), "speak" | "maker") && destructive;
                        if is_hard_denied(
                            &svc,
                            &action,
                            read_only,
                            hard_deny_destructive,
                            tier,
                            mux_allow_orch,
                        ) {
                            continue;
                        }
                        if !passes_profile_lists(&wire_name, profile_cfg) {
                            continue;
                        }
                        let stage_approval = cmd.requires_approval
                            || tier == PolicyTier::PromptUser
                            || (svc == "hardware"
                                && is_privileged_hardware_action(&action, destructive));
                        let legacy_fallback =
                            legacy_sock.as_ref().map(|p| (p.clone(), action.clone()));
                        tools.insert(
                            wire_name.clone(),
                            ResolvedTool {
                                wire_name: wire_name.clone(),
                                service: svc.clone(),
                                descriptor: McpToolDescriptor {
                                    name: wire_name,
                                    description: cmd.description,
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
            Err(err) if is_clean_owod_fallback(&err) => {
                // Pillar 1 standalone fallback: `owod` absent/draining -> probe legacy sockets.
            }
            Err(_) => {
                // Fail-closed: security/peer/permission error on `owod.sock` MUST NOT fall back.
                return tools;
            }
        }

        // 4. Dual-stack fallback for services not registered in `owod` (or when `owod` is absent).
        for (svc, (sock_path, _source)) in discovered {
            // Built-in services cannot be shadowed by external socket descriptors.
            if matches!(svc.as_str(), "control" | "config" | "harness")
                || owod_services.contains(&svc)
            {
                continue;
            }
            let tier = service_permitted(&svc);
            if !tier.is_enabled() {
                continue;
            }
            // Fail-closed Pillar 5 invariant: hardware auto-apply flags must remain false.
            if svc == "hardware"
                && policy.services.hardware.as_ref().is_some_and(|h| {
                    h.allow_factory_wipe || h.allow_firmware_flash || h.allow_vial_eeprom_write
                })
            {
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
                if is_hard_denied(
                    &svc,
                    &action,
                    raw_tool.read_only,
                    raw_tool.destructive,
                    tier,
                    mux_allow_orch,
                ) {
                    continue;
                }
                if !passes_profile_lists(&wire_name, profile_cfg) {
                    continue;
                }

                let stage_approval = svc == "hardware"
                    && is_privileged_hardware_action(&action, raw_tool.destructive);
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
                        json!({
                            "service": svc,
                            "tier": eff_tier.as_str(),
                            "socket": socket,
                        })
                    })
                    .collect();
                let text = serde_json::to_string_pretty(&json!({ "services": services }))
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
                let service_id = match args.get("service_id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => {
                        let trimmed = s.trim();
                        if !is_valid_service_id(trimmed) {
                            return Err(format!("invalid service_id '{trimmed}'"));
                        }
                        Some(trimmed.to_string())
                    }
                    Some(_) => return Err("argument 'service_id' must be a string".to_string()),
                };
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

                // Enforce mcp-policy.toml visibility: hide services whose effective tier is `off`.
                if let Some(ref svc) = service_id
                    && effective
                        .mcp_policy
                        .effective_tier(svc, self.opts.profile.as_deref())
                        == PolicyTier::Off
                {
                    let text = serde_json::to_string_pretty(&json!({
                        "owod_running": true,
                        "entries": [],
                    }))
                    .map_err(|e| e.to_string())?;
                    return Ok(ToolCallResult {
                        content: vec![ToolContent::text(text)],
                        is_error: false,
                    });
                }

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
                    Err(err) if is_clean_owod_fallback(&err) => (false, Vec::new()),
                    Err(err) => return Err(format!("owod state.get failed: {err}")),
                };

                // Defense-in-depth: re-filter by mcp-policy.toml and redact RULE-036 secrets.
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

                let text = serde_json::to_string_pretty(&json!({
                    "owod_running": owod_running,
                    "entries": entries,
                }))
                .map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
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
            "set_theme" => {
                let raw = args
                    .get("preset")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'preset'".to_string())?;
                let preset = normalize_theme_preset(raw)
                    .ok_or_else(|| format!("unknown theme preset '{raw}'"))?;
                if matches!(tier, PolicyTier::Allow) {
                    set_config_key(
                        &self.opts.config_dir,
                        &ConfigFile::owo(),
                        "theme.preset",
                        preset,
                    )
                    .map_err(|e| e.to_string())?;
                    let payload = json!({
                        "status": "applied",
                        "preset": preset,
                    });
                    let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                    Ok(ToolCallResult {
                        content: vec![ToolContent::text(text)],
                        is_error: false,
                    })
                } else {
                    let card = approvals.stage(ApprovalKind::ConfigSet {
                        file: "owo".into(),
                        key: "theme.preset".into(),
                        value: preset.into(),
                    })?;
                    staged_approval_reply(&card)
                }
            }
            "open_ui" => {
                let raw_surface = args
                    .get("surface")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_SURFACE);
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
                    try_open_in_mux(raw_surface, &self.opts.runtime_dir)
                };
                let payload = json!({
                    "surface": raw_surface,
                    "opened_in_mux": opened_in_mux,
                    "transport": if opened_in_mux { "owo-ui-af-unix" } else { "standalone-cli" },
                    "ui_command": format!("owo ui {raw_surface}"),
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "install_component" => {
                let component = args
                    .get("component")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'component'".to_string())?;
                // NEVER silently auto-install via MCP: always stage Concept C Micro-Approval Card!
                let card = approvals.stage(ApprovalKind::InstallComponent {
                    component: component.to_string(),
                })?;
                staged_approval_reply(&card)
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
                let component = args
                    .get("component")
                    .and_then(Value::as_str)
                    .map(String::from);
                let online = args.get("online").and_then(Value::as_bool).unwrap_or(false);
                let paths = InstallPaths::from_defaults(
                    self.opts.config_dir.clone(),
                    self.opts.runtime_dir.clone(),
                )?;
                let opts = UpdateOptions {
                    component,
                    all: args.get("component").is_none(),
                    check_only: true,
                    dry_run: !online,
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
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "apply_update" => {
                let component = args
                    .get("component")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'component'".to_string())?;
                let version = args
                    .get("version")
                    .and_then(Value::as_str)
                    .map(String::from);
                let from_file = args
                    .get("from_file")
                    .and_then(Value::as_str)
                    .map(String::from);
                let url = args.get("url").and_then(Value::as_str).map(String::from);
                let sha256 = args.get("sha256").and_then(Value::as_str).map(String::from);
                // NEVER silently apply updates via MCP: always stage Concept C Micro-Approval Card!
                let card = approvals.stage(ApprovalKind::ApplyUpdate {
                    component: component.to_string(),
                    version,
                    from_file,
                    url,
                    sha256,
                })?;
                staged_approval_reply(&card)
            }
            "uninstall_component" => {
                let component = args
                    .get("component")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'component'".to_string())?;
                let purge_data = args
                    .get("purge_data")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                // NEVER silently uninstall via MCP: always stage Concept C Micro-Approval Card!
                let card = approvals.stage(ApprovalKind::UninstallComponent {
                    component: component.to_string(),
                    purge_data,
                })?;
                staged_approval_reply(&card)
            }
            "update_mcp_policy" => {
                let service = args
                    .get("service")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'service'".to_string())?;
                let mode = args
                    .get("mode")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'mode'".to_string())?;
                // NEVER silently mutate mcp-policy.toml via MCP: always stage Micro-Approval Card!
                let card = approvals.stage(ApprovalKind::UpdateMcpPolicy {
                    service: service.to_string(),
                    mode: mode.to_string(),
                })?;
                staged_approval_reply(&card)
            }
            "confirm_approval" => {
                // Fail-closed: agents can inspect approval status via MCP but NEVER self-approve!
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'id'".to_string())?;
                let card = approvals.get(id)?;
                let payload = json!({
                    "id": card.id,
                    "status": card.status,
                    "can_agent_self_approve": false,
                    "ui_command": "owo ui approve",
                    "result_message": card.result_message,
                    "card": card,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "set_helper_hotkeys" => {
                let raw = serde_json::to_string(args).map_err(|e| e.to_string())?;
                let normalized =
                    parse_and_validate_helper_hotkeys(&raw).map_err(|e| e.to_string())?;
                if matches!(tier, PolicyTier::Allow) {
                    write_helper_hotkeys(&self.opts.config_dir, &normalized)
                        .map_err(|e| e.to_string())?;
                    let payload = json!({
                        "status": "applied",
                        "file": HELPER_HOTKEYS_FILENAME,
                        "hotkeys": normalized,
                    });
                    let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                    Ok(ToolCallResult {
                        content: vec![ToolContent::text(text)],
                        is_error: false,
                    })
                } else {
                    let card = approvals.stage(ApprovalKind::HelperHotkeysSet {
                        hotkeys: normalized,
                    })?;
                    staged_approval_reply(&card)
                }
            }
            "set_helper_actions" => {
                let Some(actions_val) = args.get("actions") else {
                    return Err("missing required array argument 'actions'".to_string());
                };
                let raw = serde_json::to_string(actions_val).map_err(|e| e.to_string())?;
                let proposed =
                    parse_and_validate_helper_actions(&raw).map_err(|e| e.to_string())?;
                // NEVER silently write new/changed `run` or `script` entries via MCP, even under Allow!
                if !matches!(tier, PolicyTier::Allow) {
                    let card =
                        approvals.stage(ApprovalKind::HelperActionsSet { actions: proposed })?;
                    return staged_approval_reply(&card);
                }
                match try_write_helper_actions_if_ungated(&self.opts.config_dir, &proposed)
                    .map_err(|e| e.to_string())?
                {
                    HelperActionsWriteOutcome::Applied(_) => {
                        let payload = json!({
                            "status": "applied",
                            "file": HELPER_ACTIONS_FILENAME,
                            "actions": proposed,
                        });
                        let text =
                            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                        Ok(ToolCallResult {
                            content: vec![ToolContent::text(text)],
                            is_error: false,
                        })
                    }
                    HelperActionsWriteOutcome::ApprovalRequired(_) => {
                        let card = approvals
                            .stage(ApprovalKind::HelperActionsSet { actions: proposed })?;
                        staged_approval_reply(&card)
                    }
                }
            }
            "list_mux_apps" => {
                let apps = effective
                    .mux()
                    .map(|m| m.apps().clone())
                    .unwrap_or_default();
                let text = serde_json::to_string_pretty(&json!({ "apps": apps }))
                    .map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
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
                // NEVER silently mutate executable [mux.apps.*] entries from MCP: ALWAYS stage Micro-Approval Card!
                let card = approvals.stage(ApprovalKind::SetMuxApp {
                    id: parsed.id,
                    preset,
                })?;
                staged_approval_reply(&card)
            }
            "remove_mux_app" => {
                let parsed: RemoveMuxAppArgs = serde_json::from_value(args.clone())
                    .map_err(|e| format!("invalid remove_mux_app arguments: {e}"))?;
                // NEVER silently mutate [mux.apps.*] from MCP: ALWAYS stage Micro-Approval Card!
                let card = approvals.stage(ApprovalKind::RemoveMuxApp { id: parsed.id })?;
                staged_approval_reply(&card)
            }
            other => Err(format!("unknown control action '{other}'")),
        }
    }

    fn exec_builtin_config(
        &self,
        action: &str,
        effective: &EffectiveConfig,
        args: &Value,
    ) -> Result<ToolCallResult, String> {
        match action {
            "get" => {
                let key = args
                    .get("key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'key'".to_string())?;
                let val = get_effective_key(effective, key).map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "list_profiles" => {
                let payload = json!({
                    "active_profile": effective.active_profile,
                    "profiles": effective.owo.profiles.keys().collect::<Vec<_>>(),
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "validate" => {
                let store = ConfigStore::new(&self.opts.config_dir);
                let mut valid_files = Vec::new();
                let mut errors = Vec::new();
                for f in discover_config_files_in_dir(&self.opts.config_dir) {
                    match store.load_file_json(&f) {
                        Ok(Some(_)) => valid_files.push(f.filename()),
                        Ok(None) => {}
                        Err(e) => {
                            errors.push(json!({"file": f.filename(), "error": e.to_string()}))
                        }
                    }
                }
                match read_helper_hotkeys(&self.opts.config_dir) {
                    Ok(Some(_)) => valid_files.push(HELPER_HOTKEYS_FILENAME.to_string()),
                    Ok(None) => {}
                    Err(e) => errors
                        .push(json!({"file": HELPER_HOTKEYS_FILENAME, "error": e.to_string()})),
                }
                match read_helper_actions(&self.opts.config_dir) {
                    Ok(Some(_)) => valid_files.push(HELPER_ACTIONS_FILENAME.to_string()),
                    Ok(None) => {}
                    Err(e) => errors
                        .push(json!({"file": HELPER_ACTIONS_FILENAME, "error": e.to_string()})),
                }
                let payload = json!({
                    "ok": errors.is_empty(),
                    "validated": valid_files,
                    "errors": errors,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "status" => {
                let payload = json!({
                    "active_profile": effective.active_profile,
                    "loaded_files": effective.loaded_files,
                    "mcp_policy_valid": effective.mcp_policy_valid,
                    "theme_preset": effective.theme.preset,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            other => Err(format!("unknown read-only config action '{other}'")),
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
            Err(err) if is_clean_owod_fallback(&err) => {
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

/// Normalizes a service action into strict underscore wire naming `owo_<service>_<action>`.
/// Rejects dots, uppercase, spaces, or any character outside `[a-z0-9_]`.
#[must_use]
pub fn normalize_wire_tool_name(service: &str, raw_name: &str) -> Option<(String, String)> {
    let prefix = format!("owo_{service}_");
    let action = raw_name.strip_prefix(&prefix).unwrap_or(raw_name);
    if action.is_empty()
        || !action
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let wire = format!("{prefix}{action}");
    if wire.len() > 64 {
        return None;
    }
    Some((wire, action.to_string()))
}

/// Returns `true` for Pillar 5 privileged hardware actions (`system_factory_wipe`, `espflash`,
/// `firmware_flash`, `bootloader`, Vial EEPROM/keymap/macro writes, or any destructive hardware
/// tool) that must ALWAYS resolve to `prompt-user` high-risk Concept C Micro-Approval Cards
/// even when `[services.hardware].mode = "allow"`.
#[must_use]
pub fn is_privileged_hardware_action(action: &str, destructive: bool) -> bool {
    let lower = action.to_ascii_lowercase();
    destructive
        || lower.contains("factory_wipe")
        || lower.contains("espflash")
        || lower.contains("firmware_flash")
        || lower.contains("bootloader")
        || lower.contains("vial_eeprom")
        || lower.starts_with("vial_set_")
        || lower == "vial_reset_eeprom"
}

/// Non-overridable per-service hard denials matching `mcp-policy.schema.json`.
#[must_use]
pub fn is_hard_denied(
    service: &str,
    action: &str,
    read_only: bool,
    destructive: bool,
    tier: PolicyTier,
    mux_allow_orchestrate: bool,
) -> bool {
    if !tier.is_enabled() {
        return true;
    }
    if matches!(tier, PolicyTier::ReadOnly) && !read_only {
        return true;
    }

    match service {
        "hardware" => action.contains("config_set") || action.contains("asset_delete"),
        "speak" => {
            destructive
                || action.contains("raw_audio")
                || action.contains("vault_key")
                || action.contains("export_vault")
                || action.contains("decrypt_key")
        }
        "mux" => {
            let is_orch = matches!(
                action,
                "create_session"
                    | "send_keys"
                    | "read_terminal"
                    | "dispatch_ticket"
                    | "quit"
                    | "orchestrate"
            );
            is_orch && !mux_allow_orchestrate
        }
        "maker" => {
            destructive
                || action.contains("upload")
                || action.starts_with("cloud_")
                || action.contains("cloud_cad")
                || action.contains("cloud_ecad")
                || action.contains("cloud_export")
                || action.contains("cloud_render")
                || action.contains("cloud_dfm")
                || action.contains("cloud_quote")
                || action.contains("remote_fab")
        }
        "config" | "harness" => !read_only || destructive,
        _ => destructive,
    }
}

fn staged_approval_reply(card: &ApprovalCard) -> Result<ToolCallResult, String> {
    let payload = json!({
        "status": "prompt_user_required",
        "approval_id": card.id,
        "ui_surface": "approve",
        "ui_command": "owo ui approve",
        "card": card,
    });
    let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    Ok(ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: false,
    })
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
    let mut tools = vec![
        ResolvedTool {
            wire_name: "owo_control_list_services".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_list_services".into(),
                description: "List OwO Line services, effective MCP policy tiers, and local 0600 AF_UNIX socket coordinates (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "list_services",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_get_status".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_get_status".into(),
                description: "Return full OwO Control status snapshot across config, apps, and live 0600 sockets (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "get_status",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_state_get".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_state_get".into(),
                description: "Read retained live StateTable entries for a service (and optional key) from owod, respecting mcp-policy.toml visibility and RULE-036 secret redaction (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "service_id": {
                            "type": "string",
                            "description": "OwO service ID (e.g. 'mux', 'speak', 'hardware')."
                        },
                        "key": {
                            "type": ["string", "null"],
                            "description": "Optional StateTable key filter within the service."
                        }
                    },
                    "required": ["service_id"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "state_get",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_state_list".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_state_list".into(),
                description: "List retained live StateTable entries across visible OwO services from owod with 6-state summary badges, respecting mcp-policy.toml and RULE-036 secret redaction (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "service_id": {
                            "type": ["string", "null"],
                            "description": "Optional service ID filter."
                        }
                    },
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "state_list",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_read_spec".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_read_spec".into(),
                description: "List or read compile-time embedded .owo-spec ecosystem docs (CHARTER.md, products/*.md, schemas/v1/*.schema.json). Omit 'doc' or pass null to list available keys, titles, and sizes; pass 'doc' to read a specific document (read-only, zero filesystem/network I/O).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "doc": {
                            "type": ["string", "null"],
                            "description": "Optional embedded spec doc key (e.g. 'CHARTER.md', 'products/owo-mux.md', 'schemas/v1/mux.schema.json'). Omit or pass null to list available docs."
                        }
                    },
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "read_spec",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_get_config".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_get_config".into(),
                description: "Read effective non-secret OwO configuration or a dotted key path (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "key": { "type": "string", "description": "Optional dotted key path (e.g. 'theme.preset')." }
                    },
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "get_config",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_open_ui".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_open_ui".into(),
                description: "Open a strict enum owo ui local WebView surface (config|mux|speak|hardware|macros|maker|harness|install|setup|approve|print) inside OwO Mux or return the standalone CLI command.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "surface": {
                            "type": "string",
                            "enum": surfaces
                        },
                        "dry_run": { "type": "boolean" }
                    },
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "open_ui",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_confirm_approval".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_confirm_approval".into(),
                description: "Check status of a staged Concept C Micro-Approval Card (read-only from MCP; human approval occurs in `owo ui approve`).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Staged approval ID (apr_<hex>)." }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "confirm_approval",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_list_mux_apps".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_list_mux_apps".into(),
                description: "List configured declarative [mux.apps.*] external app presets from ~/.config/owo/mux.toml (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "list_mux_apps",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_setup_status".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_setup_status".into(),
                description: "Inspect OwO setup readiness, installed components, Zone B3 signatures, Persona Suites, TCC delegation, and ADR-0004 coding-agent MCP status (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "suite": {
                            "type": "string",
                            "enum": ["dev", "maker", "hardware"]
                        }
                    },
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "setup_status",
                tier,
            },
        },
        ResolvedTool {
            wire_name: "owo_control_check_updates".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_check_updates".into(),
                description: "Check available updates for OwO components (read-only; offline dry-run by default unless online=true explicitly opts into Zone B2 owo-fetch).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "component": {
                            "type": "string",
                            "enum": comp_enum
                        },
                        "online": {
                            "type": "boolean",
                            "description": "Explicitly opt in to Zone B2 owo-fetch release lookup (default false)."
                        }
                    },
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "check_updates",
                tier,
            },
        },
    ];

    if matches!(tier, PolicyTier::PromptUser | PolicyTier::Allow) {
        tools.push(ResolvedTool {
            wire_name: "owo_control_set_theme".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_set_theme".into(),
                description: "Set canonical shared theme preset in ~/.config/owo/owo.toml (executes directly under 'allow', stages a Micro-Approval Card under 'prompt-user').".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "preset": {
                            "type": "string",
                            "enum": CANONICAL_THEME_PRESETS
                        }
                    },
                    "required": ["preset"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "set_theme",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_install_component".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_install_component".into(),
                description: "Stage a human-confirmed Concept C Micro-Approval Card to install an OwO component (never silently auto-installs).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "component": {
                            "type": "string",
                            "enum": comp_enum
                        }
                    },
                    "required": ["component"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "install_component",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_apply_update".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_apply_update".into(),
                description: "Stage a human-confirmed Concept C Micro-Approval Card to apply a verified Zone B2/B3 update for an OwO component (never silently auto-applies).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "component": {
                            "type": "string",
                            "enum": comp_enum
                        },
                        "version": { "type": "string" },
                        "from_file": { "type": "string" },
                        "url": { "type": "string" },
                        "sha256": { "type": "string" }
                    },
                    "required": ["component"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "apply_update",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_uninstall_component".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_uninstall_component".into(),
                description: "Stage a human-confirmed Concept C Micro-Approval Card for Tier-1 or Tier-2 (--purge-data) removal of an OwO component (never silently uninstalls).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "component": {
                            "type": "string",
                            "enum": uninstall_enum
                        },
                        "purge_data": {
                            "type": "boolean",
                            "description": "When true, stages a high-risk Tier-2 crypto-shred + data purge card (default false)."
                        }
                    },
                    "required": ["component"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "uninstall_component",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_update_mcp_policy".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_update_mcp_policy".into(),
                description: "Stage a human-confirmed Concept C Micro-Approval Card to update a service tier in ~/.config/owo/mcp-policy.toml (never silently mutates policy).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "service": {
                            "type": "string",
                            "enum": policy_svc_enum
                        },
                        "mode": {
                            "type": "string",
                            "enum": ALLOWED_POLICY_MODES
                        }
                    },
                    "required": ["service", "mode"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "update_mcp_policy",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_set_helper_hotkeys".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_set_helper_hotkeys".into(),
                description: "Update OwO Helper hotkeys in ~/.config/owo/hotkeys.json (applies directly under 'allow', stages a Micro-Approval Card under 'prompt-user').".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "hop": { "type": "string", "description": "Function key F1..F20 for hop." },
                        "macros": {
                            "type": "array",
                            "items": { "type": "string" },
                            "minItems": 3,
                            "maxItems": 3,
                            "description": "Three unique function keys F1..F20 for macros."
                        }
                    },
                    "required": ["hop", "macros"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "set_helper_hotkeys",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_set_helper_actions".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_set_helper_actions".into(),
                description: "Update OwO Helper actions in ~/.config/owo/actions.json (new/changed 'run' or 'script' entries ALWAYS stage a Concept C Micro-Approval Card, even under 'allow').".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "actions": {
                            "type": "array",
                            "items": { "type": "object" },
                            "description": "Ordered array of single-key action objects ({type}, {run}, {script}, or {action})."
                        }
                    },
                    "required": ["actions"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "set_helper_actions",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_set_mux_app".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_set_mux_app".into(),
                description: "Stage a human-confirmed Concept C Micro-Approval Card to add or update a declarative [mux.apps.<id>] external app preset in ~/.config/owo/mux.toml (never silently mutates mux.toml).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Lowercase ASCII preset slug (^[a-z0-9][a-z0-9_-]{0,47}$)." },
                        "title": { "type": "string", "description": "Human-readable display name." },
                        "command": { "type": "string", "description": "Absolute (/...) or home-relative (~/...) executable or .app bundle path (argv-only)." },
                        "args": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional explicit argv array passed without shell interpretation (no NUL bytes)."
                        },
                        "bundle_id": { "type": "string", "description": "Optional macOS bundle identifier." },
                        "app_name": { "type": "string", "description": "Optional desktop application display name." },
                        "folder": { "type": "string", "description": "Optional sidebar folder display name." },
                        "dock": { "type": "boolean", "description": "Whether the launched app participates in center-stage docking (default true)." }
                    },
                    "required": ["id", "title", "command"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "set_mux_app",
                tier,
            },
        });
        tools.push(ResolvedTool {
            wire_name: "owo_control_remove_mux_app".into(),
            service: "control".into(),
            descriptor: McpToolDescriptor {
                name: "owo_control_remove_mux_app".into(),
                description: "Stage a human-confirmed Concept C Micro-Approval Card to remove a declarative [mux.apps.<id>] preset from ~/.config/owo/mux.toml (never silently mutates mux.toml).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Preset slug under [mux.apps.<id>] to remove." }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinControl {
                action: "remove_mux_app",
                tier,
            },
        });
    }

    tools
}

fn builtin_config_tools() -> Vec<ResolvedTool> {
    vec![
        ResolvedTool {
            wire_name: "owo_config_get".into(),
            service: "config".into(),
            descriptor: McpToolDescriptor {
                name: "owo_config_get".into(),
                description: "Read a non-secret effective OwO configuration value by dotted key (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "key": { "type": "string", "description": "Dotted key path such as 'theme.preset' or 'active_profile'." }
                    },
                    "required": ["key"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinConfig("get"),
        },
        ResolvedTool {
            wire_name: "owo_config_list_profiles".into(),
            service: "config".into(),
            descriptor: McpToolDescriptor {
                name: "owo_config_list_profiles".into(),
                description: "List active and named configuration profiles in owo.toml (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinConfig("list_profiles"),
        },
        ResolvedTool {
            wire_name: "owo_config_validate".into(),
            service: "config".into(),
            descriptor: McpToolDescriptor {
                name: "owo_config_validate".into(),
                description: "Validate Zone 1 ~/.config/owo/*.toml files against schemas/v1/*.schema.json (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinConfig("validate"),
        },
        ResolvedTool {
            wire_name: "owo_config_status".into(),
            service: "config".into(),
            descriptor: McpToolDescriptor {
                name: "owo_config_status".into(),
                description: "Inspect loaded config files, active profile, and MCP policy validity (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinConfig("status"),
        },
    ]
}

fn builtin_harness_tools() -> Vec<ResolvedTool> {
    vec![
        ResolvedTool {
            wire_name: "owo_harness_info".into(),
            service: "harness".into(),
            descriptor: McpToolDescriptor {
                name: "owo_harness_info".into(),
                description: "Inspect resolved $OWO_HOME Trust Zone A directory coordinates (read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinHarness("info"),
        },
        ResolvedTool {
            wire_name: "owo_harness_list_skills".into(),
            service: "harness".into(),
            descriptor: McpToolDescriptor {
                name: "owo_harness_list_skills".into(),
                description: "List available read-only skill entries under $OWO_HOME (zero execution).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinHarness("list_skills"),
        },
        ResolvedTool {
            wire_name: "owo_harness_read_doc".into(),
            service: "harness".into(),
            descriptor: McpToolDescriptor {
                name: "owo_harness_read_doc".into(),
                description: "Read a relative documentation file inside $OWO_HOME (strict path containment, read-only).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Relative path inside $OWO_HOME (no '..' or symlinks)." }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
            },
            backend: ToolBackend::BuiltinHarness("read_doc"),
        },
    ]
}
