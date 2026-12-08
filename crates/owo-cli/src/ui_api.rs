//! Transport-agnostic JSON API router shared by `AF_UNIX` and `127.0.0.1` `owo ui` transports.

use std::io::{BufReader, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use owo_config::{
    ConfigError, ConfigFile, EffectiveConfig, HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME,
    HelperActionsWriteOutcome, LkgConfigStore, MuxAppPreset, PolicyTier, expand_config_path,
    parse_and_validate_helper_actions, parse_and_validate_helper_hotkeys, read_secure_string,
    remove_mux_app, set_config_key, try_write_helper_actions_if_ungated, upsert_mux_app,
    write_helper_hotkeys,
};
use owo_ipc::{
    IpcError, RpcClient, ServiceToolDef, connect_verified, read_frame_bytes, write_frame,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::discovery::collect_service_sockets;
use crate::install::InstallPaths;
use crate::mcp::{is_hard_denied, is_privileged_hardware_action, normalize_wire_tool_name};
use crate::mcp_doctor::run_doctor;
use crate::setup::build_setup_status;
use crate::status::build_status_report;
use crate::touch_id::touch_id_enabled_from_env;
use crate::ui_approvals::{
    ApprovalDecision, ApprovalKind, ApprovalStore, PRESENCE_CHECK_FAILED_PREFIX,
    summarize_service_args,
};
use crate::ui_assets::{THEMES_JSON, normalize_theme_preset};
use crate::ui_guard::{ApiEndpoint, MAX_JSON_DEPTH, check_json_depth};

/// Mux's own default `control.sock`, used when `mux.toml` sets no `[mcp].socket_path`.
const DEFAULT_MUX_CONTROL_SOCKET: &str = "~/Library/Application Support/owo-mux/control.sock";

/// Stays under the 2 s timeout of Mux's `ui.sock` client so Mux sees our error, not its own.
const MUX_RPC_TIMEOUT: Duration = Duration::from_millis(1500);

/// Best-effort timeout for pushing live theme updates to OwO Speak over `control.sock`.
const SPEAK_THEME_PUSH_TIMEOUT: Duration = Duration::from_millis(500);

/// Default timeout for proxied product `AF_UNIX` Service RPC v1 calls.
pub const DEFAULT_SVC_RPC_TIMEOUT: Duration = Duration::from_millis(2500);

/// Default maximum serialized JSON response size (256 KiB) for proxied product Service RPC calls.
pub const DEFAULT_SVC_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Shared runtime state for `owo ui` HTTP handlers.
#[derive(Debug, Clone)]
pub struct UiAppState {
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub app_search_dirs: Vec<PathBuf>,
    pub approvals: ApprovalStore,
    pub svc_rpc_timeout: Duration,
    pub svc_max_response_bytes: usize,
}

/// JSON response produced by [`UiAppState::dispatch_api`].
#[derive(Debug)]
pub struct ApiReply {
    pub status: u16,
    pub body: Value,
    pub should_shutdown: bool,
}

impl ApiReply {
    fn ok(body: Value) -> Self {
        Self {
            status: 200,
            body,
            should_shutdown: false,
        }
    }

    /// 403 with a message for the page.
    #[must_use]
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::err(403, msg)
    }

    fn err(status: u16, msg: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({ "error": msg.into() }),
            should_shutdown: false,
        }
    }
}

#[derive(Debug, Deserialize)]
struct ConfigSetBody {
    #[serde(default = "default_owo_file")]
    file: String,
    #[serde(default)]
    key: String,
    value: Value,
}

fn default_owo_file() -> String {
    "owo".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MuxAppSetBody {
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
struct MuxAppRemoveBody {
    id: String,
}

#[derive(Debug, Deserialize)]
struct ThemeSetBody {
    preset: String,
}

#[derive(Debug, Deserialize)]
struct ApproveConfirmBody {
    id: String,
    decision: ApprovalDecision,
}

impl UiAppState {
    /// Creates a new `UiAppState` with approvals stored under `<runtime_dir>/approvals`.
    #[must_use]
    pub fn new(config_dir: PathBuf, runtime_dir: PathBuf, app_search_dirs: Vec<PathBuf>) -> Self {
        let approvals = ApprovalStore::new(runtime_dir.join("approvals"))
            .with_config_dir(config_dir.clone())
            .with_touch_id(touch_id_enabled_from_env());
        Self {
            config_dir,
            runtime_dir,
            app_search_dirs,
            approvals,
            svc_rpc_timeout: DEFAULT_SVC_RPC_TIMEOUT,
            svc_max_response_bytes: DEFAULT_SVC_MAX_RESPONSE_BYTES,
        }
    }

    /// Overrides the timeout applied to proxied product `AF_UNIX` Service RPC calls.
    #[must_use]
    pub const fn with_svc_rpc_timeout(mut self, timeout: Duration) -> Self {
        self.svc_rpc_timeout = timeout;
        self
    }

    /// Overrides the maximum serialized JSON response size for proxied product Service RPC calls.
    #[must_use]
    pub const fn with_svc_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.svc_max_response_bytes = max_bytes;
        self
    }

    /// Returns the currently configured canonical theme preset ID from `owo.toml` (default `owo_brass`).
    #[must_use]
    pub fn current_theme_preset(&self) -> &'static str {
        let lkg = LkgConfigStore::new(&self.config_dir, None);
        lkg.current()
            .ok()
            .and_then(|eff| normalize_theme_preset(&eff.theme.preset))
            .unwrap_or("owo_brass")
    }

    /// Dispatches one already-authorized API request.
    #[must_use]
    pub fn dispatch_api(&self, endpoint: ApiEndpoint, body_bytes: &[u8]) -> ApiReply {
        if !body_bytes.is_empty() && !check_json_depth(body_bytes, MAX_JSON_DEPTH) {
            return ApiReply::err(400, "JSON nesting exceeds maximum depth (64)");
        }

        match endpoint {
            ApiEndpoint::Status => {
                match build_status_report(
                    &self.config_dir,
                    &self.runtime_dir,
                    &self.app_search_dirs,
                ) {
                    Ok(report) => match serde_json::to_value(report) {
                        Ok(val) => ApiReply::ok(val),
                        Err(err) => ApiReply::err(500, err.to_string()),
                    },
                    Err(err) => ApiReply::err(500, err),
                }
            }
            ApiEndpoint::ConfigGet => {
                let lkg = LkgConfigStore::new(&self.config_dir, None);
                match (lkg.current(), lkg.diagnostics()) {
                    (Ok(eff), Ok(diags)) => ApiReply::ok(json!({
                        "effective": eff.as_ref(),
                        "hotkeys": eff.helper_hotkeys,
                        "actions": eff.helper_actions,
                        "loaded_files": eff.loaded_files,
                        "mcp_policy_valid": eff.mcp_policy_valid,
                        "diagnostics": diags,
                    })),
                    (Err(err), _) | (_, Err(err)) => ApiReply::err(500, err.to_string()),
                }
            }
            ApiEndpoint::ConfigSet => self.handle_config_set(body_bytes),
            ApiEndpoint::MuxAppsList => self.handle_mux_apps_list(),
            ApiEndpoint::MuxAppsSet => self.handle_mux_apps_set(body_bytes),
            ApiEndpoint::MuxAppsRemove => self.handle_mux_apps_remove(body_bytes),
            ApiEndpoint::ThemeGet => self.handle_theme_get(),
            ApiEndpoint::ThemeSet => self.handle_theme_set(body_bytes),
            ApiEndpoint::McpDoctor => {
                let report = run_doctor(&self.config_dir, &self.runtime_dir);
                match serde_json::to_value(report) {
                    Ok(val) => ApiReply::ok(val),
                    Err(err) => ApiReply::err(500, err.to_string()),
                }
            }
            ApiEndpoint::SetupStatus => {
                match InstallPaths::from_defaults(self.config_dir.clone(), self.runtime_dir.clone())
                {
                    Ok(paths) => {
                        let report = build_setup_status(
                            &self.config_dir,
                            &self.runtime_dir,
                            &self.app_search_dirs,
                            &paths,
                            None,
                        );
                        match serde_json::to_value(report) {
                            Ok(val) => ApiReply::ok(val),
                            Err(err) => ApiReply::err(500, err.to_string()),
                        }
                    }
                    Err(err) => ApiReply::err(500, err),
                }
            }
            ApiEndpoint::ApproveList => match self.approvals.list() {
                Ok(cards) => ApiReply::ok(json!({ "approvals": cards })),
                Err(err) => ApiReply::err(500, err),
            },
            ApiEndpoint::ApproveStage => self.handle_approve_stage(body_bytes),
            ApiEndpoint::ApproveConfirm => self.handle_approve_confirm(body_bytes),
            ApiEndpoint::MuxTool(tool) => self.handle_mux_tool(tool, body_bytes),
            ApiEndpoint::ServiceCall { service, tool } => {
                self.handle_service_call(&service, &tool, body_bytes)
            }
            ApiEndpoint::Bye => ApiReply {
                status: 200,
                body: json!({ "ok": true, "shutting_down": true }),
                should_shutdown: true,
            },
        }
    }

    /// Policy-checked product Service RPC proxy (`POST /api/svc/<service>/<tool>`).
    fn handle_service_call(&self, service: &str, tool: &str, body_bytes: &[u8]) -> ApiReply {
        let context = format!("{service}/{tool}");
        let arguments = match parse_json_object_body(&context, body_bytes) {
            Ok(v) => v,
            Err(reply) => return reply,
        };

        let (socket_path, tier, effective) = match self.resolve_service_policy_and_socket(service) {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let (mut client, raw_tool) =
            match self.connect_and_find_tool(service, tool, &socket_path, tier, &effective) {
                Ok(v) => v,
                Err(reply) => return reply,
            };

        let must_prompt_user = matches!(tier, PolicyTier::PromptUser)
            || (service == "hardware" && is_privileged_hardware_action(tool, raw_tool.destructive));

        if must_prompt_user {
            let kind = ApprovalKind::ServiceCall {
                service: service.to_string(),
                tool: tool.to_string(),
                args_summary: summarize_service_args(&arguments),
                arguments,
            };
            return match self.approvals.stage(kind) {
                Ok(card) => ApiReply::ok(json!({
                    "ok": false,
                    "status": "prompt_user_required",
                    "approval_required": true,
                    "approval": card,
                })),
                Err(err) => ApiReply::err(400, err),
            };
        }

        match tier {
            PolicyTier::Allow | PolicyTier::ReadOnly => {
                match self.invoke_checked_tool(
                    service,
                    tool,
                    &socket_path,
                    &mut client,
                    &raw_tool.name,
                    arguments,
                ) {
                    Ok(result) => ApiReply::ok(result),
                    Err(reply) => reply,
                }
            }
            PolicyTier::PromptUser | PolicyTier::Off => ApiReply::forbidden(format!(
                "service '{service}' is disabled by mcp-policy.toml"
            )),
        }
    }

    fn resolve_service_policy_and_socket(
        &self,
        service: &str,
    ) -> Result<(PathBuf, PolicyTier, Arc<EffectiveConfig>), ApiReply> {
        // Built-in services cannot be shadowed or proxied as external AF_UNIX services.
        if matches!(service, "control" | "config" | "harness") {
            return Err(ApiReply::err(404, format!("unknown service '{service}'")));
        }

        let sockets = collect_service_sockets(&self.config_dir, &self.runtime_dir, &[]);
        let Some((socket_path, _source)) = sockets.get(service) else {
            return Err(ApiReply::err(404, format!("unknown service '{service}'")));
        };

        let lkg = LkgConfigStore::new(&self.config_dir, None);
        let effective = lkg
            .current()
            .map_err(|err| ApiReply::err(500, err.to_string()))?;
        if !effective.mcp_policy_valid {
            return Err(ApiReply::forbidden(
                "mcp-policy.toml is missing or invalid (fail-closed)",
            ));
        }

        let tier = effective.mcp_policy.effective_tier(service, None);
        if !tier.is_enabled() {
            return Err(ApiReply::forbidden(format!(
                "service '{service}' is disabled by mcp-policy.toml"
            )));
        }
        if service == "hardware"
            && effective
                .mcp_policy
                .services
                .hardware
                .as_ref()
                .is_some_and(|h| {
                    h.allow_factory_wipe || h.allow_firmware_flash || h.allow_vial_eeprom_write
                })
        {
            return Err(ApiReply::forbidden(
                "hardware policy violates fail-closed Pillar 5 invariants (allow_factory_wipe, allow_firmware_flash, and allow_vial_eeprom_write must be false)",
            ));
        }

        Ok((socket_path.clone(), tier, effective))
    }

    fn connect_and_find_tool(
        &self,
        service: &str,
        tool: &str,
        socket_path: &Path,
        tier: PolicyTier,
        effective: &EffectiveConfig,
    ) -> Result<(RpcClient, ServiceToolDef), ApiReply> {
        let mut client = RpcClient::connect(socket_path, self.svc_rpc_timeout)
            .map_err(|err| map_svc_ipc_error(service, tool, socket_path, &err))?;
        let desc = client
            .describe()
            .map_err(|err| map_svc_ipc_error(service, tool, socket_path, &err))?;

        let Some(raw_tool) = desc.tools.into_iter().find(|candidate| {
            normalize_wire_tool_name(service, &candidate.name)
                .is_some_and(|(_, action)| action == tool)
        }) else {
            return Err(ApiReply::err(
                404,
                format!("unknown tool '{tool}' for service '{service}'"),
            ));
        };

        let mux_allow_orch = effective
            .mcp_policy
            .services
            .mux
            .as_ref()
            .is_some_and(|m| m.allow_orchestrate);
        if is_hard_denied(
            service,
            tool,
            raw_tool.read_only,
            raw_tool.destructive,
            tier,
            mux_allow_orch,
        ) {
            return Err(ApiReply::forbidden(format!(
                "tool '{service}/{tool}' is denied by mcp-policy.toml"
            )));
        }

        Ok((client, raw_tool))
    }

    fn invoke_checked_tool(
        &self,
        service: &str,
        tool: &str,
        socket_path: &Path,
        client: &mut RpcClient,
        remote_name: &str,
        arguments: Value,
    ) -> Result<Value, ApiReply> {
        let res = client
            .call_tool(remote_name, arguments)
            .map_err(|err| map_svc_ipc_error(service, tool, socket_path, &err))?;
        let encoded =
            serde_json::to_vec(&res).map_err(|err| ApiReply::err(500, err.to_string()))?;
        if encoded.len() > self.svc_max_response_bytes {
            return Err(ApiReply::err(
                502,
                format!(
                    "{service}/{tool}: service RPC response ({} bytes) exceeded maximum size ({} bytes)",
                    encoded.len(),
                    self.svc_max_response_bytes
                ),
            ));
        }
        serde_json::from_slice(&encoded).map_err(|err| ApiReply::err(500, err.to_string()))
    }

    fn forward_approved_service_call(
        &self,
        service: &str,
        tool: &str,
        arguments: &Value,
    ) -> Result<Value, ApiReply> {
        let (socket_path, tier, effective) = self.resolve_service_policy_and_socket(service)?;
        let (mut client, raw_tool) =
            self.connect_and_find_tool(service, tool, &socket_path, tier, &effective)?;
        self.invoke_checked_tool(
            service,
            tool,
            &socket_path,
            &mut client,
            &raw_tool.name,
            arguments.clone(),
        )
    }

    /// Forwards one allowlisted tool to Mux's `control.sock` as `ctl/call`.
    fn handle_mux_tool(&self, tool: &str, body_bytes: &[u8]) -> ApiReply {
        let arguments = match parse_json_object_body(tool, body_bytes) {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let socket = match mux_control_socket(&self.config_dir) {
            Ok(path) => path,
            Err(err) => return ApiReply::err(500, err),
        };
        let reply = RpcClient::connect(&socket, MUX_RPC_TIMEOUT).and_then(|mut client| {
            client.call("ctl/call", json!({ "name": tool, "arguments": arguments }))
        });
        match reply {
            Ok(result) => ApiReply::ok(result),
            Err(IpcError::Rpc { message, .. }) => ApiReply::err(502, format!("{tool}: {message}")),
            Err(err) if mux_not_running(&err) => ApiReply::err(
                503,
                format!("OwO Mux is not running ({}): {err}", socket.display()),
            ),
            Err(err) => ApiReply::err(
                502,
                format!("{tool}: OwO Mux control socket {}: {err}", socket.display()),
            ),
        }
    }

    fn handle_config_set(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ConfigSetBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let file_name = req.file.trim();
        if matches!(file_name, "hotkeys" | "hotkeys.json") {
            return self.handle_helper_hotkeys_set(req.key.trim(), &req.value);
        }
        if matches!(file_name, "actions" | "actions.json") {
            return self.handle_helper_actions_set(req.key.trim(), &req.value);
        }

        let Some(file) = ConfigFile::from_name(file_name) else {
            return ApiReply::err(400, format!("unknown config file '{}'", req.file));
        };
        if file == ConfigFile::McpPolicy {
            return ApiReply::err(
                403,
                "mcp-policy.toml requires a Concept C Micro-Approval Card via /api/approve/stage",
            );
        }

        let Some(raw_val) = req.value.as_str() else {
            return ApiReply::err(
                400,
                "invalid JSON body: 'value' must be a string for TOML config files",
            );
        };

        let key = req.key.trim();
        let is_theme_preset = file == ConfigFile::Owo && key == "theme.preset";
        let value = if is_theme_preset {
            match normalize_theme_preset(raw_val) {
                Some(norm) => norm.to_string(),
                None => return ApiReply::err(400, format!("unknown theme preset '{raw_val}'")),
            }
        } else {
            raw_val.to_string()
        };

        match set_config_key(&self.config_dir, file, key, &value) {
            Ok(_) => {
                if is_theme_preset {
                    self.propagate_theme_to_mux(&value);
                    self.propagate_theme_to_speak(&value);
                }
                ApiReply::ok(json!({
                    "ok": true,
                    "file": file.filename(),
                    "key": key,
                    "value": value,
                }))
            }
            Err(err) => ApiReply::err(400, err.to_string()),
        }
    }

    fn handle_helper_hotkeys_set(&self, key: &str, value: &Value) -> ApiReply {
        if !key.is_empty() && key != "hotkeys" {
            return ApiReply::err(
                400,
                format!("unsupported hotkeys.json key '{key}' (pass whole hotkeys object)"),
            );
        }
        let raw = match value {
            Value::Object(_) => match serde_json::to_string(value) {
                Ok(s) => s,
                Err(err) => return ApiReply::err(400, err.to_string()),
            },
            Value::String(s) => s.clone(),
            _ => {
                return ApiReply::err(
                    400,
                    "hotkeys.json requires a JSON object or JSON-encoded string",
                );
            }
        };
        let proposed = match parse_and_validate_helper_hotkeys(&raw) {
            Ok(cfg) => cfg,
            Err(err) => return ApiReply::err(400, err.to_string()),
        };

        match write_helper_hotkeys(&self.config_dir, &proposed) {
            Ok(_) => ApiReply::ok(json!({
                "ok": true,
                "file": HELPER_HOTKEYS_FILENAME,
                "hotkeys": proposed,
            })),
            Err(err) => ApiReply::err(400, err.to_string()),
        }
    }

    fn handle_mux_apps_list(&self) -> ApiReply {
        let lkg = LkgConfigStore::new(&self.config_dir, None);
        match lkg.current() {
            Ok(eff) => {
                let apps = eff
                    .mux
                    .as_ref()
                    .map(|m| m.apps().clone())
                    .unwrap_or_default();
                ApiReply::ok(json!({ "apps": apps }))
            }
            Err(err) => ApiReply::err(500, err.to_string()),
        }
    }

    fn handle_mux_apps_set(&self, body_bytes: &[u8]) -> ApiReply {
        let req: MuxAppSetBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let preset = MuxAppPreset {
            title: req.title,
            command: req.command,
            args: req.args,
            bundle_id: req.bundle_id,
            app_name: req.app_name,
            folder: req.folder,
            dock: req.dock,
        };
        match upsert_mux_app(&self.config_dir, &req.id, &preset) {
            Ok(_) => ApiReply::ok(json!({
                "ok": true,
                "id": req.id,
                "preset": preset,
            })),
            Err(err) => ApiReply::err(400, err.to_string()),
        }
    }

    fn handle_helper_actions_set(&self, key: &str, value: &Value) -> ApiReply {
        if !key.is_empty() && key != "actions" {
            return ApiReply::err(
                400,
                format!("unsupported actions.json key '{key}' (pass whole actions array)"),
            );
        }
        let raw = match value {
            Value::Array(_) => match serde_json::to_string(value) {
                Ok(s) => s,
                Err(err) => return ApiReply::err(400, err.to_string()),
            },
            Value::String(s) => s.clone(),
            _ => {
                return ApiReply::err(
                    400,
                    "actions.json requires a JSON array or JSON-encoded string",
                );
            }
        };
        let proposed = match parse_and_validate_helper_actions(&raw) {
            Ok(entries) => entries,
            Err(err) => return ApiReply::err(400, err.to_string()),
        };

        match try_write_helper_actions_if_ungated(&self.config_dir, &proposed) {
            Ok(HelperActionsWriteOutcome::Applied(_)) => ApiReply::ok(json!({
                "ok": true,
                "file": HELPER_ACTIONS_FILENAME,
                "actions": proposed,
            })),
            Ok(HelperActionsWriteOutcome::ApprovalRequired(_)) => match self
                .approvals
                .stage(ApprovalKind::HelperActionsSet { actions: proposed })
            {
                Ok(card) => ApiReply::ok(json!({
                    "ok": false,
                    "status": "prompt_user_required",
                    "approval_required": true,
                    "approval": card,
                })),
                Err(err) => ApiReply::err(400, err),
            },
            Err(err) => ApiReply::err(400, err.to_string()),
        }
    }

    fn handle_mux_apps_remove(&self, body_bytes: &[u8]) -> ApiReply {
        let req: MuxAppRemoveBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        match remove_mux_app(&self.config_dir, &req.id) {
            Ok(_) => ApiReply::ok(json!({
                "ok": true,
                "id": req.id,
                "removed": true,
            })),
            Err(err) => ApiReply::err(400, err.to_string()),
        }
    }

    fn handle_theme_get(&self) -> ApiReply {
        let active_preset = self.current_theme_preset();
        let presets = serde_json::from_str::<Value>(THEMES_JSON)
            .ok()
            .and_then(|v| v.get("presets").cloned())
            .unwrap_or_else(|| json!([]));
        ApiReply::ok(json!({
            "active_preset": active_preset,
            "presets": presets,
        }))
    }

    /// Best-effort push of a canonical theme preset to a running OwO Mux over `control.sock`.
    fn propagate_theme_to_mux(&self, preset: &str) {
        if let Ok(payload) = serde_json::to_vec(&json!({ "theme_preset": preset })) {
            let _ = self.handle_mux_tool("update_settings", &payload);
        }
    }

    /// Best-effort push of a canonical theme preset to a running OwO Speak over `control.sock`.
    fn propagate_theme_to_speak(&self, preset: &str) {
        let sockets = collect_service_sockets(&self.config_dir, &self.runtime_dir, &[]);
        let Some((socket_path, _source)) = sockets.get("speak") else {
            return;
        };
        let Ok((mut stream, _creds)) = connect_verified(socket_path, SPEAK_THEME_PUSH_TIMEOUT)
        else {
            return;
        };
        let payload = json!({ "op": "theme.set", "preset": preset });
        if write_frame(&mut stream, &payload).is_ok() {
            let mut reader = BufReader::new(stream);
            let _ = read_frame_bytes(&mut reader);
        }
    }

    fn handle_theme_set(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ThemeSetBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let Some(preset) = normalize_theme_preset(&req.preset) else {
            return ApiReply::err(400, format!("unknown theme preset '{}'", req.preset));
        };
        match set_config_key(&self.config_dir, ConfigFile::Owo, "theme.preset", preset) {
            Ok(_) => {
                self.propagate_theme_to_mux(preset);
                self.propagate_theme_to_speak(preset);
                ApiReply::ok(json!({
                    "ok": true,
                    "active_preset": preset,
                }))
            }
            Err(err) => ApiReply::err(400, err.to_string()),
        }
    }

    fn handle_approve_stage(&self, body_bytes: &[u8]) -> ApiReply {
        let kind: ApprovalKind = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return ApiReply::err(400, format!("invalid approval stage payload: {err}"));
            }
        };
        match self.approvals.stage(kind) {
            Ok(card) => ApiReply::ok(json!({ "approval": card })),
            Err(err) => ApiReply::err(400, err),
        }
    }

    fn handle_approve_confirm(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ApproveConfirmBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return ApiReply::err(400, format!("invalid approval confirm payload: {err}"));
            }
        };
        let mut svc_err_reply: Option<ApiReply> = None;
        match self.approvals.resolve_with_service_caller(
            &req.id,
            req.decision,
            &self.config_dir,
            |service, tool, arguments| match self
                .forward_approved_service_call(service, tool, arguments)
            {
                Ok(val) => Ok(val),
                Err(reply) => {
                    let msg = reply
                        .body
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("service call failed")
                        .to_string();
                    svc_err_reply = Some(reply);
                    Err(msg)
                }
            },
        ) {
            Ok(resolution) => match resolution.service_result {
                Some(result) => ApiReply::ok(json!({
                    "approval": resolution.card,
                    "result": result,
                })),
                None => ApiReply::ok(json!({ "approval": resolution.card })),
            },
            Err(err) => {
                if let Some(reply) = svc_err_reply {
                    reply
                } else if err.starts_with(PRESENCE_CHECK_FAILED_PREFIX) {
                    ApiReply::forbidden(err)
                } else {
                    ApiReply::err(400, err)
                }
            }
        }
    }
}

/// Resolves Mux's `control.sock` the way Mux does: `[mcp].socket_path` in `mux.toml`, else the default.
fn mux_control_socket(config_dir: &Path) -> Result<PathBuf, String> {
    let mux_toml = ConfigFile::Mux.path_in(config_dir);
    let configured = match read_secure_string(&mux_toml) {
        Ok((text, _)) => text
            .parse::<toml_edit::DocumentMut>()
            .map_err(|err| format!("cannot parse {}: {err}", mux_toml.display()))?
            .get("mcp")
            .and_then(|mcp| mcp.get("socket_path"))
            .and_then(|item| item.as_str())
            .map(str::to_owned),
        Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(format!("cannot read {}: {err}", mux_toml.display())),
    };
    expand_config_path(configured.as_deref().unwrap_or(DEFAULT_MUX_CONTROL_SOCKET))
        .map_err(|err| format!("invalid OwO Mux control socket path: {err}"))
}

fn parse_json_object_body(context: &str, body_bytes: &[u8]) -> Result<Value, ApiReply> {
    if body_bytes.trim_ascii().is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(body_bytes) {
        Ok(obj @ Value::Object(_)) => Ok(obj),
        Ok(_) => Err(ApiReply::err(
            400,
            format!("{context}: arguments must be a JSON object"),
        )),
        Err(err) => Err(ApiReply::err(
            400,
            format!("{context}: invalid JSON body: {err}"),
        )),
    }
}

fn mux_not_running(err: &IpcError) -> bool {
    matches!(err, IpcError::Io { source, .. }
        if matches!(source.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused))
}

fn ipc_is_timeout(err: &IpcError) -> bool {
    match err {
        IpcError::StreamIo(source) | IpcError::Io { source, .. } => {
            matches!(source.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
        }
        _ => false,
    }
}

fn map_svc_ipc_error(service: &str, tool: &str, socket_path: &Path, err: &IpcError) -> ApiReply {
    if ipc_is_timeout(err) {
        return ApiReply::err(
            504,
            format!("{service}/{tool}: service RPC timed out: {err}"),
        );
    }
    if mux_not_running(err) {
        return ApiReply::err(
            503,
            format!(
                "OwO service '{service}' is not running ({}): {err}",
                socket_path.display()
            ),
        );
    }
    match err {
        IpcError::FrameTooLarge { max_bytes } => ApiReply::err(
            502,
            format!("{service}/{tool}: service RPC response exceeded {max_bytes}-byte limit"),
        ),
        IpcError::Rpc { code, message } => ApiReply::err(
            502,
            format!("{service}/{tool}: RPC error ({code}): {message}"),
        ),
        other => ApiReply::err(
            502,
            format!(
                "{service}/{tool}: service socket {}: {other}",
                socket_path.display()
            ),
        ),
    }
}

/// True for Mux calls Mux gates as orchestrate tier: hosts, add-ons, and agent permission bypass.
#[must_use]
pub fn mux_call_is_orchestrate(tool: &str, body: &[u8]) -> bool {
    matches!(
        tool,
        "add_remote_host" | "remove_remote_host" | "manage_addon"
    ) || (tool == "update_settings"
        && serde_json::from_slice::<Value>(body)
            .map_or(true, |v| v.get("dangerously_skip_permissions").is_some()))
}
