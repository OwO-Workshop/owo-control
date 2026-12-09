//! Transport-agnostic JSON API router shared by `AF_UNIX` and `127.0.0.1` `owo ui` transports.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufReader, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_config::{
    ConfigError, ConfigFile, EffectiveConfig, HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME,
    HelperActionsWriteOutcome, LkgConfigStore, MuxAppPreset, PolicyTier, current_euid,
    detect_secret_in_str, ensure_secure_dir, expand_config_path, parse_and_validate_helper_actions,
    parse_and_validate_helper_hotkeys, read_secure_string, remove_mux_app, scan_json_for_secrets,
    set_config_key, try_write_helper_actions_if_ungated, upsert_mux_app, validate_no_traversal,
    verify_dir_permissions, write_helper_hotkeys,
};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, CommandInvokeParams, CommandInvokeResult, CtlError,
    ErrorCode, ThemePreset, ThemeSetParams, ThemeSetResult, is_valid_command_name,
};
use owo_ipc::{
    IpcError, RpcClient, ServiceToolDef, connect_verified, read_frame_bytes, write_frame,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::discovery::{SOCKET_PROBE_TIMEOUT, collect_service_sockets};
use crate::install::InstallPaths;
use crate::mcp::{
    connect_owod_client, is_clean_owod_fallback, is_hard_denied, is_privileged_hardware_action,
    normalize_wire_tool_name, owod_call_typed,
};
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

/// Maximum number of redacted entries returned by `GET /api/console/stream` (`OWOD.md` §4.2).
const CONSOLE_STREAM_LIMIT: usize = 256;

/// Hard byte cap on redacted metadata previews in Control Console rows (`OWOD.md` §4.2).
const CONSOLE_PREVIEW_MAX_BYTES: usize = 512;

const CONSOLE_SENSITIVE_KEY_FRAGMENTS: [&str; 7] = [
    "token",
    "approval_token",
    "secret",
    "password",
    "api_key",
    "access_code",
    "authorization",
];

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
#[serde(deny_unknown_fields)]
struct WorkspaceSaveBody {
    slug: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceSlugBody {
    slug: String,
}

/// Directory name under `<config_dir>` holding declarative workspace preset TOML files.
const WORKSPACES_DIR_NAME: &str = "workspaces";

/// Maximum length of a workspace preset slug (`[a-z0-9][a-z0-9_-]{0,63}`).
const MAX_WORKSPACE_SLUG_BYTES: usize = 64;

/// Maximum Unicode scalar length of a workspace preset label.
const MAX_WORKSPACE_LABEL_CHARS: usize = 128;

/// Validates a workspace preset slug strictly matching `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn validate_workspace_slug(raw: &str) -> Result<&str, String> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_WORKSPACE_SLUG_BYTES {
        return Err(format!(
            "invalid workspace preset slug '{raw}': expected 1..={MAX_WORKSPACE_SLUG_BYTES} chars matching [a-z0-9][a-z0-9_-]*"
        ));
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if first_ok && rest_ok {
        Ok(raw)
    } else {
        Err(format!(
            "invalid workspace preset slug '{raw}': expected [a-z0-9][a-z0-9_-]{{0,63}}"
        ))
    }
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleInvokeBody {
    command: String,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    approval_token: Option<String>,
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
            ApiEndpoint::MuxWorkspacesList => self.handle_mux_workspaces_list(),
            ApiEndpoint::MuxWorkspacesSave => self.handle_mux_workspaces_save(body_bytes),
            ApiEndpoint::MuxWorkspacesLaunch => self.handle_mux_workspaces_launch(body_bytes),
            ApiEndpoint::MuxWorkspacesDelete => self.handle_mux_workspaces_delete(body_bytes),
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
            ApiEndpoint::ConsoleStream => self.handle_console_stream(),
            ApiEndpoint::ConsoleInvoke => self.handle_console_invoke(body_bytes),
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
        self.forward_mux_tool(tool, arguments)
    }

    fn forward_mux_tool(&self, tool: &str, arguments: Value) -> ApiReply {
        let socket = match mux_control_socket(&self.config_dir, &self.runtime_dir) {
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

        if is_theme_preset {
            return match self.apply_theme_preset(&value) {
                Ok(()) => ApiReply::ok(json!({
                    "ok": true,
                    "file": file.filename(),
                    "key": key,
                    "value": value,
                })),
                Err(reply) => reply,
            };
        }

        match set_config_key(&self.config_dir, file, key, &value) {
            Ok(_) => ApiReply::ok(json!({
                "ok": true,
                "file": file.filename(),
                "key": key,
                "value": value,
            })),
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

    fn handle_mux_workspaces_list(&self) -> ApiReply {
        let dir = self.config_dir.join(WORKSPACES_DIR_NAME);
        if let Err(err) = validate_no_traversal(&dir) {
            return ApiReply::err(400, err.to_string());
        }
        match fs::symlink_metadata(&dir) {
            Ok(_) => {
                if let Err(err) = verify_dir_permissions(&dir) {
                    return ApiReply::err(400, err.to_string());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return ApiReply::ok(json!({ "presets": [], "warnings": [] }));
            }
            Err(err) => {
                return ApiReply::err(
                    500,
                    format!(
                        "cannot inspect workspaces directory {}: {err}",
                        dir.display()
                    ),
                );
            }
        }

        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                return ApiReply::err(
                    500,
                    format!("cannot read workspaces directory {}: {err}", dir.display()),
                );
            }
        };

        let mut presets: Vec<(String, Value)> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    warnings.push(format!("failed to read directory entry: {err}"));
                    continue;
                }
            };
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(slug) = name_str.strip_suffix(".toml") else {
                continue;
            };
            if let Err(err) = validate_workspace_slug(slug) {
                warnings.push(format!("skipped '{name_str}': {err}"));
                continue;
            }
            let path = dir.join(name_str);
            let raw = match read_secure_string(&path) {
                Ok((text, _)) => text,
                Err(err) => {
                    warnings.push(format!("skipped '{name_str}': {err}"));
                    continue;
                }
            };
            match parse_workspace_preset_summary(slug, &raw) {
                Ok(summary) => presets.push((slug.to_string(), summary)),
                Err(err) => warnings.push(format!("skipped '{name_str}': {err}")),
            }
        }

        presets.sort_by(|a, b| a.0.cmp(&b.0));
        let ordered: Vec<Value> = presets.into_iter().map(|(_, v)| v).collect();
        ApiReply::ok(json!({
            "presets": ordered,
            "warnings": warnings,
        }))
    }

    fn handle_mux_workspaces_save(&self, body_bytes: &[u8]) -> ApiReply {
        let req: WorkspaceSaveBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let slug = match validate_workspace_slug(req.slug.trim()) {
            Ok(s) => s,
            Err(err) => return ApiReply::err(400, err),
        };
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(l) = label
            && l.chars().count() > MAX_WORKSPACE_LABEL_CHARS
        {
            return ApiReply::err(
                400,
                format!("workspace preset label exceeds {MAX_WORKSPACE_LABEL_CHARS} characters"),
            );
        }
        let args = match label {
            Some(l) => json!({ "slug": slug, "label": l }),
            None => json!({ "slug": slug }),
        };
        self.forward_mux_tool("save_preset", args)
    }

    fn handle_mux_workspaces_launch(&self, body_bytes: &[u8]) -> ApiReply {
        let req: WorkspaceSlugBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let slug = match validate_workspace_slug(req.slug.trim()) {
            Ok(s) => s,
            Err(err) => return ApiReply::err(400, err),
        };
        self.forward_mux_tool("launch_preset", json!({ "slug": slug }))
    }

    fn handle_mux_workspaces_delete(&self, body_bytes: &[u8]) -> ApiReply {
        let req: WorkspaceSlugBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let slug = match validate_workspace_slug(req.slug.trim()) {
            Ok(s) => s,
            Err(err) => return ApiReply::err(400, err),
        };
        let dir = self.config_dir.join(WORKSPACES_DIR_NAME);
        if let Err(err) = validate_no_traversal(&dir) {
            return ApiReply::err(400, err.to_string());
        }
        match fs::symlink_metadata(&dir) {
            Ok(_) => {
                if let Err(err) = verify_dir_permissions(&dir) {
                    return ApiReply::err(400, err.to_string());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return ApiReply::err(404, format!("workspace preset '{slug}' not found"));
            }
            Err(err) => {
                return ApiReply::err(
                    500,
                    format!(
                        "cannot inspect workspaces directory {}: {err}",
                        dir.display()
                    ),
                );
            }
        }

        let target = dir.join(format!("{slug}.toml"));
        if let Err(err) = validate_no_traversal(&target) {
            return ApiReply::err(400, err.to_string());
        }
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return ApiReply::err(404, format!("workspace preset '{slug}' not found"));
            }
            Err(err) => {
                return ApiReply::err(
                    500,
                    format!(
                        "cannot inspect workspace preset {}: {err}",
                        target.display()
                    ),
                );
            }
        };
        if meta.file_type().is_symlink() {
            return ApiReply::err(
                400,
                format!(
                    "refusing to delete symlinked workspace preset {}",
                    target.display()
                ),
            );
        }
        if !meta.is_file() {
            return ApiReply::err(
                400,
                format!(
                    "workspace preset target {} is not a regular file",
                    target.display()
                ),
            );
        }
        let expected_uid = current_euid();
        let mode = meta.mode() & 0o7777;
        if meta.uid() != expected_uid || (mode & 0o077) != 0 {
            return ApiReply::err(
                400,
                format!(
                    "refusing to delete workspace preset {} with insecure permissions (mode {:04o}, must be 0600 owned by current user)",
                    target.display(),
                    mode
                ),
            );
        }

        match fs::remove_file(&target) {
            Ok(()) => ApiReply::ok(json!({
                "ok": true,
                "slug": slug,
                "deleted": true,
            })),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                ApiReply::err(404, format!("workspace preset '{slug}' not found"))
            }
            Err(err) => ApiReply::err(
                500,
                format!("failed to delete workspace preset '{slug}': {err}"),
            ),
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

    /// Routes theme changes through `owod` `theme.set` for `< 5 ms` fan-out, retaining
    /// `propagate_theme_to_mux` / `propagate_theme_to_speak` strictly for unmigrated products
    /// or when `owod` is absent (`OWOD.md` §4.2, Wave 4b retirement).
    fn apply_theme_preset(&self, preset: &str) -> Result<(), ApiReply> {
        let preset_enum: Option<ThemePreset> =
            serde_json::from_value(Value::String(preset.to_owned())).ok();

        if let Some(theme_preset) = preset_enum {
            let owod_res = connect_owod_client(
                &self.runtime_dir,
                "owo-ui",
                "origin:ui",
                SOCKET_PROBE_TIMEOUT,
            )
            .and_then(|mut client| {
                let params = ThemeSetParams {
                    preset: theme_preset,
                    follow_system: None,
                    accent_hex: None,
                    generation: None,
                    blake3: None,
                };
                owod_call_typed::<_, ThemeSetResult>(&mut client, "theme.set", &params)
            });

            match owod_res {
                Ok(res) => {
                    // Ensure `self.config_dir/owo.toml` is persisted even if `owod` ran against
                    // a different config dir in tests, and push only to unmigrated legacy apps.
                    let _ =
                        set_config_key(&self.config_dir, ConfigFile::Owo, "theme.preset", preset);
                    if !res.notified_services.iter().any(|s| s == "mux") {
                        self.propagate_theme_to_mux(preset);
                    }
                    if !res.notified_services.iter().any(|s| s == "speak") {
                        self.propagate_theme_to_speak(preset);
                    }
                    return Ok(());
                }
                Err(err) if is_clean_owod_fallback(&err) => {
                    // Pillar 1 standalone fallback when `owod` is absent/draining.
                }
                Err(err) => {
                    // Fail closed on security/policy/permission denials.
                    return Err(ApiReply::forbidden(format!(
                        "theme.set rejected by owod: {err}"
                    )));
                }
            }
        }

        set_config_key(&self.config_dir, ConfigFile::Owo, "theme.preset", preset)
            .map_err(|err| ApiReply::err(400, err.to_string()))?;
        self.propagate_theme_to_mux(preset);
        self.propagate_theme_to_speak(preset);
        Ok(())
    }

    fn handle_theme_set(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ThemeSetBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let Some(preset) = normalize_theme_preset(&req.preset) else {
            return ApiReply::err(400, format!("unknown theme preset '{}'", req.preset));
        };
        match self.apply_theme_preset(preset) {
            Ok(()) => ApiReply::ok(json!({
                "ok": true,
                "active_preset": preset,
            })),
            Err(reply) => reply,
        }
    }

    /// `GET /api/console/stream`: returns the redacted 256-entry control-plane stream and
    /// live `abilities.get` catalog for the Control Console / Mini-Terminal panel (`OWOD.md` §4.2).
    fn handle_console_stream(&self) -> ApiReply {
        let entries = read_redacted_console_entries(&self.runtime_dir);
        let (owod_connected, abilities) = match connect_owod_client(
            &self.runtime_dir,
            "owo-ui",
            "origin:ui",
            SOCKET_PROBE_TIMEOUT,
        )
        .and_then(|mut client| {
            owod_call_typed::<_, AbilitiesGetResult>(
                &mut client,
                "abilities.get",
                &AbilitiesGetParams {
                    service_id: None,
                    include_offline: false,
                },
            )
        }) {
            Ok(res) => {
                let mut catalog = Vec::new();
                for prod in res.products {
                    if !prod.online {
                        continue;
                    }
                    for cmd in prod.abilities.commands {
                        catalog.push(json!({
                            "command": cmd.name,
                            "service_id": prod.service_id,
                            "description": cmd.description,
                            "risk_tier": cmd.risk_tier,
                            "requires_approval": cmd.requires_approval,
                            "input_schema": cmd.input_schema,
                        }));
                    }
                }
                (true, catalog)
            }
            Err(_) => (false, Vec::new()),
        };

        ApiReply::ok(json!({
            "owod_connected": owod_connected,
            "entries": entries,
            "abilities": abilities,
        }))
    }

    /// `POST /api/console/invoke`: typed `command.invoke` dispatcher (`CallerOrigin::HumanUi`),
    /// enforcing `RULE-036` secret scanning, `mcp-policy.toml`, and Pillar 5 `APPROVAL_REQUIRED`
    /// staging with zero shell execution (`OWOD.md` §4.2).
    fn handle_console_invoke(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ConsoleInvokeBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid console invoke body: {err}")),
        };
        let command = req.command.trim();
        if !is_valid_command_name(command) {
            return ApiReply::err(
                400,
                format!("invalid command '{command}' (expected '<service_id>.<action>')"),
            );
        }
        let args_val = if req.arguments.is_null() {
            json!({})
        } else if req.arguments.is_object() {
            req.arguments
        } else {
            return ApiReply::err(400, "console invoke 'arguments' must be a JSON object");
        };

        // Fail-closed RULE-036 secret scan before any socket I/O or logging.
        if scan_json_for_secrets("console.invoke", &args_val).is_err() {
            return ApiReply {
                status: 400,
                body: json!({
                    "ok": false,
                    "code": "SECRET_REJECTED",
                    "error": "Payload rejected by RULE-036 secret scanner.",
                }),
                should_shutdown: false,
            };
        }

        let args_map = args_val.as_object().cloned().unwrap_or_default();
        let owod_res = connect_owod_client(
            &self.runtime_dir,
            "owo-ui",
            "origin:ui",
            self.svc_rpc_timeout,
        )
        .and_then(|mut client| {
            let params = CommandInvokeParams {
                command: command.to_owned(),
                arguments: args_map,
                timeout_ms: Some(self.svc_rpc_timeout.as_millis() as u64),
                approval_token: req.approval_token.clone(),
            };
            owod_call_typed::<_, CommandInvokeResult>(&mut client, "command.invoke", &params)
        });

        match owod_res {
            Ok(res) => ApiReply::ok(json!({
                "ok": true,
                "command": res.command,
                "service_id": res.service_id,
                "duration_ms": res.duration_ms,
                "output": redact_console_value(&Value::Object(res.output)),
            })),
            Err(CtlError::Remote(err)) if err.code == ErrorCode::ApprovalRequired => ApiReply {
                status: 202,
                body: json!({
                    "ok": false,
                    "code": "APPROVAL_REQUIRED",
                    "approval_id": err.approval_id,
                    "ui_surface": "approve",
                    "error": err.message,
                    "data": err.data,
                }),
                should_shutdown: false,
            },
            Err(err) if is_clean_owod_fallback(&err) => {
                self.console_invoke_standalone(command, &args_val)
            }
            Err(CtlError::Remote(err)) => {
                let code_str = serde_json::to_value(err.code)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| format!("{:?}", err.code));
                let status = match err.code {
                    ErrorCode::PolicyDenied
                    | ErrorCode::PtyAncestryDenied
                    | ErrorCode::Unauthorized => 403,
                    ErrorCode::MethodNotFound => 404,
                    ErrorCode::RateLimited => 429,
                    ErrorCode::SecretRejected
                    | ErrorCode::InvalidParams
                    | ErrorCode::JsonDepthExceeded
                    | ErrorCode::FrameTooLarge => 400,
                    _ => 502,
                };
                ApiReply {
                    status,
                    body: json!({
                        "ok": false,
                        "code": code_str,
                        "error": err.message,
                    }),
                    should_shutdown: false,
                }
            }
            Err(err) => ApiReply {
                status: 403,
                body: json!({
                    "ok": false,
                    "code": "UNAUTHORIZED",
                    "error": err.to_string(),
                }),
                should_shutdown: false,
            },
        }
    }

    /// Standalone fallback for `POST /api/console/invoke` when `owod` is absent.
    /// Enforces `mcp-policy.toml`, Pillar 5 `APPROVAL_REQUIRED` staging, and `RULE-036` redaction.
    fn console_invoke_standalone(&self, command: &str, args_val: &Value) -> ApiReply {
        let Some((service, action)) = command.split_once('.') else {
            return ApiReply::err(400, format!("invalid command '{command}'"));
        };

        let lkg = LkgConfigStore::new(&self.config_dir, None);
        let Ok(effective) = lkg.current() else {
            return ApiReply {
                status: 403,
                body: json!({
                    "ok": false,
                    "code": "POLICY_DENIED",
                    "error": "Failed to load mcp-policy.toml (fail-closed).",
                }),
                should_shutdown: false,
            };
        };
        if !effective.mcp_policy_valid {
            return ApiReply {
                status: 403,
                body: json!({
                    "ok": false,
                    "code": "POLICY_DENIED",
                    "error": "mcp-policy.toml is invalid or insecure (fail-closed).",
                }),
                should_shutdown: false,
            };
        }
        let tier = effective.mcp_policy.effective_tier(service, None);
        if !tier.is_enabled() {
            return ApiReply {
                status: 403,
                body: json!({
                    "ok": false,
                    "code": "POLICY_DENIED",
                    "error": format!("Service '{service}' is disabled by mcp-policy.toml."),
                }),
                should_shutdown: false,
            };
        }

        if tier == PolicyTier::PromptUser
            || (service == "hardware" && is_privileged_hardware_action(action, false))
        {
            match self.approvals.stage(ApprovalKind::ServiceCall {
                service: service.to_owned(),
                tool: action.to_owned(),
                args_summary: summarize_service_args(args_val),
                arguments: args_val.clone(),
            }) {
                Ok(card) => {
                    append_redacted_console_entry(
                        &self.runtime_dir,
                        service,
                        command,
                        "prompt_user",
                        "staged",
                        false,
                        Some("APPROVAL_REQUIRED"),
                        args_val,
                    );
                    return ApiReply {
                        status: 202,
                        body: json!({
                            "ok": false,
                            "code": "APPROVAL_REQUIRED",
                            "approval_id": card.id,
                            "ui_surface": "approve",
                            "error": format!("Action '{command}' requires approval in owo ui approve."),
                        }),
                        should_shutdown: false,
                    };
                }
                Err(err) => return ApiReply::err(400, err),
            }
        }

        let (socket_path, tier, effective) = match self.resolve_service_policy_and_socket(service) {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let (mut client, raw_tool) =
            match self.connect_and_find_tool(service, action, &socket_path, tier, &effective) {
                Ok(v) => v,
                Err(reply) => return reply,
            };
        match self.invoke_checked_tool(
            service,
            action,
            &socket_path,
            &mut client,
            &raw_tool.name,
            args_val.clone(),
        ) {
            Ok(output) => {
                let redacted = redact_console_value(&output);
                append_redacted_console_entry(
                    &self.runtime_dir,
                    service,
                    command,
                    "allow",
                    "direct",
                    true,
                    None,
                    args_val,
                );
                ApiReply::ok(json!({
                    "ok": true,
                    "command": command,
                    "service_id": service,
                    "duration_ms": 0,
                    "output": redacted,
                }))
            }
            Err(reply) => reply,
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

/// Resolves Mux's `control.sock` in strict priority order (closes GAP-2):
/// 1. Explicit `[mcp].socket_path` in `mux.toml` (when configured).
/// 2. Canonical `<runtime_dir>/mux/control.sock` (`~/Library/Application Support/owo/mux/control.sock`).
/// 3. 1-release compat `<runtime_dir>/../owo-mux/control.sock` (only if canonical is absent and compat exists).
fn mux_control_socket(config_dir: &Path, runtime_dir: &Path) -> Result<PathBuf, String> {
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
    if let Some(explicit) = configured {
        return expand_config_path(&explicit)
            .map_err(|err| format!("invalid OwO Mux control socket path: {err}"));
    }

    let canonical = runtime_dir.join("mux").join("control.sock");
    if fs::symlink_metadata(&canonical).is_ok() {
        return Ok(canonical);
    }
    if let Some(compat) = runtime_dir
        .parent()
        .map(|p| p.join("owo-mux").join("control.sock"))
        && fs::symlink_metadata(&compat).is_ok()
    {
        return Ok(compat);
    }
    Ok(canonical)
}

/// Recursively redacts sensitive keys and secret-matching strings to `"[REDACTED]"` (`RULE-036`).
#[must_use]
fn redact_console_value(value: &Value) -> Value {
    match value {
        Value::String(s) => {
            if detect_secret_in_str(s).is_some() {
                Value::String("[REDACTED]".to_owned())
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_console_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if CONSOLE_SENSITIVE_KEY_FRAGMENTS
                    .iter()
                    .any(|frag| lower.contains(frag))
                    || detect_secret_in_str(k).is_some()
                {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k.clone(), redact_console_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    }
}

fn truncate_console_preview(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &raw[..end])
}

/// Reads the last `CONSOLE_STREAM_LIMIT` (`256`) redacted entries from `<runtime_dir>/mcp/audit.jsonl`.
fn read_redacted_console_entries(runtime_dir: &Path) -> Vec<Value> {
    let audit_path = runtime_dir.join("mcp").join("audit.jsonl");
    let Ok((raw, _)) = read_secure_string(&audit_path) else {
        return Vec::new();
    };
    let mut ring: VecDeque<Value> = VecDeque::with_capacity(CONSOLE_STREAM_LIMIT);
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let mut redacted = redact_console_value(&parsed);
        if let Value::Object(ref mut obj) = redacted
            && let Some(Value::String(prev)) = obj.get("preview")
        {
            let bounded = truncate_console_preview(prev, CONSOLE_PREVIEW_MAX_BYTES);
            obj.insert("preview".to_owned(), Value::String(bounded));
        }
        if ring.len() >= CONSOLE_STREAM_LIMIT {
            let _ = ring.pop_front();
        }
        ring.push_back(redacted);
    }
    ring.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn append_redacted_console_entry(
    runtime_dir: &Path,
    service_id: &str,
    command: &str,
    decision: &str,
    approval_state: &str,
    ok: bool,
    error_code: Option<&str>,
    args_val: &Value,
) {
    let path = runtime_dir.join("mcp").join("audit.jsonl");
    let Some(parent) = path.parent() else {
        return;
    };
    if ensure_secure_dir(parent).is_err() {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return;
    }
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let preview_str =
        serde_json::to_string(&redact_console_value(args_val)).unwrap_or_else(|_| "{}".to_owned());
    let entry = json!({
        "ts_ms": ts_ms,
        "method": "command.invoke",
        "service_id": service_id,
        "command": command,
        "pid": std::process::id(),
        "caller_origin": "HumanUi",
        "decision": decision,
        "approval_state": approval_state,
        "duration_ms": 0,
        "ok": ok,
        "error_code": error_code,
        "preview": truncate_console_preview(&preview_str, CONSOLE_PREVIEW_MAX_BYTES),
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

fn parse_workspace_preset_summary(slug: &str, raw: &str) -> Result<Value, String> {
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|err| format!("invalid TOML: {err}"))?;

    let label = doc
        .get("label")
        .and_then(|item| item.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(slug);

    let mut include: Vec<String> = Vec::new();
    if let Some(arr) = doc.get("include").and_then(|item| item.as_array()) {
        for elem in arr {
            if let Some(s) = elem.as_str() {
                include.push(s.to_string());
            }
        }
    }

    let mut session_count: usize = 0;
    let mut host_counts: Vec<(String, usize)> = Vec::new();
    if let Some(tables) = doc
        .get("sessions")
        .and_then(|item| item.as_array_of_tables())
    {
        for table in tables {
            session_count = session_count.saturating_add(1);
            let host = table
                .get("host")
                .and_then(|item| item.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local");
            if let Some((_, count)) = host_counts.iter_mut().find(|(h, _)| h == host) {
                *count = count.saturating_add(1);
            } else {
                host_counts.push((host.to_string(), 1));
            }
        }
    }

    let host_summary = host_counts
        .iter()
        .map(|(h, c)| format!("{h} ({c})"))
        .collect::<Vec<_>>()
        .join(", ");
    let hosts: Vec<Value> = host_counts
        .into_iter()
        .map(|(host, count)| json!({ "host": host, "count": count }))
        .collect();

    Ok(json!({
        "slug": slug,
        "label": label,
        "include": include,
        "session_count": session_count,
        "hosts": hosts,
        "host_summary": host_summary,
    }))
}
