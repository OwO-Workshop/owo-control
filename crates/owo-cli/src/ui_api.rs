//! Transport-agnostic JSON API router shared by `AF_UNIX` and `127.0.0.1` `owo ui` transports.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_config::{
    ConfigError, ConfigFile, HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME, HelperActionEntry,
    HelperHotkeysConfig, LkgConfigStore, actions_requiring_approval, expand_config_path,
    parse_and_validate_helper_actions, parse_and_validate_helper_hotkeys, read_helper_actions,
    read_helper_hotkeys, read_secure_string, set_config_key, validate_helper_actions,
    validate_helper_hotkeys, write_helper_actions, write_helper_hotkeys,
};
use owo_ipc::{IpcError, RpcClient};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mcp_doctor::run_doctor;
use crate::status::build_status_report;
use crate::touch_id::touch_id_enabled_from_env;
use crate::ui_approvals::{
    ApprovalDecision, ApprovalKind, ApprovalStore, PRESENCE_CHECK_FAILED_PREFIX,
};
use crate::ui_assets::{THEMES_JSON, normalize_theme_preset};
use crate::ui_guard::{ApiEndpoint, MAX_JSON_DEPTH, check_json_depth};

/// Mux's own default `control.sock`, used when `mux.toml` sets no `[mcp].socket_path`.
const DEFAULT_MUX_CONTROL_SOCKET: &str = "~/Library/Application Support/owo-mux/control.sock";

/// Stays under the 2 s timeout of Mux's `ui.sock` client so Mux sees our error, not its own.
const MUX_RPC_TIMEOUT: Duration = Duration::from_millis(1500);

/// Shared runtime state for `owo ui` HTTP handlers.
#[derive(Debug, Clone)]
pub struct UiAppState {
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub app_search_dirs: Vec<PathBuf>,
    pub approvals: ApprovalStore,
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
            .with_touch_id(touch_id_enabled_from_env());
        Self {
            config_dir,
            runtime_dir,
            app_search_dirs,
            approvals,
        }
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
                        "loaded_files": eff.loaded_files,
                        "mcp_policy_valid": eff.mcp_policy_valid,
                        "diagnostics": diags,
                    })),
                    (Err(err), _) | (_, Err(err)) => ApiReply::err(500, err.to_string()),
                }
            }
            ApiEndpoint::ConfigSet => self.handle_config_set(body_bytes),
            ApiEndpoint::ThemeGet => self.handle_theme_get(),
            ApiEndpoint::ThemeSet => self.handle_theme_set(body_bytes),
            ApiEndpoint::McpDoctor => {
                let report = run_doctor(&self.config_dir, &self.runtime_dir);
                match serde_json::to_value(report) {
                    Ok(val) => ApiReply::ok(val),
                    Err(err) => ApiReply::err(500, err.to_string()),
                }
            }
            ApiEndpoint::ApproveList => match self.approvals.list() {
                Ok(cards) => ApiReply::ok(json!({ "approvals": cards })),
                Err(err) => ApiReply::err(500, err),
            },
            ApiEndpoint::ApproveStage => self.handle_approve_stage(body_bytes),
            ApiEndpoint::ApproveConfirm => self.handle_approve_confirm(body_bytes),
            ApiEndpoint::MuxTool(tool) => self.handle_mux_tool(tool, body_bytes),
            ApiEndpoint::Bye => ApiReply {
                status: 200,
                body: json!({ "ok": true, "shutting_down": true }),
                should_shutdown: true,
            },
        }
    }

    /// Forwards one allowlisted tool to Mux's `control.sock` as `ctl/call`.
    fn handle_mux_tool(&self, tool: &str, body_bytes: &[u8]) -> ApiReply {
        let arguments = if body_bytes.trim_ascii().is_empty() {
            json!({})
        } else {
            match serde_json::from_slice::<Value>(body_bytes) {
                Ok(obj @ Value::Object(_)) => obj,
                Ok(_) => {
                    return ApiReply::err(400, format!("{tool}: arguments must be a JSON object"));
                }
                Err(err) => return ApiReply::err(400, format!("{tool}: invalid JSON body: {err}")),
            }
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
        let value = if file == ConfigFile::Owo && key == "theme.preset" {
            match normalize_theme_preset(raw_val) {
                Some(norm) => norm.to_string(),
                None => return ApiReply::err(400, format!("unknown theme preset '{raw_val}'")),
            }
        } else {
            raw_val.to_string()
        };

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
        let proposed = if key.is_empty() || key == "hotkeys" {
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
            match parse_and_validate_helper_hotkeys(&raw) {
                Ok(cfg) => cfg,
                Err(err) => return ApiReply::err(400, err.to_string()),
            }
        } else if key == "hop" {
            let Some(hop_str) = value.as_str() else {
                return ApiReply::err(400, "hotkeys.json 'hop' must be a string");
            };
            let mut current = match read_helper_hotkeys(&self.config_dir) {
                Ok(Some((cfg, _))) => cfg,
                Ok(None) => HelperHotkeysConfig::default(),
                Err(err) => return ApiReply::err(400, err.to_string()),
            };
            current.hop = hop_str.to_string();
            match validate_helper_hotkeys(&current) {
                Ok(cfg) => cfg,
                Err(err) => return ApiReply::err(400, err.to_string()),
            }
        } else if key == "macros" {
            let parsed_macros: Value = match value {
                Value::Array(_) => value.clone(),
                Value::String(s) => match serde_json::from_str(s) {
                    Ok(v) => v,
                    Err(err) => return ApiReply::err(400, format!("invalid macros JSON: {err}")),
                },
                _ => return ApiReply::err(400, "hotkeys.json 'macros' must be a 3-element array"),
            };
            let Some(arr) = parsed_macros.as_array() else {
                return ApiReply::err(400, "hotkeys.json 'macros' must be a 3-element array");
            };
            if arr.len() != 3 {
                return ApiReply::err(400, "hotkeys.json 'macros' must contain exactly 3 keys");
            }
            let mut items = Vec::with_capacity(3);
            for item in arr {
                let Some(s) = item.as_str() else {
                    return ApiReply::err(400, "each macro hotkey must be a string");
                };
                items.push(s.to_string());
            }
            let macros: [String; 3] = match items.try_into() {
                Ok(m) => m,
                Err(_) => {
                    return ApiReply::err(400, "hotkeys.json 'macros' must contain exactly 3 keys");
                }
            };
            let mut current = match read_helper_hotkeys(&self.config_dir) {
                Ok(Some((cfg, _))) => cfg,
                Ok(None) => HelperHotkeysConfig::default(),
                Err(err) => return ApiReply::err(400, err.to_string()),
            };
            current.macros = macros;
            match validate_helper_hotkeys(&current) {
                Ok(cfg) => cfg,
                Err(err) => return ApiReply::err(400, err.to_string()),
            }
        } else {
            return ApiReply::err(400, format!("unknown hotkeys.json key '{key}'"));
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

    fn handle_helper_actions_set(&self, key: &str, value: &Value) -> ApiReply {
        let proposed: Vec<HelperActionEntry> = if key.is_empty() || key == "actions" {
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
            match parse_and_validate_helper_actions(&raw) {
                Ok(entries) => entries,
                Err(err) => return ApiReply::err(400, err.to_string()),
            }
        } else if let Ok(idx) = key.parse::<usize>() {
            let single_val: Value = match value {
                Value::Object(_) => value.clone(),
                Value::String(s) => match serde_json::from_str(s) {
                    Ok(v) => v,
                    Err(err) => {
                        return ApiReply::err(400, format!("invalid action entry JSON: {err}"));
                    }
                },
                _ => {
                    return ApiReply::err(
                        400,
                        "indexed actions.json update requires a JSON object",
                    );
                }
            };
            let wrapped = match serde_json::to_string(&vec![single_val]) {
                Ok(s) => s,
                Err(err) => return ApiReply::err(400, err.to_string()),
            };
            let mut parsed_single = match parse_and_validate_helper_actions(&wrapped) {
                Ok(v) => v,
                Err(err) => return ApiReply::err(400, err.to_string()),
            };
            let Some(entry) = parsed_single.pop() else {
                return ApiReply::err(400, "invalid action entry");
            };
            let mut list = match read_helper_actions(&self.config_dir) {
                Ok(Some((v, _))) => v,
                Ok(None) => Vec::new(),
                Err(err) => return ApiReply::err(400, err.to_string()),
            };
            if idx < list.len() {
                list[idx] = entry;
            } else if idx == list.len() {
                list.push(entry);
            } else {
                return ApiReply::err(
                    400,
                    format!("action index {idx} out of bounds (len {})", list.len()),
                );
            }
            if let Err(err) = validate_helper_actions(&list) {
                return ApiReply::err(400, err.to_string());
            }
            list
        } else {
            return ApiReply::err(400, format!("invalid actions.json key '{key}'"));
        };

        // Fail-closed: if actions.json is absent or unreadable, treat existing as None so every
        // run/script entry requires human confirmation.
        let existing = read_helper_actions(&self.config_dir)
            .ok()
            .flatten()
            .map(|(v, _)| v);
        if !actions_requiring_approval(existing.as_deref(), &proposed).is_empty() {
            return match self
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
            };
        }

        match write_helper_actions(&self.config_dir, &proposed) {
            Ok(_) => ApiReply::ok(json!({
                "ok": true,
                "file": HELPER_ACTIONS_FILENAME,
                "actions": proposed,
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

    fn handle_theme_set(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ThemeSetBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let Some(preset) = normalize_theme_preset(&req.preset) else {
            return ApiReply::err(400, format!("unknown theme preset '{}'", req.preset));
        };
        match set_config_key(&self.config_dir, ConfigFile::Owo, "theme.preset", preset) {
            Ok(_) => ApiReply::ok(json!({
                "ok": true,
                "active_preset": preset,
            })),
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
        match self
            .approvals
            .resolve(&req.id, req.decision, &self.config_dir)
        {
            Ok(card) => ApiReply::ok(json!({ "approval": card })),
            Err(err) if err.starts_with(PRESENCE_CHECK_FAILED_PREFIX) => ApiReply::forbidden(err),
            Err(err) => ApiReply::err(400, err),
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

fn mux_not_running(err: &IpcError) -> bool {
    matches!(err, IpcError::Io { source, .. }
        if matches!(source.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused))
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
