//! Transport-agnostic JSON API router shared by `AF_UNIX` and `127.0.0.1` `owo ui` transports.

use std::path::PathBuf;

use owo_config::{
    ConfigFile, LkgConfigStore, MuxAppPreset, remove_mux_app, set_config_key, upsert_mux_app,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mcp_doctor::run_doctor;
use crate::status::build_status_report;
use crate::ui_approvals::{ApprovalDecision, ApprovalKind, ApprovalStore};
use crate::ui_assets::{THEMES_JSON, normalize_theme_preset};
use crate::ui_guard::{ApiEndpoint, MAX_JSON_DEPTH, check_json_depth};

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
    key: String,
    value: String,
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
        let approvals = ApprovalStore::new(runtime_dir.join("approvals"));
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
            ApiEndpoint::ApproveList => match self.approvals.list() {
                Ok(cards) => ApiReply::ok(json!({ "approvals": cards })),
                Err(err) => ApiReply::err(500, err),
            },
            ApiEndpoint::ApproveStage => self.handle_approve_stage(body_bytes),
            ApiEndpoint::ApproveConfirm => self.handle_approve_confirm(body_bytes),
            ApiEndpoint::Bye => ApiReply {
                status: 200,
                body: json!({ "ok": true, "shutting_down": true }),
                should_shutdown: true,
            },
        }
    }

    fn handle_config_set(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ConfigSetBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let Some(file) = ConfigFile::from_name(req.file.trim()) else {
            return ApiReply::err(400, format!("unknown config file '{}'", req.file));
        };
        if file == ConfigFile::McpPolicy {
            return ApiReply::err(
                403,
                "mcp-policy.toml requires a Concept C Micro-Approval Card via /api/approve/stage",
            );
        }

        let key = req.key.trim();
        let value = if file == ConfigFile::Owo && key == "theme.preset" {
            match normalize_theme_preset(&req.value) {
                Some(norm) => norm.to_string(),
                None => return ApiReply::err(400, format!("unknown theme preset '{}'", req.value)),
            }
        } else {
            req.value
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
            Err(err) => ApiReply::err(400, err),
        }
    }
}
