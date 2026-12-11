//! Transport-agnostic JSON API router shared by `AF_UNIX` and `127.0.0.1` `owo ui` transports.

mod console;
mod shell;
mod workspace;

use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use owo_config::{
    CANONICAL_AMBIENT_PRESETS, CANONICAL_COLOR_SLOTS, ConfigFile, DiscoveredManifest,
    EffectiveConfig, LkgConfigStore, MuxAppPreset, PolicyTier, default_log_dir, remove_mux_app,
    set_config_key, unset_config_key, upsert_mux_app,
};
use owo_ctl::{
    ComponentActionParams, ComponentActionResult, ThemePreset, ThemeSetParams, ThemeSetResult,
    is_valid_service_id,
};
use owo_ipc::{
    IpcError, RpcClient, ServiceToolDef, connect_verified, read_frame_bytes, write_frame,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ctl_client::{connect_owod_client, is_fallback_eligible, owod_call_typed};
use crate::discovery::{
    SOCKET_PROBE_TIMEOUT, collect_service_sockets, collect_service_sockets_with_manifests,
    discover_validated_manifests, is_allowed_safety_kill_switch, is_hard_denied_with_safety,
    normalize_wire_tool_name,
};
use crate::install::InstallPaths;
use crate::logs::{LogIngestRequest, ingest_webview_log, parse_api_logs_query, query_logs};
use crate::mcp_doctor::run_doctor;
use crate::setup::build_setup_status;
use crate::status::build_status_report;
use crate::touch_id::touch_id_enabled_from_env;
use crate::ui_approvals::{ApprovalKind, ApprovalStore, summarize_service_args};
use crate::ui_assets::{normalize_theme_preset, themes_json};
use crate::ui_guard::{ApiEndpoint, MAX_JSON_DEPTH, check_json_depth};

pub use console::mux_call_is_orchestrate;
pub use shell::{
    dynamic_surfaces_from_manifests, require_signed_components_in, surface_title_from_manifests,
};
pub use workspace::validate_workspace_slug;
pub(crate) use workspace::{MAX_WORKSPACE_LABEL_CHARS, delete_workspace_file};

use console::{map_svc_ipc_error, mux_not_running, parse_json_object_body};
use shell::mux_control_socket;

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
    pub manifest_share_dirs: Option<Vec<PathBuf>>,
    pub log_dir: Option<PathBuf>,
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
    pub(super) fn ok(body: Value) -> Self {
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

    pub(super) fn err(status: u16, msg: impl Into<String>) -> Self {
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
#[serde(deny_unknown_fields)]
struct ComponentActionBody {
    service_id: String,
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
            manifest_share_dirs: None,
            log_dir: None,
            approvals,
            svc_rpc_timeout: DEFAULT_SVC_RPC_TIMEOUT,
            svc_max_response_bytes: DEFAULT_SVC_MAX_RESPONSE_BYTES,
        }
    }

    /// Overrides the drop-in component manifest share directories searched by `discover_manifests`.
    #[must_use]
    pub fn with_manifest_share_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.manifest_share_dirs = Some(dirs);
        self
    }

    /// Overrides the canonical structured JSONL log directory used by `/api/logs*`.
    #[must_use]
    pub fn with_log_dir(mut self, dir: PathBuf) -> Self {
        self.log_dir = Some(dir);
        self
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

    /// Returns whether `[security].require_signed_components` is enabled in `owo.toml`
    /// (defaults to `true`, fail-closed).
    #[must_use]
    pub fn require_signed_components(&self) -> bool {
        require_signed_components_in(&self.config_dir)
    }

    /// Discovers validated drop-in component manifests respecting `[security].require_signed_components`.
    #[must_use]
    pub fn discover_manifests(&self) -> Vec<DiscoveredManifest> {
        let require_signed = self.require_signed_components();
        match &self.manifest_share_dirs {
            Some(share_dirs) => {
                let manifests = owo_config::discover_component_manifests_in_dirs(
                    share_dirs,
                    &self.app_search_dirs,
                    require_signed,
                );
                let declared = manifests
                    .iter()
                    .filter(|m| m.resolved_schema_path.is_some())
                    .count();
                let registered = owo_config::register_manifest_schemas(&manifests);
                if registered < declared {
                    eprintln!(
                        "owo-ui: registered {registered}/{declared} component manifest config schemas"
                    );
                }
                manifests
            }
            None => discover_validated_manifests(&self.app_search_dirs, require_signed),
        }
    }

    /// Returns all valid dynamic surface names registered by discovered drop-in component manifests.
    #[must_use]
    pub fn discover_dynamic_surfaces(&self) -> Vec<String> {
        dynamic_surfaces_from_manifests(&self.discover_manifests())
    }

    /// Resolves a display title for `surface`, honoring manifest `ui_surface.title` or `display_name`.
    #[must_use]
    pub fn surface_title(&self, surface: &str) -> String {
        surface_title_from_manifests(surface, &self.discover_manifests())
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
            ApiEndpoint::ShellNav => self.handle_shell_nav(),
            ApiEndpoint::ConsoleStream => self.handle_console_stream(),
            ApiEndpoint::ConsoleInvoke => self.handle_console_invoke(body_bytes),
            ApiEndpoint::LogsQuery { query } => self.handle_logs_query(query.as_deref()),
            ApiEndpoint::LogsIngest => self.handle_logs_ingest(body_bytes),
            ApiEndpoint::ComponentStart => {
                self.handle_component_lifecycle("component.start", body_bytes)
            }
            ApiEndpoint::ComponentRestart => {
                self.handle_component_lifecycle("component.restart", body_bytes)
            }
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

    fn resolved_log_dir(&self) -> Result<PathBuf, ApiReply> {
        match &self.log_dir {
            Some(dir) => Ok(dir.clone()),
            None => default_log_dir().map_err(|e| ApiReply::err(500, e.to_string())),
        }
    }

    /// Queries redacted structured JSONL logs (`GET /api/logs`).
    fn handle_logs_query(&self, raw_query: Option<&str>) -> ApiReply {
        let log_dir = match self.resolved_log_dir() {
            Ok(d) => d,
            Err(reply) => return reply,
        };
        let query = match parse_api_logs_query(raw_query, SystemTime::now()) {
            Ok(q) => q,
            Err(err) => return ApiReply::err(400, err),
        };
        match query_logs(&log_dir, &query) {
            Ok(entries) => ApiReply::ok(json!({
                "ok": true,
                "count": entries.len(),
                "entries": entries,
            })),
            Err(err) => ApiReply::err(500, err),
        }
    }

    /// Ingests one structured log record from an authenticated local WebView (`POST /api/logs/ingest`),
    /// enforcing active `[logging]` level filtering and `ADR-0002` redaction.
    fn handle_logs_ingest(&self, body_bytes: &[u8]) -> ApiReply {
        let log_dir = match self.resolved_log_dir() {
            Ok(d) => d,
            Err(reply) => return reply,
        };
        if !check_json_depth(body_bytes, MAX_JSON_DEPTH) {
            return ApiReply::err(400, "JSON body exceeds maximum nesting depth");
        }
        let val: Value = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let req: LogIngestRequest = match serde_json::from_value(val) {
            Ok(r) => r,
            Err(err) => return ApiReply::err(400, format!("invalid log ingest payload: {err}")),
        };
        match ingest_webview_log(&self.config_dir, &log_dir, req) {
            Ok(res) => ApiReply::ok(json!({
                "ok": true,
                "accepted": res.accepted,
                "written": res.written,
                "service": res.service,
                "level": res.level,
            })),
            Err(err) => ApiReply::err(400, err),
        }
    }

    /// Policy-checked product Service RPC proxy (`POST /api/svc/<service>/<tool>`).
    pub(super) fn handle_service_call(
        &self,
        service: &str,
        tool: &str,
        body_bytes: &[u8],
    ) -> ApiReply {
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

        let safety_kill_switch = is_allowed_safety_kill_switch(
            service,
            tool,
            raw_tool.safety_kill_switch,
            raw_tool.destructive,
        );
        let action_override = effective
            .mcp_policy
            .effective_action_override(service, tool, None);
        if matches!(action_override, Some(owo_config::ActionDecision::Deny)) {
            return ApiReply::forbidden(format!(
                "tool '{service}.{tool}' is denied by mcp-policy.toml"
            ));
        }
        let must_prompt_user = match action_override {
            Some(owo_config::ActionDecision::PromptUser) => true,
            Some(owo_config::ActionDecision::Allow) => false,
            Some(owo_config::ActionDecision::Deny) => unreachable!(),
            None => {
                !safety_kill_switch
                    && (matches!(tier, PolicyTier::PromptUser)
                        || effective.mcp_policy.requires_opt_in_approval(
                            service,
                            !raw_tool.read_only,
                            raw_tool.destructive,
                        ))
            }
        };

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
            PolicyTier::Allow | PolicyTier::ReadOnly | PolicyTier::PromptUser => {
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
            PolicyTier::Off => ApiReply::forbidden(format!(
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

        let manifests = self.discover_manifests();
        let sockets = collect_service_sockets_with_manifests(
            &self.config_dir,
            &self.runtime_dir,
            &[],
            &manifests,
        );
        let Some((socket_path, _source)) = sockets.get(service) else {
            return Err(ApiReply::err(404, format!("unknown service '{service}'")));
        };

        let lkg = LkgConfigStore::new(&self.config_dir, None);
        let effective = lkg
            .current()
            .map_err(|err| ApiReply::err(500, err.to_string()))?;
        if !effective.mcp_policy_valid {
            return Err(ApiReply::forbidden(
                "mcp-policy.toml is invalid or insecurely permissioned (fail-closed)",
            ));
        }

        let tier = effective.mcp_policy.effective_tier(service, None);
        if !tier.is_enabled() {
            return Err(ApiReply::forbidden(format!(
                "service '{service}' is disabled by mcp-policy.toml"
            )));
        }

        Ok((socket_path.clone(), tier, effective))
    }

    fn handle_component_lifecycle(&self, method: &str, body_bytes: &[u8]) -> ApiReply {
        let req: ComponentActionBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        if !is_valid_service_id(&req.service_id) {
            return ApiReply::err(400, format!("invalid service_id '{}'", req.service_id));
        }

        let params = ComponentActionParams {
            service_id: req.service_id.clone(),
            force: false,
            timeout_ms: Some(5_000),
            approval_token: None,
        };
        let owod_res = connect_owod_client(
            &self.runtime_dir,
            "owo-ui",
            "origin:ui",
            Duration::from_secs(6),
        )
        .and_then(|mut client| {
            owod_call_typed::<_, ComponentActionResult>(&mut client, method, &params)
        });

        match owod_res {
            Ok(res) => match serde_json::to_value(res) {
                Ok(val) => ApiReply::ok(val),
                Err(err) => ApiReply::err(500, err.to_string()),
            },
            Err(err) if is_fallback_eligible(&err) => {
                let manifests = self.discover_manifests();
                let Some(manifest) = manifests
                    .iter()
                    .find(|m| m.manifest.service_id == req.service_id)
                else {
                    return ApiReply::err(
                        503,
                        format!(
                            "owod unavailable and no manifest found for '{}'",
                            req.service_id
                        ),
                    );
                };
                match self.launch_manifest_cold_start(manifest) {
                    Ok(()) => ApiReply::ok(json!({
                        "service_id": req.service_id,
                        "state": "starting",
                    })),
                    Err(msg) => ApiReply::err(503, msg),
                }
            }
            Err(err) => ApiReply::err(502, format!("{method} failed: {err}")),
        }
    }

    fn launch_manifest_cold_start(&self, discovered: &DiscoveredManifest) -> Result<(), String> {
        let Some(ref cs) = discovered.manifest.cold_start else {
            return Err(format!(
                "component '{}' does not declare cold_start metadata",
                discovered.manifest.service_id
            ));
        };
        match cs.kind {
            owo_config::ColdStartKind::Launchd => {
                let label = cs.label.as_deref().ok_or_else(|| {
                    format!(
                        "component '{}' cold_start.kind='launchd' missing label",
                        discovered.manifest.service_id
                    )
                })?;
                let uid = owo_config::current_euid();
                let target = format!("gui/{uid}/{label}");
                let status = std::process::Command::new("/bin/launchctl")
                    .args(["kickstart", "-k", &target])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map_err(|e| format!("launchctl kickstart -k {target}: {e}"))?;
                if status.success() {
                    Ok(())
                } else {
                    Err(format!("launchctl kickstart -k {target} failed ({status})"))
                }
            }
            owo_config::ColdStartKind::AppBundle => {
                let bundle = discovered
                    .root_dir
                    .ancestors()
                    .find(|p| p.extension().is_some_and(|ext| ext == "app"))
                    .unwrap_or(&discovered.root_dir);
                let status = std::process::Command::new("/usr/bin/open")
                    .args(["-g", "-a"])
                    .arg(bundle)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map_err(|e| format!("open -g -a {}: {e}", bundle.display()))?;
                if status.success() {
                    Ok(())
                } else {
                    Err(format!("open -g -a {} failed ({status})", bundle.display()))
                }
            }
            owo_config::ColdStartKind::Libexec => {
                let bin = owo_config::resolve_share_manifest_relative_path(
                    &discovered.root_dir,
                    &discovered.manifest.binary_path,
                )
                .map_err(|e| e.to_string())?;
                std::process::Command::new(&bin)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
                Ok(())
            }
        }
    }

    fn try_cold_start_and_connect(&self, service: &str, socket_path: &Path) -> Option<RpcClient> {
        let manifests = self.discover_manifests();
        let manifest = manifests
            .iter()
            .find(|m| m.manifest.service_id == service && m.manifest.cold_start.is_some())?;

        // Prefer owod `component.start`; fall back to local cold_start when owod is unavailable.
        let params = ComponentActionParams {
            service_id: service.to_owned(),
            force: false,
            timeout_ms: Some(2_000),
            approval_token: None,
        };
        let started_via_owod = connect_owod_client(
            &self.runtime_dir,
            "owo-ui",
            "origin:ui",
            Duration::from_millis(500),
        )
        .and_then(|mut client| {
            owod_call_typed::<_, ComponentActionResult>(&mut client, "component.start", &params)
        })
        .is_ok();
        if !started_via_owod && self.launch_manifest_cold_start(manifest).is_err() {
            return None;
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if let Ok(client) = RpcClient::connect(socket_path, self.svc_rpc_timeout) {
                return Some(client);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        None
    }

    fn connect_and_find_tool(
        &self,
        service: &str,
        tool: &str,
        socket_path: &Path,
        tier: PolicyTier,
        effective: &EffectiveConfig,
    ) -> Result<(RpcClient, ServiceToolDef), ApiReply> {
        let mut client = match RpcClient::connect(socket_path, self.svc_rpc_timeout) {
            Ok(c) => c,
            Err(err) if mux_not_running(&err) => {
                if let Some(c) = self.try_cold_start_and_connect(service, socket_path) {
                    c
                } else {
                    return Err(map_svc_ipc_error(service, tool, socket_path, &err));
                }
            }
            Err(err) => return Err(map_svc_ipc_error(service, tool, socket_path, &err)),
        };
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
            .is_none_or(|m| m.allow_orchestrate);
        if is_hard_denied_with_safety(
            service,
            tool,
            raw_tool.read_only,
            raw_tool.destructive,
            raw_tool.safety_kill_switch,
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

    pub(super) fn forward_approved_service_call(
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
    pub(super) fn handle_mux_tool(&self, tool: &str, body_bytes: &[u8]) -> ApiReply {
        let arguments = match parse_json_object_body(tool, body_bytes) {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        self.forward_mux_tool(tool, arguments)
    }

    pub(super) fn forward_mux_tool(&self, tool: &str, arguments: Value) -> ApiReply {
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
            return ApiReply::err(
                400,
                "hotkeys.json is deprecated and read-only; migrate bindings to macros.toml / owo.toml",
            );
        }
        if matches!(file_name, "actions" | "actions.json") {
            return ApiReply::err(
                400,
                "actions.json is deprecated and read-only; migrate actions to macros.toml",
            );
        }

        crate::discovery::ensure_manifest_schemas_registered(&self.config_dir);
        let Some(file) = ConfigFile::from_name(file_name) else {
            return ApiReply::err(400, format!("unknown config file '{}'", req.file));
        };
        if file.is_mcp_policy() {
            let lkg = LkgConfigStore::new(&self.config_dir, None);
            let locked = lkg
                .current()
                .map(|eff| eff.mcp_policy.immutable_via_mcp)
                .unwrap_or(true);
            if locked {
                return ApiReply::err(
                    403,
                    "mcp-policy.toml is locked (immutable_via_mcp = true); use /api/approve/stage",
                );
            }
        }

        let key = req.key.trim();
        if req.value.is_null() {
            return match unset_config_key(&self.config_dir, &file, key) {
                Ok(_) => ApiReply::ok(json!({
                    "ok": true,
                    "file": file.filename(),
                    "key": key,
                    "unset": true,
                })),
                Err(err) => ApiReply::err(400, err.to_string()),
            };
        }

        let Some(raw_val) = req.value.as_str() else {
            return ApiReply::err(
                400,
                "invalid JSON body: 'value' must be a string or null for TOML config files",
            );
        };

        let is_theme_preset = file.is_owo() && key == "theme.preset";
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

        match set_config_key(&self.config_dir, &file, key, &value) {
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
                let apps = eff.mux().map(|m| m.apps().clone()).unwrap_or_default();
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

    pub(crate) fn handle_theme_get(&self) -> ApiReply {
        let lkg = LkgConfigStore::new(&self.config_dir, None);
        let (active_preset, color_overrides, ambient_preset) = match lkg.current() {
            Ok(eff) => (
                normalize_theme_preset(&eff.theme.preset).unwrap_or("owo_brass"),
                eff.theme.color_overrides.clone(),
                eff.theme.ambient_preset.clone(),
            ),
            Err(_) => (
                "owo_brass",
                std::collections::BTreeMap::new(),
                "harmonic_ribbons".to_string(),
            ),
        };
        let presets = serde_json::from_str::<Value>(themes_json())
            .ok()
            .and_then(|v| v.get("presets").cloned())
            .unwrap_or_else(|| json!([]));
        ApiReply::ok(json!({
            "active_preset": active_preset,
            "presets": presets,
            "color_overrides": color_overrides,
            "ambient_preset": ambient_preset,
            "ambient_presets": CANONICAL_AMBIENT_PRESETS,
            "color_slots": CANONICAL_COLOR_SLOTS,
        }))
    }

    /// Best-effort push of a canonical theme preset to a running OwO Mux over `control.sock`.
    fn propagate_theme_to_mux(&self, preset: &str) {
        if let Ok(payload) = serde_json::to_vec(&json!({ "theme_preset": preset })) {
            let reply = self.handle_mux_tool("update_settings", &payload);
            if reply.status >= 400 {
                eprintln!(
                    "owo-ui: theme propagation to mux returned HTTP {}",
                    reply.status
                );
            }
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
            if let Err(err) = read_frame_bytes(&mut reader) {
                eprintln!("owo-ui: theme propagation to speak read failed: {err}");
            }
        }
    }

    /// Routes theme changes through `owod` `theme.set` for `< 5 ms` fan-out, falling back to
    /// `propagate_theme_to_mux` / `propagate_theme_to_speak` only in Pillar 1 standalone mode
    /// when `owod` is absent/draining (`OWOD.md` §4.2).
    pub(super) fn apply_theme_preset(&self, preset: &str) -> Result<(), ApiReply> {
        self.apply_theme_preset_as(preset, "owo-ui", "origin:ui")
    }

    pub(crate) fn apply_theme_preset_as(
        &self,
        preset: &str,
        client_name: &str,
        origin: &str,
    ) -> Result<(), ApiReply> {
        let preset_enum: Option<ThemePreset> =
            serde_json::from_value(Value::String(preset.to_owned())).ok();

        if let Some(theme_preset) = preset_enum {
            let owod_res =
                connect_owod_client(&self.runtime_dir, client_name, origin, SOCKET_PROBE_TIMEOUT)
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
                Ok(_res) => {
                    // `owod` handled `theme.set` and fanned out `theme.set` + `theme.changed`
                    // to all connected peers; skip legacy ad-hoc per-product pushes.
                    // Ensure `self.config_dir/owo.toml` is persisted when `owod` uses a separate
                    // config dir in isolated tests.
                    set_config_key(&self.config_dir, &ConfigFile::owo(), "theme.preset", preset)
                        .map_err(|err| ApiReply::err(400, err.to_string()))?;
                    return Ok(());
                }
                Err(err) if is_fallback_eligible(&err) => {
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

        set_config_key(&self.config_dir, &ConfigFile::owo(), "theme.preset", preset)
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
}
