use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use owo_config::{ActionDecision, ConfigStore, McpPolicyConfig, PolicyTier};
use owo_ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent,
};
use serde_json::{Value, json};

use crate::approval::verify_and_consume_hardware_approval;
use crate::error::BrokerError;
use crate::protocol::{
    build_anim_play_command, build_asset_delete_command, build_asset_list_command,
    build_asset_upload_command, build_avatar_set_command, build_card_clear_command,
    build_card_show_command, build_config_get_command, build_config_set_command,
    build_device_info_command, build_espflash_command, build_factory_wipe_command,
    build_foley_mute_command, build_foley_play_command, build_foley_stop_command,
    build_frame_push_payload, build_rgb_set_command, build_telemetry_subscribe_command,
    select_cp2102n_flash_ports, select_terminal_serial_ports, validate_firmware_bin_file,
};
use crate::serial::{HardwareTransport, enumerate_serial_ports};
use crate::vial::{
    MacOsVialHidTransport, VIAL_DEFAULT_TIMEOUT_MS, VIAL_MAX_BUFFER_BYTES,
    VIAL_SUBCMD_PAYLOAD_MAX_BYTES, VIALRGB_CMD_MODE, VialDeviceFilter, VialHidTransport,
    enumerate_vial_devices, vial_get_keyboard_value, vial_get_keycode, vial_get_keymap_buffer,
    vial_get_layer_count, vial_get_lighting_value, vial_get_macro_buffer,
    vial_get_protocol_version, vial_get_switch_matrix, vial_reset_eeprom, vial_set_keycode,
    vial_set_lighting_value, vial_set_macro_buffer,
};
use crate::viewer::{
    ViewerStateV1, apply_viewer_ack_state, apply_viewer_reset, apply_viewer_select_parts,
    apply_viewer_set_blowout, apply_viewer_set_camera, apply_viewer_set_schematic,
    apply_viewer_set_view, capture_viewer_screenshot_to_dir, default_viewer_screenshots_dir,
    viewer_set_view_schema, viewer_state_to_value,
};

/// Service identifier registered with `owod` (`AbilityManifest` + `StateTable`).
pub const HARDWARE_SERVICE_NAME: &str = "hardware";

/// Snapshot of live USB CDC Terminal and Vial HID Pad hardware presence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HardwarePresence {
    pub terminal_connected: bool,
    pub terminal_port: Option<String>,
    pub vial_connected: bool,
    pub vial_device: Option<crate::vial::VialDeviceInfo>,
}

impl HardwarePresence {
    /// Returns `true` if either OwO Terminal USB CDC or OwO Pad Vial HID is connected.
    #[must_use]
    pub const fn any_connected(&self) -> bool {
        self.terminal_connected || self.vial_connected
    }
}

/// Returns `true` for canonical Pillar 5 approval-gated hardware actions that require a verified
/// Concept C Micro-Approval Card (`owo ui approve`) before execution.
#[must_use]
pub fn is_approval_gated_hardware_action(raw_name: &str) -> bool {
    let action = raw_name
        .strip_prefix("owo_hardware_")
        .or_else(|| raw_name.strip_prefix("hardware."))
        .unwrap_or(raw_name);
    matches!(
        action,
        "system_factory_wipe"
            | "espflash"
            | "vial_set_keymap"
            | "vial_set_macro_buffer"
            | "vial_reset_eeprom"
    )
}

/// Permanently blocked non-allowlisted destructive/flashing actions that `owo-hw-broker` NEVER
/// executes. Canonical Pillar 5 actions (`system_factory_wipe`, `espflash`, and Vial writes) are
/// approval-gated via Concept C Micro-Approval Cards rather than blanket-forbidden.
#[must_use]
pub fn is_forbidden_hardware_action(raw_name: &str) -> bool {
    if is_approval_gated_hardware_action(raw_name) {
        return false;
    }
    let lower = raw_name.to_ascii_lowercase();
    lower.contains("factory_wipe")
        || lower.contains("wipe")
        || lower.contains("espflash")
        || lower.contains("firmware_flash")
        || lower.contains("flash")
        || lower.contains("bootloader")
}

/// Validated request passed to an [`EspflashRunner`] when `owo_hardware_espflash` receives a
/// local `firmware_path` `.bin` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspflashRequest {
    pub port: String,
    pub firmware_path: String,
    pub firmware_sha256: String,
    pub firmware_bytes: u64,
    pub dry_run: bool,
}

/// Subprocess seam for invoking `espflash` against CP2102N Port 3 (`VID 0x10C4`) so unit and
/// integration tests can exercise full validation and bootloader handoff without real hardware.
pub trait EspflashRunner: Send + Sync {
    fn flash(&self, req: &EspflashRequest) -> Result<Value, BrokerError>;
}

/// Production `espflash` runner invoking `espflash write-bin` directly (no shell).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemEspflashRunner;

impl EspflashRunner for SystemEspflashRunner {
    fn flash(&self, req: &EspflashRequest) -> Result<Value, BrokerError> {
        if req.dry_run {
            return Ok(json!({
                "flashed": false,
                "dry_run": true,
                "port": req.port,
                "firmware_path": req.firmware_path,
                "firmware_sha256": req.firmware_sha256,
                "firmware_bytes": req.firmware_bytes,
            }));
        }

        let output = std::process::Command::new("espflash")
            .args([
                "write-bin",
                "--port",
                &req.port,
                "--chip",
                "esp32s3",
                "0x0",
                &req.firmware_path,
            ])
            .output()
            .map_err(|e| BrokerError::Transport(format!("failed to invoke espflash: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            return Err(BrokerError::Transport(format!(
                "espflash exited with status {}: {}",
                output.status,
                if detail.is_empty() {
                    "unknown error"
                } else {
                    detail
                }
            )));
        }

        Ok(json!({
            "flashed": true,
            "dry_run": false,
            "port": req.port,
            "firmware_path": req.firmware_path,
            "firmware_sha256": req.firmware_sha256,
            "firmware_bytes": req.firmware_bytes,
        }))
    }
}

/// Deterministic in-memory [`EspflashRunner`] for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockEspflashRunner {
    calls: Mutex<Vec<EspflashRequest>>,
    fail_with: Mutex<Option<String>>,
}

impl MockEspflashRunner {
    /// Creates a new succeeding `MockEspflashRunner`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures this mock runner to fail with `message`.
    pub fn set_failure(&self, message: Option<String>) {
        if let Ok(mut guard) = self.fail_with.lock() {
            *guard = message;
        }
    }

    /// Returns a snapshot of recorded [`EspflashRequest`] invocations.
    #[must_use]
    pub fn recorded_calls(&self) -> Vec<EspflashRequest> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl EspflashRunner for MockEspflashRunner {
    fn flash(&self, req: &EspflashRequest) -> Result<Value, BrokerError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(req.clone());
        }
        if let Ok(guard) = self.fail_with.lock()
            && let Some(ref msg) = *guard
        {
            return Err(BrokerError::Transport(msg.clone()));
        }
        Ok(json!({
            "flashed": !req.dry_run,
            "dry_run": req.dry_run,
            "port": req.port,
            "firmware_path": req.firmware_path,
            "firmware_sha256": req.firmware_sha256,
            "firmware_bytes": req.firmware_bytes,
        }))
    }
}

/// Thread-safe, zero-network Service RPC v1 hardware broker multiplexing concurrent clients
/// cleanly over OwO Terminal USB CDC (`VID 0x303A` Port 2) and OwO Pad Vial Raw HID (`0xFF60`/`0x61`).
pub struct HardwareBroker<T: HardwareTransport, H: VialHidTransport = MacOsVialHidTransport> {
    pub(crate) transport: Mutex<T>,
    pub(crate) vial: Mutex<H>,
    viewer_state: Mutex<ViewerStateV1>,
    consumed_approvals: Mutex<HashMap<String, u64>>,
    vial_timeout: Duration,
    approvals_dir: Option<PathBuf>,
    config_dir: Option<PathBuf>,
    viewer_screenshots_dir: Option<PathBuf>,
    espflash_runner: Box<dyn EspflashRunner>,
    started_at: Instant,
    last_activity_ms: AtomicU64,
    active_clients: AtomicUsize,
    commands_served: AtomicU64,
}

impl<T: HardwareTransport> HardwareBroker<T, MacOsVialHidTransport> {
    /// Creates a new `HardwareBroker` wrapping `transport` with the default macOS IOKit Vial HID
    /// transport and fail-closed Vial write gating (no approvals directory configured).
    #[must_use]
    pub fn new(transport: T) -> Self {
        Self::with_vial(
            transport,
            MacOsVialHidTransport::default(),
            Duration::from_millis(VIAL_DEFAULT_TIMEOUT_MS),
            None,
        )
    }
}

impl<T: HardwareTransport, H: VialHidTransport> HardwareBroker<T, H> {
    /// Creates a new `HardwareBroker` with explicit serial transport, Vial HID transport,
    /// per-report HID timeout, and optional Concept C approvals directory.
    #[must_use]
    pub fn with_vial(
        transport: T,
        vial: H,
        vial_timeout: Duration,
        approvals_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            transport: Mutex::new(transport),
            vial: Mutex::new(vial),
            viewer_state: Mutex::new(ViewerStateV1::default()),
            consumed_approvals: Mutex::new(HashMap::new()),
            vial_timeout,
            approvals_dir,
            config_dir: None,
            viewer_screenshots_dir: None,
            espflash_runner: Box::new(SystemEspflashRunner),
            started_at: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            commands_served: AtomicU64::new(0),
        }
    }

    /// Configures the `~/.config/owo` directory used to evaluate `mcp-policy.toml`.
    /// When unset, `HardwareBroker` operates in default-open `PolicyTier::Allow`.
    #[must_use]
    pub fn with_config_dir(mut self, config_dir: Option<PathBuf>) -> Self {
        self.config_dir = config_dir;
        self
    }

    /// Overrides the `0700` directory used to write `0600` viewer screenshot PNGs (useful for tests).
    #[must_use]
    pub fn with_viewer_screenshots_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.viewer_screenshots_dir = dir;
        self
    }

    /// Injects a custom [`EspflashRunner`] (e.g. [`MockEspflashRunner`] in unit/integration tests).
    #[must_use]
    pub fn with_espflash_runner(mut self, runner: Box<dyn EspflashRunner>) -> Self {
        self.espflash_runner = runner;
        self
    }

    /// Returns a snapshot of the current declarative [`ViewerStateV1`].
    pub fn viewer_state_snapshot(&self) -> Result<ViewerStateV1, BrokerError> {
        let guard = self
            .viewer_state
            .lock()
            .map_err(|_| BrokerError::LockPoisoned)?;
        Ok(guard.clone())
    }

    /// Evaluates `mcp-policy.toml` for `hardware.<action>`.
    /// Returns `Ok(true)` when a verified Concept C approval card is required, `Ok(false)` when
    /// direct execution is permitted, and `Err(BrokerError::PolicyDenied)` when denied.
    fn evaluate_hardware_policy(
        &self,
        action: &str,
        read_only: bool,
        physical: bool,
    ) -> Result<bool, BrokerError> {
        let (policy, valid) = match &self.config_dir {
            Some(dir) => {
                let (pol, ok, _diag) = ConfigStore::new(dir).load_mcp_policy_fail_closed();
                (pol, ok)
            }
            None => (McpPolicyConfig::default_open_allow_all(), true),
        };
        if !valid {
            return Err(BrokerError::PolicyDenied(
                "mcp-policy.toml is invalid or insecurely permissioned (fail-closed)".into(),
            ));
        }

        if let Some(decision) =
            policy.effective_action_override(HARDWARE_SERVICE_NAME, action, None)
        {
            return match decision {
                ActionDecision::Deny => Err(BrokerError::PolicyDenied(format!(
                    "hardware.{action} is denied by mcp-policy.toml"
                ))),
                ActionDecision::PromptUser => Ok(true),
                ActionDecision::Allow => Ok(false),
            };
        }

        match policy.effective_tier(HARDWARE_SERVICE_NAME, None) {
            PolicyTier::Off => Err(BrokerError::PolicyDenied(
                "service 'hardware' is disabled ('deny') in mcp-policy.toml".into(),
            )),
            PolicyTier::ReadOnly => {
                if read_only {
                    Ok(false)
                } else {
                    Err(BrokerError::PolicyDenied(format!(
                        "hardware.{action} requires write access, denied under 'read-only' policy"
                    )))
                }
            }
            PolicyTier::PromptUser => Ok(!read_only),
            PolicyTier::Allow => {
                Ok(policy.requires_opt_in_approval(HARDWARE_SERVICE_NAME, !read_only, physical))
            }
        }
    }

    /// Marks activity right now (resets the idle auto-exit clock).
    pub fn touch_activity(&self) {
        let elapsed = self.started_at.elapsed().as_millis() as u64;
        self.last_activity_ms.store(elapsed, Ordering::Release);
    }

    /// Returns milliseconds elapsed since the last client connection or RPC call.
    #[must_use]
    pub fn idle_millis(&self) -> u64 {
        let now = self.started_at.elapsed().as_millis() as u64;
        let last = self.last_activity_ms.load(Ordering::Acquire);
        now.saturating_sub(last)
    }

    /// Increments active client count and updates last activity timestamp.
    pub fn client_connected(&self) -> usize {
        self.touch_activity();
        self.active_clients.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Decrements active client count and updates last activity timestamp.
    pub fn client_disconnected(&self) {
        self.active_clients.fetch_sub(1, Ordering::AcqRel);
        self.touch_activity();
    }

    /// Returns current active client count.
    #[must_use]
    pub fn active_clients(&self) -> usize {
        self.active_clients.load(Ordering::Acquire)
    }

    /// Returns total hardware commands successfully dispatched.
    #[must_use]
    pub fn commands_served(&self) -> u64 {
        self.commands_served.load(Ordering::Acquire)
    }

    /// Captures a live presence snapshot for OwO Terminal USB CDC and OwO Pad Vial HID.
    pub fn presence_snapshot(&self) -> Result<HardwarePresence, BrokerError> {
        let (terminal_connected, terminal_port) = {
            let guard = self
                .transport
                .lock()
                .map_err(|_| BrokerError::LockPoisoned)?;
            (guard.is_connected(), guard.port_path().map(String::from))
        };
        let (vial_connected, vial_device) = {
            let guard = self.vial.lock().map_err(|_| BrokerError::LockPoisoned)?;
            (guard.is_connected(), guard.device_info())
        };
        Ok(HardwarePresence {
            terminal_connected,
            terminal_port,
            vial_connected,
            vial_device,
        })
    }

    /// Dispatches an `owo-ctl/v1` `command.invoke` call (`hardware.<action>`) through the same
    /// validation, forbidden-action, and Pillar 5 approval gates as direct Service RPC v1.
    pub fn invoke_ctl_command(
        &self,
        command: &str,
        arguments: Value,
    ) -> Result<Value, BrokerError> {
        let action = command
            .strip_prefix("hardware.")
            .or_else(|| command.strip_prefix("owo_hardware_"))
            .unwrap_or(command);
        self.dispatch_action_value(action, command, &arguments)
    }

    /// Mirrors a 6-state `owod` `SummaryState` onto the OwO Terminal AMOLED Buddy avatar.
    ///
    /// Returns `Ok(true)` if the frame was delivered, `Ok(false)` when no Terminal is plugged in.
    pub fn mirror_buddy_state(
        &self,
        state: owo_ctl::SummaryState,
        subtitle: Option<&str>,
    ) -> Result<bool, BrokerError> {
        let mut args = serde_json::Map::new();
        args.insert(
            "state".into(),
            Value::String(crate::owod_bridge::summary_state_as_avatar(state).into()),
        );
        if let Some(sub) = subtitle
            && !sub.is_empty()
        {
            let truncated: String = sub.chars().take(64).collect();
            args.insert("subtitle".into(), Value::String(truncated));
        }
        match self.dispatch_terminal_cdc("set_avatar_state", &Value::Object(args)) {
            Ok(_) => {
                self.commands_served.fetch_add(1, Ordering::Relaxed);
                Ok(true)
            }
            Err(BrokerError::Disconnected(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn dispatch_action_value(
        &self,
        action: &str,
        raw_name: &str,
        arguments: &Value,
    ) -> Result<Value, BrokerError> {
        self.touch_activity();
        if is_forbidden_hardware_action(raw_name) || is_forbidden_hardware_action(action) {
            return Err(BrokerError::ForbiddenAction(raw_name.to_string()));
        }

        let is_read_only = matches!(
            action,
            "get_terminal_status"
                | "get_status"
                | "list_devices"
                | "config_get"
                | "asset_list"
                | "vial_get_protocol_version"
                | "vial_get_layer_count"
                | "vial_get_keymap"
                | "vial_get_macro_buffer"
                | "vial_get_switch_matrix"
                | "vial_get_keyboard_value"
                | "vial_get_lighting_value"
                | "viewer_get_state"
                | "viewer_set_view"
                | "viewer_set_camera"
                | "viewer_set_blowout"
                | "viewer_select_parts"
                | "viewer_set_schematic"
                | "viewer_reset"
                | "viewer_capture_screenshot"
                | "viewer_ack_state"
        );
        let is_physical = matches!(
            action,
            "system_factory_wipe"
                | "espflash"
                | "vial_set_keymap"
                | "vial_set_macro_buffer"
                | "vial_reset_eeprom"
        );
        let require_high_risk = matches!(action, "system_factory_wipe" | "espflash");
        let needs_approval = self.evaluate_hardware_policy(action, is_read_only, is_physical)?;
        if needs_approval {
            let mut consumed = self
                .consumed_approvals
                .lock()
                .map_err(|_| BrokerError::LockPoisoned)?;
            verify_and_consume_hardware_approval(
                self.approvals_dir.as_deref(),
                action,
                arguments,
                &mut consumed,
                require_high_risk,
            )?;
        }

        let response = match action {
            // OwO Terminal USB CDC tools
            "set_avatar_state"
            | "play_foley"
            | "foley_stop"
            | "foley_mute"
            | "set_ambient_rgb"
            | "show_status_card"
            | "clear_card"
            | "get_terminal_status"
            | "get_status"
            | "config_get"
            | "config_set"
            | "anim_play"
            | "asset_upload"
            | "asset_list"
            | "asset_delete"
            | "telemetry_subscribe" => self.dispatch_terminal_cdc(action, arguments)?,

            // OwO Terminal binary pixel streaming (`frame.push`, 0x02)
            "frame_push" => {
                let payload = build_frame_push_payload(arguments)?;
                let mut guard = self
                    .transport
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                guard.send_binary_pixel_frame(&payload)?
            }

            // Local serial + Vial HID discovery
            "list_devices" => self.dispatch_list_devices()?,

            // OwO Terminal privileged destructive/flashing tools
            "system_factory_wipe" => {
                let wire_cmd = build_factory_wipe_command(arguments)?;
                let mut guard = self
                    .transport
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                guard.send_command(&wire_cmd)?
            }
            "espflash" => self.dispatch_espflash(arguments)?,

            // OwO Pad Vial HID read-only tools
            "vial_get_protocol_version"
            | "vial_get_layer_count"
            | "vial_get_keymap"
            | "vial_get_macro_buffer"
            | "vial_get_switch_matrix"
            | "vial_get_keyboard_value"
            | "vial_get_lighting_value" => self.dispatch_vial_read(action, arguments)?,

            // OwO Pad Vial HID write tools
            "vial_set_keymap"
            | "vial_set_macro_buffer"
            | "vial_reset_eeprom"
            | "vial_set_lighting_value" => self.dispatch_vial_write(action, arguments)?,

            // Declarative Hardware Viewer abilities (`ViewerStateV1`, read-only UI state)
            "viewer_get_state"
            | "viewer_set_view"
            | "viewer_set_camera"
            | "viewer_set_blowout"
            | "viewer_select_parts"
            | "viewer_set_schematic"
            | "viewer_reset"
            | "viewer_capture_screenshot"
            | "viewer_ack_state" => self.dispatch_viewer(action, arguments)?,

            other => return Err(BrokerError::UnknownTool(other.to_string())),
        };

        self.commands_served.fetch_add(1, Ordering::Relaxed);
        self.touch_activity();
        Ok(response)
    }

    fn dispatch_safe_tool(&self, params: ToolCallParams) -> Result<ToolCallResult, BrokerError> {
        let action = params
            .name
            .strip_prefix("owo_hardware_")
            .unwrap_or(&params.name);
        let response = self.dispatch_action_value(action, &params.name, &params.arguments)?;
        let text = serde_json::to_string_pretty(&response).map_err(|_| BrokerError::Framing)?;
        Ok(ToolCallResult {
            content: vec![ToolContent::text(text)],
            is_error: false,
        })
    }

    fn dispatch_terminal_cdc(&self, action: &str, arguments: &Value) -> Result<Value, BrokerError> {
        let wire_cmd = match action {
            "set_avatar_state" => build_avatar_set_command(arguments)?,
            "play_foley" => build_foley_play_command(arguments)?,
            "foley_stop" => build_foley_stop_command(),
            "foley_mute" => build_foley_mute_command(arguments)?,
            "set_ambient_rgb" => build_rgb_set_command(arguments)?,
            "show_status_card" => build_card_show_command(arguments)?,
            "clear_card" => build_card_clear_command(),
            "get_terminal_status" | "get_status" => build_device_info_command(),
            "config_get" => build_config_get_command(),
            "config_set" => build_config_set_command(arguments)?,
            "anim_play" => build_anim_play_command(arguments)?,
            "asset_upload" => build_asset_upload_command(arguments)?,
            "asset_list" => build_asset_list_command(),
            "asset_delete" => build_asset_delete_command(arguments)?,
            "telemetry_subscribe" => build_telemetry_subscribe_command(arguments)?,
            other => return Err(BrokerError::UnknownTool(other.to_string())),
        };
        let mut guard = self
            .transport
            .lock()
            .map_err(|_| BrokerError::LockPoisoned)?;
        guard.send_command(&wire_cmd)
    }

    fn dispatch_list_devices(&self) -> Result<Value, BrokerError> {
        let presence = self.presence_snapshot()?;
        let serial_candidates = enumerate_serial_ports();
        let terminal_ports = select_terminal_serial_ports(&serial_candidates, None);
        let flash_ports = select_cp2102n_flash_ports(&serial_candidates, None);
        let vial_devices = enumerate_vial_devices(VialDeviceFilter::owo_pad());
        Ok(json!({
            "ok": true,
            "terminal_connected": presence.terminal_connected,
            "terminal_port": presence.terminal_port,
            "terminal_ports": terminal_ports,
            "flash_ports": flash_ports,
            "vial_connected": presence.vial_connected,
            "vial_device": presence.vial_device,
            "vial_devices": vial_devices,
        }))
    }

    fn dispatch_espflash(&self, arguments: &Value) -> Result<Value, BrokerError> {
        let mut wire_cmd = build_espflash_command(arguments)?;
        let firmware_path = match arguments.get("firmware_path") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| {
                        BrokerError::InvalidArg("'firmware_path' must be a file path string".into())
                    })?
                    .to_string(),
            ),
        };
        let dry_run = match arguments.get("dry_run") {
            None | Some(Value::Null) => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| BrokerError::InvalidArg("'dry_run' must be a boolean".into()))?,
        };

        let Some(fw_path) = firmware_path else {
            // Backwards-compatible bootloader-only trigger over CDC Port 2 (VID 0x303A).
            let mut guard = self
                .transport
                .lock()
                .map_err(|_| BrokerError::LockPoisoned)?;
            return guard.send_command(&wire_cmd);
        };

        // 1. Validate local .bin file (no traversal, O_NOFOLLOW, <= 16 MiB) and SHA-256.
        let (computed_sha256, firmware_bytes) = validate_firmware_bin_file(&fw_path)?;
        if let Some(expected_sha) = wire_cmd.get("firmware_sha256").and_then(Value::as_str)
            && !owo_config::constant_time_eq(expected_sha.as_bytes(), computed_sha256.as_bytes())
        {
            return Err(BrokerError::InvalidArg(
                "firmware_sha256 does not match firmware_path SHA-256 digest".into(),
            ));
        }
        if let Some(obj) = wire_cmd.as_object_mut() {
            obj.insert(
                "firmware_sha256".into(),
                Value::String(computed_sha256.clone()),
            );
        }

        // 2. Resolve CP2102N Port 3 (VID 0x10C4) target port before resetting device.
        let explicit_port = wire_cmd
            .get("port")
            .and_then(Value::as_str)
            .map(String::from);
        let flash_port = match explicit_port {
            Some(p) => p,
            None => {
                let candidates = enumerate_serial_ports();
                match select_cp2102n_flash_ports(&candidates, None)
                    .into_iter()
                    .next()
                {
                    Some(p) => p,
                    None if dry_run => "dry-run://cp2102n-port3".into(),
                    None => {
                        return Err(BrokerError::Disconnected(
                            "no CP2102N Port 3 (VID 0x10C4) flashing port detected; pass explicit 'port' or connect OwO Terminal".into(),
                        ));
                    }
                }
            }
        };

        // 3. Arm ESP32-S3 ROM download bootloader over CDC Port 2 (VID 0x303A).
        let bootloader_resp = {
            let mut guard = self
                .transport
                .lock()
                .map_err(|_| BrokerError::LockPoisoned)?;
            guard.send_command(&wire_cmd)?
        };
        if bootloader_resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(BrokerError::Transport(format!(
                "system.bootloader rejected by device: {bootloader_resp}"
            )));
        }

        // 4. Invoke espflash against CP2102N Port 3.
        let flash_req = EspflashRequest {
            port: flash_port.clone(),
            firmware_path: fw_path.clone(),
            firmware_sha256: computed_sha256.clone(),
            firmware_bytes,
            dry_run,
        };
        let flash_result = self.espflash_runner.flash(&flash_req)?;
        Ok(json!({
            "ok": true,
            "cmd": "espflash",
            "mode": "espflash",
            "port": flash_port,
            "firmware_path": fw_path,
            "firmware_sha256": computed_sha256,
            "firmware_bytes": firmware_bytes,
            "dry_run": dry_run,
            "bootloader": bootloader_resp,
            "flash": flash_result,
        }))
    }

    fn dispatch_viewer(&self, action: &str, arguments: &Value) -> Result<Value, BrokerError> {
        match action {
            "viewer_get_state" => {
                let state = self.viewer_state_snapshot()?;
                viewer_state_to_value(&state)
            }
            "viewer_set_view" => {
                let mut guard = self
                    .viewer_state
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                let updated = apply_viewer_set_view(&mut guard, arguments)?;
                viewer_state_to_value(&updated)
            }
            "viewer_set_camera" => {
                let mut guard = self
                    .viewer_state
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                let updated = apply_viewer_set_camera(&mut guard, arguments)?;
                viewer_state_to_value(&updated)
            }
            "viewer_set_blowout" => {
                let mut guard = self
                    .viewer_state
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                let updated = apply_viewer_set_blowout(&mut guard, arguments)?;
                viewer_state_to_value(&updated)
            }
            "viewer_select_parts" => {
                let mut guard = self
                    .viewer_state
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                let updated = apply_viewer_select_parts(&mut guard, arguments)?;
                viewer_state_to_value(&updated)
            }
            "viewer_set_schematic" => {
                let mut guard = self
                    .viewer_state
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                let updated = apply_viewer_set_schematic(&mut guard, arguments)?;
                viewer_state_to_value(&updated)
            }
            "viewer_reset" => {
                let mut guard = self
                    .viewer_state
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                let updated = apply_viewer_reset(&mut guard)?;
                viewer_state_to_value(&updated)
            }
            "viewer_ack_state" => {
                let mut guard = self
                    .viewer_state
                    .lock()
                    .map_err(|_| BrokerError::LockPoisoned)?;
                let updated = apply_viewer_ack_state(&mut guard, arguments)?;
                viewer_state_to_value(&updated)
            }
            "viewer_capture_screenshot" => {
                let state = self.viewer_state_snapshot()?;
                let dir = match &self.viewer_screenshots_dir {
                    Some(d) => d.clone(),
                    None => default_viewer_screenshots_dir()?,
                };
                let shot = capture_viewer_screenshot_to_dir(&state, arguments, &dir)?;
                serde_json::to_value(shot).map_err(|_| BrokerError::Framing)
            }
            other => Err(BrokerError::UnknownTool(other.to_string())),
        }
    }

    fn dispatch_vial_read(&self, action: &str, arguments: &Value) -> Result<Value, BrokerError> {
        let mut guard = self.vial.lock().map_err(|_| BrokerError::LockPoisoned)?;
        let timeout = self.vial_timeout;

        match action {
            "vial_get_protocol_version" => {
                let version = vial_get_protocol_version(&mut *guard, timeout)?;
                let device = guard.device_info();
                Ok(json!({
                    "ok": true,
                    "protocol_version": version,
                    "device": device,
                }))
            }
            "vial_get_layer_count" => {
                let layer_count = vial_get_layer_count(&mut *guard, timeout)?;
                Ok(json!({
                    "ok": true,
                    "layer_count": layer_count,
                }))
            }
            "vial_get_keymap" => {
                if arguments.get("offset").is_some_and(|v| !v.is_null())
                    || arguments.get("size").is_some_and(|v| !v.is_null())
                {
                    let offset = parse_optional_u16(arguments, "offset")?.unwrap_or(0);
                    let size = parse_required_u16(arguments, "size")?;
                    let data = vial_get_keymap_buffer(&mut *guard, offset, size, timeout)?;
                    Ok(json!({
                        "ok": true,
                        "offset": offset,
                        "size": data.len(),
                        "data": data,
                    }))
                } else {
                    let layer = parse_required_u8(arguments, "layer")?;
                    let row = parse_required_u8(arguments, "row")?;
                    let col = parse_required_u8(arguments, "col")?;
                    let keycode = vial_get_keycode(&mut *guard, layer, row, col, timeout)?;
                    Ok(json!({
                        "ok": true,
                        "layer": layer,
                        "row": row,
                        "col": col,
                        "keycode": keycode,
                    }))
                }
            }
            "vial_get_macro_buffer" => {
                let offset = parse_optional_u16(arguments, "offset")?.unwrap_or(0);
                let size = parse_optional_u16(arguments, "size")?;
                let (buffer_size, data) =
                    vial_get_macro_buffer(&mut *guard, offset, size, timeout)?;
                Ok(json!({
                    "ok": true,
                    "buffer_size": buffer_size,
                    "offset": offset,
                    "data": data,
                }))
            }
            "vial_get_switch_matrix" => {
                let data = vial_get_switch_matrix(&mut *guard, timeout)?;
                let mask = data.first().copied().unwrap_or(0);
                let pressed_keys = [(mask & 0x01) != 0, (mask & 0x02) != 0, (mask & 0x04) != 0];
                Ok(json!({
                    "ok": true,
                    "mask": mask,
                    "row0_mask": mask,
                    "pressed_keys": pressed_keys,
                    "data": data,
                }))
            }
            "vial_get_keyboard_value" => {
                let value_id = parse_required_u8(arguments, "value_id")?;
                let data = vial_get_keyboard_value(&mut *guard, value_id, timeout)?;
                Ok(json!({
                    "ok": true,
                    "value_id": value_id,
                    "data": data,
                }))
            }
            "vial_get_lighting_value" => {
                let subcmd = parse_required_u8(arguments, "subcmd")?;
                let query = parse_optional_subcmd_bytes(arguments, "data")?;
                let data = vial_get_lighting_value(&mut *guard, subcmd, &query, timeout)?;
                if subcmd == VIALRGB_CMD_MODE && data.len() >= 6 {
                    let effect_id = u16::from_le_bytes([data[0], data[1]]);
                    Ok(json!({
                        "ok": true,
                        "subcmd": subcmd,
                        "effect_id": effect_id,
                        "speed": data[2],
                        "hue": data[3],
                        "sat": data[4],
                        "val": data[5],
                        "data": data,
                    }))
                } else {
                    Ok(json!({
                        "ok": true,
                        "subcmd": subcmd,
                        "data": data,
                    }))
                }
            }
            other => Err(BrokerError::UnknownTool(other.to_string())),
        }
    }

    fn dispatch_vial_write(&self, action: &str, arguments: &Value) -> Result<Value, BrokerError> {
        let mut guard = self.vial.lock().map_err(|_| BrokerError::LockPoisoned)?;
        let timeout = self.vial_timeout;

        match action {
            "vial_set_keymap" => {
                let layer = parse_required_u8(arguments, "layer")?;
                let row = parse_required_u8(arguments, "row")?;
                let col = parse_required_u8(arguments, "col")?;
                let keycode = parse_required_u16(arguments, "keycode")?;
                let applied = vial_set_keycode(&mut *guard, layer, row, col, keycode, timeout)?;
                Ok(json!({
                    "ok": true,
                    "layer": layer,
                    "row": row,
                    "col": col,
                    "keycode": applied,
                }))
            }
            "vial_set_macro_buffer" => {
                let offset = parse_optional_u16(arguments, "offset")?.unwrap_or(0);
                let data = parse_byte_array(arguments, "data")?;
                let written = vial_set_macro_buffer(&mut *guard, offset, &data, timeout)?;
                Ok(json!({
                    "ok": true,
                    "offset": offset,
                    "bytes_written": written,
                }))
            }
            "vial_reset_eeprom" => {
                let confirm = arguments
                    .get("confirm")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if confirm != "RESET_EEPROM" {
                    return Err(BrokerError::InvalidArg(
                        "vial_reset_eeprom requires confirm == \"RESET_EEPROM\"".into(),
                    ));
                }
                vial_reset_eeprom(&mut *guard, timeout)?;
                Ok(json!({
                    "ok": true,
                    "eeprom_reset": true,
                }))
            }
            "vial_set_lighting_value" => {
                let subcmd = parse_required_u8(arguments, "subcmd")?;
                let payload = if arguments.get("data").is_some_and(|v| !v.is_null()) {
                    parse_optional_subcmd_bytes(arguments, "data")?
                } else if subcmd == VIALRGB_CMD_MODE {
                    let effect_id = parse_required_u16(arguments, "effect_id")?;
                    let speed = parse_required_u8(arguments, "speed")?;
                    let hue = parse_required_u8(arguments, "hue")?;
                    let sat = parse_required_u8(arguments, "sat")?;
                    let val = parse_required_u8(arguments, "val")?;
                    let [ef_lo, ef_hi] = effect_id.to_le_bytes();
                    vec![ef_lo, ef_hi, speed, hue, sat, val]
                } else {
                    Vec::new()
                };
                let echoed = vial_set_lighting_value(&mut *guard, subcmd, &payload, timeout)?;
                Ok(json!({
                    "ok": true,
                    "subcmd": subcmd,
                    "data": echoed,
                }))
            }
            other => Err(BrokerError::UnknownTool(other.to_string())),
        }
    }
}

fn parse_required_u8(args: &Value, key: &str) -> Result<u8, BrokerError> {
    let raw = args
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| BrokerError::InvalidArg(format!("missing or invalid integer '{key}'")))?;
    u8::try_from(raw)
        .map_err(|_| BrokerError::InvalidArg(format!("'{key}' ({raw}) out of u8 range")))
}

fn parse_required_u16(args: &Value, key: &str) -> Result<u16, BrokerError> {
    parse_optional_u16(args, key)?
        .ok_or_else(|| BrokerError::InvalidArg(format!("missing or invalid integer '{key}'")))
}

fn parse_optional_u16(args: &Value, key: &str) -> Result<Option<u16>, BrokerError> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val
        .as_u64()
        .ok_or_else(|| BrokerError::InvalidArg(format!("invalid integer '{key}'")))?;
    let parsed = u16::try_from(raw)
        .map_err(|_| BrokerError::InvalidArg(format!("'{key}' ({raw}) out of u16 range")))?;
    Ok(Some(parsed))
}

fn parse_byte_array(args: &Value, key: &str) -> Result<Vec<u8>, BrokerError> {
    let arr = args
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| BrokerError::InvalidArg(format!("missing byte array '{key}'")))?;
    if arr.len() > VIAL_MAX_BUFFER_BYTES {
        return Err(BrokerError::VialPacketTooLarge {
            actual: arr.len(),
            max: VIAL_MAX_BUFFER_BYTES,
        });
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw = item
            .as_u64()
            .ok_or_else(|| BrokerError::InvalidArg(format!("'{key}[{idx}]' is not an integer")))?;
        let byte = u8::try_from(raw).map_err(|_| {
            BrokerError::InvalidArg(format!("'{key}[{idx}]' ({raw}) out of byte range 0..=255"))
        })?;
        out.push(byte);
    }
    Ok(out)
}

fn parse_optional_subcmd_bytes(args: &Value, key: &str) -> Result<Vec<u8>, BrokerError> {
    let Some(val) = args.get(key) else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| BrokerError::InvalidArg(format!("'{key}' must be a byte array")))?;
    if arr.len() > VIAL_SUBCMD_PAYLOAD_MAX_BYTES {
        return Err(BrokerError::VialPacketTooLarge {
            actual: arr.len(),
            max: VIAL_SUBCMD_PAYLOAD_MAX_BYTES,
        });
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw = item
            .as_u64()
            .ok_or_else(|| BrokerError::InvalidArg(format!("'{key}[{idx}]' is not an integer")))?;
        let byte = u8::try_from(raw).map_err(|_| {
            BrokerError::InvalidArg(format!("'{key}[{idx}]' ({raw}) out of byte range 0..=255"))
        })?;
        out.push(byte);
    }
    Ok(out)
}

/// Returns the canonical `owo_hardware_*` Service RPC v1 tool definitions:
/// 6 everyday OwO Terminal CDC tools + 4 read-only Vial HID tools + 3 approval-gated Vial HID
/// write tools + 2 high-risk approval-gated destructive Terminal tools (`system_factory_wipe`,
/// `espflash`).
#[must_use]
pub fn safe_hardware_tools() -> Vec<ServiceToolDef> {
    vec![
        ServiceToolDef {
            name: "owo_hardware_set_avatar_state".into(),
            description: "Set OwO Terminal AMOLED avatar state (idle|thinking|working|happy|alert|sleeping) with optional subtitle, duration_ms, and foley clip.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "state": { "type": "string", "enum": ["idle", "thinking", "working", "happy", "alert", "sleeping"] },
                    "subtitle": { "type": "string", "maxLength": 64 },
                    "duration_ms": { "type": "integer", "minimum": 0, "maximum": 2147483647 },
                    "foley": { "type": "string", "maxLength": 48 }
                },
                "required": ["state"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_play_foley".into(),
            description: "Play a built-in or uploaded Foley audio clip on OwO Terminal (300 Hz HPF + 6 dB limiter enforced in firmware).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "clip_id": { "type": "string", "minLength": 1, "maxLength": 48 },
                    "volume": { "type": "integer", "minimum": 0, "maximum": 100 }
                },
                "required": ["clip_id"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_set_ambient_rgb".into(),
            description: "Configure OwO Terminal 6x SK6812MINI-E ambient RGB underglow (firmware-enforced <= 200 mA current cap).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["follow_avatar", "breathe", "pulse", "solid", "pad_sync", "uwu_match", "off"] },
                    "color": { "type": "string", "pattern": "^#[0-9A-Fa-f]{6}$" },
                    "brightness": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "speed": { "type": "integer", "minimum": 0, "maximum": 100 }
                },
                "required": ["mode"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_show_status_card".into(),
            description: "Display a structured Status Card overlay on the OwO Terminal 600x450 AMOLED panel.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "lines": { "type": "array", "maxItems": 6, "items": { "type": "string", "maxLength": 80 } },
                    "progress": { "type": "integer", "minimum": -1, "maximum": 100 },
                    "accent": { "type": "string", "pattern": "^#[0-9A-Fa-f]{6}$" },
                    "mono_snippet": { "type": "string", "maxLength": 128 }
                },
                "required": ["title"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_clear_card".into(),
            description: "Dismiss the active Status Card and restore the active OwO Terminal avatar.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_get_terminal_status".into(),
            description: "Query live OwO Terminal hardware/firmware identity, avatar state, audio/RGB state, and uptime (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_get_protocol_version".into(),
            description: "Read OwO Pad VIA/Vial Raw HID (0xFF60/0x61) protocol version and device identity (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_get_layer_count".into(),
            description: "Read OwO Pad dynamic keymap layer count via Vial Raw HID (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_get_keymap".into(),
            description: "Read an OwO Pad keycode by (layer, row, col) or a bounded keymap buffer slice (offset, size <= 1024) via Vial Raw HID (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "layer": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "row": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "col": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "offset": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "size": { "type": "integer", "minimum": 1, "maximum": 1024 }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_get_macro_buffer".into(),
            description: "Read OwO Pad Vial macro buffer capacity and bounded contents (<= 1024 bytes) via Raw HID (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "offset": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "size": { "type": "integer", "minimum": 0, "maximum": 1024 }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_set_keymap".into(),
            description: "Write a keycode at (layer, row, col) on OwO Pad via Vial Raw HID (approval-gated via owo ui approve).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "layer": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "row": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "col": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "keycode": { "type": "integer", "minimum": 0, "maximum": 65535 }
                },
                "required": ["layer", "row", "col", "keycode"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_set_macro_buffer".into(),
            description: "Write a bounded byte slice (<= 1024 bytes) into the OwO Pad Vial macro buffer via Raw HID (approval-gated via owo ui approve).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "offset": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "data": {
                        "type": "array",
                        "maxItems": 1024,
                        "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                    }
                },
                "required": ["data"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_reset_eeprom".into(),
            description: "Reset OwO Pad dynamic Vial EEPROM to firmware defaults (requires confirm == \"RESET_EEPROM\" and approval via owo ui approve).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "confirm": { "type": "string", "const": "RESET_EEPROM" }
                },
                "required": ["confirm"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_system_factory_wipe".into(),
            description: "Factory-wipe OwO Terminal NVS/preferences to firmware defaults (Pillar 5 prompt-user only: requires confirm == \"FACTORY_WIPE\" and high-risk Micro-Approval Card via owo ui approve).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "confirm": { "type": "string", "const": "FACTORY_WIPE" }
                },
                "required": ["confirm"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: true,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_espflash".into(),
            description: "Enter OwO Terminal ESP32-S3 ROM bootloader and optionally flash a validated local .bin firmware image via espflash over CP2102N Port 3 (Pillar 5 prompt-user only: requires confirm == \"ESPFLASH\").".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "confirm": { "type": "string", "const": "ESPFLASH" },
                    "firmware_path": { "type": "string", "minLength": 1, "maxLength": 512 },
                    "firmware_sha256": { "type": "string", "pattern": "^[0-9A-Fa-f]{64}$" },
                    "port": { "type": "string", "minLength": 1, "maxLength": 256 },
                    "dry_run": { "type": "boolean" }
                },
                "required": ["confirm"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: true,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_get_status".into(),
            description: "Query live OwO Terminal hardware/firmware identity, avatar state, audio/RGB state, and uptime (canonical spec alias of get_terminal_status; read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_list_devices".into(),
            description: "Enumerate local OwO Terminal USB CDC ports (VID 0x303A), CP2102N flashing ports (VID 0x10C4), and OwO Pad Vial HID devices (0xFF60/0x61) (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_foley_stop".into(),
            description: "Immediately stop active Foley audio playback on OwO Terminal and place MAX98357A in low-power shutdown.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_foley_mute".into(),
            description: "Persist master audio mute state on OwO Terminal (immediately stops active playback when muted=true).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "muted": { "type": "boolean" }
                },
                "required": ["muted"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_config_get".into(),
            description: "Read persisted OwO Terminal NVS configuration (brightness, volume, RGB cap, default avatar, Wi-Fi status; never returns passwords; read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_config_set".into(),
            description: "Persist OwO Terminal NVS configuration with strict electrical/hardware safety bounds (amoled_brightness 0..255, audio_volume 0..100, rgb_cap_ma 50..200).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "amoled_brightness": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "audio_volume": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "audio_muted": { "type": "boolean" },
                    "rgb_mode": { "type": "string", "enum": ["follow_avatar", "breathe", "pulse", "solid", "pad_sync", "uwu_match", "off"] },
                    "rgb_color": { "type": "string", "pattern": "^#[0-9A-Fa-f]{6}$" },
                    "rgb_brightness": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "rgb_speed": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "rgb_cap_ma": { "type": "integer", "minimum": 50, "maximum": 200 },
                    "default_avatar": { "type": "string", "enum": ["idle", "thinking", "working", "happy", "alert", "sleeping"] },
                    "wifi_enabled": { "type": "boolean" },
                    "wifi_ssid": { "type": "string", "maxLength": 32 },
                    "wifi_password": { "type": "string", "maxLength": 64 }
                },
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_anim_play".into(),
            description: "Play an uploaded avatar animation asset on OwO Terminal AMOLED.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string", "minLength": 1, "maxLength": 48 },
                    "duration_ms": { "type": "integer", "minimum": 0, "maximum": 2147483647 },
                    "loop": { "type": "boolean" }
                },
                "required": ["asset_id"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_frame_push".into(),
            description: "Push a bounded 2-pixel-aligned RGB565_RAW or RGB565_RLE binary pixel strip (<= 4078 B) to the OwO Terminal 600x450 AMOLED.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "x": { "type": "integer", "minimum": 0, "maximum": 598 },
                    "y": { "type": "integer", "minimum": 0, "maximum": 448 },
                    "w": { "type": "integer", "minimum": 2, "maximum": 600 },
                    "h": { "type": "integer", "minimum": 2, "maximum": 450 },
                    "encoding": { "type": "string", "enum": ["rgb565_raw", "rgb565_rle"] },
                    "flags": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "data_b64": { "type": "string", "minLength": 1, "maxLength": 5440 }
                },
                "required": ["x", "y", "w", "h", "encoding", "data_b64"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_asset_upload".into(),
            description: "Upload a bounded chunk (<= 2048 B raw, <= 256 KiB total) of a user avatar or .wav Foley asset to OwO Terminal Flash.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string", "minLength": 1, "maxLength": 48 },
                    "kind": { "type": "string", "enum": ["avatar", "foley_wav"] },
                    "offset": { "type": "integer", "minimum": 0, "maximum": 262144 },
                    "total_size": { "type": "integer", "minimum": 1, "maximum": 262144 },
                    "data_b64": { "type": "string", "maxLength": 2736 },
                    "final": { "type": "boolean" }
                },
                "required": ["asset_id", "kind", "offset", "total_size", "data_b64", "final"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_asset_list".into(),
            description: "List user-uploaded avatar and Foley assets stored on OwO Terminal Flash (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_asset_delete".into(),
            description: "Delete a user-uploaded avatar or Foley asset from OwO Terminal Flash (stock built-ins are protected in firmware).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string", "minLength": 1, "maxLength": 48 }
                },
                "required": ["asset_id"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_telemetry_subscribe".into(),
            description: "Enable or disable opt-in real-time Digital Twin telemetry streaming (1..30 Hz) on OwO Terminal.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "enabled": { "type": "boolean" },
                    "rate_hz": { "type": "integer", "minimum": 0, "maximum": 30 }
                },
                "required": ["enabled"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_get_switch_matrix".into(),
            description: "Read live OwO Pad switch matrix state (VIA 0x02 / 0x03) via Vial Raw HID (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_get_keyboard_value".into(),
            description: "Read a VIA keyboard value (0x02) by value_id on OwO Pad via Vial Raw HID (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "value_id": { "type": "integer", "minimum": 0, "maximum": 255 }
                },
                "required": ["value_id"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_set_lighting_value".into(),
            description: "Write a VIA/VialRGB lighting value (0x07) on OwO Pad via Vial Raw HID (firmware-capped <= 148.2 mA).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "subcmd": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "data": {
                        "type": "array",
                        "maxItems": 30,
                        "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                    },
                    "effect_id": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "speed": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "hue": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "sat": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "val": { "type": "integer", "minimum": 0, "maximum": 255 }
                },
                "required": ["subcmd"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_vial_get_lighting_value".into(),
            description: "Read a VIA/VialRGB lighting value (0x08) on OwO Pad via Vial Raw HID (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "subcmd": { "type": "integer", "minimum": 0, "maximum": 255 },
                    "data": {
                        "type": "array",
                        "maxItems": 30,
                        "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                    }
                },
                "required": ["subcmd"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_get_state".into(),
            description: "Read the current declarative ViewerStateV1 snapshot for owo ui hardware/viewer (read-only).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_set_view".into(),
            description: "Set owo ui hardware/viewer layout mode (3d|schematic|split) and optional GLB model variant (read-only UI state).".into(),
            input_schema: viewer_set_view_schema(),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_set_camera".into(),
            description: "Set owo ui hardware/viewer deterministic camera via preset, explicit {position, target, fov}, or spherical {azimuth_deg, elevation_deg, distance_mm, target} (read-only UI state).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "preset": { "type": "string", "enum": ["iso_front", "iso_rear", "front", "rear", "left", "right", "top", "bottom", "pcb_top", "pcb_bottom", "pogo_dock", "display_ramp"] },
                    "position": { "type": "array", "minItems": 3, "maxItems": 3, "items": { "type": "number", "minimum": -5000.0, "maximum": 5000.0 } },
                    "target": { "type": "array", "minItems": 3, "maxItems": 3, "items": { "type": "number", "minimum": -5000.0, "maximum": 5000.0 } },
                    "fov": { "type": "number", "minimum": 10.0, "maximum": 120.0 },
                    "azimuth_deg": { "type": "number", "minimum": -360.0, "maximum": 360.0 },
                    "elevation_deg": { "type": "number", "minimum": -89.9, "maximum": 89.9 },
                    "distance_mm": { "type": "number", "minimum": 10.0, "maximum": 2000.0 }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_set_blowout".into(),
            description: "Set owo ui hardware/viewer assembly blowout mode (assembled|cutaway|full_blowout|pcb_ic_blowout), factor (0.0..1.0), and show_cables (read-only UI state).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["assembled", "cutaway", "full_blowout", "pcb_ic_blowout"] },
                    "factor": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "show_cables": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_select_parts".into(),
            description: "Select, isolate, hide, or x-ray GLB part IDs in owo ui hardware/viewer (read-only UI state).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "selected": { "type": "array", "maxItems": 256, "items": { "type": "string", "minLength": 1, "maxLength": 128 } },
                    "isolated": { "type": "array", "maxItems": 256, "items": { "type": "string", "minLength": 1, "maxLength": 128 } },
                    "hidden": { "type": "array", "maxItems": 256, "items": { "type": "string", "minLength": 1, "maxLength": 128 } },
                    "xray": { "type": "array", "maxItems": 256, "items": { "type": "string", "minLength": 1, "maxLength": 128 } }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_set_schematic".into(),
            description: "Set active KiCad 10 schematic board (terminal|pad), sheet, zoom, pan, and highlighted reference designators in owo ui hardware/viewer (read-only UI state).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "board": { "type": "string", "enum": ["terminal", "pad"] },
                    "sheet": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "zoom": { "type": "number", "minimum": 0.1, "maximum": 20.0 },
                    "pan": {
                        "type": "object",
                        "properties": {
                            "x": { "type": "number", "minimum": -10000.0, "maximum": 10000.0 },
                            "y": { "type": "number", "minimum": -10000.0, "maximum": 10000.0 }
                        },
                        "required": ["x", "y"],
                        "additionalProperties": false
                    },
                    "highlight_designators": { "type": "array", "maxItems": 128, "items": { "type": "string", "minLength": 1, "maxLength": 16 } }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_reset".into(),
            description: "Reset owo ui hardware/viewer state to defaults with incremented revision (read-only UI state).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_capture_screenshot".into(),
            description: "Capture a 0600 PNG screenshot of owo ui hardware/viewer into ~/Library/Caches/owo/hardware/viewer-screenshots/ and return path-only metadata (zero image blobs over IPC).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "width": { "type": "integer", "minimum": 1, "maximum": 8192 },
                    "height": { "type": "integer", "minimum": 1, "maximum": 8192 },
                    "wait_for_revision": { "type": "integer", "minimum": 0, "maximum": 9_007_199_254_740_991_u64 }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
        ServiceToolDef {
            name: "owo_hardware_viewer_ack_state".into(),
            description: "Acknowledge that owo ui hardware/viewer has rendered up to applied_revision (updates applied_revision <= revision).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "applied_revision": { "type": "integer", "minimum": 0, "maximum": 9_007_199_254_740_991_u64 }
                },
                "required": ["applied_revision"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            safety_kill_switch: false,
        },
    ]
}

impl<T: HardwareTransport, H: VialHidTransport> ServiceHandler for HardwareBroker<T, H> {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        self.touch_activity();
        Ok(PingResult {
            ok: true,
            service: HARDWARE_SERVICE_NAME.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        self.touch_activity();
        let (connected, port) = {
            let guard = self.transport.lock().map_err(|_| IpcError::LockPoisoned)?;
            (guard.is_connected(), guard.port_path().map(String::from))
        };
        let (vial_connected, vial_device) = {
            let guard = self.vial.lock().map_err(|_| IpcError::LockPoisoned)?;
            (guard.is_connected(), guard.device_info())
        };
        let status = if connected || vial_connected {
            HealthStatus::Ok
        } else {
            HealthStatus::Degraded
        };
        Ok(HealthResult {
            status,
            service: HARDWARE_SERVICE_NAME.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            details: json!({
                "connected": connected,
                "port": port,
                "vial_connected": vial_connected,
                "vial_device": vial_device,
                "active_clients": self.active_clients(),
                "commands_served": self.commands_served(),
            }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        self.touch_activity();
        Ok(ServiceDescribeResult {
            service: HARDWARE_SERVICE_NAME.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: safe_hardware_tools(),
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        self.dispatch_safe_tool(params)
            .map_err(|e| IpcError::Protocol(e.to_string()))
    }
}
