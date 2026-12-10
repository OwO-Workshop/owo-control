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
    build_avatar_set_command, build_card_clear_command, build_card_show_command,
    build_device_info_command, build_espflash_command, build_factory_wipe_command,
    build_foley_play_command, build_rgb_set_command,
};
use crate::serial::HardwareTransport;
use crate::vial::{
    MacOsVialHidTransport, VIAL_DEFAULT_TIMEOUT_MS, VIAL_MAX_BUFFER_BYTES, VialHidTransport,
    vial_get_keycode, vial_get_keymap_buffer, vial_get_layer_count, vial_get_macro_buffer,
    vial_get_protocol_version, vial_reset_eeprom, vial_set_keycode, vial_set_macro_buffer,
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
    let action = raw_name.strip_prefix("owo_hardware_").unwrap_or(raw_name);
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
        || lower.contains("config.set")
        || lower.contains("asset.delete")
}

/// Thread-safe, zero-network Service RPC v1 hardware broker multiplexing concurrent clients
/// cleanly over OwO Terminal USB CDC (`VID 0x303A` Port 2) and OwO Pad Vial Raw HID (`0xFF60`/`0x61`).
pub struct HardwareBroker<T: HardwareTransport, H: VialHidTransport = MacOsVialHidTransport> {
    transport: Mutex<T>,
    vial: Mutex<H>,
    consumed_approvals: Mutex<HashMap<String, u64>>,
    vial_timeout: Duration,
    approvals_dir: Option<PathBuf>,
    config_dir: Option<PathBuf>,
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
            consumed_approvals: Mutex::new(HashMap::new()),
            vial_timeout,
            approvals_dir,
            config_dir: None,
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
                | "vial_get_protocol_version"
                | "vial_get_layer_count"
                | "vial_get_keymap"
                | "vial_get_macro_buffer"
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
            | "set_ambient_rgb"
            | "show_status_card"
            | "clear_card"
            | "get_terminal_status" => self.dispatch_terminal_cdc(action, arguments)?,

            // OwO Terminal privileged destructive/flashing tools
            "system_factory_wipe" | "espflash" => {
                self.dispatch_privileged_terminal_cdc(action, arguments)?
            }

            // OwO Pad Vial HID read-only tools
            "vial_get_protocol_version"
            | "vial_get_layer_count"
            | "vial_get_keymap"
            | "vial_get_macro_buffer" => self.dispatch_vial_read(action, arguments)?,

            // OwO Pad Vial HID write tools
            "vial_set_keymap" | "vial_set_macro_buffer" | "vial_reset_eeprom" => {
                self.dispatch_vial_write(action, arguments)?
            }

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
            "set_ambient_rgb" => build_rgb_set_command(arguments)?,
            "show_status_card" => build_card_show_command(arguments)?,
            "clear_card" => build_card_clear_command(),
            "get_terminal_status" => build_device_info_command(),
            other => return Err(BrokerError::UnknownTool(other.to_string())),
        };
        let mut guard = self
            .transport
            .lock()
            .map_err(|_| BrokerError::LockPoisoned)?;
        guard.send_command(&wire_cmd)
    }

    fn dispatch_privileged_terminal_cdc(
        &self,
        action: &str,
        arguments: &Value,
    ) -> Result<Value, BrokerError> {
        let wire_cmd = match action {
            "system_factory_wipe" => build_factory_wipe_command(arguments)?,
            "espflash" => build_espflash_command(arguments)?,
            other => return Err(BrokerError::UnknownTool(other.to_string())),
        };
        let mut guard = self
            .transport
            .lock()
            .map_err(|_| BrokerError::LockPoisoned)?;
        guard.send_command(&wire_cmd)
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
            description: "Enter OwO Terminal ESP32-S3 ROM bootloader for espflash firmware flashing (Pillar 5 prompt-user only: requires confirm == \"ESPFLASH\" and high-risk Micro-Approval Card via owo ui approve).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "confirm": { "type": "string", "const": "ESPFLASH" },
                    "firmware_sha256": { "type": "string", "pattern": "^[0-9A-Fa-f]{64}$" },
                    "port": { "type": "string", "minLength": 1, "maxLength": 256 }
                },
                "required": ["confirm"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: true,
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
