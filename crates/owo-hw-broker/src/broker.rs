use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use owo_ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent,
};
use serde_json::json;

use crate::error::BrokerError;
use crate::protocol::{
    build_avatar_set_command, build_card_clear_command, build_card_show_command,
    build_device_info_command, build_foley_play_command, build_rgb_set_command,
};
use crate::serial::HardwareTransport;

/// Service identifier registered in `~/.config/owo/services/hardware.json`.
pub const HARDWARE_SERVICE_NAME: &str = "hardware";

/// Permanently blocked destructive/flashing/Vial actions that `owo-hw-broker` NEVER executes.
#[must_use]
pub fn is_forbidden_hardware_action(raw_name: &str) -> bool {
    let lower = raw_name.to_ascii_lowercase();
    lower.contains("factory_wipe")
        || lower.contains("wipe")
        || lower.contains("espflash")
        || lower.contains("firmware_flash")
        || lower.contains("flash")
        || lower.contains("bootloader")
        || lower.contains("vial")
        || lower.contains("eeprom")
        || lower.contains("config.set")
        || lower.contains("asset.delete")
}

/// Thread-safe, zero-network Service RPC v1 hardware broker multiplexing concurrent clients
/// cleanly over one exclusive OwO Terminal USB CDC transport (`VID 0x303A` Port 2).
pub struct HardwareBroker<T: HardwareTransport> {
    transport: Mutex<T>,
    started_at: Instant,
    last_activity_ms: AtomicU64,
    active_clients: AtomicUsize,
    commands_served: AtomicU64,
}

impl<T: HardwareTransport> HardwareBroker<T> {
    /// Creates a new `HardwareBroker` wrapping `transport`.
    #[must_use]
    pub fn new(transport: T) -> Self {
        Self {
            transport: Mutex::new(transport),
            started_at: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            commands_served: AtomicU64::new(0),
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

    fn dispatch_safe_tool(&self, params: ToolCallParams) -> Result<ToolCallResult, BrokerError> {
        self.touch_activity();
        if is_forbidden_hardware_action(&params.name) {
            return Err(BrokerError::ForbiddenAction(params.name));
        }

        let action = params
            .name
            .strip_prefix("owo_hardware_")
            .unwrap_or(&params.name);

        let wire_cmd = match action {
            "set_avatar_state" => build_avatar_set_command(&params.arguments)?,
            "play_foley" => build_foley_play_command(&params.arguments)?,
            "set_ambient_rgb" => build_rgb_set_command(&params.arguments)?,
            "show_status_card" => build_card_show_command(&params.arguments)?,
            "clear_card" => build_card_clear_command(),
            "get_terminal_status" => build_device_info_command(),
            other => return Err(BrokerError::UnknownTool(other.to_string())),
        };

        let response = {
            let mut guard = self
                .transport
                .lock()
                .map_err(|_| BrokerError::LockPoisoned)?;
            guard.send_command(&wire_cmd)?
        };
        self.commands_served.fetch_add(1, Ordering::Relaxed);
        self.touch_activity();

        let text = serde_json::to_string_pretty(&response).map_err(|_| BrokerError::Framing)?;
        Ok(ToolCallResult {
            content: vec![ToolContent::text(text)],
            is_error: false,
        })
    }
}

/// Returns the canonical 6 safe `owo_hardware_*` Service RPC v1 tool definitions.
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
        },
    ]
}

impl<T: HardwareTransport> ServiceHandler for HardwareBroker<T> {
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
        let status = if connected {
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
