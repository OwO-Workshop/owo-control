use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Fail-closed MCP capability tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyTier {
    #[default]
    Off,
    ReadOnly,
    PromptUser,
    Allow,
}

impl PolicyTier {
    /// Canonical string representation matching `mcp-policy.schema.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ReadOnly => "read-only",
            Self::PromptUser => "prompt-user",
            Self::Allow => "allow",
        }
    }

    /// Returns true if the service exposes any tools at all.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Shared hub configuration (`~/.config/owo/owo.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwoConfig {
    pub schema_version: u32,
    #[serde(default = "default_profile_name")]
    pub active_profile: String,
    #[serde(default)]
    pub theme: ThemeConfig,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentProfile>,
    #[serde(default)]
    pub hotkeys: HotkeysConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileOverlay>,
}

impl Default for OwoConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            active_profile: default_profile_name(),
            theme: ThemeConfig::default(),
            agents: BTreeMap::new(),
            hotkeys: HotkeysConfig::default(),
            security: SecurityConfig::default(),
            profiles: BTreeMap::new(),
        }
    }
}

fn default_profile_name() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeConfig {
    #[serde(default = "default_theme_preset")]
    pub preset: String,
    #[serde(default)]
    pub follow_system: bool,
    #[serde(default = "default_accent_hex")]
    pub accent_hex: String,
    #[serde(default = "default_font_family")]
    pub font_family_mono: String,
    #[serde(default = "default_font_size")]
    pub font_size_pt: f64,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self {
            preset: default_theme_preset(),
            follow_system: false,
            accent_hex: default_accent_hex(),
            font_family_mono: default_font_family(),
            font_size_pt: default_font_size(),
        }
    }
}

fn default_theme_preset() -> String {
    "owo_brass".to_string()
}
fn default_accent_hex() -> String {
    "#C8A86B".to_string()
}
fn default_font_family() -> String {
    "JetBrains Mono".to_string()
}
const fn default_font_size() -> f64 {
    13.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ThemeOverlay {
    pub preset: Option<String>,
    pub follow_system: Option<bool>,
    pub accent_hex: Option<String>,
    pub font_family_mono: Option<String>,
    pub font_size_pt: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProfile {
    pub binary: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub label: Option<String>,
    #[serde(default = "default_profile_name")]
    pub mcp_profile: String,
    #[serde(default)]
    pub scrub_env: Vec<String>,
    #[serde(default)]
    pub allow_env: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HotkeysConfig {
    #[serde(default = "default_open_control")]
    pub open_control: String,
    #[serde(default = "default_speak_ptt")]
    pub speak_push_to_talk: String,
    #[serde(default)]
    pub speak_toggle_meeting: Option<String>,
    #[serde(default = "default_mux_hop")]
    pub mux_hop_next_attention: String,
}

impl Default for HotkeysConfig {
    fn default() -> Self {
        Self {
            open_control: default_open_control(),
            speak_push_to_talk: default_speak_ptt(),
            speak_toggle_meeting: None,
            mux_hop_next_attention: default_mux_hop(),
        }
    }
}

fn default_open_control() -> String {
    "Cmd+Comma".to_string()
}
fn default_speak_ptt() -> String {
    "Fn".to_string()
}
fn default_mux_hop() -> String {
    "F13".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HotkeysOverlay {
    pub open_control: Option<String>,
    pub speak_push_to_talk: Option<String>,
    pub speak_toggle_meeting: Option<String>,
    pub mux_hop_next_attention: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default = "default_ssh_control_dir")]
    pub ssh_control_dir: String,
    #[serde(default = "default_true")]
    pub fail_closed_on_mode_drift: bool,
    #[serde(default = "default_true")]
    pub require_signed_components: bool,
    #[serde(default = "default_true")]
    pub allow_air_gap_import: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            ssh_control_dir: default_ssh_control_dir(),
            fail_closed_on_mode_drift: true,
            require_signed_components: true,
            allow_air_gap_import: true,
        }
    }
}

fn default_ssh_control_dir() -> String {
    "${DARWIN_USER_TEMP_DIR}/owo-ssh".to_string()
}
const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProfileOverlay {
    pub extends: Option<String>,
    pub description: Option<String>,
    pub theme: Option<ThemeOverlay>,
    pub hotkeys: Option<HotkeysOverlay>,
    pub mcp_profile: Option<String>,
}

/// Optional per-product overlay (`~/.config/owo/mux.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MuxConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub local: serde_json::Value,
    #[serde(default)]
    pub hosts: serde_json::Value,
    #[serde(default)]
    pub ui: serde_json::Value,
    #[serde(default)]
    pub tickets: serde_json::Value,
    #[serde(default)]
    pub repos: serde_json::Value,
    #[serde(default)]
    pub bridges: serde_json::Value,
    #[serde(default)]
    pub terminal_bridge: serde_json::Value,
}

/// Optional per-product overlay (`~/.config/owo/speak.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeakConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub audio: serde_json::Value,
    #[serde(default)]
    pub asr: serde_json::Value,
    #[serde(default)]
    pub cleanup: serde_json::Value,
    #[serde(default)]
    pub pill: serde_json::Value,
    #[serde(default)]
    pub meetings: serde_json::Value,
    #[serde(default)]
    pub vault: serde_json::Value,
    #[serde(default)]
    pub public_glossary: Vec<String>,
}

/// Optional per-product overlay (`~/.config/owo/hardware.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub helper: serde_json::Value,
    #[serde(default)]
    pub terminal: serde_json::Value,
    #[serde(default)]
    pub pad: serde_json::Value,
}

/// Optional per-product overlay (`~/.config/owo/harness.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub workspace: HarnessWorkspaceConfig,
    #[serde(default)]
    pub monitor: serde_json::Value,
    #[serde(default)]
    pub artifact: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessWorkspaceConfig {
    #[serde(default = "default_owo_home_str")]
    pub owo_home: String,
    #[serde(default)]
    pub projects_dir: Option<String>,
    #[serde(default)]
    pub branch_handle: Option<String>,
    #[serde(default = "default_merge_level")]
    pub default_merge_level: String,
    #[serde(default = "default_true")]
    pub pull_only_harness: bool,
    #[serde(default)]
    pub auto_execute_in_zone_b: bool,
}

impl Default for HarnessWorkspaceConfig {
    fn default() -> Self {
        Self {
            owo_home: default_owo_home_str(),
            projects_dir: None,
            branch_handle: None,
            default_merge_level: default_merge_level(),
            pull_only_harness: true,
            auto_execute_in_zone_b: false,
        }
    }
}

fn default_owo_home_str() -> String {
    "~/.owo".to_string()
}
fn default_merge_level() -> String {
    "restrictive".to_string()
}

/// Fail-closed MCP policy (`~/.config/owo/mcp-policy.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPolicyConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub default_action: PolicyTier,
    #[serde(default = "default_true")]
    pub fail_closed_on_invalid: bool,
    #[serde(default = "default_true")]
    pub immutable_via_mcp: bool,
    #[serde(default)]
    pub services: McpServicesPolicy,
    #[serde(default)]
    pub profiles: BTreeMap<String, McpProfilePolicy>,
    #[serde(default)]
    pub audit: McpAuditPolicy,
}

impl McpPolicyConfig {
    /// Returns a strictly fail-closed policy where every service is `off`.
    #[must_use]
    pub fn fail_closed_all_off() -> Self {
        Self {
            schema_version: 1,
            default_action: PolicyTier::Off,
            fail_closed_on_invalid: true,
            immutable_via_mcp: true,
            services: McpServicesPolicy::default(),
            profiles: BTreeMap::new(),
            audit: McpAuditPolicy::default(),
        }
    }

    /// Computes the effective policy tier for a service, honoring `default_action`,
    /// per-service overrides, `speak`'s strict default-`off` invariant, and optional MCP profile.
    #[must_use]
    pub fn effective_tier(&self, service: &str, profile: Option<&str>) -> PolicyTier {
        let base = match service {
            "control" => self
                .services
                .control
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "mux" => self
                .services
                .mux
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "speak" => self
                .services
                .speak
                .as_ref()
                .map_or(PolicyTier::Off, |s| s.mode),
            "hardware" => self
                .services
                .hardware
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "print" => self
                .services
                .print
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "config" => self
                .services
                .config
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "harness" => self
                .services
                .harness
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            _ => self.default_action,
        };

        let tier = if let Some(prof_name) = profile {
            if let Some(prof) = self.profiles.get(prof_name) {
                match service {
                    "control" => prof.services.control.unwrap_or(base),
                    "mux" => prof.services.mux.unwrap_or(base),
                    "speak" => prof.services.speak.unwrap_or(base),
                    "hardware" => prof.services.hardware.unwrap_or(base),
                    "print" => prof.services.print.unwrap_or(base),
                    "config" => prof.services.config.unwrap_or(base),
                    "harness" => prof.services.harness.unwrap_or(base),
                    _ => base,
                }
            } else {
                // Unknown profile fails closed to off!
                return PolicyTier::Off;
            }
        } else {
            base
        };

        // Hard invariant: `config` and `harness` can never exceed `read-only`.
        match service {
            "config" | "harness" => match tier {
                PolicyTier::Off => PolicyTier::Off,
                PolicyTier::ReadOnly | PolicyTier::PromptUser | PolicyTier::Allow => {
                    PolicyTier::ReadOnly
                }
            },
            _ => tier,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpServicesPolicy {
    pub control: Option<McpControlServicePolicy>,
    pub mux: Option<McpMuxServicePolicy>,
    pub speak: Option<McpSpeakServicePolicy>,
    pub hardware: Option<McpHardwareServicePolicy>,
    pub print: Option<McpPrintServicePolicy>,
    pub config: Option<McpReadOnlyServicePolicy>,
    pub harness: Option<McpHarnessServicePolicy>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpControlServicePolicy {
    pub mode: PolicyTier,
    #[serde(default = "default_true")]
    pub require_approval_for_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpMuxServicePolicy {
    pub mode: PolicyTier,
    #[serde(default)]
    pub allow_orchestrate: bool,
    #[serde(default = "default_true")]
    pub deny_pty_descendants: bool,
    #[serde(default = "default_true")]
    pub verify_peer_token: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSpeakServicePolicy {
    pub mode: PolicyTier,
    #[serde(default = "default_true")]
    pub require_touch_id: bool,
    #[serde(default = "default_max_window_bytes")]
    pub max_window_bytes: usize,
    #[serde(default = "default_lease_ttl_secs")]
    pub lease_ttl_secs: u64,
    #[serde(default)]
    pub expose_raw_audio: bool,
    #[serde(default)]
    pub expose_vault_keys: bool,
}

const fn default_max_window_bytes() -> usize {
    16384
}
const fn default_lease_ttl_secs() -> u64 {
    600
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpHardwareServicePolicy {
    pub mode: PolicyTier,
    #[serde(default)]
    pub allow_factory_wipe: bool,
    #[serde(default)]
    pub allow_firmware_flash: bool,
    #[serde(default)]
    pub allow_vial_eeprom_write: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPrintServicePolicy {
    pub mode: PolicyTier,
    #[serde(default = "default_true")]
    pub require_approval_for_physical_actions: bool,
    #[serde(default)]
    pub allow_unapproved_start_print: bool,
    #[serde(default)]
    pub allow_unapproved_temps: bool,
    #[serde(default)]
    pub allow_unapproved_stop_print: bool,
    #[serde(default)]
    pub allow_unapproved_gcode: bool,
    #[serde(default)]
    pub allow_public_ip_connections: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpReadOnlyServicePolicy {
    pub mode: PolicyTier,
    #[serde(default)]
    pub allow_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpHarnessServicePolicy {
    pub mode: PolicyTier,
    #[serde(default)]
    pub allow_execution: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpProfilePolicy {
    pub description: Option<String>,
    #[serde(default)]
    pub services: McpProfileServices,
    #[serde(default)]
    pub tool_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub tool_denylist: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpProfileServices {
    pub control: Option<PolicyTier>,
    pub mux: Option<PolicyTier>,
    pub speak: Option<PolicyTier>,
    pub hardware: Option<PolicyTier>,
    pub print: Option<PolicyTier>,
    pub config: Option<PolicyTier>,
    pub harness: Option<PolicyTier>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAuditPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_audit_log_path")]
    pub log_path: String,
    #[serde(default = "default_true")]
    pub redact_arguments: bool,
    #[serde(default = "default_max_audit_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_audit_retention_days")]
    pub retention_days: u32,
}

impl Default for McpAuditPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: default_audit_log_path(),
            redact_arguments: true,
            max_file_bytes: default_max_audit_bytes(),
            retention_days: default_audit_retention_days(),
        }
    }
}

fn default_audit_log_path() -> String {
    "~/Library/Application Support/owo/mcp/audit.jsonl".to_string()
}
const fn default_max_audit_bytes() -> u64 {
    5_242_880
}
const fn default_audit_retention_days() -> u32 {
    14
}
