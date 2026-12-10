use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::paths::validate_no_traversal;
use crate::secrets::detect_secret_in_str;

/// MCP capability tier (`mcp-policy.schema.json` `#/$defs/serviceTier`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyTier {
    #[serde(rename = "deny", alias = "off")]
    Off,
    ReadOnly,
    PromptUser,
    #[default]
    Allow,
}

impl PolicyTier {
    /// Canonical string representation matching `mcp-policy.schema.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "deny",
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

/// Per-action MCP permission override (`mcp-policy.schema.json` `#/$defs/actionDecision`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionDecision {
    Allow,
    PromptUser,
    #[serde(alias = "off")]
    Deny,
}

impl ActionDecision {
    /// Returns the stricter of two action decisions (`deny > prompt-user > allow`).
    #[must_use]
    pub const fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::PromptUser, _) | (_, Self::PromptUser) => Self::PromptUser,
            (Self::Allow, Self::Allow) => Self::Allow,
        }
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
    pub updates: UpdatesConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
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
            updates: UpdatesConfig::default(),
            logging: LoggingConfig::default(),
            profiles: BTreeMap::new(),
        }
    }
}

/// Centralized structured JSONL logging settings (`~/.config/owo/owo.toml` `[logging]`,
/// `policies/logging.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub services: BTreeMap<String, String>,
    #[serde(default = "default_log_max_file_mb")]
    pub max_file_mb: u64,
    #[serde(default = "default_log_max_rotated_files")]
    pub max_rotated_files: usize,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            services: BTreeMap::new(),
            max_file_mb: default_log_max_file_mb(),
            max_rotated_files: default_log_max_rotated_files(),
        }
    }
}

impl LoggingConfig {
    /// Returns the configured level string for `service`, falling back to global `level`.
    #[must_use]
    pub fn effective_level_for(&self, service: &str) -> &str {
        self.services
            .get(service)
            .map(String::as_str)
            .unwrap_or(self.level.as_str())
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

const fn default_log_max_file_mb() -> u64 {
    10
}

const fn default_log_max_rotated_files() -> usize {
    5
}

/// Opt-in update settings (`~/.config/owo/owo.toml` `[updates]`).
/// Both fields default strictly to `false` to preserve Pillar 2's zero-background-network invariant.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatesConfig {
    #[serde(default)]
    pub auto_check: bool,
    #[serde(default)]
    pub auto_apply: bool,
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
#[serde(deny_unknown_fields)]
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
    pub dispatch: serde_json::Value,
    #[serde(default)]
    pub repos: serde_json::Value,
    #[serde(default)]
    pub bridges: serde_json::Value,
    #[serde(default)]
    pub terminal_bridge: serde_json::Value,
    #[serde(default)]
    pub mux: MuxApps,
}

impl MuxConfig {
    /// Returns the configured `[mux.apps.*]` declarative external app presets.
    #[must_use]
    pub fn apps(&self) -> &BTreeMap<String, MuxAppPreset> {
        &self.mux.apps
    }
}

/// Typed `[mux]` namespace inside `mux.toml` holding `[mux.apps.<id>]` external app launchers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MuxApps {
    #[serde(default)]
    pub apps: BTreeMap<String, MuxAppPreset>,
}

/// Declarative `[mux.apps.<id>]` external desktop app launcher preset matching `mux.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MuxAppPreset {
    pub title: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default = "default_true")]
    pub dock: bool,
}

/// Validates a `[mux.apps.<id>]` preset slug (`^[a-z0-9][a-z0-9_-]{0,47}$`).
pub fn validate_mux_app_id(id: &str) -> Result<(), ConfigError> {
    let bytes = id.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 48
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if !valid {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: format!("$.mux.apps.{id}"),
            message: "preset id must match ^[a-z0-9][a-z0-9_-]{0,47}$".into(),
        });
    }
    Ok(())
}

/// Validates a `[mux.apps.<id>]` preset against schema bounds, argv-only command rules,
/// path traversal refusal, shell invocation denial, and secret scanning.
pub fn validate_mux_app_preset(id: &str, preset: &MuxAppPreset) -> Result<(), ConfigError> {
    validate_mux_app_id(id)?;
    let base_path = format!("$.mux.apps.{id}");

    validate_non_empty_display_str(&preset.title, 128, &format!("{base_path}.title"), "title")?;
    validate_mux_app_command(&preset.command, &format!("{base_path}.command"))?;

    if preset.args.len() > 64 {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: format!("{base_path}.args"),
            message: format!(
                "args has {} items, exceeding maxItems 64",
                preset.args.len()
            ),
        });
    }
    for (idx, arg) in preset.args.iter().enumerate() {
        let arg_path = format!("{base_path}.args[{idx}]");
        if arg.chars().count() > 4096 {
            return Err(ConfigError::SchemaViolation {
                file: "mux.toml".into(),
                json_path: arg_path,
                message: "argument exceeds maxLength 4096".into(),
            });
        }
        if arg.contains('\0') {
            return Err(ConfigError::SchemaViolation {
                file: "mux.toml".into(),
                json_path: arg_path,
                message: "argument contains a NUL byte".into(),
            });
        }
        check_no_secret(arg, &arg_path)?;
    }

    reject_shell_command_invocation(
        &preset.command,
        &preset.args,
        &format!("{base_path}.command"),
    )?;

    if let Some(ref bundle_id) = preset.bundle_id {
        validate_bundle_id(bundle_id, &format!("{base_path}.bundle_id"))?;
    }
    if let Some(ref app_name) = preset.app_name {
        validate_app_name(app_name, &format!("{base_path}.app_name"))?;
    }
    if let Some(ref folder) = preset.folder {
        validate_non_empty_display_str(folder, 64, &format!("{base_path}.folder"), "folder")?;
    }

    Ok(())
}

fn has_control_byte(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn check_no_secret(val: &str, location: &str) -> Result<(), ConfigError> {
    if let Some(pattern) = detect_secret_in_str(val) {
        return Err(ConfigError::SecretDetected {
            file: "mux.toml".into(),
            pattern: pattern.into(),
            location: location.into(),
        });
    }
    Ok(())
}

fn validate_non_empty_display_str(
    val: &str,
    max_chars: usize,
    json_path: &str,
    field: &str,
) -> Result<(), ConfigError> {
    let count = val.chars().count();
    if count == 0 || count > max_chars || has_control_byte(val) || val.trim().is_empty() {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: format!(
                "{field} must be 1..={max_chars} non-control characters with non-whitespace content"
            ),
        });
    }
    check_no_secret(val, json_path)
}

fn is_disallowed_cmd_char(c: char) -> bool {
    matches!(
        c,
        '~' | ';'
            | '|'
            | '&'
            | '$'
            | '`'
            | '>'
            | '<'
            | '('
            | ')'
            | '{'
            | '}'
            | '\\'
            | '"'
            | '\''
            | '*'
            | '?'
            | '!'
    )
}

fn is_disallowed_target_char(c: char) -> bool {
    matches!(
        c,
        ';' | '|'
            | '&'
            | '$'
            | '`'
            | '('
            | ')'
            | '<'
            | '>'
            | '\\'
            | '{'
            | '}'
            | '"'
            | '\''
            | '*'
            | '?'
            | '~'
            | '!'
            | '/'
    )
}

fn validate_mux_app_command(cmd: &str, json_path: &str) -> Result<(), ConfigError> {
    let count = cmd.chars().count();
    if !(2..=1024).contains(&count) {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "command length must be between 2 and 1024 characters".into(),
        });
    }
    if has_control_byte(cmd) {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "command contains NUL or control characters".into(),
        });
    }
    let rest = if let Some(r) = cmd.strip_prefix("~/") {
        r
    } else if let Some(r) = cmd.strip_prefix('/') {
        r
    } else {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "command must be an absolute (/...) or home-relative (~/...) path".into(),
        });
    };
    if rest.is_empty() {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "command path must name an executable or .app bundle".into(),
        });
    }
    let is_app_bundle = rest.len() > 4
        && rest
            .get(rest.len() - 4..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".app"));
    if rest
        .chars()
        .any(|c| is_disallowed_cmd_char(c) || (!is_app_bundle && c == ' '))
    {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message:
                "command contains disallowed shell metacharacters or spaces outside .app bundle"
                    .into(),
        });
    }
    if cmd.contains("//")
        || cmd.contains(" -")
        || cmd.contains("/ ")
        || cmd.contains(" /")
        || cmd.ends_with(' ')
        || cmd
            .rsplit('/')
            .next()
            .is_some_and(|seg| seg.eq_ignore_ascii_case(".app"))
    {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "command contains disallowed path syntax".into(),
        });
    }
    validate_no_traversal(Path::new(cmd))?;
    check_no_secret(cmd, json_path)
}

fn is_shell_binary(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "mksh" | "csh" | "tcsh" | "fish" | "ash"
    )
}

fn is_python_binary(name: &str) -> bool {
    let base = name
        .strip_prefix("pythonw")
        .or_else(|| name.strip_prefix("python"));
    let Some(rest) = base else {
        return false;
    };
    matches!(rest, "" | "2" | "3")
        || rest
            .strip_prefix("3.")
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit() || b == b't'))
        || rest
            .strip_prefix("2.")
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
}

fn has_short_exec_flag(arg: &str, flag: u8) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    // Walk leading ASCII alphabetic short-flag chars; stop once `flag` is seen (covers `-c`, `-uc`, `-c<code>`, `-e`, `-se`, `-e<code>`).
    for b in rest.bytes() {
        if b == flag {
            return true;
        }
        if !b.is_ascii_alphabetic() {
            return false;
        }
    }
    false
}

fn is_shell_exec_flag(arg: &str) -> bool {
    arg == "--command" || arg.starts_with("--command=") || has_short_exec_flag(arg, b'c')
}

fn inline_exec_violation(base: &str, args: &[String]) -> Option<String> {
    if is_shell_binary(base) && args.iter().any(|a| is_shell_exec_flag(a)) {
        return Some(format!("shell invocation ({base} -c/--command)"));
    }
    if is_python_binary(base) && args.iter().any(|a| has_short_exec_flag(a, b'c')) {
        return Some(format!("inline interpreter invocation ({base} -c)"));
    }
    if base == "osascript" && args.iter().any(|a| has_short_exec_flag(a, b'e')) {
        return Some("inline interpreter invocation (osascript -e)".into());
    }
    None
}

fn reject_shell_command_invocation(
    cmd: &str,
    args: &[String],
    json_path: &str,
) -> Result<(), ConfigError> {
    let base = cmd.rsplit('/').next().unwrap_or(cmd).to_ascii_lowercase();

    if let Some(reason) = inline_exec_violation(&base, args) {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: format!(
                "{reason} is disallowed in [mux.apps.*]; specify executable + argv directly"
            ),
        });
    }

    // Fail closed on env: any -S/--split-string, or any denied shell/interpreter inline exec
    // anywhere in argv (covers value-taking flags like -P/-u, flag clusters, and nested env).
    if base == "env" {
        let split_string = args.iter().any(|a| {
            a == "--split-string"
                || a.starts_with("--split-string=")
                || has_short_exec_flag(a, b'S')
        });
        if split_string {
            return Err(ConfigError::SchemaViolation {
                file: "mux.toml".into(),
                json_path: json_path.into(),
                message: "env -S/--split-string is disallowed in [mux.apps.*]".into(),
            });
        }
        let wrapped = args.iter().enumerate().find_map(|(idx, a)| {
            let target_base = a.rsplit('/').next().unwrap_or(a).to_ascii_lowercase();
            inline_exec_violation(&target_base, &args[idx + 1..])
        });
        if let Some(reason) = wrapped {
            return Err(ConfigError::SchemaViolation {
                file: "mux.toml".into(),
                json_path: json_path.into(),
                message: format!("env-wrapped {reason} is disallowed in [mux.apps.*]"),
            });
        }
    }

    Ok(())
}

fn validate_bundle_id(val: &str, json_path: &str) -> Result<(), ConfigError> {
    let count = val.chars().count();
    let Some(first) = val.chars().next() else {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "bundle_id must not be empty".into(),
        });
    };
    if count > 256
        || first == '-'
        || has_control_byte(val)
        || val
            .chars()
            .any(|c| c == ' ' || is_disallowed_target_char(c))
    {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "bundle_id must be 1..=256 safe non-whitespace characters without leading '-'"
                .into(),
        });
    }
    check_no_secret(val, json_path)
}

fn validate_app_name(val: &str, json_path: &str) -> Result<(), ConfigError> {
    let count = val.chars().count();
    let Some(first) = val.chars().next() else {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "app_name must not be empty".into(),
        });
    };
    let last = val.chars().last().unwrap_or(first);
    if count > 256
        || first == '-'
        || first == ' '
        || last == ' '
        || has_control_byte(val)
        || val.chars().any(is_disallowed_target_char)
    {
        return Err(ConfigError::SchemaViolation {
            file: "mux.toml".into(),
            json_path: json_path.into(),
            message: "app_name must be 1..=256 safe characters without leading '-' or edge spaces"
                .into(),
        });
    }
    check_no_secret(val, json_path)
}

/// Optional per-product overlay (`~/.config/owo/speak.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeakConfig {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux_control_socket_enabled: Option<bool>,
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

/// Optional per-product overlay (`~/.config/owo/maker.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerConfig {
    pub schema_version: u32,
    #[serde(default = "default_true")]
    pub local_only: bool,
    #[serde(default = "default_maker_control_socket_path")]
    pub control_socket_path: String,
    #[serde(default)]
    pub mcad: MakerMcadConfig,
    #[serde(default)]
    pub ecad: MakerEcadConfig,
    #[serde(default)]
    pub blender: MakerBlenderConfig,
    #[serde(default)]
    pub dfm: MakerDfmConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerMcadConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_maker_mcad_engine")]
    pub engine: String,
}

impl Default for MakerMcadConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            engine: default_maker_mcad_engine(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerEcadConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_maker_ecad_engine")]
    pub engine: String,
}

impl Default for MakerEcadConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            engine: default_maker_ecad_engine(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerBlenderConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub metal_gpu: bool,
}

impl Default for MakerBlenderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            metal_gpu: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerDfmConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allow_cloud_upload: bool,
}

impl Default for MakerDfmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_cloud_upload: false,
        }
    }
}

fn default_maker_control_socket_path() -> String {
    "~/Library/Application Support/owo/maker/control.sock".to_string()
}
fn default_maker_mcad_engine() -> String {
    "build123d".to_string()
}
fn default_maker_ecad_engine() -> String {
    "kicad".to_string()
}

/// Optional per-product overlay (`~/.config/owo/macros.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacrosConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub macros: MacrosSettings,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacrosSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_macros_keypad_profile")]
    pub keypad_profile: String,
    #[serde(default = "default_macros_hop_hotkey")]
    pub hop_hotkey: String,
    #[serde(default = "default_macros_mux_probe_timeout_ms")]
    pub mux_probe_timeout_ms: u32,
    #[serde(default = "default_macros_fallback_terminals")]
    pub fallback_terminals: Vec<String>,
    #[serde(default)]
    pub actions: BTreeMap<String, MacroAction>,
}

impl Default for MacrosSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            keypad_profile: default_macros_keypad_profile(),
            hop_hotkey: default_macros_hop_hotkey(),
            mux_probe_timeout_ms: default_macros_mux_probe_timeout_ms(),
            fallback_terminals: default_macros_fallback_terminals(),
            actions: BTreeMap::new(),
        }
    }
}

/// Macro action entry in `macros.toml` (`type`, `run`, or `script`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum MacroAction {
    Type {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(rename = "type")]
        text: String,
    },
    Run {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        run: Vec<String>,
    },
    Script {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        script: String,
    },
}

fn default_macros_keypad_profile() -> String {
    "owo-pad".to_string()
}
fn default_macros_hop_hotkey() -> String {
    "F13".to_string()
}
const fn default_macros_mux_probe_timeout_ms() -> u32 {
    500
}
fn default_macros_fallback_terminals() -> Vec<String> {
    vec!["ghostty".to_string(), "iterm2".to_string()]
}

/// Optional per-product overlay (`~/.config/owo/print.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintConfig {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_printer: Option<String>,
    #[serde(default)]
    pub safety: PrintSafetyConfig,
    #[serde(default)]
    pub daemon: PrintDaemonConfig,
    #[serde(default)]
    pub slicer: PrintSlicerConfig,
    #[serde(default)]
    pub mux_bridge: PrintMuxBridgeConfig,
    #[serde(default)]
    pub printers: BTreeMap<String, PrintPrinterProfile>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintSafetyConfig {
    #[serde(default = "default_true")]
    pub lan_only: bool,
    #[serde(default)]
    pub allow_public_ips: bool,
    #[serde(default = "default_true")]
    pub require_approval_for_physical_actions: bool,
    #[serde(default = "default_print_approval_ttl_secs")]
    pub approval_ttl_secs: u32,
    #[serde(default = "default_true")]
    pub require_live_bed_frame: bool,
}

impl Default for PrintSafetyConfig {
    fn default() -> Self {
        Self {
            lan_only: true,
            allow_public_ips: false,
            require_approval_for_physical_actions: true,
            approval_ttl_secs: default_print_approval_ttl_secs(),
            require_live_bed_frame: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintDaemonConfig {
    #[serde(default = "default_print_socket_path")]
    pub socket_path: String,
    #[serde(default = "default_print_idle_timeout_secs")]
    pub idle_timeout_secs: u32,
    #[serde(default = "default_print_camera_frame_max_bytes")]
    pub camera_frame_max_bytes: u64,
    #[serde(default = "default_print_connect_timeout_ms")]
    pub connect_timeout_ms: u32,
}

impl Default for PrintDaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: default_print_socket_path(),
            idle_timeout_secs: default_print_idle_timeout_secs(),
            camera_frame_max_bytes: default_print_camera_frame_max_bytes(),
            connect_timeout_ms: default_print_connect_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintSlicerConfig {
    #[serde(default = "default_print_slicer_backend")]
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_machine_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_process_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_filament_profile: Option<String>,
    #[serde(default = "default_print_slicer_output_dir")]
    pub output_dir: String,
    #[serde(default = "default_print_slicer_timeout_secs")]
    pub timeout_secs: u32,
}

impl Default for PrintSlicerConfig {
    fn default() -> Self {
        Self {
            backend: default_print_slicer_backend(),
            binary_path: None,
            profiles_dir: None,
            default_machine_profile: None,
            default_process_profile: None,
            default_filament_profile: None,
            output_dir: default_print_slicer_output_dir(),
            timeout_secs: default_print_slicer_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintMuxBridgeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_print_mux_bridge_mode")]
    pub mode: String,
    #[serde(default = "default_print_mux_bridge_folder")]
    pub folder: String,
    #[serde(default = "default_print_mux_bridge_debounce_ms")]
    pub debounce_ms: u32,
    #[serde(default = "default_print_mux_bridge_reconnect_initial_ms")]
    pub reconnect_initial_ms: u32,
    #[serde(default = "default_print_mux_bridge_reconnect_max_ms")]
    pub reconnect_max_ms: u32,
    #[serde(default = "default_print_mux_bridge_socket_path")]
    pub socket_path: String,
}

impl Default for PrintMuxBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_print_mux_bridge_mode(),
            folder: default_print_mux_bridge_folder(),
            debounce_ms: default_print_mux_bridge_debounce_ms(),
            reconnect_initial_ms: default_print_mux_bridge_reconnect_initial_ms(),
            reconnect_max_ms: default_print_mux_bridge_reconnect_max_ms(),
            socket_path: default_print_mux_bridge_socket_path(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintPrinterProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub lan_ip: String,
    pub serial: String,
    pub model: String,
    #[serde(default = "default_print_printer_backend")]
    pub backend: String,
    #[serde(default = "default_true")]
    pub developer_mode: bool,
    #[serde(default = "default_print_mqtt_port")]
    pub mqtt_port: u16,
    #[serde(default = "default_print_ftps_port")]
    pub ftps_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vortek_hotends: Option<u8>,
    #[serde(default = "default_print_ams_units")]
    pub ams_units: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_profile: Option<String>,
}

const fn default_print_approval_ttl_secs() -> u32 {
    180
}
fn default_print_socket_path() -> String {
    "~/Library/Application Support/owo/print/control.sock".to_string()
}
const fn default_print_idle_timeout_secs() -> u32 {
    600
}
const fn default_print_camera_frame_max_bytes() -> u64 {
    2_097_152
}
const fn default_print_connect_timeout_ms() -> u32 {
    3000
}
fn default_print_slicer_backend() -> String {
    "orca-slicer".to_string()
}
fn default_print_slicer_output_dir() -> String {
    "~/Library/Application Support/owo/print/slices".to_string()
}
const fn default_print_slicer_timeout_secs() -> u32 {
    300
}
fn default_print_mux_bridge_mode() -> String {
    "per_printer".to_string()
}
fn default_print_mux_bridge_folder() -> String {
    "3D Print".to_string()
}
const fn default_print_mux_bridge_debounce_ms() -> u32 {
    250
}
const fn default_print_mux_bridge_reconnect_initial_ms() -> u32 {
    1000
}
const fn default_print_mux_bridge_reconnect_max_ms() -> u32 {
    30_000
}
fn default_print_mux_bridge_socket_path() -> String {
    "~/Library/Application Support/owo/mux/control.sock".to_string()
}
fn default_print_printer_backend() -> String {
    "bambu-lan".to_string()
}
const fn default_print_mqtt_port() -> u16 {
    8883
}
const fn default_print_ftps_port() -> u16 {
    990
}
const fn default_print_ams_units() -> u8 {
    1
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

/// Opt-in MCP policy (`~/.config/owo/mcp-policy.toml`), default-open (`PolicyTier::Allow`).
fn canonical_mcp_profile_services(profile: &str) -> Option<&'static [&'static str]> {
    match profile {
        "dev" => Some(&["control", "config", "harness", "mux", "speak", "macros"]),
        "maker" => Some(&["maker", "print"]),
        "hardware" => Some(&["hardware"]),
        "engine" => Some(&["engine", "pixel", "room"]),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPolicyConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub default_action: PolicyTier,
    #[serde(default = "default_true")]
    pub fail_closed_on_invalid: bool,
    #[serde(default)]
    pub immutable_via_mcp: bool,
    #[serde(default)]
    pub services: McpServicesPolicy,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub profiles: BTreeMap<String, McpProfilePolicy>,
    #[serde(default)]
    pub audit: McpAuditPolicy,
}

impl McpPolicyConfig {
    /// Returns the default-open policy where every service and action resolves to `allow`.
    #[must_use]
    pub fn default_open_allow_all() -> Self {
        Self {
            schema_version: 1,
            default_action: PolicyTier::Allow,
            fail_closed_on_invalid: true,
            immutable_via_mcp: false,
            services: McpServicesPolicy::default(),
            actions: BTreeMap::new(),
            profiles: BTreeMap::new(),
            audit: McpAuditPolicy::default(),
        }
    }

    /// Returns a strictly fail-closed policy where every service is `deny` (`Off`).
    /// Used exclusively when an existing `mcp-policy.toml` is corrupt, symlinked, or insecurely permissioned.
    #[must_use]
    pub fn fail_closed_all_off() -> Self {
        Self {
            schema_version: 1,
            default_action: PolicyTier::Off,
            fail_closed_on_invalid: true,
            immutable_via_mcp: true,
            services: McpServicesPolicy::default(),
            actions: BTreeMap::new(),
            profiles: BTreeMap::new(),
            audit: McpAuditPolicy::default(),
        }
    }

    /// Returns true if `profile` is either explicitly defined in `mcp-policy.toml` or one of the
    /// 4 built-in canonical Persona Suite profiles (`dev`, `maker`, `hardware`, `engine`).
    #[must_use]
    pub fn has_profile(&self, profile: &str) -> bool {
        self.profiles.contains_key(profile) || canonical_mcp_profile_services(profile).is_some()
    }

    /// Computes the effective policy tier for a service, honoring `default_action`,
    /// per-service overrides, and optional MCP profile.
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
                .map_or(self.default_action, |s| s.mode),
            "hardware" => self
                .services
                .hardware
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "macros" => self
                .services
                .macros
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "print" => self
                .services
                .print
                .as_ref()
                .map_or(self.default_action, |s| s.mode),
            "maker" => self
                .services
                .maker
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
            other => self
                .services
                .extra
                .get(other)
                .map_or(self.default_action, |s| s.mode),
        };

        if let Some(prof_name) = profile {
            let builtin = canonical_mcp_profile_services(prof_name);
            let user_prof = self.profiles.get(prof_name);
            if builtin.is_none() && user_prof.is_none() {
                // Unknown profile fails closed to deny.
                return PolicyTier::Off;
            }
            let profile_default = if builtin.is_some_and(|a| !a.contains(&service)) {
                PolicyTier::Off
            } else {
                base
            };
            if let Some(prof) = user_prof {
                match service {
                    "control" => prof.services.control.unwrap_or(profile_default),
                    "mux" => prof.services.mux.unwrap_or(profile_default),
                    "speak" => prof.services.speak.unwrap_or(profile_default),
                    "hardware" => prof.services.hardware.unwrap_or(profile_default),
                    "macros" => prof.services.macros.unwrap_or(profile_default),
                    "print" => prof.services.print.unwrap_or(profile_default),
                    "maker" => prof.services.maker.unwrap_or(profile_default),
                    "config" => prof.services.config.unwrap_or(profile_default),
                    "harness" => prof.services.harness.unwrap_or(profile_default),
                    other => prof
                        .services
                        .extra
                        .get(other)
                        .copied()
                        .unwrap_or(profile_default),
                }
            } else {
                profile_default
            }
        } else {
            base
        }
    }

    /// Evaluates per-action overrides according to `mcp-policy.schema.json` precedence:
    /// (1) `profile.tool_denylist` / `profile.tool_allowlist` ->
    /// (2) `profile.actions` ->
    /// (3) top-level `actions` and `services.<id>.actions` (stricter wins: `deny > prompt-user > allow`).
    #[must_use]
    pub fn effective_action_override(
        &self,
        service: &str,
        action: &str,
        profile: Option<&str>,
    ) -> Option<ActionDecision> {
        let wire_tool = format!("owo_{service}_{action}");
        if let Some(prof_name) = profile
            && let Some(prof) = self.profiles.get(prof_name)
        {
            if prof.tool_denylist.iter().any(|t| t == &wire_tool) {
                return Some(ActionDecision::Deny);
            }
            if let Some(allowlist) = &prof.tool_allowlist
                && !allowlist.is_empty()
                && !allowlist.iter().any(|t| t == &wire_tool)
            {
                return Some(ActionDecision::Deny);
            }
            if let Some(&dec) = prof.actions.get(&wire_tool) {
                return Some(dec);
            }
        }

        let top = self.actions.get(&wire_tool).copied();
        let svc_action = self
            .service_actions(service)
            .and_then(|m| m.get(action).copied());
        match (top, svc_action) {
            (Some(a), Some(b)) => Some(a.stricter(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Returns the per-service `actions` override map, if configured.
    #[must_use]
    fn service_actions(&self, service: &str) -> Option<&BTreeMap<String, ActionDecision>> {
        match service {
            "control" => self.services.control.as_ref().map(|s| &s.actions),
            "mux" => self.services.mux.as_ref().map(|s| &s.actions),
            "speak" => self.services.speak.as_ref().map(|s| &s.actions),
            "hardware" => self.services.hardware.as_ref().map(|s| &s.actions),
            "macros" => self.services.macros.as_ref().map(|s| &s.actions),
            "print" => self.services.print.as_ref().map(|s| &s.actions),
            "maker" => self.services.maker.as_ref().map(|s| &s.actions),
            "config" => self.services.config.as_ref().map(|s| &s.actions),
            "harness" => self.services.harness.as_ref().map(|s| &s.actions),
            other => self.services.extra.get(other).map(|s| &s.actions),
        }
    }

    /// Returns true if the user opted into per-service write or physical approval gates.
    #[must_use]
    pub fn requires_opt_in_approval(
        &self,
        service: &str,
        is_write: bool,
        is_physical: bool,
    ) -> bool {
        match service {
            "control" => {
                is_write
                    && self
                        .services
                        .control
                        .as_ref()
                        .is_some_and(|s| s.require_approval_for_writes)
            }
            "print" => {
                is_physical
                    && self
                        .services
                        .print
                        .as_ref()
                        .is_some_and(|s| s.require_approval_for_physical_actions)
            }
            other => {
                is_write
                    && self
                        .services
                        .extra
                        .get(other)
                        .is_some_and(|s| s.require_approval_for_writes)
            }
        }
    }

    /// Returns `true` when the user explicitly opted into `deny_pty_descendants = true` for `service`.
    /// Defaults to `false` (default-open) when unset.
    #[must_use]
    pub fn denies_pty_descendants(&self, service: &str) -> bool {
        match service {
            "control" => self
                .services
                .control
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "mux" => self
                .services
                .mux
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "speak" => self
                .services
                .speak
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "hardware" => self
                .services
                .hardware
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "macros" => self
                .services
                .macros
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "print" => self
                .services
                .print
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "maker" => self
                .services
                .maker
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "config" => self
                .services
                .config
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "harness" => self
                .services
                .harness
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            other => self
                .services
                .extra
                .get(other)
                .is_some_and(|s| s.deny_pty_descendants),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct McpServicesPolicy {
    pub control: Option<McpControlServicePolicy>,
    pub mux: Option<McpMuxServicePolicy>,
    pub speak: Option<McpSpeakServicePolicy>,
    pub hardware: Option<McpHardwareServicePolicy>,
    pub macros: Option<McpMacrosServicePolicy>,
    pub print: Option<McpPrintServicePolicy>,
    pub maker: Option<McpMakerServicePolicy>,
    pub config: Option<McpReadOnlyServicePolicy>,
    pub harness: Option<McpHarnessServicePolicy>,
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, McpGenericServicePolicy>,
}

/// Generic per-service MCP policy for open-world drop-in components (`servicePolicy`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpGenericServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default)]
    pub require_approval_for_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpControlServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default)]
    pub require_approval_for_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpMuxServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default = "default_true")]
    pub allow_orchestrate: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default = "default_true")]
    pub verify_peer_token: bool,
}

impl Default for McpMuxServicePolicy {
    fn default() -> Self {
        Self {
            mode: PolicyTier::Allow,
            actions: BTreeMap::new(),
            require_touch_id: false,
            allow_orchestrate: true,
            deny_pty_descendants: false,
            verify_peer_token: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSpeakServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpHardwareServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default)]
    pub allow_factory_wipe: bool,
    #[serde(default)]
    pub allow_firmware_flash: bool,
    #[serde(default)]
    pub allow_vial_eeprom_write: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpMacrosServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default)]
    pub allow_unapproved_writes: bool,
    #[serde(default)]
    pub allow_unapproved_exec: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpPrintServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default)]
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpMakerServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default)]
    pub allow_cloud_upload: bool,
    #[serde(default)]
    pub allow_unapproved_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpReadOnlyServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
    #[serde(default)]
    pub allow_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpHarnessServicePolicy {
    #[serde(default)]
    pub mode: PolicyTier,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub require_touch_id: bool,
    #[serde(default)]
    pub deny_pty_descendants: bool,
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
    pub actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    pub tool_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub tool_denylist: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct McpProfileServices {
    pub control: Option<PolicyTier>,
    pub mux: Option<PolicyTier>,
    pub speak: Option<PolicyTier>,
    pub hardware: Option<PolicyTier>,
    pub macros: Option<PolicyTier>,
    pub print: Option<PolicyTier>,
    pub maker: Option<PolicyTier>,
    pub config: Option<PolicyTier>,
    pub harness: Option<PolicyTier>,
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, PolicyTier>,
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
