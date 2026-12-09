use std::collections::BTreeMap;

use crate::effective::EffectiveConfig;
use crate::error::ConfigError;
use crate::paths::resolve_owo_home_env;

/// Output format for `owo config export-env`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// Safe POSIX `export KEY='VALUE'` lines (single-quoted, zero `eval` / expansion).
    Sh,
    /// Plain `KEY=VALUE` lines for Python / dotenv readers (rejects newlines and control chars).
    Env,
}

/// Builds the allowlisted, non-secret `OWO_*` environment map from `EffectiveConfig`.
#[must_use]
pub fn build_env_map(effective: &EffectiveConfig) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    vars.insert(
        "OWO_ACTIVE_PROFILE".into(),
        effective.active_profile.clone(),
    );
    vars.insert("OWO_THEME_PRESET".into(), effective.theme.preset.clone());
    vars.insert(
        "OWO_THEME_FOLLOW_SYSTEM".into(),
        effective.theme.follow_system.to_string(),
    );
    vars.insert(
        "OWO_THEME_ACCENT_HEX".into(),
        effective.theme.accent_hex.clone(),
    );
    vars.insert(
        "OWO_THEME_FONT_FAMILY_MONO".into(),
        effective.theme.font_family_mono.clone(),
    );
    vars.insert(
        "OWO_THEME_FONT_SIZE_PT".into(),
        effective.theme.font_size_pt.to_string(),
    );
    vars.insert(
        "OWO_HOTKEY_OPEN_CONTROL".into(),
        effective.hotkeys.open_control.clone(),
    );
    vars.insert(
        "OWO_HOTKEY_SPEAK_PTT".into(),
        effective.hotkeys.speak_push_to_talk.clone(),
    );
    vars.insert(
        "OWO_HOTKEY_MUX_HOP".into(),
        effective.hotkeys.mux_hop_next_attention.clone(),
    );
    vars.insert(
        "OWO_SECURITY_SSH_CONTROL_DIR".into(),
        effective.owo.security.ssh_control_dir.clone(),
    );
    vars.insert(
        "OWO_MCP_POLICY_VALID".into(),
        effective.mcp_policy_valid.to_string(),
    );
    if let Some(ref mp) = effective.resolved_mcp_profile {
        vars.insert("OWO_MCP_PROFILE".into(), mp.clone());
    }
    if let Some(ref harness) = effective.harness() {
        vars.insert(
            "OWO_HARNESS_MERGE_LEVEL".into(),
            harness.workspace.default_merge_level.clone(),
        );
        if let Some(ref handle) = harness.workspace.branch_handle {
            vars.insert("OWO_BRANCH_HANDLE".into(), handle.clone());
        }
        if let Some(ref projects) = harness.workspace.projects_dir {
            vars.insert("OWO_PROJECTS_DIR".into(), projects.clone());
        }
    }
    if let Some(owo_home) = resolve_owo_home_env() {
        vars.insert("OWO_HOME".into(), owo_home.to_string_lossy().into_owned());
    }
    vars
}

/// Validates an environment variable key against `^[A-Z_][A-Z0-9_]*$`.
fn validate_env_key(key: &str) -> Result<(), ConfigError> {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return Err(ConfigError::InvalidKey("empty env key".into()));
    };
    if !(first.is_ascii_uppercase() || first == b'_') {
        return Err(ConfigError::InvalidKey(format!("invalid env key '{key}'")));
    }
    if !bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
        return Err(ConfigError::InvalidKey(format!("invalid env key '{key}'")));
    }
    Ok(())
}

/// Validates that an environment value contains no NUL, newline, or control characters.
fn validate_env_value(key: &str, value: &str) -> Result<(), ConfigError> {
    if value
        .bytes()
        .any(|b| b == 0 || b == b'\n' || b == b'\r' || b < 0x20)
    {
        return Err(ConfigError::InvalidKey(format!(
            "env value for '{key}' contains disallowed control or newline characters"
        )));
    }
    Ok(())
}

/// Shell-safe single-quoting (`'...'` with internal `'` escaped as `'\''`).
#[must_use]
pub fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Formats `vars` safely for Bash/zsh (`Sh`) or Python/dotenv (`Env`) without `eval` injection.
pub fn format_env_exports(
    vars: &BTreeMap<String, String>,
    format: ExportFormat,
) -> Result<String, ConfigError> {
    let mut out = String::new();
    for (key, val) in vars {
        validate_env_key(key)?;
        validate_env_value(key, val)?;
        match format {
            ExportFormat::Sh => {
                out.push_str("export ");
                out.push_str(key);
                out.push('=');
                out.push_str(&shell_single_quote(val));
                out.push('\n');
            }
            ExportFormat::Env => {
                out.push_str(key);
                out.push('=');
                out.push_str(val);
                out.push('\n');
            }
        }
    }
    Ok(out)
}
