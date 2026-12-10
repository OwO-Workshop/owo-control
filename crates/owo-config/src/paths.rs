use std::collections::BTreeSet;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::error::ConfigError;

/// Core hub configuration files owned directly by OwO Control (`owo.toml`, `mcp-policy.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CoreConfigFile {
    Owo,
    McpPolicy,
}

impl CoreConfigFile {
    /// Both core config files in canonical load order.
    pub const ALL: [Self; 2] = [Self::Owo, Self::McpPolicy];

    /// Filename inside `~/.config/owo/`.
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::Owo => "owo.toml",
            Self::McpPolicy => "mcp-policy.toml",
        }
    }

    /// Short CLI identifier for this core config file.
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Owo => "owo",
            Self::McpPolicy => "mcp-policy",
        }
    }
}

/// Validates a canonical open-world component / service identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`).
#[must_use]
pub fn is_valid_component_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Returns `true` if `id` is reserved for a core config file or an `EffectiveConfig` / `owo.toml`
/// top-level field (prevents `#[serde(flatten)]` collisions and `owo config` prefix hijacking).
#[must_use]
pub(crate) fn is_reserved_core_name(id: &str) -> bool {
    matches!(
        id,
        "owo"
            | "mcp-policy"
            | "mcp_policy"
            | "active_profile"
            | "resolved_mcp_profile"
            | "theme"
            | "hotkeys"
            | "agents"
            | "security"
            | "updates"
            | "logging"
            | "profiles"
            | "helper_hotkeys"
            | "helper_actions"
            | "mcp_policy_valid"
            | "loaded_files"
            | "components"
    )
}

/// Open-world configuration file target under `~/.config/owo/`:
/// either a core hub file (`owo.toml`, `mcp-policy.toml`) or any validated `<component>.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConfigFile {
    Core(CoreConfigFile),
    Component(String),
}

impl ConfigFile {
    /// Core shared hub config (`owo.toml`).
    #[must_use]
    pub const fn owo() -> Self {
        Self::Core(CoreConfigFile::Owo)
    }

    /// Core fail-closed MCP policy (`mcp-policy.toml`).
    #[must_use]
    pub const fn mcp_policy() -> Self {
        Self::Core(CoreConfigFile::McpPolicy)
    }

    /// Constructs a validated open-world component config target (`<id>.toml`).
    /// Returns `None` if `id` is invalid or collides with a reserved core file name.
    #[must_use]
    pub fn component(id: impl Into<String>) -> Option<Self> {
        let id = id.into();
        if !is_valid_component_id(&id) || is_reserved_core_name(&id) {
            return None;
        }
        Some(Self::Component(id))
    }

    /// Returns `true` if this target is `owo.toml`.
    #[must_use]
    pub const fn is_owo(&self) -> bool {
        matches!(self, Self::Core(CoreConfigFile::Owo))
    }

    /// Returns `true` if this target is `mcp-policy.toml`.
    #[must_use]
    pub const fn is_mcp_policy(&self) -> bool {
        matches!(self, Self::Core(CoreConfigFile::McpPolicy))
    }

    /// Returns `true` if this target is the named component overlay (`<id>.toml`).
    #[must_use]
    pub fn is_component(&self, id: &str) -> bool {
        matches!(self, Self::Component(c) if c == id)
    }

    /// Returns the component identifier when this target is a component overlay.
    #[must_use]
    pub fn component_id(&self) -> Option<&str> {
        match self {
            Self::Component(id) => Some(id.as_str()),
            Self::Core(_) => None,
        }
    }

    /// Filename inside `~/.config/owo/`.
    #[must_use]
    pub fn filename(&self) -> String {
        match self {
            Self::Core(c) => c.filename().to_string(),
            Self::Component(id) => format!("{id}.toml"),
        }
    }

    /// Short CLI identifier for this config file.
    #[must_use]
    pub fn short_name(&self) -> &str {
        match self {
            Self::Core(c) => c.short_name(),
            Self::Component(id) => id.as_str(),
        }
    }

    /// Parses a short name or `<id>.toml` filename into an open-world `ConfigFile`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "owo" | "owo.toml" => Some(Self::owo()),
            "mcp-policy" | "mcp_policy" | "mcp-policy.toml" => Some(Self::mcp_policy()),
            other => {
                let stem = other.strip_suffix(".toml").unwrap_or(other);
                Self::component(stem)
            }
        }
    }

    /// Resolves this config file's path inside `config_dir`.
    #[must_use]
    pub fn path_in(&self, config_dir: &Path) -> PathBuf {
        config_dir.join(self.filename())
    }
}

/// Discovers core config files (`owo.toml`, `mcp-policy.toml`) plus any existing valid
/// `<component>.toml` files present in `config_dir` (deterministically sorted).
#[must_use]
pub fn discover_config_files_in_dir(config_dir: &Path) -> Vec<ConfigFile> {
    let mut out = vec![ConfigFile::owo()];
    let mut component_ids: BTreeSet<String> = BTreeSet::new();

    if let Ok(entries) = fs::read_dir(config_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".toml") else {
                continue;
            };
            if is_valid_component_id(stem) && !is_reserved_core_name(stem) {
                component_ids.insert(stem.to_string());
            }
        }
    }

    for id in component_ids {
        out.push(ConfigFile::Component(id));
    }
    out.push(ConfigFile::mcp_policy());
    out
}

/// Resolves `$OWO_HOME` using the 4-step harness contract:
/// 1. Explicit non-empty `OWO_HOME`
/// 2. `$HOME/.owo` if it exists
/// 3. `$HOME/context` if it exists
/// 4. `$HOME/.owo` fallback
///
/// Returns `None` when both `OWO_HOME` and `HOME` are unset or empty.
#[must_use]
pub fn resolve_owo_home(
    explicit_owo_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(val) = explicit_owo_home
        && !val.is_empty()
    {
        return Some(PathBuf::from(val));
    }

    let home_dir = home.filter(|h| !h.is_empty()).map(PathBuf::from)?;
    let default_owo = home_dir.join(".owo");
    if default_owo.exists() {
        return Some(default_owo);
    }

    let legacy_context = home_dir.join("context");
    if legacy_context.exists() {
        return Some(legacy_context);
    }

    Some(default_owo)
}

/// Resolves `$OWO_HOME` from the current process environment.
#[must_use]
pub fn resolve_owo_home_env() -> Option<PathBuf> {
    let explicit = env::var_os("OWO_HOME");
    let home = env::var_os("HOME");
    resolve_owo_home(explicit.as_deref(), home.as_deref())
}

/// Resolves the Zone 1 declarative config directory (`$OWO_CONFIG_DIR` or `~/.config/owo`).
pub fn default_config_dir() -> Result<PathBuf, ConfigError> {
    if let Some(override_dir) = env::var_os("OWO_CONFIG_DIR")
        && !override_dir.is_empty()
    {
        let path = PathBuf::from(override_dir);
        validate_no_traversal(&path)?;
        return Ok(path);
    }

    let home = env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ConfigError::PathResolution("HOME environment variable is unset".into()))?;
    Ok(PathBuf::from(home).join(".config").join("owo"))
}

/// Resolves Zone 2 runtime state & vault directory (`$OWO_RUNTIME_DIR` or `~/Library/Application Support/owo`).
pub fn default_app_support_dir() -> Result<PathBuf, ConfigError> {
    if let Some(override_dir) = env::var_os("OWO_RUNTIME_DIR")
        && !override_dir.is_empty()
    {
        let path = PathBuf::from(override_dir);
        validate_no_traversal(&path)?;
        return Ok(path);
    }

    let home = env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ConfigError::PathResolution("HOME environment variable is unset".into()))?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("owo"))
}

/// Resolves the canonical structured JSONL log directory (`$OWO_LOG_DIR` or `~/Library/Logs/OwO`).
pub fn default_log_dir() -> Result<PathBuf, ConfigError> {
    if let Some(override_dir) = env::var_os("OWO_LOG_DIR")
        && !override_dir.is_empty()
    {
        let path = PathBuf::from(override_dir);
        validate_no_traversal(&path)?;
        return Ok(path);
    }

    let home = env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ConfigError::PathResolution("HOME environment variable is unset".into()))?;
    Ok(PathBuf::from(home).join("Library").join("Logs").join("OwO"))
}

/// Validates that a path contains no NUL bytes, control characters, or `..` traversal components.
pub fn validate_no_traversal(path: &Path) -> Result<(), ConfigError> {
    let raw = path.to_string_lossy();
    if raw.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\t')) {
        return Err(ConfigError::InvalidPath {
            path: raw.into_owned(),
            reason: "path contains NUL or control characters".into(),
        });
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(ConfigError::InvalidPath {
                path: raw.into_owned(),
                reason: "path contains disallowed '..' traversal component".into(),
            });
        }
    }
    Ok(())
}

/// Expands leading `~/` and `${OWO_HOME}` in config path strings safely (zero shell evaluation).
pub fn expand_config_path(raw: &str) -> Result<PathBuf, ConfigError> {
    if raw.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(ConfigError::InvalidPath {
            path: raw.to_string(),
            reason: "path contains NUL or control characters".into(),
        });
    }

    let mut expanded = raw.to_string();
    if expanded.contains("${OWO_HOME}")
        && let Some(owo_home) = resolve_owo_home_env()
    {
        expanded = expanded.replace("${OWO_HOME}", &owo_home.to_string_lossy());
    }

    let path = if let Some(rest) = expanded.strip_prefix("~/") {
        let home = env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                ConfigError::PathResolution("HOME environment variable is unset".into())
            })?;
        PathBuf::from(home).join(rest)
    } else if expanded == "~" {
        let home = env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                ConfigError::PathResolution("HOME environment variable is unset".into())
            })?;
        PathBuf::from(home)
    } else {
        PathBuf::from(expanded)
    };

    validate_no_traversal(&path)?;
    Ok(path)
}
