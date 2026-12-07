use std::env;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use crate::error::ConfigError;

/// Canonical configuration files under `~/.config/owo/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigFile {
    Owo,
    Mux,
    Speak,
    Hardware,
    Macros,
    Print,
    Maker,
    Harness,
    McpPolicy,
}

impl ConfigFile {
    /// All canonical config files in load order.
    pub const ALL: [Self; 9] = [
        Self::Owo,
        Self::Mux,
        Self::Speak,
        Self::Hardware,
        Self::Macros,
        Self::Print,
        Self::Maker,
        Self::Harness,
        Self::McpPolicy,
    ];

    /// Filename inside `~/.config/owo/`.
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::Owo => "owo.toml",
            Self::Mux => "mux.toml",
            Self::Speak => "speak.toml",
            Self::Hardware => "hardware.toml",
            Self::Macros => "macros.toml",
            Self::Print => "print.toml",
            Self::Maker => "maker.toml",
            Self::Harness => "harness.toml",
            Self::McpPolicy => "mcp-policy.toml",
        }
    }

    /// Short CLI identifier for this config file.
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Owo => "owo",
            Self::Mux => "mux",
            Self::Speak => "speak",
            Self::Hardware => "hardware",
            Self::Macros => "macros",
            Self::Print => "print",
            Self::Maker => "maker",
            Self::Harness => "harness",
            Self::McpPolicy => "mcp-policy",
        }
    }

    /// Parses a short name or filename into a `ConfigFile`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "owo" | "owo.toml" => Some(Self::Owo),
            "mux" | "mux.toml" => Some(Self::Mux),
            "speak" | "speak.toml" => Some(Self::Speak),
            "hardware" | "hardware.toml" => Some(Self::Hardware),
            "macros" | "macros.toml" => Some(Self::Macros),
            "print" | "print.toml" => Some(Self::Print),
            "maker" | "maker.toml" => Some(Self::Maker),
            "harness" | "harness.toml" => Some(Self::Harness),
            "mcp-policy" | "mcp_policy" | "mcp-policy.toml" => Some(Self::McpPolicy),
            _ => None,
        }
    }

    /// Resolves this config file's path inside `config_dir`.
    #[must_use]
    pub fn path_in(self, config_dir: &Path) -> PathBuf {
        config_dir.join(self.filename())
    }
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
