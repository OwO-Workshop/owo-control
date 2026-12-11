use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::paths::{is_valid_component_id, validate_no_traversal};

const fn default_true() -> bool {
    true
}

/// Canonical ecosystem-wide agent and model defaults (`[defaults]` in `owo.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_coding_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    #[serde(default = "default_true")]
    pub lazy_start_coupled_driver: bool,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            default_coding_agent: None,
            default_model: None,
            lazy_start_coupled_driver: true,
        }
    }
}

/// Profile overlay for `[defaults]` so omitted fields preserve the base config.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsOverlay {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_coding_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lazy_start_coupled_driver: Option<bool>,
}

/// Multi-tool workspace suite definition (`[suites.<slug>]` in `owo.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuiteDefinition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub sessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

/// Built-in default workspace suites (`owo-spec/products/owo-control.md`).
pub const BUILTIN_SUITES: &[(&str, &str, &[&str])] = &[
    ("game", "Game Suite", &["terminal", "pixel", "engine"]),
    (
        "hardware",
        "Hardware Suite",
        &["terminal", "hardware", "maker", "print"],
    ),
    ("print", "Print Suite", &["terminal", "print"]),
];

/// Validates a suite slug (`^[a-z0-9][a-z0-9_-]{0,31}$`).
#[must_use]
pub fn is_valid_suite_slug(slug: &str) -> bool {
    is_valid_component_id(slug)
}

/// Validates a suite workspace path/identifier against `owo.schema.json` constraints.
pub fn validate_suite_workspace(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(ConfigError::InvalidPath {
            path: raw.to_string(),
            reason: "suite workspace must be 1..=256 bytes".to_string(),
        });
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(ConfigError::InvalidPath {
            path: raw.to_string(),
            reason: "suite workspace must not contain control characters".to_string(),
        });
    }
    validate_no_traversal(Path::new(trimmed))?;
    Ok(trimmed.to_string())
}

/// Returns the built-in suite definition for `slug`, if any.
#[must_use]
pub fn builtin_suite_definition(slug: &str) -> Option<SuiteDefinition> {
    BUILTIN_SUITES
        .iter()
        .find(|(id, _, _)| *id == slug)
        .map(|(_, label, sessions)| SuiteDefinition {
            label: Some((*label).to_string()),
            sessions: sessions.iter().map(|s| (*s).to_string()).collect(),
            folder_name: None,
            workspace: None,
        })
}

/// Resolves `slug` against user-configured `[suites.*]` first, then built-in default suites.
#[must_use]
pub fn resolve_suite(
    slug: &str,
    configured: &BTreeMap<String, SuiteDefinition>,
) -> Option<SuiteDefinition> {
    if !is_valid_suite_slug(slug) {
        return None;
    }
    configured
        .get(slug)
        .cloned()
        .or_else(|| builtin_suite_definition(slug))
}

/// Merges built-in default suites with user-configured `[suites.*]` overrides/extensions.
#[must_use]
pub fn effective_suites(
    configured: &BTreeMap<String, SuiteDefinition>,
) -> BTreeMap<String, SuiteDefinition> {
    let mut out = BTreeMap::new();
    for (slug, label, sessions) in BUILTIN_SUITES {
        out.insert(
            (*slug).to_string(),
            SuiteDefinition {
                label: Some((*label).to_string()),
                sessions: sessions.iter().map(|s| (*s).to_string()).collect(),
                folder_name: None,
                workspace: None,
            },
        );
    }
    for (slug, def) in configured {
        out.insert(slug.clone(), def.clone());
    }
    out
}
