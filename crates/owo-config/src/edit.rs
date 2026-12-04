use std::path::Path;

use serde_json::Value as JsonValue;
use toml_edit::{DocumentMut, Item, Table, Value as TomlValue};

use crate::effective::EffectiveConfig;
use crate::error::ConfigError;
use crate::fs_sec::{FileFingerprint, ensure_secure_dir, read_secure_string, write_atomic_secure};
use crate::paths::ConfigFile;
use crate::schema::parse_and_validate_toml;

/// Parses a CLI string value into a typed `toml_edit::Value`.
#[must_use]
pub fn parse_cli_value(raw: &str) -> TomlValue {
    let trimmed = raw.trim();
    if trimmed == "true" {
        return TomlValue::from(true);
    }
    if trimmed == "false" {
        return TomlValue::from(false);
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        return TomlValue::from(i);
    }
    if trimmed.contains('.')
        && let Ok(f) = trimmed.parse::<f64>()
        && f.is_finite()
    {
        return TomlValue::from(f);
    }
    if ((trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with('"') && trimmed.ends_with('"')))
        && let Ok(parsed) = trimmed.parse::<TomlValue>()
    {
        return parsed;
    }
    TomlValue::from(raw)
}

/// Validates dotted key segments (`a.b.c`) against empty or control-char keys.
fn split_key_path(key_path: &str) -> Result<Vec<&str>, ConfigError> {
    if key_path.is_empty() {
        return Err(ConfigError::InvalidKey(key_path.to_string()));
    }
    let parts: Vec<&str> = key_path.split('.').collect();
    for seg in &parts {
        if seg.is_empty() || seg.bytes().any(|b| b < 0x20 || b == 0x7f) || *seg == ".." {
            return Err(ConfigError::InvalidKey(key_path.to_string()));
        }
    }
    Ok(parts)
}

/// Comment-preserving atomic update of a dotted key in `<dir>/<file>`.
///
/// Validates the resulting document against `schemas/v1/<file>.schema.json` and rejects secrets
/// BEFORE touching disk, then commits under advisory `flock` via `0600` temp file + `rename(2)`.
pub fn set_config_key(
    dir: &Path,
    file: ConfigFile,
    key_path: &str,
    raw_value: &str,
) -> Result<FileFingerprint, ConfigError> {
    let segments = split_key_path(key_path)?;
    ensure_secure_dir(dir)?;
    let target = file.path_in(dir);

    let mut doc: DocumentMut = match std::fs::symlink_metadata(&target) {
        Ok(_) => {
            let (existing, _fp) = read_secure_string(&target)?;
            existing
                .parse::<DocumentMut>()
                .map_err(|err| ConfigError::TomlParse {
                    file: file.filename().to_string(),
                    message: err.to_string(),
                })?
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let starter = match file {
                ConfigFile::McpPolicy => "schema_version = 1\ndefault_action = \"off\"\n",
                _ => "schema_version = 1\n",
            };
            starter
                .parse()
                .map_err(|e: toml_edit::TomlError| ConfigError::TomlParse {
                    file: file.filename().to_string(),
                    message: e.to_string(),
                })?
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: target,
                source,
            });
        }
    };

    let value = parse_cli_value(raw_value);
    set_in_table(doc.as_table_mut(), &segments, value, key_path)?;

    let rendered = doc.to_string();
    // Validate schema & reject secrets before writing to disk.
    parse_and_validate_toml(file, &rendered)?;

    write_atomic_secure(&target, rendered.as_bytes())
}

fn set_in_table(
    mut table: &mut Table,
    segments: &[&str],
    value: TomlValue,
    full_path: &str,
) -> Result<(), ConfigError> {
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(ConfigError::InvalidKey(full_path.to_string()));
    };

    for seg in parents {
        if !table.contains_key(seg) {
            let mut child = Table::new();
            child.set_implicit(false);
            table.insert(seg, Item::Table(child));
        }
        let item = table
            .get_mut(seg)
            .ok_or_else(|| ConfigError::InvalidKey(full_path.to_string()))?;
        if !item.is_table() {
            return Err(ConfigError::InvalidKey(format!(
                "'{seg}' in '{full_path}' is not a table"
            )));
        }
        table = item
            .as_table_mut()
            .ok_or_else(|| ConfigError::InvalidKey(full_path.to_string()))?;
    }

    if let Some(existing) = table.get_mut(leaf) {
        let mut new_val = value;
        if let Some(old_val) = existing.as_value() {
            *new_val.decor_mut() = old_val.decor().clone();
        }
        *existing = Item::Value(new_val);
    } else {
        table.insert(leaf, Item::Value(value));
    }
    Ok(())
}

/// Reads a dotted key path from an already-resolved `EffectiveConfig` JSON representation.
pub fn get_effective_key(
    effective: &EffectiveConfig,
    key_path: &str,
) -> Result<JsonValue, ConfigError> {
    let segments = split_key_path(key_path)?;
    let root = serde_json::to_value(effective).map_err(|err| ConfigError::Decode {
        file: "effective".into(),
        message: err.to_string(),
    })?;
    lookup_json_path(&root, &segments, key_path)
}

/// Reads a dotted key path directly from a specific TOML file in `dir`.
pub fn get_file_key(
    dir: &Path,
    file: ConfigFile,
    key_path: &str,
) -> Result<JsonValue, ConfigError> {
    let segments = split_key_path(key_path)?;
    let path = file.path_in(dir);
    let (content, _fp) = read_secure_string(&path)?;
    let (_doc, json_val) = parse_and_validate_toml(file, &content)?;
    lookup_json_path(&json_val, &segments, key_path)
}

fn lookup_json_path(
    root: &JsonValue,
    segments: &[&str],
    full_path: &str,
) -> Result<JsonValue, ConfigError> {
    let mut cur = root;
    for seg in segments {
        cur = cur
            .get(*seg)
            .ok_or_else(|| ConfigError::InvalidKey(full_path.to_string()))?;
    }
    Ok(cur.clone())
}
