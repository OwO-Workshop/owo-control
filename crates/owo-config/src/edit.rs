use std::path::Path;

use serde_json::Value as JsonValue;
use toml_edit::{Array, DocumentMut, Item, Table, Value as TomlValue};

use crate::effective::EffectiveConfig;
use crate::error::ConfigError;
use crate::fs_sec::{FileFingerprint, ensure_secure_dir, read_secure_string, write_atomic_secure};
use crate::model::{MuxAppPreset, validate_mux_app_id, validate_mux_app_preset};
use crate::paths::ConfigFile;
use crate::schema::parse_and_validate_toml;

/// Maximum serialized byte size of `mux.toml` when storing `[mux.apps.*]` presets (per `mux.schema.json`).
const MAX_MUX_APPS_CONFIG_BYTES: usize = 64 * 1024;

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

/// Comment-preserving atomic upsert of a `[mux.apps.<id>]` preset in `<dir>/mux.toml`.
///
/// Validates preset invariants, JSON Schema (`mux.schema.json`), 64 KiB cap, and secret patterns
/// BEFORE touching disk, then commits at `0600` under advisory `flock`.
pub fn upsert_mux_app(
    dir: &Path,
    id: &str,
    preset: &MuxAppPreset,
) -> Result<FileFingerprint, ConfigError> {
    validate_mux_app_preset(id, preset)?;
    ensure_secure_dir(dir)?;
    let target = ConfigFile::Mux.path_in(dir);

    let mut doc = load_or_init_doc(&target, ConfigFile::Mux)?;

    let mux_table = ensure_child_table(doc.as_table_mut(), "mux", true, "mux")?;
    let apps_table = ensure_child_table(mux_table, "apps", true, "mux.apps")?;
    let entry_table = ensure_child_table(apps_table, id, false, &format!("mux.apps.{id}"))?;

    set_table_value(entry_table, "title", TomlValue::from(preset.title.as_str()));
    set_table_value(
        entry_table,
        "command",
        TomlValue::from(preset.command.as_str()),
    );

    if preset.args.is_empty() {
        entry_table.remove("args");
    } else {
        let mut arr = Array::new();
        for arg in &preset.args {
            arr.push(arg.as_str());
        }
        set_table_value(entry_table, "args", TomlValue::Array(arr));
    }

    set_or_remove_opt_str(entry_table, "bundle_id", preset.bundle_id.as_deref());
    set_or_remove_opt_str(entry_table, "app_name", preset.app_name.as_deref());
    set_or_remove_opt_str(entry_table, "folder", preset.folder.as_deref());
    set_table_value(entry_table, "dock", TomlValue::from(preset.dock));

    let rendered = doc.to_string();
    if rendered.len() > MAX_MUX_APPS_CONFIG_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: target,
            max_bytes: MAX_MUX_APPS_CONFIG_BYTES,
        });
    }
    parse_and_validate_toml(ConfigFile::Mux, &rendered)?;

    write_atomic_secure(&target, rendered.as_bytes())
}

/// Comment-preserving atomic removal of `[mux.apps.<id>]` from `<dir>/mux.toml`.
///
/// Fails closed with [`ConfigError::InvalidKey`] if `mux.toml` or `[mux.apps.<id>]` does not exist.
pub fn remove_mux_app(dir: &Path, id: &str) -> Result<FileFingerprint, ConfigError> {
    validate_mux_app_id(id)?;
    ensure_secure_dir(dir)?;
    let target = ConfigFile::Mux.path_in(dir);

    let (existing, _fp) = match std::fs::symlink_metadata(&target) {
        Ok(_) => read_secure_string(&target)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConfigError::InvalidKey(format!("mux.apps.{id}")));
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: target,
                source,
            });
        }
    };

    let mut doc: DocumentMut =
        existing
            .parse::<DocumentMut>()
            .map_err(|err| ConfigError::TomlParse {
                file: ConfigFile::Mux.filename().to_string(),
                message: err.to_string(),
            })?;

    let removed = doc
        .as_table_mut()
        .get_mut("mux")
        .and_then(Item::as_table_mut)
        .and_then(|mux_tbl| mux_tbl.get_mut("apps"))
        .and_then(Item::as_table_mut)
        .and_then(|apps_tbl| apps_tbl.remove(id))
        .is_some();

    if !removed {
        return Err(ConfigError::InvalidKey(format!("mux.apps.{id}")));
    }

    // Prune empty `[mux.apps]` and `[mux]` wrapper tables while leaving comments and siblings intact.
    if let Some(mux_tbl) = doc
        .as_table_mut()
        .get_mut("mux")
        .and_then(Item::as_table_mut)
    {
        let apps_empty = mux_tbl
            .get("apps")
            .and_then(Item::as_table)
            .is_some_and(Table::is_empty);
        if apps_empty {
            mux_tbl.remove("apps");
        }
    }
    if doc
        .as_table()
        .get("mux")
        .and_then(Item::as_table)
        .is_some_and(Table::is_empty)
    {
        doc.as_table_mut().remove("mux");
    }

    let rendered = doc.to_string();
    parse_and_validate_toml(ConfigFile::Mux, &rendered)?;

    write_atomic_secure(&target, rendered.as_bytes())
}

fn load_or_init_doc(target: &Path, file: ConfigFile) -> Result<DocumentMut, ConfigError> {
    match std::fs::symlink_metadata(target) {
        Ok(_) => {
            let (existing, _fp) = read_secure_string(target)?;
            existing
                .parse::<DocumentMut>()
                .map_err(|err| ConfigError::TomlParse {
                    file: file.filename().to_string(),
                    message: err.to_string(),
                })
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
                })
        }
        Err(source) => Err(ConfigError::Io {
            path: target.to_path_buf(),
            source,
        }),
    }
}

fn ensure_child_table<'a>(
    parent: &'a mut Table,
    key: &str,
    implicit: bool,
    full_path: &str,
) -> Result<&'a mut Table, ConfigError> {
    if !parent.contains_key(key) {
        let mut child = Table::new();
        child.set_implicit(implicit);
        parent.insert(key, Item::Table(child));
    }
    let item = parent
        .get_mut(key)
        .ok_or_else(|| ConfigError::InvalidKey(full_path.to_string()))?;
    if !item.is_table() {
        return Err(ConfigError::InvalidKey(format!(
            "'{key}' in '{full_path}' is not a table"
        )));
    }
    item.as_table_mut()
        .ok_or_else(|| ConfigError::InvalidKey(full_path.to_string()))
}

fn set_table_value(table: &mut Table, key: &str, mut value: TomlValue) {
    if let Some(existing) = table.get_mut(key) {
        if let Some(old_val) = existing.as_value() {
            *value.decor_mut() = old_val.decor().clone();
        }
        *existing = Item::Value(value);
    } else {
        table.insert(key, Item::Value(value));
    }
}

fn set_or_remove_opt_str(table: &mut Table, key: &str, val: Option<&str>) {
    match val {
        Some(s) => set_table_value(table, key, TomlValue::from(s)),
        None => {
            table.remove(key);
        }
    }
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
