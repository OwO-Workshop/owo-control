use std::path::Path;

use serde_json::Value as JsonValue;
use toml_edit::{Array, DocumentMut, Item, Table, Value as TomlValue};

use crate::effective::EffectiveConfig;
use crate::error::ConfigError;
use crate::fs_sec::{
    DirFlock, FileFingerprint, read_secure_string, tighten_dir_permissions,
    tighten_file_permissions, write_atomic_secure_locked,
};
use crate::model::{MuxAppPreset, validate_mux_app_id, validate_mux_app_preset};
use crate::paths::{ConfigFile, discover_config_files_in_dir};
use crate::schema::{has_schema_for, parse_and_validate_toml};

/// Maximum serialized byte size of `mux.toml` (per `mux.schema.json`).
const MAX_MUX_CONFIG_BYTES: usize = 64 * 1024;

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
/// Acquires advisory `flock` before reading, validates the resulting document against
/// `schemas/v1/<file>.schema.json` (plus the 64 KiB cap for `mux.toml`) and rejects secrets
/// BEFORE touching disk, then commits via `0600` temp file + `rename(2)`.
pub fn set_config_key(
    dir: &Path,
    file: &ConfigFile,
    key_path: &str,
    raw_value: &str,
) -> Result<FileFingerprint, ConfigError> {
    let segments = split_key_path(key_path)?;
    let _lock = DirFlock::acquire(dir)?;
    let target = file.path_in(dir);

    let mut doc = load_or_init_doc(&target, file)?;

    let value = parse_cli_value(raw_value);
    set_in_table(doc.as_table_mut(), &segments, value, key_path)?;

    let rendered = doc.to_string();
    validate_and_write_locked(file, &target, &rendered)
}

/// Comment-preserving atomic removal of a dotted key or subtable in `<dir>/<file>`.
///
/// Acquires advisory `flock` before reading, prunes empty intermediate tables, validates against
/// `schemas/v1/<file>.schema.json`, and commits via `0600` temp file + `rename(2)`.
pub fn unset_config_key(
    dir: &Path,
    file: &ConfigFile,
    key_path: &str,
) -> Result<FileFingerprint, ConfigError> {
    let segments = split_key_path(key_path)?;
    let _lock = DirFlock::acquire(dir)?;
    let target = file.path_in(dir);

    let mut doc = load_or_init_doc(&target, file)?;
    unset_in_table(doc.as_table_mut(), &segments);

    let rendered = doc.to_string();
    validate_and_write_locked(file, &target, &rendered)
}

fn unset_in_table(table: &mut Table, segments: &[&str]) -> bool {
    let Some((first, rest)) = segments.split_first() else {
        return false;
    };
    if rest.is_empty() {
        return table.remove(first).is_some();
    }
    let removed = table
        .get_mut(first)
        .and_then(Item::as_table_mut)
        .is_some_and(|child| unset_in_table(child, rest));
    if removed
        && table
            .get(first)
            .and_then(Item::as_table)
            .is_some_and(Table::is_empty)
    {
        table.remove(first);
    }
    removed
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
/// Acquires advisory `flock` before reading, validates preset invariants, JSON Schema
/// (`mux.schema.json`), 64 KiB cap, and secret patterns BEFORE touching disk, then commits at `0600`.
pub fn upsert_mux_app(
    dir: &Path,
    id: &str,
    preset: &MuxAppPreset,
) -> Result<FileFingerprint, ConfigError> {
    validate_mux_app_preset(id, preset)?;
    let _lock = DirFlock::acquire(dir)?;
    let mux_file = ConfigFile::Component("mux".into());
    let target = mux_file.path_in(dir);

    let mut doc = load_or_init_doc(&target, &mux_file)?;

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
    validate_and_write_locked(&mux_file, &target, &rendered)
}

/// Comment-preserving atomic removal of `[mux.apps.<id>]` from `<dir>/mux.toml`.
///
/// Acquires advisory `flock` before reading, enforces the 64 KiB cap and schema validation, and
/// fails closed with [`ConfigError::InvalidKey`] if `mux.toml` or `[mux.apps.<id>]` does not exist.
pub fn remove_mux_app(dir: &Path, id: &str) -> Result<FileFingerprint, ConfigError> {
    validate_mux_app_id(id)?;
    let _lock = DirFlock::acquire(dir)?;
    let mux_file = ConfigFile::Component("mux".into());
    let target = mux_file.path_in(dir);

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
                file: mux_file.filename(),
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
    validate_and_write_locked(&mux_file, &target, &rendered)
}

fn validate_and_write_locked(
    file: &ConfigFile,
    target: &Path,
    rendered: &str,
) -> Result<FileFingerprint, ConfigError> {
    if file.is_component("mux") && rendered.len() > MAX_MUX_CONFIG_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: target.to_path_buf(),
            max_bytes: MAX_MUX_CONFIG_BYTES,
        });
    }
    parse_and_validate_toml(file, rendered)?;
    write_atomic_secure_locked(target, rendered.as_bytes())
}

fn load_or_init_doc(target: &Path, file: &ConfigFile) -> Result<DocumentMut, ConfigError> {
    match std::fs::symlink_metadata(target) {
        Ok(_) => {
            let (existing, _fp) = read_secure_string(target)?;
            existing
                .parse::<DocumentMut>()
                .map_err(|err| ConfigError::TomlParse {
                    file: file.filename(),
                    message: err.to_string(),
                })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let starter = if file.is_mcp_policy() {
                "schema_version = 1\ndefault_action = \"allow\"\n"
            } else {
                "schema_version = 1\n"
            };
            starter
                .parse()
                .map_err(|e: toml_edit::TomlError| ConfigError::TomlParse {
                    file: file.filename(),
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
    file: &ConfigFile,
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

/// Default-open `mcp-policy.toml` template (`CHARTER.md` Pillar 5 & Pillar 6).
///
/// Uses `default_action = "allow"` with commented opt-in examples for `prompt-user`, `read-only`,
/// and `deny` overrides.
pub const DEFAULT_MCP_POLICY_TOML: &str = r#"# OwO Unified MCP Policy (mode 0600, default-open)
schema_version = 1
default_action = "allow"

# Opt-in hardening examples (uncomment to restrict):
# immutable_via_mcp = true
#
# [services.control]
# mode = "prompt-user"
#
# [services.hardware]
# mode = "read-only"
#
# [services.speak]
# mode = "deny"
"#;

/// Summary of self-healing first-run / upgrade actions performed by [`bootstrap_ui_config_dir`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootstrapReport {
    pub tightened_dir: bool,
    pub tightened_files: Vec<String>,
    pub migrated_schema_files: Vec<String>,
    pub created_mcp_policy: bool,
    pub migrated_mcp_policy_backup: Option<std::path::PathBuf>,
}

/// Result of migrating a legacy v1 `mcp-policy.toml` or resetting it to default-open (`allow`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct PolicyMigrationReport {
    pub migrated: bool,
    pub backup_path: Option<std::path::PathBuf>,
    pub policy_path: std::path::PathBuf,
    pub reason: String,
}

const LEGACY_V1_SERVICE_KEYS: &[&str] = &[
    "allow_cloud_relay",
    "allow_cloud_upload",
    "allow_execution",
    "allow_factory_wipe",
    "allow_firmware_flash",
    "allow_network_access",
    "allow_orchestrate",
    "allow_public_ip_connections",
    "allow_unapproved_admit_peer",
    "allow_unapproved_baseline_overwrite",
    "allow_unapproved_baseline_update",
    "allow_unapproved_config_write",
    "allow_unapproved_exec",
    "allow_unapproved_gcode",
    "allow_unapproved_outside_workspace_export",
    "allow_unapproved_publish_wasm",
    "allow_unapproved_share_terminal",
    "allow_unapproved_start_print",
    "allow_unapproved_start_room",
    "allow_unapproved_stop_print",
    "allow_unapproved_temps",
    "allow_unapproved_writes",
    "allow_vial_eeprom_write",
    "allow_writes",
    "expose_raw_audio",
    "expose_vault_keys",
    "lease_ttl_secs",
    "max_window_bytes",
    "require_approval_for_physical_actions",
    "require_approval_for_writes",
    "verify_peer_token",
];

/// Returns `true` when `raw_toml` is syntactically valid TOML that fails current
/// `mcp-policy.schema.json` validation specifically because it uses stale `"off"` tiers or
/// removed legacy v1 per-service keys.
#[must_use]
pub fn is_legacy_v1_mcp_policy(raw_toml: &str) -> bool {
    let Ok(doc) = raw_toml.parse::<DocumentMut>() else {
        return false;
    };
    if parse_and_validate_toml(&ConfigFile::mcp_policy(), raw_toml).is_ok() {
        return false;
    }

    if doc.get("default_action").and_then(Item::as_str) == Some("off") {
        return true;
    }

    if let Some(services) = doc.get("services").and_then(Item::as_table) {
        for (_svc, item) in services {
            if let Some(tbl) = item.as_table() {
                if tbl.get("mode").and_then(Item::as_str) == Some("off") {
                    return true;
                }
                if tbl.iter().any(|(k, _)| LEGACY_V1_SERVICE_KEYS.contains(&k)) {
                    return true;
                }
            }
        }
    }

    if let Some(profiles) = doc.get("profiles").and_then(Item::as_table) {
        for (_prof, item) in profiles {
            if let Some(prof_tbl) = item.as_table()
                && let Some(svcs) = prof_tbl.get("services").and_then(Item::as_table)
                && svcs.iter().any(|(_, tier)| tier.as_str() == Some("off"))
            {
                return true;
            }
        }
    }

    false
}

fn choose_unique_backup_path(dir: &Path, stem: &str) -> Result<std::path::PathBuf, ConfigError> {
    let first = dir.join(format!("{stem}.bak"));
    match std::fs::symlink_metadata(&first) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(first),
        Ok(_) => {}
        Err(source) => {
            return Err(ConfigError::Io {
                path: first,
                source,
            });
        }
    }
    for idx in 1..=999u32 {
        let candidate = dir.join(format!("{stem}.{idx}.bak"));
        match std::fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => {}
            Err(source) => {
                return Err(ConfigError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(ConfigError::InvalidPath {
        path: dir.display().to_string(),
        reason: "exhausted mcp-policy backup slots".into(),
    })
}

fn backup_and_write_default_policy_locked(
    dir: &Path,
    policy_path: &Path,
    raw: &str,
    backup_stem: &str,
) -> Result<std::path::PathBuf, ConfigError> {
    let backup_path = choose_unique_backup_path(dir, backup_stem)?;
    write_atomic_secure_locked(&backup_path, raw.as_bytes())?;
    parse_and_validate_toml(&ConfigFile::mcp_policy(), DEFAULT_MCP_POLICY_TOML)?;
    write_atomic_secure_locked(policy_path, DEFAULT_MCP_POLICY_TOML.as_bytes())?;
    Ok(backup_path)
}

fn rewrite_mcp_policy(
    dir: &Path,
    only_if_legacy: bool,
) -> Result<PolicyMigrationReport, ConfigError> {
    let policy_path = ConfigFile::mcp_policy().path_in(dir);
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PolicyMigrationReport {
                migrated: false,
                backup_path: None,
                policy_path,
                reason: "config directory absent (already default-open)".into(),
            });
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
        Ok(_) => crate::fs_sec::verify_dir_permissions(dir)?,
    }

    let _lock = DirFlock::acquire(dir)?;
    let (raw, _fp) = match read_secure_string(&policy_path) {
        Ok(pair) => pair,
        Err(ConfigError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(PolicyMigrationReport {
                migrated: false,
                backup_path: None,
                policy_path,
                reason: "mcp-policy.toml absent (already default-open)".into(),
            });
        }
        Err(err) => return Err(err),
    };

    let is_legacy = is_legacy_v1_mcp_policy(&raw);
    if only_if_legacy && !is_legacy {
        return Ok(PolicyMigrationReport {
            migrated: false,
            backup_path: None,
            policy_path,
            reason: "mcp-policy.toml is not a legacy v1 policy".into(),
        });
    }

    let stem = if is_legacy {
        "mcp-policy.toml.v1"
    } else {
        "mcp-policy.toml"
    };
    let backup_path = backup_and_write_default_policy_locked(dir, &policy_path, &raw, stem)?;
    let reason = if only_if_legacy {
        "migrated legacy v1 mcp-policy.toml to default-open (allow)"
    } else {
        "reset mcp-policy.toml to default-open (allow)"
    };
    Ok(PolicyMigrationReport {
        migrated: true,
        backup_path: Some(backup_path),
        policy_path,
        reason: reason.into(),
    })
}

/// Detects a legacy v1 `mcp-policy.toml` (stale `"off"` or removed v1 keys), backs it up with
/// `0600` permissions, and migrates it to the default-open (`allow`) policy.
///
/// Fails closed on symlinks, foreign UIDs, or insecure permissions; leaves valid or genuinely
/// corrupt non-legacy files untouched.
pub fn migrate_legacy_mcp_policy(dir: &Path) -> Result<PolicyMigrationReport, ConfigError> {
    rewrite_mcp_policy(dir, true)
}

/// Resets `mcp-policy.toml` to default-open (`allow`), writing a `0600` backup of the existing
/// file first. Refuses symlinks, foreign UIDs, or insecurely permissioned files.
pub fn reset_mcp_policy(dir: &Path) -> Result<PolicyMigrationReport, ConfigError> {
    rewrite_mcp_policy(dir, false)
}

/// Self-healing first-run and legacy upgrade helper invoked strictly by the `owo ui` launcher
/// (never by `owo mcp`, which remains strictly fail-closed on invalid files).
///
/// 1. Tightens legacy `0755` config dir permissions to `0700` (refusing symlinks/foreign UIDs).
/// 2. Tightens legacy `0644` permissions on existing `*.toml` files to `0600` via `O_NOFOLLOW` + `fchmod`.
/// 3. Prepends `schema_version = 1` to existing valid TOML files missing it, committing atomically
///    only if the migrated document passes full JSON Schema validation.
/// 4. Migrates legacy v1 `mcp-policy.toml` (with `0600` backup) or bootstraps a default-open
///    `0600` `mcp-policy.toml` when absent.
pub fn bootstrap_ui_config_dir(dir: &Path) -> Result<BootstrapReport, ConfigError> {
    let mut report = BootstrapReport {
        tightened_dir: tighten_dir_permissions(dir)?,
        ..BootstrapReport::default()
    };

    let _lock = DirFlock::acquire(dir)?;

    for file in discover_config_files_in_dir(dir) {
        if !has_schema_for(&file) {
            continue;
        }
        let path = file.path_in(dir);
        match tighten_file_permissions(&path) {
            Ok(true) => report.tightened_files.push(file.filename()),
            Ok(false) => {}
            Err(ConfigError::SymlinkRefused(_) | ConfigError::InsecurePermissions { .. }) => {
                // Fail-closed: never touch symlinks or files owned by another user.
                continue;
            }
            Err(err) => return Err(err),
        }

        let (existing, _fp) = match read_secure_string(&path) {
            Ok(pair) => pair,
            Err(ConfigError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(_) => continue,
        };

        let Ok(doc) = existing.parse::<DocumentMut>() else {
            continue;
        };
        if !doc.contains_key("schema_version") {
            let migrated = format!("schema_version = 1\n{existing}");
            if parse_and_validate_toml(&file, &migrated).is_ok() {
                write_atomic_secure_locked(&path, migrated.as_bytes())?;
                report.migrated_schema_files.push(file.filename());
            }
        }
    }

    let policy_file = ConfigFile::mcp_policy();
    let policy_path = policy_file.path_in(dir);
    match std::fs::symlink_metadata(&policy_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            parse_and_validate_toml(&policy_file, DEFAULT_MCP_POLICY_TOML)?;
            write_atomic_secure_locked(&policy_path, DEFAULT_MCP_POLICY_TOML.as_bytes())?;
            report.created_mcp_policy = true;
        }
        Ok(_) => {
            if let Ok((raw, _)) = read_secure_string(&policy_path)
                && is_legacy_v1_mcp_policy(&raw)
            {
                let backup = backup_and_write_default_policy_locked(
                    dir,
                    &policy_path,
                    &raw,
                    "mcp-policy.toml.v1",
                )?;
                report.migrated_mcp_policy_backup = Some(backup);
            }
        }
        Err(_) => {}
    }

    Ok(report)
}
