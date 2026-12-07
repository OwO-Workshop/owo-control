use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ConfigError;
use crate::fs_sec::{
    DirFlock, FileFingerprint, MAX_CONFIG_FILE_BYTES, ensure_secure_dir, read_secure_string,
    verify_dir_permissions, write_atomic_secure, write_atomic_secure_locked,
};
use crate::paths::validate_no_traversal;
use crate::secrets::{detect_secret_in_str, scan_json_for_secrets, scan_raw_text_for_secrets};

/// Canonical filename for OwO Helper hotkey bindings under `~/.config/owo/`.
pub const HELPER_HOTKEYS_FILENAME: &str = "hotkeys.json";

/// Canonical filename for OwO Helper macro actions under `~/.config/owo/`.
pub const HELPER_ACTIONS_FILENAME: &str = "actions.json";

/// Maximum byte size accepted for `hotkeys.json` (64 KiB).
pub const MAX_HELPER_HOTKEYS_BYTES: usize = 64 * 1024;

/// Maximum number of action entries accepted in `actions.json`.
pub const MAX_HELPER_ACTIONS_ENTRIES: usize = 64;

/// Allowlisted built-in OwO Helper action identifiers.
pub const ALLOWED_HELPER_BUILTINS: [&str; 1] = ["mux.focus_next_attention"];

const MAX_HELPER_TEXT_BYTES: usize = 4096;
const MAX_HELPER_SCRIPT_PATH_BYTES: usize = 512;

/// Declarative hotkey bindings for OwO Helper (`~/.config/owo/hotkeys.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperHotkeysConfig {
    pub hop: String,
    pub macros: [String; 3],
}

impl Default for HelperHotkeysConfig {
    fn default() -> Self {
        Self {
            hop: "F13".into(),
            macros: ["F16".into(), "F17".into(), "F18".into()],
        }
    }
}

/// One action entry in `~/.config/owo/actions.json` (strictly single-key JSON object).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperActionEntry {
    Type(String),
    Run(String),
    Script(String),
    Action(String),
}

/// Result of attempting an atomic, lock-serialized write of `actions.json` without approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperActionsWriteOutcome {
    /// No new or changed `run`/`script` entries were present; `actions.json` was atomically written.
    Applied(FileFingerprint),
    /// One or more new or changed `run`/`script` entries require human approval; disk was untouched.
    ApprovalRequired(Vec<(usize, HelperActionEntry)>),
}

impl HelperActionEntry {
    /// Returns `true` for entries that execute local shell commands or scripts (`run` / `script`).
    #[must_use]
    pub fn requires_approval(&self) -> bool {
        matches!(self, Self::Run(_) | Self::Script(_))
    }

    /// Returns `Some((kind, command_or_path))` for approval-gated entries (`run` / `script`).
    #[must_use]
    pub fn gated_command(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Run(cmd) => Some(("run", cmd.as_str())),
            Self::Script(path) => Some(("script", path.as_str())),
            Self::Type(_) | Self::Action(_) => None,
        }
    }
}

fn normalize_function_key(raw: &str, json_path: &str) -> Result<String, ConfigError> {
    if let Some(pattern) = detect_secret_in_str(raw) {
        return Err(ConfigError::SecretDetected {
            file: HELPER_HOTKEYS_FILENAME.into(),
            pattern: pattern.into(),
            location: json_path.into(),
        });
    }
    let normalized = raw.trim().to_ascii_uppercase();
    let Some(num_str) = normalized.strip_prefix('F') else {
        return Err(ConfigError::SchemaViolation {
            file: HELPER_HOTKEYS_FILENAME.into(),
            json_path: json_path.into(),
            message: format!("hotkey '{raw}' must be in range F1..F20"),
        });
    };
    if num_str.is_empty()
        || num_str.starts_with('0')
        || !num_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ConfigError::SchemaViolation {
            file: HELPER_HOTKEYS_FILENAME.into(),
            json_path: json_path.into(),
            message: format!("hotkey '{raw}' must be in range F1..F20"),
        });
    }
    match num_str.parse::<u8>() {
        Ok(1..=20) => Ok(normalized),
        _ => Err(ConfigError::SchemaViolation {
            file: HELPER_HOTKEYS_FILENAME.into(),
            json_path: json_path.into(),
            message: format!("hotkey '{raw}' must be in range F1..F20"),
        }),
    }
}

/// Validates and normalizes an in-memory [`HelperHotkeysConfig`].
pub fn validate_helper_hotkeys(
    cfg: &HelperHotkeysConfig,
) -> Result<HelperHotkeysConfig, ConfigError> {
    let hop = normalize_function_key(&cfg.hop, "$.hop")?;
    let m0 = normalize_function_key(&cfg.macros[0], "$.macros[0]")?;
    let m1 = normalize_function_key(&cfg.macros[1], "$.macros[1]")?;
    let m2 = normalize_function_key(&cfg.macros[2], "$.macros[2]")?;

    let mut seen: HashSet<&str> = HashSet::with_capacity(4);
    for (label, key) in [
        ("$.hop", hop.as_str()),
        ("$.macros[0]", m0.as_str()),
        ("$.macros[1]", m1.as_str()),
        ("$.macros[2]", m2.as_str()),
    ] {
        if !seen.insert(key) {
            return Err(ConfigError::SchemaViolation {
                file: HELPER_HOTKEYS_FILENAME.into(),
                json_path: label.into(),
                message: format!("duplicate hotkey '{key}' across hop and macros"),
            });
        }
    }

    Ok(HelperHotkeysConfig {
        hop,
        macros: [m0, m1, m2],
    })
}

/// Parses, secret-scans, validates, and normalizes raw `hotkeys.json` text.
pub fn parse_and_validate_helper_hotkeys(raw: &str) -> Result<HelperHotkeysConfig, ConfigError> {
    if raw.len() > MAX_HELPER_HOTKEYS_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: PathBuf::from(HELPER_HOTKEYS_FILENAME),
            max_bytes: MAX_HELPER_HOTKEYS_BYTES,
        });
    }
    scan_raw_text_for_secrets(HELPER_HOTKEYS_FILENAME, raw)?;

    let val: Value = serde_json::from_str(raw).map_err(|e| ConfigError::Decode {
        file: HELPER_HOTKEYS_FILENAME.into(),
        message: e.to_string(),
    })?;
    scan_json_for_secrets(HELPER_HOTKEYS_FILENAME, &val)?;

    let Some(map) = val.as_object() else {
        return Err(ConfigError::SchemaViolation {
            file: HELPER_HOTKEYS_FILENAME.into(),
            json_path: "$".into(),
            message: "hotkeys.json root must be a JSON object".into(),
        });
    };

    for key in map.keys() {
        if key != "hop" && key != "macros" {
            return Err(ConfigError::SchemaViolation {
                file: HELPER_HOTKEYS_FILENAME.into(),
                json_path: format!("$.{key}"),
                message: format!("unknown field '{key}' in hotkeys.json"),
            });
        }
    }

    let hop =
        map.get("hop")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::SchemaViolation {
                file: HELPER_HOTKEYS_FILENAME.into(),
                json_path: "$.hop".into(),
                message: "missing or non-string 'hop' field".into(),
            })?;

    let macros_arr = map.get("macros").and_then(Value::as_array).ok_or_else(|| {
        ConfigError::SchemaViolation {
            file: HELPER_HOTKEYS_FILENAME.into(),
            json_path: "$.macros".into(),
            message: "missing or non-array 'macros' field".into(),
        }
    })?;

    if macros_arr.len() != 3 {
        return Err(ConfigError::SchemaViolation {
            file: HELPER_HOTKEYS_FILENAME.into(),
            json_path: "$.macros".into(),
            message: format!(
                "'macros' must contain exactly 3 keys (got {})",
                macros_arr.len()
            ),
        });
    }

    let mut macros_vec = Vec::with_capacity(3);
    for (idx, item) in macros_arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(ConfigError::SchemaViolation {
                file: HELPER_HOTKEYS_FILENAME.into(),
                json_path: format!("$.macros[{idx}]"),
                message: "macro key must be a string".into(),
            });
        };
        macros_vec.push(s.to_string());
    }

    let macros: [String; 3] = macros_vec
        .try_into()
        .map_err(|_| ConfigError::SchemaViolation {
            file: HELPER_HOTKEYS_FILENAME.into(),
            json_path: "$.macros".into(),
            message: "'macros' must contain exactly 3 keys".into(),
        })?;

    validate_helper_hotkeys(&HelperHotkeysConfig {
        hop: hop.to_string(),
        macros,
    })
}

/// Securely reads and validates `<dir>/hotkeys.json`. Returns `Ok(None)` if absent.
pub fn read_helper_hotkeys(
    dir: &Path,
) -> Result<Option<(HelperHotkeysConfig, FileFingerprint)>, ConfigError> {
    if !dir.exists() {
        return Ok(None);
    }
    verify_dir_permissions(dir)?;

    let path = dir.join(HELPER_HOTKEYS_FILENAME);
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(ConfigError::Io { path, source }),
        Ok(_) => {}
    }

    let (text, fp) = read_secure_string(&path)?;
    if text.len() > MAX_HELPER_HOTKEYS_BYTES {
        return Err(ConfigError::FileTooLarge {
            path,
            max_bytes: MAX_HELPER_HOTKEYS_BYTES,
        });
    }
    let cfg = parse_and_validate_helper_hotkeys(&text)?;
    Ok(Some((cfg, fp)))
}

/// Validates and atomically writes `<dir>/hotkeys.json` at mode `0600`.
pub fn write_helper_hotkeys(
    dir: &Path,
    cfg: &HelperHotkeysConfig,
) -> Result<FileFingerprint, ConfigError> {
    let normalized = validate_helper_hotkeys(cfg)?;
    let mut rendered =
        serde_json::to_string_pretty(&normalized).map_err(|e| ConfigError::Decode {
            file: HELPER_HOTKEYS_FILENAME.into(),
            message: e.to_string(),
        })?;
    rendered.push('\n');
    let path = dir.join(HELPER_HOTKEYS_FILENAME);
    ensure_secure_dir(dir)?;
    write_atomic_secure(&path, rendered.as_bytes())
}

/// Validates an in-memory slice of [`HelperActionEntry`] items (including secret scanning).
pub fn validate_helper_actions(entries: &[HelperActionEntry]) -> Result<(), ConfigError> {
    if entries.len() > MAX_HELPER_ACTIONS_ENTRIES {
        return Err(ConfigError::SchemaViolation {
            file: HELPER_ACTIONS_FILENAME.into(),
            json_path: "$".into(),
            message: format!(
                "actions.json exceeds maximum of {MAX_HELPER_ACTIONS_ENTRIES} entries (got {})",
                entries.len()
            ),
        });
    }

    for (idx, entry) in entries.iter().enumerate() {
        let one_based = idx + 1;
        let json_path = format!("$[{idx}]");
        let raw_val = match entry {
            HelperActionEntry::Type(s)
            | HelperActionEntry::Run(s)
            | HelperActionEntry::Script(s)
            | HelperActionEntry::Action(s) => s.as_str(),
        };
        if let Some(pattern) = detect_secret_in_str(raw_val) {
            return Err(ConfigError::SecretDetected {
                file: HELPER_ACTIONS_FILENAME.into(),
                pattern: pattern.into(),
                location: json_path,
            });
        }

        match entry {
            HelperActionEntry::Type(s) => {
                if s.len() > MAX_HELPER_TEXT_BYTES || s.as_bytes().contains(&0) {
                    return Err(ConfigError::SchemaViolation {
                        file: HELPER_ACTIONS_FILENAME.into(),
                        json_path,
                        message: format!(
                            "entry {one_based} 'type' must be <= {MAX_HELPER_TEXT_BYTES} bytes and contain no NUL bytes"
                        ),
                    });
                }
            }
            HelperActionEntry::Run(s) => {
                if s.trim().is_empty()
                    || s.len() > MAX_HELPER_TEXT_BYTES
                    || s.as_bytes().contains(&0)
                {
                    return Err(ConfigError::SchemaViolation {
                        file: HELPER_ACTIONS_FILENAME.into(),
                        json_path,
                        message: format!(
                            "entry {one_based} 'run' must be non-empty, <= {MAX_HELPER_TEXT_BYTES} bytes, and contain no NUL bytes"
                        ),
                    });
                }
            }
            HelperActionEntry::Script(s) => {
                if s.is_empty()
                    || s != s.trim()
                    || s.len() > MAX_HELPER_SCRIPT_PATH_BYTES
                    || s.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
                {
                    return Err(ConfigError::SchemaViolation {
                        file: HELPER_ACTIONS_FILENAME.into(),
                        json_path,
                        message: format!(
                            "entry {one_based} 'script' must be non-empty, trimmed, <= {MAX_HELPER_SCRIPT_PATH_BYTES} bytes, and contain no NUL/control/DEL characters"
                        ),
                    });
                }
                validate_no_traversal(Path::new(s))?;
            }
            HelperActionEntry::Action(s) => {
                if !ALLOWED_HELPER_BUILTINS.contains(&s.as_str()) {
                    return Err(ConfigError::SchemaViolation {
                        file: HELPER_ACTIONS_FILENAME.into(),
                        json_path,
                        message: format!(
                            "entry {one_based} 'action' '{s}' is not an allowed built-in (allowed: {})",
                            ALLOWED_HELPER_BUILTINS.join(", ")
                        ),
                    });
                }
            }
        }
    }

    Ok(())
}

/// Parses, secret-scans, and validates raw `actions.json` text.
pub fn parse_and_validate_helper_actions(raw: &str) -> Result<Vec<HelperActionEntry>, ConfigError> {
    if raw.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: PathBuf::from(HELPER_ACTIONS_FILENAME),
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }
    scan_raw_text_for_secrets(HELPER_ACTIONS_FILENAME, raw)?;

    let val: Value = serde_json::from_str(raw).map_err(|e| ConfigError::Decode {
        file: HELPER_ACTIONS_FILENAME.into(),
        message: e.to_string(),
    })?;
    scan_json_for_secrets(HELPER_ACTIONS_FILENAME, &val)?;

    let Some(items) = val.as_array() else {
        return Err(ConfigError::SchemaViolation {
            file: HELPER_ACTIONS_FILENAME.into(),
            json_path: "$".into(),
            message: "actions.json root must be a JSON array".into(),
        });
    };

    if items.len() > MAX_HELPER_ACTIONS_ENTRIES {
        return Err(ConfigError::SchemaViolation {
            file: HELPER_ACTIONS_FILENAME.into(),
            json_path: "$".into(),
            message: format!(
                "actions.json exceeds maximum of {MAX_HELPER_ACTIONS_ENTRIES} entries (got {})",
                items.len()
            ),
        });
    }

    let mut entries = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let one_based = idx + 1;
        let json_path = format!("$[{idx}]");
        let Some(map) = item.as_object() else {
            return Err(ConfigError::SchemaViolation {
                file: HELPER_ACTIONS_FILENAME.into(),
                json_path,
                message: format!("entry {one_based} must be a single-key JSON object"),
            });
        };
        if map.len() != 1 {
            return Err(ConfigError::SchemaViolation {
                file: HELPER_ACTIONS_FILENAME.into(),
                json_path,
                message: format!(
                    "entry {one_based} must have exactly 1 key (got {})",
                    map.len()
                ),
            });
        }
        let Some((key, val)) = map.iter().next() else {
            return Err(ConfigError::SchemaViolation {
                file: HELPER_ACTIONS_FILENAME.into(),
                json_path,
                message: format!("entry {one_based} must have exactly 1 key"),
            });
        };
        let Some(s) = val.as_str() else {
            return Err(ConfigError::SchemaViolation {
                file: HELPER_ACTIONS_FILENAME.into(),
                json_path: format!("{json_path}.{key}"),
                message: format!("entry {one_based} value for '{key}' must be a string"),
            });
        };
        let entry = match key.as_str() {
            "type" => HelperActionEntry::Type(s.to_string()),
            "run" => HelperActionEntry::Run(s.to_string()),
            "script" => HelperActionEntry::Script(s.to_string()),
            "action" => HelperActionEntry::Action(s.to_string()),
            other => {
                return Err(ConfigError::SchemaViolation {
                    file: HELPER_ACTIONS_FILENAME.into(),
                    json_path: format!("{json_path}.{other}"),
                    message: format!(
                        "entry {one_based} has unknown key '{other}' (allowed: type, run, script, action)"
                    ),
                });
            }
        };
        entries.push(entry);
    }

    validate_helper_actions(&entries)?;
    Ok(entries)
}

/// Securely reads and validates `<dir>/actions.json`. Returns `Ok(None)` if absent.
pub fn read_helper_actions(
    dir: &Path,
) -> Result<Option<(Vec<HelperActionEntry>, FileFingerprint)>, ConfigError> {
    if !dir.exists() {
        return Ok(None);
    }
    verify_dir_permissions(dir)?;

    let path = dir.join(HELPER_ACTIONS_FILENAME);
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(ConfigError::Io { path, source }),
        Ok(_) => {}
    }

    let (text, fp) = read_secure_string(&path)?;
    let entries = parse_and_validate_helper_actions(&text)?;
    Ok(Some((entries, fp)))
}

/// Validates and atomically writes `<dir>/actions.json` at mode `0600`.
pub fn write_helper_actions(
    dir: &Path,
    entries: &[HelperActionEntry],
) -> Result<FileFingerprint, ConfigError> {
    validate_helper_actions(entries)?;
    let mut rendered = serde_json::to_string_pretty(entries).map_err(|e| ConfigError::Decode {
        file: HELPER_ACTIONS_FILENAME.into(),
        message: e.to_string(),
    })?;
    rendered.push('\n');
    ensure_secure_dir(dir)?;
    write_atomic_secure(&dir.join(HELPER_ACTIONS_FILENAME), rendered.as_bytes())
}

/// Acquires [`DirFlock`] once, checks existing `actions.json` (fail-closed `None` if absent or
/// corrupt), and either returns [`HelperActionsWriteOutcome::ApprovalRequired`] without touching
/// disk or atomically writes `actions.json` at `0600` while holding the lock.
pub fn try_write_helper_actions_if_ungated(
    dir: &Path,
    entries: &[HelperActionEntry],
) -> Result<HelperActionsWriteOutcome, ConfigError> {
    validate_helper_actions(entries)?;
    let _lock = DirFlock::acquire(dir)?;
    let existing = read_helper_actions(dir).ok().flatten().map(|(v, _)| v);
    let gated = actions_requiring_approval(existing.as_deref(), entries);
    if !gated.is_empty() {
        let owned: Vec<(usize, HelperActionEntry)> =
            gated.into_iter().map(|(idx, e)| (idx, e.clone())).collect();
        return Ok(HelperActionsWriteOutcome::ApprovalRequired(owned));
    }
    let mut rendered = serde_json::to_string_pretty(entries).map_err(|e| ConfigError::Decode {
        file: HELPER_ACTIONS_FILENAME.into(),
        message: e.to_string(),
    })?;
    rendered.push('\n');
    let fp = write_atomic_secure_locked(&dir.join(HELPER_ACTIONS_FILENAME), rendered.as_bytes())?;
    Ok(HelperActionsWriteOutcome::Applied(fp))
}

/// Returns every `(index, entry)` in `proposed` that executes a command or script (`run` / `script`)
/// and is new or changed relative to `existing` (fail-closed when `existing` is `None`).
#[must_use]
pub fn actions_requiring_approval<'a>(
    existing: Option<&[HelperActionEntry]>,
    proposed: &'a [HelperActionEntry],
) -> Vec<(usize, &'a HelperActionEntry)> {
    proposed
        .iter()
        .enumerate()
        .filter(|(idx, entry)| {
            entry.requires_approval() && existing.and_then(|e| e.get(*idx)) != Some(*entry)
        })
        .collect()
}
