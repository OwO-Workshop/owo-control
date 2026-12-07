//! Defense-in-depth verification of Concept C Micro-Approval Cards for privileged hardware
//! actions (`system_factory_wipe`, `espflash`, and Vial HID keymap/macro/EEPROM writes).
//!
//! Coordinates with `owo-cli`'s `ApprovalStore` (`~/Library/Application Support/owo/approvals/`):
//! a privileged hardware action is permitted only when a matching, non-expired `ServiceCall` card
//! exists on disk in either `approved` state, or `pending` state while `.approvals.lock` is
//! actively held by `ApprovalStore::resolve` during forwarded execution. Each card ID is consumed
//! on first use so an approved card cannot be replayed during its 10-minute TTL.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use owo_config::{read_secure_string, verify_dir_permissions};
use serde::Deserialize;
use serde_json::Value;

use crate::broker::HARDWARE_SERVICE_NAME;
use crate::error::BrokerError;

/// Maximum number of `apr_*.json` approval card files scanned per verification (anti-DoS bound).
const MAX_APPROVAL_FILES_SCAN: usize = 128;

/// Maximum byte size of a single approval card JSON file (64 KiB).
const MAX_APPROVAL_CARD_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct ApprovalCardRecord {
    id: String,
    status: String,
    expires_at_secs: u64,
    #[serde(default)]
    danger: bool,
    #[serde(default)]
    high_risk: bool,
    action: ApprovalActionRecord,
}

#[derive(Debug, Deserialize)]
struct ApprovalActionRecord {
    kind: String,
    #[serde(default)]
    service: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    arguments: Value,
}

/// Resolves the default Concept C approvals directory (`~/Library/Application Support/owo/approvals`).
pub fn default_approvals_dir() -> Result<PathBuf, BrokerError> {
    let app_support = owo_config::default_app_support_dir()?;
    Ok(app_support.join("approvals"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_valid_approval_id(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("apr_") else {
        return false;
    };
    (16..=32).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` when `.approvals.lock` exists (non-symlink) and another process currently holds
/// an exclusive `flock(LOCK_EX)` on it (i.e. `ApprovalStore::resolve` is mid-flight).
/// Uses a shared non-blocking probe (`LOCK_SH | LOCK_NB`) so concurrent probes never block each other.
fn is_approvals_lock_held(approvals_dir: &Path) -> bool {
    let lock_path = approvals_dir.join(".approvals.lock");
    let Ok(c_path) = CString::new(lock_path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated C string; `O_NOFOLLOW` refuses symlinks.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return false;
    }
    // SAFETY: `raw_fd` is a valid newly opened file descriptor owned by `file`.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    // SAFETY: `file.as_raw_fd()` is valid; shared non-blocking probe never deadlocks or self-races.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
    if rc == 0 {
        // Lock was NOT exclusively held; release immediately.
        // SAFETY: `file.as_raw_fd()` is valid.
        unsafe {
            let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        false
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK)
    }
}

fn read_card_secure(path: &Path, expected_id: &str) -> Option<ApprovalCardRecord> {
    let (raw, _fp) = read_secure_string(path).ok()?;
    if raw.len() > MAX_APPROVAL_CARD_BYTES {
        return None;
    }
    let card: ApprovalCardRecord = serde_json::from_str(&raw).ok()?;
    if card.id != expected_id {
        return None;
    }
    Some(card)
}

/// Verifies that a privileged hardware action (`action` with `arguments`) is backed by a valid,
/// non-expired, unconsumed Concept C `ServiceCall` approval card in `approvals_dir` (`0700` dir,
/// `0600` files, owner-verified, `O_NOFOLLOW`). When `require_high_risk` is `true` (e.g.
/// `system_factory_wipe` and `espflash`), the on-disk card must also carry `high_risk || danger`.
/// Records the matched card ID in `consumed` on success so it cannot be replayed.
pub fn verify_and_consume_hardware_approval(
    approvals_dir: Option<&Path>,
    action: &str,
    arguments: &Value,
    consumed: &mut HashMap<String, u64>,
    require_high_risk: bool,
) -> Result<(), BrokerError> {
    let Some(dir) = approvals_dir else {
        return Err(BrokerError::ApprovalRequired(action.to_string()));
    };
    if verify_dir_permissions(dir).is_err() {
        return Err(BrokerError::ApprovalRequired(action.to_string()));
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Err(BrokerError::ApprovalRequired(action.to_string()));
    };

    let now = now_secs();
    consumed.retain(|_, &mut exp| exp >= now);
    let lock_held = is_approvals_lock_held(dir);

    let card_entries = entries.flatten().filter_map(|entry| {
        let name = entry.file_name();
        let name_str = name.to_str()?;
        let stem = name_str.strip_suffix(".json")?;
        is_valid_approval_id(stem).then(|| (entry.path(), stem.to_string()))
    });

    for (path, stem) in card_entries.take(MAX_APPROVAL_FILES_SCAN) {
        if consumed.contains_key(&stem) {
            continue;
        }
        let Some(card) = read_card_secure(&path, &stem) else {
            continue;
        };
        if card.expires_at_secs < now {
            continue;
        }
        if require_high_risk && !(card.high_risk || card.danger) {
            continue;
        }
        if card.action.kind != "service_call"
            || card.action.service != HARDWARE_SERVICE_NAME
            || card.action.tool != action
            || card.action.arguments != *arguments
        {
            continue;
        }
        if card.status == "approved" || (card.status == "pending" && lock_held) {
            consumed.insert(card.id, card.expires_at_secs);
            return Ok(());
        }
    }

    Err(BrokerError::ApprovalRequired(action.to_string()))
}

/// Verifies that a Vial HID write (`action` with `arguments`) is backed by a valid, non-expired,
/// unconsumed Concept C `ServiceCall` approval card in `approvals_dir`.
pub fn verify_and_consume_vial_write_approval(
    approvals_dir: Option<&Path>,
    action: &str,
    arguments: &Value,
    consumed: &mut HashMap<String, u64>,
) -> Result<(), BrokerError> {
    verify_and_consume_hardware_approval(approvals_dir, action, arguments, consumed, false)
}
