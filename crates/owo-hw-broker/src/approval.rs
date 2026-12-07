//! Defense-in-depth verification of Concept C Micro-Approval Cards for Vial HID writes.
//!
//! Coordinates with `owo-cli`'s `ApprovalStore` (`~/Library/Application Support/owo/approvals/`):
//! a Vial write is permitted only when a matching, non-expired `ServiceCall` card exists on disk
//! in either `approved` state, or `pending` state while `.approvals.lock` is actively held by
//! `ApprovalStore::resolve` during forwarded execution.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;

use crate::broker::HARDWARE_SERVICE_NAME;
use crate::error::BrokerError;

/// Maximum number of approval card files scanned per verification (anti-DoS bound).
const MAX_APPROVAL_FILES_SCAN: usize = 128;

/// Maximum byte size of a single approval card JSON file (64 KiB).
const MAX_APPROVAL_CARD_BYTES: u64 = 64 * 1024;

#[derive(Debug, Deserialize)]
struct ApprovalCardRecord {
    status: String,
    expires_at_secs: u64,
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

/// Returns `true` when `.approvals.lock` exists (non-symlink) and another process currently holds
/// an exclusive `flock(LOCK_EX)` on it (i.e. `ApprovalStore::resolve` is mid-flight).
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
    // SAFETY: `file.as_raw_fd()` is valid; non-blocking probe never deadlocks `ApprovalStore::resolve`.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        // Lock was NOT held by another process; release immediately.
        // SAFETY: `file.as_raw_fd()` is valid.
        unsafe {
            let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        false
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK)
    }
}

fn read_card_if_regular(path: &Path) -> Option<ApprovalCardRecord> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_APPROVAL_CARD_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_APPROVAL_CARD_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    serde_json::from_slice(&buf).ok()
}

/// Verifies that a Vial HID write (`action` with `arguments`) is backed by a valid, non-expired
/// Concept C `ServiceCall` approval card in `approvals_dir`. Fails closed if `approvals_dir` is
/// absent, unreadable, or contains no matching approved / actively-resolving card.
pub fn verify_vial_write_approval(
    approvals_dir: Option<&Path>,
    action: &str,
    arguments: &Value,
) -> Result<(), BrokerError> {
    let Some(dir) = approvals_dir else {
        return Err(BrokerError::ApprovalRequired(action.to_string()));
    };
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return Err(BrokerError::ApprovalRequired(action.to_string()));
    };
    if !dir_meta.file_type().is_dir() {
        return Err(BrokerError::ApprovalRequired(action.to_string()));
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Err(BrokerError::ApprovalRequired(action.to_string()));
    };

    let now = now_secs();
    let lock_held = is_approvals_lock_held(dir);

    for entry in entries.flatten().take(MAX_APPROVAL_FILES_SCAN) {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("apr_") || !name_str.ends_with(".json") {
            continue;
        }
        let Some(card) = read_card_if_regular(&entry.path()) else {
            continue;
        };
        if card.expires_at_secs < now {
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
            return Ok(());
        }
    }

    Err(BrokerError::ApprovalRequired(action.to_string()))
}
