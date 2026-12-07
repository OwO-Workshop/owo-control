//! Optional macOS `LocalAuthentication` (`LAContext` `deviceOwnerAuthentication`)
//! human-presence check for high-risk Micro-Approval Cards.

#[cfg(target_os = "macos")]
use std::ffi::{CStr, CString, c_char};
use std::fmt;

/// Opt-in environment variable enabling Touch ID / device-owner human-presence checks
/// before approving high-risk Micro-Approval Cards (off by default).
pub const TOUCH_ID_ENV_VAR: &str = "OWO_APPROVE_TOUCH_ID";

/// Maximum UTF-8 byte length for the localized authentication reason passed to macOS.
#[cfg(target_os = "macos")]
const MAX_REASON_BYTES: usize = 256;

/// Error buffer capacity passed to `owo_touch_id_verify`.
#[cfg(target_os = "macos")]
const ERR_BUF_LEN: usize = 512;

/// Parses an optional environment variable value for [`TOUCH_ID_ENV_VAR`] (off by default).
#[must_use]
pub fn parse_touch_id_env(value: Option<&str>) -> bool {
    let Some(raw) = value else {
        return false;
    };
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Returns whether Touch ID human-presence verification is enabled via [`TOUCH_ID_ENV_VAR`].
#[must_use]
pub fn touch_id_enabled_from_env() -> bool {
    parse_touch_id_env(std::env::var(TOUCH_ID_ENV_VAR).ok().as_deref())
}

/// Human-presence verification hook for high-risk approval cards.
pub trait PresenceVerifier: fmt::Debug + Send + Sync {
    /// Verifies physical human presence for `reason`. Returns `Ok(())` on verified presence,
    /// or `Err(description)` on cancel, failure, timeout, or unavailability.
    fn verify_human_presence(&self, reason: &str) -> Result<(), String>;
}

/// Production verifier backed by macOS `LocalAuthentication` (`LAContext`
/// `LAPolicyDeviceOwnerAuthentication`).
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalAuthPresenceVerifier;

impl PresenceVerifier for LocalAuthPresenceVerifier {
    fn verify_human_presence(&self, reason: &str) -> Result<(), String> {
        verify_device_owner(reason)
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn owo_touch_id_verify(reason_utf8: *const c_char, err_buf: *mut c_char, err_cap: usize)
    -> i32;
}

/// Sanitizes and bounds the localized reason string before passing to macOS `LocalAuthentication`.
#[cfg(target_os = "macos")]
fn sanitize_reason(reason: &str) -> String {
    let cleaned: String = reason
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "approve high-risk OwO action".to_string();
    }
    let mut end = trimmed.len().min(MAX_REASON_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Runs a macOS `LAContext` `deviceOwnerAuthentication` check for `reason`.
#[cfg(target_os = "macos")]
pub fn verify_device_owner(reason: &str) -> Result<(), String> {
    let safe_reason = sanitize_reason(reason);
    let c_reason = CString::new(safe_reason)
        .map_err(|_| "authentication reason contains NUL byte".to_string())?;
    let mut err_buf = [0 as c_char; ERR_BUF_LEN];

    // SAFETY: `c_reason` is a valid NUL-terminated C string, and `err_buf` is a writable
    // buffer of `ERR_BUF_LEN` bytes that `owo_touch_id_verify` always NUL-terminates on write.
    let rc = unsafe { owo_touch_id_verify(c_reason.as_ptr(), err_buf.as_mut_ptr(), ERR_BUF_LEN) };
    if rc == 0 {
        return Ok(());
    }

    // Ensure NUL termination even if the C side returned early without writing.
    err_buf[ERR_BUF_LEN - 1] = 0;
    // SAFETY: `err_buf` is guaranteed NUL-terminated within its bounds.
    let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
        .to_string_lossy()
        .trim()
        .to_string();
    if msg.is_empty() {
        Err(format!("device owner authentication failed (code {rc})"))
    } else {
        Err(msg)
    }
}

#[cfg(not(target_os = "macos"))]
pub fn verify_device_owner(_reason: &str) -> Result<(), String> {
    Err("Touch ID human-presence verification requires macOS LocalAuthentication".to_string())
}
