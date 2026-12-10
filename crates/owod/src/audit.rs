//! `RULE-036` secret scanning, Control Console 256-entry redacted ring buffer (`OWOD.md` §4.2),
//! and `0600` `audit.jsonl` persistence.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use owo_config::{detect_secret_in_str, ensure_secure_dir, scan_json_for_secrets};
use owo_ctl::{CallerOrigin, CtlError, ErrorCode, ErrorObject};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::auth::caller_origin_label;

/// Default bounded capacity of the Control Console live stream ring buffer (`OWOD.md` §4.2).
pub const CONSOLE_RING_CAPACITY: usize = 256;

/// Hard byte cap on redacted metadata previews in Control Console rows (`OWOD.md` §4.2).
pub const MAX_CONSOLE_PREVIEW_BYTES: usize = 512;

const SENSITIVE_KEY_FRAGMENTS: [&str; 7] = [
    "token",
    "approval_token",
    "secret",
    "password",
    "api_key",
    "access_code",
    "authorization",
];

/// Scans any inbound or outbound JSON value for `RULE-036` secrets without echoing them.
pub fn enforce_no_secrets(label: &str, value: &Value) -> Result<(), ErrorObject> {
    if scan_json_for_secrets(label, value).is_err() {
        return Err(ErrorObject::new(
            ErrorCode::SecretRejected,
            "Payload rejected by RULE-036 secret scanner.",
        ));
    }
    Ok(())
}

/// Recursively redacts sensitive keys and secret-matching string values to `"[REDACTED]"`.
#[must_use]
pub fn redact_json_value(value: &Value) -> Value {
    match value {
        Value::String(s) => {
            if detect_secret_in_str(s).is_some() {
                Value::String("[REDACTED]".into())
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_KEY_FRAGMENTS
                    .iter()
                    .any(|frag| lower.contains(frag))
                    || detect_secret_in_str(k).is_some()
                {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k.clone(), redact_json_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    }
}

/// Formats a redacted preview string hard-capped at `MAX_CONSOLE_PREVIEW_BYTES` (`512` B).
#[must_use]
pub fn bounded_redacted_preview(value: &Value) -> String {
    let redacted = redact_json_value(value);
    let raw = serde_json::to_string(&redacted).unwrap_or_else(|_| "{}".into());
    truncate_utf8(&raw, MAX_CONSOLE_PREVIEW_BYTES)
}

fn truncate_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &raw[..end])
}

/// Approval state badge recorded in audit logs and Control Console rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Direct,
    Staged,
    Approved,
    Denied,
}

/// One redacted row in `audit.jsonl` and the 256-entry Control Console ring buffer (`OWOD.md` §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_id: Option<u64>,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub pid: i32,
    pub pidversion: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    pub caller_origin: String,
    pub decision: String,
    pub approval_state: ApprovalState,
    pub duration_ms: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    pub bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

/// Manages the 256-entry in-memory Control Console ring buffer and `0600` `audit.jsonl`.
#[derive(Debug)]
pub struct AuditLog {
    audit_path: PathBuf,
    ring: VecDeque<AuditEntry>,
    capacity: usize,
}

impl AuditLog {
    /// Creates an audit log rooted at `<runtime_dir>/mcp/audit.jsonl`.
    #[must_use]
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            audit_path: runtime_dir.join("mcp").join("audit.jsonl"),
            ring: VecDeque::with_capacity(CONSOLE_RING_CAPACITY),
            capacity: CONSOLE_RING_CAPACITY,
        }
    }

    /// Records a redacted entry in the ring buffer and appends it to `0600` `audit.jsonl`.
    pub fn record(&mut self, mut entry: AuditEntry) {
        if let Some(ref preview) = entry.preview {
            entry.preview = Some(truncate_utf8(preview, MAX_CONSOLE_PREVIEW_BYTES));
        }
        if self.ring.len() >= self.capacity {
            let _ = self.ring.pop_front();
        }
        self.ring.push_back(entry.clone());
        if let Err(err) = append_audit_jsonl(&self.audit_path, &entry) {
            eprintln!("owod: audit log append failed: {err}");
        }
    }

    /// Returns a snapshot of the bounded Control Console ring buffer (oldest to newest).
    #[must_use]
    pub fn entries(&self) -> Vec<AuditEntry> {
        self.ring.iter().cloned().collect()
    }

    /// Helper to build a redacted [`AuditEntry`] from peer metadata.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn build_entry(
        ts_ms: u64,
        req_id: Option<u64>,
        method: &str,
        service_id: Option<String>,
        command: Option<String>,
        pid: i32,
        pidversion: i32,
        signing_id: Option<String>,
        origin: &CallerOrigin,
        decision: &str,
        approval_state: ApprovalState,
        duration_ms: u64,
        ok: bool,
        error_code: Option<ErrorCode>,
        bytes: usize,
        preview_value: Option<&Value>,
    ) -> AuditEntry {
        AuditEntry {
            ts_ms,
            req_id,
            method: method.to_owned(),
            service_id,
            command,
            pid,
            pidversion,
            signing_id,
            caller_origin: caller_origin_label(origin).to_owned(),
            decision: decision.to_owned(),
            approval_state,
            duration_ms,
            ok,
            error_code,
            bytes,
            preview: preview_value.map(bounded_redacted_preview),
        }
    }
}

fn append_audit_jsonl(path: &Path, entry: &AuditEntry) -> Result<(), CtlError> {
    let parent = path.parent().ok_or_else(|| CtlError::InvalidPath {
        path: path.display().to_string(),
        reason: "audit path has no parent".into(),
    })?;
    ensure_secure_dir(parent).map_err(|e| CtlError::InvalidPath {
        path: parent.display().to_string(),
        reason: e.to_string(),
    })?;

    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(CtlError::SymlinkRefused(path.to_path_buf()));
    }

    let mut line = serde_json::to_string(entry)
        .map_err(|e| CtlError::InvalidFrame(format!("serialize audit entry: {e}")))?;
    line.push('\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(path)
        .map_err(|e| CtlError::io(format!("open {}", path.display()), e))?;
    file.write_all(line.as_bytes())
        .map_err(|e| CtlError::io(format!("write {}", path.display()), e))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| CtlError::io(format!("chmod {}", path.display()), e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secret_scanner_rejects_canary_without_echo() {
        let canary = format!("{}abcdefghijklmnop", "sk-ant-");
        let payload = json!({ "note": canary });
        let err = enforce_no_secrets("command.invoke", &payload);
        assert!(err.is_err());
        if let Err(obj) = err {
            assert_eq!(obj.code, ErrorCode::SecretRejected);
            assert!(!obj.message.contains("sk-ant-"));
        }
    }

    #[test]
    fn redactor_scrubs_sensitive_keys_and_caps_preview() {
        let val = json!({
            "approval_token": "apr_0123456789abcdef",
            "api_key": "value-123",
            "safe": "x".repeat(800),
        });
        let preview = bounded_redacted_preview(&val);
        assert!(preview.len() <= MAX_CONSOLE_PREVIEW_BYTES);
        assert!(!preview.contains("apr_0123456789abcdef"));
        assert!(!preview.contains("value-123"));
        assert!(preview.contains("[REDACTED]"));
    }

    #[test]
    fn ring_buffer_caps_at_256_entries() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("owo-audit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut log = AuditLog::new(&dir);
        for i in 0..300u64 {
            let entry = AuditLog::build_entry(
                i,
                Some(i),
                "health.get",
                None,
                None,
                100,
                1,
                None,
                &CallerOrigin::LocalCli,
                "allow",
                ApprovalState::Direct,
                1,
                true,
                None,
                32,
                None,
            );
            log.record(entry);
        }
        assert_eq!(log.entries().len(), CONSOLE_RING_CAPACITY);
        assert_eq!(log.entries().first().map(|e| e.ts_ms), Some(44));
        let _ = fs::remove_dir_all(&dir);
    }
}
