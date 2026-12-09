//! Pillar 5 Micro-Approval Card staging (`600 s` TTL) and single-use `60 s` `approval_token`
//! (`apr_<32 hex>`) binding and consumption (`OWOD.md` §3.3).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use owo_config::{ensure_secure_dir, write_atomic_secure};
use owo_ctl::{AuditToken, ErrorCode, ErrorObject, is_valid_approval_id};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::limits::MAX_GLOBAL_PENDING_APPROVALS;

/// Lifetime of a staged Pillar 5 Micro-Approval Card (`600 s`, `OWOD.md` §3.3).
pub const APPROVAL_CARD_TTL: Duration = Duration::from_secs(600);

/// Lifetime of a minted single-use `approval_token` (`60 s`, `OWOD.md` §3.3).
pub const APPROVAL_TOKEN_TTL: Duration = Duration::from_secs(60);

/// A staged Pillar 5 Micro-Approval Card waiting for human confirmation in `owo ui approve`.
#[derive(Debug, Clone)]
pub struct StagedApprovalCard {
    pub approval_id: String,
    pub command: String,
    pub args_hash: String,
    pub caller_audit_hash: String,
    pub high_risk: bool,
    pub created_at: Instant,
    pub expires_at: Instant,
    pub consumed: bool,
}

/// A minted single-use `approval_token` (`60 s` TTL) bound to exact `(command, args_hash, caller)`.
#[derive(Debug, Clone)]
pub struct MintedApprovalToken {
    pub token: String,
    pub command: String,
    pub args_hash: String,
    pub caller_audit_hash: String,
    pub expires_at: Instant,
    pub consumed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskApprovalCard {
    id: String,
    command: String,
    args_hash: String,
    caller_audit_hash: String,
    high_risk: bool,
    created_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    status: String,
}

/// Manages staged Micro-Approval Cards and single-use `approval_token`s inside `owod`.
#[derive(Debug)]
pub struct ApprovalEngine {
    approvals_dir: PathBuf,
    cards: HashMap<String, StagedApprovalCard>,
    tokens: HashMap<String, MintedApprovalToken>,
}

impl ApprovalEngine {
    /// Creates an engine storing `0600` card JSON snapshots under `<runtime_dir>/approvals/`.
    #[must_use]
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            approvals_dir: runtime_dir.join("approvals"),
            cards: HashMap::new(),
            tokens: HashMap::new(),
        }
    }

    /// Prunes expired cards and tokens.
    pub fn prune(&mut self, now: Instant) {
        self.cards.retain(|_, c| !c.consumed && now < c.expires_at);
        self.tokens.retain(|_, t| !t.consumed && now < t.expires_at);
    }

    /// Returns the number of currently active pending approval cards.
    #[must_use]
    pub fn pending_count(&self, now: Instant) -> usize {
        self.cards
            .values()
            .filter(|c| !c.consumed && now < c.expires_at)
            .count()
    }

    /// Stages a new Pillar 5 Micro-Approval Card (`apr_<32 hex>`, `600 s` TTL).
    ///
    /// Returns `ErrorCode::RateLimited` if `MAX_GLOBAL_PENDING_APPROVALS` (`64`) is reached.
    pub fn stage_card(
        &mut self,
        command: &str,
        arguments: &Value,
        caller_audit_token: &AuditToken,
        high_risk: bool,
        now: Instant,
    ) -> Result<StagedApprovalCard, ErrorObject> {
        self.prune(now);
        if self.cards.len() >= MAX_GLOBAL_PENDING_APPROVALS {
            return Err(ErrorObject::new(
                ErrorCode::RateLimited,
                "Global pending approval card limit (64) reached.",
            ));
        }

        let approval_id = format!("apr_{}", csprng_hex_16());
        let args_hash = canonical_json_hash(arguments);
        let caller_audit_hash = audit_token_hash(caller_audit_token);
        let card = StagedApprovalCard {
            approval_id: approval_id.clone(),
            command: command.to_owned(),
            args_hash: args_hash.clone(),
            caller_audit_hash: caller_audit_hash.clone(),
            high_risk,
            created_at: now,
            expires_at: now + APPROVAL_CARD_TTL,
            consumed: false,
        };

        let _ = self.persist_card_to_disk(&card);
        self.cards.insert(approval_id, card.clone());
        Ok(card)
    }

    /// Approves a pending card (e.g. from `owo ui approve`) and mints a single-use `60 s`
    /// `approval_token` (`apr_<32 hex>`) bound to the card's exact `(command, args_hash, caller)`.
    pub fn approve_card(
        &mut self,
        approval_id: &str,
        now: Instant,
    ) -> Result<MintedApprovalToken, ErrorObject> {
        self.prune(now);
        let Some(card) = self.cards.get_mut(approval_id) else {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "Approval card not found or expired.",
            ));
        };
        if card.consumed || now >= card.expires_at {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "Approval card already consumed or expired.",
            ));
        }
        card.consumed = true;

        let token_str = format!("apr_{}", csprng_hex_16());
        let minted = MintedApprovalToken {
            token: token_str.clone(),
            command: card.command.clone(),
            args_hash: card.args_hash.clone(),
            caller_audit_hash: card.caller_audit_hash.clone(),
            expires_at: now + APPROVAL_TOKEN_TTL,
            consumed: false,
        };
        self.tokens.insert(token_str, minted.clone());
        Ok(minted)
    }

    /// Verifies and atomically consumes a single-use `approval_token`.
    ///
    /// Fails closed with `ErrorCode::Unauthorized` on malformed format, unknown token, expiry,
    /// replay, command mismatch, argument-hash mismatch, or caller `audit_token` mismatch.
    pub fn verify_and_consume_token(
        &mut self,
        token: &str,
        command: &str,
        arguments: &Value,
        caller_audit_token: &AuditToken,
        now: Instant,
    ) -> Result<(), ErrorObject> {
        if !is_valid_approval_id(token) {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "Malformed approval_token.",
            ));
        }
        let Some(entry) = self.tokens.get_mut(token) else {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "Unknown, expired, or already-consumed approval_token.",
            ));
        };
        if entry.consumed || now >= entry.expires_at {
            entry.consumed = true;
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "approval_token expired or already consumed.",
            ));
        }

        let expected_args_hash = canonical_json_hash(arguments);
        let expected_caller_hash = audit_token_hash(caller_audit_token);
        if entry.command != command
            || entry.args_hash != expected_args_hash
            || entry.caller_audit_hash != expected_caller_hash
        {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "approval_token binding mismatch (command, arguments, or caller).",
            ));
        }

        entry.consumed = true;
        Ok(())
    }

    /// Builds the normative `APPROVAL_REQUIRED` [`ErrorObject`] (`SPEC.md` §5.2, `OWOD.md` §3.3).
    #[must_use]
    pub fn approval_required_error(card: &StagedApprovalCard) -> ErrorObject {
        let mut data = Map::new();
        data.insert("ui_surface".into(), Value::String("approve".into()));
        data.insert(
            "expires_at_secs".into(),
            Value::from(APPROVAL_CARD_TTL.as_secs()),
        );
        data.insert("high_risk".into(), Value::Bool(card.high_risk));
        ErrorObject {
            code: ErrorCode::ApprovalRequired,
            message: "Action requires human confirmation via Micro-Approval Card.".into(),
            retryable: false,
            approval_id: Some(card.approval_id.clone()),
            data: Some(data),
        }
    }

    fn persist_card_to_disk(&self, card: &StagedApprovalCard) -> Result<(), String> {
        ensure_secure_dir(&self.approvals_dir).map_err(|e| e.to_string())?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let disk = DiskApprovalCard {
            id: card.approval_id.clone(),
            command: card.command.clone(),
            args_hash: card.args_hash.clone(),
            caller_audit_hash: card.caller_audit_hash.clone(),
            high_risk: card.high_risk,
            created_at_unix_secs: now_unix,
            expires_at_unix_secs: now_unix.saturating_add(APPROVAL_CARD_TTL.as_secs()),
            status: "pending".into(),
        };
        let bytes = serde_json::to_vec_pretty(&disk).map_err(|e| e.to_string())?;
        let path = self
            .approvals_dir
            .join(format!("{}.json", card.approval_id));
        write_atomic_secure(&path, &bytes)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Produces a deterministic canonical JSON representation (sorted object keys) hashed with BLAKE3.
#[must_use]
pub fn canonical_json_hash(value: &Value) -> String {
    let canonical = canonicalize_json(value);
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    blake3::hash(&encoded).to_hex().to_string()
}

/// Hashes a 32-byte Mach `audit_token_t` with BLAKE3 for caller binding.
#[must_use]
pub fn audit_token_hash(token: &AuditToken) -> String {
    let mut raw = [0u8; 32];
    for (idx, word) in token.iter().enumerate() {
        let bytes = word.to_le_bytes();
        raw[idx * 4..idx * 4 + 4].copy_from_slice(&bytes);
    }
    blake3::hash(&raw).to_hex().to_string()
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::with_capacity(map.len());
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Generates 16 CSPRNG bytes formatted as 32 lowercase hex chars via `arc4random_buf`.
#[must_use]
pub fn csprng_hex_16() -> String {
    let mut buf = [0u8; 16];
    // SAFETY: `arc4random_buf` writes `buf.len()` random bytes into valid stack buffer `buf`.
    unsafe {
        libc::arc4random_buf(buf.as_mut_ptr().cast::<libc::c_void>(), buf.len());
    }
    let mut out = String::with_capacity(32);
    for byte in buf {
        out.push(hex_nibble(byte >> 4));
        out.push(hex_nibble(byte & 0x0f));
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn approval_token_is_single_use_and_bound_to_command_args_and_caller() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("owo-apr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine = ApprovalEngine::new(&dir);
        let t0 = Instant::now();
        let caller: AuditToken = [501, 501, 20, 501, 20, 1234, 1, 7];
        let other_caller: AuditToken = [501, 501, 20, 501, 20, 5678, 1, 9];
        let args = json!({ "b": 2, "a": 1 });
        let reordered_args = json!({ "a": 1, "b": 2 });
        let mutated_args = json!({ "a": 1, "b": 999 });

        let card = engine.stage_card("hardware.wipe", &args, &caller, true, t0);
        assert!(card.is_ok());
        let card = match card {
            Ok(c) => c,
            Err(_) => return,
        };
        assert!(is_valid_approval_id(&card.approval_id));

        let minted = engine.approve_card(&card.approval_id, t0);
        assert!(minted.is_ok());
        let minted = match minted {
            Ok(m) => m,
            Err(_) => return,
        };

        // Mutated args, wrong command, and wrong caller all fail closed with UNAUTHORIZED.
        assert_eq!(
            engine
                .verify_and_consume_token(
                    &minted.token,
                    "hardware.wipe",
                    &mutated_args,
                    &caller,
                    t0
                )
                .err()
                .map(|e| e.code),
            Some(ErrorCode::Unauthorized)
        );
        assert_eq!(
            engine
                .verify_and_consume_token(&minted.token, "hardware.other", &args, &caller, t0)
                .err()
                .map(|e| e.code),
            Some(ErrorCode::Unauthorized)
        );
        assert_eq!(
            engine
                .verify_and_consume_token(&minted.token, "hardware.wipe", &args, &other_caller, t0)
                .err()
                .map(|e| e.code),
            Some(ErrorCode::Unauthorized)
        );

        // Exact binding (including key-order-independent canonical JSON) succeeds once.
        assert!(
            engine
                .verify_and_consume_token(
                    &minted.token,
                    "hardware.wipe",
                    &reordered_args,
                    &caller,
                    t0
                )
                .is_ok()
        );

        // Replay is rejected fail-closed.
        assert_eq!(
            engine
                .verify_and_consume_token(&minted.token, "hardware.wipe", &args, &caller, t0)
                .err()
                .map(|e| e.code),
            Some(ErrorCode::Unauthorized)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_approval_token_is_rejected() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("owo-apr-exp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine = ApprovalEngine::new(&dir);
        let t0 = Instant::now();
        let caller: AuditToken = [501, 501, 20, 501, 20, 4444, 1, 1];
        let args = json!({});

        if let Ok(card) = engine.stage_card("mux.close_all", &args, &caller, false, t0)
            && let Ok(minted) = engine.approve_card(&card.approval_id, t0)
        {
            let after_ttl = t0 + APPROVAL_TOKEN_TTL + Duration::from_secs(1);
            assert_eq!(
                engine
                    .verify_and_consume_token(
                        &minted.token,
                        "mux.close_all",
                        &args,
                        &caller,
                        after_ttl
                    )
                    .err()
                    .map(|e| e.code),
                Some(ErrorCode::Unauthorized)
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
