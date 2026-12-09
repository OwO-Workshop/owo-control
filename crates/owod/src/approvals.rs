//! Pillar 5 Micro-Approval Card staging (`600 s` TTL) and single-use `60 s` `approval_token`
//! (`apr_<32 hex>`) binding and consumption (`OWOD.md` §3.3).

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use owo_cli::ui_approvals::{ApprovalStore, summarize_service_args};
use owo_ctl::{AuditToken, ErrorCode, ErrorObject, is_valid_approval_id};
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

/// Manages staged Micro-Approval Cards and single-use `approval_token`s inside `owod`,
/// sharing the canonical `0700`/`0600` `~/Library/Application Support/owo/approvals/` store
/// with `owo ui approve` and `owo mcp`.
#[derive(Debug)]
pub struct ApprovalEngine {
    store: ApprovalStore,
    cards: HashMap<String, StagedApprovalCard>,
    tokens: HashMap<String, MintedApprovalToken>,
}

impl ApprovalEngine {
    /// Creates an engine storing canonical `0600` [`ApprovalCard`] JSON files under
    /// `<runtime_dir>/approvals/` via [`ApprovalStore`].
    #[must_use]
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            store: ApprovalStore::new(runtime_dir.join("approvals")),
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

        self.store
            .stage_owod_command(
                &card.approval_id,
                &card.command,
                &card.args_hash,
                &card.caller_audit_hash,
                &summarize_service_args(arguments),
                card.high_risk,
            )
            .map_err(|msg| {
                let code = if msg.contains("approval queue full") {
                    ErrorCode::RateLimited
                } else {
                    ErrorCode::InternalError
                };
                ErrorObject::new(code, format!("Failed to persist approval card: {msg}"))
            })?;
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
        self.store
            .record_owod_approved_token(approval_id, &token_str, APPROVAL_TOKEN_TTL.as_secs())
            .map_err(|msg| {
                ErrorObject::new(
                    ErrorCode::Unauthorized,
                    format!("Approval card could not be approved on disk: {msg}"),
                )
            })?;
        self.tokens.insert(token_str, minted.clone());
        Ok(minted)
    }

    /// Verifies and atomically consumes a single-use `approval_token`.
    ///
    /// Checks in-memory tokens first and falls back to redeeming tokens minted on disk by
    /// `owo ui approve` in the unified `approvals/` store under exclusive `flock`.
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
        let expected_args_hash = canonical_json_hash(arguments);
        let expected_caller_hash = audit_token_hash(caller_audit_token);

        if let Some(entry) = self.tokens.get_mut(token) {
            if entry.consumed || now >= entry.expires_at {
                entry.consumed = true;
                let _ = self.store.mark_owod_token_consumed(token);
                return Err(ErrorObject::new(
                    ErrorCode::Unauthorized,
                    "approval_token expired or already consumed.",
                ));
            }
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
            self.store
                .mark_owod_token_consumed(token)
                .map_err(|msg| ErrorObject::new(ErrorCode::Unauthorized, msg))?;
            return Ok(());
        }

        // Redeem a single-use 60s token minted externally by `owo ui approve` in the unified store.
        self.store
            .redeem_owod_token(token, command, &expected_args_hash, &expected_caller_hash)
            .map_err(|msg| ErrorObject::new(ErrorCode::Unauthorized, msg))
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

/// Generates 16 CSPRNG bytes formatted as 32 lowercase hex chars via `owo_cli::ui_approvals`.
#[must_use]
pub fn csprng_hex_16() -> String {
    owo_cli::ui_approvals::generate_csprng_hex(16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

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

    #[test]
    fn owod_staged_card_approved_in_ui_store_redeems_once_and_rejects_replay() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("owo-apr-unified-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config_dir = dir.join("config");
        let _ = std::fs::create_dir_all(&config_dir);

        let mut engine = ApprovalEngine::new(&dir);
        let t0 = Instant::now();
        let caller: AuditToken = [501, 501, 20, 501, 20, 7777, 1, 3];
        let other_caller: AuditToken = [501, 501, 20, 501, 20, 8888, 1, 4];
        let args = json!({ "target": "eeprom", "slot": 1 });

        let card_res = engine.stage_card("hardware.vial_write", &args, &caller, true, t0);
        assert!(card_res.is_ok(), "stage_card failed: {:?}", card_res.err());
        let Ok(card) = card_res else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };

        // `owo ui approve` uses the exact same `approvals/` directory and lists the owod-staged card.
        let ui_store = ApprovalStore::new(dir.join("approvals"));
        let listed = ui_store.list();
        assert!(listed.is_ok());
        let listed = listed.unwrap_or_default();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, card.approval_id);
        assert!(listed[0].is_high_risk());

        // Human approves the card in `owo ui approve`, minting a single-use 60 s `apr_<hex>` token.
        let resolved = ui_store.resolve(
            &card.approval_id,
            owo_cli::ui_approvals::ApprovalDecision::Approve,
            &config_dir,
        );
        assert!(resolved.is_ok());
        let approved_card = match resolved {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
        };
        let minted_token = approved_card.approval_token.unwrap_or_default();
        assert!(is_valid_approval_id(&minted_token));

        // Wrong caller or tampered args fail closed before consumption.
        assert_eq!(
            engine
                .verify_and_consume_token(
                    &minted_token,
                    "hardware.vial_write",
                    &args,
                    &other_caller,
                    t0
                )
                .err()
                .map(|e| e.code),
            Some(ErrorCode::Unauthorized)
        );
        assert_eq!(
            engine
                .verify_and_consume_token(
                    &minted_token,
                    "hardware.vial_write",
                    &json!({ "target": "eeprom", "slot": 2 }),
                    &caller,
                    t0
                )
                .err()
                .map(|e| e.code),
            Some(ErrorCode::Unauthorized)
        );

        // Exact caller + command + args redeems the single-use token ONCE.
        assert!(
            engine
                .verify_and_consume_token(&minted_token, "hardware.vial_write", &args, &caller, t0)
                .is_ok()
        );

        // Replay fails closed with UNAUTHORIZED.
        assert_eq!(
            engine
                .verify_and_consume_token(&minted_token, "hardware.vial_write", &args, &caller, t0)
                .err()
                .map(|e| e.code),
            Some(ErrorCode::Unauthorized)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
