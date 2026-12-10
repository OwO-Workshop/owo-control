//! Concept C Micro-Approval Card store for Pillar 5 trust-boundary actions.
//!
//! Stores pending and resolved approval cards as `0600` non-symlink JSON files inside
//! `~/Library/Application Support/owo/approvals/` (`0700`) so `owo mcp` and `owo ui approve`
//! share one fail-closed queue without ever allowing silent MCP privilege escalation.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use owo_config::{
    ConfigFile, LkgConfigStore, MuxAppPreset, ensure_secure_dir, read_secure_string,
    remove_mux_app, set_config_key, upsert_mux_app, validate_mux_app_id, validate_mux_app_preset,
    write_atomic_secure,
};
use serde::{Deserialize, Serialize};

use crate::discovery::{is_privileged_hardware_action, is_valid_service_name};
use crate::install::known_component_specs;
use crate::touch_id::{LocalAuthPresenceVerifier, PresenceVerifier};
use crate::ui_assets::normalize_theme_preset;
use crate::ui_guard::is_valid_tool_name;

/// Error prefix returned when the optional Touch ID / device-owner human-presence check fails
/// or is cancelled (the approval card remains `Pending`).
pub const PRESENCE_CHECK_FAILED_PREFIX: &str = "human-presence check failed (card stays pending): ";

/// Default lifetime (10 minutes) for a staged Micro-Approval Card.
pub const APPROVAL_TTL_SECS: u64 = 600;

/// Lifetime (60 seconds) of a single-use `apr_<hex>` approval token minted for `owod`.
pub const APPROVAL_TOKEN_TTL_SECS: u64 = 60;

/// Maximum number of concurrent pending approval cards (anti-DoS bound).
pub const MAX_PENDING_APPROVALS: usize = 64;

/// Retention window (24 hours) for pruning resolved/expired approval cards.
const RESOLVED_RETENTION_SECS: u64 = 86_400;

/// Returns the dynamic list of known OwO components (discovered validated drop-in manifests +
/// built-in `owo-control` and offline install catalog).
#[must_use]
pub fn allowed_components() -> Vec<String> {
    known_component_specs()
        .into_iter()
        .map(|spec| spec.id)
        .collect()
}

/// Returns `true` if `component` is in the dynamic allowlist of known OwO components.
#[must_use]
pub fn is_allowed_component(component: &str) -> bool {
    allowed_components().iter().any(|c| c == component)
}

/// Returns the dynamic list of MCP policy service keys: core `config` service plus all built-in
/// and discovered validated drop-in component `service_id`s.
#[must_use]
pub fn allowed_policy_services() -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::from(["config".to_string()]);
    for spec in known_component_specs() {
        let svc = spec
            .id
            .strip_prefix("owo-")
            .unwrap_or(spec.id.as_str())
            .to_string();
        if is_valid_service_name(&svc) && svc != "mcp" {
            set.insert(svc);
        }
    }
    set.into_iter().collect()
}

/// Returns `true` if `service` is an allowed MCP policy service key.
#[must_use]
pub fn is_allowed_policy_service(service: &str) -> bool {
    is_valid_service_name(service) && allowed_policy_services().iter().any(|s| s == service)
}

/// Strict allowlist of MCP policy tiers (`mcp-policy.schema.json`).
pub const ALLOWED_POLICY_MODES: [&str; 4] = ["deny", "read-only", "prompt-user", "allow"];

fn normalize_policy_mode(raw: &str) -> Option<&'static str> {
    match raw {
        "deny" | "off" => Some("deny"),
        "read-only" => Some("read-only"),
        "prompt-user" => Some("prompt-user"),
        "allow" => Some("allow"),
        _ => None,
    }
}

/// Maximum byte length of a `ServiceCall` argument summary shown on a Micro-Approval Card.
const MAX_ARGS_SUMMARY_BYTES: usize = 512;

fn default_empty_json_object() -> serde_json::Value {
    serde_json::json!({})
}

/// Formats a compact, length-bounded summary of JSON arguments for a `ServiceCall` approval card.
#[must_use]
pub fn summarize_service_args(args: &serde_json::Value) -> String {
    let raw = serde_json::to_string(args).unwrap_or_else(|_| "{}".to_string());
    truncate_utf8(&raw, MAX_ARGS_SUMMARY_BYTES)
}

fn truncate_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &raw[..end])
}

/// Privileged action staged for human Micro-Approval Card confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalKind {
    InstallComponent {
        component: String,
        #[serde(default)]
        from_file: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        sha256sums: Option<String>,
        #[serde(default)]
        verify_codesign: bool,
        #[serde(default)]
        slsa_bundle: Option<String>,
    },
    ApplyUpdate {
        component: String,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        from_file: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        sha256sums: Option<String>,
        #[serde(default)]
        channel: Option<String>,
        #[serde(default)]
        all: bool,
        #[serde(default)]
        force: bool,
    },
    UninstallComponent {
        component: String,
        #[serde(default)]
        purge_data: bool,
    },
    UpdateMcpPolicy {
        service: String,
        mode: String,
    },
    ConfigSet {
        file: String,
        key: String,
        value: String,
    },
    SetMuxApp {
        id: String,
        preset: MuxAppPreset,
    },
    RemoveMuxApp {
        id: String,
    },
    DaemonAction {
        action: String,
    },
    DeleteWorkspace {
        slug: String,
    },
    ServiceCall {
        service: String,
        tool: String,
        #[serde(default)]
        args_summary: String,
        #[serde(default = "default_empty_json_object")]
        arguments: serde_json::Value,
    },
    /// Command staged by `owod` awaiting human confirmation in `owo ui approve` to mint
    /// a single-use `60 s` `apr_<32 hex>` token bound to `(command, args_hash, caller_audit_hash)`.
    OwodCommand {
        command: String,
        args_hash: String,
        caller_audit_hash: String,
        #[serde(default)]
        args_summary: String,
        #[serde(default)]
        high_risk: bool,
    },
}

/// Outcome of resolving a Micro-Approval Card, including any forwarded Service RPC result.
#[derive(Debug, Clone)]
pub struct ApprovalResolution {
    pub card: ApprovalCard,
    pub service_result: Option<serde_json::Value>,
}

/// Lifecycle state of a Micro-Approval Card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

/// Human decision submitted from `owo ui approve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

/// Serialized Concept C Micro-Approval Card persisted at `0600`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub id: String,
    pub status: ApprovalStatus,
    pub title: String,
    pub badge: String,
    pub summary: String,
    pub scope: String,
    pub diff_lines: Vec<String>,
    pub danger: bool,
    #[serde(default)]
    pub high_risk: bool,
    pub action: ApprovalKind,
    pub created_at_secs: u64,
    pub expires_at_secs: u64,
    pub result_message: Option<String>,
    /// Optional single-use `60 s` `apr_<32 hex>` token minted upon approving an `OwodCommand` card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
    /// Unix timestamp (seconds) after which `approval_token` expires fail-closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at_secs: Option<u64>,
    /// Whether `approval_token` has already been redeemed once by `owod`.
    #[serde(default)]
    pub token_consumed: bool,
}

impl ApprovalCard {
    /// Returns `true` when this card is marked high-risk (`high_risk` or `danger`) and
    /// therefore requires Touch ID human-presence verification when enabled.
    #[must_use]
    pub fn is_high_risk(&self) -> bool {
        self.high_risk || self.danger
    }
}

/// Generates `byte_len` bytes of cryptographically secure random hex (2 * `byte_len` lowercase hex chars)
/// via macOS `arc4random_buf`.
#[must_use]
pub fn generate_csprng_hex(byte_len: usize) -> String {
    if byte_len == 0 {
        return String::new();
    }
    let mut raw = vec![0u8; byte_len];
    // SAFETY: `byte_len > 0`, so `raw.as_mut_ptr()` points to `raw.len()` valid writable bytes;
    // `arc4random_buf` is infallible on macOS.
    unsafe {
        libc::arc4random_buf(raw.as_mut_ptr().cast(), raw.len());
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(byte_len.saturating_mul(2));
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub use owo_ctl::is_valid_approval_id;

/// Dedicated `flock(LOCK_EX)` on `.approvals.lock` (separate from `.owo-config.lock` to avoid nested lock deadlock).
struct ApprovalsLock {
    _file: File,
}

impl ApprovalsLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        ensure_secure_dir(dir).map_err(|e| e.to_string())?;
        let lock_path = dir.join(".approvals.lock");
        let c_path = CString::new(lock_path.as_os_str().as_bytes())
            .map_err(|_| "approval lock path contains NUL byte".to_string())?;
        // SAFETY: `c_path` is a valid NUL-terminated C string; O_NOFOLLOW refuses symlinks.
        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "failed to open approval lock {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `raw_fd` is a newly opened, valid file descriptor owned here.
        let file = unsafe { File::from_raw_fd(raw_fd) };
        // SAFETY: `file.as_raw_fd()` is valid.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(format!(
                "failed to chmod approval lock: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `file.as_raw_fd()` is valid; LOCK_EX serializes concurrent resolve/stage operations.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!(
                "failed to lock approval queue: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { _file: file })
    }
}

/// Fail-closed `0700`/`0600` store for Concept C Micro-Approval Cards.
#[derive(Debug, Clone)]
pub struct ApprovalStore {
    dir: PathBuf,
    config_dir: Option<PathBuf>,
    require_touch_id_for_high_risk: bool,
    presence_verifier: Arc<dyn PresenceVerifier>,
}

impl ApprovalStore {
    /// Creates a store rooted at `dir` (typically `~/Library/Application Support/owo/approvals`).
    /// Touch ID human-presence verification for high-risk cards defaults to off.
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            config_dir: None,
            require_touch_id_for_high_risk: false,
            presence_verifier: Arc::new(LocalAuthPresenceVerifier),
        }
    }

    /// Associates a config directory (`~/.config/owo`) so staged cards can render
    /// before/after diffs against the current on-disk config (e.g. replaced `[mux.apps.*]` presets).
    #[must_use]
    pub fn with_config_dir(mut self, config_dir: PathBuf) -> Self {
        self.config_dir = Some(config_dir);
        self
    }

    /// Enables or disables optional Touch ID (`LAContext` `deviceOwnerAuthentication`)
    /// human-presence checks before approving high-risk cards.
    #[must_use]
    pub fn with_touch_id(mut self, enabled: bool) -> Self {
        self.require_touch_id_for_high_risk = enabled;
        self
    }

    /// Overrides the human-presence verifier (used by tests to inject deterministic verifiers).
    #[must_use]
    pub fn with_presence_verifier(mut self, verifier: Arc<dyn PresenceVerifier>) -> Self {
        self.presence_verifier = verifier;
        self
    }

    /// Returns whether Touch ID human-presence verification is enabled for high-risk cards.
    #[must_use]
    pub fn touch_id_enabled(&self) -> bool {
        self.require_touch_id_for_high_risk
    }

    /// Stages a validated privileged action as a `Pending` `0600` Micro-Approval Card.
    pub fn stage(&self, kind: ApprovalKind) -> Result<ApprovalCard, String> {
        let id = format!("apr_{}", generate_csprng_hex(8));
        self.stage_with_id(id, kind)
    }

    /// Stages an `owod` command approval card with a caller-supplied `apr_<hex>` ID under
    /// exclusive `flock` so `owod` and `owo ui approve` share one canonical `0700`/`0600` store.
    pub fn stage_owod_command(
        &self,
        approval_id: &str,
        command: &str,
        args_hash: &str,
        caller_audit_hash: &str,
        args_summary: &str,
        high_risk: bool,
    ) -> Result<ApprovalCard, String> {
        if !is_valid_approval_id(approval_id) {
            return Err(format!("invalid approval id '{approval_id}'"));
        }
        self.stage_with_id(
            approval_id.to_string(),
            ApprovalKind::OwodCommand {
                command: command.to_string(),
                args_hash: args_hash.to_string(),
                caller_audit_hash: caller_audit_hash.to_string(),
                args_summary: truncate_utf8(args_summary, MAX_ARGS_SUMMARY_BYTES),
                high_risk,
            },
        )
    }

    fn stage_with_id(&self, id: String, kind: ApprovalKind) -> Result<ApprovalCard, String> {
        let (title, badge, summary, scope, diff_lines, danger, normalized_kind) =
            validate_and_describe(kind, self.config_dir.as_deref())?;

        let _lock = ApprovalsLock::acquire(&self.dir)?;
        self.prune_old_cards();

        let existing = self.list_unlocked()?;
        let pending_count = existing
            .iter()
            .filter(|c| c.status == ApprovalStatus::Pending)
            .count();
        if pending_count >= MAX_PENDING_APPROVALS {
            return Err(format!(
                "approval queue full ({MAX_PENDING_APPROVALS} pending cards); resolve existing cards in `owo ui approve`"
            ));
        }

        let now = now_secs();
        let card = ApprovalCard {
            id,
            status: ApprovalStatus::Pending,
            title,
            badge,
            summary,
            scope,
            diff_lines,
            danger,
            high_risk: danger,
            action: normalized_kind,
            created_at_secs: now,
            expires_at_secs: now.saturating_add(APPROVAL_TTL_SECS),
            result_message: None,
            approval_token: None,
            token_expires_at_secs: None,
            token_consumed: false,
        };
        self.save_card(&card)?;
        Ok(card)
    }

    /// Records an `owod`-minted single-use `60 s` token on an existing `Pending` canonical card.
    pub fn record_owod_approved_token(
        &self,
        approval_id: &str,
        token: &str,
        ttl_secs: u64,
    ) -> Result<(), String> {
        if !is_valid_approval_id(approval_id) || !is_valid_approval_id(token) {
            return Err("invalid approval_id or token".to_string());
        }
        let _lock = ApprovalsLock::acquire(&self.dir)?;
        let mut card = self.load_card_readonly(approval_id)?;
        if card.status != ApprovalStatus::Pending {
            return Err(format!(
                "approval '{approval_id}' is no longer pending (status: {:?})",
                card.status
            ));
        }
        card.status = ApprovalStatus::Approved;
        card.approval_token = Some(token.to_string());
        card.token_expires_at_secs = Some(now_secs().saturating_add(ttl_secs));
        card.token_consumed = false;
        card.result_message = Some(format!("approved; single-use {ttl_secs}s token minted"));
        self.save_card(&card)
    }

    /// Marks an `OwodCommand` token as consumed on disk under exclusive `flock` so evicted
    /// or expired in-memory tokens can never be replayed from disk after `prune()`.
    pub fn mark_owod_token_consumed(&self, token: &str) -> Result<(), String> {
        if !is_valid_approval_id(token) {
            return Err("malformed approval_token".to_string());
        }
        let _lock = ApprovalsLock::acquire(&self.dir)?;
        let cards = self.list_unlocked()?;
        for mut card in cards {
            if card.approval_token.as_deref() == Some(token) && !card.token_consumed {
                card.token_consumed = true;
                self.save_card(&card)?;
                return Ok(());
            }
        }
        Ok(())
    }

    /// Atomically verifies and consumes a single-use `60 s` `apr_<hex>` token minted by
    /// `owo ui approve` for an `OwodCommand` card under exclusive `flock`.
    pub fn redeem_owod_token(
        &self,
        token: &str,
        command: &str,
        args_hash: &str,
        caller_audit_hash: &str,
    ) -> Result<(), String> {
        if !is_valid_approval_id(token) {
            return Err("malformed approval_token".to_string());
        }
        let _lock = ApprovalsLock::acquire(&self.dir)?;
        let cards = self.list_unlocked()?;
        let now = now_secs();
        for mut card in cards {
            if card.approval_token.as_deref() != Some(token) {
                continue;
            }
            if card.status != ApprovalStatus::Approved || card.token_consumed {
                return Err("approval_token expired or already consumed".to_string());
            }
            let expires_at = card.token_expires_at_secs.unwrap_or(0);
            if now >= expires_at {
                card.token_consumed = true;
                let _ = self.save_card(&card);
                return Err("approval_token expired".to_string());
            }
            let ApprovalKind::OwodCommand {
                command: ref card_cmd,
                args_hash: ref card_args_hash,
                caller_audit_hash: ref card_caller_hash,
                ..
            } = card.action
            else {
                return Err("approval_token does not belong to an owod command card".to_string());
            };
            if card_cmd != command
                || card_args_hash != args_hash
                || card_caller_hash != caller_audit_hash
            {
                return Err(
                    "approval_token binding mismatch (command, arguments, or caller)".to_string(),
                );
            }
            card.token_consumed = true;
            self.save_card(&card)?;
            return Ok(());
        }
        Err("unknown, expired, or already-consumed approval_token".to_string())
    }

    /// Loads one card by validated ID without writing to disk (safe to call unlocked).
    fn load_card_readonly(&self, id: &str) -> Result<ApprovalCard, String> {
        if !is_valid_approval_id(id) {
            return Err(format!("invalid approval id '{id}'"));
        }
        let path = self.card_path(id);
        let (raw, _fp) = read_secure_string(&path).map_err(|e| e.to_string())?;
        let mut card: ApprovalCard = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        if !is_valid_approval_id(&card.id) || card.id != id {
            return Err(format!(
                "approval card id mismatch for '{id}' (fail-closed)"
            ));
        }
        if card.status == ApprovalStatus::Pending && now_secs() > card.expires_at_secs {
            card.status = ApprovalStatus::Expired;
            card.result_message = Some("approval card expired (fail-closed)".into());
        }
        Ok(card)
    }

    /// Loads one card by validated ID, enforcing ID match and marking expired pending cards as `Expired`.
    pub fn get(&self, id: &str) -> Result<ApprovalCard, String> {
        let card = self.load_card_readonly(id)?;
        if card.status == ApprovalStatus::Expired
            && card.result_message.as_deref() == Some("approval card expired (fail-closed)")
        {
            let _ = self.save_card(&card);
        }
        Ok(card)
    }

    /// Lists all cards in `self.dir` sorted newest-first.
    pub fn list(&self) -> Result<Vec<ApprovalCard>, String> {
        self.list_unlocked()
    }

    fn list_unlocked(&self) -> Result<Vec<ApprovalCard>, String> {
        match fs::symlink_metadata(&self.dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.to_string()),
            Ok(_) => {}
        }
        owo_config::verify_dir_permissions(&self.dir).map_err(|e| e.to_string())?;
        let entries = fs::read_dir(&self.dir).map_err(|e| e.to_string())?;
        let mut cards = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if path.extension().and_then(|e| e.to_str()) != Some("json")
                || !is_valid_approval_id(stem)
            {
                continue;
            }
            if let Ok(card) = self.get(stem) {
                cards.push(card);
            }
        }
        cards.sort_by_key(|a| std::cmp::Reverse(a.created_at_secs));
        Ok(cards)
    }

    /// Applies or denies a `Pending` Micro-Approval Card under exclusive lock (human UI transport only).
    ///
    /// When Touch ID human-presence verification is enabled and `decision == ApprovalDecision::Approve`
    /// on a high-risk card, runs `LocalAuthentication` (`LAContext` `deviceOwnerAuthentication`)
    /// before taking the lock and applying the action. On cancel or failure, returns an error and
    /// leaves the card `Pending`.
    pub fn resolve(
        &self,
        id: &str,
        decision: ApprovalDecision,
        config_dir: &Path,
    ) -> Result<ApprovalCard, String> {
        let resolution = self.resolve_with_service_caller(
            id,
            decision,
            config_dir,
            |service, tool, _| {
                Err(format!(
                    "cannot forward approved service call '{service}/{tool}' without UI runtime context"
                ))
            },
        )?;
        Ok(resolution.card)
    }

    /// Applies or denies a `Pending` Micro-Approval Card, forwarding approved [`ApprovalKind::ServiceCall`]
    /// cards through `call_service` only after human confirmation and lock/Touch ID checks pass.
    pub fn resolve_with_service_caller<F>(
        &self,
        id: &str,
        decision: ApprovalDecision,
        config_dir: &Path,
        call_service: F,
    ) -> Result<ApprovalResolution, String>
    where
        F: FnOnce(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String>,
    {
        let mut verified_preview: Option<ApprovalCard> = None;
        if decision == ApprovalDecision::Approve && self.require_touch_id_for_high_risk {
            let preview = self.load_card_readonly(id)?;
            if preview.status != ApprovalStatus::Pending {
                return Err(format!(
                    "approval '{id}' is no longer pending (status: {:?})",
                    preview.status
                ));
            }
            let (_, _, _, _, _, action_danger, _) =
                validate_and_describe(preview.action.clone(), None)?;
            if preview.is_high_risk() || action_danger {
                let reason = format!("approve high-risk OwO action: {}", preview.title);
                self.presence_verifier
                    .verify_human_presence(&reason)
                    .map_err(|e| format!("{PRESENCE_CHECK_FAILED_PREFIX}{e}"))?;
                verified_preview = Some(preview);
            }
        }

        let _lock = ApprovalsLock::acquire(&self.dir)?;
        let mut card = self.get(id)?;
        if card.status != ApprovalStatus::Pending {
            return Err(format!(
                "approval '{id}' is no longer pending (status: {:?})",
                card.status
            ));
        }

        let mut service_result = None;
        match decision {
            ApprovalDecision::Deny => {
                card.status = ApprovalStatus::Denied;
                card.result_message = Some("denied by user (no changes applied)".into());
                self.save_card(&card)?;
            }
            ApprovalDecision::Approve => {
                // Re-validate action against allowlists and re-derive risk before applying.
                let (_, _, _, _, _, action_danger, normalized_action) =
                    validate_and_describe(card.action.clone(), None)?;
                if self.require_touch_id_for_high_risk && (card.is_high_risk() || action_danger) {
                    let Some(prev) = verified_preview else {
                        return Err(format!(
                            "{PRESENCE_CHECK_FAILED_PREFIX}card became high-risk before approval"
                        ));
                    };
                    if card.action != prev.action
                        || card.title != prev.title
                        || card.created_at_secs != prev.created_at_secs
                    {
                        return Err(format!(
                            "{PRESENCE_CHECK_FAILED_PREFIX}card changed during authentication"
                        ));
                    }
                }
                let outcome = match &normalized_action {
                    ApprovalKind::ServiceCall {
                        service,
                        tool,
                        arguments,
                        ..
                    } => {
                        let res = call_service(service, tool, arguments)?;
                        service_result = Some(res);
                        format!("forwarded service RPC {service}/{tool}")
                    }
                    ApprovalKind::OwodCommand { command, .. } => {
                        let token = format!("apr_{}", generate_csprng_hex(16));
                        card.approval_token = Some(token.clone());
                        card.token_expires_at_secs =
                            Some(now_secs().saturating_add(APPROVAL_TOKEN_TTL_SECS));
                        card.token_consumed = false;
                        format!(
                            "approved owod command '{command}'; single-use {APPROVAL_TOKEN_TTL_SECS}s token minted: {token}"
                        )
                    }
                    other => apply_approved_action(other, config_dir)?,
                };
                card.status = ApprovalStatus::Approved;
                card.result_message = Some(outcome);
                self.save_card(&card)?;
            }
        }
        Ok(ApprovalResolution {
            card,
            service_result,
        })
    }

    fn prune_old_cards(&self) {
        let Ok(cards) = self.list_unlocked() else {
            return;
        };
        let cutoff = now_secs().saturating_sub(RESOLVED_RETENTION_SECS);
        for card in cards {
            if card.status != ApprovalStatus::Pending && card.expires_at_secs < cutoff {
                let _ = fs::remove_file(self.card_path(&card.id));
            }
        }
    }

    fn card_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn save_card(&self, card: &ApprovalCard) -> Result<(), String> {
        if !is_valid_approval_id(&card.id) {
            return Err(format!(
                "refusing to save invalid approval id '{}'",
                card.id
            ));
        }
        ensure_secure_dir(&self.dir).map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec_pretty(card).map_err(|e| e.to_string())?;
        write_atomic_secure(&self.card_path(&card.id), &bytes).map_err(|e| e.to_string())?;
        Ok(())
    }
}

type CardDescriptor = (
    String,
    String,
    String,
    String,
    Vec<String>,
    bool,
    ApprovalKind,
);

fn validate_and_describe(
    kind: ApprovalKind,
    config_dir: Option<&Path>,
) -> Result<CardDescriptor, String> {
    match kind {
        ApprovalKind::InstallComponent {
            component,
            from_file,
            url,
            sha256,
            sha256sums,
            verify_codesign,
            slsa_bundle,
        } => {
            let trimmed = component.trim().to_ascii_lowercase();
            let allowed = allowed_components();
            if !allowed.iter().any(|c| c == &trimmed) {
                return Err(format!(
                    "unknown OwO component '{component}' (allowed: {})",
                    allowed.join(", ")
                ));
            }
            for opt_str in [
                from_file.as_deref(),
                url.as_deref(),
                sha256.as_deref(),
                sha256sums.as_deref(),
                slsa_bundle.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if opt_str.bytes().any(|b| b < 0x20 || b == 0x7f) || opt_str.contains("..") {
                    return Err(
                        "install parameters contain disallowed control characters or traversal"
                            .into(),
                    );
                }
            }
            let mut diff_lines = vec!["@@ modular install plan @@".to_string()];
            if let Some(ref f) = from_file {
                diff_lines.push(format!(
                    "+ owo install {trimmed} --from-file {}",
                    escape_diff_value(f)
                ));
            } else if let Some(ref u) = url {
                diff_lines.push(format!(
                    "+ owo install {trimmed} --url {}",
                    escape_diff_value(u)
                ));
            } else {
                diff_lines.push(format!("+ brew install OwO-Workshop/tap/{trimmed}"));
                diff_lines.push(format!(
                    "+ # or offline: owo-fetch --from-file {trimmed}.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign"
                ));
            }
            if let Some(ref s) = sha256 {
                diff_lines.push(format!("+ sha256 = \"{}\"", escape_diff_value(s)));
            }
            if let Some(ref s) = sha256sums {
                diff_lines.push(format!("+ sha256sums = \"{}\"", escape_diff_value(s)));
            }
            if verify_codesign {
                diff_lines.push("+ verify_codesign = true".into());
            }
            if let Some(ref s) = slsa_bundle {
                diff_lines.push(format!("+ slsa_bundle = \"{}\"", escape_diff_value(s)));
            }
            Ok((
                format!("Install {trimmed}"),
                "Zone B2/B3".into(),
                "Human confirmation required before invoking Zone B2 owo-fetch / Homebrew verification.".into(),
                format!("component={trimmed} · verify=SHA-256 + codesign + stapler"),
                diff_lines,
                false,
                ApprovalKind::InstallComponent {
                    component: trimmed,
                    from_file,
                    url,
                    sha256,
                    sha256sums,
                    verify_codesign,
                    slsa_bundle,
                },
            ))
        }
        ApprovalKind::ApplyUpdate {
            component,
            version,
            from_file,
            url,
            sha256,
            sha256sums,
            channel,
            all,
            force,
        } => {
            let trimmed = component.trim().to_ascii_lowercase();
            let allowed = allowed_components();
            if !(all && trimmed.is_empty()) && !allowed.iter().any(|c| c == &trimmed) {
                return Err(format!(
                    "unknown OwO component '{component}' (allowed: {})",
                    allowed.join(", ")
                ));
            }
            if let Some(ref ch) = channel
                && !matches!(ch.as_str(), "release" | "homebrew" | "dev")
            {
                return Err(format!(
                    "invalid update channel '{ch}' (allowed: release, homebrew, dev)"
                ));
            }
            for opt_str in [
                version.as_deref(),
                from_file.as_deref(),
                url.as_deref(),
                sha256.as_deref(),
                sha256sums.as_deref(),
                channel.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if opt_str.bytes().any(|b| b < 0x20 || b == 0x7f) || opt_str.contains("..") {
                    return Err(
                        "update parameters contain disallowed control characters or traversal"
                            .into(),
                    );
                }
            }
            let target_label = if all && trimmed.is_empty() {
                "all".to_string()
            } else {
                trimmed.clone()
            };
            let mut diff_lines = vec!["@@ verified update plan (Zone B2/B3) @@".to_string()];
            if let Some(ref f) = from_file {
                diff_lines.push(format!(
                    "+ owo update {target_label} --from-file {} --verify-codesign",
                    escape_diff_value(f)
                ));
            } else if let Some(ref u) = url {
                diff_lines.push(format!(
                    "+ owo update {target_label} --url {} --verify-codesign",
                    escape_diff_value(u)
                ));
            } else if all {
                diff_lines.push("+ owo update --all --check".into());
            } else {
                diff_lines.push(format!("+ owo update {target_label} --check"));
                diff_lines.push(format!(
                    "+ # or Homebrew: brew upgrade OwO-Workshop/tap/{target_label}"
                ));
            }
            if let Some(ref v) = version {
                diff_lines.push(format!("+ target_version = \"{}\"", escape_diff_value(v)));
            }
            if let Some(ref s) = sha256 {
                diff_lines.push(format!("+ sha256 = \"{}\"", escape_diff_value(s)));
            }
            if let Some(ref s) = sha256sums {
                diff_lines.push(format!("+ sha256sums = \"{}\"", escape_diff_value(s)));
            }
            if let Some(ref ch) = channel {
                diff_lines.push(format!("+ channel = \"{}\"", escape_diff_value(ch)));
            }
            if force {
                diff_lines.push("+ force = true".into());
            }
            Ok((
                format!("Update {target_label}"),
                "Zone B2/B3".into(),
                "Human confirmation required before applying a verified Zone B2/B3 update (zero background auto-apply)."
                    .into(),
                format!("component={target_label} · verify=SHA-256 + codesign + stapler"),
                diff_lines,
                false,
                ApprovalKind::ApplyUpdate {
                    component: trimmed,
                    version,
                    from_file,
                    url,
                    sha256,
                    sha256sums,
                    channel,
                    all,
                    force,
                },
            ))
        }
        ApprovalKind::UninstallComponent {
            component,
            purge_data,
        } => {
            let trimmed = component.trim().to_ascii_lowercase();
            let allowed = allowed_components();
            if trimmed != "all" && !allowed.iter().any(|c| c == &trimmed) {
                return Err(format!(
                    "unknown OwO component '{component}' (allowed: {}, all)",
                    allowed.join(", ")
                ));
            }
            let target_flag = if trimmed == "all" {
                "--all".to_string()
            } else {
                trimmed.clone()
            };
            let (title, badge, summary, scope, diff_lines) = if purge_data {
                (
                    format!("Tier-2 Crypto-Shred & Uninstall {trimmed}"),
                    "Tier-2 Purge".into(),
                    "High-risk Tier-2 uninstall (--purge-data): crypto-shreds macOS Keychain keys FIRST, removes runtime state & overlay config, and runs tccutil reset."
                        .into(),
                    format!("component={trimmed} · tier=2 (crypto-shred + purge) · high_risk=true"),
                    vec![
                        "@@ Tier-2 clean removal (--purge-data) @@".into(),
                        format!("- security delete-generic-password (Keychain keys FIRST for {trimmed})"),
                        format!("- owo uninstall {target_flag} --purge-data --yes"),
                        "- tccutil reset All <bundle-id>".into(),
                    ],
                )
            } else {
                (
                    format!("Uninstall {trimmed} (Tier-1)"),
                    "Tier-1 Remove".into(),
                    "Tier-1 uninstall removes app/binary, LaunchAgent plist, and runtime sockets while preserving ~/.config/owo/ and encrypted .owoe vaults."
                        .into(),
                    format!("component={trimmed} · tier=1 (preserves config & vaults)"),
                    vec![
                        "@@ Tier-1 clean removal @@".into(),
                        format!("- owo uninstall {target_flag} --yes"),
                        "+ preserves ~/.config/owo/ and encrypted .owoe vaults".into(),
                    ],
                )
            };
            Ok((
                title,
                badge,
                summary,
                scope,
                diff_lines,
                purge_data,
                ApprovalKind::UninstallComponent {
                    component: trimmed,
                    purge_data,
                },
            ))
        }
        ApprovalKind::UpdateMcpPolicy { service, mode } => {
            let svc = service.trim().to_ascii_lowercase();
            let tier = mode.trim().to_ascii_lowercase();
            let allowed = allowed_policy_services();
            if !is_valid_service_name(&svc) || !allowed.iter().any(|s| s == &svc) {
                return Err(format!(
                    "unknown MCP policy service '{service}' (allowed: {})",
                    allowed.join(", ")
                ));
            }
            let normalized_mode = normalize_policy_mode(&tier).ok_or_else(|| {
                format!(
                    "invalid MCP policy tier '{mode}' (allowed: {})",
                    ALLOWED_POLICY_MODES.join(", ")
                )
            })?;
            let tier = normalized_mode.to_string();
            let danger = tier == "allow" || svc == "speak";
            Ok((
                format!("Update MCP policy for {svc}"),
                "mcp-policy.toml".into(),
                "Human confirmation required before mutating ~/.config/owo/mcp-policy.toml (0600)."
                    .into(),
                format!("~/.config/owo/mcp-policy.toml · [services.{svc}].mode = \"{tier}\""),
                vec![
                    "@@ ~/.config/owo/mcp-policy.toml @@".into(),
                    format!("+ [services.{svc}]"),
                    format!("+ mode = \"{tier}\""),
                ],
                danger,
                ApprovalKind::UpdateMcpPolicy {
                    service: svc,
                    mode: tier,
                },
            ))
        }
        ApprovalKind::ConfigSet { file, key, value } => {
            let Some(cfg_file) = ConfigFile::from_name(file.trim()) else {
                return Err(format!("unknown config file '{file}'"));
            };
            if cfg_file.is_mcp_policy() {
                return Err("use update_mcp_policy for mcp-policy.toml edits".into());
            }
            if is_mux_apps_key(&cfg_file, &key) {
                return Err("use set_mux_app/remove_mux_app for [mux.*] edits".into());
            }
            let normalized_val = if cfg_file.is_owo() && key.trim() == "theme.preset" {
                normalize_theme_preset(&value)
                    .ok_or_else(|| format!("unknown theme preset '{value}'"))?
                    .to_string()
            } else {
                value.trim().to_string()
            };
            let key_clean = key.trim().to_string();
            if let Some(reason) = owo_config::detect_secret_in_str(&key_clean)
                .or_else(|| owo_config::detect_secret_in_str(&normalized_val))
            {
                return Err(format!("RULE-036 secret rejected in ConfigSet: {reason}"));
            }
            let fname = cfg_file.filename();
            Ok((
                format!("Update {fname} ({key_clean})"),
                fname.clone(),
                "Human confirmation required before committing declarative config change.".into(),
                format!("~/.config/owo/{fname} · {key_clean}"),
                vec![
                    format!("@@ ~/.config/owo/{fname} @@"),
                    format!(
                        "+ {} = \"{}\"",
                        escape_diff_value(&key_clean),
                        escape_diff_value(&normalized_val)
                    ),
                ],
                false,
                ApprovalKind::ConfigSet {
                    file: cfg_file.short_name().into(),
                    key: key_clean,
                    value: normalized_val,
                },
            ))
        }
        ApprovalKind::SetMuxApp { id, preset } => {
            validate_mux_app_preset(&id, &preset).map_err(|e| e.to_string())?;
            let argv = preset_argv(&preset);
            let existing = lookup_existing_mux_app(config_dir, &id);

            let mut diff_lines = vec!["@@ ~/.config/owo/mux.toml @@".to_string()];
            if let Some(ref old) = existing {
                push_mux_app_diff_lines(&mut diff_lines, '-', &id, old);
            }
            push_mux_app_diff_lines(&mut diff_lines, '+', &id, &preset);

            let (summary, scope) = if let Some(ref old) = existing {
                let old_argv = escape_diff_value(&format!("{:?}", preset_argv(old)));
                let new_argv = escape_diff_value(&format!("{argv:?}"));
                (
                    "Human confirmation required before replacing an executable [mux.apps.*] launcher in ~/.config/owo/mux.toml (0600).".into(),
                    format!(
                        "~/.config/owo/mux.toml · [mux.apps.{id}] · replaces={old_argv} -> argv={new_argv}"
                    ),
                )
            } else {
                let new_argv = escape_diff_value(&format!("{argv:?}"));
                (
                    "Human confirmation required before registering an executable [mux.apps.*] launcher in ~/.config/owo/mux.toml (0600).".into(),
                    format!("~/.config/owo/mux.toml · [mux.apps.{id}] · argv={new_argv}"),
                )
            };

            Ok((
                format!("Set Mux App '{id}'"),
                "mux.toml".into(),
                summary,
                scope,
                diff_lines,
                true,
                ApprovalKind::SetMuxApp { id, preset },
            ))
        }
        ApprovalKind::RemoveMuxApp { id } => {
            validate_mux_app_id(&id).map_err(|e| e.to_string())?;
            let existing = lookup_existing_mux_app(config_dir, &id);
            let mut diff_lines = vec!["@@ ~/.config/owo/mux.toml @@".to_string()];
            let scope = if let Some(ref old) = existing {
                push_mux_app_diff_lines(&mut diff_lines, '-', &id, old);
                let old_argv = escape_diff_value(&format!("{:?}", preset_argv(old)));
                format!("~/.config/owo/mux.toml · remove [mux.apps.{id}] · argv={old_argv}")
            } else {
                diff_lines.push(format!("- [mux.apps.{id}]"));
                format!("~/.config/owo/mux.toml · remove [mux.apps.{id}]")
            };
            Ok((
                format!("Remove Mux App '{id}'"),
                "mux.toml".into(),
                "Human confirmation required before removing a [mux.apps.*] launcher from ~/.config/owo/mux.toml (0600).".into(),
                scope,
                diff_lines,
                true,
                ApprovalKind::RemoveMuxApp { id },
            ))
        }
        ApprovalKind::DaemonAction { action } => {
            let trimmed = action.trim().to_ascii_lowercase();
            if !matches!(
                trimmed.as_str(),
                "install" | "uninstall" | "restart" | "drain"
            ) {
                return Err(format!(
                    "invalid daemon action '{action}' (expected: install, uninstall, restart, drain)"
                ));
            }
            Ok((
                format!("Daemon {trimmed}"),
                "launchd".into(),
                format!("Runs `owo daemon {trimmed}` on the local owod LaunchAgent."),
                format!("launchd · dev.constdecimalserrno.owod · {trimmed}"),
                vec![
                    "@@ owod LaunchAgent @@".into(),
                    format!("+ owo daemon {trimmed}"),
                ],
                trimmed == "uninstall",
                ApprovalKind::DaemonAction { action: trimmed },
            ))
        }
        ApprovalKind::DeleteWorkspace { slug } => {
            let clean = crate::ui_api::validate_workspace_slug(slug.trim())?.to_string();
            Ok((
                format!("Delete workspace '{clean}'"),
                "workspaces".into(),
                format!("Deletes ~/.config/owo/workspaces/{clean}.toml."),
                format!("~/.config/owo/workspaces/{clean}.toml"),
                vec![
                    "@@ ~/.config/owo/workspaces @@".into(),
                    format!("- {clean}.toml"),
                ],
                false,
                ApprovalKind::DeleteWorkspace { slug: clean },
            ))
        }
        ApprovalKind::ServiceCall {
            service,
            tool,
            args_summary: _,
            arguments,
        } => {
            let svc = service.trim().to_string();
            let tool_clean = tool.trim().to_string();
            if !is_valid_service_name(&svc)
                || matches!(svc.as_str(), "control" | "config" | "harness")
            {
                return Err(format!("invalid or built-in OwO service '{service}'"));
            }
            if !is_valid_tool_name(&tool_clean) {
                return Err(format!("invalid OwO service tool '{tool}'"));
            }
            if !arguments.is_object() {
                return Err("service call arguments must be a JSON object".into());
            }
            // Always derive args_summary from the actual arguments to prevent UI-redressing.
            let summary_clean = summarize_service_args(&arguments);
            let escaped_summary = escape_diff_value(&summary_clean);
            let is_high_risk_hw =
                svc == "hardware" && is_privileged_hardware_action(&tool_clean, false);
            let (title, summary, scope, diff_lines) = if is_high_risk_hw {
                (
                    format!("High-Risk Hardware Action: {tool_clean}"),
                    "High-risk destructive/privileged hardware action (Touch ID / human confirmation required; never silently auto-applied)."
                        .into(),
                    format!("service={svc} · tool={tool_clean} · high_risk=true"),
                    vec![
                        format!("@@ /api/svc/{svc}/{tool_clean} @@"),
                        "+ risk = \"HIGH_RISK (Pillar 5 prompt-user)\"".into(),
                        format!("+ service = \"{svc}\""),
                        format!("+ tool = \"{tool_clean}\""),
                        format!("+ args = {escaped_summary}"),
                    ],
                )
            } else {
                (
                    format!("Call {svc}.{tool_clean}"),
                    format!(
                        "Human confirmation required before forwarding Service RPC '{tool_clean}' to OwO service '{svc}'."
                    ),
                    format!("service={svc} · tool={tool_clean}"),
                    vec![
                        format!("@@ /api/svc/{svc}/{tool_clean} @@"),
                        format!("+ service = \"{svc}\""),
                        format!("+ tool = \"{tool_clean}\""),
                        format!("+ args = {escaped_summary}"),
                    ],
                )
            };
            Ok((
                title,
                format!("svc:{svc}"),
                summary,
                scope,
                diff_lines,
                true,
                ApprovalKind::ServiceCall {
                    service: svc,
                    tool: tool_clean,
                    args_summary: summary_clean,
                    arguments,
                },
            ))
        }
        ApprovalKind::OwodCommand {
            command,
            args_hash,
            caller_audit_hash,
            args_summary,
            high_risk,
        } => {
            let cmd_clean = command.trim().to_string();
            if cmd_clean.is_empty()
                || cmd_clean.len() > 128
                || !cmd_clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(format!("invalid owod command '{command}'"));
            }
            if args_hash.len() != 64 || !args_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid args_hash (expected 64-char BLAKE3 hex)".into());
            }
            if caller_audit_hash.len() != 64
                || !caller_audit_hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("invalid caller_audit_hash (expected 64-char BLAKE3 hex)".into());
            }
            let summary_clean = truncate_utf8(args_summary.trim(), MAX_ARGS_SUMMARY_BYTES);
            let escaped_summary = escape_diff_value(&summary_clean);
            let title = if high_risk {
                format!("High-Risk owod Command: {cmd_clean}")
            } else {
                format!("Approve owod Command: {cmd_clean}")
            };
            let summary = if high_risk {
                "High-risk command staged by owod (Pillar 5 human confirmation required; mints a single-use 60 s approval token)."
                    .into()
            } else {
                "Command staged by owod awaiting human confirmation (mints a single-use 60 s approval token)."
                    .into()
            };
            let scope = format!(
                "owod · command={cmd_clean} · args_hash={}.. · high_risk={high_risk}",
                &args_hash[..12]
            );
            let diff_lines = vec![
                format!("@@ owod command.invoke {cmd_clean} @@"),
                format!("+ command = \"{cmd_clean}\""),
                format!("+ args = {escaped_summary}"),
                format!("+ args_hash = \"{args_hash}\""),
                format!("+ token_ttl = \"{APPROVAL_TOKEN_TTL_SECS}s (single-use)\""),
            ];
            Ok((
                title,
                "owod".into(),
                summary,
                scope,
                diff_lines,
                high_risk,
                ApprovalKind::OwodCommand {
                    command: cmd_clean,
                    args_hash,
                    caller_audit_hash,
                    args_summary: summary_clean,
                    high_risk,
                },
            ))
        }
    }
}

/// Validates and directly executes a control action without staging a Micro-Approval Card.
/// Used when `mcp-policy.toml` resolves the action to `PolicyTier::Allow`.
pub fn execute_direct_action(action: ApprovalKind, config_dir: &Path) -> Result<String, String> {
    let (_, _, _, _, _, _, normalized) = validate_and_describe(action, None)?;
    apply_approved_action(&normalized, config_dir)
}

fn apply_approved_action(action: &ApprovalKind, config_dir: &Path) -> Result<String, String> {
    match action {
        ApprovalKind::InstallComponent { component, .. } => {
            if !is_allowed_component(component) {
                return Err(format!("component '{component}' not in allowlist"));
            }
            Ok(format!(
                "approved install plan for {component}; run `brew install OwO-Workshop/tap/{component}` or `owo-fetch --from-file {component}.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign` (Zone B1 never initiates network downloads)"
            ))
        }
        ApprovalKind::ApplyUpdate {
            component,
            from_file,
            url,
            all,
            ..
        } => {
            if !(*all && component.is_empty()) && !is_allowed_component(component) {
                return Err(format!("component '{component}' not in allowlist"));
            }
            let target = if *all && component.is_empty() {
                "--all"
            } else {
                component.as_str()
            };
            let cmd = if let Some(f) = from_file {
                format!(
                    "owo update {target} --from-file {f} --sha256sums SHA256SUMS.txt --verify-codesign"
                )
            } else if let Some(u) = url {
                format!(
                    "owo update {target} --url {u} --sha256sums SHA256SUMS.txt --verify-codesign"
                )
            } else {
                format!("owo update {target} --check")
            };
            Ok(format!(
                "approved update plan for {target}; run `{cmd}` (Zone B1 never initiates background network downloads)"
            ))
        }
        ApprovalKind::UninstallComponent {
            component,
            purge_data,
        } => {
            if component != "all" && !is_allowed_component(component) {
                return Err(format!("component '{component}' not in allowlist"));
            }
            let target = if component == "all" {
                "--all"
            } else {
                component.as_str()
            };
            let tier_flag = if *purge_data { " --purge-data" } else { "" };
            Ok(format!(
                "approved Tier-{} uninstall plan for {component}; run `owo uninstall {target}{tier_flag} --yes`",
                if *purge_data { 2 } else { 1 }
            ))
        }
        ApprovalKind::UpdateMcpPolicy { service, mode } => {
            let normalized_mode = normalize_policy_mode(mode)
                .ok_or_else(|| "policy update target failed allowlist re-validation".to_string())?;
            if !is_allowed_policy_service(service) {
                return Err("policy update target failed allowlist re-validation".into());
            }
            let key = format!("services.{service}.mode");
            set_config_key(config_dir, &ConfigFile::mcp_policy(), &key, normalized_mode)
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "updated ~/.config/owo/mcp-policy.toml: {key} = {normalized_mode}"
            ))
        }
        ApprovalKind::ConfigSet { file, key, value } => {
            crate::discovery::ensure_manifest_schemas_registered(config_dir);
            let cfg_file = ConfigFile::from_name(file)
                .ok_or_else(|| format!("unknown config file '{file}'"))?;
            if cfg_file.is_mcp_policy() {
                return Err("mcp-policy.toml cannot be updated via ConfigSet".into());
            }
            if is_mux_apps_key(&cfg_file, key) {
                return Err("[mux.*] cannot be updated via ConfigSet".into());
            }
            set_config_key(config_dir, &cfg_file, key, value).map_err(|e| e.to_string())?;
            Ok(format!("updated {}: {key} = {value}", cfg_file.filename()))
        }
        ApprovalKind::SetMuxApp { id, preset } => {
            validate_mux_app_preset(id, preset).map_err(|e| e.to_string())?;
            upsert_mux_app(config_dir, id, preset).map_err(|e| e.to_string())?;
            Ok(format!(
                "updated ~/.config/owo/mux.toml: [mux.apps.{id}] ({})",
                preset.command
            ))
        }
        ApprovalKind::RemoveMuxApp { id } => {
            validate_mux_app_id(id).map_err(|e| e.to_string())?;
            remove_mux_app(config_dir, id).map_err(|e| e.to_string())?;
            Ok(format!(
                "removed [mux.apps.{id}] from ~/.config/owo/mux.toml"
            ))
        }
        ApprovalKind::DaemonAction { action } => {
            crate::daemon::run_daemon_command(std::slice::from_ref(action))
        }
        ApprovalKind::DeleteWorkspace { slug } => {
            crate::ui_api::delete_workspace_file(config_dir, slug).map_err(|(_, m)| m)?;
            Ok(format!("deleted workspace preset '{slug}'"))
        }
        ApprovalKind::ServiceCall { service, tool, .. } => Err(format!(
            "service call '{service}/{tool}' must be resolved via resolve_with_service_caller"
        )),
        ApprovalKind::OwodCommand { command, .. } => Err(format!(
            "owod command '{command}' must be resolved via resolve_with_service_caller"
        )),
    }
}

fn escape_diff_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:04X}}}", ch as u32);
            }
            other => out.push(other),
        }
    }
    out
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `[mux.*]` launchers must only change through the danger-gated `SetMuxApp`/`RemoveMuxApp` cards.
fn is_mux_apps_key(file: &ConfigFile, key: &str) -> bool {
    let key = key.trim();
    file.is_component("mux") && (key == "mux" || key.starts_with("mux."))
}

fn preset_argv(preset: &MuxAppPreset) -> Vec<String> {
    let mut argv = Vec::with_capacity(1 + preset.args.len());
    argv.push(preset.command.clone());
    argv.extend(preset.args.iter().cloned());
    argv
}

fn lookup_existing_mux_app(config_dir: Option<&Path>, id: &str) -> Option<MuxAppPreset> {
    let dir = config_dir?;
    let lkg = LkgConfigStore::new(dir, None);
    let eff = lkg.current().ok()?;
    eff.mux()?.apps().get(id).cloned()
}

fn push_mux_app_diff_lines(
    diff_lines: &mut Vec<String>,
    prefix: char,
    id: &str,
    preset: &MuxAppPreset,
) {
    diff_lines.push(format!("{prefix} [mux.apps.{id}]"));
    diff_lines.push(format!(
        "{prefix} title = {}",
        escape_diff_value(&format!("{:?}", preset.title))
    ));
    diff_lines.push(format!(
        "{prefix} command = {}",
        escape_diff_value(&format!("{:?}", preset.command))
    ));
    diff_lines.push(format!(
        "{prefix} args = {}",
        escape_diff_value(&format!("{:?}", preset.args))
    ));
    if let Some(ref bundle_id) = preset.bundle_id {
        diff_lines.push(format!(
            "{prefix} bundle_id = {}",
            escape_diff_value(&format!("{bundle_id:?}"))
        ));
    }
    if let Some(ref app_name) = preset.app_name {
        diff_lines.push(format!(
            "{prefix} app_name = {}",
            escape_diff_value(&format!("{app_name:?}"))
        ));
    }
    if let Some(ref folder) = preset.folder {
        diff_lines.push(format!(
            "{prefix} folder = {}",
            escape_diff_value(&format!("{folder:?}"))
        ));
    }
    diff_lines.push(format!("{prefix} dock = {}", preset.dock));
}
