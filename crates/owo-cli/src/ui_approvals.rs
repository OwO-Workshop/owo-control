//! Concept C Micro-Approval Card store for Pillar 5 trust-boundary actions.
//!
//! Stores pending and resolved approval cards as `0600` non-symlink JSON files inside
//! `~/Library/Application Support/owo/approvals/` (`0700`) so `owo mcp` and `owo ui approve`
//! share one fail-closed queue without ever allowing silent MCP privilege escalation.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use owo_config::{
    ConfigFile, ensure_secure_dir, read_secure_string, set_config_key, write_atomic_secure,
};
use serde::{Deserialize, Serialize};

use crate::ui_assets::normalize_theme_preset;

/// Default lifetime (10 minutes) for a staged Micro-Approval Card.
pub const APPROVAL_TTL_SECS: u64 = 600;

/// Strict allowlist of modular OwO components installable via Micro-Approval Cards.
pub const ALLOWED_COMPONENTS: [&str; 6] = [
    "owo-mux",
    "owo-speak",
    "owo-hardware",
    "owo-harness",
    "owo-control",
    "owo-mcp",
];

/// Strict allowlist of MCP policy service keys.
pub const ALLOWED_POLICY_SERVICES: [&str; 6] =
    ["control", "mux", "speak", "hardware", "config", "harness"];

/// Strict allowlist of MCP policy tiers.
pub const ALLOWED_POLICY_MODES: [&str; 4] = ["off", "read-only", "prompt-user", "allow"];

/// Privileged action staged for human Micro-Approval Card confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalKind {
    InstallComponent {
        component: String,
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
    pub action: ApprovalKind,
    pub created_at_secs: u64,
    pub expires_at_secs: u64,
    pub result_message: Option<String>,
}

/// Generates `N` bytes of cryptographically secure random hex (2*N lowercase hex chars) via macOS `arc4random_buf`.
#[must_use]
pub fn generate_csprng_hex(byte_len: usize) -> String {
    let mut raw = vec![0u8; byte_len];
    // SAFETY: `raw.as_mut_ptr()` points to `raw.len()` valid writable bytes; `arc4random_buf` is infallible on macOS.
    unsafe {
        libc::arc4random_buf(raw.as_mut_ptr().cast(), raw.len());
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(byte_len * 2);
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Validates an approval ID (`apr_<16..32 hex>`).
#[must_use]
pub fn is_valid_approval_id(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("apr_") else {
        return false;
    };
    (16..=32).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Fail-closed `0700`/`0600` store for Concept C Micro-Approval Cards.
#[derive(Debug, Clone)]
pub struct ApprovalStore {
    dir: PathBuf,
}

impl ApprovalStore {
    /// Creates a store rooted at `dir` (typically `~/Library/Application Support/owo/approvals`).
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Stages a validated privileged action as a `Pending` `0600` Micro-Approval Card.
    pub fn stage(&self, kind: ApprovalKind) -> Result<ApprovalCard, String> {
        let (title, badge, summary, scope, diff_lines, danger, normalized_kind) =
            validate_and_describe(kind)?;

        ensure_secure_dir(&self.dir).map_err(|e| e.to_string())?;
        let now = now_secs();
        let id = format!("apr_{}", generate_csprng_hex(8));
        let card = ApprovalCard {
            id: id.clone(),
            status: ApprovalStatus::Pending,
            title,
            badge,
            summary,
            scope,
            diff_lines,
            danger,
            action: normalized_kind,
            created_at_secs: now,
            expires_at_secs: now.saturating_add(APPROVAL_TTL_SECS),
            result_message: None,
        };
        self.save_card(&card)?;
        Ok(card)
    }

    /// Loads one card by validated ID, automatically marking expired pending cards as `Expired`.
    pub fn get(&self, id: &str) -> Result<ApprovalCard, String> {
        if !is_valid_approval_id(id) {
            return Err(format!("invalid approval id '{id}'"));
        }
        let path = self.card_path(id);
        let (raw, _fp) = read_secure_string(&path).map_err(|e| e.to_string())?;
        let mut card: ApprovalCard = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        if card.status == ApprovalStatus::Pending && now_secs() > card.expires_at_secs {
            card.status = ApprovalStatus::Expired;
            card.result_message = Some("approval card expired (fail-closed)".into());
            let _ = self.save_card(&card);
        }
        Ok(card)
    }

    /// Lists all cards in `self.dir` sorted newest-first.
    pub fn list(&self) -> Result<Vec<ApprovalCard>, String> {
        if !self.dir.exists() {
            return Ok(Vec::new());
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

    /// Applies or denies a `Pending` Micro-Approval Card (human UI transport only).
    pub fn resolve(
        &self,
        id: &str,
        decision: ApprovalDecision,
        config_dir: &Path,
    ) -> Result<ApprovalCard, String> {
        let mut card = self.get(id)?;
        if card.status != ApprovalStatus::Pending {
            return Err(format!(
                "approval '{id}' is no longer pending (status: {:?})",
                card.status
            ));
        }

        match decision {
            ApprovalDecision::Deny => {
                card.status = ApprovalStatus::Denied;
                card.result_message = Some("denied by user (no changes applied)".into());
            }
            ApprovalDecision::Approve => {
                let outcome = apply_approved_action(&card.action, config_dir)?;
                card.status = ApprovalStatus::Approved;
                card.result_message = Some(outcome);
            }
        }
        self.save_card(&card)?;
        Ok(card)
    }

    fn card_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn save_card(&self, card: &ApprovalCard) -> Result<(), String> {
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

fn validate_and_describe(kind: ApprovalKind) -> Result<CardDescriptor, String> {
    match kind {
        ApprovalKind::InstallComponent { component } => {
            let trimmed = component.trim().to_ascii_lowercase();
            if !ALLOWED_COMPONENTS.contains(&trimmed.as_str()) {
                return Err(format!(
                    "unknown OwO component '{component}' (allowed: {})",
                    ALLOWED_COMPONENTS.join(", ")
                ));
            }
            Ok((
                format!("Install {trimmed}"),
                "Zone B2/B3".into(),
                "Human confirmation required before invoking Zone B2 owo-fetch / Homebrew verification.".into(),
                format!("component={trimmed} · verify=SHA-256 + codesign + stapler"),
                vec![
                    "@@ modular install plan @@".into(),
                    format!("+ brew install OwO-Workshop/tap/{trimmed}"),
                    format!("+ # or offline: owo-fetch --from-file {trimmed}.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign"),
                ],
                false,
                ApprovalKind::InstallComponent { component: trimmed },
            ))
        }
        ApprovalKind::UpdateMcpPolicy { service, mode } => {
            let svc = service.trim().to_ascii_lowercase();
            let tier = mode.trim().to_ascii_lowercase();
            if !ALLOWED_POLICY_SERVICES.contains(&svc.as_str()) {
                return Err(format!(
                    "unknown MCP policy service '{service}' (allowed: {})",
                    ALLOWED_POLICY_SERVICES.join(", ")
                ));
            }
            if !ALLOWED_POLICY_MODES.contains(&tier.as_str()) {
                return Err(format!(
                    "invalid MCP policy tier '{mode}' (allowed: {})",
                    ALLOWED_POLICY_MODES.join(", ")
                ));
            }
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
            if cfg_file == ConfigFile::McpPolicy {
                return Err("use update_mcp_policy for mcp-policy.toml edits".into());
            }
            let normalized_val = if cfg_file == ConfigFile::Owo && key.trim() == "theme.preset" {
                normalize_theme_preset(&value)
                    .ok_or_else(|| format!("unknown theme preset '{value}'"))?
                    .to_string()
            } else {
                value.trim().to_string()
            };
            let key_clean = key.trim().to_string();
            Ok((
                format!("Update {} ({key_clean})", cfg_file.filename()),
                cfg_file.filename().into(),
                "Human confirmation required before committing declarative config change.".into(),
                format!("~/.config/owo/{} · {key_clean}", cfg_file.filename()),
                vec![
                    format!("@@ ~/.config/owo/{} @@", cfg_file.filename()),
                    format!("+ {key_clean} = \"{normalized_val}\""),
                ],
                false,
                ApprovalKind::ConfigSet {
                    file: cfg_file.short_name().into(),
                    key: key_clean,
                    value: normalized_val,
                },
            ))
        }
    }
}

fn apply_approved_action(action: &ApprovalKind, config_dir: &Path) -> Result<String, String> {
    match action {
        ApprovalKind::InstallComponent { component } => Ok(format!(
            "approved install plan for {component}; run `brew install OwO-Workshop/tap/{component}` or `owo-fetch --from-file {component}.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign` (Zone B1 never initiates network downloads)"
        )),
        ApprovalKind::UpdateMcpPolicy { service, mode } => {
            let key = format!("services.{service}.mode");
            set_config_key(config_dir, ConfigFile::McpPolicy, &key, mode)
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "updated ~/.config/owo/mcp-policy.toml: {key} = {mode}"
            ))
        }
        ApprovalKind::ConfigSet { file, key, value } => {
            let cfg_file = ConfigFile::from_name(file)
                .ok_or_else(|| format!("unknown config file '{file}'"))?;
            if cfg_file == ConfigFile::McpPolicy {
                return Err("mcp-policy.toml cannot be updated via ConfigSet".into());
            }
            set_config_key(config_dir, cfg_file, key, value).map_err(|e| e.to_string())?;
            Ok(format!("updated {}: {key} = {value}", cfg_file.filename()))
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
