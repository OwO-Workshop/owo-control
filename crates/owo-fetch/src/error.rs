use std::path::PathBuf;
use thiserror::Error;

/// Typed errors returned by `owo-fetch` (Zone B2 fetcher & Zone B3 offline verifier).
#[derive(Debug, Error)]
pub enum FetchError {
    #[error("invalid or disallowed URL '{url}': {reason}")]
    DisallowedUrl { url: String, reason: String },

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("refusing symlink at '{0}'")]
    SymlinkRefused(PathBuf),

    #[error("insecure permissions on '{path}' (mode {mode:04o}): {reason}")]
    InsecurePermissions {
        path: PathBuf,
        mode: u32,
        reason: String,
    },

    #[error("missing pinned SHA-256 digest: supply --sha256 or --sha256sums")]
    MissingDigest,

    #[error("invalid SHA-256 digest '{0}': expected 64 hex characters")]
    InvalidDigest(String),

    #[error("SHA-256 mismatch for '{path}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("filename '{0}' not found in SHA256SUMS file")]
    ChecksumEntryMissing(String),

    #[error("unsafe archive entry in '{archive}': {reason}")]
    UnsafeArchive { archive: String, reason: String },

    #[error("artifact '{path}' exceeds maximum allowed size ({max_bytes} bytes)")]
    ArtifactTooLarge { path: String, max_bytes: u64 },

    #[error("verification command '{tool}' failed: {message}")]
    VerificationFailed { tool: String, message: String },

    #[error("Developer ID Team ID mismatch: expected '{expected}', got '{actual}'")]
    TeamIdMismatch { expected: String, actual: String },

    #[error("SLSA .sigstore.json verification failed: {0}")]
    SlsaVerificationFailed(String),

    #[error("forbidden entitlement '{entitlement}' under {policy} policy")]
    ForbiddenEntitlement { entitlement: String, policy: String },

    #[error("download failed: {0}")]
    DownloadFailed(String),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
