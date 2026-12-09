use std::path::{Path, PathBuf};
use thiserror::Error;

/// Typed error for all `owo-ipc` transport, peer verification, framing, and RPC operations.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Socket path violated length (103-byte macOS `sun_path`), traversal, or character rules.
    #[error("invalid socket path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    /// Symlink refused on socket or parent directory.
    #[error("refusing symlink at socket path: {}", .0.display())]
    SymlinkRefused(PathBuf),

    /// Directory or socket permissions violated `0700`/`0600` or ownership invariants.
    #[error("insecure permissions on {} (mode {mode:#05o}, uid {uid}, expected uid {expected_uid}): {reason}", path.display())]
    InsecurePermissions {
        path: PathBuf,
        mode: u32,
        uid: u32,
        expected_uid: u32,
        reason: String,
    },

    /// Peer UID did not match `geteuid()`.
    #[error("peer UID {peer_uid} does not match expected effective UID {expected_uid}")]
    PeerUidMismatch { peer_uid: u32, expected_uid: u32 },

    /// Peer verification syscall (`getpeereid` / `getsockopt`) failed.
    #[error("peer verification failed: {0}")]
    PeerVerification(String),

    /// NDJSON frame exceeded the 1 MiB hard ceiling.
    #[error("IPC frame exceeded maximum size of {max_bytes} bytes")]
    FrameTooLarge { max_bytes: usize },

    /// JSON serialization or deserialization failed.
    #[error("IPC JSON codec error: {0}")]
    Json(#[from] serde_json::Error),

    /// Remote Service RPC returned a structured error.
    #[error("RPC error ({code}): {message}")]
    Rpc { code: i32, message: String },

    /// Unexpected or mismatched RPC protocol response.
    #[error("RPC protocol error: {0}")]
    Protocol(String),

    /// Underlying I/O error.
    #[error("IPC I/O error on {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Stream-level I/O error without a specific path.
    #[error("IPC stream I/O error: {0}")]
    StreamIo(#[from] std::io::Error),

    /// Internal mutex poisoned.
    #[error("internal IPC lock poisoned")]
    LockPoisoned,
}

impl IpcError {
    pub(crate) fn from_ctl_with_path(err: owo_ctl::CtlError, fallback_path: &Path) -> Self {
        match err {
            owo_ctl::CtlError::Io { source, .. } => Self::Io {
                path: fallback_path.to_path_buf(),
                source,
            },
            other => Self::from(other),
        }
    }
}

impl From<owo_ctl::CtlError> for IpcError {
    fn from(err: owo_ctl::CtlError) -> Self {
        match err {
            owo_ctl::CtlError::InvalidPath { path, reason } => Self::InvalidPath { path, reason },
            owo_ctl::CtlError::SymlinkRefused(path) => Self::SymlinkRefused(path),
            owo_ctl::CtlError::InsecurePermissions {
                path,
                mode,
                uid,
                expected_uid,
                reason,
            } => Self::InsecurePermissions {
                path,
                mode,
                uid,
                expected_uid,
                reason,
            },
            owo_ctl::CtlError::PeerUidMismatch {
                peer_uid,
                expected_uid,
            } => Self::PeerUidMismatch {
                peer_uid,
                expected_uid,
            },
            owo_ctl::CtlError::PeerAuth(msg) | owo_ctl::CtlError::PtyAncestryDenied(msg) => {
                Self::PeerVerification(msg)
            }
            owo_ctl::CtlError::Io { context, source } => Self::Io {
                path: PathBuf::from(context),
                source,
            },
            owo_ctl::CtlError::LockPoisoned => Self::LockPoisoned,
            other => Self::Protocol(other.to_string()),
        }
    }
}
