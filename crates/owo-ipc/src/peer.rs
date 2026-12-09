use std::os::fd::RawFd;

pub use owo_ctl::{INVALID_AUDIT_TOKEN, validate_audit_token_fields};

use crate::error::IpcError;

/// Verified peer credentials extracted from a connected macOS `AF_UNIX` stream socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
    /// macOS `audit_token_t` (`[u32; 8]`, 32 bytes) from `LOCAL_PEERTOKEN`.
    pub audit_token: Option<[u32; 8]>,
}

impl From<owo_ctl::VerifiedPeer> for PeerCredentials {
    fn from(peer: owo_ctl::VerifiedPeer) -> Self {
        Self {
            uid: peer.euid,
            gid: peer.egid,
            pid: (peer.pid > 0).then_some(peer.pid),
            audit_token: Some(peer.audit_token),
        }
    }
}

/// Verifies peer credentials on a connected macOS `AF_UNIX` socket by delegating to
/// `owo_ctl::verify_peer` (`getpeereid`, `LOCAL_PEERPID`, and fail-closed `LOCAL_PEERTOKEN`
/// validation rejecting all-zero and `INVALID_AUDIT_TOKEN`).
pub fn verify_peer(fd: RawFd) -> Result<PeerCredentials, IpcError> {
    owo_ctl::verify_peer(fd)
        .map(PeerCredentials::from)
        .map_err(IpcError::from)
}

/// Checks whether `child_pid` is a descendant of `ancestor_pid` (bounded to 64 hops).
pub fn is_pid_descendant_of(child_pid: i32, ancestor_pid: i32) -> Result<bool, IpcError> {
    owo_ctl::is_pid_descendant_of(child_pid, ancestor_pid).map_err(IpcError::from)
}

/// Queries the parent PID (`pbi_ppid`) of `pid` using macOS `proc_pidinfo(PROC_PIDTBSDINFO)`.
pub fn parent_pid(pid: i32) -> Result<Option<i32>, IpcError> {
    owo_ctl::parent_pid(pid).map_err(IpcError::from)
}
