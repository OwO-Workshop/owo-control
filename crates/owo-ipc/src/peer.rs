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

/// Returns `true` iff `(peer_uid, peer_pid)` identifies macOS `launchd` (UID 0, PID 1)
/// owning a LaunchAgent `SockPathName` listening socket on behalf of the user's GUI domain.
#[must_use]
pub const fn is_launchd_socket_activation_peer(peer_uid: u32, peer_pid: i32) -> bool {
    peer_uid == 0 && peer_pid == 1
}

/// Verifies peer credentials on a connected macOS `AF_UNIX` socket by delegating to
/// `owo_ctl::verify_peer` (`getpeereid`, `LOCAL_PEERPID`, and fail-closed `LOCAL_PEERTOKEN`
/// validation rejecting all-zero and `INVALID_AUDIT_TOKEN`).
///
/// Server-side callers MUST always use this function (never allowing `peer_euid == 0`).
pub fn verify_peer(fd: RawFd) -> Result<PeerCredentials, IpcError> {
    owo_ctl::verify_peer(fd)
        .map(PeerCredentials::from)
        .map_err(IpcError::from)
}

/// Client-side peer verification for a socket whose path was ALREADY verified via
/// `owo_ctl::verify_socket_file` (`O_NOFOLLOW`/lstat non-symlink, `0700` user-owned parent dir,
/// `0600` user-owned `S_IFSOCK`).
///
/// On macOS, `launchd` (UID 0, PID 1) creates and `listen()`s on LaunchAgent `SockPathName`
/// sockets (`owod.sock`), so connecting clients observe `peer_euid == 0` and `LOCAL_PEERPID == 1`.
/// This helper permits `peer_euid == 0` ONLY when `LOCAL_PEERPID == 1` and `LOCAL_PEERTOKEN`
/// matches `(euid = 0, egid = peer_gid, pid = 1)` (never for non-PID-1 UID 0 peers, and never
/// when `policy.verify_code_signing` is enabled).
pub fn verify_client_peer_with_policy(
    fd: RawFd,
    policy: &owo_ctl::PeerAuthPolicy,
) -> Result<owo_ctl::VerifiedPeer, owo_ctl::CtlError> {
    match owo_ctl::verify_peer_with_policy(fd, policy) {
        Ok(peer) => Ok(peer),
        #[cfg(target_os = "macos")]
        Err(owo_ctl::CtlError::PeerUidMismatch {
            peer_uid: 0,
            expected_uid,
        }) if !policy.verify_code_signing => {
            crate::transport::verify_launchd_peer_macos(fd, expected_uid)
        }
        Err(err) => Err(err),
    }
}

/// Checks whether `child_pid` is a descendant of `ancestor_pid` (bounded to 64 hops).
pub fn is_pid_descendant_of(child_pid: i32, ancestor_pid: i32) -> Result<bool, IpcError> {
    owo_ctl::is_pid_descendant_of(child_pid, ancestor_pid).map_err(IpcError::from)
}

/// Queries the parent PID (`pbi_ppid`) of `pid` using macOS `proc_pidinfo(PROC_PIDTBSDINFO)`.
pub fn parent_pid(pid: i32) -> Result<Option<i32>, IpcError> {
    owo_ctl::parent_pid(pid).map_err(IpcError::from)
}
