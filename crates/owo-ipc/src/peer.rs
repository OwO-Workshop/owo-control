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
/// Delegates to `owo_ctl::verify_client_peer_with_policy`, permitting macOS `launchd`
/// socket-activation peers (`peer_euid == 0`) ONLY in two cases:
/// - Cold `launchd` (`LOCAL_PEERPID == 1`, `!policy.verify_code_signing`, `LOCAL_PEERTOKEN`
///   matching `(euid = 0, egid = peer_gid, pid = 1)`).
/// - Warm `launchd` handoff (`LOCAL_PEERPID > 1`, `LOCAL_PEERTOKEN` proving
///   `audit_token_to_euid == expected_uid && audit_token_to_pid == LOCAL_PEERPID`, enforcing
///   `policy.verify_code_signing` when enabled).
///
/// Real root peers (`pid > 1`, `audit_token` `euid == 0`) are always rejected.
pub fn verify_client_peer_with_policy(
    fd: RawFd,
    policy: &owo_ctl::PeerAuthPolicy,
) -> Result<owo_ctl::VerifiedPeer, owo_ctl::CtlError> {
    owo_ctl::verify_client_peer_with_policy(fd, policy)
}

/// Pure decision helper mirroring macOS `launchd` socket-activation peer validation
/// (cold PID 1, warm `pid > 1` handoff, and real-root rejection).
#[cfg(test)]
fn validate_launchd_peer_decision(
    peer_uid: u32,
    peer_gid: u32,
    peer_pid: i32,
    expected_uid: u32,
    audit_token: &owo_ctl::AuditToken,
    policy: &owo_ctl::PeerAuthPolicy,
) -> Result<(), owo_ctl::CtlError> {
    if peer_uid == expected_uid {
        return validate_audit_token_fields(
            audit_token,
            expected_uid,
            Some(peer_gid),
            Some(peer_pid),
        );
    }
    if peer_uid == 0 {
        if is_launchd_socket_activation_peer(peer_uid, peer_pid) {
            if !policy.verify_code_signing {
                return validate_audit_token_fields(audit_token, 0, Some(peer_gid), Some(peer_pid));
            }
        } else if peer_pid > 1 {
            return validate_audit_token_fields(audit_token, expected_uid, None, Some(peer_pid));
        }
    }
    Err(owo_ctl::CtlError::PeerUidMismatch {
        peer_uid,
        expected_uid,
    })
}

/// Checks whether `child_pid` is a descendant of `ancestor_pid` (bounded to 64 hops).
pub fn is_pid_descendant_of(child_pid: i32, ancestor_pid: i32) -> Result<bool, IpcError> {
    owo_ctl::is_pid_descendant_of(child_pid, ancestor_pid).map_err(IpcError::from)
}

/// Queries the parent PID (`pbi_ppid`) of `pid` using macOS `proc_pidinfo(PROC_PIDTBSDINFO)`.
pub fn parent_pid(pid: i32) -> Result<Option<i32>, IpcError> {
    owo_ctl::parent_pid(pid).map_err(IpcError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(euid: u32, egid: u32, pid: i32) -> owo_ctl::AuditToken {
        [euid, euid, egid, euid, egid, pid as u32, 0, 1]
    }

    #[test]
    fn launchd_cold_and_warm_handoff_accept_and_real_root_rejects() {
        let default_policy = owo_ctl::PeerAuthPolicy::default();
        let signed_policy = owo_ctl::PeerAuthPolicy {
            verify_code_signing: true,
            ..Default::default()
        };

        // Cold launchd (uid=0, pid=1): allowed without code signing, rejected with code signing.
        let cold_tok = token(0, 0, 1);
        assert!(validate_launchd_peer_decision(0, 0, 1, 501, &cold_tok, &default_policy).is_ok());
        assert!(matches!(
            validate_launchd_peer_decision(0, 0, 1, 501, &cold_tok, &signed_policy),
            Err(owo_ctl::CtlError::PeerUidMismatch {
                peer_uid: 0,
                expected_uid: 501
            })
        ));

        // Warm launchd handoff (getpeereid uid=0, pid>1, audit_token proves expected_uid + pid).
        let warm_tok = token(501, 20, 4242);
        assert!(
            validate_launchd_peer_decision(0, 0, 4242, 501, &warm_tok, &default_policy).is_ok()
        );
        assert!(validate_launchd_peer_decision(0, 0, 4242, 501, &warm_tok, &signed_policy).is_ok());

        // Real root peer (uid=0, pid>1, audit_token euid=0): ALWAYS rejected.
        let root_tok = token(0, 0, 4242);
        assert!(matches!(
            validate_launchd_peer_decision(0, 0, 4242, 501, &root_tok, &default_policy),
            Err(owo_ctl::CtlError::PeerUidMismatch {
                peer_uid: 0,
                expected_uid: 501
            })
        ));

        // Warm handoff with mismatched pid in audit_token: rejected.
        let wrong_pid_tok = token(501, 20, 9999);
        assert!(
            validate_launchd_peer_decision(0, 0, 4242, 501, &wrong_pid_tok, &default_policy)
                .is_err()
        );
    }
}
