use std::os::fd::RawFd;

use crate::error::IpcError;

// macOS <sys/un.h> SOL_LOCAL socket option constants (Darwin aarch64-apple-darwin).
const LOCAL_PEERPID: libc::c_int = 0x002;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;

/// Verified peer credentials extracted from a connected macOS `AF_UNIX` stream socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
    /// macOS `audit_token_t` (`[u32; 8]`, 32 bytes) from `LOCAL_PEERTOKEN`.
    pub audit_token: Option<[u32; 8]>,
}

/// Verifies peer credentials on a connected macOS `AF_UNIX` socket:
/// 1. Calls `getpeereid()` and requires `peer_uid == geteuid()` (fail-closed).
/// 2. Queries `LOCAL_PEERPID` via `getsockopt(SOL_LOCAL, LOCAL_PEERPID)`.
/// 3. Queries `LOCAL_PEERTOKEN` (`audit_token_t`) via `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`.
pub fn verify_peer(fd: RawFd) -> Result<PeerCredentials, IpcError> {
    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;

    // SAFETY: `peer_uid` and `peer_gid` are valid stack pointers; `fd` is a connected socket fd.
    let rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if rc != 0 {
        return Err(IpcError::PeerVerification(format!(
            "getpeereid() failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `geteuid()` is infallible and thread-safe.
    let expected_uid = unsafe { libc::geteuid() };
    if peer_uid != expected_uid {
        return Err(IpcError::PeerUidMismatch {
            peer_uid,
            expected_uid,
        });
    }

    let mut pid_val: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid_val` and `pid_len` are valid stack pointers matching `sizeof(pid_t)`.
    let pid_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid_val as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    };
    let pid =
        if pid_rc == 0 && pid_len as usize == std::mem::size_of::<libc::pid_t>() && pid_val > 0 {
            Some(pid_val)
        } else {
            None
        };

    let mut token_val: [u32; 8] = [0u32; 8];
    let mut token_len = std::mem::size_of::<[u32; 8]>() as libc::socklen_t;
    // SAFETY: `token_val` matches Darwin `audit_token_t` (`unsigned int val[8]`, 32 bytes).
    let token_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token_val.as_mut_ptr().cast::<libc::c_void>(),
            &mut token_len,
        )
    };
    let audit_token = if token_rc == 0 && token_len as usize == std::mem::size_of::<[u32; 8]>() {
        Some(token_val)
    } else {
        None
    };

    Ok(PeerCredentials {
        uid: peer_uid,
        gid: peer_gid,
        pid,
        audit_token,
    })
}

/// Checks whether `child_pid` is a descendant of `ancestor_pid` by walking macOS `PROC_PIDTBSDINFO`
/// parent PIDs (bounded to 64 hops). Used for `LOCAL_PEERPID` PTY-ancestry protection.
pub fn is_pid_descendant_of(child_pid: i32, ancestor_pid: i32) -> Result<bool, IpcError> {
    if child_pid <= 0 || ancestor_pid <= 0 {
        return Ok(false);
    }
    if child_pid == ancestor_pid {
        return Ok(true);
    }

    let mut cur = child_pid;
    for _ in 0..64 {
        let Some(ppid) = parent_pid(cur)? else {
            return Ok(false);
        };
        if ppid == ancestor_pid {
            return Ok(true);
        }
        if ppid <= 1 || ppid == cur {
            return Ok(false);
        }
        cur = ppid;
    }
    Ok(false)
}

/// Queries the parent PID (`pbi_ppid`) of `pid` using macOS `proc_pidinfo(PROC_PIDTBSDINFO)`.
pub fn parent_pid(pid: i32) -> Result<Option<i32>, IpcError> {
    if pid <= 0 {
        return Ok(None);
    }
    let mut info: libc::proc_bsdinfo = unsafe {
        // SAFETY: `libc::proc_bsdinfo` is a plain C POD struct where all-zeros is valid.
        std::mem::zeroed()
    };
    let buf_size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` points to `buf_size` writable bytes for `PROC_PIDTBSDINFO`.
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            buf_size,
        )
    };
    if ret <= 0 {
        return Ok(None);
    }
    Ok(Some(info.pbi_ppid as i32))
}
