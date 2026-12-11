use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

pub use owo_ctl::MAX_SUN_PATH_BYTES;

use crate::error::IpcError;
use crate::peer::{PeerCredentials, verify_client_peer_with_policy, verify_peer};

static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Validates a Unix socket path against traversal (`..`), NUL/control bytes, and macOS `sun_path` cap.
pub fn validate_socket_path(path: &Path) -> Result<(), IpcError> {
    owo_ctl::validate_socket_path(path).map_err(IpcError::from)
}

/// Verifies that a socket parent directory is non-symlink, owned by `geteuid()`, and mode `0700`.
pub fn verify_socket_dir(dir: &Path) -> Result<(), IpcError> {
    owo_ctl::verify_socket_dir(dir).map_err(|err| IpcError::from_ctl_with_path(err, dir))
}

/// Verifies an existing socket path via `lstat`: non-symlink, `S_IFSOCK`, owned by `geteuid()`, `0600`.
pub fn verify_socket_file(path: &Path) -> Result<(), IpcError> {
    owo_ctl::verify_socket_file(path).map_err(|err| IpcError::from_ctl_with_path(err, path))
}

fn per_socket_lock_path(socket_path: &Path) -> Result<PathBuf, IpcError> {
    let parent = socket_path.parent().ok_or_else(|| IpcError::InvalidPath {
        path: socket_path.display().to_string(),
        reason: "socket path has no parent directory".into(),
    })?;
    let name = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| IpcError::InvalidPath {
            path: socket_path.display().to_string(),
            reason: "socket path has no valid file name".into(),
        })?;
    Ok(parent.join(format!(".{name}.lock")))
}

fn acquire_socket_lock(lock_path: &Path) -> Result<File, IpcError> {
    let c_path =
        CString::new(lock_path.as_os_str().as_bytes()).map_err(|_| IpcError::InvalidPath {
            path: lock_path.display().to_string(),
            reason: "lock path contains NUL byte".into(),
        })?;

    // SAFETY: `c_path` is NUL-terminated; `O_NOFOLLOW` refuses symlinks; mode is `0o600`.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        let source = std::io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::ELOOP) {
            return Err(IpcError::SymlinkRefused(lock_path.to_path_buf()));
        }
        return Err(IpcError::Io {
            path: lock_path.to_path_buf(),
            source,
        });
    }
    // SAFETY: `raw_fd` is a newly opened valid file descriptor.
    let file = unsafe { File::from_raw_fd(raw_fd) };

    // SAFETY: `file` is open; `fchmod` enforces `0600` regardless of pre-existing permissions.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(IpcError::Io {
            path: lock_path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }

    // SAFETY: `LOCK_EX | LOCK_NB` acquires a non-blocking exclusive advisory lock on `file`.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(IpcError::InvalidPath {
            path: lock_path.display().to_string(),
            reason: "another listener holds the exclusive socket lock".into(),
        });
    }
    Ok(file)
}

/// Strict `0700`/`0600` macOS `AF_UNIX` server listener holding an exclusive per-socket `flock`
/// lockfile and authenticating every accepted peer via `owo_ctl::verify_peer`.
pub struct UnixIpcListener {
    listener: UnixListener,
    path: PathBuf,
    owns_socket_file: bool,
    _lock_file: Option<File>,
}

impl UnixIpcListener {
    /// Binds a `0600` `AF_UNIX` socket inside a verified `0700` directory.
    ///
    /// Delegates directory creation/hardening to `owo_ctl::ensure_socket_dir` (`umask(0o077)` +
    /// `O_DIRECTORY | O_NOFOLLOW` + `fchmod(0o700)`), serializes stale-socket cleanup with an
    /// exclusive per-socket `flock` lockfile, and enforces `0600` permissions before returning.
    pub fn bind(path: &Path) -> Result<Self, IpcError> {
        validate_socket_path(path)?;
        let parent = path.parent().ok_or_else(|| IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: "socket path has no parent directory".into(),
        })?;
        owo_ctl::ensure_socket_dir(parent)
            .map_err(|err| IpcError::from_ctl_with_path(err, parent))?;

        let lock_path = per_socket_lock_path(path)?;
        let lock_file = acquire_socket_lock(&lock_path)?;

        // Check if an entry already exists at `path`.
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(IpcError::SymlinkRefused(path.to_path_buf()));
                }
                if !meta.file_type().is_socket() {
                    return Err(IpcError::InvalidPath {
                        path: path.display().to_string(),
                        reason: "refusing to overwrite non-socket file".into(),
                    });
                }
                // Only unlink if the socket is genuinely stale (no live listener).
                match UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(IpcError::InvalidPath {
                            path: path.display().to_string(),
                            reason: "socket is already in use by an active listener".into(),
                        });
                    }
                    Err(_) => {
                        fs::remove_file(path).map_err(|source| IpcError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(IpcError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }

        let listener = {
            let _guard = UMASK_LOCK.lock().map_err(|_| IpcError::LockPoisoned)?;
            // SAFETY: `umask()` is protected process-wide by `UMASK_LOCK` and restored immediately.
            let prev_mask = unsafe { libc::umask(0o077) };
            let bound = UnixListener::bind(path);
            // SAFETY: restores the prior process umask while holding `UMASK_LOCK`.
            unsafe {
                libc::umask(prev_mask);
            }
            bound.map_err(|source| IpcError::Io {
                path: path.to_path_buf(),
                source,
            })?
        };

        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            IpcError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
        verify_socket_file(path)?;

        Ok(Self {
            listener,
            path: path.to_path_buf(),
            owns_socket_file: true,
            _lock_file: Some(lock_file),
        })
    }

    /// Wraps a `launchd`-inherited `UnixListener` (`owns_socket_file = false` so drop never unlinks).
    pub fn from_inherited(listener: UnixListener, path: PathBuf) -> Result<Self, IpcError> {
        if let Some(parent) = path.parent() {
            verify_socket_dir(parent)?;
        }
        verify_socket_file(&path)?;
        Ok(Self {
            listener,
            path,
            owns_socket_file: false,
            _lock_file: None,
        })
    }

    /// Returns `true` if this listener owns the socket file and will unlink it on drop.
    #[must_use]
    pub const fn owns_socket_file(&self) -> bool {
        self.owns_socket_file
    }

    /// Returns the bound socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts one connection, sets `SO_NOSIGPIPE`, and verifies peer credentials
    /// (`getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN`).
    pub fn accept_verified(&self) -> Result<(UnixStream, PeerCredentials), IpcError> {
        let (stream, _addr) = self.listener.accept().map_err(|source| IpcError::Io {
            path: self.path.clone(),
            source,
        })?;
        owo_ctl::set_nosigpipe(stream.as_raw_fd())
            .map_err(|err| IpcError::from_ctl_with_path(err, &self.path))?;
        let creds = verify_peer(stream.as_raw_fd())?;
        Ok((stream, creds))
    }

    /// Sets non-blocking mode on the underlying listener.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), IpcError> {
        self.listener
            .set_nonblocking(nonblocking)
            .map_err(|source| IpcError::Io {
                path: self.path.clone(),
                source,
            })
    }
}

impl Drop for UnixIpcListener {
    fn drop(&mut self) {
        if !self.owns_socket_file {
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Connects to a verified `0600` `AF_UNIX` socket (inside a verified `0700` user-owned parent dir),
/// sets `SO_NOSIGPIPE` and timeouts, and authenticates the listening peer — permitting macOS
/// `launchd` socket activation (`peer_euid == 0 && LOCAL_PEERPID == 1`) on the client side only.
pub fn connect_verified_ctl_with_policy(
    path: &Path,
    timeout: Duration,
    policy: &owo_ctl::PeerAuthPolicy,
) -> Result<(UnixStream, owo_ctl::VerifiedPeer), owo_ctl::CtlError> {
    owo_ctl::verify_socket_file(path)?;
    let stream = UnixStream::connect(path)
        .map_err(|err| owo_ctl::CtlError::io(format!("connect {}", path.display()), err))?;
    owo_ctl::set_nosigpipe(stream.as_raw_fd())?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| owo_ctl::CtlError::io("set_read_timeout", err))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| owo_ctl::CtlError::io("set_write_timeout", err))?;
    let peer = verify_client_peer_with_policy(stream.as_raw_fd(), policy)?;
    Ok((stream, peer))
}

/// Connects to a verified `0600` `AF_UNIX` socket and verifies peer credentials before returning.
pub fn connect_verified(
    path: &Path,
    timeout: Duration,
) -> Result<(UnixStream, PeerCredentials), IpcError> {
    connect_verified_ctl_with_policy(path, timeout, &owo_ctl::PeerAuthPolicy::default())
        .map(|(stream, peer)| (stream, PeerCredentials::from(peer)))
        .map_err(|err| IpcError::from_ctl_with_path(err, path))
}

/// Adopts a single `launchd`-managed listening `AF_UNIX` socket by its `Sockets` dictionary key
/// via `launch_activate_socket(3)`. Any extra file descriptors returned by `launchd` are closed.
#[cfg(target_os = "macos")]
pub fn activate_launchd_socket(name: &str) -> Result<UnixListener, IpcError> {
    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            cnt: *mut usize,
        ) -> libc::c_int;
    }

    let c_name = CString::new(name).map_err(|_| IpcError::InvalidPath {
        path: name.to_owned(),
        reason: "launchd socket name contains NUL byte".into(),
    })?;
    let mut fds_ptr: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: usize = 0;

    // SAFETY: `c_name` is NUL-terminated; `fds_ptr` and `cnt` are valid out-pointers for
    // `launch_activate_socket`. Any returned `fds_ptr` buffer is freed with `libc::free`, extra
    // descriptors are closed, and ownership of `slice[0]` transfers to `UnixListener::from_raw_fd`.
    unsafe {
        let rc = launch_activate_socket(c_name.as_ptr(), &mut fds_ptr, &mut cnt);
        if rc != 0 {
            return Err(IpcError::Io {
                path: PathBuf::from(name),
                source: std::io::Error::from_raw_os_error(rc),
            });
        }
        if fds_ptr.is_null() || cnt == 0 {
            if !fds_ptr.is_null() {
                libc::free(fds_ptr.cast::<libc::c_void>());
            }
            return Err(IpcError::InvalidPath {
                path: name.to_owned(),
                reason: "launch_activate_socket returned zero file descriptors".into(),
            });
        }
        let slice = std::slice::from_raw_parts(fds_ptr, cnt);
        let first = slice[0];
        for &extra in &slice[1..] {
            libc::close(extra);
        }
        libc::free(fds_ptr.cast::<libc::c_void>());
        Ok(UnixListener::from_raw_fd(first))
    }
}

/// macOS-only client-side verification for `launchd` (UID 0, PID 1) socket-activated listeners.
#[cfg(target_os = "macos")]
pub(crate) fn verify_launchd_peer_macos(
    fd: std::os::fd::RawFd,
    expected_uid: u32,
) -> Result<owo_ctl::VerifiedPeer, owo_ctl::CtlError> {
    const LOCAL_PEERPID: libc::c_int = 0x002;
    const LOCAL_PEERTOKEN: libc::c_int = 0x006;

    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;
    let mut pid_val: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let mut token_val: owo_ctl::AuditToken = [0u32; 8];
    let mut token_len = std::mem::size_of::<owo_ctl::AuditToken>() as libc::socklen_t;

    // SAFETY: All out-pointers (`peer_uid`, `peer_gid`, `pid_val`, `token_val`) and length
    // arguments match the exact Darwin ABI sizes for `getpeereid`, `LOCAL_PEERPID`, and
    // `LOCAL_PEERTOKEN` (`audit_token_t` = `[u32; 8]`).
    let (eid_rc, pid_rc, tok_rc) = unsafe {
        let eid = libc::getpeereid(fd, &mut peer_uid, &mut peer_gid);
        let pid = libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid_val as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        );
        let tok = libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token_val.as_mut_ptr().cast::<libc::c_void>(),
            &mut token_len,
        );
        (eid, pid, tok)
    };

    if eid_rc != 0 {
        return Err(owo_ctl::CtlError::PeerAuth(format!(
            "getpeereid() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if pid_rc != 0 || pid_len as usize != std::mem::size_of::<libc::pid_t>() || pid_val <= 0 {
        return Err(owo_ctl::CtlError::PeerAuth(format!(
            "LOCAL_PEERPID failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if !crate::peer::is_launchd_socket_activation_peer(peer_uid, pid_val) {
        return Err(owo_ctl::CtlError::PeerUidMismatch {
            peer_uid,
            expected_uid,
        });
    }
    if tok_rc != 0 || token_len as usize != std::mem::size_of::<owo_ctl::AuditToken>() {
        return Err(owo_ctl::CtlError::PeerAuth(format!(
            "mandatory LOCAL_PEERTOKEN failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    owo_ctl::validate_audit_token_fields(&token_val, 0, Some(peer_gid), Some(pid_val))?;

    Ok(owo_ctl::VerifiedPeer {
        euid: peer_uid,
        egid: peer_gid,
        pid: pid_val,
        pidversion: token_val[7] as i32,
        audit_token: token_val,
        code_signing: None,
        origin: owo_ctl::CallerOrigin::LocalCli,
    })
}

/// Non-macOS stub for [`activate_launchd_socket`].
#[cfg(not(target_os = "macos"))]
pub fn activate_launchd_socket(name: &str) -> Result<UnixListener, IpcError> {
    Err(IpcError::InvalidPath {
        path: name.to_owned(),
        reason: "launchd socket activation is only supported on macOS".into(),
    })
}

#[cfg(test)]
mod launchd_tests {
    use super::*;

    #[test]
    fn activate_launchd_socket_rejects_interior_nul_and_unmanaged_name() {
        let nul_err = activate_launchd_socket("bad\0name");
        assert!(matches!(nul_err, Err(IpcError::InvalidPath { .. })));

        let missing = activate_launchd_socket("OwOUnitTestNonExistentSocketKey");
        assert!(missing.is_err());
    }
}
