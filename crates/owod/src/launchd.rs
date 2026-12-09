//! `launchd` socket activation (`launch_activate_socket`) and non-`launchd` self-bound fallback.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use owo_ctl::{
    CtlError, DEFAULT_LOCK_NAME, MAX_SUN_PATH_BYTES, darwin_user_temp_dir, ensure_socket_dir,
    validate_socket_path, verify_socket_dir, verify_socket_file,
};

/// Canonical `launchd` socket key for `owod.sock` (`OWOD.md` §2.1).
pub const LAUNCHD_CTL_SOCKET_NAME: &str = "OwoCtlSocket";

/// Canonical `launchd` socket key for `ui.sock` (`OWOD.md` §2.1).
pub const LAUNCHD_UI_SOCKET_NAME: &str = "OwoUiSocket";

/// Canonical UI socket filename.
pub const DEFAULT_UI_SOCKET_NAME: &str = "ui.sock";

static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Listening `AF_UNIX` socket managed either by `launchd` (`owns_socket_file = false`) or
/// self-bound under an exclusive `.owod.lock` `flock` (`owns_socket_file = true`).
pub struct ManagedSocket {
    listener: UnixListener,
    path: Option<PathBuf>,
    owns_socket_file: bool,
    bound_ino: Option<u64>,
    _lock_file: Option<File>,
}

impl ManagedSocket {
    /// Returns the underlying `UnixListener`.
    #[must_use]
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    /// Returns the raw listening file descriptor.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    /// Returns the bound filesystem path when known.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns `true` if `owod` owns the socket file and may unlink it on clean exit.
    /// Always `false` for `launchd`-inherited sockets (`OWOD.md` §2.2).
    #[must_use]
    pub const fn owns_socket_file(&self) -> bool {
        self.owns_socket_file
    }

    /// Wraps an already-bound `UnixListener` as inherited (`owns_socket_file = false`), e.g. for
    /// `launchd` socket activation or inherited-FD drain tests.
    pub fn from_inherited(listener: UnixListener, path: Option<PathBuf>) -> Result<Self, CtlError> {
        set_nonblock_cloexec(listener.as_raw_fd())?;
        if let Some(ref p) = path {
            if let Some(parent) = p.parent() {
                verify_socket_dir(parent)?;
            }
            verify_socket_file(p)?;
        }
        Ok(Self {
            listener,
            path,
            owns_socket_file: false,
            bound_ino: None,
            _lock_file: None,
        })
    }

    /// Binds a `0600` `AF_UNIX` listener at `path` inside a verified `0700` directory under an
    /// exclusive `flock(LOCK_EX | LOCK_NB)` on `lock_name` (when `Some`).
    pub fn bind_self(path: &Path, lock_name: Option<&str>) -> Result<Self, CtlError> {
        validate_socket_path(path)?;
        let parent = path.parent().ok_or_else(|| CtlError::InvalidPath {
            path: path.display().to_string(),
            reason: "socket path has no parent directory".into(),
        })?;
        ensure_socket_dir(parent)?;

        let lock_file = match lock_name {
            Some(name) => Some(acquire_exclusive_lock(&parent.join(name))?),
            None => None,
        };

        // Remove stale socket file safely (refuse symlinks or non-sockets).
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CtlError::SymlinkRefused(path.to_path_buf()));
                }
                if !meta.file_type().is_socket() {
                    return Err(CtlError::InvalidPath {
                        path: path.display().to_string(),
                        reason: "existing path is not a Unix domain socket".into(),
                    });
                }
                fs::remove_file(path)
                    .map_err(|e| CtlError::io(format!("remove stale {}", path.display()), e))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CtlError::io(format!("lstat {}", path.display()), err));
            }
        }

        let listener = {
            let _guard = UMASK_LOCK.lock().map_err(|_| CtlError::LockPoisoned)?;
            // SAFETY: `umask` is serialized under `UMASK_LOCK` and restored immediately.
            let prev = unsafe { libc::umask(0o077) };
            let bound = UnixListener::bind(path);
            // SAFETY: restores the prior process umask under `UMASK_LOCK`.
            unsafe { libc::umask(prev) };
            bound.map_err(|e| CtlError::io(format!("bind {}", path.display()), e))?
        };

        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| CtlError::io(format!("chmod 0600 {}", path.display()), e))?;
        verify_socket_file(path)?;
        set_nonblock_cloexec(listener.as_raw_fd())?;

        let bound_ino = fs::symlink_metadata(path)
            .map_err(|e| CtlError::io(format!("stat {}", path.display()), e))?
            .ino();

        Ok(Self {
            listener,
            path: Some(path.to_path_buf()),
            owns_socket_file: true,
            bound_ino: Some(bound_ino),
            _lock_file: lock_file,
        })
    }
}

impl Drop for ManagedSocket {
    fn drop(&mut self) {
        if !self.owns_socket_file {
            return;
        }
        if let (Some(path), Some(expected_ino)) = (&self.path, self.bound_ino)
            && let Ok(meta) = fs::symlink_metadata(path)
            && !meta.file_type().is_symlink()
            && meta.ino() == expected_ino
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// Resolves `ui.sock` alongside `owod.sock` honoring `SUN_LEN <= 103` (`OWOD.md` §2.1).
pub fn resolve_ui_socket_path(ctl_socket_path: &Path) -> Result<PathBuf, CtlError> {
    if let Some(parent) = ctl_socket_path.parent() {
        let candidate = parent.join(DEFAULT_UI_SOCKET_NAME);
        if candidate.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES {
            validate_socket_path(&candidate)?;
            return Ok(candidate);
        }
    }
    if let Some(tmp_dir) = darwin_user_temp_dir()
        && !tmp_dir.as_os_str().is_empty()
    {
        let fallback = tmp_dir.join("owo").join(DEFAULT_UI_SOCKET_NAME);
        validate_socket_path(&fallback)?;
        return Ok(fallback);
    }
    Err(CtlError::InvalidPath {
        path: ctl_socket_path.display().to_string(),
        reason: format!("cannot resolve ui.sock within {MAX_SUN_PATH_BYTES} bytes"),
    })
}

/// Adopts `OwoCtlSocket` and `OwoUiSocket` from `launchd` via `launch_activate_socket` (`OWOD.md` §2.2).
#[cfg(target_os = "macos")]
pub fn adopt_launchd_sockets(
    ctl_path: Option<PathBuf>,
    ui_path: Option<PathBuf>,
) -> Result<(ManagedSocket, Option<ManagedSocket>), CtlError> {
    let ctl_fd = activate_single_launchd_socket(LAUNCHD_CTL_SOCKET_NAME)?;
    // SAFETY: `ctl_fd` is a valid newly adopted socket FD from `launch_activate_socket`.
    let ctl_listener = unsafe { UnixListener::from_raw_fd(ctl_fd) };
    let ctl_sock = ManagedSocket::from_inherited(ctl_listener, ctl_path)?;

    let ui_sock = match activate_single_launchd_socket(LAUNCHD_UI_SOCKET_NAME) {
        Ok(ui_fd) => {
            // SAFETY: `ui_fd` is a valid newly adopted socket FD from `launch_activate_socket`.
            let ui_listener = unsafe { UnixListener::from_raw_fd(ui_fd) };
            Some(ManagedSocket::from_inherited(ui_listener, ui_path)?)
        }
        Err(_) => None,
    };

    Ok((ctl_sock, ui_sock))
}

#[cfg(not(target_os = "macos"))]
pub fn adopt_launchd_sockets(
    _ctl_path: Option<PathBuf>,
    _ui_path: Option<PathBuf>,
) -> Result<(ManagedSocket, Option<ManagedSocket>), CtlError> {
    Err(CtlError::PeerAuth(
        "launchd socket activation is only supported on macOS".into(),
    ))
}

#[cfg(target_os = "macos")]
fn activate_single_launchd_socket(name: &str) -> Result<RawFd, CtlError> {
    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            cnt: *mut usize,
        ) -> libc::c_int;
    }

    let c_name = CString::new(name).map_err(|_| CtlError::InvalidPath {
        path: name.to_owned(),
        reason: "launchd socket name contains NUL".into(),
    })?;
    let mut fds_ptr: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: usize = 0;

    // SAFETY: `c_name` is NUL-terminated; `fds_ptr` and `cnt` are valid out-pointers.
    let rc = unsafe { launch_activate_socket(c_name.as_ptr(), &mut fds_ptr, &mut cnt) };
    if rc != 0 {
        return Err(CtlError::io(
            format!("launch_activate_socket({name})"),
            std::io::Error::from_raw_os_error(rc),
        ));
    }
    if fds_ptr.is_null() || cnt == 0 {
        if !fds_ptr.is_null() {
            // SAFETY: `fds_ptr` was allocated by `launch_activate_socket` and must be freed with `free`.
            unsafe { libc::free(fds_ptr.cast::<libc::c_void>()) };
        }
        return Err(CtlError::InvalidPath {
            path: name.to_owned(),
            reason: "launch_activate_socket returned zero file descriptors".into(),
        });
    }

    // SAFETY: `fds_ptr` points to `cnt >= 1` valid `c_int` descriptors allocated by libSystem.
    let adopted = unsafe {
        let slice = std::slice::from_raw_parts(fds_ptr, cnt);
        let first = slice[0];
        for &extra in &slice[1..] {
            libc::close(extra);
        }
        libc::free(fds_ptr.cast::<libc::c_void>());
        first
    };

    Ok(adopted)
}

/// Binds both `owod.sock` (under `.owod.lock`) and `ui.sock` in self-bound fallback mode.
pub fn bind_self_sockets(
    ctl_path: &Path,
    ui_path: Option<&Path>,
) -> Result<(ManagedSocket, Option<ManagedSocket>), CtlError> {
    let ctl = ManagedSocket::bind_self(ctl_path, Some(DEFAULT_LOCK_NAME))?;
    let ui = match ui_path {
        Some(p) => Some(ManagedSocket::bind_self(p, None)?),
        None => None,
    };
    Ok((ctl, ui))
}

/// Configures `O_NONBLOCK` and `FD_CLOEXEC` on a file descriptor.
pub fn set_nonblock_cloexec(fd: RawFd) -> Result<(), CtlError> {
    // SAFETY: `fcntl(F_GETFL/F_SETFL)` on a valid socket FD.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(CtlError::io(
            "fcntl(F_GETFL)",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: sets `O_NONBLOCK` on valid `fd`.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(CtlError::io(
            "fcntl(F_SETFL, O_NONBLOCK)",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `fcntl(F_GETFD/F_SETFD)` on valid `fd`.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(CtlError::io(
            "fcntl(F_GETFD)",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: sets `FD_CLOEXEC` on valid `fd`.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(CtlError::io(
            "fcntl(F_SETFD, FD_CLOEXEC)",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

fn acquire_exclusive_lock(lock_path: &Path) -> Result<File, CtlError> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CtlError::SymlinkRefused(lock_path.to_path_buf()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CtlError::io(format!("lstat {}", lock_path.display()), err));
        }
    }

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(lock_path)
        .map_err(|e| CtlError::io(format!("open {}", lock_path.display()), e))?;

    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(CtlError::io(
            format!("flock(LOCK_EX|LOCK_NB) {}", lock_path.display()),
            std::io::Error::last_os_error(),
        ));
    }
    let _ = fs::set_permissions(lock_path, fs::Permissions::from_mode(0o600));
    Ok(file)
}

/// Opens a directory FD with `O_EVTONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` for `EVFILT_VNODE`.
pub fn open_vnode_watch_dir(dir: &Path) -> Result<OwnedFd, CtlError> {
    let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| CtlError::InvalidPath {
        path: dir.display().to_string(),
        reason: "directory path contains NUL".into(),
    })?;
    #[cfg(target_os = "macos")]
    let flags = libc::O_EVTONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    #[cfg(not(target_os = "macos"))]
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    // SAFETY: `c_path` is NUL-terminated.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(CtlError::io(
            format!("open vnode dir {}", dir.display()),
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `fd` is a valid newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_socket_never_unlinks_file_on_drop() {
        let base = darwin_user_temp_dir().unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join(format!("owo-inh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sock_path = dir.join("owod.sock");

        let bound = ManagedSocket::bind_self(&sock_path, None);
        assert!(bound.is_ok());
        let bound = match bound {
            Ok(b) => b,
            Err(_) => return,
        };
        let raw_clone = bound.listener().try_clone();
        assert!(raw_clone.is_ok());
        let raw_clone = match raw_clone {
            Ok(c) => c,
            Err(_) => return,
        };
        let inherited = ManagedSocket::from_inherited(raw_clone, Some(sock_path.clone()));
        assert!(inherited.is_ok());
        let inherited = match inherited {
            Ok(i) => i,
            Err(_) => return,
        };
        assert!(!inherited.owns_socket_file());
        drop(inherited);
        assert!(sock_path.exists());
        drop(bound);
        assert!(!sock_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_ui_socket_stays_within_sun_len() {
        let ctl = Path::new("/var/folders/aa/bb/T/owo/owod.sock");
        let ui = resolve_ui_socket_path(ctl);
        assert!(ui.is_ok());
        if let Ok(path) = ui {
            assert!(path.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES);
            assert!(path.ends_with(DEFAULT_UI_SOCKET_NAME));
        }
    }
}
