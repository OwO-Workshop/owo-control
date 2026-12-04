use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::error::IpcError;
use crate::peer::{PeerCredentials, verify_peer};

/// macOS `sockaddr_un.sun_path` capacity minus trailing NUL byte.
pub const MAX_SUN_PATH_BYTES: usize = 103;

static UMASK_LOCK: Mutex<()> = Mutex::new(());

fn current_euid() -> u32 {
    // SAFETY: `geteuid()` is thread-safe and infallible.
    unsafe { libc::geteuid() }
}

/// Validates a Unix socket path against traversal (`..`), NUL/control bytes, and macOS `sun_path` cap.
pub fn validate_socket_path(path: &Path) -> Result<(), IpcError> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        return Err(IpcError::InvalidPath {
            path: String::new(),
            reason: "socket path is empty".into(),
        });
    }
    if raw_bytes.len() > MAX_SUN_PATH_BYTES {
        return Err(IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: format!(
                "socket path is {} bytes, exceeding macOS {MAX_SUN_PATH_BYTES}-byte sun_path limit",
                raw_bytes.len()
            ),
        });
    }
    if raw_bytes.iter().any(|&b| b == 0 || b < 0x20) {
        return Err(IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: "socket path contains NUL or control characters".into(),
        });
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(IpcError::InvalidPath {
                path: path.display().to_string(),
                reason: "socket path contains disallowed '..' traversal".into(),
            });
        }
    }
    Ok(())
}

/// Verifies that a socket parent directory is non-symlink, owned by `geteuid()`, and mode `0700`.
pub fn verify_socket_dir(dir: &Path) -> Result<(), IpcError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| IpcError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(IpcError::SymlinkRefused(dir.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(IpcError::InvalidPath {
            path: dir.display().to_string(),
            reason: "socket parent is not a directory".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(IpcError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "socket directory is not owned by the current effective user".into(),
        });
    }
    if mode & 0o077 != 0 {
        return Err(IpcError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "socket directory exposes group or world permission bits (must be 0700)".into(),
        });
    }
    Ok(())
}

/// Verifies an existing socket path via `lstat`: non-symlink, `S_IFSOCK`, owned by `geteuid()`, `0600`.
pub fn verify_socket_file(path: &Path) -> Result<(), IpcError> {
    validate_socket_path(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        verify_socket_dir(parent)?;
    }

    let meta = fs::symlink_metadata(path).map_err(|source| IpcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(IpcError::SymlinkRefused(path.to_path_buf()));
    }
    if !meta.file_type().is_socket() {
        return Err(IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: "path exists and is not a Unix domain socket".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(IpcError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "socket is not owned by the current effective user".into(),
        });
    }
    if mode & 0o077 != 0 {
        return Err(IpcError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "socket exposes group or world permission bits (must be 0600)".into(),
        });
    }
    Ok(())
}

/// Strict `0700`/`0600` macOS `AF_UNIX` server listener that authenticates every accepted peer.
pub struct UnixIpcListener {
    listener: UnixListener,
    path: PathBuf,
}

impl UnixIpcListener {
    /// Binds a `0600` `AF_UNIX` socket inside a verified `0700` directory.
    ///
    /// Sets `umask(0o077)` around `bind()` and enforces `0600` permissions before returning.
    pub fn bind(path: &Path) -> Result<Self, IpcError> {
        validate_socket_path(path)?;
        let parent = path.parent().ok_or_else(|| IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: "socket path has no parent directory".into(),
        })?;

        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|source| IpcError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|source| {
                IpcError::Io {
                    path: parent.to_path_buf(),
                    source,
                }
            })?;
        }
        verify_socket_dir(parent)?;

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
        })
    }

    /// Returns the bound socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts one connection and immediately verifies peer credentials (`getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN`).
    pub fn accept_verified(&self) -> Result<(UnixStream, PeerCredentials), IpcError> {
        let (stream, _addr) = self.listener.accept().map_err(|source| IpcError::Io {
            path: self.path.clone(),
            source,
        })?;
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
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Connects to a verified `0600` `AF_UNIX` socket and verifies peer credentials before returning.
pub fn connect_verified(
    path: &Path,
    timeout: Duration,
) -> Result<(UnixStream, PeerCredentials), IpcError> {
    verify_socket_file(path)?;
    let stream = UnixStream::connect(path).map_err(|source| IpcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|source| IpcError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|source| IpcError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let creds = verify_peer(stream.as_raw_fd())?;
    Ok((stream, creds))
}
