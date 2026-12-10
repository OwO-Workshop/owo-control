use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::ConfigError;
use crate::paths::validate_no_traversal;

/// Hard size cap (1 MiB) on any single declarative TOML config file.
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// File identity + content digest used for `(ino, mtime, blake3)` echo suppression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFingerprint {
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub blake3: [u8; 32],
}

/// Returns the current process effective UID.
#[must_use]
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid()` is a thread-safe, infallible POSIX syscall taking no pointers.
    unsafe { libc::geteuid() }
}

/// Verifies an existing directory is not a symlink, is owned by `geteuid()`, and has `0700` (no group/world bits).
pub fn verify_dir_permissions(dir: &Path) -> Result<(), ConfigError> {
    validate_no_traversal(dir)?;
    let meta = fs::symlink_metadata(dir).map_err(|source| ConfigError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(ConfigError::SymlinkRefused(dir.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(ConfigError::InvalidPath {
            path: dir.display().to_string(),
            reason: "expected directory".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(ConfigError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "directory is not owned by the current effective user".into(),
        });
    }
    if mode & 0o077 != 0 {
        return Err(ConfigError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "directory exposes group or world permission bits (must be 0700)".into(),
        });
    }
    Ok(())
}

/// Ensures `dir` exists as a non-symlink `0700` directory owned by `geteuid()`.
pub fn ensure_secure_dir(dir: &Path) -> Result<(), ConfigError> {
    validate_no_traversal(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ConfigError::SymlinkRefused(dir.to_path_buf()));
            }
            verify_dir_permissions(dir)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
                && !parent.exists()
            {
                fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            fs::create_dir(dir).map_err(|source| ConfigError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                ConfigError::Io {
                    path: dir.to_path_buf(),
                    source,
                }
            })?;
            verify_dir_permissions(dir)
        }
        Err(source) => Err(ConfigError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// Tightens an existing non-symlink directory owned by `geteuid()` from legacy modes (e.g. `0755`)
/// to `0700`. Returns `Ok(true)` if permissions were tightened, `Ok(false)` if already `0700` or absent.
/// Refuses symlinks and directories owned by another user.
pub fn tighten_dir_permissions(dir: &Path) -> Result<bool, ConfigError> {
    validate_no_traversal(dir)?;
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(ConfigError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(ConfigError::SymlinkRefused(dir.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(ConfigError::InvalidPath {
            path: dir.display().to_string(),
            reason: "expected directory".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(ConfigError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "directory is not owned by the current effective user".into(),
        });
    }
    if mode & 0o077 == 0 {
        return Ok(false);
    }
    let c_path = path_to_cstring(dir)?;
    // SAFETY: `c_path` is a valid NUL-terminated C string; O_DIRECTORY | O_NOFOLLOW avoids TOCTOU symlinks.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(ConfigError::SymlinkRefused(dir.to_path_buf()));
        }
        return Err(ConfigError::Io {
            path: dir.to_path_buf(),
            source: err,
        });
    }
    // SAFETY: `raw_fd` is a newly opened, valid directory descriptor owned here.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: `owned.as_raw_fd()` is an open directory fd.
    if unsafe { libc::fchmod(owned.as_raw_fd(), 0o700) } != 0 {
        return Err(ConfigError::Io {
            path: dir.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(true)
}

/// Tightens an existing non-symlink regular file owned by `geteuid()` from legacy modes (e.g. `0644`)
/// to `0600` via `O_NOFOLLOW` + `fchmod`. Returns `Ok(true)` if tightened, `Ok(false)` if already `0600`
/// or absent. Refuses symlinks and files owned by another user.
pub fn tighten_file_permissions(path: &Path) -> Result<bool, ConfigError> {
    validate_no_traversal(path)?;
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated C string; O_NOFOLLOW refuses symlinks without TOCTOU.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(false);
        }
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(ConfigError::SymlinkRefused(path.to_path_buf()));
        }
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source: err,
        });
    }
    // SAFETY: `raw_fd` is a newly opened, valid fd owned exclusively here.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let meta = file.metadata().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ConfigError::InvalidPath {
            path: path.display().to_string(),
            reason: "config target is not a regular file".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(ConfigError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "file is not owned by the current effective user".into(),
        });
    }
    if mode & 0o077 == 0 {
        return Ok(false);
    }
    // SAFETY: `file.as_raw_fd()` is an open regular file descriptor owned by `file`.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(true)
}

fn path_to_cstring(path: &Path) -> Result<CString, ConfigError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| ConfigError::InvalidPath {
        path: path.display().to_string(),
        reason: "path contains interior NUL byte".into(),
    })
}

/// Opens a regular config file strictly with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and verifies
/// ownership (`geteuid()`), regular file type, and mode (`mode & 0o077 == 0`).
pub fn open_secure_read(path: &Path) -> Result<(File, fs::Metadata), ConfigError> {
    validate_no_traversal(path)?;
    let c_path = path_to_cstring(path)?;

    // SAFETY: `c_path` is a valid NUL-terminated C string; `open` returns an fd or -1.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(ConfigError::SymlinkRefused(path.to_path_buf()));
        }
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source: err,
        });
    }

    // SAFETY: `raw_fd` is a newly opened, valid file descriptor owned exclusively here.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let meta = file.metadata().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if !meta.is_file() {
        return Err(ConfigError::InvalidPath {
            path: path.display().to_string(),
            reason: "config target is not a regular file".into(),
        });
    }

    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(ConfigError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "file is not owned by the current effective user".into(),
        });
    }
    if mode & 0o077 != 0 {
        return Err(ConfigError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "file exposes group or world permission bits (must be 0600)".into(),
        });
    }

    if meta.len() > MAX_CONFIG_FILE_BYTES as u64 {
        return Err(ConfigError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    Ok((file, meta))
}

/// Reads a security-checked config file into a UTF-8 `String` plus its `(ino, mtime, blake3)` fingerprint.
pub fn read_secure_string(path: &Path) -> Result<(String, FileFingerprint), ConfigError> {
    let (file, meta) = open_secure_read(path)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_CONFIG_FILE_BYTES));
    let mut limited = file.take((MAX_CONFIG_FILE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    let digest = *blake3::hash(&buf).as_bytes();
    let content = String::from_utf8(buf).map_err(|err| ConfigError::TomlParse {
        file: path.display().to_string(),
        message: format!("file is not valid UTF-8: {err}"),
    })?;

    let fingerprint = FileFingerprint {
        ino: meta.ino(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        blake3: digest,
    };

    Ok((content, fingerprint))
}

/// Advisory `flock(LOCK_EX)` guard over `<dir>/.owo-config.lock` (`0600`, `O_NOFOLLOW`).
pub struct DirFlock {
    _file: File,
}

impl DirFlock {
    /// Acquires a blocking exclusive advisory `flock` lock (`<dir>/.owo-config.lock`) inside a
    /// verified `0700` directory.
    pub fn acquire(dir: &Path) -> Result<Self, ConfigError> {
        Self::acquire_named_inner(dir, ".owo-config.lock", false)
    }

    /// Acquires a non-blocking exclusive advisory `flock(LOCK_EX | LOCK_NB)` lock on
    /// `<dir>/<lock_name>` (`0600`, `O_NOFOLLOW`) inside a verified `0700` directory.
    pub fn try_acquire_named(dir: &Path, lock_name: &str) -> Result<Self, ConfigError> {
        if lock_name.is_empty()
            || lock_name.contains('/')
            || lock_name.contains('\\')
            || lock_name == "."
            || lock_name == ".."
        {
            return Err(ConfigError::InvalidPath {
                path: lock_name.to_owned(),
                reason: "invalid lockfile name".into(),
            });
        }
        Self::acquire_named_inner(dir, lock_name, true)
    }

    fn acquire_named_inner(
        dir: &Path,
        lock_name: &str,
        nonblocking: bool,
    ) -> Result<Self, ConfigError> {
        ensure_secure_dir(dir)?;
        let lock_path = dir.join(lock_name);
        let c_path = path_to_cstring(&lock_path)?;

        // SAFETY: `c_path` is a valid NUL-terminated C string; mode 0o600 is passed for O_CREAT.
        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ConfigError::SymlinkRefused(lock_path));
            }
            return Err(ConfigError::Io {
                path: lock_path,
                source: err,
            });
        }

        // SAFETY: `raw_fd` is a valid, freshly opened fd owned here.
        let file = unsafe { File::from_raw_fd(raw_fd) };
        let meta = file.metadata().map_err(|source| ConfigError::Io {
            path: lock_path.clone(),
            source,
        })?;
        if !meta.is_file() {
            return Err(ConfigError::InvalidPath {
                path: lock_path.display().to_string(),
                reason: "lockfile is not a regular file".into(),
            });
        }
        // SAFETY: `file.as_raw_fd()` is an open file descriptor owned by `file`.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(ConfigError::Io {
                path: lock_path,
                source: std::io::Error::last_os_error(),
            });
        }

        let op = if nonblocking {
            libc::LOCK_EX | libc::LOCK_NB
        } else {
            libc::LOCK_EX
        };
        // SAFETY: `file.as_raw_fd()` is an open fd.
        if unsafe { libc::flock(file.as_raw_fd(), op) } != 0 {
            return Err(ConfigError::Io {
                path: lock_path,
                source: std::io::Error::last_os_error(),
            });
        }

        Ok(Self { _file: file })
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Atomically writes `content` to `target` inside a verified `0700` directory with `0600` mode,
/// `O_NOFOLLOW`, `fsync`, advisory `flock`, and RAII temp-file cleanup.
pub fn write_atomic_secure(target: &Path, content: &[u8]) -> Result<FileFingerprint, ConfigError> {
    validate_no_traversal(target)?;
    let parent = target.parent().ok_or_else(|| ConfigError::InvalidPath {
        path: target.display().to_string(),
        reason: "target has no parent directory".into(),
    })?;
    let _lock = DirFlock::acquire(parent)?;
    write_atomic_secure_locked(target, content)
}

/// Atomically writes `content` to `target` with explicit POSIX `mode` (e.g. `0o644` for
/// `launchd` plists), refusing symlinks at target, fsyncing temp + parent directory, and cleaning
/// up the temp file on error. Does not require the parent directory to be `0700`.
pub fn write_atomic_mode(
    target: &Path,
    content: &[u8],
    mode: u32,
) -> Result<FileFingerprint, ConfigError> {
    write_atomic_with_mode(target, content, mode)
}

/// Atomically writes `content` to `target` assuming the caller already holds [`DirFlock`] on
/// `target`'s parent directory.
pub(crate) fn write_atomic_secure_locked(
    target: &Path,
    content: &[u8],
) -> Result<FileFingerprint, ConfigError> {
    write_atomic_with_mode(target, content, 0o600)
}

fn write_atomic_with_mode(
    target: &Path,
    content: &[u8],
    mode: u32,
) -> Result<FileFingerprint, ConfigError> {
    validate_no_traversal(target)?;
    if content.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: target.to_path_buf(),
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    let parent = target.parent().ok_or_else(|| ConfigError::InvalidPath {
        path: target.display().to_string(),
        reason: "target has no parent directory".into(),
    })?;

    // Refuse if target already exists as a symlink.
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ConfigError::SymlinkRefused(target.to_path_buf()));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(ConfigError::InvalidPath {
                path: target.display().to_string(),
                reason: "target exists and is not a regular file".into(),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ConfigError::Io {
                path: target.to_path_buf(),
                source,
            });
        }
    }

    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".owo-tmp.{pid}.{seq}");
    let tmp_path = parent.join(tmp_name);
    let c_tmp = path_to_cstring(&tmp_path)?;

    // SAFETY: `c_tmp` is NUL-terminated; O_CREAT | O_EXCL | O_NOFOLLOW guarantees a fresh file.
    let raw_fd = unsafe {
        libc::open(
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return Err(ConfigError::Io {
            path: tmp_path,
            source: std::io::Error::last_os_error(),
        });
    }

    let mut guard = TempFileGuard::new(tmp_path.clone());
    // SAFETY: `raw_fd` is newly created and owned here.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    // Enforce exact mode regardless of process umask.
    // SAFETY: `file.as_raw_fd()` is valid.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(ConfigError::Io {
            path: tmp_path,
            source: std::io::Error::last_os_error(),
        });
    }

    file.write_all(content).map_err(|source| ConfigError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    file.sync_all().map_err(|source| ConfigError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| ConfigError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    drop(file);

    fs::rename(&tmp_path, target).map_err(|source| ConfigError::Io {
        path: target.to_path_buf(),
        source,
    })?;
    guard.disarm();

    // Best-effort fsync parent directory so the rename is durable.
    if let Ok(c_parent) = path_to_cstring(parent) {
        // SAFETY: `c_parent` is NUL-terminated; O_DIRECTORY | O_NOFOLLOW | O_RDONLY opens parent dir.
        let dir_fd = unsafe {
            libc::open(
                c_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dir_fd >= 0 {
            // SAFETY: `dir_fd` is a valid open directory descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(dir_fd) };
            // SAFETY: `owned.as_raw_fd()` is valid.
            let _ = unsafe { libc::fsync(owned.as_raw_fd()) };
        }
    }

    Ok(FileFingerprint {
        ino: meta.ino(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        blake3: *blake3::hash(content).as_bytes(),
    })
}

#[cfg(test)]
mod lock_and_atomic_tests {
    use super::*;

    #[test]
    fn try_acquire_named_enforces_exclusive_nonblocking_lock() {
        let dir = std::env::temp_dir().join(format!("owo-flock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let first = DirFlock::try_acquire_named(&dir, ".test.lock");
        assert!(first.is_ok());
        let second = DirFlock::try_acquire_named(&dir, ".test.lock");
        assert!(second.is_err());
        drop(first);
        let third = DirFlock::try_acquire_named(&dir, ".test.lock");
        assert!(third.is_ok());
        drop(third);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_mode_applies_mode_and_refuses_symlink() {
        let dir = std::env::temp_dir().join(format!("owo-mode-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let target = dir.join("agent.plist");
        let res = write_atomic_mode(&target, b"<plist/>", 0o644);
        assert!(res.is_ok());
        if let Ok(meta) = fs::symlink_metadata(&target) {
            assert_eq!(meta.mode() & 0o777, 0o644);
        }
        let link = dir.join("link.plist");
        let _ = std::os::unix::fs::symlink(&target, &link);
        let sym_res = write_atomic_mode(&link, b"<plist/>", 0o644);
        assert!(matches!(sym_res, Err(ConfigError::SymlinkRefused(_))));
        let _ = fs::remove_dir_all(&dir);
    }
}
