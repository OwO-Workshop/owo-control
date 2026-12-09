use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use owo_config::validate_no_traversal;
pub use owo_config::{Sha256, constant_time_eq, encode_hex_lower, sha256_hex};

use crate::error::FetchError;

/// Maximum artifact size accepted for verification or download (4 GiB).
pub const MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Normalizes and validates a 64-character SHA-256 hex digest string.
pub fn normalize_sha256_hex(raw: &str) -> Result<String, FetchError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(FetchError::InvalidDigest(trimmed.to_string()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Opens a regular file strictly with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verifies size cap,
/// and streams its SHA-256 hex digest plus exact byte length.
pub fn sha256_file_nofollow(path: &Path) -> Result<(String, u64), FetchError> {
    validate_no_traversal(path).map_err(|e| FetchError::InvalidPath {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    let c_path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| FetchError::InvalidPath {
            path: path.display().to_string(),
            reason: "path contains interior NUL byte".into(),
        })?;

    // SAFETY: `c_path` is a valid NUL-terminated C string; O_NOFOLLOW refuses symlinks atomically.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(FetchError::SymlinkRefused(path.to_path_buf()));
        }
        return Err(FetchError::Io {
            path: path.to_path_buf(),
            source: err,
        });
    }

    // SAFETY: `raw_fd` is a freshly opened descriptor owned exclusively here.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    let meta = file.metadata().map_err(|source| FetchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(FetchError::InvalidPath {
            path: path.display().to_string(),
            reason: "target is not a regular file".into(),
        });
    }
    if meta.len() > MAX_ARTIFACT_BYTES {
        return Err(FetchError::ArtifactTooLarge {
            path: path.display().to_string(),
            max_bytes: MAX_ARTIFACT_BYTES,
        });
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|source| FetchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_ARTIFACT_BYTES {
            return Err(FetchError::ArtifactTooLarge {
                path: path.display().to_string(),
                max_bytes: MAX_ARTIFACT_BYTES,
            });
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize_hex(), total))
}
