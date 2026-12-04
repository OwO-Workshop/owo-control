use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use owo_config::{current_euid, ensure_secure_dir, validate_no_traversal};

use crate::error::FetchError;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Owned `0700` staging directory with RAII cleanup on drop.
pub struct StagingDir {
    path: PathBuf,
    keep: bool,
}

impl StagingDir {
    /// Creates a fresh `0700` staging subdirectory inside `base_dir` (refusing symlinks).
    pub fn create(base_dir: &Path) -> Result<Self, FetchError> {
        validate_no_traversal(base_dir).map_err(|e| FetchError::InvalidPath {
            path: base_dir.display().to_string(),
            reason: e.to_string(),
        })?;
        ensure_secure_dir(base_dir).map_err(|e| FetchError::InvalidPath {
            path: base_dir.display().to_string(),
            reason: e.to_string(),
        })?;

        let pid = std::process::id();
        for _ in 0..32 {
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = base_dir.join(format!("owo-fetch-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).map_err(
                        |source| FetchError::Io {
                            path: candidate.clone(),
                            source,
                        },
                    )?;
                    let meta =
                        fs::symlink_metadata(&candidate).map_err(|source| FetchError::Io {
                            path: candidate.clone(),
                            source,
                        })?;
                    let mode = meta.mode() & 0o7777;
                    if meta.file_type().is_symlink()
                        || meta.uid() != current_euid()
                        || mode & 0o077 != 0
                    {
                        let _ = fs::remove_dir_all(&candidate);
                        return Err(FetchError::InsecurePermissions {
                            path: candidate,
                            mode,
                            reason: "staging directory failed 0700 ownership verification".into(),
                        });
                    }
                    return Ok(Self {
                        path: candidate,
                        keep: false,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(FetchError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }

        Err(FetchError::InvalidPath {
            path: base_dir.display().to_string(),
            reason: "failed to allocate unique staging directory".into(),
        })
    }

    /// Returns the path of the owned `0700` staging directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retains the staging directory on drop (used when caller keeps staged artifact in place).
    pub fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Resolves the default non-`/tmp` owned staging root for `owo-fetch`.
pub fn default_stage_root() -> Result<PathBuf, FetchError> {
    if let Some(dir) = std::env::var_os("OWO_FETCH_STAGE_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("DARWIN_USER_TEMP_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir).join("owo-fetch"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home)
            .join("Library")
            .join("Caches")
            .join("owo-fetch"));
    }
    Err(FetchError::InvalidPath {
        path: String::new(),
        reason: "cannot resolve staging directory (set --stage-dir or HOME)".into(),
    })
}
