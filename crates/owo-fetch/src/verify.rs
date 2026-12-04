use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use owo_config::validate_no_traversal;
use serde::Serialize;

use crate::error::FetchError;
use crate::sha256::{constant_time_eq, normalize_sha256_hex, sha256_file_nofollow};

/// Result of Zone B3 offline artifact verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport {
    pub sha256: String,
    pub bytes: u64,
    pub archive_checked: bool,
    pub archive_entry_count: usize,
    pub codesign_verified: Option<bool>,
    pub stapler_verified: Option<bool>,
}

/// Parses a `SHA256SUMS.txt` file into a map of `filename -> lowercase_sha256_hex`.
///
/// Rejects malformed lines, invalid digests, traversal in filenames, or conflicting duplicates.
pub fn parse_sha256sums(contents: &str) -> Result<BTreeMap<String, String>, FetchError> {
    let mut map = BTreeMap::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let raw_hash = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim_start();
        let filename = rest.strip_prefix('*').unwrap_or(rest).trim();

        if filename.is_empty() {
            return Err(FetchError::InvalidDigest(format!(
                "line {line_no}: missing filename"
            )));
        }
        if filename.starts_with('/')
            || filename.contains('/')
            || filename.contains('\\')
            || filename == "."
            || filename == ".."
            || filename.contains("..")
            || filename.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(FetchError::InvalidPath {
                path: filename.to_string(),
                reason: format!("line {line_no}: SHA256SUMS entry must be a plain leaf filename"),
            });
        }

        let digest = normalize_sha256_hex(raw_hash)?;
        if let Some(existing) = map.insert(filename.to_string(), digest.clone())
            && existing != digest
        {
            return Err(FetchError::InvalidDigest(format!(
                "line {line_no}: conflicting duplicate SHA-256 entry for '{filename}'"
            )));
        }
    }
    Ok(map)
}

/// Loads a `SHA256SUMS.txt` file refusing symlinks (`O_NOFOLLOW`) and looks up `filename`.
pub fn lookup_sha256sum_in_file(sums_path: &Path, filename: &str) -> Result<String, FetchError> {
    validate_no_traversal(sums_path).map_err(|e| FetchError::InvalidPath {
        path: sums_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let meta = fs::symlink_metadata(sums_path).map_err(|source| FetchError::Io {
        path: sums_path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(FetchError::SymlinkRefused(sums_path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(FetchError::InvalidPath {
            path: sums_path.display().to_string(),
            reason: "SHA256SUMS path is not a regular file".into(),
        });
    }
    if meta.len() > 1024 * 1024 {
        return Err(FetchError::ArtifactTooLarge {
            path: sums_path.display().to_string(),
            max_bytes: 1024 * 1024,
        });
    }
    let body = fs::read_to_string(sums_path).map_err(|source| FetchError::Io {
        path: sums_path.to_path_buf(),
        source,
    })?;
    let map = parse_sha256sums(&body)?;
    map.get(filename)
        .cloned()
        .ok_or_else(|| FetchError::ChecksumEntryMissing(filename.to_string()))
}

/// Verifies `path` against `expected_hex` (refusing symlinks & traversal via `O_NOFOLLOW`).
pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(String, u64), FetchError> {
    let expected = normalize_sha256_hex(expected_hex)?;
    let (actual, bytes) = sha256_file_nofollow(path)?;
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(FetchError::ChecksumMismatch {
            path: path.display().to_string(),
            expected,
            actual,
        });
    }
    Ok((actual, bytes))
}

/// Returns true if `path` looks like a tar/owo-pkg archive that must be inspected for safe entries.
#[must_use]
pub fn is_tar_like_archive(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    lower.ends_with(".tar")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.xz")
        || lower.ends_with(".owo-pkg")
}

/// Returns true if `path` looks like a zip archive.
#[must_use]
pub fn is_zip_archive(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
}

/// Validates every entry inside a tar / `.owo-pkg` archive using `/usr/bin/tar -tvf` (zero shell):
/// refuses symlinks (`l`), hardlinks (`h`), device/fifo nodes, absolute paths, and `..` traversal.
pub fn inspect_tar_archive_safety(path: &Path) -> Result<usize, FetchError> {
    let output = Command::new("/usr/bin/tar")
        .arg("-tvf")
        .arg(path)
        .output()
        .map_err(|source| FetchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(FetchError::UnsafeArchive {
            archive: path.display().to_string(),
            reason: format!("tar listing failed: {stderr}"),
        });
    }

    let listing = String::from_utf8(output.stdout).map_err(|_| FetchError::UnsafeArchive {
        archive: path.display().to_string(),
        reason: "archive listing contains non-UTF-8 bytes".into(),
    })?;

    let mut count = 0usize;
    for raw_line in listing.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        count += 1;
        let first = line.as_bytes()[0];
        // Allow only regular files ('-') and directories ('d').
        if first != b'-' && first != b'd' {
            return Err(FetchError::UnsafeArchive {
                archive: path.display().to_string(),
                reason: format!(
                    "disallowed entry type '{}' (symlinks, hardlinks, and special nodes are forbidden): {line}",
                    first as char
                ),
            });
        }
        if line.contains(" -> ") || line.contains(" link to ") {
            return Err(FetchError::UnsafeArchive {
                archive: path.display().to_string(),
                reason: format!("link entry forbidden in archive: {line}"),
            });
        }

        // BSD tar -tvf emits 8 whitespace-separated metadata fields before the entry path:
        // perms links owner group size month day time_or_year <path...>
        let entry_path =
            extract_bsd_tar_entry_path(line).ok_or_else(|| FetchError::UnsafeArchive {
                archive: path.display().to_string(),
                reason: format!("could not parse tar entry path: {line}"),
            })?;
        validate_archive_entry_path(path, entry_path)?;
    }

    Ok(count)
}

/// Validates every entry inside a `.zip` archive using `/usr/bin/zipinfo -1` and `-l` (zero shell):
/// refuses symlinks (`l` mode), absolute paths, and `..` traversal.
pub fn inspect_zip_archive_safety(path: &Path) -> Result<usize, FetchError> {
    let output = Command::new("/usr/bin/zipinfo")
        .arg("-l")
        .arg("--")
        .arg(path)
        .output()
        .map_err(|source| FetchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(FetchError::UnsafeArchive {
            archive: path.display().to_string(),
            reason: format!("zipinfo failed: {stderr}"),
        });
    }
    let listing = String::from_utf8(output.stdout).map_err(|_| FetchError::UnsafeArchive {
        archive: path.display().to_string(),
        reason: "zipinfo listing contains non-UTF-8 bytes".into(),
    })?;

    let mut count = 0usize;
    for raw_line in listing.lines() {
        let line = raw_line.trim_end();
        // Skip header ("Archive: ...", "Zip file size: ...") and footer ("N files, ...").
        if !(line.starts_with('-')
            || line.starts_with('d')
            || line.starts_with('l')
            || line.starts_with('b')
            || line.starts_with('c')
            || line.starts_with('p'))
        {
            continue;
        }
        count += 1;
        let first = line.as_bytes()[0];
        if first != b'-' && first != b'd' {
            return Err(FetchError::UnsafeArchive {
                archive: path.display().to_string(),
                reason: format!("disallowed zip entry type '{}': {line}", first as char),
            });
        }
        // zipinfo -l has 9 whitespace-separated columns before path:
        // perms ver os uncomp flags comp method date time <path>
        let entry_path =
            split_after_n_whitespace_fields(line, 9).ok_or_else(|| FetchError::UnsafeArchive {
                archive: path.display().to_string(),
                reason: format!("could not parse zip entry path: {line}"),
            })?;
        validate_archive_entry_path(path, entry_path)?;
    }
    Ok(count)
}

fn extract_bsd_tar_entry_path(line: &str) -> Option<&str> {
    split_after_n_whitespace_fields(line, 8)
}

fn split_after_n_whitespace_fields(line: &str, fields: usize) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut count = 0usize;
    while i < bytes.len() && count < fields {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        count += 1;
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    Some(&line[i..])
}

fn validate_archive_entry_path(archive: &Path, entry: &str) -> Result<(), FetchError> {
    if entry.is_empty() {
        return Err(FetchError::UnsafeArchive {
            archive: archive.display().to_string(),
            reason: "empty archive entry path".into(),
        });
    }
    if entry.starts_with('/') || entry.contains('\\') {
        return Err(FetchError::UnsafeArchive {
            archive: archive.display().to_string(),
            reason: format!("absolute or backslash archive path forbidden: '{entry}'"),
        });
    }
    if entry.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(FetchError::UnsafeArchive {
            archive: archive.display().to_string(),
            reason: format!("control character in archive entry: '{entry}'"),
        });
    }
    for segment in entry.split('/') {
        if segment == ".." {
            return Err(FetchError::UnsafeArchive {
                archive: archive.display().to_string(),
                reason: format!("path traversal ('..') forbidden in archive entry: '{entry}'"),
            });
        }
    }
    Ok(())
}

/// Verifies macOS code signature (`codesign --verify --deep --strict`).
pub fn verify_codesign(path: &Path) -> Result<(), FetchError> {
    let output = Command::new("/usr/bin/codesign")
        .arg("--verify")
        .arg("--deep")
        .arg("--strict")
        .arg("--")
        .arg(path)
        .output()
        .map_err(|source| FetchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(FetchError::VerificationFailed {
            tool: "codesign".into(),
            message: stderr,
        });
    }
    Ok(())
}

/// Verifies Apple notarization staple (`xcrun stapler validate`).
pub fn verify_stapler(path: &Path) -> Result<(), FetchError> {
    let output = Command::new("/usr/bin/xcrun")
        .arg("stapler")
        .arg("validate")
        .arg("--")
        .arg(path)
        .output()
        .map_err(|source| FetchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(FetchError::VerificationFailed {
            tool: "xcrun stapler validate".into(),
            message: detail,
        });
    }
    Ok(())
}

/// Runs the full Zone B3 offline verification gate over `path`.
pub fn verify_artifact(
    path: &Path,
    expected_sha256: &str,
    check_codesign: bool,
    check_stapler: bool,
) -> Result<VerificationReport, FetchError> {
    let (sha256, bytes) = verify_sha256(path, expected_sha256)?;

    let (archive_checked, archive_entry_count) = if is_tar_like_archive(path) {
        (true, inspect_tar_archive_safety(path)?)
    } else if is_zip_archive(path) {
        (true, inspect_zip_archive_safety(path)?)
    } else {
        (false, 0)
    };

    let codesign_verified = if check_codesign {
        verify_codesign(path)?;
        Some(true)
    } else {
        None
    };

    let stapler_verified = if check_stapler {
        verify_stapler(path)?;
        Some(true)
    } else {
        None
    };

    Ok(VerificationReport {
        sha256,
        bytes,
        archive_checked,
        archive_entry_count,
        codesign_verified,
        stapler_verified,
    })
}
