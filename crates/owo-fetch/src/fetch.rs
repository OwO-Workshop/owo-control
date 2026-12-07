use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use owo_config::{ensure_secure_dir, validate_no_traversal};
use serde::Serialize;

use crate::allowlist::ValidatedUrl;
use crate::error::FetchError;
use crate::sha256::{MAX_ARTIFACT_BYTES, normalize_sha256_hex};
use crate::staging::{StagingDir, default_stage_root};
use crate::verify::{
    EntitlementPolicy, VerificationOptions, VerificationReport, lookup_sha256sum_in_file,
    verify_artifact,
};

/// Source of an artifact for `owo-fetch`.
#[derive(Debug, Clone)]
pub enum FetchSource {
    /// Offline air-gap local file (`.owo-pkg`, `.dmg`, `.tar.gz`, etc.).
    FromFile(PathBuf),
    /// Allowlisted HTTPS URL fetched via `/usr/bin/curl` (TLS 1.3 only, explicit argv).
    HttpsUrl(String),
}

/// Pinned SHA-256 expectation (required; fail closed if absent).
#[derive(Debug, Clone)]
pub enum DigestSpec {
    Hex(String),
    Sha256SumsFile(PathBuf),
}

/// Request options for `run_fetch`.
#[derive(Debug, Clone)]
pub struct FetchRequest {
    pub source: FetchSource,
    pub digest: DigestSpec,
    pub output_path: Option<PathBuf>,
    pub stage_root: Option<PathBuf>,
    pub verify_codesign: bool,
    pub expected_team_id: Option<String>,
    pub verify_stapler: bool,
    pub slsa_bundle: Option<PathBuf>,
    pub slsa_repo: Option<String>,
    pub entitlement_policy: Option<EntitlementPolicy>,
}

/// Structured result emitted by `owo-fetch` (`--json` or human summary).
#[derive(Debug, Clone, Serialize)]
pub struct FetchReport {
    pub mode: String,
    pub source: String,
    pub effective_url: Option<String>,
    pub output_path: PathBuf,
    pub verification: VerificationReport,
}

/// Executes an offline (`--from-file`) or allowlisted HTTPS (`--url`) fetch + Zone B3 verification.
pub fn run_fetch(req: &FetchRequest) -> Result<FetchReport, FetchError> {
    let stage_root = match &req.stage_root {
        Some(dir) => dir.clone(),
        None => default_stage_root()?,
    };
    let mut stage = StagingDir::create(&stage_root)?;
    let verify_opts = VerificationOptions {
        check_codesign: req.verify_codesign,
        expected_team_id: req.expected_team_id.clone(),
        check_stapler: req.verify_stapler,
        slsa_bundle: req.slsa_bundle.clone(),
        slsa_repo: req.slsa_repo.clone(),
        entitlement_policy: req.entitlement_policy,
        stage_root: Some(stage_root.clone()),
    };

    match &req.source {
        FetchSource::FromFile(input_path) => {
            validate_no_traversal(input_path).map_err(|e| FetchError::InvalidPath {
                path: input_path.display().to_string(),
                reason: e.to_string(),
            })?;
            let leaf = input_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| FetchError::InvalidPath {
                    path: input_path.display().to_string(),
                    reason: "input file has no valid UTF-8 filename".into(),
                })?;

            let expected = resolve_expected_digest(&req.digest, leaf)?;
            let staged_path = stage.path().join(leaf);
            copy_regular_file_nofollow(input_path, &staged_path)?;

            let verification = verify_artifact(&staged_path, &expected, &verify_opts)?;

            let final_path =
                commit_staged_artifact(&staged_path, req.output_path.as_deref(), &mut stage)?;
            Ok(FetchReport {
                mode: "air-gap-file".into(),
                source: input_path.display().to_string(),
                effective_url: None,
                output_path: final_path,
                verification,
            })
        }
        FetchSource::HttpsUrl(raw_url) => {
            let validated = ValidatedUrl::parse(raw_url)?;
            let leaf = validated.leaf_filename()?;
            let expected = resolve_expected_digest(&req.digest, &leaf)?;

            let staged_path = stage.path().join(&leaf);
            let effective_url = download_via_macos_curl(&validated, &staged_path)?;

            // Enforce that every HTTP redirect stayed strictly inside the Zone B2 allowlist!
            let _ = ValidatedUrl::parse(&effective_url).map_err(|err| {
                let _ = fs::remove_file(&staged_path);
                FetchError::DisallowedUrl {
                    url: effective_url.clone(),
                    reason: format!("redirect escaped Zone B2 allowlist: {err}"),
                }
            })?;

            let verification = verify_artifact(&staged_path, &expected, &verify_opts)?;

            let final_path =
                commit_staged_artifact(&staged_path, req.output_path.as_deref(), &mut stage)?;
            Ok(FetchReport {
                mode: "https-tls13".into(),
                source: validated.as_str().to_string(),
                effective_url: Some(effective_url),
                output_path: final_path,
                verification,
            })
        }
    }
}

fn resolve_expected_digest(spec: &DigestSpec, leaf: &str) -> Result<String, FetchError> {
    match spec {
        DigestSpec::Hex(hex) => normalize_sha256_hex(hex),
        DigestSpec::Sha256SumsFile(path) => lookup_sha256sum_in_file(path, leaf),
    }
}

/// Copies a non-symlink regular file into `dst` (`0600`, bounded by `MAX_ARTIFACT_BYTES`).
fn copy_regular_file_nofollow(src: &Path, dst: &Path) -> Result<(), FetchError> {
    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|_| FetchError::InvalidPath {
        path: src.display().to_string(),
        reason: "source path contains interior NUL".into(),
    })?;
    // SAFETY: `c_src` is NUL-terminated; O_NOFOLLOW atomically refuses symlinks.
    let raw_fd = unsafe {
        libc::open(
            c_src.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(FetchError::SymlinkRefused(src.to_path_buf()));
        }
        return Err(FetchError::Io {
            path: src.to_path_buf(),
            source: err,
        });
    }
    // SAFETY: `raw_fd` is newly opened and uniquely owned here.
    let mut reader = unsafe { File::from_raw_fd(raw_fd) };
    let meta = reader.metadata().map_err(|source| FetchError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(FetchError::InvalidPath {
            path: src.display().to_string(),
            reason: "source is not a regular file".into(),
        });
    }
    if meta.len() > MAX_ARTIFACT_BYTES {
        return Err(FetchError::ArtifactTooLarge {
            path: src.display().to_string(),
            max_bytes: MAX_ARTIFACT_BYTES,
        });
    }

    let c_dst = CString::new(dst.as_os_str().as_bytes()).map_err(|_| FetchError::InvalidPath {
        path: dst.display().to_string(),
        reason: "destination path contains interior NUL".into(),
    })?;
    // SAFETY: `c_dst` is NUL-terminated; O_CREAT | O_EXCL | O_NOFOLLOW guarantees a fresh 0600 file.
    let dst_fd = unsafe {
        libc::open(
            c_dst.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if dst_fd < 0 {
        return Err(FetchError::Io {
            path: dst.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `dst_fd` is newly created and uniquely owned here.
    let mut writer = unsafe { File::from_raw_fd(dst_fd) };
    writer
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|source| FetchError::Io {
            path: dst.to_path_buf(),
            source,
        })?;

    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).map_err(|source| FetchError::Io {
            path: src.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_ARTIFACT_BYTES {
            return Err(FetchError::ArtifactTooLarge {
                path: src.display().to_string(),
                max_bytes: MAX_ARTIFACT_BYTES,
            });
        }
        writer
            .write_all(&buf[..n])
            .map_err(|source| FetchError::Io {
                path: dst.to_path_buf(),
                source,
            })?;
    }
    writer.sync_all().map_err(|source| FetchError::Io {
        path: dst.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Invokes macOS `/usr/bin/curl` directly with explicit argv (zero shell, TLS 1.3 only, HTTPS only).
fn download_via_macos_curl(url: &ValidatedUrl, staged_path: &Path) -> Result<String, FetchError> {
    let output = Command::new("/usr/bin/curl")
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--tlsv1.3")
        .arg("--fail")
        .arg("--silent")
        .arg("--show-error")
        .arg("--location")
        .arg("--max-redirs")
        .arg("5")
        .arg("--max-filesize")
        .arg(MAX_ARTIFACT_BYTES.to_string())
        .arg("--connect-timeout")
        .arg("15")
        .arg("--max-time")
        .arg("300")
        .arg("--write-out")
        .arg("%{url_effective}")
        .arg("--output")
        .arg(staged_path)
        .arg("--")
        .arg(url.as_str())
        .output()
        .map_err(|source| FetchError::Io {
            path: PathBuf::from("/usr/bin/curl"),
            source,
        })?;

    if !output.status.success() {
        let _ = fs::remove_file(staged_path);
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(FetchError::DownloadFailed(stderr));
    }

    fs::set_permissions(staged_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        FetchError::Io {
            path: staged_path.to_path_buf(),
            source,
        }
    })?;

    let effective = String::from_utf8(output.stdout)
        .map_err(|_| FetchError::DownloadFailed("curl returned non-UTF-8 effective URL".into()))?
        .trim()
        .to_string();
    Ok(effective)
}

fn commit_staged_artifact(
    staged_path: &Path,
    output_path: Option<&Path>,
    stage: &mut StagingDir,
) -> Result<PathBuf, FetchError> {
    let Some(target) = output_path else {
        stage.keep();
        return Ok(staged_path.to_path_buf());
    };

    validate_no_traversal(target).map_err(|e| FetchError::InvalidPath {
        path: target.display().to_string(),
        reason: e.to_string(),
    })?;
    if let Ok(meta) = fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        return Err(FetchError::SymlinkRefused(target.to_path_buf()));
    }
    let parent = target.parent().ok_or_else(|| FetchError::InvalidPath {
        path: target.display().to_string(),
        reason: "output path has no parent directory".into(),
    })?;
    ensure_secure_dir(parent).map_err(|e| FetchError::InvalidPath {
        path: parent.display().to_string(),
        reason: e.to_string(),
    })?;

    // Try fast atomic rename first; if cross-filesystem, copy into sibling temp in target's parent + atomic rename.
    match fs::rename(staged_path, target) {
        Ok(()) => Ok(target.to_path_buf()),
        Err(_) => {
            let tmp_sibling = parent.join(format!(".owo-fetch-commit.{}.tmp", std::process::id()));
            let _ = fs::remove_file(&tmp_sibling);
            copy_regular_file_nofollow(staged_path, &tmp_sibling)?;
            if let Err(source) = fs::rename(&tmp_sibling, target) {
                let _ = fs::remove_file(&tmp_sibling);
                return Err(FetchError::Io {
                    path: target.to_path_buf(),
                    source,
                });
            }
            Ok(target.to_path_buf())
        }
    }
}

/// Structured result emitted by `owo-fetch check-release <repo> [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseCheckReport {
    pub repo: String,
    pub latest_tag: Option<String>,
    pub release_url: String,
}

/// Validates a short `OwO-Workshop` repository slug (`^[a-z0-9][a-z0-9_-]{0,63}$`).
pub fn validate_owo_repo_name(raw: &str) -> Result<String, FetchError> {
    let trimmed = raw.trim();
    let slug = trimmed.strip_prefix("OwO-Workshop/").unwrap_or(trimmed);
    let valid = !slug.is_empty()
        && slug.len() <= 64
        && slug.as_bytes()[0].is_ascii_alphanumeric()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    if !valid {
        return Err(FetchError::DisallowedUrl {
            url: raw.to_string(),
            reason: "repository slug must be lowercase ASCII [a-z0-9_-] (max 64 chars)".into(),
        });
    }
    Ok(slug.to_string())
}

/// Extracts a safe release tag from a validated `https://github.com/OwO-Workshop/<repo>/releases/tag/<tag>` URL.
#[must_use]
pub fn parse_release_tag_from_url(effective_url: &str, expected_repo: &str) -> Option<String> {
    let validated = ValidatedUrl::parse(effective_url).ok()?;
    if validated.host() != "github.com" {
        return None;
    }
    let expected_prefix = format!("/OwO-Workshop/{expected_repo}/releases/tag/");
    let tag = validated.path().strip_prefix(&expected_prefix)?;
    if tag.is_empty()
        || tag.len() > 64
        || tag.contains('/')
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return None;
    }
    Some(tag.to_string())
}

/// Checks the latest tagged GitHub Release for an allowlisted `OwO-Workshop/<repo>` via TLS 1.3
/// HEAD redirect (`https://github.com/OwO-Workshop/<repo>/releases/latest`).
pub fn check_latest_release(repo_raw: &str) -> Result<ReleaseCheckReport, FetchError> {
    let repo = validate_owo_repo_name(repo_raw)?;
    let url = ValidatedUrl::parse(&format!(
        "https://github.com/OwO-Workshop/{repo}/releases/latest"
    ))?;

    let output = Command::new("/usr/bin/curl")
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--tlsv1.3")
        .arg("--head")
        .arg("--silent")
        .arg("--show-error")
        .arg("--location")
        .arg("--max-redirs")
        .arg("5")
        .arg("--connect-timeout")
        .arg("10")
        .arg("--max-time")
        .arg("20")
        .arg("--output")
        .arg("/dev/null")
        .arg("--write-out")
        .arg("%{url_effective}")
        .arg("--")
        .arg(url.as_str())
        .output()
        .map_err(|source| FetchError::Io {
            path: PathBuf::from("/usr/bin/curl"),
            source,
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(FetchError::DownloadFailed(stderr));
    }

    let effective = String::from_utf8(output.stdout)
        .map_err(|_| FetchError::DownloadFailed("curl returned non-UTF-8 effective URL".into()))?
        .trim()
        .to_string();
    let _ = ValidatedUrl::parse(&effective).map_err(|err| FetchError::DisallowedUrl {
        url: effective.clone(),
        reason: format!("release redirect escaped Zone B2 allowlist: {err}"),
    })?;

    let latest_tag = parse_release_tag_from_url(&effective, &repo);
    Ok(ReleaseCheckReport {
        repo: format!("OwO-Workshop/{repo}"),
        latest_tag,
        release_url: effective,
    })
}
