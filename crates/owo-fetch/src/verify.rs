use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use owo_config::validate_no_traversal;
use serde::{Deserialize, Serialize};

use crate::error::FetchError;
use crate::sha256::{constant_time_eq, normalize_sha256_hex, sha256_file_nofollow};
use crate::staging::{StagingDir, default_stage_root};

/// Maximum allowed size of an offline `.sigstore.json` bundle (4 MiB).
const MAX_SLSA_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;

/// Canonical GitHub Actions OIDC issuer pinned in Fulcio X.509 leaf certificates.
pub const GITHUB_ACTIONS_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";

const OWO_WORKSHOP_ORG: &str = "OwO-Workshop";

// Static DER OID byte encodings for RFC 5280 SAN and Sigstore Fulcio X.509 v3 extensions.
const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17
const OID_FULCIO_ISSUER_V1: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x01]; // 1.3.6.1.4.1.57264.1.1
const OID_FULCIO_GH_WORKFLOW_REPO: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x05]; // 1.3.6.1.4.1.57264.1.5
const OID_FULCIO_ISSUER_V2: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x08]; // 1.3.6.1.4.1.57264.1.8
const OID_FULCIO_SOURCE_REPO_URI: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x0C]; // 1.3.6.1.4.1.57264.1.12

fn normalize_owo_repo(repo: &str) -> Result<String, FetchError> {
    let trimmed = repo.trim();
    let slug = trimmed.strip_prefix("OwO-Workshop/").unwrap_or(trimmed);
    if !is_valid_repo_slug(slug) {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "invalid OwO-Workshop repository name '{repo}'"
        )));
    }
    Ok(format!("{OWO_WORKSHOP_ORG}/{slug}"))
}

fn is_valid_repo_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug != "."
        && slug != ".."
        && !slug.contains("..")
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Entitlement policy enforced by Zone B3 offline verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntitlementPolicy {
    /// Zone B1 zero-network runtime: forbids both `com.apple.security.network.client`
    /// and `com.apple.security.network.server`.
    ZoneB1ZeroNetwork,
    /// Zone B1 scoped P2P session runtime (`owo-roomd`): requires `com.apple.security.app-sandbox = true`
    /// and permits ONLY `com.apple.security.app-sandbox`, `com.apple.security.network.client`,
    /// and `com.apple.security.network.server` (zero TCC / zero dangerous entitlements).
    ZoneB1ScopedP2p,
    /// Zone B2 isolated fetcher (`owo-fetch`): requires `com.apple.security.app-sandbox = true`
    /// and permits ONLY `com.apple.security.app-sandbox` and `com.apple.security.network.client`.
    ZoneB2Fetcher,
}

impl EntitlementPolicy {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZoneB1ZeroNetwork => "zone-b1",
            Self::ZoneB1ScopedP2p => "zone-b1-p2p",
            Self::ZoneB2Fetcher => "zone-b2",
        }
    }

    /// Parses a CLI policy name (`zone-b1`, `zone-b1-p2p`, or `zone-b2`).
    pub fn parse(raw: &str) -> Result<Self, FetchError> {
        match raw.trim() {
            "zone-b1" => Ok(Self::ZoneB1ZeroNetwork),
            "zone-b1-p2p" => Ok(Self::ZoneB1ScopedP2p),
            "zone-b2" => Ok(Self::ZoneB2Fetcher),
            other => Err(FetchError::VerificationFailed {
                tool: "entitlements-policy".into(),
                message: format!(
                    "unknown policy '{other}' (expected 'zone-b1', 'zone-b1-p2p', or 'zone-b2')"
                ),
            }),
        }
    }

    fn is_forbidden(self, entitlement: &str) -> bool {
        match self {
            Self::ZoneB1ZeroNetwork => matches!(
                entitlement,
                "com.apple.security.network.client" | "com.apple.security.network.server"
            ),
            // Explicit allowlist for Zone B1 scoped P2P: app-sandbox + network.client + network.server ONLY (zero TCC).
            Self::ZoneB1ScopedP2p => !matches!(
                entitlement,
                "com.apple.security.app-sandbox"
                    | "com.apple.security.network.client"
                    | "com.apple.security.network.server"
            ),
            // Explicit allowlist for Zone B2: app-sandbox + network.client ONLY (zero TCC).
            Self::ZoneB2Fetcher => !matches!(
                entitlement,
                "com.apple.security.app-sandbox" | "com.apple.security.network.client"
            ),
        }
    }
}

/// Optional Zone B3 verification gates enabled for `verify_artifact`.
#[derive(Debug, Clone, Default)]
pub struct VerificationOptions {
    pub check_codesign: bool,
    pub expected_team_id: Option<String>,
    pub check_stapler: bool,
    pub slsa_bundle: Option<PathBuf>,
    pub slsa_repo: Option<String>,
    pub entitlement_policy: Option<EntitlementPolicy>,
    pub stage_root: Option<PathBuf>,
}

/// Result of Zone B3 offline artifact verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport {
    pub sha256: String,
    pub bytes: u64,
    pub archive_checked: bool,
    pub archive_entry_count: usize,
    pub codesign_verified: Option<bool>,
    pub team_id_verified: Option<bool>,
    pub stapler_verified: Option<bool>,
    pub slsa_verified: Option<bool>,
    pub entitlements_verified: Option<bool>,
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

/// Extracts a non-adhoc Apple Developer ID `TeamIdentifier` from `codesign -dvv` output.
///
/// Fails closed on ad-hoc signatures (`Signature=adhoc`), non-Developer-ID authorities,
/// duplicate `TeamIdentifier=` lines, `TeamIdentifier=not set`, or missing/malformed IDs.
pub fn parse_codesign_team_id(output: &str) -> Result<String, FetchError> {
    let mut team_id: Option<String> = None;
    let mut has_developer_id_authority = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line == "Signature=adhoc" {
            return Err(FetchError::TeamIdMismatch {
                expected: "Developer ID TeamIdentifier".into(),
                actual: "adhoc".into(),
            });
        }
        if let Some(auth) = line.strip_prefix("Authority=")
            && (auth.starts_with("Developer ID Application:")
                || auth.starts_with("Developer ID Installer:"))
        {
            has_developer_id_authority = true;
        }
        if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            if team_id.is_some() {
                return Err(FetchError::TeamIdMismatch {
                    expected: "single Developer ID TeamIdentifier".into(),
                    actual: "duplicate TeamIdentifier lines".into(),
                });
            }
            team_id = Some(value.trim().to_string());
        }
    }

    if !has_developer_id_authority {
        return Err(FetchError::TeamIdMismatch {
            expected: "Developer ID Authority".into(),
            actual: "missing Developer ID Application/Installer authority".into(),
        });
    }

    let Some(actual) = team_id else {
        return Err(FetchError::TeamIdMismatch {
            expected: "Developer ID TeamIdentifier".into(),
            actual: "missing".into(),
        });
    };
    if actual.is_empty() || actual.eq_ignore_ascii_case("not set") || !is_valid_team_id(&actual) {
        return Err(FetchError::TeamIdMismatch {
            expected: "Developer ID TeamIdentifier".into(),
            actual,
        });
    }
    Ok(actual)
}

fn is_valid_team_id(value: &str) -> bool {
    value.len() == 10
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Verifies macOS code signature (`codesign --verify --deep --strict`) and optionally pins
/// an Apple-anchored Developer ID `TeamIdentifier` (rejecting ad-hoc, non-Developer-ID,
/// and non-matching signatures).
pub fn verify_codesign(path: &Path, expected_team_id: Option<&str>) -> Result<(), FetchError> {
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

    if let Some(expected_raw) = expected_team_id {
        let expected = expected_raw.trim();
        if !is_valid_team_id(expected) {
            return Err(FetchError::TeamIdMismatch {
                expected: expected.to_string(),
                actual:
                    "invalid expected Team ID format (expected 10 uppercase alphanumeric chars)"
                        .into(),
            });
        }

        let details = Command::new("/usr/bin/codesign")
            .arg("-dvv")
            .arg("--")
            .arg(path)
            .output()
            .map_err(|source| FetchError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if !details.status.success() {
            let stderr = String::from_utf8_lossy(&details.stderr).trim().to_string();
            return Err(FetchError::VerificationFailed {
                tool: "codesign -dvv".into(),
                message: stderr,
            });
        }

        // `codesign -dvv` emits signature metadata on stderr.
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&details.stdout),
            String::from_utf8_lossy(&details.stderr)
        );
        let actual = parse_codesign_team_id(&combined)?;
        if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
            return Err(FetchError::TeamIdMismatch {
                expected: expected.to_string(),
                actual,
            });
        }

        // Cryptographically enforce Apple root anchor + Developer ID cert OID + subject.OU.
        let req = format!(
            "=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] \
             and certificate leaf[field.1.2.840.113635.100.6.1.13] \
             and certificate leaf[subject.OU] = \"{expected}\""
        );
        let pinned = Command::new("/usr/bin/codesign")
            .arg("--verify")
            .arg("--deep")
            .arg("--strict")
            .arg("-R")
            .arg(&req)
            .arg("--")
            .arg(path)
            .output()
            .map_err(|source| FetchError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if !pinned.status.success() {
            let stderr = String::from_utf8_lossy(&pinned.stderr).trim().to_string();
            return Err(FetchError::VerificationFailed {
                tool: "codesign -R".into(),
                message: stderr,
            });
        }
    }

    Ok(())
}

/// Lints an Apple XML entitlements plist against `policy` using macOS `/usr/bin/plutil`
/// (fail-closed on forbidden enabled entitlements, missing required sandbox, or malformed plist).
pub fn lint_entitlements_plist(
    plist_xml: &str,
    policy: EntitlementPolicy,
) -> Result<(), FetchError> {
    if plist_xml.trim().is_empty() {
        return match policy {
            EntitlementPolicy::ZoneB1ZeroNetwork => Ok(()),
            EntitlementPolicy::ZoneB1ScopedP2p | EntitlementPolicy::ZoneB2Fetcher => {
                Err(FetchError::ForbiddenEntitlement {
                    entitlement: "missing required com.apple.security.app-sandbox".into(),
                    policy: policy.as_str().to_string(),
                })
            }
        };
    }

    let json_bytes = run_stdin_command(
        "/usr/bin/plutil",
        &["-convert", "json", "-o", "-", "--", "-"],
        plist_xml.as_bytes(),
        "entitlements-lint",
    )?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_bytes).map_err(|e| FetchError::VerificationFailed {
            tool: "entitlements-lint".into(),
            message: format!("plutil JSON output was invalid: {e}"),
        })?;
    let Some(map) = parsed.as_object() else {
        return Err(FetchError::VerificationFailed {
            tool: "entitlements-lint".into(),
            message: "entitlements plist root must be a <dict>".into(),
        });
    };

    for (key, value) in map {
        let explicitly_false = matches!(value, serde_json::Value::Bool(false));
        if !explicitly_false && policy.is_forbidden(key) {
            return Err(FetchError::ForbiddenEntitlement {
                entitlement: key.clone(),
                policy: policy.as_str().to_string(),
            });
        }
    }

    if matches!(
        policy,
        EntitlementPolicy::ZoneB1ScopedP2p | EntitlementPolicy::ZoneB2Fetcher
    ) && !matches!(
        map.get("com.apple.security.app-sandbox"),
        Some(serde_json::Value::Bool(true))
    ) {
        return Err(FetchError::ForbiddenEntitlement {
            entitlement: "missing required com.apple.security.app-sandbox".into(),
            policy: policy.as_str().to_string(),
        });
    }

    Ok(())
}

fn run_stdin_command(
    program: &str,
    args: &[&str],
    stdin_bytes: &[u8],
    tool_name: &str,
) -> Result<Vec<u8>, FetchError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| FetchError::Io {
            path: PathBuf::from(program),
            source,
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .map_err(|source| FetchError::Io {
                path: PathBuf::from(program),
                source,
            })?;
    }
    let output = child.wait_with_output().map_err(|source| FetchError::Io {
        path: PathBuf::from(program),
        source,
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(FetchError::VerificationFailed {
            tool: tool_name.into(),
            message: stderr,
        });
    }
    Ok(output.stdout)
}

/// Extracts embedded entitlements via `codesign -d --entitlements - --xml` and lints them
/// against `policy`.
pub fn verify_entitlements(path: &Path, policy: EntitlementPolicy) -> Result<(), FetchError> {
    let output = Command::new("/usr/bin/codesign")
        .arg("-d")
        .arg("--entitlements")
        .arg("-")
        .arg("--xml")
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
            tool: "codesign --entitlements".into(),
            message: stderr,
        });
    }
    let plist_xml =
        String::from_utf8(output.stdout).map_err(|_| FetchError::VerificationFailed {
            tool: "codesign --entitlements".into(),
            message: "codesign emitted non-UTF-8 entitlements XML".into(),
        })?;
    lint_entitlements_plist(&plist_xml, policy)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigstoreBundle {
    media_type: String,
    verification_material: SigstoreVerificationMaterial,
    dsse_envelope: DsseEnvelope,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigstoreVerificationMaterial {
    certificate: Option<RawBytesHolder>,
    x509_certificate_chain: Option<X509CertificateChain>,
    tlog_entries: Vec<TlogEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct X509CertificateChain {
    certificates: Vec<RawBytesHolder>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBytesHolder {
    raw_bytes: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogEntry {
    log_id: Option<TlogLogId>,
    inclusion_promise: Option<TlogInclusionPromise>,
    inclusion_proof: Option<TlogInclusionProof>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogLogId {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogInclusionPromise {
    signed_entry_timestamp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogInclusionProof {
    root_hash: String,
    tree_size: serde_json::Value,
    checkpoint: Option<TlogCheckpoint>,
}

#[derive(Deserialize)]
struct TlogCheckpoint {
    envelope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsseEnvelope {
    payload_type: String,
    payload: String,
    signatures: Vec<DsseSignature>,
}

#[derive(Deserialize)]
struct DsseSignature {
    sig: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InTotoStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<InTotoSubject>,
    predicate_type: String,
    predicate: serde_json::Value,
}

#[derive(Deserialize)]
struct InTotoSubject {
    digest: BTreeMap<String, String>,
}

/// Verifies an offline SLSA Sigstore `.sigstore.json` bundle file against `expected_sha256`,
/// pinning Fulcio GitHub Actions OIDC issuer and any `OwO-Workshop/<repo>` workflow identity
/// (refusing symlinks via `O_NOFOLLOW`, non-blocking against FIFOs, and capping reads at 4 MiB).
pub fn verify_slsa_bundle(bundle_path: &Path, expected_sha256: &str) -> Result<(), FetchError> {
    verify_slsa_bundle_with_repo(bundle_path, expected_sha256, None)
}

/// Verifies an offline SLSA Sigstore `.sigstore.json` bundle file against `expected_sha256`,
/// optionally pinning a specific `OwO-Workshop/<repo>` (accepts `"owo-control"` or
/// `"OwO-Workshop/owo-control"`).
pub fn verify_slsa_bundle_with_repo(
    bundle_path: &Path,
    expected_sha256: &str,
    expected_repo: Option<&str>,
) -> Result<(), FetchError> {
    verify_slsa_bundle_inner(bundle_path, expected_sha256, expected_repo, None)
}

fn verify_slsa_bundle_inner(
    bundle_path: &Path,
    expected_sha256: &str,
    expected_repo: Option<&str>,
    stage_root: Option<&Path>,
) -> Result<(), FetchError> {
    validate_no_traversal(bundle_path).map_err(|e| FetchError::InvalidPath {
        path: bundle_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let c_path =
        CString::new(bundle_path.as_os_str().as_bytes()).map_err(|_| FetchError::InvalidPath {
            path: bundle_path.display().to_string(),
            reason: "bundle path contains interior NUL".into(),
        })?;
    // SAFETY: `c_path` is NUL-terminated; O_NOFOLLOW atomically refuses symlinks and O_NONBLOCK avoids FIFO hangs.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(FetchError::SymlinkRefused(bundle_path.to_path_buf()));
        }
        return Err(FetchError::Io {
            path: bundle_path.to_path_buf(),
            source: err,
        });
    }
    // SAFETY: `raw_fd` is newly opened and uniquely owned here.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let meta = file.metadata().map_err(|source| FetchError::Io {
        path: bundle_path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(FetchError::InvalidPath {
            path: bundle_path.display().to_string(),
            reason: "SLSA bundle path is not a regular file".into(),
        });
    }
    if meta.len() > MAX_SLSA_BUNDLE_BYTES {
        return Err(FetchError::ArtifactTooLarge {
            path: bundle_path.display().to_string(),
            max_bytes: MAX_SLSA_BUNDLE_BYTES,
        });
    }

    let mut body = String::new();
    file.take(MAX_SLSA_BUNDLE_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|source| FetchError::Io {
            path: bundle_path.to_path_buf(),
            source,
        })?;
    if body.len() as u64 > MAX_SLSA_BUNDLE_BYTES {
        return Err(FetchError::ArtifactTooLarge {
            path: bundle_path.display().to_string(),
            max_bytes: MAX_SLSA_BUNDLE_BYTES,
        });
    }
    verify_slsa_bundle_str_inner(&body, expected_sha256, expected_repo, stage_root)
}

/// Verifies an offline SLSA Sigstore `.sigstore.json` bundle JSON document against
/// `expected_sha256`, pinning Fulcio GitHub Actions OIDC issuer and `OwO-Workshop/*` identity.
pub fn verify_slsa_bundle_str(bundle_json: &str, expected_sha256: &str) -> Result<(), FetchError> {
    verify_slsa_bundle_str_with_repo(bundle_json, expected_sha256, None)
}

/// Verifies an offline SLSA Sigstore `.sigstore.json` bundle JSON document against
/// `expected_sha256` and an optional pinned `OwO-Workshop/<repo>` (fail-closed on malformed
/// structure, missing verification material, Fulcio OIDC issuer / workflow identity mismatch,
/// invalid DSSE cryptographic signature, non-SLSA predicate, or subject SHA-256 mismatch).
pub fn verify_slsa_bundle_str_with_repo(
    bundle_json: &str,
    expected_sha256: &str,
    expected_repo: Option<&str>,
) -> Result<(), FetchError> {
    verify_slsa_bundle_str_inner(bundle_json, expected_sha256, expected_repo, None)
}

fn verify_slsa_bundle_str_inner(
    bundle_json: &str,
    expected_sha256: &str,
    expected_repo: Option<&str>,
    stage_root: Option<&Path>,
) -> Result<(), FetchError> {
    // shortcut: verifies Fulcio leaf X.509 OIDC issuer + OwO-Workshop/<repo> workflow SAN/extensions + DSSE PAE cryptographic signature + Rekor tlogEntry structure + in-toto SLSA subject SHA-256; upgrade to pinned Fulcio root CA chain & Rekor Merkle inclusion proof verification once an offline Sigstore TUF trusted root is bundled.
    let expected = normalize_sha256_hex(expected_sha256)?;
    let pinned_repo = expected_repo.map(normalize_owo_repo).transpose()?;
    let bundle: SigstoreBundle = serde_json::from_str(bundle_json)
        .map_err(|e| FetchError::SlsaVerificationFailed(format!("invalid bundle JSON: {e}")))?;

    if !matches!(
        bundle.media_type.as_str(),
        "application/vnd.dev.sigstore.bundle+json;version=0.1"
            | "application/vnd.dev.sigstore.bundle+json;version=0.2"
            | "application/vnd.dev.sigstore.bundle.v0.3+json"
    ) {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unsupported Sigstore bundle mediaType '{}'",
            bundle.media_type
        )));
    }

    let cert_b64 = bundle
        .verification_material
        .certificate
        .as_ref()
        .map(|c| c.raw_bytes.as_str())
        .or_else(|| {
            bundle
                .verification_material
                .x509_certificate_chain
                .as_ref()
                .and_then(|chain| chain.certificates.first())
                .map(|c| c.raw_bytes.as_str())
        })
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed(
                "verificationMaterial missing certificate or x509CertificateChain".into(),
            )
        })?;
    let cert_bytes = decode_base64(cert_b64).map_err(|e| {
        FetchError::SlsaVerificationFailed(format!("invalid certificate base64: {e}"))
    })?;
    if cert_bytes.is_empty() {
        return Err(FetchError::SlsaVerificationFailed(
            "verificationMaterial certificate is empty".into(),
        ));
    }

    verify_fulcio_cert_identity(&cert_bytes, pinned_repo.as_deref())?;

    if bundle.verification_material.tlog_entries.is_empty() {
        return Err(FetchError::SlsaVerificationFailed(
            "verificationMaterial missing non-empty tlogEntries".into(),
        ));
    }
    let all_tlogs_valid = bundle
        .verification_material
        .tlog_entries
        .iter()
        .all(|entry| {
            let key_id_ok = entry
                .log_id
                .as_ref()
                .is_some_and(|l| decode_base64(&l.key_id).is_ok_and(|b| !b.is_empty()));
            let promise_ok = entry.inclusion_promise.as_ref().is_some_and(|p| {
                decode_base64(&p.signed_entry_timestamp).is_ok_and(|b| !b.is_empty())
            });
            let proof_ok = entry.inclusion_proof.as_ref().is_some_and(|p| {
                decode_base64(&p.root_hash).is_ok_and(|b| !b.is_empty())
                    && !p.tree_size.is_null()
                    && p.checkpoint
                        .as_ref()
                        .is_some_and(|c| !c.envelope.trim().is_empty())
            });
            key_id_ok && (promise_ok || proof_ok)
        });
    if !all_tlogs_valid {
        return Err(FetchError::SlsaVerificationFailed(
            "tlogEntries contains an entry lacking valid logId.keyId or inclusionPromise/inclusionProof"
                .into(),
        ));
    }

    let dsse = &bundle.dsse_envelope;
    if dsse.payload_type != "application/vnd.in-toto+json" {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unexpected dsseEnvelope.payloadType '{}'",
            dsse.payload_type
        )));
    }
    if dsse.signatures.is_empty() {
        return Err(FetchError::SlsaVerificationFailed(
            "dsseEnvelope missing non-empty signatures".into(),
        ));
    }

    let mut decoded_sigs = Vec::with_capacity(dsse.signatures.len());
    for sig_entry in &dsse.signatures {
        let sig_bytes = decode_base64(&sig_entry.sig).map_err(|e| {
            FetchError::SlsaVerificationFailed(format!(
                "invalid dsseEnvelope signature base64: {e}"
            ))
        })?;
        if sig_bytes.is_empty() {
            return Err(FetchError::SlsaVerificationFailed(
                "dsseEnvelope signature is empty".into(),
            ));
        }
        decoded_sigs.push(sig_bytes);
    }

    let payload_bytes = decode_base64(&dsse.payload).map_err(|e| {
        FetchError::SlsaVerificationFailed(format!("invalid dsseEnvelope payload base64: {e}"))
    })?;

    verify_dsse_signatures_with_openssl(
        &cert_bytes,
        &dsse.payload_type,
        &payload_bytes,
        &decoded_sigs,
        stage_root,
    )?;

    let statement: InTotoStatement = serde_json::from_slice(&payload_bytes).map_err(|e| {
        FetchError::SlsaVerificationFailed(format!(
            "dsseEnvelope payload is not valid in-toto JSON: {e}"
        ))
    })?;

    if !matches!(
        statement.statement_type.as_str(),
        "https://in-toto.io/Statement/v1" | "https://in-toto.io/Statement/v0.1"
    ) {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unsupported in-toto statement _type '{}'",
            statement.statement_type
        )));
    }
    if !matches!(
        statement.predicate_type.as_str(),
        "https://slsa.dev/provenance/v1" | "https://slsa.dev/provenance/v0.2"
    ) {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unsupported SLSA predicateType '{}'",
            statement.predicate_type
        )));
    }
    if !statement.predicate.is_object() {
        return Err(FetchError::SlsaVerificationFailed(
            "in-toto statement missing predicate object".into(),
        ));
    }
    if statement.subject.is_empty() {
        return Err(FetchError::SlsaVerificationFailed(
            "in-toto statement missing non-empty subject".into(),
        ));
    }

    let matched = statement.subject.iter().any(|subj| {
        subj.digest
            .get("sha256")
            .and_then(|hex| normalize_sha256_hex(hex).ok())
            .is_some_and(|actual| constant_time_eq(actual.as_bytes(), expected.as_bytes()))
    });
    if !matched {
        return Err(FetchError::SlsaVerificationFailed(
            "no in-toto subject digest.sha256 matches verified artifact SHA-256".into(),
        ));
    }

    Ok(())
}

#[derive(Default)]
struct FulcioCertIdentity {
    san_seen: bool,
    san_uris: Vec<String>,
    issuer_v1: Option<String>,
    issuer_v2: Option<String>,
    github_workflow_repo: Option<String>,
    source_repo_uri: Option<String>,
}

/// Verifies Fulcio OIDC issuer (`https://token.actions.githubusercontent.com`) and
/// `OwO-Workshop/<repo>` GitHub Actions workflow identity in the DER X.509 leaf certificate.
fn verify_fulcio_cert_identity(
    cert_der: &[u8],
    expected_repo: Option<&str>,
) -> Result<(), FetchError> {
    let extracted = parse_fulcio_cert_identity(cert_der).map_err(|e| {
        FetchError::SlsaVerificationFailed(format!("failed to parse X.509 Fulcio extensions: {e}"))
    })?;

    if let (Some(v1), Some(v2)) = (&extracted.issuer_v1, &extracted.issuer_v2)
        && v1 != v2
    {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "conflicting Fulcio OIDC issuer extensions: v1='{v1}' vs v2='{v2}'"
        )));
    }
    let actual_issuer = extracted
        .issuer_v2
        .as_deref()
        .or(extracted.issuer_v1.as_deref())
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed(
                "leaf certificate missing Fulcio OIDC issuer extension (1.3.6.1.4.1.57264.1.8/.1)"
                    .into(),
            )
        })?;
    if actual_issuer != GITHUB_ACTIONS_OIDC_ISSUER {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "Fulcio OIDC issuer mismatch: expected '{GITHUB_ACTIONS_OIDC_ISSUER}', got '{actual_issuer}'"
        )));
    }

    if extracted.san_uris.len() != 1 {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "leaf certificate SAN must contain exactly 1 URI (found {})",
            extracted.san_uris.len()
        )));
    }
    let san_repo = parse_github_workflow_san_repo(&extracted.san_uris[0]).ok_or_else(|| {
        FetchError::SlsaVerificationFailed(
            "leaf certificate SAN missing OwO-Workshop/<repo> GitHub Actions workflow URI".into(),
        )
    })?;

    // For org-shared reusable workflows in OwO-Workshop/.github, the calling repository is
    // proven by Fulcio's sourceRepositoryURI (1.3.6.1.4.1.57264.1.12) or githubWorkflowRepository (.5).
    let effective_repo = if san_repo == format!("{OWO_WORKSHOP_ORG}/.github") {
        let from_src = extracted
            .source_repo_uri
            .as_deref()
            .and_then(|u| u.strip_prefix("https://github.com/"))
            .map(normalize_owo_repo)
            .transpose()?;
        let from_wf = extracted
            .github_workflow_repo
            .as_deref()
            .map(normalize_owo_repo)
            .transpose()?;
        from_src.or(from_wf).ok_or_else(|| {
            FetchError::SlsaVerificationFailed(
                "reusable OwO-Workshop/.github workflow cert missing Fulcio sourceRepositoryURI / githubWorkflowRepository"
                    .into(),
            )
        })?
    } else {
        san_repo
    };

    if let Some(expected) = expected_repo
        && effective_repo != expected
    {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "Fulcio workflow repository mismatch: expected '{expected}', got '{effective_repo}'"
        )));
    }

    if let Some(wf_repo) = extracted.github_workflow_repo.as_deref()
        && wf_repo != effective_repo
    {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "Fulcio githubWorkflowRepository '{wf_repo}' disagrees with repository '{effective_repo}'"
        )));
    }
    if let Some(src_uri) = extracted.source_repo_uri.as_deref() {
        let expected_uri = format!("https://github.com/{effective_repo}");
        if src_uri != expected_uri {
            return Err(FetchError::SlsaVerificationFailed(format!(
                "Fulcio sourceRepositoryURI '{src_uri}' disagrees with repository '{expected_uri}'"
            )));
        }
    }

    Ok(())
}

/// Parses a GitHub Actions workflow SAN URI of the form
/// `https://github.com/OwO-Workshop/<repo>/.github/workflows/<workflow>@refs/<ref>`
/// and returns `"OwO-Workshop/<repo>"`.
fn parse_github_workflow_san_repo(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("https://github.com/")?;
    let (owner, after_owner) = rest.split_once('/')?;
    if owner != OWO_WORKSHOP_ORG {
        return None;
    }
    let (repo, after_repo) = after_owner.split_once('/')?;
    if !is_valid_repo_slug(repo) {
        return None;
    }
    let workflow_and_ref = after_repo.strip_prefix(".github/workflows/")?;
    let (workflow_path, git_ref) = workflow_and_ref.split_once("@refs/")?;
    if workflow_path.is_empty()
        || workflow_path.contains("..")
        || workflow_path.chars().any(char::is_whitespace)
        || git_ref.is_empty()
        || git_ref.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

fn parse_fulcio_cert_identity(cert_der: &[u8]) -> Result<FulcioCertIdentity, &'static str> {
    let (cert_tag, cert_val, trailing) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !trailing.is_empty() {
        return Err("certificate is not a single DER SEQUENCE");
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return Err("tbsCertificate is not a DER SEQUENCE");
    }

    // Optional [0] EXPLICIT version (present for v3 certs).
    if tbs.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo.
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, rest) = read_der_tlv(tbs)?;
        if tag != expected_tag {
            return Err("unexpected DER tag in tbsCertificate");
        }
        tbs = rest;
    }

    let mut extensions_bytes: Option<&[u8]> = None;
    while !tbs.is_empty() {
        let (tag, val, rest) = read_der_tlv(tbs)?;
        tbs = rest;
        if tag == 0xA3 {
            if !tbs.is_empty() {
                return Err("trailing data after tbsCertificate extensions");
            }
            extensions_bytes = Some(val);
        }
    }

    let mut out = FulcioCertIdentity::default();
    let Some(ext_wrapper) = extensions_bytes else {
        return Ok(out);
    };
    let (seq_tag, mut exts, ext_trail) = read_der_tlv(ext_wrapper)?;
    if seq_tag != 0x30 || !ext_trail.is_empty() {
        return Err("extensions wrapper is not a DER SEQUENCE");
    }

    while !exts.is_empty() {
        let (ext_tag, mut ext_body, rest) = read_der_tlv(exts)?;
        exts = rest;
        if ext_tag != 0x30 {
            return Err("extension entry is not a DER SEQUENCE");
        }
        let (oid_tag, oid_bytes, after_oid) = read_der_tlv(ext_body)?;
        if oid_tag != 0x06 {
            return Err("extension missing OID");
        }
        ext_body = after_oid;
        if ext_body.first().copied() == Some(0x01) {
            let (_, _, after_crit) = read_der_tlv(ext_body)?;
            ext_body = after_crit;
        }
        let (val_tag, ext_val, after_val) = read_der_tlv(ext_body)?;
        if val_tag != 0x04 || !after_val.is_empty() {
            return Err("extension missing OCTET STRING extnValue");
        }

        match oid_bytes {
            OID_SAN => {
                if out.san_seen {
                    return Err("duplicate SAN extension");
                }
                out.san_seen = true;
                parse_san_uris(ext_val, &mut out.san_uris)?;
            }
            OID_FULCIO_ISSUER_V1 => {
                if out.issuer_v1.is_some() {
                    return Err("duplicate Fulcio issuer v1 extension");
                }
                out.issuer_v1 = Some(decode_der_utf8_or_raw(ext_val)?);
            }
            OID_FULCIO_ISSUER_V2 => {
                if out.issuer_v2.is_some() {
                    return Err("duplicate Fulcio issuer v2 extension");
                }
                out.issuer_v2 = Some(decode_der_utf8_string(ext_val)?);
            }
            OID_FULCIO_GH_WORKFLOW_REPO => {
                if out.github_workflow_repo.is_some() {
                    return Err("duplicate Fulcio githubWorkflowRepository extension");
                }
                out.github_workflow_repo = Some(decode_der_utf8_or_raw(ext_val)?);
            }
            OID_FULCIO_SOURCE_REPO_URI => {
                if out.source_repo_uri.is_some() {
                    return Err("duplicate Fulcio sourceRepositoryURI extension");
                }
                out.source_repo_uri = Some(decode_der_utf8_string(ext_val)?);
            }
            _ => {}
        }
    }

    Ok(out)
}

fn parse_san_uris(san_der: &[u8], out: &mut Vec<String>) -> Result<(), &'static str> {
    let (seq_tag, mut items, trailing) = read_der_tlv(san_der)?;
    if seq_tag != 0x30 || !trailing.is_empty() {
        return Err("SAN extension is not a DER SEQUENCE");
    }
    while !items.is_empty() {
        let (tag, val, rest) = read_der_tlv(items)?;
        items = rest;
        if tag == 0x86 {
            let uri = std::str::from_utf8(val).map_err(|_| "SAN URI is not valid UTF-8")?;
            out.push(uri.to_string());
        }
    }
    Ok(())
}

fn decode_der_utf8_string(bytes: &[u8]) -> Result<String, &'static str> {
    let (tag, val, trailing) = read_der_tlv(bytes)?;
    if tag != 0x0C || !trailing.is_empty() {
        return Err("expected DER UTF8String");
    }
    std::str::from_utf8(val)
        .map(str::to_string)
        .map_err(|_| "invalid UTF-8 in DER UTF8String")
}

fn decode_der_utf8_or_raw(bytes: &[u8]) -> Result<String, &'static str> {
    if bytes.first().copied() == Some(0x0C)
        && let Ok((0x0C, val, trailing)) = read_der_tlv(bytes)
        && trailing.is_empty()
    {
        return std::str::from_utf8(val)
            .map(str::to_string)
            .map_err(|_| "invalid UTF-8 in Fulcio extension");
    }
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| "invalid UTF-8 in Fulcio extension")
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    if input.len() < 2 {
        return Err("truncated DER TLV");
    }
    let tag = input[0];
    if (tag & 0x1f) == 0x1f {
        return Err("high-tag-number DER tags are unsupported");
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else if len_byte == 0x80 {
        return Err("indefinite DER length forbidden");
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err("invalid DER length octets");
        }
        if input[2] == 0 {
            return Err("non-canonical DER length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 128 {
            return Err("non-canonical long DER length");
        }
        (len, 2 + num_octets)
    };
    let body = &input[header_len..];
    if body.len() < len {
        return Err("DER value truncated");
    }
    Ok((tag, &body[..len], &body[len..]))
}

/// Cryptographically verifies at least one DSSE PAE signature against the DER X.509 certificate
/// public key using macOS `/usr/bin/openssl` (zero network, ephemeral `0700` staging dir).
fn verify_dsse_signatures_with_openssl(
    cert_der: &[u8],
    payload_type: &str,
    payload_bytes: &[u8],
    signatures: &[Vec<u8>],
    stage_root_override: Option<&Path>,
) -> Result<(), FetchError> {
    let pubkey_pem = run_stdin_command(
        "/usr/bin/openssl",
        &["x509", "-inform", "DER", "-pubkey", "-noout"],
        cert_der,
        "openssl x509",
    )
    .map_err(|e| {
        FetchError::SlsaVerificationFailed(format!("invalid X.509 DER certificate: {e}"))
    })?;

    // DSSEv1 Pre-Authentication Encoding (PAE):
    // "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut pae = Vec::with_capacity(header.len() + payload_bytes.len());
    pae.extend_from_slice(header.as_bytes());
    pae.extend_from_slice(payload_bytes);

    let stage_root = match stage_root_override {
        Some(dir) => dir.to_path_buf(),
        None => default_stage_root()?,
    };
    let stage = StagingDir::create(&stage_root)?;
    let pubkey_path = stage.path().join("pubkey.pem");
    fs::write(&pubkey_path, &pubkey_pem).map_err(|source| FetchError::Io {
        path: pubkey_path.clone(),
        source,
    })?;
    fs::set_permissions(&pubkey_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        FetchError::Io {
            path: pubkey_path.clone(),
            source,
        }
    })?;

    for (idx, sig) in signatures.iter().enumerate() {
        let sig_path = stage.path().join(format!("sig-{idx}.bin"));
        fs::write(&sig_path, sig).map_err(|source| FetchError::Io {
            path: sig_path.clone(),
            source,
        })?;
        fs::set_permissions(&sig_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            FetchError::Io {
                path: sig_path.clone(),
                source,
            }
        })?;

        let pubkey_arg = pubkey_path.to_str().ok_or_else(|| {
            FetchError::SlsaVerificationFailed("non-UTF-8 staging pubkey path".into())
        })?;
        let sig_arg = sig_path.to_str().ok_or_else(|| {
            FetchError::SlsaVerificationFailed("non-UTF-8 staging signature path".into())
        })?;

        if run_stdin_command(
            "/usr/bin/openssl",
            &[
                "dgst",
                "-sha256",
                "-verify",
                pubkey_arg,
                "-signature",
                sig_arg,
            ],
            &pae,
            "openssl dgst -verify",
        )
        .is_ok()
        {
            return Ok(());
        }
    }

    Err(FetchError::SlsaVerificationFailed(
        "DSSE signature cryptographic verification failed against leaf X.509 certificate".into(),
    ))
}

fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err("unexpected padding before end");
        }
        if pad2 && !pad3 {
            return Err("invalid base64 padding");
        }
        let v2 = if pad2 { 0 } else { decode_b64_char(chunk[2])? };
        let v3 = if pad3 { 0 } else { decode_b64_char(chunk[3])? };

        out.push((v0 << 2) | (v1 >> 4));
        if !pad2 {
            out.push((v1 << 4) | (v2 >> 2));
        } else if (v1 & 0x0f) != 0 {
            return Err("non-zero trailing base64 bits");
        }
        if !pad3 {
            out.push((v2 << 6) | v3);
        } else if !pad2 && (v2 & 0x03) != 0 {
            return Err("non-zero trailing base64 bits");
        }
    }
    Ok(out)
}

fn decode_b64_char(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character"),
    }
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
    opts: &VerificationOptions,
) -> Result<VerificationReport, FetchError> {
    let (sha256, bytes) = verify_sha256(path, expected_sha256)?;

    let (archive_checked, archive_entry_count) = if is_tar_like_archive(path) {
        (true, inspect_tar_archive_safety(path)?)
    } else if is_zip_archive(path) {
        (true, inspect_zip_archive_safety(path)?)
    } else {
        (false, 0)
    };

    let (codesign_verified, team_id_verified) =
        if opts.check_codesign || opts.expected_team_id.is_some() {
            verify_codesign(path, opts.expected_team_id.as_deref())?;
            (Some(true), opts.expected_team_id.as_ref().map(|_| true))
        } else {
            (None, None)
        };

    let stapler_verified = if opts.check_stapler {
        verify_stapler(path)?;
        Some(true)
    } else {
        None
    };

    let slsa_verified = if let Some(bundle_path) = opts.slsa_bundle.as_deref() {
        verify_slsa_bundle_inner(
            bundle_path,
            &sha256,
            opts.slsa_repo.as_deref(),
            opts.stage_root.as_deref(),
        )?;
        Some(true)
    } else if opts.slsa_repo.is_some() {
        return Err(FetchError::SlsaVerificationFailed(
            "--slsa-repo requires --slsa-bundle".into(),
        ));
    } else {
        None
    };

    let entitlements_verified = if let Some(policy) = opts.entitlement_policy {
        verify_entitlements(path, policy)?;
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
        team_id_verified,
        stapler_verified,
        slsa_verified,
        entitlements_verified,
    })
}
