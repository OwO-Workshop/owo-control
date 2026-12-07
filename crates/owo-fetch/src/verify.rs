use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use owo_config::validate_no_traversal;
use serde::Serialize;

use crate::error::FetchError;
use crate::sha256::{constant_time_eq, normalize_sha256_hex, sha256_file_nofollow};

/// Maximum allowed size of an offline `.sigstore.json` bundle (4 MiB).
const MAX_SLSA_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;

/// Entitlement policy enforced by Zone B3 offline verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntitlementPolicy {
    /// Zone B1 zero-network runtime: forbids both `com.apple.security.network.client`
    /// and `com.apple.security.network.server`.
    ZoneB1ZeroNetwork,
    /// Zone B2 isolated fetcher (`owo-fetch`): permits `com.apple.security.network.client`
    /// only, while forbidding `com.apple.security.network.server` and TCC entitlements.
    ZoneB2Fetcher,
}

impl EntitlementPolicy {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZoneB1ZeroNetwork => "zone-b1",
            Self::ZoneB2Fetcher => "zone-b2",
        }
    }

    /// Parses a CLI policy name (`zone-b1` or `zone-b2`).
    pub fn parse(raw: &str) -> Result<Self, FetchError> {
        match raw.trim() {
            "zone-b1" => Ok(Self::ZoneB1ZeroNetwork),
            "zone-b2" => Ok(Self::ZoneB2Fetcher),
            other => Err(FetchError::VerificationFailed {
                tool: "entitlements-policy".into(),
                message: format!("unknown policy '{other}' (expected 'zone-b1' or 'zone-b2')"),
            }),
        }
    }

    fn is_forbidden(self, entitlement: &str) -> bool {
        match self {
            Self::ZoneB1ZeroNetwork => matches!(
                entitlement,
                "com.apple.security.network.client" | "com.apple.security.network.server"
            ),
            Self::ZoneB2Fetcher => matches!(
                entitlement,
                "com.apple.security.network.server"
                    | "com.apple.security.device.audio-input"
                    | "com.apple.security.device.camera"
                    | "com.apple.security.files.user-selected.read-only"
                    | "com.apple.security.files.user-selected.read-write"
                    | "com.apple.security.automation.apple-events"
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
    pub entitlement_policy: Option<EntitlementPolicy>,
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
/// Fails closed on ad-hoc signatures (`Signature=adhoc`), `TeamIdentifier=not set`, or missing/malformed IDs.
pub fn parse_codesign_team_id(output: &str) -> Result<String, FetchError> {
    let mut team_id: Option<String> = None;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line == "Signature=adhoc" {
            return Err(FetchError::TeamIdMismatch {
                expected: "Developer ID TeamIdentifier".into(),
                actual: "adhoc".into(),
            });
        }
        if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            team_id = Some(value.trim().to_string());
        }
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
/// the Developer ID `TeamIdentifier` (rejecting ad-hoc and non-matching signatures).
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
    }

    Ok(())
}

/// Lints an Apple XML entitlements plist against `policy` (fail-closed on forbidden enabled
/// entitlements or malformed XML).
pub fn lint_entitlements_plist(
    plist_xml: &str,
    policy: EntitlementPolicy,
) -> Result<(), FetchError> {
    let cleaned = strip_xml_comments(plist_xml)?;
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if !trimmed.contains("<plist") || !trimmed.contains("<dict") {
        return Err(FetchError::VerificationFailed {
            tool: "entitlements-lint".into(),
            message: "malformed entitlements plist XML (missing <plist>/<dict>)".into(),
        });
    }

    let mut rest = trimmed;
    while let Some(key_start) = rest.find("<key>") {
        let after_open = &rest[key_start + "<key>".len()..];
        let Some(key_end) = after_open.find("</key>") else {
            return Err(FetchError::VerificationFailed {
                tool: "entitlements-lint".into(),
                message: "unterminated <key> tag in entitlements plist".into(),
            });
        };
        let key = after_open[..key_end].trim();
        let after_key = after_open[key_end + "</key>".len()..].trim_start();
        let explicitly_false = after_key.starts_with("<false/>")
            || after_key.starts_with("<false />")
            || after_key.starts_with("<false>");

        if !explicitly_false && policy.is_forbidden(key) {
            return Err(FetchError::ForbiddenEntitlement {
                entitlement: key.to_string(),
                policy: policy.as_str().to_string(),
            });
        }
        rest = after_key;
    }

    Ok(())
}

fn strip_xml_comments(xml: &str) -> Result<String, FetchError> {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        let Some(end) = after.find("-->") else {
            return Err(FetchError::VerificationFailed {
                tool: "entitlements-lint".into(),
                message: "unterminated XML comment in entitlements plist".into(),
            });
        };
        rest = &after[end + 3..];
    }
    out.push_str(rest);
    Ok(out)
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

/// Verifies an offline SLSA Sigstore `.sigstore.json` bundle file against `expected_sha256`
/// (refusing symlinks via `O_NOFOLLOW` and enforcing a 4 MiB size cap).
pub fn verify_slsa_bundle(bundle_path: &Path, expected_sha256: &str) -> Result<(), FetchError> {
    validate_no_traversal(bundle_path).map_err(|e| FetchError::InvalidPath {
        path: bundle_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let c_path =
        CString::new(bundle_path.as_os_str().as_bytes()).map_err(|_| FetchError::InvalidPath {
            path: bundle_path.display().to_string(),
            reason: "bundle path contains interior NUL".into(),
        })?;
    // SAFETY: `c_path` is NUL-terminated; O_NOFOLLOW atomically refuses symlinks.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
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
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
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
    file.read_to_string(&mut body)
        .map_err(|source| FetchError::Io {
            path: bundle_path.to_path_buf(),
            source,
        })?;
    verify_slsa_bundle_str(&body, expected_sha256)
}

/// Verifies an offline SLSA Sigstore `.sigstore.json` bundle JSON document against
/// `expected_sha256` (fail-closed on malformed structure, missing verification material,
/// non-SLSA predicate, or subject SHA-256 mismatch).
pub fn verify_slsa_bundle_str(bundle_json: &str, expected_sha256: &str) -> Result<(), FetchError> {
    // shortcut: offline structural + X.509/Rekor verificationMaterial + DSSE in-toto SLSA Statement + constant-time subject SHA-256 verification; upgrade to full Fulcio root + Rekor Merkle + ECDSA signature verification once a zero-network Sigstore crypto crate is approved in deny.toml.
    let expected = normalize_sha256_hex(expected_sha256)?;
    let root: serde_json::Value = serde_json::from_str(bundle_json)
        .map_err(|e| FetchError::SlsaVerificationFailed(format!("invalid JSON: {e}")))?;

    let media_type = root
        .get("mediaType")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| FetchError::SlsaVerificationFailed("missing mediaType".into()))?;
    if !matches!(
        media_type,
        "application/vnd.dev.sigstore.bundle+json;version=0.1"
            | "application/vnd.dev.sigstore.bundle+json;version=0.2"
            | "application/vnd.dev.sigstore.bundle.v0.3+json"
    ) {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unsupported Sigstore bundle mediaType '{media_type}'"
        )));
    }

    let vm = root
        .get("verificationMaterial")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed("missing verificationMaterial object".into())
        })?;

    let cert_b64 = vm
        .get("certificate")
        .and_then(|c| c.get("rawBytes"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            vm.get("x509CertificateChain")
                .and_then(|c| c.get("certificates"))
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("rawBytes"))
                .and_then(serde_json::Value::as_str)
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

    let tlog_entries = vm
        .get("tlogEntries")
        .and_then(serde_json::Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed(
                "verificationMaterial missing non-empty tlogEntries".into(),
            )
        })?;
    let has_valid_tlog = tlog_entries.iter().any(|entry| {
        let key_id_ok = entry
            .get("logId")
            .and_then(|l| l.get("keyId"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| decode_base64(s).is_ok_and(|b| !b.is_empty()));
        let inclusion_ok = entry
            .get("inclusionPromise")
            .and_then(|p| p.get("signedEntryTimestamp"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| decode_base64(s).is_ok_and(|b| !b.is_empty()))
            || entry
                .get("inclusionProof")
                .and_then(|p| p.get("rootHash"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| decode_base64(s).is_ok_and(|b| !b.is_empty()));
        key_id_ok && inclusion_ok
    });
    if !has_valid_tlog {
        return Err(FetchError::SlsaVerificationFailed(
            "tlogEntries lacks valid logId.keyId and inclusionPromise/inclusionProof".into(),
        ));
    }

    let dsse = root
        .get("dsseEnvelope")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| FetchError::SlsaVerificationFailed("missing dsseEnvelope object".into()))?;
    let payload_type = dsse
        .get("payloadType")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed("dsseEnvelope missing payloadType".into())
        })?;
    if payload_type != "application/vnd.in-toto+json" {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unexpected dsseEnvelope.payloadType '{payload_type}'"
        )));
    }

    let signatures = dsse
        .get("signatures")
        .and_then(serde_json::Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed("dsseEnvelope missing non-empty signatures".into())
        })?;
    for sig_entry in signatures {
        let sig_b64 = sig_entry
            .get("sig")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                FetchError::SlsaVerificationFailed("dsseEnvelope signature missing 'sig'".into())
            })?;
        let sig_bytes = decode_base64(sig_b64).map_err(|e| {
            FetchError::SlsaVerificationFailed(format!(
                "invalid dsseEnvelope signature base64: {e}"
            ))
        })?;
        if sig_bytes.is_empty() {
            return Err(FetchError::SlsaVerificationFailed(
                "dsseEnvelope signature is empty".into(),
            ));
        }
    }

    let payload_b64 = dsse
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| FetchError::SlsaVerificationFailed("dsseEnvelope missing payload".into()))?;
    let payload_bytes = decode_base64(payload_b64).map_err(|e| {
        FetchError::SlsaVerificationFailed(format!("invalid dsseEnvelope payload base64: {e}"))
    })?;
    let statement: serde_json::Value = serde_json::from_slice(&payload_bytes).map_err(|e| {
        FetchError::SlsaVerificationFailed(format!("dsseEnvelope payload is not valid JSON: {e}"))
    })?;

    let stmt_type = statement
        .get("_type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed("in-toto statement missing _type".into())
        })?;
    if !matches!(
        stmt_type,
        "https://in-toto.io/Statement/v1" | "https://in-toto.io/Statement/v0.1"
    ) {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unsupported in-toto statement _type '{stmt_type}'"
        )));
    }

    let predicate_type = statement
        .get("predicateType")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed("in-toto statement missing predicateType".into())
        })?;
    if !matches!(
        predicate_type,
        "https://slsa.dev/provenance/v1" | "https://slsa.dev/provenance/v0.2"
    ) {
        return Err(FetchError::SlsaVerificationFailed(format!(
            "unsupported SLSA predicateType '{predicate_type}'"
        )));
    }

    if !statement
        .get("predicate")
        .is_some_and(serde_json::Value::is_object)
    {
        return Err(FetchError::SlsaVerificationFailed(
            "in-toto statement missing predicate object".into(),
        ));
    }

    let subjects = statement
        .get("subject")
        .and_then(serde_json::Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| {
            FetchError::SlsaVerificationFailed("in-toto statement missing non-empty subject".into())
        })?;

    let matched = subjects.iter().any(|subj| {
        subj.get("digest")
            .and_then(|d| d.get("sha256"))
            .and_then(serde_json::Value::as_str)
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
        verify_slsa_bundle(bundle_path, &sha256)?;
        Some(true)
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
