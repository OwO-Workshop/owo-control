use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ConfigError;
use crate::fs_sec::{MAX_CONFIG_FILE_BYTES, current_euid};
use crate::model::PolicyTier;
use crate::paths::{is_reserved_core_name, is_valid_component_id, validate_no_traversal};
use crate::schema::validate_component_manifest_value;
use crate::secrets::{scan_json_for_secrets, scan_raw_text_for_secrets};

/// Canonical manifest filename inside a macOS `.app` bundle (`Contents/Resources/owo-component.json`).
pub const APP_BUNDLE_MANIFEST_FILENAME: &str = "owo-component.json";

/// Environment variable allowing colon-separated override/extra component manifest directories
/// (used by tests and local development; still subject to full fail-closed security checks).
pub const OWO_COMPONENT_DIRS_ENV: &str = "OWO_COMPONENT_DIRS";

/// Panel descriptor mounted into the One Master UI Shell (`owo ui`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiSurfaceManifest {
    pub surface: String,
    pub title: String,
    pub description: String,
    pub bundle_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// Generic Tier-2 uninstall metadata consumed by `owo uninstall <product> --purge-data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeMetadata {
    pub runtime_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_service: Option<String>,
    #[serde(default)]
    pub tcc_reset: bool,
}

/// Cold-start activation mechanism for an installed-but-stopped component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColdStartKind {
    Launchd,
    AppBundle,
    Libexec,
}

/// Optional activation hint for cold-starting an installed-but-stopped component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColdStartManifest {
    pub kind: ColdStartKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Self-describing drop-in component manifest matching `component-manifest.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentManifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    pub service_id: String,
    pub display_name: String,
    pub binary_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_schema_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_surface: Option<UiSurfaceManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub csp_opt_in: Vec<String>,
    #[serde(default)]
    pub supports_mux_metal_stage: bool,
    #[serde(default)]
    pub default_policy_tier: PolicyTier,
    pub purge_metadata: PurgeMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_start: Option<ColdStartManifest>,
}

/// Origin of a discovered drop-in component manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestSourceKind {
    ShareDir,
    AppBundle,
}

/// A validated drop-in component manifest together with its verified filesystem provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredManifest {
    pub manifest: ComponentManifest,
    pub manifest_path: PathBuf,
    pub root_dir: PathBuf,
    pub source_kind: ManifestSourceKind,
    pub code_signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_schema_path: Option<PathBuf>,
}

/// Returns the default trusted share directories searched for `<service_id>.json` manifests:
/// 1. `../share/owo/components` relative to `current_exe`
/// 2. `/opt/homebrew/share/owo/components`
/// 3. `/usr/local/share/owo/components`
/// 4. `~/.local/share/owo/components`
///
/// Plus any valid colon-separated directories in `OWO_COMPONENT_DIRS`.
#[must_use]
pub fn default_component_share_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(env_dirs) = env::var_os(OWO_COMPONENT_DIRS_ENV) {
        for raw in env::split_paths(&env_dirs) {
            if !raw.as_os_str().is_empty() && validate_no_traversal(&raw).is_ok() {
                dirs.push(raw);
            }
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(bin_dir) = exe.parent()
        && let Some(prefix) = bin_dir.parent()
    {
        dirs.push(prefix.join("share").join("owo").join("components"));
    }
    dirs.push(PathBuf::from("/opt/homebrew/share/owo/components"));
    dirs.push(PathBuf::from("/usr/local/share/owo/components"));
    if let Some(home) = env::var_os("HOME").filter(|h| !h.is_empty()) {
        dirs.push(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("owo")
                .join("components"),
        );
    }
    dirs
}

/// Returns the default macOS `.app` bundle search directories (`/Applications`, `~/Applications`).
#[must_use]
pub fn default_manifest_app_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Some(home) = env::var_os("HOME").filter(|h| !h.is_empty()) {
        dirs.push(PathBuf::from(home).join("Applications"));
    }
    dirs
}

/// Verifies a code signature using macOS `/usr/bin/codesign --verify --deep --strict`.
#[must_use]
pub fn verify_codesign_strict(path: &Path) -> bool {
    Command::new("/usr/bin/codesign")
        .arg("--verify")
        .arg("--deep")
        .arg("--strict")
        .arg("--")
        .arg(path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Verifies that `dir` is a non-symlink directory owned by `root` or `geteuid()` and is NOT
/// world-writable (`mode & 0o002 == 0`).
pub fn verify_manifest_dir_safe(dir: &Path) -> Result<(), ConfigError> {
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
            reason: "expected manifest directory".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != 0 && uid != expected_uid {
        return Err(ConfigError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "manifest directory is not owned by root or the current user".into(),
        });
    }
    if mode & 0o002 != 0 {
        return Err(ConfigError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "manifest directory is world-writable".into(),
        });
    }
    Ok(())
}

/// Opens and reads a manifest or schema JSON file fail-closed: refuses symlinks (`O_NOFOLLOW`),
/// non-regular files, world-writable files, foreign non-root owners, and files exceeding
/// [`MAX_CONFIG_FILE_BYTES`].
pub fn read_manifest_file_safe(path: &Path) -> Result<String, ConfigError> {
    validate_no_traversal(path)?;
    let c_path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| ConfigError::InvalidPath {
            path: path.display().to_string(),
            reason: "path contains interior NUL byte".into(),
        })?;

    // SAFETY: `c_path` is a valid NUL-terminated C string; `O_NOFOLLOW` atomically refuses symlinks.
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

    // SAFETY: `raw_fd` was just returned by a successful `libc::open`.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    let meta = file.metadata().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ConfigError::InvalidPath {
            path: path.display().to_string(),
            reason: "manifest path is not a regular file".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != 0 && uid != expected_uid {
        return Err(ConfigError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "manifest file is not owned by root or the current user".into(),
        });
    }
    if mode & 0o002 != 0 {
        return Err(ConfigError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "manifest file is world-writable".into(),
        });
    }
    if meta.len() as usize > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.by_ref()
        .take((MAX_CONFIG_FILE_BYTES as u64) + 1)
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

    String::from_utf8(buf).map_err(|err| ConfigError::Decode {
        file: path.display().to_string(),
        message: format!("manifest is not valid UTF-8: {err}"),
    })
}

/// Parses and validates a drop-in `owo-component.json` manifest string against
/// `component-manifest.schema.json`, `RULE-036` secret patterns, and path traversal rules.
pub fn parse_and_validate_manifest_json(
    file_label: &str,
    raw_json: &str,
) -> Result<ComponentManifest, ConfigError> {
    scan_raw_text_for_secrets(file_label, raw_json)?;
    let val: Value = serde_json::from_str(raw_json).map_err(|err| ConfigError::Decode {
        file: file_label.to_string(),
        message: err.to_string(),
    })?;
    scan_json_for_secrets(file_label, &val)?;
    validate_component_manifest_value(file_label, &val)?;

    let manifest: ComponentManifest =
        serde_json::from_value(val).map_err(|err| ConfigError::Decode {
            file: file_label.to_string(),
            message: err.to_string(),
        })?;

    if let Some(ref proto) = manifest.protocol_version
        && parse_strict_semver(proto).is_none()
    {
        return Err(ConfigError::SchemaViolation {
            file: file_label.to_string(),
            json_path: "$.protocol_version".into(),
            message: format!("invalid SemVer 2.0.0 protocol_version '{proto}'"),
        });
    }
    if let Some(ref min_proto) = manifest.min_protocol_version
        && parse_strict_semver(min_proto).is_none()
    {
        return Err(ConfigError::SchemaViolation {
            file: file_label.to_string(),
            json_path: "$.min_protocol_version".into(),
            message: format!("invalid SemVer 2.0.0 min_protocol_version '{min_proto}'"),
        });
    }
    if let (Some(proto), Some(min_proto)) = (
        manifest
            .protocol_version
            .as_deref()
            .and_then(parse_strict_semver),
        manifest
            .min_protocol_version
            .as_deref()
            .and_then(parse_strict_semver),
    ) && min_proto > proto
    {
        return Err(ConfigError::SchemaViolation {
            file: file_label.to_string(),
            json_path: "$.min_protocol_version".into(),
            message: "min_protocol_version must be <= protocol_version".into(),
        });
    }

    if !is_valid_component_id(&manifest.service_id) || is_reserved_core_name(&manifest.service_id) {
        return Err(ConfigError::SchemaViolation {
            file: file_label.to_string(),
            json_path: "$.service_id".into(),
            message: format!("invalid or reserved service_id '{}'", manifest.service_id),
        });
    }

    if let Some(ref cfg_file) = manifest.config_file {
        let expected = format!("{}.toml", manifest.service_id);
        if cfg_file != &expected {
            return Err(ConfigError::SchemaViolation {
                file: file_label.to_string(),
                json_path: "$.config_file".into(),
                message: format!("config_file '{cfg_file}' must match service_id ('{expected}')"),
            });
        }
    }

    if let Some(ref cs) = manifest.cold_start
        && let Some(ref label) = cs.label
        && !is_valid_reverse_dns_label(label)
    {
        return Err(ConfigError::SchemaViolation {
            file: file_label.to_string(),
            json_path: "$.cold_start.label".into(),
            message: format!(
                "invalid cold_start.label '{label}' (must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$ without '..')"
            ),
        });
    }

    validate_no_traversal(Path::new(&manifest.binary_path))?;
    if let Some(ref sock) = manifest.direct_socket {
        validate_no_traversal(Path::new(sock))?;
    }
    if let Some(ref schema_path) = manifest.config_schema_path {
        validate_no_traversal(Path::new(schema_path))?;
    }
    if let Some(ref ui) = manifest.ui_surface {
        validate_no_traversal(Path::new(&ui.bundle_dir))?;
        if let Some(ref icon) = ui.icon {
            validate_no_traversal(Path::new(icon))?;
        }
    }

    Ok(manifest)
}

fn is_valid_reverse_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || label.contains("..") {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// If `root_dir` is a standard `<prefix>/share/owo/components` directory, returns `Some(<prefix>)`.
#[must_use]
pub fn share_manifest_install_prefix(root_dir: &Path) -> Option<PathBuf> {
    let comp = root_dir.file_name()?.to_str()?;
    let owo_dir = root_dir.parent()?;
    let owo = owo_dir.file_name()?.to_str()?;
    let share_dir = owo_dir.parent()?;
    let share = share_dir.file_name()?.to_str()?;
    let prefix = share_dir.parent()?;
    if comp == "components" && owo == "owo" && share == "share" && !prefix.as_os_str().is_empty() {
        Some(prefix.to_path_buf())
    } else {
        None
    }
}

/// Resolves a relative manifest path under a `ShareDir`, checking `<prefix>/<raw>` first when
/// `root_dir` is `<prefix>/share/owo/components`, and falling back to `root_dir/<raw>`.
pub fn resolve_share_manifest_relative_path(
    root_dir: &Path,
    raw: &str,
) -> Result<PathBuf, ConfigError> {
    let p = Path::new(raw);
    validate_no_traversal(p)?;
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    if let Some(prefix) = share_manifest_install_prefix(root_dir) {
        let prefix_candidate = prefix.join(p);
        validate_no_traversal(&prefix_candidate)?;
        if fs::symlink_metadata(&prefix_candidate).is_ok() {
            return Ok(prefix_candidate);
        }
        let local_candidate = root_dir.join(p);
        validate_no_traversal(&local_candidate)?;
        if fs::symlink_metadata(&local_candidate).is_ok() {
            return Ok(local_candidate);
        }
        return Ok(prefix_candidate);
    }
    let resolved = root_dir.join(p);
    validate_no_traversal(&resolved)?;
    Ok(resolved)
}

fn resolve_manifest_relative_path(root_dir: &Path, raw: &str) -> Result<PathBuf, ConfigError> {
    let p = Path::new(raw);
    validate_no_traversal(p)?;
    let resolved = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root_dir.join(p)
    };
    validate_no_traversal(&resolved)?;
    Ok(resolved)
}

/// Validates and loads a single share-directory manifest (`<share_dir>/<service_id>.json`).
pub fn load_share_manifest(
    manifest_path: &Path,
    require_signed: bool,
) -> Result<DiscoveredManifest, ConfigError> {
    let parent = manifest_path
        .parent()
        .ok_or_else(|| ConfigError::InvalidPath {
            path: manifest_path.display().to_string(),
            reason: "manifest path has no parent directory".into(),
        })?;
    verify_manifest_dir_safe(parent)?;

    let raw = read_manifest_file_safe(manifest_path)?;
    let label = manifest_path.display().to_string();
    let manifest = parse_and_validate_manifest_json(&label, &raw)?;

    // Fail-closed: filename stem must match declared `service_id` to prevent shadowing.
    let stem = manifest_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if stem != manifest.service_id {
        return Err(ConfigError::SchemaViolation {
            file: label,
            json_path: "$.service_id".into(),
            message: format!(
                "manifest filename stem '{stem}' does not match service_id '{}'",
                manifest.service_id
            ),
        });
    }

    let bin_path = resolve_share_manifest_relative_path(parent, &manifest.binary_path)?;
    let expected_uid = current_euid();
    let code_signed = match fs::symlink_metadata(&bin_path) {
        Ok(meta)
            if !meta.file_type().is_symlink()
                && meta.is_file()
                && (meta.uid() == 0 || meta.uid() == expected_uid)
                && (meta.mode() & 0o002 == 0) =>
        {
            verify_codesign_strict(&bin_path)
        }
        _ => false,
    };
    if require_signed && !code_signed {
        return Err(ConfigError::InsecurePermissions {
            path: bin_path,
            mode: 0,
            uid: 0,
            expected_uid: current_euid(),
            reason: format!(
                "share component '{}' failed strict codesign verification",
                manifest.service_id
            ),
        });
    }

    let resolved_schema_path = match manifest.config_schema_path.as_deref() {
        Some(raw_schema) => Some(resolve_share_manifest_relative_path(parent, raw_schema)?),
        None => None,
    };

    Ok(DiscoveredManifest {
        manifest,
        manifest_path: manifest_path.to_path_buf(),
        root_dir: parent.to_path_buf(),
        source_kind: ManifestSourceKind::ShareDir,
        code_signed,
        resolved_schema_path,
    })
}

/// Validates and loads a single macOS `.app` bundle manifest
/// (`<App>.app/Contents/Resources/owo-component.json`).
pub fn load_app_bundle_manifest(
    app_path: &Path,
    require_signed: bool,
) -> Result<DiscoveredManifest, ConfigError> {
    verify_manifest_dir_safe(app_path)?;
    let contents_dir = app_path.join("Contents");
    verify_manifest_dir_safe(&contents_dir)?;
    let resources_dir = contents_dir.join("Resources");
    verify_manifest_dir_safe(&resources_dir)?;

    let manifest_path = resources_dir.join(APP_BUNDLE_MANIFEST_FILENAME);
    let raw = read_manifest_file_safe(&manifest_path)?;
    let label = manifest_path.display().to_string();
    let manifest = parse_and_validate_manifest_json(&label, &raw)?;

    let code_signed = verify_codesign_strict(app_path);
    if require_signed && !code_signed {
        return Err(ConfigError::InsecurePermissions {
            path: app_path.to_path_buf(),
            mode: 0,
            uid: 0,
            expected_uid: current_euid(),
            reason: format!(
                "app bundle '{}' failed strict codesign verification",
                app_path.display()
            ),
        });
    }

    let resolved_schema_path = match manifest.config_schema_path.as_deref() {
        Some(raw_schema) => Some(resolve_manifest_relative_path(&resources_dir, raw_schema)?),
        None => None,
    };

    Ok(DiscoveredManifest {
        manifest,
        manifest_path,
        root_dir: resources_dir,
        source_kind: ManifestSourceKind::AppBundle,
        code_signed,
        resolved_schema_path,
    })
}

/// Discovers and validates all drop-in component manifests across `share_dirs` and `app_dirs`.
/// Invalid, symlinked, world-writable, secret-leaking, or (when `require_signed`) unsigned
/// manifests are skipped fail-closed.
#[must_use]
pub fn discover_component_manifests_in_dirs(
    share_dirs: &[PathBuf],
    app_dirs: &[PathBuf],
    require_signed: bool,
) -> Vec<DiscoveredManifest> {
    let mut by_id: BTreeMap<String, DiscoveredManifest> = BTreeMap::new();

    for dir in share_dirs {
        if verify_manifest_dir_safe(dir).is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        paths.sort();

        for path in paths {
            if let Ok(discovered) = load_share_manifest(&path, require_signed) {
                by_id
                    .entry(discovered.manifest.service_id.clone())
                    .or_insert(discovered);
            }
        }
    }

    for app_dir in app_dirs {
        if verify_manifest_dir_safe(app_dir).is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(app_dir) else {
            continue;
        };
        let mut app_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".app"))
            })
            .collect();
        app_paths.sort();

        for app_path in app_paths {
            let manifest_path = app_path
                .join("Contents")
                .join("Resources")
                .join(APP_BUNDLE_MANIFEST_FILENAME);
            if fs::symlink_metadata(&manifest_path).is_err() {
                continue;
            }
            if let Ok(discovered) = load_app_bundle_manifest(&app_path, require_signed) {
                by_id
                    .entry(discovered.manifest.service_id.clone())
                    .or_insert(discovered);
            }
        }
    }

    by_id.into_values().collect()
}

/// Discovers validated drop-in component manifests from the default share and `.app` directories.
#[must_use]
pub fn discover_component_manifests(require_signed: bool) -> Vec<DiscoveredManifest> {
    discover_component_manifests_in_dirs(
        &default_component_share_dirs(),
        &default_manifest_app_dirs(),
        require_signed,
    )
}

fn parse_strict_semver(raw: &str) -> Option<(u16, u16, u16)> {
    if raw.is_empty() || raw.len() > 32 {
        return None;
    }
    let mut parts = raw.split('.');
    let major = parse_semver_part(parts.next()?)?;
    let minor = parse_semver_part(parts.next()?)?;
    let patch = parse_semver_part(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_semver_part(part: &str) -> Option<u16> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u16>().ok()
}

#[cfg(test)]
mod share_prefix_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn share_manifest_install_prefix_extracts_prefix() {
        assert_eq!(
            share_manifest_install_prefix(Path::new("/opt/homebrew/share/owo/components")),
            Some(PathBuf::from("/opt/homebrew"))
        );
        assert_eq!(
            share_manifest_install_prefix(Path::new("/tmp/custom")),
            None
        );
    }

    #[test]
    fn resolve_share_manifest_relative_path_prefers_prefix_and_falls_back_to_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let base =
            std::env::temp_dir().join(format!("owo-manifest-prefix-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let share_dir = base.join("share/owo/components");
        let libexec_dir = base.join("libexec");
        fs::create_dir_all(&share_dir)?;
        fs::create_dir_all(&libexec_dir)?;
        let _ = fs::set_permissions(&share_dir, fs::Permissions::from_mode(0o755));

        let broker = libexec_dir.join("owo-hw-broker");
        fs::write(&broker, b"bin")?;
        let local_ui = share_dir.join("ui");
        fs::create_dir_all(&local_ui)?;

        let resolved_bin =
            resolve_share_manifest_relative_path(&share_dir, "libexec/owo-hw-broker")?;
        assert_eq!(resolved_bin, broker);

        let resolved_local = resolve_share_manifest_relative_path(&share_dir, "ui")?;
        assert_eq!(resolved_local, local_ui);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
