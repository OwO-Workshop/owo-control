//! SHA-256 integrity-verified loader for mounted component static WebView UI bundles
//! (including `owo-hardware`).
//!
//! Security invariants (fail-closed):
//! - Refuses symlinks (`O_NOFOLLOW` + `symlink_metadata` on every path component)
//!   and world-writable files/directories.
//! - Verifies `bundle-manifest.json` (`schemaVersion == 1`, `surface` match, valid SemVer
//!   `version`, `entry == "index.html"`).
//! - Verifies exact byte length and FIPS 180-4 SHA-256 digest for every listed file
//!   before serving a single byte.
//! - Zero network, zero `unsafe`, zero `.unwrap()` / `.expect()` / `panic!()`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub use owo_config::sha256_hex;
use owo_config::{
    DiscoveredManifest, ManifestSourceKind, constant_time_eq, current_euid,
    share_manifest_install_prefix, validate_no_traversal,
};
use owo_ctl::is_valid_sha256_hex;
use serde::Deserialize;

use crate::ui_assets::{normalize_theme_preset, theme_color_scheme};

/// Pinned `bundle-manifest.json` schema version produced by `owo-hardware` and mounted UI bundles.
pub const PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION: u64 = 1;

/// Optional environment variable overriding `owo-hardware` UI bundle discovery.
pub const HARDWARE_BUNDLE_DIR_ENV: &str = "OWO_HARDWARE_BUNDLE_DIR";

const MANIFEST_FILENAME: &str = "bundle-manifest.json";
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_BUNDLE_FILES: usize = 256;
const MAX_BUNDLE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUNDLE_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_REL_PATH_LEN: usize = 160;

/// Verified static asset from a mounted UI surface bundle.
#[derive(Debug, Clone, Copy)]
pub struct BundleAsset<'a> {
    pub content_type: &'static str,
    pub bytes: &'a [u8],
}

/// Outcome of locating and verifying a mounted UI surface bundle.
#[derive(Debug, Clone)]
pub enum HardwareBundleLoad {
    Loaded(HardwareBundle),
    Missing,
    Invalid(String),
}

/// Integrity-verified in-memory snapshot of a mounted UI surface bundle.
#[derive(Debug, Clone)]
pub struct HardwareBundle {
    surface: String,
    version: String,
    index_html: String,
    files: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Deserialize)]
struct BundleManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u64,
    surface: String,
    version: String,
    entry: String,
    files: BTreeMap<String, BundleFileEntry>,
}

#[derive(Debug, Deserialize)]
struct BundleFileEntry {
    sha256: String,
    bytes: usize,
}

impl HardwareBundle {
    /// Verified bundle version string from `bundle-manifest.json`.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Looks up a verified bundle asset by normalized relative path.
    #[must_use]
    pub fn asset(&self, rel_path: &str) -> Option<BundleAsset<'_>> {
        let bytes = self.files.get(rel_path)?;
        Some(BundleAsset {
            content_type: content_type_for_path(rel_path),
            bytes: bytes.as_slice(),
        })
    }

    /// Renders the verified `index.html` with the active theme preset and CSP-safe
    /// `/hardware-bootstrap.js` script tag (zero inline scripts, zero tokens in HTML).
    #[must_use]
    pub fn render_index_html(&self, initial_theme: &str) -> String {
        let safe_theme = normalize_theme_preset(initial_theme).unwrap_or("owo_brass");
        let scheme = theme_color_scheme(safe_theme);

        let mut html = self.index_html.clone();
        if html.contains("data-owo-theme=\"owo_brass\"") {
            html = html.replacen(
                "data-owo-theme=\"owo_brass\"",
                &format!("data-owo-theme=\"{safe_theme}\""),
                1,
            );
        }
        if html.contains("name=\"color-scheme\" content=\"dark\"") {
            html = html.replacen(
                "name=\"color-scheme\" content=\"dark\"",
                &format!("name=\"color-scheme\" content=\"{scheme}\""),
                1,
            );
        }

        if self.surface == "hardware" {
            const BOOTSTRAP_TAG: &str =
                "  <script src=\"/hardware-bootstrap.js\" defer></script>\n";
            if !html.contains("/hardware-bootstrap.js") {
                if let Some(pos) = html.find("</head>") {
                    html.insert_str(pos, BOOTSTRAP_TAG);
                } else {
                    html.push_str(BOOTSTRAP_TAG);
                }
            }
        }
        html
    }
}

fn is_trusted_owner(meta: &fs::Metadata) -> bool {
    let uid = meta.uid();
    uid == 0 || uid == current_euid()
}

fn verify_bundle_dir_chain(root: &Path, rel: &Path) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err("bundle_dir must contain only normal relative path segments".to_string());
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            format!(
                "failed to stat bundle directory component '{}': {e}",
                cur.display()
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(
                "bundle_dir component must be a regular directory (symlinks refused)".into(),
            );
        }
        if !is_trusted_owner(&meta) {
            return Err("bundle_dir component must be owned by root or current user".into());
        }
        if (meta.permissions().mode() & 0o002) != 0 {
            return Err("bundle_dir component must not be world-writable".into());
        }
    }
    Ok(cur)
}

/// Resolves a manifest's `ui_surface.bundle_dir` relative to `discovered.root_dir`
/// (or under a verified Homebrew prefix for `ShareDir` manifests), refusing symlinks,
/// path traversal, and untrusted paths.
fn resolve_manifest_bundle_dir(discovered: &DiscoveredManifest) -> Result<Option<PathBuf>, String> {
    let Some(ref ui) = discovered.manifest.ui_surface else {
        return Ok(None);
    };
    let raw = ui.bundle_dir.trim();
    if raw.is_empty() {
        return Err("empty ui_surface.bundle_dir".to_string());
    }
    let path = Path::new(raw);
    if validate_no_traversal(path).is_err() {
        return Err("path traversal refused in ui_surface.bundle_dir".to_string());
    }
    if path.is_absolute() {
        if discovered.source_kind == ManifestSourceKind::AppBundle {
            return Err(
                "AppBundle ui_surface.bundle_dir must be relative inside Contents/Resources"
                    .to_string(),
            );
        }
        let trusted_prefix = ["/opt/homebrew/", "/usr/local/"]
            .iter()
            .map(Path::new)
            .find(|prefix| path.starts_with(prefix));
        let Some(prefix) = trusted_prefix else {
            return Err(
                "absolute ui_surface.bundle_dir must live under a verified Homebrew prefix"
                    .to_string(),
            );
        };
        let Ok(rel) = path.strip_prefix(prefix) else {
            return Err("failed to strip verified Homebrew prefix".to_string());
        };
        if !path.exists() {
            return Ok(None);
        }
        let verified = verify_bundle_dir_chain(prefix, rel)?;
        return Ok(Some(verified));
    }

    if discovered.source_kind == ManifestSourceKind::ShareDir
        && let Some(prefix) = share_manifest_install_prefix(&discovered.root_dir)
    {
        let prefix_joined = prefix.join(path);
        match fs::symlink_metadata(&prefix_joined) {
            Ok(_) => {
                let verified = verify_bundle_dir_chain(&prefix, path)?;
                return Ok(Some(verified));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("failed to stat bundle_dir: {err}")),
        }
    }

    let joined = discovered.root_dir.join(path);
    match fs::symlink_metadata(&joined) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("failed to stat bundle_dir: {err}")),
        Ok(_) => {}
    }
    let verified = verify_bundle_dir_chain(&discovered.root_dir, path)?;
    Ok(Some(verified))
}

/// Resolves and verifies the static UI bundle declared by a drop-in component manifest
/// matching `surface` via `DiscoveredManifest.ui_surface.bundle_dir`.
#[must_use]
pub fn resolve_surface_bundle_from_manifests(
    surface: &str,
    manifests: &[DiscoveredManifest],
) -> HardwareBundleLoad {
    for discovered in manifests {
        let Some(ref ui) = discovered.manifest.ui_surface else {
            continue;
        };
        if ui.surface != surface {
            continue;
        }
        let dir = match resolve_manifest_bundle_dir(discovered) {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(reason) => return HardwareBundleLoad::Invalid(reason),
        };
        match load_surface_bundle_from_dir(&dir, surface, None) {
            HardwareBundleLoad::Missing => continue,
            outcome => return outcome,
        }
    }
    HardwareBundleLoad::Missing
}

/// Resolves and verifies a mounted UI bundle for any `surface` from discovered component
/// manifests (`ui_surface.bundle_dir`), `<runtime_dir>/bundles/<surface>`,
/// `<config_dir>/bundles/<surface>`, or (for `hardware`) `OWO_HARDWARE_BUNDLE_DIR` and
/// Homebrew share directories.
#[must_use]
pub fn resolve_surface_bundle_with_manifests(
    surface: &str,
    config_dir: &Path,
    runtime_dir: &Path,
    manifests: &[DiscoveredManifest],
) -> HardwareBundleLoad {
    if surface == "hardware"
        && let Some(override_dir) =
            std::env::var_os(HARDWARE_BUNDLE_DIR_ENV).filter(|v| !v.is_empty())
    {
        return load_hardware_bundle_from_dir(Path::new(&override_dir));
    }

    match resolve_surface_bundle_from_manifests(surface, manifests) {
        HardwareBundleLoad::Missing => {}
        outcome => return outcome,
    }

    let mut candidates = vec![
        runtime_dir.join("bundles").join(surface),
        config_dir.join("bundles").join(surface),
    ];
    if surface == "hardware" {
        candidates.push(PathBuf::from(
            "/opt/homebrew/share/owo-hardware/hardware-studio",
        ));
        candidates.push(PathBuf::from(
            "/usr/local/share/owo-hardware/hardware-studio",
        ));
    }

    for dir in candidates {
        match load_surface_bundle_from_dir(&dir, surface, None) {
            HardwareBundleLoad::Missing => continue,
            outcome => return outcome,
        }
    }

    HardwareBundleLoad::Missing
}

/// Resolves and verifies the `owo-hardware` UI bundle from `OWO_HARDWARE_BUNDLE_DIR`,
/// discovered component manifests (`ui_surface.bundle_dir`), or standard install directories.
#[must_use]
pub fn resolve_hardware_bundle_with_manifests(
    config_dir: &Path,
    runtime_dir: &Path,
    manifests: &[DiscoveredManifest],
) -> HardwareBundleLoad {
    resolve_surface_bundle_with_manifests("hardware", config_dir, runtime_dir, manifests)
}

/// Loads and verifies an `owo-hardware` UI bundle from `dir` fail-closed.
#[must_use]
pub fn load_hardware_bundle_from_dir(dir: &Path) -> HardwareBundleLoad {
    load_surface_bundle_from_dir(dir, "hardware", None)
}

/// Loads and verifies an arbitrary component UI bundle from `dir` fail-closed.
#[must_use]
pub fn load_surface_bundle_from_dir(
    dir: &Path,
    expected_surface: &str,
    pinned_version: Option<&str>,
) -> HardwareBundleLoad {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return HardwareBundleLoad::Missing;
        }
        Err(err) => {
            return HardwareBundleLoad::Invalid(format!(
                "failed to stat {expected_surface} bundle directory: {err}"
            ));
        }
    };

    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return HardwareBundleLoad::Invalid(format!(
            "{expected_surface} bundle path must be a regular directory (symlinks refused)"
        ));
    }
    if !is_trusted_owner(&dir_meta) {
        return HardwareBundleLoad::Invalid(format!(
            "{expected_surface} bundle directory must be owned by root or current user"
        ));
    }
    if (dir_meta.permissions().mode() & 0o002) != 0 {
        return HardwareBundleLoad::Invalid(format!(
            "{expected_surface} bundle directory must not be world-writable"
        ));
    }

    let manifest_bytes =
        match read_regular_file_nofollow(&dir.join(MANIFEST_FILENAME), MAX_MANIFEST_BYTES) {
            Ok(b) => b,
            Err(err) => return HardwareBundleLoad::Invalid(format!("manifest read failed: {err}")),
        };

    let manifest: BundleManifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(m) => m,
        Err(err) => {
            return HardwareBundleLoad::Invalid(format!("invalid bundle manifest JSON: {err}"));
        }
    };

    if manifest.schema_version != PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION {
        return HardwareBundleLoad::Invalid(format!(
            "unsupported hardware bundle schemaVersion {} (expected {PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION})",
            manifest.schema_version
        ));
    }
    if manifest.surface != expected_surface {
        return HardwareBundleLoad::Invalid(format!(
            "unexpected bundle surface '{}' (expected '{expected_surface}')",
            manifest.surface
        ));
    }
    if !is_valid_bundle_semver(&manifest.version) {
        return HardwareBundleLoad::Invalid(format!(
            "invalid semver bundle version '{}' for surface '{expected_surface}'",
            manifest.version
        ));
    }
    if let Some(expected_ver) = pinned_version
        && manifest.version != expected_ver
    {
        return HardwareBundleLoad::Invalid(format!(
            "unpinned {expected_surface} bundle version '{}' (expected '{expected_ver}')",
            manifest.version
        ));
    }
    if manifest.entry != "index.html" {
        return HardwareBundleLoad::Invalid(format!(
            "unexpected hardware bundle entry '{}' (expected 'index.html')",
            manifest.entry
        ));
    }
    if manifest.files.is_empty() || manifest.files.len() > MAX_BUNDLE_FILES {
        return HardwareBundleLoad::Invalid(format!(
            "hardware bundle file count {} out of allowed range (1..={MAX_BUNDLE_FILES})",
            manifest.files.len()
        ));
    }
    if !manifest.files.contains_key(&manifest.entry) {
        return HardwareBundleLoad::Invalid(
            "hardware bundle manifest missing entry file 'index.html'".to_string(),
        );
    }

    let mut verified_files = BTreeMap::new();
    let mut total_bytes: usize = 0;

    for (rel_path, entry) in &manifest.files {
        if !is_valid_bundle_rel_path(rel_path) {
            return HardwareBundleLoad::Invalid(format!(
                "disallowed bundle asset path '{rel_path}'"
            ));
        }
        if !is_valid_sha256_hex(&entry.sha256) {
            return HardwareBundleLoad::Invalid(format!(
                "invalid sha256 digest format for '{rel_path}'"
            ));
        }
        if entry.bytes > MAX_BUNDLE_FILE_BYTES {
            return HardwareBundleLoad::Invalid(format!(
                "bundle asset '{rel_path}' exceeds maximum file size"
            ));
        }
        total_bytes = total_bytes.saturating_add(entry.bytes);
        if total_bytes > MAX_BUNDLE_TOTAL_BYTES {
            return HardwareBundleLoad::Invalid(
                "hardware bundle exceeds maximum total size".to_string(),
            );
        }

        if let Err(err) = verify_no_symlink_ancestors(dir, rel_path) {
            return HardwareBundleLoad::Invalid(err);
        }

        let full_path = dir.join(rel_path);
        let data = match read_regular_file_nofollow(&full_path, MAX_BUNDLE_FILE_BYTES) {
            Ok(d) => d,
            Err(err) => {
                return HardwareBundleLoad::Invalid(format!(
                    "failed to read bundle asset '{rel_path}': {err}"
                ));
            }
        };
        if data.len() != entry.bytes {
            return HardwareBundleLoad::Invalid(format!(
                "byte length mismatch for '{rel_path}' (expected {}, got {})",
                entry.bytes,
                data.len()
            ));
        }
        let actual_sha = sha256_hex(&data);
        if !constant_time_eq(actual_sha.as_bytes(), entry.sha256.as_bytes()) {
            return HardwareBundleLoad::Invalid(format!(
                "SHA-256 integrity mismatch for '{rel_path}'"
            ));
        }

        verified_files.insert(rel_path.clone(), data);
    }

    let Some(index_bytes) = verified_files.get(&manifest.entry) else {
        return HardwareBundleLoad::Invalid(format!(
            "verified {expected_surface} bundle missing 'index.html'"
        ));
    };
    let Ok(index_html) = String::from_utf8(index_bytes.clone()) else {
        return HardwareBundleLoad::Invalid(format!(
            "{expected_surface} bundle 'index.html' is not valid UTF-8"
        ));
    };

    HardwareBundleLoad::Loaded(HardwareBundle {
        surface: manifest.surface,
        version: manifest.version,
        index_html,
        files: verified_files,
    })
}

fn verify_no_symlink_ancestors(root: &Path, rel_path: &str) -> Result<(), String> {
    let mut cur = root.to_path_buf();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for seg in segments.iter().take(segments.len().saturating_sub(1)) {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            format!(
                "failed to stat bundle subdirectory '{}': {e}",
                cur.display()
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "bundle subdirectory '{seg}' must be a regular directory (symlinks refused)"
            ));
        }
        if !is_trusted_owner(&meta) {
            return Err(format!(
                "bundle subdirectory '{seg}' must be owned by root or current user"
            ));
        }
        if (meta.permissions().mode() & 0o002) != 0 {
            return Err(format!(
                "bundle subdirectory '{seg}' must not be world-writable"
            ));
        }
    }
    Ok(())
}

fn read_regular_file_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err("expected a regular file".to_string());
    }
    if !is_trusted_owner(&meta) {
        return Err("file must be owned by root or current user".to_string());
    }
    if (meta.permissions().mode() & 0o002) != 0 {
        return Err("file must not be world-writable".to_string());
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("file exceeds maximum size of {max_bytes} bytes"));
    }

    let mut out = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut out).map_err(|e| e.to_string())?;
    if out.len() > max_bytes {
        return Err(format!("file exceeded maximum size of {max_bytes} bytes"));
    }
    Ok(out)
}

fn is_valid_bundle_semver(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 64 {
        return false;
    }
    let (without_build, build) = match raw.split_once('+') {
        Some((l, r)) => (l, Some(r)),
        None => (raw, None),
    };
    if let Some(b) = build
        && (b.is_empty()
            || !b
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-'))
    {
        return false;
    }
    let (core, pre) = match without_build.split_once('-') {
        Some((l, r)) => (l, Some(r)),
        None => (without_build, None),
    };
    if let Some(p) = pre
        && (p.is_empty()
            || !p
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-'))
    {
        return false;
    }
    let mut parts = core.split('.');
    let valid_num = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|c| c.is_ascii_digit())
            && (s.len() == 1 || !s.starts_with('0'))
    };
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(maj), Some(min), Some(pat), None)
            if valid_num(maj) && valid_num(min) && valid_num(pat)
    )
}

fn is_valid_bundle_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= MAX_REL_PATH_LEN
        && !rel.starts_with('/')
        && !rel.ends_with('/')
        && rel.split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('.')
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        })
}

fn content_type_for_path(rel_path: &str) -> &'static str {
    let ext = rel_path.rsplit('.').next().unwrap_or_default();
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml; charset=utf-8",
        "woff2" => "font/woff2",
        "json" => "application/json; charset=utf-8",
        "png" => "image/png",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod prefix_and_fallback_tests {
    use super::*;
    use owo_config::{ComponentManifest, PolicyTier, PurgeMetadata, UiSurfaceManifest};

    fn write_min_bundle(
        dir: &Path,
        surface: &str,
        version: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        fs::create_dir_all(dir)?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
        let html = b"<!doctype html><html><head></head><body>ok</body></html>";
        fs::write(dir.join("index.html"), html)?;
        let manifest = serde_json::json!({
            "schemaVersion": 1,
            "surface": surface,
            "version": version,
            "entry": "index.html",
            "files": {
                "index.html": {
                    "sha256": sha256_hex(html),
                    "bytes": html.len(),
                }
            }
        });
        fs::write(
            dir.join("bundle-manifest.json"),
            serde_json::to_vec(&manifest)?,
        )?;
        Ok(())
    }

    #[test]
    fn resolves_prefix_relative_bundle_dir_and_runtime_bundles_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("owo-bundle-prefix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let share_comp = base.join("share/owo/components");
        let ui_dir = base.join("share/owo/ui/hardware");
        fs::create_dir_all(&share_comp)?;
        write_min_bundle(&ui_dir, "hardware", "0.3.0")?;

        let discovered = DiscoveredManifest {
            manifest: ComponentManifest {
                schema_version: 1,
                protocol_version: None,
                min_protocol_version: None,
                spec_version: None,
                service_id: "hardware".into(),
                display_name: "OwO Hardware".into(),
                binary_path: "libexec/owo-hw-broker".into(),
                direct_socket: None,
                config_file: None,
                config_schema_path: None,
                ui_surface: Some(UiSurfaceManifest {
                    surface: "hardware".into(),
                    title: "OwO Hardware".into(),
                    description: "Hardware".into(),
                    bundle_dir: "share/owo/ui/hardware".into(),
                    icon: None,
                }),
                csp_opt_in: Vec::new(),
                supports_mux_metal_stage: false,
                default_policy_tier: PolicyTier::Allow,
                purge_metadata: PurgeMetadata {
                    runtime_dir: "hardware".into(),
                    bundle_id: None,
                    keychain_service: None,
                    tcc_reset: false,
                },
                cold_start: None,
            },
            manifest_path: share_comp.join("hardware.json"),
            root_dir: share_comp,
            source_kind: ManifestSourceKind::ShareDir,
            code_signed: false,
            resolved_schema_path: None,
        };

        let loaded = resolve_surface_bundle_from_manifests("hardware", &[discovered]);
        assert!(matches!(loaded, HardwareBundleLoad::Loaded(b) if b.version() == "0.3.0"));

        // Generalized `<runtime_dir>/bundles/<surface>` fallback works for any surface (e.g. macros).
        let cfg = base.join("cfg");
        let rt = base.join("rt");
        write_min_bundle(&rt.join("bundles/macros"), "macros", "1.2.3")?;
        let fallback = resolve_surface_bundle_with_manifests("macros", &cfg, &rt, &[]);
        assert!(matches!(fallback, HardwareBundleLoad::Loaded(b) if b.version() == "1.2.3"));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
