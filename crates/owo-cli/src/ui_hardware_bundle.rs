//! Version-pinned, SHA-256 integrity-verified loader for the `owo-hardware`
//! Hardware Studio static WebView bundle (`dist-hardware-studio/`).
//!
//! Security invariants (fail-closed):
//! - Refuses symlinks (`O_NOFOLLOW` + `symlink_metadata` on every path component)
//!   and world-writable files/directories.
//! - Verifies `bundle-manifest.json` (`schemaVersion == 1`, `surface == "hardware"`,
//!   pinned `version == "0.1.0"`, `entry == "index.html"`).
//! - Verifies exact byte length and FIPS 180-4 SHA-256 digest for every listed file
//!   before serving a single byte.
//! - Zero network, zero `unsafe`, zero `.unwrap()` / `.expect()` / `panic!()`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::ui_assets::{normalize_theme_preset, theme_color_scheme};

/// Pinned `bundle-manifest.json` schema version produced by `owo-hardware`.
pub const PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION: u64 = 1;

/// Pinned Hardware Studio bundle version (`owo-hardware/host/web/package.json`).
pub const PINNED_HARDWARE_BUNDLE_VERSION: &str = "0.1.0";

/// Optional environment variable overriding Hardware Studio bundle discovery.
pub const HARDWARE_BUNDLE_DIR_ENV: &str = "OWO_HARDWARE_BUNDLE_DIR";

const MANIFEST_FILENAME: &str = "bundle-manifest.json";
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_BUNDLE_FILES: usize = 256;
const MAX_BUNDLE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUNDLE_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_REL_PATH_LEN: usize = 160;

/// Verified static asset from the Hardware Studio bundle.
#[derive(Debug, Clone, Copy)]
pub struct BundleAsset<'a> {
    pub content_type: &'static str,
    pub bytes: &'a [u8],
}

/// Outcome of locating and verifying the Hardware Studio bundle.
#[derive(Debug, Clone)]
pub enum HardwareBundleLoad {
    Loaded(HardwareBundle),
    Missing,
    Invalid(String),
}

/// Integrity-verified in-memory snapshot of the Hardware Studio bundle.
#[derive(Debug, Clone)]
pub struct HardwareBundle {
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

        const BOOTSTRAP_TAG: &str = "  <script src=\"/hardware-bootstrap.js\" defer></script>\n";
        if !html.contains("/hardware-bootstrap.js") {
            if let Some(pos) = html.find("</head>") {
                html.insert_str(pos, BOOTSTRAP_TAG);
            } else {
                html.push_str(BOOTSTRAP_TAG);
            }
        }
        html
    }
}

/// Resolves and verifies the Hardware Studio bundle from `OWO_HARDWARE_BUNDLE_DIR`
/// or standard install directories.
#[must_use]
pub fn resolve_hardware_bundle(config_dir: &Path, runtime_dir: &Path) -> HardwareBundleLoad {
    if let Some(override_dir) = std::env::var_os(HARDWARE_BUNDLE_DIR_ENV).filter(|v| !v.is_empty())
    {
        return load_hardware_bundle_from_dir(Path::new(&override_dir));
    }

    let candidates = [
        runtime_dir.join("bundles").join("hardware"),
        config_dir.join("bundles").join("hardware"),
        PathBuf::from("/opt/homebrew/share/owo-hardware/hardware-studio"),
        PathBuf::from("/usr/local/share/owo-hardware/hardware-studio"),
    ];

    for dir in candidates {
        match load_hardware_bundle_from_dir(&dir) {
            HardwareBundleLoad::Missing => continue,
            outcome => return outcome,
        }
    }

    HardwareBundleLoad::Missing
}

/// Loads and verifies a Hardware Studio bundle from `dir` fail-closed.
#[must_use]
pub fn load_hardware_bundle_from_dir(dir: &Path) -> HardwareBundleLoad {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return HardwareBundleLoad::Missing;
        }
        Err(err) => {
            return HardwareBundleLoad::Invalid(format!(
                "failed to stat hardware bundle directory: {err}"
            ));
        }
    };

    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return HardwareBundleLoad::Invalid(
            "hardware bundle path must be a regular directory (symlinks refused)".to_string(),
        );
    }
    if (dir_meta.permissions().mode() & 0o002) != 0 {
        return HardwareBundleLoad::Invalid(
            "hardware bundle directory must not be world-writable".to_string(),
        );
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
    if manifest.surface != "hardware" {
        return HardwareBundleLoad::Invalid(format!(
            "unexpected bundle surface '{}' (expected 'hardware')",
            manifest.surface
        ));
    }
    if manifest.version != PINNED_HARDWARE_BUNDLE_VERSION {
        return HardwareBundleLoad::Invalid(format!(
            "unpinned hardware bundle version '{}' (expected '{PINNED_HARDWARE_BUNDLE_VERSION}')",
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
        if !constant_time_eq_ascii(&actual_sha, &entry.sha256) {
            return HardwareBundleLoad::Invalid(format!(
                "SHA-256 integrity mismatch for '{rel_path}'"
            ));
        }

        verified_files.insert(rel_path.clone(), data);
    }

    let Some(index_bytes) = verified_files.get(&manifest.entry) else {
        return HardwareBundleLoad::Invalid(
            "verified hardware bundle missing 'index.html'".to_string(),
        );
    };
    let Ok(index_html) = String::from_utf8(index_bytes.clone()) else {
        return HardwareBundleLoad::Invalid(
            "hardware bundle 'index.html' is not valid UTF-8".to_string(),
        );
    };

    HardwareBundleLoad::Loaded(HardwareBundle {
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

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn constant_time_eq_ascii(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (l, r)| acc | (l ^ r))
        == 0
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

/// Computes lowercase hex FIPS 180-4 SHA-256 of `bytes` (zero external dependencies).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(bytes.len() + 72);
    padded.extend_from_slice(bytes);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *slot =
                u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}
