//! 3-Zone modular installer (`owo install`) and 2-Tier clean uninstaller (`owo uninstall`).
//!
//! Strictly preserves Zone B1 zero-network invariants:
//! - Network downloads (Zone B2) and offline SHA-256 / SLSA / codesign / stapler / entitlements
//!   verification (Zone B3) are delegated exclusively to the isolated `owo-fetch` binary before
//!   atomic `rename(2)` commit.
//! - Tier-1 uninstall removes `.app` bundles / binaries, `launchd` plists, and runtime sockets
//!   while preserving `~/.config/owo/` and encrypted `.owoe` vaults.
//! - Tier-2 (`--purge-data`) crypto-shreds macOS Keychain keys FIRST (before touching any file
//!   on disk), then removes component runtime state + optional per-product overlay TOML, and
//!   resets component TCC grants via `tccutil reset All <bundle-id>`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use owo_config::{
    ColdStartKind, DiscoveredManifest, ManifestSourceKind, default_component_share_dirs,
    discover_component_manifests, discover_component_manifests_in_dirs, ensure_secure_dir,
    validate_no_traversal,
};
use serde::Serialize;

use crate::ui_approvals::allowed_components;

/// Maximum number of Keychain items drained per service during Tier-2 crypto-shred.
const MAX_KEYCHAIN_DRAIN_ITERATIONS: usize = 64;

/// macOS `security delete-generic-password` exit code for `errSecItemNotFound`.
const SECURITY_EXIT_ITEM_NOT_FOUND: i32 = 44;

/// Resolved metadata for an installable / uninstallable OwO component.
/// Populated dynamically from validated drop-in manifests (`owo-component.json`), with built-in
/// metadata for `owo-control` and offline install fallback before a product manifest is on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentSpec {
    pub id: String,
    pub app_bundle_name: Option<String>,
    pub binary_names: Vec<String>,
    pub bundle_id: String,
    pub launchd_label: Option<String>,
    pub overlay_toml: Option<String>,
    pub runtime_subdir: String,
    pub runtime_sockets: Vec<String>,
    pub keychain_services: Vec<String>,
    pub tcc_reset: bool,
}

impl ComponentSpec {
    /// Builds a [`ComponentSpec`] dynamically from a validated drop-in [`DiscoveredManifest`].
    #[must_use]
    pub fn from_manifest(discovered: &DiscoveredManifest) -> Self {
        let m = &discovered.manifest;
        let id = if m.service_id.starts_with("owo-") {
            m.service_id.clone()
        } else {
            format!("owo-{}", m.service_id)
        };
        let app_bundle_name = if discovered.source_kind == ManifestSourceKind::AppBundle {
            discovered
                .manifest_path
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .map(|n| n.to_string_lossy().into_owned())
        } else {
            None
        };
        let mut binary_names = Vec::new();
        if app_bundle_name.is_none()
            && let Some(bin_name) = Path::new(&m.binary_path).file_name()
        {
            binary_names.push(bin_name.to_string_lossy().into_owned());
        }
        let bundle_id = m
            .purge_metadata
            .bundle_id
            .clone()
            .unwrap_or_else(|| format!("dev.constdecimalserrno.{id}"));
        let launchd_label = m.cold_start.as_ref().and_then(|cs| {
            if cs.kind == ColdStartKind::Launchd {
                cs.label.clone()
            } else {
                None
            }
        });
        let mut runtime_sockets = vec!["control.sock".to_string()];
        if let Some(ref sock) = m.direct_socket
            && let Some(sock_name) = Path::new(sock).file_name()
        {
            let name = sock_name.to_string_lossy().into_owned();
            if !runtime_sockets.contains(&name) {
                runtime_sockets.push(name);
            }
        }
        let mut keychain_services = vec![bundle_id.clone(), id.clone()];
        if let Some(ref kc) = m.purge_metadata.keychain_service
            && !keychain_services.contains(kc)
        {
            keychain_services.push(kc.clone());
        }
        Self {
            id,
            app_bundle_name,
            binary_names,
            bundle_id,
            launchd_label,
            overlay_toml: m.config_file.clone(),
            runtime_subdir: m.purge_metadata.runtime_dir.clone(),
            runtime_sockets,
            keychain_services,
            tcc_reset: m.purge_metadata.tcc_reset,
        }
    }
}

fn builtin_component_specs() -> Vec<ComponentSpec> {
    let spec = |id: &str,
                app: Option<&str>,
                bins: &[&str],
                bundle_id: &str,
                launchd: Option<&str>,
                overlay: Option<&str>,
                rt_sub: &str,
                socks: &[&str],
                kc: &[&str]| ComponentSpec {
        id: id.into(),
        app_bundle_name: app.map(str::to_owned),
        binary_names: bins.iter().map(|s| (*s).to_owned()).collect(),
        bundle_id: bundle_id.into(),
        launchd_label: launchd.map(str::to_owned),
        overlay_toml: overlay.map(str::to_owned),
        runtime_subdir: rt_sub.into(),
        runtime_sockets: socks.iter().map(|s| (*s).to_owned()).collect(),
        keychain_services: kc.iter().map(|s| (*s).to_owned()).collect(),
        tcc_reset: true,
    };

    vec![
        spec(
            "owo-mux",
            Some("OwO Mux.app"),
            &[],
            "dev.constdecimalserrno.owo-mux",
            None,
            Some("mux.toml"),
            "mux",
            &["control.sock"],
            &["dev.constdecimalserrno.owo-mux", "owo-mux"],
        ),
        spec(
            "owo-speak",
            Some("OwO Speak.app"),
            &[],
            "dev.constdecimalserrno.owo-speak",
            Some("dev.constdecimalserrno.owo-speak"),
            Some("speak.toml"),
            "speak",
            &["control.sock"],
            &["dev.constdecimalserrno.owo-speak", "owo-speak"],
        ),
        spec(
            "owo-hardware",
            None,
            &["owo-hw-broker"],
            "dev.constdecimalserrno.owo-hw-broker",
            Some("dev.constdecimalserrno.owo-hw-broker"),
            Some("hardware.toml"),
            "hardware",
            &["broker.sock", "control.sock"],
            &[
                "dev.constdecimalserrno.owo-hw-broker",
                "dev.constdecimalserrno.owo-hardware",
                "owo-hardware",
            ],
        ),
        spec(
            "owo-macros",
            Some("OwO Macros.app"),
            &[],
            "dev.constdecimalserrno.owo-macros",
            Some("dev.constdecimalserrno.owo-macros"),
            Some("macros.toml"),
            "macros",
            &["control.sock"],
            &["dev.constdecimalserrno.owo-macros", "owo-macros"],
        ),
        spec(
            "owo-print",
            None,
            &["owo-print"],
            "dev.constdecimalserrno.owo-print",
            Some("dev.constdecimalserrno.owo-print"),
            Some("print.toml"),
            "print",
            &["control.sock"],
            &["dev.constdecimalserrno.owo-print", "owo-print"],
        ),
        spec(
            "owo-room",
            None,
            &["owo-roomd"],
            "dev.constdecimalserrno.owo-room",
            Some("dev.constdecimalserrno.owo-room"),
            Some("room.toml"),
            "room",
            &["control.sock"],
            &["dev.constdecimalserrno.owo-room", "owo-room"],
        ),
        spec(
            "owo-maker",
            None,
            &["owo-maker"],
            "dev.constdecimalserrno.owo-maker",
            Some("dev.constdecimalserrno.owo-maker"),
            Some("maker.toml"),
            "maker",
            &["control.sock"],
            &["dev.constdecimalserrno.owo-maker", "owo-maker"],
        ),
        spec(
            "owo-harness",
            None,
            &["owo-harness"],
            "dev.constdecimalserrno.owo-harness",
            None,
            Some("harness.toml"),
            "harness",
            &["control.sock"],
            &["dev.constdecimalserrno.owo-harness", "owo-harness"],
        ),
        spec(
            "owo-control",
            None,
            &["owo", "owod", "owo-hw-broker", "owo-fetch"],
            "dev.constdecimalserrno.owo-control",
            Some("dev.constdecimalserrno.owo-hw-broker"),
            Some("owo.toml"),
            "control",
            &["control.sock"],
            &[
                "dev.constdecimalserrno.owo-control",
                "dev.constdecimalserrno.owo",
                "owo-control",
            ],
        ),
        spec(
            "owo-mcp",
            None,
            &["owo-mcp"],
            "dev.constdecimalserrno.owo-mcp",
            None,
            None,
            "mcp",
            &[],
            &["dev.constdecimalserrno.owo-mcp", "owo-mcp"],
        ),
    ]
}

fn overlay_component_specs(discovered: Vec<DiscoveredManifest>) -> Vec<ComponentSpec> {
    let mut by_id: BTreeMap<String, ComponentSpec> = builtin_component_specs()
        .into_iter()
        .map(|s| (s.id.clone(), s))
        .collect();
    for manifest in discovered {
        let spec = ComponentSpec::from_manifest(&manifest);
        by_id.insert(spec.id.clone(), spec);
    }
    by_id.into_values().collect()
}

fn find_component_by_name(specs: Vec<ComponentSpec>, name: &str) -> Option<ComponentSpec> {
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return None;
    }
    specs
        .into_iter()
        .find(|spec| spec.id == name || spec.id.strip_prefix("owo-") == Some(name))
}

/// Returns all known component specs discovered from explicit manifest share/app directories,
/// overlaid on top of built-in `owo-control` + offline install fallbacks (manifests win).
#[must_use]
pub fn known_component_specs_in(
    share_dirs: &[PathBuf],
    app_dirs: &[PathBuf],
    require_signed: bool,
) -> Vec<ComponentSpec> {
    overlay_component_specs(discover_component_manifests_in_dirs(
        share_dirs,
        app_dirs,
        require_signed,
    ))
}

/// Returns all known component specs: built-in `owo-control` + offline install fallbacks,
/// overlaid with any dynamically discovered signed drop-in manifests (manifests win).
#[must_use]
pub fn known_component_specs() -> Vec<ComponentSpec> {
    overlay_component_specs(discover_component_manifests(true))
}

/// Looks up a component by name (`owo-<service_id>` or `<service_id>`) using explicit manifest dirs.
#[must_use]
pub fn lookup_component_in(
    name: &str,
    share_dirs: &[PathBuf],
    app_dirs: &[PathBuf],
    require_signed: bool,
) -> Option<ComponentSpec> {
    find_component_by_name(
        known_component_specs_in(share_dirs, app_dirs, require_signed),
        name,
    )
}

/// Looks up a component by name (either `owo-<service_id>` or `<service_id>` for drop-in manifests).
#[must_use]
pub fn lookup_component(name: &str) -> Option<ComponentSpec> {
    find_component_by_name(known_component_specs(), name)
}

/// Filesystem roots used by `owo install` and `owo uninstall`.
#[derive(Debug, Clone)]
pub struct InstallPaths {
    pub home_dir: PathBuf,
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub app_dirs: Vec<PathBuf>,
    pub bin_dirs: Vec<PathBuf>,
    pub launch_agents_dir: PathBuf,
}

impl InstallPaths {
    /// Builds default macOS paths from `HOME`, `config_dir`, and `runtime_dir`.
    pub fn from_defaults(config_dir: PathBuf, runtime_dir: PathBuf) -> Result<Self, String> {
        let home_raw = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "HOME environment variable is not set".to_string())?;
        let home_dir = PathBuf::from(home_raw);
        if !home_dir.is_absolute() || home_dir == Path::new("/") {
            return Err(format!("invalid HOME directory: {}", home_dir.display()));
        }
        Ok(Self {
            app_dirs: vec![
                PathBuf::from("/Applications"),
                home_dir.join("Applications"),
            ],
            bin_dirs: vec![
                home_dir.join(".local").join("bin"),
                home_dir.join(".cargo").join("bin"),
            ],
            launch_agents_dir: home_dir.join("Library").join("LaunchAgents"),
            home_dir,
            config_dir,
            runtime_dir,
        })
    }
}

/// Injectable OS operations boundary for `owo install` / `owo uninstall`.
pub trait SystemOps {
    /// Invokes the isolated Zone B2/B3 `owo-fetch` binary with explicit argv.
    fn run_owo_fetch(&self, args: &[String]) -> Result<String, String>;

    /// Deletes all macOS Keychain generic-password entries for `service`.
    /// Must fail closed if Keychain access fails so disk data is never unlinked first.
    fn delete_keychain_service(&self, service: &str) -> Result<usize, String>;

    /// Unloads a user LaunchAgent (`launchctl bootout gui/<uid>/<label>`).
    fn bootout_launch_agent(&self, uid: u32, label: &str) -> Result<(), String>;

    /// Resets macOS TCC grants (`tccutil reset All <bundle_id>`).
    fn reset_tcc(&self, bundle_id: &str) -> Result<(), String>;

    /// Unlinks a single regular file or Unix domain socket.
    fn remove_file(&self, path: &Path) -> Result<(), String>;

    /// Recursively deletes a validated non-symlink directory.
    fn remove_dir_all(&self, path: &Path) -> Result<(), String>;

    /// Atomically commits a verified staged artifact via `rename(2)`.
    fn rename_atomic(&self, from: &Path, to: &Path) -> Result<(), String>;

    /// Returns the effective UID for `launchctl bootout gui/<uid>/...`.
    fn current_uid(&self) -> u32;
}

/// Production OS implementation backed by `owo-fetch`, `/usr/bin/security`,
/// `/bin/launchctl`, `/usr/bin/tccutil`, and `std::fs`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystemOps;

/// Resolves the Zone B2/B3 `owo-fetch` helper from an explicit `OWO_FETCH_BIN` override or
/// trusted `libexec/` search directories (never falling back to untrusted `$PATH`).
pub fn resolve_owo_fetch_with(
    env_override: Option<&Path>,
    search_dirs: &[PathBuf],
) -> Result<PathBuf, String> {
    if let Some(explicit) = env_override.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(explicit.to_path_buf());
    }
    if let Some(found) = crate::daemon::resolve_libexec_binary("owo-fetch", search_dirs) {
        return Ok(found);
    }
    let checked: Vec<String> = search_dirs
        .iter()
        .map(|d| d.display().to_string())
        .collect();
    Err(format!(
        "owo-fetch helper not found in trusted libexec locations (checked: {}); set OWO_FETCH_BIN or reinstall OwO Control",
        checked.join(", ")
    ))
}

impl RealSystemOps {
    fn resolve_owo_fetch_bin() -> Result<PathBuf, String> {
        let explicit = std::env::var_os("OWO_FETCH_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        resolve_owo_fetch_with(
            explicit.as_deref(),
            &crate::daemon::default_libexec_search_dirs(),
        )
    }
}

impl SystemOps for RealSystemOps {
    fn run_owo_fetch(&self, args: &[String]) -> Result<String, String> {
        let bin = Self::resolve_owo_fetch_bin()?;
        let output = Command::new(&bin)
            .args(args)
            .output()
            .map_err(|e| format!("failed to execute Zone B2/B3 helper {}: {e}", bin.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(format!(
                "owo-fetch failed (exit {:?}): {}",
                output.status.code(),
                if stderr.is_empty() {
                    "verification or fetch rejected"
                } else {
                    &stderr
                }
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn delete_keychain_service(&self, service: &str) -> Result<usize, String> {
        let mut deleted = 0usize;
        for _ in 0..MAX_KEYCHAIN_DRAIN_ITERATIONS {
            let output = Command::new("/usr/bin/security")
                .args(["delete-generic-password", "-s", service])
                .output()
                .map_err(|e| {
                    format!(
                        "macOS /usr/bin/security unavailable ({e}); refusing Tier-2 purge without Keychain crypto-shred"
                    )
                })?;
            match output.status.code() {
                Some(0) => {
                    deleted += 1;
                }
                Some(SECURITY_EXIT_ITEM_NOT_FOUND) => {
                    return Ok(deleted);
                }
                code => {
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    return Err(format!(
                        "Keychain crypto-shred failed for service '{service}' (exit {code:?}: {stderr}); aborting before deleting disk data"
                    ));
                }
            }
        }
        Err(format!(
            "Keychain crypto-shred hit {MAX_KEYCHAIN_DRAIN_ITERATIONS}-item cap for service '{service}'; aborting before deleting disk data"
        ))
    }

    fn bootout_launch_agent(&self, uid: u32, label: &str) -> Result<(), String> {
        let target = format!("gui/{uid}/{label}");
        // `launchctl bootout` returns non-zero (e.g. 3/113) when the agent is not loaded;
        // only fail on spawn error if launchctl itself cannot be executed.
        let output = Command::new("/bin/launchctl")
            .args(["bootout", &target])
            .output()
            .map_err(|e| format!("failed to execute /bin/launchctl: {e}"))?;
        let _ = output.status;
        Ok(())
    }

    fn reset_tcc(&self, bundle_id: &str) -> Result<(), String> {
        let output = Command::new("/usr/bin/tccutil")
            .args(["reset", "All", bundle_id])
            .output()
            .map_err(|e| format!("failed to execute /usr/bin/tccutil: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(format!(
                "tccutil reset All {bundle_id} failed (exit {:?}): {stderr}",
                output.status.code()
            ));
        }
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        fs::remove_file(path).map_err(|e| format!("failed to remove file {}: {e}", path.display()))
    }

    fn remove_dir_all(&self, path: &Path) -> Result<(), String> {
        fs::remove_dir_all(path)
            .map_err(|e| format!("failed to remove directory {}: {e}", path.display()))
    }

    fn rename_atomic(&self, from: &Path, to: &Path) -> Result<(), String> {
        match fs::rename(from, to) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
                // Cross-filesystem fallback: copy to sibling temp in `to`'s parent, then atomic rename(2).
                let parent = to
                    .parent()
                    .ok_or_else(|| format!("destination has no parent: {}", to.display()))?;
                let sibling = parent.join(format!(".owo-commit-{}.tmp", std::process::id()));
                refuse_if_symlink(&sibling)?;
                fs::copy(from, &sibling).map_err(|e| {
                    format!(
                        "cross-device copy {} -> {} failed: {e}",
                        from.display(),
                        sibling.display()
                    )
                })?;
                if let Err(rename_err) = fs::rename(&sibling, to) {
                    let _ = fs::remove_file(&sibling);
                    return Err(format!(
                        "atomic rename {} -> {} failed: {rename_err}",
                        sibling.display(),
                        to.display()
                    ));
                }
                let _ = fs::remove_file(from);
                Ok(())
            }
            Err(err) => Err(format!(
                "atomic rename {} -> {} failed: {err}",
                from.display(),
                to.display()
            )),
        }
    }

    fn current_uid(&self) -> u32 {
        owo_config::current_euid()
    }
}

/// Options for `owo install`.
#[derive(Debug, Default, Clone)]
pub struct InstallOptions {
    pub component: String,
    pub from_file: Option<PathBuf>,
    pub url: Option<String>,
    pub sha256: Option<String>,
    pub sha256sums: Option<PathBuf>,
    pub output_path: Option<PathBuf>,
    pub stage_dir: Option<PathBuf>,
    pub verify_codesign: bool,
    pub team_id: Option<String>,
    pub verify_stapler: bool,
    pub slsa_bundle: Option<PathBuf>,
    pub slsa_repo: Option<String>,
    pub entitlements_policy: Option<String>,
    pub dry_run: bool,
    pub as_json: bool,
}

/// Serializable report emitted by `owo install`.
#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub component: String,
    pub zone_mode: String,
    pub output_path: PathBuf,
    pub dry_run: bool,
    pub fetch_args: Vec<String>,
    pub fetch_output: String,
}

/// Options for `owo uninstall`.
#[derive(Debug, Default, Clone)]
pub struct UninstallOptions {
    pub component: String,
    pub purge_data: bool,
    pub dry_run: bool,
    pub assume_yes: bool,
    pub as_json: bool,
}

/// Serializable report emitted by `owo uninstall`.
#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub component: String,
    pub tier: u8,
    pub dry_run: bool,
    pub keychain_services_shredded: Vec<String>,
    pub removed_paths: Vec<PathBuf>,
    pub preserved_config_and_vaults: bool,
    pub tcc_reset_bundle_id: Option<String>,
}

/// Rejects empty, relative, root, `$HOME`, `/tmp`, `/private/tmp`, `..`, or control-char paths.
pub fn validate_safe_target_path(path: &Path, home_dir: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() {
        return Err("refusing empty path".to_string());
    }
    if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        return Err(format!("refusing path with control characters: {raw}"));
    }
    if !path.is_absolute() {
        return Err(format!("refusing non-absolute path: {}", path.display()));
    }
    validate_no_traversal(path).map_err(|e| e.to_string())?;
    if path == Path::new("/") || path == home_dir {
        return Err(format!("refusing protected root path: {}", path.display()));
    }
    if path.starts_with("/tmp") || path.starts_with("/private/tmp") {
        return Err(format!(
            "refusing world-writable /tmp path: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Refuses any path whose `lstat` reveals a symlink (`O_NOFOLLOW` invariant) or an unexpected
/// stat error (failing closed on `ELOOP`, `EACCES`, `ENOTDIR`, etc.).
pub fn refuse_if_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing symlink target: {}", path.display()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to lstat {}: {err}", path.display())),
    }
}

/// Executes the 3-Zone install pipeline (`Zone B1 -> Zone B2/B3 owo-fetch -> atomic rename(2)`).
pub fn run_install(
    opts: &InstallOptions,
    paths: &InstallPaths,
    ops: &dyn SystemOps,
) -> Result<InstallReport, String> {
    let spec = lookup_component(&opts.component).ok_or_else(|| {
        format!(
            "unknown or disallowed component '{}'; allowed: {}",
            opts.component,
            allowed_components().join(", ")
        )
    })?;

    let zone_mode = match (&opts.from_file, &opts.url) {
        (Some(_), None) => "zone-b3-air-gap",
        (None, Some(_)) => "zone-b2-https-tls13",
        (Some(_), Some(_)) => {
            return Err("specify exactly one of --from-file or --url (not both)".to_string());
        }
        (None, None) => {
            return Err(format!(
                "owo install requires --from-file <bundle>.owo-pkg (air-gap Zone B3) or --url <https-url> (Zone B2 owo-fetch) with --sha256/--sha256sums; or install via `brew install OwO-Workshop/owo/{}`",
                spec.id
            ));
        }
    };

    if opts.sha256.is_none() && opts.sha256sums.is_none() {
        return Err(
            "missing pinned digest: supply --sha256 <64-hex> or --sha256sums <file>".to_string(),
        );
    }
    if opts.sha256.is_some() && opts.sha256sums.is_some() {
        return Err("specify exactly one of --sha256 or --sha256sums".to_string());
    }

    let dest = match &opts.output_path {
        Some(p) => p.clone(),
        None => default_install_destination(&spec, paths),
    };
    validate_safe_target_path(&dest, &paths.home_dir)?;
    refuse_if_symlink(&dest)?;

    let dest_parent = dest
        .parent()
        .ok_or_else(|| format!("destination has no parent directory: {}", dest.display()))?;
    refuse_if_symlink(dest_parent)?;

    let stage_dir = match &opts.stage_dir {
        Some(d) => d.clone(),
        None => paths.runtime_dir.join("staging"),
    };
    validate_safe_target_path(&stage_dir, &paths.home_dir)?;
    refuse_if_symlink(&stage_dir)?;

    // Place `owo-fetch`'s `--out` inside the `0700` `stage_dir` so `owo-fetch`'s strict `0700`
    // parent-dir check succeeds even when `dest_parent` is a standard `0755`/`0775` install dir.
    let staged_out = stage_dir.join(format!(
        ".owo-verified-{}-{}.tmp",
        spec.id,
        std::process::id()
    ));
    refuse_if_symlink(&staged_out)?;

    let mut fetch_args: Vec<String> = Vec::new();
    if let Some(ref file) = opts.from_file {
        validate_no_traversal(file).map_err(|e| e.to_string())?;
        refuse_if_symlink(file)?;
        fetch_args.push("--from-file".to_string());
        fetch_args.push(file.display().to_string());
    } else if let Some(ref url) = opts.url {
        fetch_args.push("--url".to_string());
        fetch_args.push(url.clone());
    }

    if let Some(ref hex) = opts.sha256 {
        fetch_args.push("--sha256".to_string());
        fetch_args.push(hex.clone());
    } else if let Some(ref sums) = opts.sha256sums {
        validate_no_traversal(sums).map_err(|e| e.to_string())?;
        refuse_if_symlink(sums)?;
        fetch_args.push("--sha256sums".to_string());
        fetch_args.push(sums.display().to_string());
    }

    fetch_args.push("--stage-dir".to_string());
    fetch_args.push(stage_dir.display().to_string());
    fetch_args.push("--out".to_string());
    fetch_args.push(staged_out.display().to_string());

    if opts.verify_codesign {
        fetch_args.push("--verify-codesign".to_string());
    }
    if let Some(ref team) = opts.team_id {
        fetch_args.push("--team-id".to_string());
        fetch_args.push(team.clone());
    }
    if opts.verify_stapler {
        fetch_args.push("--verify-stapler".to_string());
    }
    if let Some(ref bundle) = opts.slsa_bundle {
        validate_no_traversal(bundle).map_err(|e| e.to_string())?;
        refuse_if_symlink(bundle)?;
        fetch_args.push("--slsa-bundle".to_string());
        fetch_args.push(bundle.display().to_string());
    }
    if let Some(ref repo) = opts.slsa_repo {
        fetch_args.push("--slsa-repo".to_string());
        fetch_args.push(repo.clone());
    }
    if let Some(ref policy) = opts.entitlements_policy {
        fetch_args.push("--entitlements-policy".to_string());
        fetch_args.push(policy.clone());
    }

    if opts.dry_run {
        return Ok(InstallReport {
            component: spec.id.to_string(),
            zone_mode: zone_mode.to_string(),
            output_path: dest,
            dry_run: true,
            fetch_args,
            fetch_output: "dry-run: owo-fetch and atomic rename skipped".to_string(),
        });
    }

    ensure_secure_dir(&stage_dir).map_err(|e| format!("staging dir error: {e}"))?;
    if !dest_parent.exists() {
        fs::create_dir_all(dest_parent)
            .map_err(|e| format!("failed to create {}: {e}", dest_parent.display()))?;
    }

    let fetch_output = ops.run_owo_fetch(&fetch_args)?;
    if let Err(err) = ops.rename_atomic(&staged_out, &dest) {
        let _ = fs::remove_file(&staged_out);
        return Err(err);
    }

    Ok(InstallReport {
        component: spec.id.to_string(),
        zone_mode: zone_mode.to_string(),
        output_path: dest,
        dry_run: false,
        fetch_args,
        fetch_output,
    })
}

fn default_install_destination(spec: &ComponentSpec, paths: &InstallPaths) -> PathBuf {
    if let Some(bin) = spec.binary_names.first() {
        let bin_dir = paths
            .bin_dirs
            .first()
            .cloned()
            .unwrap_or_else(|| paths.home_dir.join(".local").join("bin"));
        return bin_dir.join(bin);
    }
    if let Some(ref app_name) = spec.app_bundle_name {
        let app_dir = paths
            .app_dirs
            .last()
            .cloned()
            .unwrap_or_else(|| paths.home_dir.join("Applications"));
        return app_dir.join(app_name);
    }
    paths.home_dir.join(".local").join("bin").join(&spec.id)
}

/// Executes Tier-1 or Tier-2 (`--purge-data`) clean uninstall for an allowlisted component.
pub fn run_uninstall(
    opts: &UninstallOptions,
    paths: &InstallPaths,
    ops: &dyn SystemOps,
) -> Result<UninstallReport, String> {
    let share_dirs = default_component_share_dirs();
    run_uninstall_with_manifests(opts, paths, &share_dirs, true, ops)
}

/// Executes Tier-1 or Tier-2 (`--purge-data`) clean uninstall resolving drop-in component manifests
/// from `manifest_share_dirs` and `paths.app_dirs`.
pub fn run_uninstall_with_manifests(
    opts: &UninstallOptions,
    paths: &InstallPaths,
    manifest_share_dirs: &[PathBuf],
    require_signed: bool,
    ops: &dyn SystemOps,
) -> Result<UninstallReport, String> {
    let spec = lookup_component_in(
        &opts.component,
        manifest_share_dirs,
        &paths.app_dirs,
        require_signed,
    )
    .ok_or_else(|| {
        format!(
            "unknown or disallowed component '{}'; allowed: {}",
            opts.component,
            allowed_components().join(", ")
        )
    })?;

    let rt_path = Path::new(&spec.runtime_subdir);
    let mut rt_comps = rt_path.components();
    if rt_comps.next().is_none()
        || !rt_path
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err(format!(
            "refusing unsafe purge_metadata.runtime_dir '{}'",
            spec.runtime_subdir
        ));
    }

    let mut launchd_labels: Vec<String> = spec.launchd_label.into_iter().collect();
    if spec.id == "owo-control"
        && !launchd_labels
            .iter()
            .any(|l| l == crate::daemon::OWOD_LAUNCH_AGENT_LABEL)
    {
        launchd_labels.insert(0, crate::daemon::OWOD_LAUNCH_AGENT_LABEL.to_string());
    }
    let plist_paths: Vec<PathBuf> = launchd_labels
        .iter()
        .map(|label| paths.launch_agents_dir.join(format!("{label}.plist")))
        .collect();

    let mut app_targets: Vec<PathBuf> = Vec::new();
    if let Some(ref app_name) = spec.app_bundle_name {
        for dir in &paths.app_dirs {
            app_targets.push(dir.join(app_name));
        }
    }

    let libexec_dir = paths.home_dir.join(".local").join("libexec");
    let mut bin_targets: Vec<PathBuf> = Vec::new();
    for dir in &paths.bin_dirs {
        for bin in &spec.binary_names {
            bin_targets.push(dir.join(bin));
        }
    }
    if spec.id == "owo-control" {
        for helper in ["owod", "owo-fetch", "owo-hw-broker"] {
            bin_targets.push(libexec_dir.join(helper));
        }
    } else if spec.id == "owo-hardware" {
        bin_targets.push(libexec_dir.join("owo-hw-broker"));
    }

    let component_runtime_dir = paths.runtime_dir.join(spec.runtime_subdir);
    let mut socket_targets: Vec<PathBuf> = spec
        .runtime_sockets
        .iter()
        .map(|s| component_runtime_dir.join(s))
        .collect();
    let mut tier1_cache_dirs: Vec<PathBuf> = Vec::new();
    if spec.id == "owo-control" {
        socket_targets.push(paths.runtime_dir.join("owod.sock"));
        socket_targets.push(paths.runtime_dir.join("ui.sock"));
        socket_targets.push(paths.runtime_dir.join(".owod.lock"));
        socket_targets.push(paths.runtime_dir.join(".ui.sock.lock"));
        tier1_cache_dirs.push(paths.runtime_dir.join("cache").join("abilities"));
    } else if spec.id == "owo-hardware" {
        socket_targets.push(component_runtime_dir.join(".broker.sock.lock"));
        socket_targets.push(component_runtime_dir.join(".control.sock.lock"));
    }

    let mut purge_dirs: Vec<PathBuf> = Vec::new();
    let mut purge_files: Vec<PathBuf> = Vec::new();
    if opts.purge_data {
        purge_dirs.push(component_runtime_dir.clone());
        if let Some(toml_name) = spec.overlay_toml {
            purge_files.push(paths.config_dir.join(toml_name));
        }
        if spec.id == "owo-control" {
            purge_files.push(paths.config_dir.join("mcp-policy.toml"));
            purge_files.push(paths.config_dir.join("services").join("hardware.json"));
            purge_dirs.push(paths.runtime_dir.join("approvals"));
            purge_dirs.push(paths.runtime_dir.join("mcp"));
        }
    }

    // Preflight: validate every candidate and intermediate directory BEFORE any state mutation.
    refuse_if_symlink(&paths.launch_agents_dir)?;
    refuse_if_symlink(&paths.runtime_dir)?;
    refuse_if_symlink(&paths.config_dir)?;
    refuse_if_symlink(&component_runtime_dir)?;
    for dir in paths.app_dirs.iter().chain(paths.bin_dirs.iter()) {
        refuse_if_symlink(dir)?;
    }
    if spec.id == "owo-control" || spec.id == "owo-hardware" {
        refuse_if_symlink(&libexec_dir)?;
    }
    if spec.id == "owo-control" {
        refuse_if_symlink(&paths.runtime_dir.join("cache"))?;
    }
    if opts.purge_data && spec.id == "owo-control" {
        refuse_if_symlink(&paths.config_dir.join("services"))?;
    }
    for p in &plist_paths {
        validate_safe_target_path(p, &paths.home_dir)?;
        refuse_if_symlink(p)?;
    }
    for p in app_targets
        .iter()
        .chain(bin_targets.iter())
        .chain(socket_targets.iter())
        .chain(tier1_cache_dirs.iter())
        .chain(purge_dirs.iter())
        .chain(purge_files.iter())
    {
        validate_safe_target_path(p, &paths.home_dir)?;
        refuse_if_symlink(p)?;
    }

    let mut keychain_shredded: Vec<String> = Vec::new();
    let mut removed_paths: Vec<PathBuf> = Vec::new();

    // Tier-2 crypto-shred MUST run strictly FIRST before any file or directory is unlinked.
    if opts.purge_data {
        for svc in &spec.keychain_services {
            if !opts.dry_run {
                let _ = ops.delete_keychain_service(svc)?;
            }
            keychain_shredded.push(svc.clone());
        }
    }

    // Tier-1 removal: unload LaunchAgents, remove plists, .app bundles, binaries, runtime sockets.
    for label in &launchd_labels {
        if !opts.dry_run {
            ops.bootout_launch_agent(ops.current_uid(), label)?;
        }
    }
    for p in &plist_paths {
        if path_exists_nofollow(p) {
            if !opts.dry_run {
                ops.remove_file(p)?;
            }
            removed_paths.push(p.clone());
        }
    }
    for app in &app_targets {
        if path_exists_nofollow(app) {
            if !opts.dry_run {
                ops.remove_dir_all(app)?;
            }
            removed_paths.push(app.clone());
        }
    }
    for bin in &bin_targets {
        if path_exists_nofollow(bin) {
            if !opts.dry_run {
                ops.remove_file(bin)?;
            }
            removed_paths.push(bin.clone());
        }
    }
    for sock in &socket_targets {
        if path_exists_nofollow(sock) {
            if !opts.dry_run {
                ops.remove_file(sock)?;
            }
            removed_paths.push(sock.clone());
        }
    }
    for cache_dir in &tier1_cache_dirs {
        if path_exists_nofollow(cache_dir) {
            if !opts.dry_run {
                ops.remove_dir_all(cache_dir)?;
            }
            removed_paths.push(cache_dir.clone());
        }
    }

    // Tier-2 disk purge & TCC reset (after Keychain crypto-shred and Tier-1 removal).
    let mut tcc_reset_bundle_id = None;
    if opts.purge_data {
        for dir in &purge_dirs {
            if path_exists_nofollow(dir) {
                if !opts.dry_run {
                    ops.remove_dir_all(dir)?;
                }
                removed_paths.push(dir.clone());
            }
        }
        for file in &purge_files {
            if path_exists_nofollow(file) {
                if !opts.dry_run {
                    ops.remove_file(file)?;
                }
                removed_paths.push(file.clone());
            }
        }
        if spec.tcc_reset {
            if !opts.dry_run {
                ops.reset_tcc(&spec.bundle_id)?;
            }
            tcc_reset_bundle_id = Some(spec.bundle_id.to_string());
        }
    }

    Ok(UninstallReport {
        component: spec.id.to_string(),
        tier: if opts.purge_data { 2 } else { 1 },
        dry_run: opts.dry_run,
        keychain_services_shredded: keychain_shredded,
        removed_paths,
        preserved_config_and_vaults: !opts.purge_data,
        tcc_reset_bundle_id,
    })
}

fn path_exists_nofollow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Returns `true` when `spec` appears to be installed and managed by Homebrew on Apple Silicon
/// (`/opt/homebrew/Cellar` or `/opt/homebrew/Caskroom`). Strictly read-only, zero network.
#[must_use]
pub fn is_homebrew_managed(spec: &ComponentSpec) -> bool {
    let cask_dir = Path::new("/opt/homebrew/Caskroom").join(&spec.id);
    if cask_dir.is_dir() {
        return true;
    }
    let cellar_dir = Path::new("/opt/homebrew/Cellar").join(&spec.id);
    if cellar_dir.is_dir() {
        return true;
    }
    for bin in &spec.binary_names {
        let brew_bin = Path::new("/opt/homebrew/bin").join(bin);
        if let Ok(target) = fs::read_link(&brew_bin)
            && target.to_string_lossy().contains("Cellar/")
        {
            return true;
        }
    }
    false
}

/// Executes Tier-1 or Tier-2 (`--purge-data`) clean uninstall across every known component,
/// removing `owo-control` last.
pub fn run_uninstall_all(
    purge_data: bool,
    dry_run: bool,
    paths: &InstallPaths,
    ops: &dyn SystemOps,
) -> Result<Vec<UninstallReport>, String> {
    let specs = known_component_specs();
    let mut reports = Vec::with_capacity(specs.len());
    for spec in specs.iter().filter(|s| s.id != "owo-control") {
        let opts = UninstallOptions {
            component: spec.id.clone(),
            purge_data,
            dry_run,
            assume_yes: true,
            as_json: false,
        };
        reports.push(run_uninstall(&opts, paths, ops)?);
    }
    let control_opts = UninstallOptions {
        component: "owo-control".to_string(),
        purge_data,
        dry_run,
        assume_yes: true,
        as_json: false,
    };
    reports.push(run_uninstall(&control_opts, paths, ops)?);
    Ok(reports)
}

/// CLI entrypoint for `owo install`.
pub fn run_install_command(
    config_dir: &Path,
    runtime_dir: &Path,
    args: &[String],
) -> Result<String, String> {
    if args.is_empty()
        || args[0] == "help"
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        return Ok(install_usage().to_string());
    }

    let mut opts = InstallOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--from-file" => {
                i += 1;
                opts.from_file = Some(PathBuf::from(
                    args.get(i).ok_or("--from-file requires a path")?,
                ));
            }
            "--url" => {
                i += 1;
                opts.url = Some(args.get(i).ok_or("--url requires an https:// URL")?.clone());
            }
            "--sha256" => {
                i += 1;
                opts.sha256 = Some(
                    args.get(i)
                        .ok_or("--sha256 requires a 64-hex digest")?
                        .clone(),
                );
            }
            "--sha256sums" => {
                i += 1;
                opts.sha256sums = Some(PathBuf::from(
                    args.get(i).ok_or("--sha256sums requires a file path")?,
                ));
            }
            "--out" => {
                i += 1;
                opts.output_path = Some(PathBuf::from(args.get(i).ok_or("--out requires a path")?));
            }
            "--stage-dir" => {
                i += 1;
                opts.stage_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--stage-dir requires a directory path")?,
                ));
            }
            "--verify-codesign" => opts.verify_codesign = true,
            "--team-id" => {
                i += 1;
                opts.team_id = Some(
                    args.get(i)
                        .ok_or("--team-id requires a 10-char Apple Developer ID Team ID")?
                        .clone(),
                );
                opts.verify_codesign = true;
            }
            "--verify-stapler" => opts.verify_stapler = true,
            "--slsa-bundle" => {
                i += 1;
                opts.slsa_bundle = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--slsa-bundle requires a .sigstore.json path")?,
                ));
            }
            "--slsa-repo" => {
                i += 1;
                opts.slsa_repo = Some(
                    args.get(i)
                        .ok_or("--slsa-repo requires a repo name")?
                        .clone(),
                );
            }
            "--entitlements-policy" => {
                i += 1;
                opts.entitlements_policy = Some(
                    args.get(i)
                        .ok_or(
                            "--entitlements-policy requires 'zone-b1', 'zone-b1-p2p', or 'zone-b2'",
                        )?
                        .clone(),
                );
            }
            "--dry-run" => opts.dry_run = true,
            "--json" => opts.as_json = true,
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown install flag '{flag}'\n\n{}",
                    install_usage()
                ));
            }
            pos => {
                if opts.component.is_empty() {
                    opts.component = pos.to_string();
                } else {
                    return Err(format!("unexpected argument '{pos}'"));
                }
            }
        }
        i += 1;
    }

    if opts.component.is_empty() {
        return Err(format!("missing <component>\n\n{}", install_usage()));
    }

    let paths = InstallPaths::from_defaults(config_dir.to_path_buf(), runtime_dir.to_path_buf())?;
    let report = run_install(&opts, &paths, &RealSystemOps)?;
    if opts.as_json {
        serde_json::to_string_pretty(&report)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else if report.dry_run {
        Ok(format!(
            "[dry-run] would install {} ({}) -> {} via owo-fetch {}\n",
            report.component,
            report.zone_mode,
            report.output_path.display(),
            report.fetch_args.join(" ")
        ))
    } else {
        Ok(format!(
            "Installed {} ({}) -> {}\n{}\n",
            report.component,
            report.zone_mode,
            report.output_path.display(),
            report.fetch_output
        ))
    }
}

/// CLI entrypoint for `owo uninstall`.
pub fn run_uninstall_command(
    config_dir: &Path,
    runtime_dir: &Path,
    args: &[String],
) -> Result<String, String> {
    if args.is_empty()
        || args[0] == "help"
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        return Ok(uninstall_usage().to_string());
    }

    let mut opts = UninstallOptions::default();
    let mut all_components = false;
    for arg in args {
        match arg.as_str() {
            "--all" => all_components = true,
            "--purge-data" => opts.purge_data = true,
            "--dry-run" => opts.dry_run = true,
            "--yes" | "-y" => opts.assume_yes = true,
            "--json" => opts.as_json = true,
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown uninstall flag '{flag}'\n\n{}",
                    uninstall_usage()
                ));
            }
            pos => {
                if opts.component.is_empty() {
                    opts.component = pos.to_string();
                } else {
                    return Err(format!("unexpected argument '{pos}'"));
                }
            }
        }
    }

    if all_components && !opts.component.is_empty() {
        return Err(format!(
            "specify either <component> or --all, not both\n\n{}",
            uninstall_usage()
        ));
    }

    if all_components {
        opts.component = "all".to_string();
        confirm_uninstall_or_abort(&opts)?;
        let paths =
            InstallPaths::from_defaults(config_dir.to_path_buf(), runtime_dir.to_path_buf())?;
        let reports = run_uninstall_all(opts.purge_data, opts.dry_run, &paths, &RealSystemOps)?;
        if opts.as_json {
            return serde_json::to_string_pretty(&reports)
                .map(|s| format!("{s}\n"))
                .map_err(|e| e.to_string());
        }
        let mut out = String::new();
        for report in &reports {
            out.push_str(&render_uninstall_text(report));
        }
        return Ok(out);
    }

    if opts.component.is_empty() {
        return Err(format!(
            "missing <component> or --all\n\n{}",
            uninstall_usage()
        ));
    }

    // Fail closed on invalid component before prompting.
    if lookup_component(&opts.component).is_none() {
        return Err(format!(
            "unknown or disallowed component '{}'; allowed: {}",
            opts.component,
            allowed_components().join(", ")
        ));
    }

    confirm_uninstall_or_abort(&opts)?;

    let paths = InstallPaths::from_defaults(config_dir.to_path_buf(), runtime_dir.to_path_buf())?;
    let report = run_uninstall(&opts, &paths, &RealSystemOps)?;
    if opts.as_json {
        serde_json::to_string_pretty(&report)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else {
        Ok(render_uninstall_text(&report))
    }
}

fn confirm_uninstall_or_abort(opts: &UninstallOptions) -> Result<(), String> {
    if opts.dry_run || opts.assume_yes {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        return Err("non-interactive shell requires --yes (or --dry-run)".to_string());
    }
    let prompt = if opts.purge_data {
        format!(
            "Tier-2 uninstall (--purge-data) for '{}' will crypto-shred Keychain keys FIRST, delete runtime data & overlay config, and reset TCC. Proceed? [y/N] ",
            opts.component
        )
    } else {
        format!(
            "Tier-1 uninstall for '{}' will remove the app/binary, LaunchAgent plist, and runtime socket (preserving ~/.config/owo/ and .owoe vaults). Proceed? [y/N] ",
            opts.component
        )
    };
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut reply = String::new();
    io::stdin()
        .read_line(&mut reply)
        .map_err(|e| format!("failed to read confirmation: {e}"))?;
    match reply.trim() {
        "y" | "Y" | "yes" | "YES" => Ok(()),
        _ => Err("aborted by user".to_string()),
    }
}

fn render_uninstall_text(report: &UninstallReport) -> String {
    let mut out = String::new();
    let prefix = if report.dry_run { "[dry-run] " } else { "" };
    out.push_str(&format!(
        "{prefix}OwO Uninstall (Tier {}): {}\n",
        report.tier, report.component
    ));
    if !report.keychain_services_shredded.is_empty() {
        out.push_str(&format!(
            "  Keychain crypto-shred (first): {}\n",
            report.keychain_services_shredded.join(", ")
        ));
    }
    if report.removed_paths.is_empty() {
        out.push_str("  Removed paths: (none present)\n");
    } else {
        out.push_str("  Removed paths:\n");
        for p in &report.removed_paths {
            out.push_str(&format!("    - {}\n", p.display()));
        }
    }
    if report.preserved_config_and_vaults {
        out.push_str("  Preserved: ~/.config/owo/ and encrypted .owoe vaults\n");
    }
    if let Some(ref bundle) = report.tcc_reset_bundle_id {
        out.push_str(&format!("  TCC reset: {bundle}\n"));
    }
    out
}

fn install_usage() -> &'static str {
    "Usage:\n  owo install <component> (--from-file <bundle>.owo-pkg | --url <https-url>) (--sha256 <hex> | --sha256sums <file>) [--out <path>] [--stage-dir <dir>] [--verify-codesign] [--team-id <id>] [--verify-stapler] [--slsa-bundle <path>] [--slsa-repo <repo>] [--entitlements-policy <zone-b1|zone-b1-p2p|zone-b2>] [--dry-run] [--json]\n"
}

fn uninstall_usage() -> &'static str {
    "Usage:\n  owo uninstall (<component> | --all) [--purge-data] [--dry-run] [--yes|-y] [--json]\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_owo_fetch_prefers_override_then_relative_libexec_and_never_uses_path()
    -> Result<(), String> {
        let base = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("o75-fetch-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bin_dir = base.join("pkg").join("bin");
        let libexec_dir = base.join("pkg").join("libexec");
        fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&libexec_dir).map_err(|e| e.to_string())?;

        let fake_exe = bin_dir.join("owo");
        let fake_fetch = libexec_dir.join("owo-fetch");
        fs::write(&fake_fetch, "#!/bin/sh\n").map_err(|e| e.to_string())?;
        let search_dirs: Vec<PathBuf> =
            crate::daemon::libexec_search_dirs_with(Some(&fake_exe), Some(&base))
                .into_iter()
                .filter(|d| !d.starts_with("/opt/homebrew") && !d.starts_with("/usr/local"))
                .collect();

        // Explicit OWO_FETCH_BIN override wins.
        let explicit = PathBuf::from("/custom/libexec/owo-fetch");
        assert_eq!(
            resolve_owo_fetch_with(Some(&explicit), &search_dirs),
            Ok(explicit)
        );

        // Without override, ../libexec/owo-fetch relative to current_exe wins.
        assert_eq!(
            resolve_owo_fetch_with(None, &search_dirs),
            Ok(fake_fetch.clone())
        );

        // Missing helper fails closed (never falls back to bare "owo-fetch" on $PATH).
        fs::remove_file(&fake_fetch).map_err(|e| e.to_string())?;
        let err = resolve_owo_fetch_with(None, &search_dirs);
        assert!(err.is_err(), "missing helper must fail closed");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
