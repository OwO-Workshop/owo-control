//! `owo daemon` lifecycle management for `dev.constdecimalserrno.owod` (`OWOD.md` §2.1, §4.3).
//!
//! Manages LaunchAgent plist rendering/installation, `0700` runtime/log dir preparation,
//! `SUN_LEN <= 103` path resolution with `_CS_DARWIN_USER_TEMP_DIR` fallback, `owod.sock`
//! status probing, graceful `update.drain`, and `launchctl` orchestration.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use owo_ctl::{
    darwin_user_temp_dir, ensure_socket_dir, resolve_socket_path_with, validate_socket_path,
};
use serde::Serialize;

use crate::ctl_client::{
    ComponentProtocolStatus, OwodClientConfig, OwodOutcome, format_ctl_error, owod_probe_status,
    owod_update_drain,
};

/// Canonical macOS LaunchAgent label for `owod`.
pub const OWOD_LAUNCH_AGENT_LABEL: &str = "dev.constdecimalserrno.owod";

/// Legacy UI LaunchAgent label retired in favor of `owod`'s built-in `ui.sock` listener.
const LEGACY_CONTROL_UI_LABEL: &str = "dev.owo.control-ui";

/// Canonical macOS LaunchAgent label for `owo-hw-broker`.
const HW_BROKER_LAUNCH_AGENT_LABEL: &str = "dev.constdecimalserrno.owo-hw-broker";

/// Environment variable disabling automatic on-demand `owod` LaunchAgent bootstrapping
/// (e.g. in isolated test sandboxes).
pub const ENV_DISABLE_AUTO_BOOTSTRAP: &str = "OWO_DISABLE_AUTO_BOOTSTRAP";

/// Result of an idempotent on-demand `owod` LaunchAgent auto-bootstrap attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoBootstrapOutcome {
    /// `owod.sock` is already present on disk.
    AlreadyPresent,
    /// Skipped by guard (`OWO_DISABLE_AUTO_BOOTSTRAP`, custom `OWO_RUNTIME_DIR`/`OWO_CTL_SOCK`).
    Skipped(&'static str),
    /// `owod` binary was not found in any trusted `libexec/` directory.
    BinaryNotFound,
    /// `dev.constdecimalserrno.owod.plist` was installed and bootstrapped with `launchctl`.
    Bootstrapped(PathBuf),
    /// Best-effort bootstrap failed (caller degrades cleanly to Pillar 1 standalone mode).
    Failed(String),
}

/// Pure guard deciding whether CLI/app startup should auto-bootstrap the `owod` LaunchAgent.
///
/// Returns `false` when `owod.sock` already exists, when `OWO_DISABLE_AUTO_BOOTSTRAP` is truthy
/// (`1`, `true`, `yes`), or when `OWO_RUNTIME_DIR` / `OWO_CTL_SOCK` overrides the default host
/// runtime path (protecting test sandboxes from mutating `~/Library/LaunchAgents`).
#[must_use]
pub fn should_auto_bootstrap_owod(
    owod_sock_exists: bool,
    disable_env: Option<&str>,
    custom_runtime_dir_env: bool,
    custom_ctl_sock_env: bool,
) -> bool {
    if owod_sock_exists || custom_runtime_dir_env || custom_ctl_sock_env {
        return false;
    }
    if let Some(raw) = disable_env {
        let trimmed = raw.trim();
        if trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
        {
            return false;
        }
    }
    true
}

/// Testable idempotent on-demand `owod` LaunchAgent auto-bootstrapper.
pub fn maybe_auto_bootstrap_owod_with(
    paths: &DaemonPaths,
    libexec_dirs: &[PathBuf],
    uid: u32,
    disable_env: Option<&str>,
    custom_runtime_dir_env: bool,
    custom_ctl_sock_env: bool,
    runner: &dyn LaunchctlRunner,
) -> AutoBootstrapOutcome {
    if fs::symlink_metadata(&paths.owod_socket).is_ok() {
        return AutoBootstrapOutcome::AlreadyPresent;
    }
    if !should_auto_bootstrap_owod(
        false,
        disable_env,
        custom_runtime_dir_env,
        custom_ctl_sock_env,
    ) {
        let reason = if custom_runtime_dir_env || custom_ctl_sock_env {
            "custom runtime/socket env override"
        } else {
            "disabled by OWO_DISABLE_AUTO_BOOTSTRAP"
        };
        return AutoBootstrapOutcome::Skipped(reason);
    }
    let Some(bin) = resolve_libexec_binary("owod", libexec_dirs) else {
        return AutoBootstrapOutcome::BinaryNotFound;
    };
    match daemon_install(paths, &bin, uid, false, runner) {
        Ok(_) => AutoBootstrapOutcome::Bootstrapped(bin),
        Err(err) => AutoBootstrapOutcome::Failed(err),
    }
}

/// Idempotently bootstraps `dev.constdecimalserrno.owod.plist` when `owod.sock` is absent
/// and `libexec/owod` is installed (skipping test sandboxes with `OWO_DISABLE_AUTO_BOOTSTRAP=1`
/// or custom `OWO_RUNTIME_DIR` / `OWO_CTL_SOCK`).
#[must_use]
pub fn maybe_auto_bootstrap_owod() -> AutoBootstrapOutcome {
    let Ok(paths) = DaemonPaths::from_env() else {
        return AutoBootstrapOutcome::Skipped("HOME unavailable");
    };
    let disable_env = std::env::var(ENV_DISABLE_AUTO_BOOTSTRAP).ok();
    let custom_runtime = std::env::var_os("OWO_RUNTIME_DIR").is_some_and(|v| !v.is_empty());
    let custom_sock = std::env::var_os("OWO_CTL_SOCK").is_some_and(|v| !v.is_empty());
    let outcome = maybe_auto_bootstrap_owod_with(
        &paths,
        &default_libexec_search_dirs(),
        current_uid(),
        disable_env.as_deref(),
        custom_runtime,
        custom_sock,
        &SystemLaunchctlRunner,
    );
    if matches!(outcome, AutoBootstrapOutcome::Bootstrapped(_)) {
        maybe_bootstrap_hw_broker(&paths.launch_agents_dir, &default_libexec_search_dirs());
        // Give launchd up to 250ms to create the SockPathName socket before first connect.
        for _ in 0..10 {
            if fs::symlink_metadata(&paths.owod_socket).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
    outcome
}

/// Canonical `ui.sock` filename alongside `owod.sock`.
pub const DEFAULT_UI_SOCKET_NAME: &str = "ui.sock";

/// Default `update.drain` deadline in milliseconds (`OWOD.md` §4.3).
pub const DEFAULT_DRAIN_DEADLINE_MS: u64 = 2_000;

/// Checked-in LaunchAgent plist template bundled at compile time.
const OWOD_PLIST_TEMPLATE: &str =
    include_str!("../../../launchd/dev.constdecimalserrno.owod.plist");

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolved host paths for the user's `owod` LaunchAgent and runtime sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonPaths {
    pub launch_agents_dir: PathBuf,
    pub plist_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub owod_socket: PathBuf,
    pub ui_socket: PathBuf,
    pub log_dir: PathBuf,
}

impl DaemonPaths {
    /// Pure, testable path resolver honoring `SPEC.md` §2.1 (`SUN_LEN <= 103` with
    /// `_CS_DARWIN_USER_TEMP_DIR` fallback for both `owod.sock` and `ui.sock`).
    pub fn resolve_with(
        env_ctl_sock: Option<&Path>,
        env_runtime_dir: Option<&Path>,
        home_dir: &Path,
        darwin_tmp: Option<&Path>,
    ) -> Result<Self, String> {
        let owod_socket =
            resolve_socket_path_with(env_ctl_sock, env_runtime_dir, Some(home_dir), darwin_tmp)
                .map_err(|e| e.to_string())?;
        let runtime_dir = owod_socket
            .parent()
            .ok_or_else(|| format!("invalid owod.sock path: {}", owod_socket.display()))?
            .to_path_buf();
        let ui_socket = runtime_dir.join(DEFAULT_UI_SOCKET_NAME);
        validate_socket_path(&ui_socket).map_err(|e| e.to_string())?;

        let launch_agents_dir = home_dir.join("Library").join("LaunchAgents");
        let plist_path = launch_agents_dir.join(format!("{OWOD_LAUNCH_AGENT_LABEL}.plist"));
        let log_dir = home_dir.join("Library").join("Logs").join("owo");

        Ok(Self {
            launch_agents_dir,
            plist_path,
            runtime_dir,
            owod_socket,
            ui_socket,
            log_dir,
        })
    }

    /// Resolves `DaemonPaths` from the current process environment.
    pub fn from_env() -> Result<Self, String> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "HOME environment variable is not set".to_string())?;
        let env_ctl_sock = std::env::var_os("OWO_CTL_SOCK").map(PathBuf::from);
        let env_runtime_dir = std::env::var_os("OWO_RUNTIME_DIR").map(PathBuf::from);
        let darwin_tmp = darwin_user_temp_dir();
        Self::resolve_with(
            env_ctl_sock.as_deref(),
            env_runtime_dir.as_deref(),
            &home,
            darwin_tmp.as_deref(),
        )
    }
}

/// Result of inspecting a LaunchAgent plist file on disk.
#[derive(Debug, Clone, Serialize)]
pub struct PlistInspection {
    pub path: PathBuf,
    pub installed: bool,
    pub is_symlink: bool,
    pub sock_path_mode_ok: bool,
    pub error: Option<String>,
}

fn plist_err(
    path: &Path,
    installed: bool,
    is_symlink: bool,
    msg: impl Into<String>,
) -> PlistInspection {
    PlistInspection {
        path: path.to_path_buf(),
        installed,
        is_symlink,
        sock_path_mode_ok: false,
        error: Some(msg.into()),
    }
}

/// Inspects an `owod` LaunchAgent plist on disk using `O_NOFOLLOW | O_CLOEXEC` (refusing
/// symlinks and non-regular files, and verifying `SockPathMode == 384`).
#[must_use]
pub fn inspect_owod_plist(plist_path: &Path) -> PlistInspection {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(plist_path)
    {
        Ok(file) => {
            let Ok(meta) = file.metadata() else {
                return plist_err(plist_path, true, false, "cannot stat LaunchAgent plist");
            };
            if !meta.file_type().is_file() {
                return plist_err(
                    plist_path,
                    true,
                    false,
                    "LaunchAgent plist is not a regular file (refused)",
                );
            }
            let mut raw = String::new();
            if let Err(err) = file.take(65_536).read_to_string(&mut raw) {
                return plist_err(plist_path, true, false, format!("cannot read plist: {err}"));
            }
            let ok = verify_plist_sock_path_mode_384(&raw);
            PlistInspection {
                path: plist_path.to_path_buf(),
                installed: true,
                is_symlink: false,
                sock_path_mode_ok: ok,
                error: (!ok).then(|| "LaunchAgent plist missing SockPathMode=384 (0600)".into()),
            }
        }
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => plist_err(
            plist_path,
            true,
            true,
            "LaunchAgent plist is a symlink (refused)",
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => PlistInspection {
            path: plist_path.to_path_buf(),
            installed: false,
            is_symlink: false,
            sock_path_mode_ok: true,
            error: None,
        },
        Err(err) => plist_err(
            plist_path,
            false,
            false,
            format!("cannot inspect plist: {err}"),
        ),
    }
}

/// Returns `true` iff the plist contains at least two `<key>SockPathMode</key>` entries
/// (for `OwoCtlSocket` and `OwoUiSocket`) and every one is `<integer>384</integer>`.
#[must_use]
pub fn verify_plist_sock_path_mode_384(raw: &str) -> bool {
    let mut found = 0usize;
    let mut rest = raw;
    while let Some(idx) = rest.find("<key>SockPathMode</key>") {
        let after = &rest[idx + "<key>SockPathMode</key>".len()..];
        let trimmed = after.trim_start();
        if !trimmed.starts_with("<integer>384</integer>") {
            return false;
        }
        found += 1;
        rest = trimmed;
    }
    found >= 2
}

/// Seam abstracting `/bin/launchctl` invocations for deterministic testing.
pub trait LaunchctlRunner {
    /// Runs `/bin/launchctl <args>` and returns `(success, detail)`.
    fn run(&self, args: &[&str]) -> Result<(bool, String), String>;
}

/// Production runner executing `/bin/launchctl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemLaunchctlRunner;

impl LaunchctlRunner for SystemLaunchctlRunner {
    fn run(&self, args: &[&str]) -> Result<(bool, String), String> {
        let output = Command::new("/bin/launchctl")
            .args(args)
            .output()
            .map_err(|e| format!("launchctl: {e}"))?;
        let raw = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        Ok((
            output.status.success(),
            String::from_utf8_lossy(raw).trim().to_string(),
        ))
    }
}

fn validate_xml_path_str(raw: &str) -> Result<(), String> {
    if raw
        .chars()
        .any(|c| (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r'))
        || raw.contains("__OWOD_BIN__")
        || raw.contains("__OWO_RUNTIME_DIR__")
        || raw.contains("__OWO_LOG_DIR__")
    {
        return Err("plist path contains disallowed control char or placeholder".into());
    }
    Ok(())
}

/// Escapes XML special characters for safe LaunchAgent plist substitution.
#[must_use]
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders `dev.constdecimalserrno.owod.plist` for `binary_path` and `paths`.
/// Rejects relative binary paths, non-UTF-8/control-char paths, and socket paths exceeding `MAX_SUN_PATH_BYTES`.
pub fn render_owod_plist(binary_path: &Path, paths: &DaemonPaths) -> Result<String, String> {
    if !binary_path.is_absolute() {
        return Err(format!(
            "LaunchAgent binary path must be absolute: {}",
            binary_path.display()
        ));
    }
    validate_socket_path(&paths.owod_socket).map_err(|e| e.to_string())?;
    validate_socket_path(&paths.ui_socket).map_err(|e| e.to_string())?;

    let bin_str = binary_path.to_str().ok_or("binary path is not UTF-8")?;
    let runtime_str = paths
        .runtime_dir
        .to_str()
        .ok_or("runtime dir is not UTF-8")?;
    let log_str = paths.log_dir.to_str().ok_or("log dir is not UTF-8")?;
    for s in [bin_str, runtime_str, log_str] {
        validate_xml_path_str(s)?;
    }

    let rendered = OWOD_PLIST_TEMPLATE
        .replace("__OWOD_BIN__", &xml_escape(bin_str))
        .replace("__OWO_RUNTIME_DIR__", &xml_escape(runtime_str))
        .replace("__OWO_LOG_DIR__", &xml_escape(log_str));
    if !verify_plist_sock_path_mode_384(&rendered) {
        return Err("rendered plist failed SockPathMode=384 invariant".into());
    }
    Ok(rendered)
}

fn ensure_launch_agents_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing symlink or non-directory LaunchAgents path: {}",
                dir.display()
            ));
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| format!("create LaunchAgents dir {}: {e}", dir.display()))
}

fn path_io_err(op: &str, path: &Path, err: std::io::Error) -> String {
    format!("{op} {}: {err}", path.display())
}

fn refuse_symlink_plist(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing symlink plist: {}", path.display()))
        }
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(path_io_err("inspect plist", path, err)),
    }
}

/// Atomically writes a `0644` LaunchAgent plist via `O_CREAT | O_EXCL | O_NOFOLLOW` temp file
/// + `chmod 0644` + `fsync` + `rename(2)`, refusing symlinks at `plist_path`.
pub fn write_plist_atomic(plist_path: &Path, contents: &str) -> Result<(), String> {
    let _ = refuse_symlink_plist(plist_path)?;
    let parent = plist_path
        .parent()
        .ok_or_else(|| format!("invalid plist path: {}", plist_path.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{OWOD_LAUNCH_AGENT_LABEL}.{}.{seq}.tmp",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| path_io_err("create temp plist", &tmp_path, e))?;
    if let Err(err) = file
        .set_permissions(fs::Permissions::from_mode(0o644))
        .and_then(|()| file.write_all(contents.as_bytes()))
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(path_io_err("write temp plist", &tmp_path, err));
    }
    fs::rename(&tmp_path, plist_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        path_io_err("rename plist", plist_path, err)
    })
}

/// Returns ordered trusted search directories for `libexec/` helpers (`owod`, `owo-fetch`,
/// `owo-hw-broker`), preferring `../libexec` relative to `current_exe`, Homebrew `opt/owo/libexec`,
/// `~/.local/libexec`, and dev `target/` sibling — never untrusted `$PATH`.
#[must_use]
pub fn libexec_search_dirs_with(
    current_exe: Option<&Path>,
    home_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |dir: PathBuf| {
        if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };
    if let Some(exe) = current_exe
        && let Some(exe_dir) = exe.parent()
        && let Some(prefix) = exe_dir.parent()
    {
        push_unique(prefix.join("libexec"));
    }
    for fixed in [
        "/opt/homebrew/opt/owo/libexec",
        "/opt/homebrew/libexec",
        "/usr/local/opt/owo/libexec",
        "/usr/local/libexec",
    ] {
        push_unique(PathBuf::from(fixed));
    }
    if let Some(home) = home_dir
        && !home.as_os_str().is_empty()
    {
        push_unique(home.join(".local").join("libexec"));
    }
    if let Some(exe) = current_exe
        && let Some(exe_dir) = exe.parent()
    {
        push_unique(exe_dir.to_path_buf());
    }
    dirs
}

/// Returns ordered default trusted search directories for `libexec/` helpers (`owod`, `owo-fetch`,
/// `owo-hw-broker`) from the current process environment. Never consults `$PATH`.
#[must_use]
pub fn default_libexec_search_dirs() -> Vec<PathBuf> {
    let exe = std::env::current_exe().ok();
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    libexec_search_dirs_with(exe.as_deref(), home.as_deref())
}

/// Resolves a helper binary (`owod`, `owo-fetch`, `owo-hw-broker`) across `search_dirs`.
#[must_use]
pub fn resolve_libexec_binary(name: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in search_dirs {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn current_uid() -> u32 {
    // SAFETY: `geteuid()` is thread-safe and infallible.
    unsafe { libc::geteuid() }
}

/// Report for `owo daemon status`.
#[derive(Debug, Clone, Serialize)]
pub struct DaemonStatusReport {
    pub label: String,
    pub state: String,
    pub plist_installed: bool,
    pub plist_path: PathBuf,
    pub socket_path: PathBuf,
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_protocol_version: Option<String>,
    pub pid: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub connected_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components_protocol: Vec<ComponentProtocolStatus>,
}

/// Report for `owo daemon install|uninstall|drain|restart`.
#[derive(Debug, Clone, Serialize)]
pub struct DaemonActionReport {
    pub action: String,
    pub label: String,
    pub dry_run: bool,
    pub status: String,
    pub plist_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub binary_path: Option<PathBuf>,
    pub detail: String,
}

impl DaemonActionReport {
    fn new(
        action: &str,
        status: &str,
        dry_run: bool,
        paths: &DaemonPaths,
        binary_path: Option<PathBuf>,
        detail: String,
    ) -> Self {
        Self {
            action: action.into(),
            label: OWOD_LAUNCH_AGENT_LABEL.into(),
            dry_run,
            status: status.into(),
            plist_path: paths.plist_path.clone(),
            runtime_dir: paths.runtime_dir.clone(),
            binary_path,
            detail,
        }
    }
}

/// Best-effort cleanup of the retired `dev.owo.control-ui.plist` LaunchAgent so it does
/// not conflict with `owod` over `ui.sock`.
fn cleanup_legacy_control_ui_plist(
    launch_agents_dir: &Path,
    uid: u32,
    runner: &dyn LaunchctlRunner,
) {
    let legacy_plist = launch_agents_dir.join(format!("{LEGACY_CONTROL_UI_LABEL}.plist"));
    let Ok(meta) = fs::symlink_metadata(&legacy_plist) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    let target = format!("gui/{uid}/{LEGACY_CONTROL_UI_LABEL}");
    let _ = runner.run(&["bootout", &target]);
    let _ = fs::remove_file(&legacy_plist);
}

/// Best-effort bootstrap of `owo-hw-broker`'s LaunchAgent when the binary is installed
/// in a trusted `libexec/` directory and its plist is not yet present.
pub fn maybe_bootstrap_hw_broker(launch_agents_dir: &Path, libexec_dirs: &[PathBuf]) {
    let broker_plist = launch_agents_dir.join(format!("{HW_BROKER_LAUNCH_AGENT_LABEL}.plist"));
    if fs::symlink_metadata(&broker_plist).is_ok() {
        return;
    }
    let Some(bin) = resolve_libexec_binary("owo-hw-broker", libexec_dirs) else {
        return;
    };
    let _ = Command::new(&bin)
        .arg("install-agent")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Installs the `dev.constdecimalserrno.owod` LaunchAgent plist and bootstraps it with `launchctl`.
pub fn daemon_install(
    paths: &DaemonPaths,
    binary_path: &Path,
    uid: u32,
    dry_run: bool,
    runner: &dyn LaunchctlRunner,
) -> Result<DaemonActionReport, String> {
    let plist_xml = render_owod_plist(binary_path, paths)?;
    if dry_run {
        return Ok(DaemonActionReport::new(
            "install",
            "dry_run_planned",
            true,
            paths,
            Some(binary_path.to_path_buf()),
            format!(
                "dry-run: would ensure 0700 {} & {}, write 0644 {} ({} bytes), and bootstrap LaunchAgent",
                paths.runtime_dir.display(),
                paths.log_dir.display(),
                paths.plist_path.display(),
                plist_xml.len()
            ),
        ));
    }

    ensure_socket_dir(&paths.runtime_dir).map_err(|e| e.to_string())?;
    ensure_socket_dir(&paths.log_dir).map_err(|e| e.to_string())?;
    ensure_launch_agents_dir(&paths.launch_agents_dir)?;
    cleanup_legacy_control_ui_plist(&paths.launch_agents_dir, uid, runner);
    write_plist_atomic(&paths.plist_path, &plist_xml)?;

    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{OWOD_LAUNCH_AGENT_LABEL}");
    let _ = runner.run(&["bootout", &target]);

    let plist_arg = paths
        .plist_path
        .to_str()
        .ok_or_else(|| "plist path is not valid UTF-8".to_string())?;
    let (ok, detail) = runner.run(&["bootstrap", &domain, plist_arg])?;
    if !ok {
        return Err(format!("launchctl bootstrap failed: {detail}"));
    }

    Ok(DaemonActionReport::new(
        "install",
        "installed",
        false,
        paths,
        Some(binary_path.to_path_buf()),
        "LaunchAgent installed and bootstrapped".into(),
    ))
}

/// Drains (best-effort), boots out, and removes the `dev.constdecimalserrno.owod` LaunchAgent plist.
pub fn daemon_uninstall(
    paths: &DaemonPaths,
    ctl_cfg: &OwodClientConfig,
    uid: u32,
    dry_run: bool,
    runner: &dyn LaunchctlRunner,
) -> Result<DaemonActionReport, String> {
    let _ = refuse_symlink_plist(&paths.plist_path)?;

    if dry_run {
        return Ok(DaemonActionReport::new(
            "uninstall",
            "dry_run_planned",
            true,
            paths,
            None,
            format!("dry-run: drain, bootout {OWOD_LAUNCH_AGENT_LABEL}, remove plist"),
        ));
    }

    let _ = owod_update_drain(
        ctl_cfg,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_DRAIN_DEADLINE_MS,
    );

    let target = format!("gui/{uid}/{OWOD_LAUNCH_AGENT_LABEL}");
    let _ = runner.run(&["bootout", &target]);

    let removed = if refuse_symlink_plist(&paths.plist_path)? {
        fs::remove_file(&paths.plist_path)
            .map_err(|e| path_io_err("remove plist", &paths.plist_path, e))?;
        true
    } else {
        false
    };

    Ok(DaemonActionReport::new(
        "uninstall",
        if removed {
            "uninstalled"
        } else {
            "not_installed"
        },
        false,
        paths,
        None,
        if removed {
            "drained, booted out, and removed LaunchAgent plist".into()
        } else {
            "LaunchAgent plist not present; bootout completed".into()
        },
    ))
}

/// Probes `owod.sock` (`hello` + `health.get`) and returns structured daemon status.
pub fn daemon_status(
    paths: &DaemonPaths,
    ctl_cfg: &OwodClientConfig,
) -> Result<DaemonStatusReport, String> {
    let plist_installed = fs::symlink_metadata(&paths.plist_path).is_ok();
    match owod_probe_status(ctl_cfg) {
        OwodOutcome::Ok(probe) => Ok(DaemonStatusReport {
            label: OWOD_LAUNCH_AGENT_LABEL.into(),
            state: "running".into(),
            plist_installed,
            plist_path: paths.plist_path.clone(),
            socket_path: ctl_cfg.socket_path.clone(),
            version: Some(probe.daemon_version),
            protocol_version: Some(probe.protocol_version),
            min_protocol_version: Some(probe.min_protocol_version),
            pid: probe.daemon_pid,
            uptime_secs: Some(probe.daemon_uptime_secs),
            connected_services: probe.connected_services,
            components_protocol: probe.components_protocol,
        }),
        OwodOutcome::Fallback(_) => Ok(DaemonStatusReport {
            label: OWOD_LAUNCH_AGENT_LABEL.into(),
            state: if plist_installed {
                "stopped".into()
            } else {
                "not_installed".into()
            },
            plist_installed,
            plist_path: paths.plist_path.clone(),
            socket_path: ctl_cfg.socket_path.clone(),
            version: None,
            protocol_version: None,
            min_protocol_version: None,
            pid: None,
            uptime_secs: None,
            connected_services: Vec::new(),
            components_protocol: Vec::new(),
        }),
        OwodOutcome::FailClosed(err) => Err(format_ctl_error(&err)),
    }
}

/// Sends `update.drain` to `owod` so `launchd` respawns cleanly on next connect.
pub fn daemon_drain(
    paths: &DaemonPaths,
    ctl_cfg: &OwodClientConfig,
    deadline_ms: u64,
) -> Result<DaemonActionReport, String> {
    match owod_update_drain(ctl_cfg, env!("CARGO_PKG_VERSION"), deadline_ms) {
        OwodOutcome::Ok(_) => Ok(DaemonActionReport::new(
            "drain",
            "draining",
            false,
            paths,
            None,
            format!(
                "sent update.drain (deadline_ms={deadline_ms}); launchd will respawn owod on next connect"
            ),
        )),
        OwodOutcome::Fallback(_) => Ok(DaemonActionReport::new(
            "drain",
            "stopped",
            false,
            paths,
            None,
            "owod is not currently running".into(),
        )),
        OwodOutcome::FailClosed(err) => Err(format_ctl_error(&err)),
    }
}

/// Drains `owod` (or falls back to `launchctl kickstart -k` if bootstrapped).
pub fn daemon_restart(
    paths: &DaemonPaths,
    ctl_cfg: &OwodClientConfig,
    uid: u32,
    deadline_ms: u64,
    runner: &dyn LaunchctlRunner,
) -> Result<DaemonActionReport, String> {
    match owod_update_drain(ctl_cfg, env!("CARGO_PKG_VERSION"), deadline_ms) {
        OwodOutcome::Ok(_) => Ok(DaemonActionReport::new(
            "restart",
            "restarting",
            false,
            paths,
            None,
            format!(
                "drained owod (deadline_ms={deadline_ms}); launchd socket activation will respawn on next connect"
            ),
        )),
        OwodOutcome::Fallback(_) => {
            if !fs::symlink_metadata(&paths.plist_path).is_ok_and(|m| !m.file_type().is_symlink()) {
                return Err(
                    "owod is not running and LaunchAgent is not installed; run `owo daemon install`"
                        .into(),
                );
            }
            let target = format!("gui/{uid}/{OWOD_LAUNCH_AGENT_LABEL}");
            let (ok, detail) = runner.run(&["kickstart", "-k", &target])?;
            if !ok {
                return Err(format!("launchctl kickstart -k failed: {detail}"));
            }
            Ok(DaemonActionReport::new(
                "restart",
                "restarted",
                false,
                paths,
                None,
                format!("restarted via launchctl kickstart -k {OWOD_LAUNCH_AGENT_LABEL}"),
            ))
        }
        OwodOutcome::FailClosed(err) => Err(format_ctl_error(&err)),
    }
}

/// Renders human-readable output for `owo daemon status`.
#[must_use]
pub fn render_daemon_status_text(r: &DaemonStatusReport) -> String {
    let mut out = format!(
        "OwO Daemon ({})\n  State        : {}\n  LaunchAgent  : {} ({})\n  Socket       : {}\n",
        r.label,
        r.state,
        r.plist_path.display(),
        if r.plist_installed {
            "installed"
        } else {
            "not installed"
        },
        r.socket_path.display(),
    );
    if let Some(ref v) = r.version {
        let _ = writeln!(out, "  Version      : {v}");
    }
    if let Some(ref pv) = r.protocol_version {
        let _ = writeln!(
            out,
            "  Protocol     : owo-ctl {pv} (min={})",
            r.min_protocol_version.as_deref().unwrap_or("-")
        );
    }
    if let Some(p) = r.pid {
        let _ = writeln!(out, "  PID          : {p}");
    }
    if let Some(s) = r.uptime_secs {
        let _ = writeln!(out, "  Uptime       : {s}s");
    }
    if !r.connected_services.is_empty() {
        let _ = writeln!(out, "  Services     : {}", r.connected_services.join(", "));
    }
    if !r.components_protocol.is_empty() {
        out.push_str("  Protocol Map :\n");
        for comp in &r.components_protocol {
            let _ = writeln!(
                out,
                "    - {:<12} {:<10} {:<12} [{}]",
                comp.service_id,
                comp.protocol_version.as_deref().unwrap_or("-"),
                comp.protocol_status,
                comp.transport
            );
        }
    }
    out
}

/// Renders human-readable output for `owo daemon install|uninstall|drain|restart`.
#[must_use]
pub fn render_daemon_action_text(report: &DaemonActionReport) -> String {
    format!(
        "OwO Daemon {} [{}] ({})\n  plist  : {}\n  detail : {}\n",
        report.action,
        report.status,
        report.label,
        report.plist_path.display(),
        report.detail
    )
}

/// Usage text for `owo daemon`.
#[must_use]
pub fn daemon_usage() -> &'static str {
    "Usage:\n  owo daemon install [--dry-run] [--bin <path>] [--json]\n  owo daemon ensure [--json]\n  owo daemon uninstall [--dry-run] [--json]\n  owo daemon status [--json]\n  owo daemon drain [--deadline-ms <ms>] [--json]\n  owo daemon restart [--deadline-ms <ms>] [--json]\n"
}

/// CLI entrypoint for `owo daemon`.
pub fn run_daemon_command(args: &[String]) -> Result<String, String> {
    let paths = DaemonPaths::from_env()?;
    let ctl_cfg = OwodClientConfig::for_socket(paths.owod_socket.clone());
    run_daemon_command_with(
        args,
        &paths,
        &ctl_cfg,
        current_uid(),
        &default_libexec_search_dirs(),
        &SystemLaunchctlRunner,
    )
}

fn daemon_usage_err(msg: &str) -> String {
    format!("{msg}\n\n{}", daemon_usage())
}

fn to_pretty_json(val: &impl Serialize) -> Result<String, String> {
    serde_json::to_string_pretty(val)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

/// Injectable entrypoint for `owo daemon` subcommands (for integration tests).
pub fn run_daemon_command_with(
    args: &[String],
    paths: &DaemonPaths,
    ctl_cfg: &OwodClientConfig,
    uid: u32,
    libexec_dirs: &[PathBuf],
    runner: &dyn LaunchctlRunner,
) -> Result<String, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(daemon_usage().to_string());
    };
    let rest = &args[1..];
    if matches!(sub, "-h" | "--help" | "help")
        || rest
            .iter()
            .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        return Ok(daemon_usage().to_string());
    }

    let mut dry_run = false;
    let mut as_json = false;
    let mut bin_override: Option<PathBuf> = None;
    let mut deadline_ms: Option<u64> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            "--bin" => {
                i += 1;
                bin_override = Some(PathBuf::from(
                    rest.get(i).ok_or("--bin requires an absolute path")?,
                ));
            }
            "--deadline-ms" => {
                i += 1;
                let val = rest.get(i).ok_or("--deadline-ms requires an integer")?;
                deadline_ms = Some(
                    val.parse::<u64>()
                        .map_err(|_| format!("invalid --deadline-ms '{val}'"))?,
                );
            }
            other => return Err(daemon_usage_err(&format!("unknown daemon flag '{other}'"))),
        }
        i += 1;
    }

    if dry_run && !matches!(sub, "install" | "uninstall") {
        return Err(daemon_usage_err(
            "`--dry-run` is only supported for `install` and `uninstall`",
        ));
    }
    if bin_override.is_some() && sub != "install" {
        return Err(daemon_usage_err("`--bin` is only supported for `install`"));
    }
    if deadline_ms.is_some() && !matches!(sub, "drain" | "restart") {
        return Err(daemon_usage_err(
            "`--deadline-ms` is only supported for `drain` and `restart`",
        ));
    }

    if sub == "status" {
        let r = daemon_status(paths, ctl_cfg)?;
        return if as_json {
            to_pretty_json(&r)
        } else {
            Ok(render_daemon_status_text(&r))
        };
    }

    let deadline = deadline_ms.unwrap_or(DEFAULT_DRAIN_DEADLINE_MS);
    let r = match sub {
        "install" => {
            let bin = match bin_override {
                Some(p) => p,
                None => resolve_libexec_binary("owod", libexec_dirs).ok_or(
                    "cannot locate `owod` in trusted libexec/ directories; pass --bin <abs-path>",
                )?,
            };
            let report = daemon_install(paths, &bin, uid, dry_run, runner)?;
            if !dry_run {
                maybe_bootstrap_hw_broker(&paths.launch_agents_dir, libexec_dirs);
            }
            report
        }
        "ensure" => {
            let disable_env = std::env::var(ENV_DISABLE_AUTO_BOOTSTRAP).ok();
            match maybe_auto_bootstrap_owod_with(
                paths,
                libexec_dirs,
                uid,
                disable_env.as_deref(),
                false,
                false,
                runner,
            ) {
                AutoBootstrapOutcome::AlreadyPresent => DaemonActionReport::new(
                    "ensure",
                    "already_present",
                    false,
                    paths,
                    None,
                    "owod.sock already present".into(),
                ),
                AutoBootstrapOutcome::Skipped(reason) => {
                    DaemonActionReport::new("ensure", "skipped", false, paths, None, reason.into())
                }
                AutoBootstrapOutcome::BinaryNotFound => DaemonActionReport::new(
                    "ensure",
                    "not_installed",
                    false,
                    paths,
                    None,
                    "owod binary not found in trusted libexec/ directories".into(),
                ),
                AutoBootstrapOutcome::Bootstrapped(bin) => DaemonActionReport::new(
                    "ensure",
                    "bootstrapped",
                    false,
                    paths,
                    Some(bin),
                    "LaunchAgent installed and bootstrapped on demand".into(),
                ),
                AutoBootstrapOutcome::Failed(err) => return Err(err),
            }
        }
        "uninstall" => daemon_uninstall(paths, ctl_cfg, uid, dry_run, runner)?,
        "drain" => daemon_drain(paths, ctl_cfg, deadline)?,
        "restart" => daemon_restart(paths, ctl_cfg, uid, deadline, runner)?,
        other => {
            return Err(daemon_usage_err(&format!(
                "unknown daemon subcommand '{other}'"
            )));
        }
    };
    if as_json {
        to_pretty_json(&r)
    } else {
        Ok(render_daemon_action_text(&r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owo_ctl::MAX_SUN_PATH_BYTES;
    use std::cell::RefCell;
    use std::os::unix::ffi::OsStrExt;

    struct MockLaunchctl {
        calls: RefCell<Vec<Vec<String>>>,
        fail: bool,
    }

    impl MockLaunchctl {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail: false,
            }
        }
    }

    impl LaunchctlRunner for MockLaunchctl {
        fn run(&self, args: &[&str]) -> Result<(bool, String), String> {
            self.calls
                .borrow_mut()
                .push(args.iter().map(|s| (*s).to_string()).collect());
            Ok((!self.fail, String::new()))
        }
    }

    fn temp_home(tag: &str) -> PathBuf {
        let base = darwin_user_temp_dir().unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join(format!("o74-unit-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn render_plist_sets_sock_path_mode_384_and_escapes_xml() -> Result<(), String> {
        let home = temp_home("plist");
        let paths = DaemonPaths::resolve_with(None, None, &home, Some(&home))?;
        let special_bin = Path::new("/opt/owo/libexec/a&b<c>\"'owod");
        let xml = render_owod_plist(special_bin, &paths)?;
        assert!(xml.contains("<key>SockPathMode</key>\n      <integer>384</integer>"));
        assert!(xml.contains("<key>KeepAlive</key>\n  <false/>"));
        assert!(xml.contains("<key>RunAtLoad</key>\n  <false/>"));
        assert!(xml.contains("a&amp;b&lt;c&gt;&quot;&apos;owod"));
        assert!(verify_plist_sock_path_mode_384(&xml));
        assert!(render_owod_plist(Path::new("relative/owod"), &paths).is_err());

        // Validate rendered XML with macOS `plutil -lint`.
        let _ = fs::create_dir_all(&home);
        let plist_file = home.join("test.plist");
        fs::write(&plist_file, &xml).map_err(|e| e.to_string())?;
        let status = Command::new("/usr/bin/plutil")
            .args(["-lint", "--"])
            .arg(&plist_file)
            .status()
            .map_err(|e| e.to_string())?;
        let _ = fs::remove_dir_all(&home);
        assert!(status.success(), "plutil -lint failed on rendered plist");
        Ok(())
    }

    #[test]
    fn sun_len_over_103_falls_back_to_darwin_user_temp_dir() -> Result<(), String> {
        let long_home = PathBuf::from(format!("/var/folders/{}", "a".repeat(80)));
        let fallback_tmp = PathBuf::from("/var/folders/zz/tmp");
        let paths = DaemonPaths::resolve_with(None, None, &long_home, Some(&fallback_tmp))?;
        assert!(
            paths.owod_socket.starts_with(&fallback_tmp),
            "expected fallback under {}, got {}",
            fallback_tmp.display(),
            paths.owod_socket.display()
        );
        assert!(paths.owod_socket.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES);
        assert!(paths.ui_socket.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES);
        Ok(())
    }

    #[test]
    fn daemon_install_dry_run_performs_zero_disk_mutations() -> Result<(), String> {
        let home = temp_home("dryrun");
        let rt = home.join("rt");
        let paths = DaemonPaths::resolve_with(None, Some(&rt), &home, Some(&home))?;
        let runner = MockLaunchctl::new();
        let report = daemon_install(
            &paths,
            Path::new("/opt/homebrew/libexec/owod"),
            501,
            true,
            &runner,
        )?;
        assert!(report.dry_run);
        assert_eq!(report.status, "dry_run_planned");
        assert!(!home.exists(), "dry-run must not create home/runtime dirs");
        assert!(!paths.plist_path.exists(), "dry-run must not write plist");
        assert!(
            runner.calls.borrow().is_empty(),
            "dry-run must not invoke launchctl"
        );
        Ok(())
    }

    #[test]
    fn daemon_uninstall_refuses_symlink_plist() -> Result<(), String> {
        let home = temp_home("symlink");
        let rt = home.join("rt");
        let paths = DaemonPaths::resolve_with(None, Some(&rt), &home, Some(&home))?;
        fs::create_dir_all(&paths.launch_agents_dir).map_err(|e| e.to_string())?;
        let decoy = home.join("decoy.txt");
        fs::write(&decoy, "do-not-delete").map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&decoy, &paths.plist_path).map_err(|e| e.to_string())?;

        let cfg = OwodClientConfig {
            socket_path: paths.owod_socket.clone(),
            expected_version: env!("CARGO_PKG_VERSION").into(),
            connect_timeout: std::time::Duration::from_millis(50),
            version_heal_retry_delay: std::time::Duration::ZERO,
            auth_policy: owo_ctl::PeerAuthPolicy::default(),
        };
        let runner = MockLaunchctl::new();
        let err = daemon_uninstall(&paths, &cfg, 501, false, &runner);
        assert!(err.is_err());
        assert!(decoy.exists(), "symlink target must not be deleted");
        let _ = fs::remove_dir_all(&home);
        Ok(())
    }

    #[test]
    fn libexec_resolution_prefers_relative_libexec_and_never_uses_path() -> Result<(), String> {
        let base = temp_home("libexec");
        let prefix = base.join("pkg");
        let bin_dir = prefix.join("bin");
        let libexec_dir = prefix.join("libexec");
        let untrusted_path_dir = base.join("untrusted-path");
        let home_libexec = base.join("home").join(".local").join("libexec");

        for dir in [&bin_dir, &libexec_dir, &untrusted_path_dir, &home_libexec] {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let fake_exe = bin_dir.join("owo");
        for helper in ["owod", "owo-fetch", "owo-hw-broker"] {
            fs::write(libexec_dir.join(helper), "#!/bin/sh\n").map_err(|e| e.to_string())?;
            fs::write(untrusted_path_dir.join(helper), "#!/bin/sh\n").map_err(|e| e.to_string())?;
        }

        let dirs = libexec_search_dirs_with(Some(&fake_exe), Some(&base.join("home")));
        assert_eq!(dirs.first(), Some(&libexec_dir));
        assert!(dirs.contains(&PathBuf::from("/opt/homebrew/opt/owo/libexec")));
        assert!(dirs.contains(&home_libexec));
        assert!(!dirs.contains(&untrusted_path_dir));

        for helper in ["owod", "owo-fetch", "owo-hw-broker"] {
            assert_eq!(
                resolve_libexec_binary(helper, &dirs),
                Some(libexec_dir.join(helper))
            );
        }

        // Removing ../libexec falls back to ~/.local/libexec, never untrusted_path_dir.
        fs::remove_dir_all(&libexec_dir).map_err(|e| e.to_string())?;
        fs::write(home_libexec.join("owod"), "#!/bin/sh\n").map_err(|e| e.to_string())?;
        let filtered_dirs: Vec<PathBuf> = dirs
            .into_iter()
            .filter(|d| !d.starts_with("/opt/homebrew") && !d.starts_with("/usr/local"))
            .collect();
        assert_eq!(
            resolve_libexec_binary("owod", &filtered_dirs),
            Some(home_libexec.join("owod"))
        );
        assert_eq!(resolve_libexec_binary("owo-fetch", &filtered_dirs), None);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn auto_bootstrap_guard_respects_socket_and_sandbox_env_vars() {
        assert!(should_auto_bootstrap_owod(false, None, false, false));
        assert!(should_auto_bootstrap_owod(false, Some("0"), false, false));
        assert!(!should_auto_bootstrap_owod(true, None, false, false));
        assert!(!should_auto_bootstrap_owod(false, Some("1"), false, false));
        assert!(!should_auto_bootstrap_owod(
            false,
            Some("true"),
            false,
            false
        ));
        assert!(!should_auto_bootstrap_owod(
            false,
            Some("YES"),
            false,
            false
        ));
        assert!(!should_auto_bootstrap_owod(false, None, true, false));
        assert!(!should_auto_bootstrap_owod(false, None, false, true));
    }

    #[test]
    fn maybe_auto_bootstrap_owod_installs_when_absent_and_is_idempotent() -> Result<(), String> {
        let home = temp_home("autoboot");
        let rt = home.join("rt");
        let libexec = home.join("libexec");
        fs::create_dir_all(&libexec).map_err(|e| e.to_string())?;
        let fake_owod = libexec.join("owod");
        fs::write(&fake_owod, "#!/bin/sh\n").map_err(|e| e.to_string())?;

        let paths = DaemonPaths::resolve_with(None, Some(&rt), &home, Some(&home))?;
        let runner = MockLaunchctl::new();

        // Guard blocks bootstrap when OWO_DISABLE_AUTO_BOOTSTRAP=1 or custom runtime env is set.
        assert!(matches!(
            maybe_auto_bootstrap_owod_with(
                &paths,
                std::slice::from_ref(&libexec),
                501,
                Some("1"),
                false,
                false,
                &runner
            ),
            AutoBootstrapOutcome::Skipped(_)
        ));
        assert!(matches!(
            maybe_auto_bootstrap_owod_with(
                &paths,
                std::slice::from_ref(&libexec),
                501,
                None,
                true,
                false,
                &runner
            ),
            AutoBootstrapOutcome::Skipped(_)
        ));
        assert!(runner.calls.borrow().is_empty());

        // Missing binary degrades cleanly to BinaryNotFound.
        assert_eq!(
            maybe_auto_bootstrap_owod_with(&paths, &[], 501, None, false, false, &runner),
            AutoBootstrapOutcome::BinaryNotFound
        );

        // Absent owod.sock + installed binary -> bootstraps plist via launchctl.
        assert_eq!(
            maybe_auto_bootstrap_owod_with(
                &paths,
                std::slice::from_ref(&libexec),
                501,
                None,
                false,
                false,
                &runner
            ),
            AutoBootstrapOutcome::Bootstrapped(fake_owod.clone())
        );
        assert!(paths.plist_path.is_file());
        assert_eq!(runner.calls.borrow().len(), 2);

        // Once owod.sock exists, subsequent calls are a fast no-op (AlreadyPresent).
        fs::write(&paths.owod_socket, b"").map_err(|e| e.to_string())?;
        assert_eq!(
            maybe_auto_bootstrap_owod_with(
                &paths,
                std::slice::from_ref(&libexec),
                501,
                None,
                false,
                false,
                &runner
            ),
            AutoBootstrapOutcome::AlreadyPresent
        );
        assert_eq!(runner.calls.borrow().len(), 2);

        // `owo daemon ensure --json` reports already_present when owod.sock exists.
        let cfg = OwodClientConfig::for_socket(paths.owod_socket.clone());
        let json_out = run_daemon_command_with(
            &["ensure".to_string(), "--json".to_string()],
            &paths,
            &cfg,
            501,
            std::slice::from_ref(&libexec),
            &runner,
        )?;
        assert!(json_out.contains("\"status\": \"already_present\""));

        let _ = fs::remove_dir_all(&home);
        Ok(())
    }
}
