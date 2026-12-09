//! macOS `launchd` socket-activated LaunchAgent management (`~/Library/LaunchAgents`,
//! `Sockets` activation with `SockPathMode=384`, logs under `~/Library/Logs/owo`) for `owo-hw-broker`.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
#[cfg(target_os = "macos")]
use std::os::fd::RawFd;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "macos")]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use owo_config::ensure_secure_dir;
use owo_ipc::UnixIpcListener;

use crate::error::BrokerError;

/// Canonical macOS LaunchAgent label for `owo-hw-broker`.
pub const LAUNCH_AGENT_LABEL: &str = "dev.constdecimalserrno.owo-hw-broker";

/// Canonical `launchd` `Sockets` dictionary key for `owo-hw-broker`.
pub const LAUNCHD_BROKER_SOCKET_NAME: &str = "OwoHwBrokerSocket";

/// Checked-in LaunchAgent plist template bundled at compile time.
const LAUNCH_AGENT_PLIST_TEMPLATE: &str =
    include_str!("../../../launchd/dev.constdecimalserrno.owo-hw-broker.plist");

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolved host paths for the user's `owo-hw-broker` LaunchAgent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchAgentPaths {
    pub launch_agents_dir: PathBuf,
    pub plist_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub log_dir: PathBuf,
}

impl LaunchAgentPaths {
    /// Builds standard macOS user LaunchAgent paths rooted under `home_dir`.
    #[must_use]
    pub fn from_home(home_dir: &Path) -> Self {
        let launch_agents_dir = home_dir.join("Library").join("LaunchAgents");
        let plist_path = launch_agents_dir.join(format!("{LAUNCH_AGENT_LABEL}.plist"));
        let runtime_dir = home_dir
            .join("Library")
            .join("Application Support")
            .join("owo");
        let log_dir = home_dir.join("Library").join("Logs").join("owo");
        Self {
            launch_agents_dir,
            plist_path,
            runtime_dir,
            log_dir,
        }
    }

    /// Resolves LaunchAgent paths from `$HOME`.
    pub fn from_env() -> Result<Self, BrokerError> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                BrokerError::InvalidArg("HOME environment variable is not set".into())
            })?;
        Ok(Self::from_home(&home))
    }
}

fn xml_escape(raw: &str) -> String {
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

/// Renders the `dev.constdecimalserrno.owo-hw-broker` LaunchAgent XML plist for `binary_path`
/// and `paths`. Rejects empty or non-absolute binary paths.
pub fn render_launch_agent_plist(
    binary_path: &Path,
    paths: &LaunchAgentPaths,
) -> Result<String, BrokerError> {
    if !binary_path.is_absolute() {
        return Err(BrokerError::InvalidArg(format!(
            "LaunchAgent binary path must be absolute: {}",
            binary_path.display()
        )));
    }
    let bin_str = binary_path
        .to_str()
        .ok_or_else(|| BrokerError::InvalidArg("binary path is not valid UTF-8".into()))?;
    let runtime_dir_str = paths.runtime_dir.to_str().ok_or_else(|| {
        BrokerError::InvalidArg("runtime directory path is not valid UTF-8".into())
    })?;
    let log_dir_str = paths
        .log_dir
        .to_str()
        .ok_or_else(|| BrokerError::InvalidArg("log directory path is not valid UTF-8".into()))?;

    let rendered = LAUNCH_AGENT_PLIST_TEMPLATE
        .replace("__OWO_HW_BROKER_BIN__", &xml_escape(bin_str))
        .replace("__OWO_RUNTIME_DIR__", &xml_escape(runtime_dir_str))
        .replace("__OWO_LOG_DIR__", &xml_escape(log_dir_str));
    Ok(rendered)
}

/// Seam abstracting `/bin/launchctl` invocations for deterministic testing.
pub trait LaunchctlRunner {
    /// Runs `/bin/launchctl <args>` and returns `(success, stderr_or_stdout)`.
    fn run(&self, args: &[String]) -> Result<(bool, String), BrokerError>;
}

/// Production runner executing `/bin/launchctl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemLaunchctlRunner;

impl LaunchctlRunner for SystemLaunchctlRunner {
    fn run(&self, args: &[String]) -> Result<(bool, String), BrokerError> {
        let output = Command::new("/bin/launchctl")
            .args(args)
            .output()
            .map_err(|source| BrokerError::Io {
                path: PathBuf::from("/bin/launchctl"),
                source,
            })?;
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        Ok((output.status.success(), detail))
    }
}

fn ensure_launch_agents_dir(dir: &Path) -> Result<(), BrokerError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(BrokerError::InvalidArg(format!(
                "refusing symlink or non-directory LaunchAgents path: {}",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|source| BrokerError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Atomically writes the LaunchAgent plist (`0644`, refusing symlinks at target).
fn write_plist_atomic(plist_path: &Path, contents: &str) -> Result<(), BrokerError> {
    if let Ok(meta) = fs::symlink_metadata(plist_path)
        && meta.file_type().is_symlink()
    {
        return Err(BrokerError::InvalidArg(format!(
            "refusing to overwrite symlink plist: {}",
            plist_path.display()
        )));
    }
    let parent = plist_path.parent().ok_or_else(|| {
        BrokerError::InvalidArg(format!("invalid plist path: {}", plist_path.display()))
    })?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{LAUNCH_AGENT_LABEL}.{}.{seq}.tmp",
        std::process::id()
    ));
    let c_tmp = CString::new(tmp_path.as_os_str().as_bytes())
        .map_err(|_| BrokerError::InvalidArg("plist temp path contains NUL byte".into()))?;
    // SAFETY: `c_tmp` is a valid NUL-terminated C string; `O_CREAT | O_EXCL | O_NOFOLLOW` refuses symlinks.
    let raw_fd = unsafe {
        libc::open(
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return Err(BrokerError::Io {
            path: tmp_path,
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `raw_fd` is a newly opened, valid file descriptor owned by `file`.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    // SAFETY: `file.as_raw_fd()` is valid; enforce 0644 regardless of process umask.
    let chmod_rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o644) };
    if chmod_rc != 0 {
        let source = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp_path);
        return Err(BrokerError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(BrokerError::Io {
            path: tmp_path,
            source,
        });
    }
    fs::rename(&tmp_path, plist_path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        BrokerError::Io {
            path: plist_path.to_path_buf(),
            source,
        }
    })?;
    Ok(())
}

/// Installs the `dev.constdecimalserrno.owo-hw-broker` LaunchAgent plist, creates
/// `~/Library/Logs/owo` (`0700`), and loads it via `launchctl bootstrap gui/<uid> <plist>`.
pub fn install_launch_agent(
    binary_path: &Path,
    paths: &LaunchAgentPaths,
    uid: u32,
    runner: &dyn LaunchctlRunner,
) -> Result<PathBuf, BrokerError> {
    let plist_xml = render_launch_agent_plist(binary_path, paths)?;
    ensure_launch_agents_dir(&paths.launch_agents_dir)?;
    ensure_secure_dir(&paths.runtime_dir)?;
    ensure_secure_dir(&paths.runtime_dir.join("hardware"))?;
    ensure_secure_dir(&paths.log_dir)?;
    write_plist_atomic(&paths.plist_path, &plist_xml)?;

    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{LAUNCH_AGENT_LABEL}");
    // Unload any previously loaded instance first (ignore error if not currently loaded).
    let _ = runner.run(&["bootout".into(), target]);

    let plist_arg = paths.plist_path.to_string_lossy().to_string();
    let (ok, detail) = runner.run(&["bootstrap".into(), domain, plist_arg])?;
    if !ok {
        return Err(BrokerError::Transport(format!(
            "launchctl bootstrap failed: {detail}"
        )));
    }
    Ok(paths.plist_path.clone())
}

/// Unloads (`launchctl bootout`) and removes the `dev.constdecimalserrno.owo-hw-broker`
/// LaunchAgent plist. Returns `true` if a plist file was removed.
pub fn uninstall_launch_agent(
    paths: &LaunchAgentPaths,
    uid: u32,
    runner: &dyn LaunchctlRunner,
) -> Result<bool, BrokerError> {
    let target = format!("gui/{uid}/{LAUNCH_AGENT_LABEL}");
    let _ = runner.run(&["bootout".into(), target]);

    match fs::symlink_metadata(&paths.plist_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BrokerError::InvalidArg(format!(
                    "refusing to remove symlink plist: {}",
                    paths.plist_path.display()
                )));
            }
            fs::remove_file(&paths.plist_path).map_err(|source| BrokerError::Io {
                path: paths.plist_path.clone(),
                source,
            })?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(BrokerError::Io {
            path: paths.plist_path.clone(),
            source,
        }),
    }
}

/// Adopts the `launchd`-managed `OwoHwBrokerSocket` FD via `launch_activate_socket`.
#[cfg(target_os = "macos")]
pub fn adopt_launchd_socket(socket_path: PathBuf) -> Result<UnixIpcListener, BrokerError> {
    let fd = activate_single_launchd_socket(LAUNCHD_BROKER_SOCKET_NAME)?;
    // SAFETY: `fd` is a newly adopted listening socket descriptor from `launch_activate_socket`.
    let listener = unsafe { UnixListener::from_raw_fd(fd) };
    Ok(UnixIpcListener::from_inherited(listener, socket_path)?)
}

#[cfg(not(target_os = "macos"))]
pub fn adopt_launchd_socket(_socket_path: PathBuf) -> Result<UnixIpcListener, BrokerError> {
    Err(BrokerError::Transport(
        "launchd socket activation is only supported on macOS".into(),
    ))
}

#[cfg(target_os = "macos")]
fn activate_single_launchd_socket(name: &str) -> Result<RawFd, BrokerError> {
    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            cnt: *mut usize,
        ) -> libc::c_int;
    }

    let c_name = CString::new(name)
        .map_err(|_| BrokerError::InvalidArg("launchd socket name contains NUL byte".into()))?;
    let mut fds_ptr: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: usize = 0;

    // SAFETY: `c_name` is NUL-terminated; `fds_ptr` and `cnt` are valid out-pointers.
    let rc = unsafe { launch_activate_socket(c_name.as_ptr(), &mut fds_ptr, &mut cnt) };
    if rc != 0 {
        return Err(BrokerError::Io {
            path: PathBuf::from(name),
            source: std::io::Error::from_raw_os_error(rc),
        });
    }
    if fds_ptr.is_null() || cnt == 0 {
        if !fds_ptr.is_null() {
            // SAFETY: `fds_ptr` was allocated by `launch_activate_socket` and must be freed with `free`.
            unsafe { libc::free(fds_ptr.cast::<libc::c_void>()) };
        }
        return Err(BrokerError::Transport(format!(
            "launch_activate_socket({name}) returned zero file descriptors"
        )));
    }

    // SAFETY: `fds_ptr` points to `cnt >= 1` valid descriptors allocated by libSystem.
    let adopted = unsafe {
        let slice = std::slice::from_raw_parts(fds_ptr, cnt);
        let first = slice[0];
        for &extra in &slice[1..] {
            libc::close(extra);
        }
        libc::free(fds_ptr.cast::<libc::c_void>());
        first
    };
    Ok(adopted)
}
