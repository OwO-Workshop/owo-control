//! Trusted-path `owo monitor` exec wrapper (`libexec/owo-monitor`, never `$PATH` hijack).

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Relative subpath under a prefix (`<prefix>/libexec/owo-monitor`).
const MONITOR_REL_LIBEXEC: &str = "libexec/owo-monitor";

/// Canonical Homebrew `libexec` locations for `owo-monitor`.
const HOMEBREW_MONITOR_CANDIDATES: [&str; 2] = [
    "/opt/homebrew/opt/owo/libexec/owo-monitor",
    "/opt/homebrew/libexec/owo-monitor",
];

/// Builds the ordered list of trusted locations searched for `libexec/owo-monitor`.
/// Never consults `$PATH`.
#[must_use]
pub fn trusted_monitor_candidates(
    current_exe: Option<&Path>,
    home_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(4);
    if let Some(exe) = current_exe
        && let Some(bin_dir) = exe.parent()
        && let Some(prefix) = bin_dir.parent()
    {
        candidates.push(prefix.join(MONITOR_REL_LIBEXEC));
    }
    for brew in HOMEBREW_MONITOR_CANDIDATES {
        candidates.push(PathBuf::from(brew));
    }
    if let Some(home) = home_dir {
        candidates.push(home.join(".local").join(MONITOR_REL_LIBEXEC));
    }
    candidates
}

/// Checks whether `path` is a root- or current-user-owned, non-world-writable executable regular file.
#[must_use]
fn is_trusted_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    // SAFETY: `geteuid()` is thread-safe and infallible.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != euid {
        return false;
    }
    let mode = meta.permissions().mode();
    // Must have an execute bit and must not be world-writable.
    (mode & 0o111) != 0 && (mode & 0o002) == 0
}

/// Resolves `libexec/owo-monitor` from trusted locations only, returning a plain-English error
/// listing every checked path if absent.
pub fn resolve_monitor_binary(
    current_exe: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let candidates = trusted_monitor_candidates(current_exe, home_dir);
    for candidate in &candidates {
        if is_trusted_executable(candidate) {
            return Ok(candidate.clone());
        }
    }
    let checked: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
    Err(format!(
        "owo-monitor helper not found in trusted libexec locations (checked: {}). \
         Install OwO Harness / OwO Monitor via `owo setup` or `brew install OwO-Workshop/owo/owo`.",
        checked.join(", ")
    ))
}

/// Resolves and `exec`s `libexec/owo-monitor`, forwarding `args` and replacing the process image.
pub fn run_monitor_command(args: &[String]) -> Result<(), String> {
    let exe = std::env::current_exe().ok();
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let bin = resolve_monitor_binary(exe.as_deref(), home.as_deref())?;
    let err = Command::new(&bin).args(args).exec();
    Err(format!("failed to exec '{}': {err}", bin.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_to_current_exe_first_and_never_uses_path() {
        let base = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("owo-mon-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bin_dir = base.join("bin");
        let libexec_dir = base.join("libexec");
        assert!(fs::create_dir_all(&bin_dir).is_ok());
        assert!(fs::create_dir_all(&libexec_dir).is_ok());

        let fake_exe = bin_dir.join("owo");
        let fake_mon = libexec_dir.join("owo-monitor");
        assert!(fs::write(&fake_mon, "#!/bin/sh\nexit 0\n").is_ok());
        assert!(fs::set_permissions(&fake_mon, fs::Permissions::from_mode(0o755)).is_ok());

        let resolved = resolve_monitor_binary(Some(&fake_exe), Some(&base));
        assert_eq!(resolved, Ok(fake_mon.clone()));

        // World-writable helper must be refused (fail closed).
        assert!(fs::set_permissions(&fake_mon, fs::Permissions::from_mode(0o777)).is_ok());
        let refused = resolve_monitor_binary(Some(&fake_exe), Some(&base));
        assert!(refused != Ok(fake_mon));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_binary_returns_plain_english_error_with_checked_paths() {
        let fake_prefix = PathBuf::from("/nonexistent-owo-prefix/bin/owo");
        let fake_home = PathBuf::from("/nonexistent-owo-home");
        let candidates = trusted_monitor_candidates(Some(&fake_prefix), Some(&fake_home));
        assert_eq!(candidates.len(), 4);
        assert_eq!(
            candidates[0],
            PathBuf::from("/nonexistent-owo-prefix/libexec/owo-monitor")
        );
        assert_eq!(
            candidates[3],
            PathBuf::from("/nonexistent-owo-home/.local/libexec/owo-monitor")
        );

        // If Homebrew doesn't have it installed on this host, verify the error message format.
        if !HOMEBREW_MONITOR_CANDIDATES
            .iter()
            .any(|p| is_trusted_executable(Path::new(p)))
        {
            let err = resolve_monitor_binary(Some(&fake_prefix), Some(&fake_home));
            assert!(err.is_err());
            let msg = err.err().unwrap_or_default();
            assert!(msg.contains("owo-monitor helper not found"));
            assert!(msg.contains("/nonexistent-owo-prefix/libexec/owo-monitor"));
        }
    }
}
