//! Fleet component lifecycle helpers and reactor state machines (`SPEC.md` §6.10–§6.11):
//! - Cold-start launch (`launchctl kickstart -k`, `open -g -a <BundlePath>`, detached `libexec`)
//! - `component.stop` / `component.restart` (`lifecycle.quit` -> `SIGTERM` fallback -> `NOTE_EXIT`)
//! - `ui.close` fan-out (`lifecycle.close_windows` / `mux.close_ui_surface` + loopback teardown)
//! - Live `update.apply` peer orchestration (`update.prepare` -> `update.drain` -> atomic swap ->
//!   relaunch -> post-relaunch `health.get` verification with automatic rollback)

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use owo_config::{
    ColdStartKind, DiscoveredManifest, ManifestSourceKind, resolve_share_manifest_relative_path,
};
use owo_ctl::{UpdateApplyServiceResult, UpdatePrepareResult};

use crate::state::ConnId;

/// Default timeout for `component.{start,stop,restart}` when caller omits `timeout_ms`.
pub const DEFAULT_COMPONENT_TIMEOUT_MS: u64 = 5_000;

/// Default timeout for `ui.close` peer fan-out replies.
pub const DEFAULT_UI_CLOSE_TIMEOUT_MS: u64 = 2_000;

/// Default timeout for each live peer RPC step (`update.prepare` / `update.drain`).
pub const DEFAULT_UPDATE_PEER_TIMEOUT_MS: u64 = 5_000;

/// Default window to wait for a relaunched peer to report healthy after `update.apply`.
pub const DEFAULT_UPDATE_HEALTH_WAIT_MS: u64 = 3_000;

/// Sends a POSIX signal (`TERM` or `KILL`) to `pid` without adding `unsafe` tokens.
pub fn send_process_signal(pid: i32, signal: &str) -> Result<(), String> {
    if pid <= 1 {
        return Err(format!("refusing to signal invalid pid {pid}"));
    }
    let status = Command::new("/bin/kill")
        .args([format!("-{signal}"), pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("failed to invoke /bin/kill -{signal} {pid}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "/bin/kill -{signal} {pid} exited with status {status}"
        ))
    }
}

/// Resolves the current user's numeric UID from owned directory metadata (zero `unsafe`).
#[must_use]
pub fn resolve_current_uid(owned_dir: &Path) -> u32 {
    if let Ok(meta) = fs::metadata(owned_dir) {
        return meta.uid();
    }
    if let Ok(out) = Command::new("/usr/bin/id").arg("-u").output()
        && out.status.success()
        && let Ok(parsed) = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>()
    {
        return parsed;
    }
    501
}

/// Resolves the `.app` bundle path for an `AppBundle` manifest.
///
/// Walks ancestors of `manifest.root_dir` first (handling `.../<App>.app/Contents/Resources`),
/// then ancestors of `binary_path`, falling back to `manifest.root_dir`.
#[must_use]
pub fn resolve_app_bundle_path(manifest: &DiscoveredManifest) -> PathBuf {
    for ancestor in manifest.root_dir.ancestors() {
        if ancestor.extension().is_some_and(|ext| ext == "app") {
            return ancestor.to_path_buf();
        }
    }
    let bin = PathBuf::from(&manifest.manifest.binary_path);
    for ancestor in bin.ancestors() {
        if ancestor.extension().is_some_and(|ext| ext == "app") {
            return ancestor.to_path_buf();
        }
    }
    manifest.root_dir.clone()
}

/// Resolves the executable path for a `DiscoveredManifest`.
#[must_use]
pub fn resolve_manifest_binary_path(manifest: &DiscoveredManifest) -> PathBuf {
    let raw = PathBuf::from(&manifest.manifest.binary_path);
    if raw.is_absolute() {
        return raw;
    }
    if manifest.source_kind == ManifestSourceKind::AppBundle {
        let app_root = resolve_app_bundle_path(manifest);
        let from_app = app_root.join(&raw);
        if raw.starts_with("Contents") || fs::symlink_metadata(&from_app).is_ok() {
            return from_app;
        }
    }
    if manifest.source_kind == ManifestSourceKind::ShareDir
        && let Ok(resolved) =
            resolve_share_manifest_relative_path(&manifest.root_dir, &manifest.manifest.binary_path)
    {
        return resolved;
    }
    manifest.root_dir.join(raw)
}

/// Launches or kickstarts a component using its verified `cold_start` manifest metadata.
///
/// - `Launchd`: `launchctl kickstart -k gui/<uid>/<label>` (preserving `KeepAlive=false` socket activation)
/// - `AppBundle`: `open -g -a <BundlePath>` (background launch without stealing focus)
/// - `Libexec`: detached spawn of `binary_path` returning `Some(pid)`
pub fn launch_component(
    manifest: &DiscoveredManifest,
    config_dir: &Path,
) -> Result<Option<u32>, String> {
    let Some(ref cold_start) = manifest.manifest.cold_start else {
        return Err(format!(
            "component '{}' manifest does not declare cold_start metadata",
            manifest.manifest.service_id
        ));
    };

    match cold_start.kind {
        ColdStartKind::Launchd => {
            let label = cold_start.label.as_deref().ok_or_else(|| {
                format!(
                    "component '{}' cold_start.kind='launchd' requires 'label'",
                    manifest.manifest.service_id
                )
            })?;
            let uid = resolve_current_uid(config_dir);
            let target = format!("gui/{uid}/{label}");
            let status = Command::new("/bin/launchctl")
                .args(["kickstart", "-k", &target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("launchctl kickstart -k {target}: {e}"))?;
            if !status.success() {
                return Err(format!(
                    "launchctl kickstart -k {target} failed with status {status}"
                ));
            }
            Ok(None)
        }
        ColdStartKind::AppBundle => {
            let bundle = resolve_app_bundle_path(manifest);
            let status = Command::new("/usr/bin/open")
                .arg("-g")
                .arg("-a")
                .arg(&bundle)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("open -g -a {}: {e}", bundle.display()))?;
            if !status.success() {
                return Err(format!(
                    "open -g -a {} failed with status {status}",
                    bundle.display()
                ));
            }
            Ok(None)
        }
        ColdStartKind::Libexec => {
            let bin = resolve_manifest_binary_path(manifest);
            let child = Command::new(&bin)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
            Ok(Some(child.id()))
        }
    }
}

/// Target peer dispatch mode for `ui.close`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiClosePeerMethod {
    /// Standard `"lifecycle"` capability peer hook (`lifecycle.close_windows`).
    LifecycleCloseWindows,
    /// Legacy fallback for `OwO Mux` (`command.invoke` -> `mux.close_ui_surface`).
    MuxCloseUiSurface,
}

/// Single peer target queued by `ui.close`.
#[derive(Debug, Clone)]
pub struct UiCloseTarget {
    pub conn_id: ConnId,
    pub method: UiClosePeerMethod,
}

/// In-flight `ui.close` fan-out awaiting peer replies.
#[derive(Debug)]
pub struct PendingUiClose {
    pub caller_conn_id: ConnId,
    pub caller_req_id: u64,
    pub closed_count: u64,
    pub pending_reqs: HashSet<(ConnId, u64)>,
    pub deadline: Instant,
}

/// In-flight `component.stop` or `component.restart` waiting for `EVFILT_PROC` `NOTE_EXIT`.
#[derive(Debug)]
pub struct PendingComponentOp {
    pub caller_conn_id: ConnId,
    pub caller_req_id: u64,
    pub service_id: String,
    pub target_conn_id: ConnId,
    pub target_pid: i32,
    pub manifest: Option<DiscoveredManifest>,
    pub restart: bool,
    pub force: bool,
    pub quit_req_id: Option<u64>,
    pub sigterm_sent: bool,
    pub sigterm_deadline: Instant,
    pub final_deadline: Instant,
}

/// One service planned for live `update.apply` peer orchestration.
#[derive(Debug, Clone)]
pub struct LiveUpdateTarget {
    pub service_id: String,
    pub from_version: String,
    pub to_version: String,
    pub staged_artifact: Option<PathBuf>,
    pub target_path: Option<PathBuf>,
    pub manifest: Option<DiscoveredManifest>,
}

/// Current stage of a live `update.apply` target inside `OwodReactor`.
#[derive(Debug)]
pub enum LiveUpdatePhase {
    /// Waiting for peer's `update.prepare` reply.
    Preparing {
        target_conn_id: ConnId,
        req_id: u64,
        deadline: Instant,
    },
    /// Waiting for peer's `update.drain` reply and/or process `NOTE_EXIT`.
    Draining {
        target_conn_id: ConnId,
        target_pid: i32,
        drain_req_id: Option<u64>,
        sigterm_sent: bool,
        sigterm_deadline: Instant,
        final_deadline: Instant,
    },
    /// Waiting for relaunched peer to register and report healthy (`health.get` verification).
    HealthVerify {
        backup_path: Option<PathBuf>,
        target_path: Option<PathBuf>,
        deadline: Instant,
    },
}

/// In-flight live `update.apply` orchestration state machine owned by `OwodReactor`.
#[derive(Debug)]
pub struct PendingUpdateApply {
    pub caller_conn_id: ConnId,
    pub caller_req_id: u64,
    pub plan_id: String,
    pub order: Vec<String>,
    pub force: bool,
    pub self_drain: bool,
    pub queue: VecDeque<LiveUpdateTarget>,
    pub current: Option<(LiveUpdateTarget, LiveUpdatePhase)>,
    pub results: Vec<UpdateApplyServiceResult>,
}

/// Evaluates a peer's `UpdatePrepareResult` against `force`.
#[must_use]
pub fn prepare_refusal_reason(res: &UpdatePrepareResult, force: bool) -> Option<String> {
    if !res.ready && !force {
        Some(
            res.busy_reason
                .clone()
                .unwrap_or_else(|| "service is busy".into()),
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owo_config::{ComponentManifest, PolicyTier, PurgeMetadata};

    fn dummy_manifest(
        root_dir: PathBuf,
        binary_path: &str,
        source_kind: ManifestSourceKind,
    ) -> DiscoveredManifest {
        DiscoveredManifest {
            manifest: ComponentManifest {
                schema_version: 1,
                protocol_version: None,
                min_protocol_version: None,
                spec_version: None,
                service_id: "mux".into(),
                display_name: "OwO Mux".into(),
                binary_path: binary_path.into(),
                direct_socket: None,
                config_file: None,
                config_schema_path: None,
                ui_surface: None,
                csp_opt_in: Vec::new(),
                supports_mux_metal_stage: false,
                default_policy_tier: PolicyTier::Allow,
                purge_metadata: PurgeMetadata {
                    runtime_dir: "mux".into(),
                    bundle_id: None,
                    keychain_service: None,
                    tcc_reset: false,
                },
                cold_start: None,
            },
            manifest_path: root_dir.join("owo-component.json"),
            root_dir,
            source_kind,
            code_signed: false,
            resolved_schema_path: None,
        }
    }

    #[test]
    fn resolve_app_bundle_and_binary_paths_walk_up_from_contents_resources() {
        let m = dummy_manifest(
            PathBuf::from("/Applications/OwO Mux.app/Contents/Resources"),
            "Contents/MacOS/OwO Mux",
            ManifestSourceKind::AppBundle,
        );
        assert_eq!(
            resolve_app_bundle_path(&m),
            PathBuf::from("/Applications/OwO Mux.app")
        );
        assert_eq!(
            resolve_manifest_binary_path(&m),
            PathBuf::from("/Applications/OwO Mux.app/Contents/MacOS/OwO Mux")
        );
    }

    #[test]
    fn resolve_share_dir_binary_path_uses_install_prefix() {
        let m = dummy_manifest(
            PathBuf::from("/opt/homebrew/share/owo/components"),
            "libexec/owo-hw-broker",
            ManifestSourceKind::ShareDir,
        );
        assert_eq!(
            resolve_manifest_binary_path(&m),
            PathBuf::from("/opt/homebrew/libexec/owo-hw-broker")
        );
    }
}
