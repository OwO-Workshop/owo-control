//! Warm `ui.sock` HTTP/1.1 serving and lazy ephemeral `127.0.0.1:0` loopback bridge (`OWOD.md` §4.2).
//!
//! All loopback listener bindings remain strictly isolated inside `owo_cli::ui_http` (`scripts/ci.sh`).

use std::os::fd::RawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use owo_cli::ui_api::UiAppState;
use owo_cli::ui_hardware_bundle::{HardwareBundleLoad, resolve_hardware_bundle_with_manifests};
use owo_cli::ui_http::{UiLoopbackServer, serve_unix_http_stream};
use owo_ctl::{AuditToken, VerifiedPeer};

use crate::auth::is_authenticated_mux_ui_peer;

/// Default idle timeout for the lazy ephemeral `127.0.0.1:0` loopback browser listener.
pub const DEFAULT_LOOPBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Shared `owo ui` runtime context held by `owod` for warm `ui.sock` and lazy loopback serving.
#[derive(Clone)]
pub struct OwodUiContext {
    pub state: Arc<UiAppState>,
    pub hardware_bundle: Arc<HardwareBundleLoad>,
}

impl OwodUiContext {
    /// Initializes `UiAppState` and resolves the verified `owo-hardware` UI bundle.
    #[must_use]
    pub fn new(config_dir: PathBuf, runtime_dir: PathBuf, app_search_dirs: Vec<PathBuf>) -> Self {
        Self::with_manifest_share_dirs(
            config_dir,
            runtime_dir,
            app_search_dirs,
            owo_config::default_component_share_dirs(),
        )
    }

    /// Initializes `UiAppState` with explicit drop-in manifest share directories matching `owod`.
    #[must_use]
    pub fn with_manifest_share_dirs(
        config_dir: PathBuf,
        runtime_dir: PathBuf,
        app_search_dirs: Vec<PathBuf>,
        manifest_share_dirs: Vec<PathBuf>,
    ) -> Self {
        let state = UiAppState::new(config_dir, runtime_dir, app_search_dirs)
            .with_manifest_share_dirs(manifest_share_dirs);
        let manifests = state.discover_manifests();
        let hardware_bundle = resolve_hardware_bundle_with_manifests(
            &state.config_dir,
            &state.runtime_dir,
            &manifests,
        );
        Self {
            state: Arc::new(state),
            hardware_bundle: Arc::new(hardware_bundle),
        }
    }

    /// Serves one peer-verified `ui.sock` connection.
    ///
    /// Authenticates `OwO Mux` via `registered_mux_pids` + `LOCAL_PEERTOKEN` + offline
    /// `Security.framework` + `is_pid_descendant_of()` (replacing legacy `parent_id()`).
    pub fn serve_ui_unix_stream(
        &self,
        mut stream: UnixStream,
        peer: &VerifiedPeer,
        registered_mux_peers: &[(i32, AuditToken)],
    ) -> Result<bool, String> {
        let peer_is_orchestrator = is_authenticated_mux_ui_peer(peer, registered_mux_peers);
        serve_unix_http_stream(
            &mut stream,
            &self.state,
            &self.hardware_bundle,
            peer_is_orchestrator,
        )
    }
}

/// Lazy ephemeral `127.0.0.1:0` loopback session managed inside `owod`'s `kqueue` reactor.
///
/// Closed back to **0 TCP ports** on `/api/bye` or when `idle_timeout` elapses.
pub struct LazyLoopbackSession {
    server: UiLoopbackServer,
    last_activity: Instant,
    idle_timeout: Duration,
}

impl LazyLoopbackSession {
    /// Lazily binds an ephemeral `127.0.0.1:0` loopback server guarded by `ui_guard.rs`.
    pub fn start(state: UiAppState, idle_timeout: Duration, now: Instant) -> Result<Self, String> {
        let server = UiLoopbackServer::bind_ephemeral(state, idle_timeout)?;
        Ok(Self {
            server,
            last_activity: now,
            idle_timeout,
        })
    }

    /// Raw FD registered with `EVFILT_READ` in `owod`'s `kqueue` reactor.
    #[must_use]
    pub fn raw_fd(&self) -> RawFd {
        self.server.listener_raw_fd()
    }

    /// Returns the URL-fragment authenticated launch URL for `surface`.
    #[must_use]
    pub fn url_for_target(&self, surface: &str, path: Option<&str>) -> String {
        self.server.url_for_target(surface, path)
    }

    /// Accepts one pending loopback connection without blocking and returns a worker job so
    /// HTTP/1.1 handling runs off `owod`'s kqueue reactor thread (preventing self-dial deadlocks).
    pub fn try_accept_job(
        &mut self,
        now: Instant,
    ) -> Result<Option<Box<dyn FnOnce() -> bool + Send>>, String> {
        match self.server.try_accept_job()? {
            Some(job) => {
                self.last_activity = now;
                Ok(Some(job))
            }
            None => Ok(None),
        }
    }

    /// Accepts and handles one pending loopback HTTP/1.1 connection.
    ///
    /// Returns `Ok(true)` if `/api/bye` requested closing the loopback listener back to 0 TCP ports.
    pub fn handle_readable(&mut self, now: Instant) -> Result<bool, String> {
        match self.server.try_accept_one()? {
            Some(should_close) => {
                self.last_activity = now;
                Ok(should_close)
            }
            None => Ok(false),
        }
    }

    /// Returns `true` if the loopback session has exceeded its idle timeout.
    #[must_use]
    pub fn is_idle_expired(&self, now: Instant) -> bool {
        !self.idle_timeout.is_zero()
            && now.saturating_duration_since(self.last_activity) >= self.idle_timeout
    }
}
