use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use owo_ctl::PeerAuthPolicy;
use owo_ipc::{IpcError, UnixIpcListener, serve_rpc_connection};

use crate::broker::HardwareBroker;
use crate::error::BrokerError;
use crate::launchd::adopt_launchd_socket;
use crate::owod_bridge::{OwodBridgeConfig, run_owod_bridge_until};
use crate::serial::HardwareTransport;
use crate::vial::VialHidTransport;

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const DEFAULT_MAX_CLIENTS: usize = 32;

/// Configuration for running `owo-hw-broker`'s `0600` `AF_UNIX` server loop and optional `owod` bridge.
#[derive(Debug, Clone)]
pub struct BrokerServerConfig {
    pub socket_path: PathBuf,
    pub idle_timeout: Option<Duration>,
    pub max_concurrent_clients: usize,
    pub launchd_mode: bool,
    pub owod_socket_path: Option<PathBuf>,
    pub owod_peer_policy: PeerAuthPolicy,
}

impl BrokerServerConfig {
    /// Creates a server configuration with default concurrency ceiling (32 clients),
    /// self-bound socket mode, and no `owod` socket override.
    #[must_use]
    pub fn new(socket_path: PathBuf, idle_timeout: Option<Duration>) -> Self {
        Self {
            socket_path,
            idle_timeout,
            max_concurrent_clients: DEFAULT_MAX_CLIENTS,
            launchd_mode: false,
            owod_socket_path: None,
            owod_peer_policy: PeerAuthPolicy::default(),
        }
    }

    /// Configures `launchd` socket-activation FD adoption (`launch_activate_socket`).
    #[must_use]
    pub const fn with_launchd(mut self, launchd_mode: bool) -> Self {
        self.launchd_mode = launchd_mode;
        self
    }

    /// Configures the `owod.sock` path for `AbilityManifest` registration, `StateTable`
    /// publishing, and `state.watch` Buddy mirroring.
    #[must_use]
    pub fn with_owod_socket(mut self, owod_socket_path: Option<PathBuf>) -> Self {
        self.owod_socket_path = owod_socket_path;
        self
    }

    /// Overrides the `owod` peer authentication policy (production uses [`PeerAuthPolicy::default`]).
    #[must_use]
    pub fn with_owod_peer_policy(mut self, policy: PeerAuthPolicy) -> Self {
        self.owod_peer_policy = policy;
        self
    }
}

/// Reason why `serve_broker_until` exited cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerExitReason {
    ShutdownRequested,
    IdleTimeout,
}

/// Binds (or adopts from `launchd`) the `0600` `AF_UNIX` socket, optionally connects to `owod.sock`,
/// and multiplexes peer-verified (`getpeereid()` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN`) clients
/// until `shutdown` is set or `idle_timeout` elapses with zero active clients.
pub fn serve_broker_until<
    T: HardwareTransport + Send + 'static,
    H: VialHidTransport + Send + 'static,
>(
    config: &BrokerServerConfig,
    broker: Arc<HardwareBroker<T, H>>,
    shutdown: Arc<AtomicBool>,
) -> Result<BrokerExitReason, BrokerError> {
    let listener = if config.launchd_mode {
        adopt_launchd_socket(config.socket_path.clone())?
    } else {
        UnixIpcListener::bind(&config.socket_path)?
    };
    serve_broker_with_listener(listener, config, broker, shutdown)
}

/// Runs the broker loop on an already-bound or `launchd`-inherited [`UnixIpcListener`].
pub fn serve_broker_with_listener<
    T: HardwareTransport + Send + 'static,
    H: VialHidTransport + Send + 'static,
>(
    listener: UnixIpcListener,
    config: &BrokerServerConfig,
    broker: Arc<HardwareBroker<T, H>>,
    shutdown: Arc<AtomicBool>,
) -> Result<BrokerExitReason, BrokerError> {
    listener.set_nonblocking(true)?;

    let bridge_shutdown = Arc::new(AtomicBool::new(false));
    let bridge_handle = config.owod_socket_path.as_ref().map(|owod_sock| {
        let mut bridge_cfg =
            OwodBridgeConfig::new(owod_sock.clone(), Some(listener.path().to_path_buf()));
        bridge_cfg.peer_policy = config.owod_peer_policy.clone();
        let broker_bg = Arc::clone(&broker);
        let bridge_stop = Arc::clone(&bridge_shutdown);
        thread::spawn(move || run_owod_bridge_until(bridge_cfg, broker_bg, bridge_stop))
    });

    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    let max_clients = config.max_concurrent_clients.max(1);

    let exit_reason = loop {
        if shutdown.load(Ordering::Acquire) {
            break BrokerExitReason::ShutdownRequested;
        }

        // Reap completed client worker threads.
        handles.retain(|h| !h.is_finished());

        match listener.accept_verified() {
            Ok((stream, peer)) => {
                if broker.active_clients() >= max_clients {
                    drop(stream);
                    continue;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

                broker.client_connected();
                let broker_clone = Arc::clone(&broker);
                let handle = thread::spawn(move || {
                    let _ = serve_rpc_connection(stream, &peer, broker_clone.as_ref());
                    broker_clone.client_disconnected();
                });
                handles.push(handle);
            }
            Err(IpcError::Io { ref source, .. }) if source.kind() == ErrorKind::WouldBlock => {
                if let Some(timeout) = config.idle_timeout
                    && broker.active_clients() == 0
                    && broker.idle_millis() >= timeout.as_millis() as u64
                {
                    break BrokerExitReason::IdleTimeout;
                }
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(_) => {
                // Failed peer verification or transient accept error: reject peer and continue.
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
        }
    };

    bridge_shutdown.store(true, Ordering::Release);
    if let Some(handle) = bridge_handle {
        let _ = handle.join();
    }
    for handle in handles {
        let _ = handle.join();
    }
    Ok(exit_reason)
}
