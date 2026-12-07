use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use owo_ipc::{IpcError, UnixIpcListener, serve_rpc_connection};

use crate::broker::HardwareBroker;
use crate::error::BrokerError;
use crate::registry::register_hardware_service;
use crate::serial::HardwareTransport;
use crate::vial::VialHidTransport;

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const DEFAULT_MAX_CLIENTS: usize = 32;

/// Configuration for running `owo-hw-broker`'s `0600` `AF_UNIX` server loop.
#[derive(Debug, Clone)]
pub struct BrokerServerConfig {
    pub socket_path: PathBuf,
    pub config_dir: PathBuf,
    pub idle_timeout: Option<Duration>,
    pub max_concurrent_clients: usize,
}

impl BrokerServerConfig {
    /// Creates a server configuration with default concurrency ceiling (32 clients).
    #[must_use]
    pub fn new(socket_path: PathBuf, config_dir: PathBuf, idle_timeout: Option<Duration>) -> Self {
        Self {
            socket_path,
            config_dir,
            idle_timeout,
            max_concurrent_clients: DEFAULT_MAX_CLIENTS,
        }
    }
}

/// Reason why `serve_broker_until` exited cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerExitReason {
    ShutdownRequested,
    IdleTimeout,
}

/// Binds the `0600` `AF_UNIX` socket, registers `<config_dir>/services/hardware.json`, and
/// multiplexes peer-verified (`getpeereid()` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN`) clients
/// until `shutdown` is set or `idle_timeout` elapses with zero active clients.
pub fn serve_broker_until<
    T: HardwareTransport + Send + 'static,
    H: VialHidTransport + Send + 'static,
>(
    config: &BrokerServerConfig,
    broker: Arc<HardwareBroker<T, H>>,
    shutdown: Arc<AtomicBool>,
) -> Result<BrokerExitReason, BrokerError> {
    let listener = UnixIpcListener::bind(&config.socket_path)?;
    listener.set_nonblocking(true)?;
    let _descriptor = register_hardware_service(&config.config_dir, listener.path())?;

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

    for handle in handles {
        let _ = handle.join();
    }
    Ok(exit_reason)
}
