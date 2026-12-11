//! Pure macOS `kqueue` reactor for `owod` (`OWOD.md` §2.4–2.6).
//!
//! Zero async runtime, `0%` idle CPU / `0 MB` idle RAM via `EVFILT_TIMER` (`IDLE_IDENT`),
//! `EVFILT_READ`/`EVFILT_WRITE`, `EVFILT_VNODE` (`2 ms` debounce), `EVFILT_SIGNAL`,
//! `EVFILT_PROC` (`NOTE_EXIT`), and `EVFILT_USER` 4-thread `QOS_CLASS_USER_INITIATED` worker pool.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use owo_ctl::{
    CallerOrigin, CtlError, Envelope, ErrorCode, ErrorObject, FrameDecoder, HANDSHAKE_TIMEOUT_MS,
    HubDrainingReason, LIVENESS_TIMEOUT_MS, MAX_CONNECTIONS, MAX_FRAME_BYTES,
    MAX_INFLIGHT_REQUESTS, MIN_PROTOCOL_VERSION, PING_INTERVAL_MS, PROTOCOL_VERSION, PeerRole,
    ProtocolCompat, ProtocolVersion, RESERVED_HEALTH_SLOTS, VerifiedPeer, WRITE_TIMEOUT_MS,
    encode_frame, set_nosigpipe,
};
use serde_json::{Map, Value, json};

use crate::audit::{ApprovalState, AuditLog, enforce_no_secrets};
use crate::auth::PeerAuthCache;
use crate::launchd::{ManagedSocket, open_vnode_watch_dir, set_nonblock_cloexec};
use crate::lifecycle::{PendingComponentOp, PendingUiClose, PendingUpdateApply};
use crate::limits::{EnqueueOutcome, EventCoalesceKey, OutboundLanes, PeerRateLimiter};
use crate::reactor_lifecycle::PendingColdStartInvoke;
use crate::router::{HubRouter, PendingForward, PendingForwards, RouteAction};
use crate::state::{ConnId, now_unix_ms};
use crate::ui::{LazyLoopbackSession, OwodUiContext};
use crate::updater::UpdateOrchestrator;

const WAKE_IDENT: usize = 1;
const STOP_IDENT: usize = 2;
const IDLE_TIMER_IDENT: usize = 10;
const DEBOUNCE_TIMER_IDENT: usize = 11;
const TICK_TIMER_IDENT: usize = 12;
const MANIFEST_DEBOUNCE_TIMER_IDENT: usize = 13;

const WORKER_POOL_THREADS: usize = 4;
const CONFIG_DEBOUNCE_MS: isize = 2;
const ACTIVE_TICK_MS: isize = 250;

/// Runtime configuration for [`OwodReactor`].
#[derive(Debug, Clone)]
pub struct ReactorConfig {
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub app_search_dirs: Vec<PathBuf>,
    pub manifest_share_dirs: Vec<PathBuf>,
    pub daemon_version: String,
    pub protocol_version: ProtocolVersion,
    pub min_protocol_version: ProtocolVersion,
    pub idle_timeout: Duration,
    pub verify_code_signing: bool,
    pub required_team_id: Option<String>,
    pub install_signal_handlers: bool,
}

impl ReactorConfig {
    /// Creates a standard production configuration for `owod`.
    #[must_use]
    pub fn production(config_dir: PathBuf, runtime_dir: PathBuf, idle_timeout_secs: u64) -> Self {
        Self {
            config_dir,
            runtime_dir,
            app_search_dirs: owo_config::default_manifest_app_dirs(),
            manifest_share_dirs: owo_config::default_component_share_dirs(),
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: PROTOCOL_VERSION,
            min_protocol_version: MIN_PROTOCOL_VERSION,
            idle_timeout: Duration::from_secs(idle_timeout_secs),
            verify_code_signing: true,
            required_team_id: None,
            install_signal_handlers: true,
        }
    }
}

/// Handle allowing tests or callers to trigger a clean `kqueue` shutdown without OS signals.
#[derive(Clone)]
pub struct ShutdownHandle {
    pub(crate) kq: Arc<OwnedFd>,
}

impl ShutdownHandle {
    /// Wakes the reactor via `EVFILT_USER` (`STOP_IDENT`) to begin graceful drain.
    pub fn trigger(&self) {
        let ev = libc::kevent {
            ident: STOP_IDENT,
            filter: libc::EVFILT_USER,
            flags: 0,
            fflags: libc::NOTE_TRIGGER,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: `self.kq` keeps the kqueue FD open via `Arc<OwnedFd>`; `ev` is valid on stack.
        unsafe {
            libc::kevent(
                self.kq.as_raw_fd(),
                &ev,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            );
        }
    }
}

type WorkerTask = Box<dyn FnOnce() + Send>;
type WorkerQueue = Arc<(Mutex<VecDeque<WorkerTask>>, Condvar)>;

/// Bounded 4-thread `QOS_CLASS_USER_INITIATED` worker pool for blocking helpers (`ui.sock`,
/// `owo-fetch`, `codesign`) that wakes the reactor via `EVFILT_USER` (`WAKE_IDENT`).
pub(crate) struct WorkerPool {
    queue: WorkerQueue,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl WorkerPool {
    fn new(threads: usize) -> Self {
        let queue: WorkerQueue = Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut handles = Vec::with_capacity(threads);

        for idx in 0..threads {
            let q = Arc::clone(&queue);
            let stop = Arc::clone(&shutdown);
            if let Ok(h) = thread::Builder::new()
                .name(format!("owod-worker-{idx}"))
                .spawn(move || {
                    #[cfg(target_os = "macos")]
                    // SAFETY: sets QoS class for the current worker thread only.
                    unsafe {
                        libc::pthread_set_qos_class_self_np(
                            libc::qos_class_t::QOS_CLASS_USER_INITIATED,
                            0,
                        );
                    }
                    loop {
                        let job = {
                            let (lock, cvar) = &*q;
                            let Ok(mut guard) = lock.lock() else {
                                return;
                            };
                            while guard.is_empty() && !stop.load(Ordering::Acquire) {
                                let Ok(g) = cvar.wait(guard) else {
                                    return;
                                };
                                guard = g;
                            }
                            if stop.load(Ordering::Acquire) && guard.is_empty() {
                                return;
                            }
                            guard.pop_front()
                        };
                        if let Some(task) = job {
                            task();
                        }
                    }
                })
            {
                handles.push(h);
            }
        }

        Self {
            queue,
            shutdown,
            handles,
        }
    }

    pub(crate) fn spawn<F: FnOnce() + Send + 'static>(&self, task: F) {
        let (lock, cvar) = &*self.queue;
        if let Ok(mut guard) = lock.lock() {
            guard.push_back(Box::new(task));
            cvar.notify_one();
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.queue;
        // Hold the queue mutex while flipping `shutdown` and notifying to prevent lost wakeups.
        if let Ok(_guard) = lock.lock() {
            self.shutdown.store(true, Ordering::Release);
            cvar.notify_all();
        } else {
            self.shutdown.store(true, Ordering::Release);
            cvar.notify_all();
        }
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

pub(crate) struct PeerConn {
    stream: UnixStream,
    pub(crate) peer: VerifiedPeer,
    pub(crate) origin: CallerOrigin,
    pub(crate) role: Option<PeerRole>,
    pub(crate) instance_id: Option<String>,
    peer_protocol_version: Option<String>,
    negotiated_protocol_version: Option<String>,
    protocol_compat: ProtocolCompat,
    pub(crate) handshaken: bool,
    max_frame_bytes: usize,
    decoder: FrameDecoder,
    outbound: OutboundLanes,
    write_armed: bool,
    pub(crate) rate_limiter: PeerRateLimiter,
    next_daemon_req_id: u64,
    pub(crate) inflight_from_peer: usize,
    pub(crate) inflight_to_peer: usize,
    connected_at: Instant,
    last_activity: Instant,
    last_ping_sent: Option<Instant>,
    close_after_flush: bool,
    health_only_slot: bool,
}

impl PeerConn {
    fn new(stream: UnixStream, peer: VerifiedPeer, health_only_slot: bool, now: Instant) -> Self {
        let origin = peer.origin.clone();
        Self {
            stream,
            peer,
            origin,
            role: None,
            instance_id: None,
            peer_protocol_version: None,
            negotiated_protocol_version: None,
            protocol_compat: ProtocolCompat::Unknown,
            handshaken: false,
            max_frame_bytes: MAX_FRAME_BYTES,
            decoder: FrameDecoder::new(MAX_FRAME_BYTES),
            outbound: OutboundLanes::new(),
            write_armed: false,
            rate_limiter: PeerRateLimiter::new(now),
            next_daemon_req_id: 2,
            inflight_from_peer: 0,
            inflight_to_peer: 0,
            connected_at: now,
            last_activity: now,
            last_ping_sent: None,
            close_after_flush: false,
            health_only_slot,
        }
    }

    pub(crate) fn alloc_daemon_req_id(&mut self) -> u64 {
        let id = self.next_daemon_req_id;
        self.next_daemon_req_id = self.next_daemon_req_id.saturating_add(2);
        id
    }
}

/// Pure `kqueue` reactor implementing the full `owod` daemon lifecycle (`OWOD.md` §2.4–2.6).
pub struct OwodReactor {
    // Declared BEFORE `kq` so Rust drops (joins) all worker threads before closing `kq`.
    pub(crate) workers: WorkerPool,
    pub(crate) kq: Arc<OwnedFd>,
    ctl_sock: ManagedSocket,
    ui_sock: Option<ManagedSocket>,
    _vnode_dir_fd: Option<OwnedFd>,
    _manifest_vnode_fds: Vec<OwnedFd>,
    manifest_vnode_fd_set: HashSet<RawFd>,
    config: ReactorConfig,
    pub(crate) router: HubRouter,
    auth_cache: PeerAuthCache,
    pub(crate) ui_ctx: OwodUiContext,
    pub(crate) loopback: Option<LazyLoopbackSession>,
    pub(crate) loopback_close_requested: Arc<AtomicBool>,
    pub(crate) active_ui_sessions: Arc<AtomicUsize>,
    pub(crate) peers: HashMap<ConnId, PeerConn>,
    fd_to_conn: HashMap<RawFd, ConnId>,
    pid_to_conns: HashMap<i32, Vec<ConnId>>,
    pending_forwards: PendingForwards,
    pub(crate) pending_cold_start_invokes: Vec<PendingColdStartInvoke>,
    pub(crate) pending_component_ops: Vec<PendingComponentOp>,
    pub(crate) pending_ui_closes: Vec<PendingUiClose>,
    pub(crate) pending_updates: Vec<PendingUpdateApply>,
    next_conn_id: ConnId,
    idle_timer_armed: bool,
    tick_timer_armed: bool,
    drain_deadline: Option<Instant>,
}

impl OwodReactor {
    /// Creates a new `kqueue` reactor adopting `ctl_sock` and optional `ui_sock`.
    pub fn new(
        ctl_sock: ManagedSocket,
        ui_sock: Option<ManagedSocket>,
        config: ReactorConfig,
    ) -> Result<Self, CtlError> {
        // SAFETY: `kqueue()` takes no pointers and returns a valid FD or -1.
        let raw_kq = unsafe { libc::kqueue() };
        if raw_kq < 0 {
            return Err(CtlError::io("kqueue()", std::io::Error::last_os_error()));
        }
        // SAFETY: `raw_kq` is newly created and owned here.
        let kq = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_kq) });
        // SAFETY: sets `FD_CLOEXEC` on valid kqueue FD (`kqueue` does not use `O_NONBLOCK`).
        let fd_flags = unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_GETFD) };
        if fd_flags >= 0 {
            // SAFETY: sets `FD_CLOEXEC` on valid kqueue FD.
            unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) };
        }

        // Register EVFILT_READ on `owod.sock` + optional `ui.sock` + EVFILT_USER wake/stop.
        let mut changes = vec![
            libc::kevent {
                ident: ctl_sock.as_raw_fd() as usize,
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD | libc::EV_ENABLE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            },
            libc::kevent {
                ident: WAKE_IDENT,
                filter: libc::EVFILT_USER,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            },
            libc::kevent {
                ident: STOP_IDENT,
                filter: libc::EVFILT_USER,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            },
        ];

        if let Some(ref ui) = ui_sock {
            changes.push(libc::kevent {
                ident: ui.as_raw_fd() as usize,
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD | libc::EV_ENABLE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            });
        }

        // Open `~/.config/owo/` for EVFILT_VNODE hot reload if present/creatable.
        let vnode_dir_fd = owo_config::ensure_secure_dir(&config.config_dir)
            .ok()
            .and_then(|()| open_vnode_watch_dir(&config.config_dir).ok());
        if let Some(ref dir_fd) = vnode_dir_fd {
            changes.push(libc::kevent {
                ident: dir_fd.as_raw_fd() as usize,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_RENAME
                    | libc::NOTE_DELETE
                    | libc::NOTE_EXTEND
                    | libc::NOTE_ATTRIB,
                data: 0,
                udata: std::ptr::null_mut(),
            });
        }

        // Open existing manifest search dirs for EVFILT_VNODE hot-plug discovery.
        let mut manifest_vnode_fds: Vec<OwnedFd> = Vec::new();
        let mut manifest_vnode_fd_set: HashSet<RawFd> = HashSet::new();
        for mdir in config
            .manifest_share_dirs
            .iter()
            .chain(config.app_search_dirs.iter())
        {
            if let Ok(fd) = open_vnode_watch_dir(mdir) {
                let raw = fd.as_raw_fd();
                changes.push(libc::kevent {
                    ident: raw as usize,
                    filter: libc::EVFILT_VNODE,
                    flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                    fflags: libc::NOTE_WRITE
                        | libc::NOTE_RENAME
                        | libc::NOTE_DELETE
                        | libc::NOTE_EXTEND
                        | libc::NOTE_ATTRIB,
                    data: 0,
                    udata: std::ptr::null_mut(),
                });
                manifest_vnode_fd_set.insert(raw);
                manifest_vnode_fds.push(fd);
            }
        }

        if config.install_signal_handlers {
            mask_signals_for_kqueue();
            for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                changes.push(libc::kevent {
                    ident: sig as usize,
                    filter: libc::EVFILT_SIGNAL,
                    flags: libc::EV_ADD | libc::EV_ENABLE,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                });
            }
        }

        apply_kevents(kq.as_raw_fd(), &changes)?;

        let owns_socket_file = ctl_sock.owns_socket_file();
        let mut router = HubRouter::new_with_manifests(
            config.config_dir.clone(),
            config.runtime_dir.clone(),
            config.daemon_version.clone(),
            owns_socket_file,
            config.manifest_share_dirs.clone(),
            config.app_search_dirs.clone(),
            config.verify_code_signing,
        );
        router.server_config.protocol_version = config.protocol_version;
        router.server_config.min_protocol_version = config.min_protocol_version;
        let ui_ctx = OwodUiContext::with_manifest_share_dirs(
            config.config_dir.clone(),
            config.runtime_dir.clone(),
            config.app_search_dirs.clone(),
            config.manifest_share_dirs.clone(),
        );

        let mut reactor = Self {
            workers: WorkerPool::new(WORKER_POOL_THREADS),
            kq,
            ctl_sock,
            ui_sock,
            _vnode_dir_fd: vnode_dir_fd,
            _manifest_vnode_fds: manifest_vnode_fds,
            manifest_vnode_fd_set,
            config,
            router,
            auth_cache: PeerAuthCache::new(),
            ui_ctx,
            loopback: None,
            loopback_close_requested: Arc::new(AtomicBool::new(false)),
            active_ui_sessions: Arc::new(AtomicUsize::new(0)),
            peers: HashMap::new(),
            fd_to_conn: HashMap::new(),
            pid_to_conns: HashMap::new(),
            pending_forwards: PendingForwards::default(),
            pending_cold_start_invokes: Vec::new(),
            pending_component_ops: Vec::new(),
            pending_ui_closes: Vec::new(),
            pending_updates: Vec::new(),
            next_conn_id: 1,
            idle_timer_armed: false,
            tick_timer_armed: false,
            drain_deadline: None,
        };
        reactor.sync_idle_and_tick_timers();
        Ok(reactor)
    }

    /// Returns a [`ShutdownHandle`] that cleanly triggers reactor drain via `EVFILT_USER`.
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            kq: Arc::clone(&self.kq),
        }
    }

    /// Runs the `kqueue` event loop until idle timeout or graceful drain completes (`exit 0`).
    pub fn run(&mut self) -> Result<(), CtlError> {
        let mut events = [zero_kevent(); 64];

        loop {
            if let Some(deadline) = self.drain_deadline
                && (Instant::now() >= deadline
                    || self.pending_forwards.is_empty() && self.all_flushed())
            {
                return Ok(());
            }

            // Block in `kevent()` with `0%` idle CPU until an event or timer arrives.
            // SAFETY: `events` is a valid stack buffer and `self.kq` is open.
            let n = unsafe {
                libc::kevent(
                    self.kq.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    events.len() as libc::c_int,
                    std::ptr::null(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(CtlError::io("kevent()", err));
            }

            let now = Instant::now();
            let count = n as usize;
            for ev in &events[..count] {
                match ev.filter {
                    libc::EVFILT_READ => self.handle_readable(ev.ident as RawFd, now),
                    libc::EVFILT_WRITE => self.handle_writable(ev.ident as RawFd, now),
                    libc::EVFILT_VNODE => {
                        let ident = if self.manifest_vnode_fd_set.contains(&(ev.ident as RawFd)) {
                            MANIFEST_DEBOUNCE_TIMER_IDENT
                        } else {
                            DEBOUNCE_TIMER_IDENT
                        };
                        self.arm_debounce_timer(ident);
                    }
                    libc::EVFILT_SIGNAL => self.handle_signal(ev.ident as libc::c_int, now),
                    libc::EVFILT_PROC => self.handle_proc_exit(ev.ident as i32),
                    libc::EVFILT_USER => {
                        if ev.ident == STOP_IDENT {
                            self.begin_drain(
                                self.config.daemon_version.clone(),
                                HubDrainingReason::DaemonDrain,
                                500,
                                now,
                            );
                        } else if ev.ident == WAKE_IDENT {
                            if self.loopback_close_requested.swap(false, Ordering::AcqRel) {
                                self.close_loopback();
                            }
                            self.sync_idle_and_tick_timers();
                        }
                    }
                    libc::EVFILT_TIMER => {
                        if ev.ident == IDLE_TIMER_IDENT {
                            self.idle_timer_armed = false;
                            if self.is_fully_idle() {
                                return Ok(());
                            }
                        } else if ev.ident == DEBOUNCE_TIMER_IDENT {
                            let handshaken = self.handshaken_peers_snapshot();
                            let actions = self.router.handle_config_dir_changed(&handshaken);
                            self.execute_actions(actions, now);
                        } else if ev.ident == MANIFEST_DEBOUNCE_TIMER_IDENT {
                            let handshaken = self.handshaken_peers_snapshot();
                            let actions = self.router.handle_manifest_dirs_changed(&handshaken);
                            self.execute_actions(actions, now);
                        } else if ev.ident == TICK_TIMER_IDENT {
                            self.handle_active_tick(now);
                        }
                    }
                    _ => {}
                }
            }

            self.sync_idle_and_tick_timers();
        }
    }

    fn is_fully_idle(&self) -> bool {
        self.peers.is_empty()
            && self.active_ui_sessions.load(Ordering::Acquire) == 0
            && self.loopback.is_none()
            && self.pending_cold_start_invokes.is_empty()
    }

    fn all_flushed(&self) -> bool {
        self.peers.values().all(|p| !p.outbound.has_pending())
    }

    fn sync_idle_and_tick_timers(&mut self) {
        let idle = self.is_fully_idle() && self.drain_deadline.is_none();
        if idle {
            if self.tick_timer_armed {
                let _ = delete_kevent(self.kq.as_raw_fd(), TICK_TIMER_IDENT, libc::EVFILT_TIMER);
                self.tick_timer_armed = false;
            }
            if !self.idle_timer_armed && !self.config.idle_timeout.is_zero() {
                let ev = libc::kevent {
                    ident: IDLE_TIMER_IDENT,
                    filter: libc::EVFILT_TIMER,
                    flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
                    fflags: 0,
                    data: self.config.idle_timeout.as_millis() as isize,
                    udata: std::ptr::null_mut(),
                };
                if apply_kevents(self.kq.as_raw_fd(), &[ev]).is_ok() {
                    self.idle_timer_armed = true;
                }
            }
        } else {
            if self.idle_timer_armed {
                let _ = delete_kevent(self.kq.as_raw_fd(), IDLE_TIMER_IDENT, libc::EVFILT_TIMER);
                self.idle_timer_armed = false;
            }
            if !self.tick_timer_armed {
                let ev = libc::kevent {
                    ident: TICK_TIMER_IDENT,
                    filter: libc::EVFILT_TIMER,
                    flags: libc::EV_ADD | libc::EV_ENABLE,
                    fflags: 0,
                    data: ACTIVE_TICK_MS,
                    udata: std::ptr::null_mut(),
                };
                if apply_kevents(self.kq.as_raw_fd(), &[ev]).is_ok() {
                    self.tick_timer_armed = true;
                }
            }
        }
    }

    fn arm_debounce_timer(&self, ident: usize) {
        let ev = libc::kevent {
            ident,
            filter: libc::EVFILT_TIMER,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
            fflags: 0,
            data: CONFIG_DEBOUNCE_MS,
            udata: std::ptr::null_mut(),
        };
        let _ = apply_kevents(self.kq.as_raw_fd(), &[ev]);
    }

    fn handshaken_peers_snapshot(&self) -> Vec<(ConnId, CallerOrigin, i32)> {
        self.peers
            .iter()
            .filter(|(_, p)| p.handshaken)
            .map(|(&id, p)| (id, p.origin.clone(), p.peer.pid))
            .collect()
    }

    fn handle_signal(&mut self, sig: libc::c_int, now: Instant) {
        if sig == libc::SIGHUP {
            let handshaken = self.handshaken_peers_snapshot();
            let actions = self.router.handle_config_dir_changed(&handshaken);
            self.execute_actions(actions, now);
        } else {
            self.begin_drain(
                self.config.daemon_version.clone(),
                HubDrainingReason::DaemonDrain,
                2_000,
                now,
            );
        }
    }

    fn handle_proc_exit(&mut self, pid: i32) {
        let now = Instant::now();
        if let Some(conn_ids) = self.pid_to_conns.remove(&pid) {
            for conn_id in conn_ids {
                self.close_peer(conn_id);
            }
        }
        self.on_lifecycle_proc_exit(pid, now);
    }

    fn handle_readable(&mut self, fd: RawFd, now: Instant) {
        if fd == self.ctl_sock.as_raw_fd() {
            self.accept_ctl_peers(now);
            return;
        }
        if let Some(ref ui) = self.ui_sock
            && fd == ui.as_raw_fd()
        {
            self.accept_ui_peers();
            return;
        }
        if self.loopback.as_ref().is_some_and(|lb| fd == lb.raw_fd()) {
            self.accept_loopback_peers(now);
            return;
        }
        if let Some(&conn_id) = self.fd_to_conn.get(&fd) {
            self.read_peer_frames(conn_id, now);
        }
    }

    fn handle_writable(&mut self, fd: RawFd, now: Instant) {
        let Some(&conn_id) = self.fd_to_conn.get(&fd) else {
            return;
        };
        self.flush_peer(conn_id, now);
    }

    fn accept_ctl_peers(&mut self, now: Instant) {
        loop {
            match self.ctl_sock.listener().accept() {
                Ok((stream, _)) => {
                    let total = self.peers.len();
                    if total >= MAX_CONNECTIONS + RESERVED_HEALTH_SLOTS {
                        drop(stream);
                        continue;
                    }
                    let health_only = total >= MAX_CONNECTIONS;
                    let _ = set_nosigpipe(stream.as_raw_fd());
                    if set_nonblock_cloexec(stream.as_raw_fd()).is_err() {
                        drop(stream);
                        continue;
                    }
                    let mux_pids = self.router.registry.registered_mux_pids();
                    let peer = match self.auth_cache.verify_accepted_peer(
                        stream.as_raw_fd(),
                        &mux_pids,
                        self.config.verify_code_signing,
                        self.config.required_team_id.as_deref(),
                    ) {
                        Ok(p) => p,
                        Err(_) => {
                            drop(stream);
                            continue;
                        }
                    };

                    let conn_id = self.next_conn_id;
                    self.next_conn_id = self.next_conn_id.saturating_add(1);
                    let raw_fd = stream.as_raw_fd();
                    let ev = libc::kevent {
                        ident: raw_fd as usize,
                        filter: libc::EVFILT_READ,
                        flags: libc::EV_ADD | libc::EV_ENABLE,
                        fflags: 0,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    };
                    if apply_kevents(self.kq.as_raw_fd(), &[ev]).is_err() {
                        drop(stream);
                        continue;
                    }

                    self.fd_to_conn.insert(raw_fd, conn_id);
                    self.peers
                        .insert(conn_id, PeerConn::new(stream, peer, health_only, now));
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn accept_ui_peers(&mut self) {
        let Some(ref ui_sock) = self.ui_sock else {
            return;
        };
        let mux_pids = self.router.registry.registered_mux_pids();
        let mux_peers = self.router.registry.registered_mux_peers();
        loop {
            match ui_sock.listener().accept() {
                Ok((stream, _)) => {
                    let _ = set_nosigpipe(stream.as_raw_fd());
                    // Set FD_CLOEXEC on accepted ui.sock stream before spawning worker.
                    // SAFETY: `fcntl(F_GETFD/F_SETFD)` on valid accepted socket FD.
                    unsafe {
                        let fd_flags = libc::fcntl(stream.as_raw_fd(), libc::F_GETFD);
                        if fd_flags >= 0 {
                            libc::fcntl(
                                stream.as_raw_fd(),
                                libc::F_SETFD,
                                fd_flags | libc::FD_CLOEXEC,
                            );
                        }
                    }
                    let peer = match self.auth_cache.verify_accepted_peer(
                        stream.as_raw_fd(),
                        &mux_pids,
                        self.config.verify_code_signing,
                        self.config.required_team_id.as_deref(),
                    ) {
                        Ok(p) => p,
                        Err(_) => {
                            drop(stream);
                            continue;
                        }
                    };

                    let ui_ctx = self.ui_ctx.clone();
                    let active = Arc::clone(&self.active_ui_sessions);
                    let kq = Arc::clone(&self.kq);
                    let mux_peers_clone = mux_peers.clone();
                    active.fetch_add(1, Ordering::AcqRel);
                    self.workers.spawn(move || {
                        let _ = ui_ctx.serve_ui_unix_stream(stream, &peer, &mux_peers_clone);
                        active.fetch_sub(1, Ordering::AcqRel);
                        trigger_wake(kq.as_raw_fd());
                    });
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    pub(crate) fn close_loopback(&mut self) {
        self.loopback_close_requested
            .store(false, Ordering::Release);
        if let Some(lb) = self.loopback.take() {
            let _ = delete_kevent(self.kq.as_raw_fd(), lb.raw_fd() as usize, libc::EVFILT_READ);
        }
    }

    fn read_peer_frames(&mut self, conn_id: ConnId, now: Instant) {
        let mut buf = [0u8; 8192];
        let mut closed = false;
        let mut decoded = Vec::new();
        let mut fatal_err: Option<ErrorObject> = None;

        if let Some(conn) = self.peers.get_mut(&conn_id) {
            loop {
                match conn.stream.read(&mut buf) {
                    Ok(0) => {
                        closed = true;
                        break;
                    }
                    Ok(n) => {
                        conn.last_activity = now;
                        if let Err(err) = conn.decoder.push(&buf[..n]) {
                            fatal_err = Some(err.to_error_object());
                            break;
                        }
                        loop {
                            match conn.decoder.next_frame() {
                                Ok(Some(env)) => decoded.push(env),
                                Ok(None) => break,
                                Err(err) => {
                                    fatal_err = Some(err.to_error_object());
                                    break;
                                }
                            }
                        }
                        if fatal_err.is_some() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        closed = true;
                        break;
                    }
                }
            }
        }

        if fatal_err.is_some() {
            self.close_peer(conn_id);
            return;
        }

        for env in decoded {
            self.handle_peer_envelope(conn_id, env, now);
            if !self.peers.contains_key(&conn_id) {
                return;
            }
        }

        if closed {
            self.close_peer(conn_id);
        }
    }

    fn handle_peer_envelope(&mut self, conn_id: ConnId, env: Envelope, now: Instant) {
        match env {
            Envelope::Ping { ts_ms } => {
                self.send_control_envelope(conn_id, &Envelope::Pong { ts_ms }, false, now);
            }
            Envelope::Pong { .. } => {
                if let Some(conn) = self.peers.get_mut(&conn_id) {
                    conn.last_activity = now;
                    conn.last_ping_sent = None;
                }
            }
            Envelope::Req { id, method, params } => {
                // Reject even or zero client request IDs (`SPEC.md` §5.1).
                if id == 0 || id % 2 == 0 {
                    self.send_control_envelope(
                        conn_id,
                        &Envelope::ResErr {
                            id: id.max(1),
                            error: ErrorObject::new(
                                ErrorCode::InvalidFrame,
                                "Client request id must be an odd positive integer.",
                            ),
                        },
                        false,
                        now,
                    );
                    return;
                }

                let (health_only, over_inflight) = {
                    let Some(conn) = self.peers.get_mut(&conn_id) else {
                        return;
                    };
                    if conn.inflight_from_peer >= MAX_INFLIGHT_REQUESTS {
                        (conn.health_only_slot, true)
                    } else {
                        conn.inflight_from_peer += 1;
                        (conn.health_only_slot, false)
                    }
                };

                if over_inflight {
                    self.send_control_envelope(
                        conn_id,
                        &Envelope::ResErr {
                            id,
                            error: ErrorObject::new(
                                ErrorCode::TooManyInflight,
                                "Maximum concurrent in-flight requests (32) exceeded.",
                            )
                            .with_retryable(true),
                        },
                        false,
                        now,
                    );
                    return;
                }

                // Reserved health overflow slots only accept `hello` and `health.get`.
                if health_only && !matches!(method.as_str(), "hello" | "health.get") {
                    if let Some(conn) = self.peers.get_mut(&conn_id) {
                        conn.inflight_from_peer = conn.inflight_from_peer.saturating_sub(1);
                    }
                    self.send_control_envelope(
                        conn_id,
                        &Envelope::ResErr {
                            id,
                            error: ErrorObject::new(
                                ErrorCode::Unavailable,
                                "Connection slot reserved for health probes.",
                            )
                            .with_retryable(true),
                        },
                        false,
                        now,
                    );
                    return;
                }

                let all_conns: Vec<ConnId> = self.peers.keys().copied().collect();
                let Some(conn) = self.peers.get_mut(&conn_id) else {
                    return;
                };
                let actions = self.router.route_request(
                    conn_id,
                    id,
                    &method,
                    params,
                    &conn.peer,
                    conn.handshaken,
                    conn.role,
                    &conn.origin,
                    conn.instance_id.as_deref(),
                    &mut conn.rate_limiter,
                    &all_conns,
                    now,
                );
                self.execute_actions(actions, now);
            }
            Envelope::Notify { method, params, .. } => {
                let handshaken = self.peers.get(&conn_id).is_some_and(|c| c.handshaken);
                if !handshaken {
                    self.close_peer(conn_id);
                    return;
                }
                let Some(conn) = self.peers.get_mut(&conn_id) else {
                    return;
                };
                let actions = self.router.route_notify(
                    conn_id,
                    &method,
                    params,
                    &conn.peer,
                    &conn.origin,
                    &mut conn.rate_limiter,
                    now,
                );
                self.execute_actions(actions, now);
            }
            Envelope::ResOk { id, result } => {
                self.handle_forwarded_response(conn_id, id, Ok(result), now);
            }
            Envelope::ResErr { id, error } => {
                self.handle_forwarded_response(conn_id, id, Err(error), now);
            }
            _ => {}
        }
    }

    fn handle_forwarded_response(
        &mut self,
        target_conn_id: ConnId,
        daemon_req_id: u64,
        outcome: Result<Map<String, Value>, ErrorObject>,
        now: Instant,
    ) {
        if self.on_lifecycle_peer_reply(target_conn_id, daemon_req_id, &outcome, now) {
            return;
        }
        let Some(fwd) = self.pending_forwards.take(target_conn_id, daemon_req_id) else {
            return;
        };
        if let Some(target) = self.peers.get_mut(&target_conn_id) {
            target.inflight_to_peer = target.inflight_to_peer.saturating_sub(1);
        }
        if let Some(caller) = self.peers.get_mut(&fwd.caller_conn_id) {
            caller.inflight_from_peer = caller.inflight_from_peer.saturating_sub(1);
        }
        let duration_ms = now.saturating_duration_since(fwd.started_at).as_millis() as u64;

        match outcome {
            Ok(result_map) => {
                let output_val = Value::Object(result_map.clone());
                if let Err(secret_err) = enforce_no_secrets(&fwd.command, &output_val) {
                    self.router.audit.record(AuditLog::build_entry(
                        now_unix_ms(),
                        Some(fwd.caller_req_id),
                        "command.invoke",
                        Some(fwd.target_service_id),
                        Some(fwd.command),
                        fwd.caller_peer.pid,
                        fwd.caller_peer.pidversion,
                        fwd.caller_peer
                            .code_signing
                            .as_ref()
                            .and_then(|c| c.signing_identifier.clone()),
                        &fwd.caller_origin,
                        "secret_rejected",
                        ApprovalState::Denied,
                        duration_ms,
                        false,
                        Some(ErrorCode::SecretRejected),
                        0,
                        None,
                    ));
                    self.send_control_envelope(
                        fwd.caller_conn_id,
                        &Envelope::ResErr {
                            id: fwd.caller_req_id,
                            error: secret_err,
                        },
                        false,
                        now,
                    );
                    return;
                }

                let wrapped = json!({
                    "command": fwd.command,
                    "service_id": fwd.target_service_id,
                    "duration_ms": duration_ms,
                    "output": output_val,
                });
                let bytes = serde_json::to_vec(&wrapped).map(|v| v.len()).unwrap_or(0);
                self.router.audit.record(AuditLog::build_entry(
                    now_unix_ms(),
                    Some(fwd.caller_req_id),
                    "command.invoke",
                    Some(fwd.target_service_id),
                    Some(fwd.command),
                    fwd.caller_peer.pid,
                    fwd.caller_peer.pidversion,
                    fwd.caller_peer
                        .code_signing
                        .as_ref()
                        .and_then(|c| c.signing_identifier.clone()),
                    &fwd.caller_origin,
                    "allow",
                    fwd.approval_state,
                    duration_ms,
                    true,
                    None,
                    bytes,
                    Some(&wrapped),
                ));
                if let Value::Object(map) = wrapped {
                    self.send_control_envelope(
                        fwd.caller_conn_id,
                        &Envelope::ResOk {
                            id: fwd.caller_req_id,
                            result: map,
                        },
                        false,
                        now,
                    );
                }
            }
            Err(err) => {
                // RULE-036 secret scan on forwarded error payloads before returning to caller.
                let err_val = serde_json::to_value(&err).unwrap_or(Value::Null);
                let safe_err = match enforce_no_secrets(&fwd.command, &err_val) {
                    Ok(()) => err,
                    Err(secret_err) => secret_err,
                };
                self.router.audit.record(AuditLog::build_entry(
                    now_unix_ms(),
                    Some(fwd.caller_req_id),
                    "command.invoke",
                    Some(fwd.target_service_id),
                    Some(fwd.command),
                    fwd.caller_peer.pid,
                    fwd.caller_peer.pidversion,
                    fwd.caller_peer
                        .code_signing
                        .as_ref()
                        .and_then(|c| c.signing_identifier.clone()),
                    &fwd.caller_origin,
                    "error",
                    fwd.approval_state,
                    duration_ms,
                    false,
                    Some(safe_err.code),
                    0,
                    None,
                ));
                self.send_control_envelope(
                    fwd.caller_conn_id,
                    &Envelope::ResErr {
                        id: fwd.caller_req_id,
                        error: safe_err,
                    },
                    false,
                    now,
                );
            }
        }
    }

    pub(crate) fn execute_actions(&mut self, actions: Vec<RouteAction>, now: Instant) {
        for action in actions {
            match action {
                RouteAction::HandshakeCompleted {
                    conn_id,
                    role,
                    origin,
                    max_frame_bytes,
                    instance_id,
                    peer_protocol_version,
                    negotiated_protocol_version,
                    protocol_compat,
                } => {
                    if let Some(conn) = self.peers.get_mut(&conn_id) {
                        conn.handshaken = true;
                        conn.role = Some(role);
                        conn.origin = origin;
                        conn.max_frame_bytes = max_frame_bytes;
                        conn.decoder.set_max_frame_bytes(max_frame_bytes);
                        conn.instance_id = instance_id;
                        conn.peer_protocol_version = Some(peer_protocol_version);
                        conn.negotiated_protocol_version = Some(negotiated_protocol_version);
                        conn.protocol_compat = protocol_compat;
                    }
                }
                RouteAction::WatchPid { conn_id, pid } => {
                    let entry = self.pid_to_conns.entry(pid).or_default();
                    if !entry.contains(&conn_id) {
                        entry.push(conn_id);
                    }
                    let ev = libc::kevent {
                        ident: pid as usize,
                        filter: libc::EVFILT_PROC,
                        flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
                        fflags: libc::NOTE_EXIT,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    };
                    if let Err(CtlError::Io { source, .. }) =
                        apply_kevents(self.kq.as_raw_fd(), &[ev])
                        && source.raw_os_error() == Some(libc::ESRCH)
                    {
                        self.close_peer(conn_id);
                    }
                }
                RouteAction::ReplyOk {
                    conn_id,
                    req_id,
                    result,
                } => {
                    let newly_registered_service =
                        if result.get("registered") == Some(&Value::Bool(true)) {
                            result
                                .get("service_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        } else {
                            None
                        };
                    if let Some(conn) = self.peers.get_mut(&conn_id) {
                        conn.inflight_from_peer = conn.inflight_from_peer.saturating_sub(1);
                    }
                    self.send_control_envelope(
                        conn_id,
                        &Envelope::ResOk { id: req_id, result },
                        false,
                        now,
                    );
                    if let Some(svc_id) = newly_registered_service {
                        self.retry_cold_start_invokes_for(&svc_id, now);
                    }
                }
                RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error,
                    close_after,
                } => {
                    if let Some(conn) = self.peers.get_mut(&conn_id) {
                        conn.inflight_from_peer = conn.inflight_from_peer.saturating_sub(1);
                    }
                    self.send_control_envelope(
                        conn_id,
                        &Envelope::ResErr { id: req_id, error },
                        close_after,
                        now,
                    );
                }
                RouteAction::ForwardInvoke {
                    caller_conn_id,
                    caller_req_id,
                    caller_peer,
                    caller_origin,
                    target_conn_id,
                    target_service_id,
                    command,
                    arguments,
                    timeout_ms,
                    approval_state,
                } => {
                    let daemon_req_id = {
                        let Some(target) = self.peers.get_mut(&target_conn_id) else {
                            if let Some(caller) = self.peers.get_mut(&caller_conn_id) {
                                caller.inflight_from_peer =
                                    caller.inflight_from_peer.saturating_sub(1);
                            }
                            self.send_control_envelope(
                                caller_conn_id,
                                &Envelope::ResErr {
                                    id: caller_req_id,
                                    error: ErrorObject::new(
                                        ErrorCode::Unavailable,
                                        "Target product disconnected.",
                                    )
                                    .with_retryable(true),
                                },
                                false,
                                now,
                            );
                            continue;
                        };
                        if target.inflight_to_peer >= MAX_INFLIGHT_REQUESTS {
                            if let Some(caller) = self.peers.get_mut(&caller_conn_id) {
                                caller.inflight_from_peer =
                                    caller.inflight_from_peer.saturating_sub(1);
                            }
                            self.send_control_envelope(
                                caller_conn_id,
                                &Envelope::ResErr {
                                    id: caller_req_id,
                                    error: ErrorObject::new(
                                        ErrorCode::TooManyInflight,
                                        "Target product in-flight limit reached.",
                                    )
                                    .with_retryable(true),
                                },
                                false,
                                now,
                            );
                            continue;
                        }
                        target.inflight_to_peer += 1;
                        target.alloc_daemon_req_id()
                    };

                    let mut fwd_params = Map::new();
                    fwd_params.insert("command".into(), Value::String(command.clone()));
                    fwd_params.insert("arguments".into(), arguments);
                    fwd_params.insert("timeout_ms".into(), Value::from(timeout_ms));

                    self.pending_forwards.insert(
                        daemon_req_id,
                        PendingForward {
                            caller_conn_id,
                            caller_req_id,
                            caller_peer,
                            caller_origin,
                            target_conn_id,
                            target_service_id,
                            command,
                            approval_state,
                            started_at: now,
                            deadline: PendingForwards::deadline(now, timeout_ms),
                        },
                    );
                    self.send_control_envelope(
                        target_conn_id,
                        &Envelope::Req {
                            id: daemon_req_id,
                            method: "command.invoke".into(),
                            params: fwd_params,
                        },
                        false,
                        now,
                    );
                }
                RouteAction::BroadcastNotify {
                    targets,
                    method,
                    params,
                    coalesce,
                } => {
                    let seq = self.router.events.next_seq();
                    let ts_ms = now_unix_ms();
                    let env = Envelope::Notify {
                        method,
                        seq: Some(seq),
                        ts_ms: Some(ts_ms),
                        params,
                    };
                    for target_id in targets {
                        self.send_event_envelope(target_id, &env, coalesce.clone(), now);
                    }
                }
                RouteAction::BeginDrain {
                    target_version,
                    reason,
                    deadline_ms,
                } => {
                    self.begin_drain(target_version, reason, deadline_ms, now);
                }
                RouteAction::ColdStartAndRetryInvoke {
                    conn_id,
                    req_id,
                    service_id,
                    params_val,
                    manifest,
                } => {
                    self.exec_cold_start_and_retry_invoke(
                        conn_id, req_id, service_id, params_val, manifest, now,
                    );
                }
                RouteAction::ComponentStart {
                    conn_id,
                    req_id,
                    service_id,
                    manifest,
                } => {
                    self.exec_component_start(conn_id, req_id, service_id, manifest, now);
                }
                RouteAction::ComponentStopOrRestart {
                    conn_id,
                    req_id,
                    service_id,
                    target_conn_id,
                    target_pid,
                    has_lifecycle_cap,
                    manifest,
                    restart,
                    timeout_ms,
                    force,
                } => {
                    self.exec_component_stop_or_restart(
                        conn_id,
                        req_id,
                        service_id,
                        target_conn_id,
                        target_pid,
                        has_lifecycle_cap,
                        manifest,
                        restart,
                        timeout_ms,
                        force,
                        now,
                    );
                }
                RouteAction::UiClose {
                    conn_id,
                    req_id,
                    surface,
                    all,
                    targets,
                } => {
                    self.exec_ui_close(conn_id, req_id, surface, all, targets, now);
                }
                RouteAction::ExecuteLiveUpdateApply {
                    conn_id,
                    req_id,
                    plan_id,
                    order,
                    force,
                    targets,
                } => {
                    self.exec_live_update_apply(
                        PendingUpdateApply {
                            caller_conn_id: conn_id,
                            caller_req_id: req_id,
                            plan_id,
                            order,
                            force,
                            self_drain: false,
                            queue: std::collections::VecDeque::from(targets),
                            current: None,
                            results: Vec::new(),
                        },
                        now,
                    );
                }
            }
        }
    }

    pub(crate) fn begin_drain(
        &mut self,
        target_version: String,
        reason: HubDrainingReason,
        deadline_ms: u64,
        now: Instant,
    ) {
        if self.router.draining {
            return;
        }
        self.router.draining = true;
        let capped_ms = deadline_ms.clamp(100, 4_500);
        self.drain_deadline = Some(now + Duration::from_millis(capped_ms));

        let payload = UpdateOrchestrator::build_hub_draining(
            &target_version,
            reason,
            capped_ms.max(500),
            self.router.owns_socket_file,
        );
        if let Ok(Value::Object(params)) = serde_json::to_value(&payload) {
            let targets: Vec<ConnId> = self.peers.keys().copied().collect();
            let env = Envelope::Notify {
                method: "hub.draining".into(),
                seq: Some(self.router.events.next_seq()),
                ts_ms: Some(now_unix_ms()),
                params,
            };
            let legacy_evicted = match json!({
                "reason": "hub_draining",
                "reconnect_after_ms": payload.reconnect_after_ms,
            }) {
                Value::Object(m) => Some(Envelope::Notify {
                    method: "ctl.evicted".into(),
                    seq: Some(self.router.events.next_seq()),
                    ts_ms: Some(now_unix_ms()),
                    params: m,
                }),
                _ => None,
            };
            for conn_id in targets {
                self.send_event_envelope(conn_id, &env, EventCoalesceKey::None, now);
                if let Some(ref legacy) = legacy_evicted {
                    self.send_event_envelope(conn_id, legacy, EventCoalesceKey::None, now);
                }
            }
        }
    }

    pub(crate) fn send_control_envelope(
        &mut self,
        conn_id: ConnId,
        env: &Envelope,
        close_after: bool,
        now: Instant,
    ) {
        let max_bytes = self
            .peers
            .get(&conn_id)
            .map(|c| c.max_frame_bytes)
            .unwrap_or(MAX_FRAME_BYTES);
        let Ok(bytes) = encode_frame(env, max_bytes) else {
            return;
        };
        let evict = if let Some(conn) = self.peers.get_mut(&conn_id) {
            if close_after {
                conn.close_after_flush = true;
            }
            conn.outbound.push_control(bytes) == EnqueueOutcome::EvictSlowConsumer
        } else {
            false
        };
        if evict {
            self.evict_slow_consumer(conn_id);
        } else {
            self.flush_peer(conn_id, now);
        }
    }

    fn send_event_envelope(
        &mut self,
        conn_id: ConnId,
        env: &Envelope,
        coalesce: EventCoalesceKey,
        now: Instant,
    ) {
        let max_bytes = self
            .peers
            .get(&conn_id)
            .map(|c| c.max_frame_bytes)
            .unwrap_or(MAX_FRAME_BYTES);
        let Ok(bytes) = encode_frame(env, max_bytes) else {
            return;
        };
        let evict = if let Some(conn) = self.peers.get_mut(&conn_id) {
            conn.outbound.push_event(bytes, coalesce) == EnqueueOutcome::EvictSlowConsumer
        } else {
            false
        };
        if evict {
            self.evict_slow_consumer(conn_id);
        } else {
            self.flush_peer(conn_id, now);
        }
    }

    fn evict_slow_consumer(&mut self, conn_id: ConnId) {
        if let Some(conn) = self.peers.get_mut(&conn_id) {
            // Best-effort `ctl.evicted` notification before shutdown(SHUT_RDWR) + close (`SPEC.md` §8).
            if let Value::Object(params) = json!({ "reason": "slow_consumer" })
                && let Ok(frame) = encode_frame(
                    &Envelope::Notify {
                        method: "ctl.evicted".into(),
                        seq: None,
                        ts_ms: Some(now_unix_ms()),
                        params,
                    },
                    conn.max_frame_bytes,
                )
            {
                let _ = conn.stream.write(&frame);
            }
            let _ = conn.stream.shutdown(std::net::Shutdown::Both);
        }
        self.close_peer(conn_id);
    }

    fn flush_peer(&mut self, conn_id: ConnId, now: Instant) {
        let mut should_close = false;
        let mut arm_write: Option<(RawFd, bool)> = None;

        if let Some(conn) = self.peers.get_mut(&conn_id) {
            let fd = conn.stream.as_raw_fd();
            while conn.outbound.has_pending() {
                let slice = conn.outbound.next_write_slice();
                if slice.is_empty() {
                    break;
                }
                match conn.stream.write(slice) {
                    Ok(0) => {
                        should_close = true;
                        break;
                    }
                    Ok(n) => {
                        conn.outbound.advance_written(n);
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if conn
                            .outbound
                            .note_would_block(now, Duration::from_millis(WRITE_TIMEOUT_MS))
                        {
                            should_close = true;
                        } else if !conn.write_armed {
                            conn.write_armed = true;
                            arm_write = Some((fd, true));
                        }
                        break;
                    }
                    Err(_) => {
                        should_close = true;
                        break;
                    }
                }
            }

            if !should_close && !conn.outbound.has_pending() {
                if conn.write_armed {
                    conn.write_armed = false;
                    arm_write = Some((fd, false));
                }
                if conn.close_after_flush {
                    should_close = true;
                }
            }
        }

        if let Some((fd, enable)) = arm_write {
            let flags = if enable {
                libc::EV_ADD | libc::EV_ENABLE
            } else {
                libc::EV_DELETE
            };
            let ev = libc::kevent {
                ident: fd as usize,
                filter: libc::EVFILT_WRITE,
                flags,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let _ = apply_kevents(self.kq.as_raw_fd(), &[ev]);
        }

        if should_close {
            self.close_peer(conn_id);
        }
    }

    fn handle_active_tick(&mut self, now: Instant) {
        // 1. Reap timed-out handshakes and dead/unresponsive peers (`HANDSHAKE_TIMEOUT_MS` / `LIVENESS_TIMEOUT_MS`).
        let mut to_close = Vec::new();
        let mut to_ping = Vec::new();
        for (&conn_id, conn) in &self.peers {
            if !conn.handshaken
                && now.saturating_duration_since(conn.connected_at)
                    >= Duration::from_millis(HANDSHAKE_TIMEOUT_MS)
            {
                to_close.push(conn_id);
                continue;
            }
            let idle_dur = now.saturating_duration_since(conn.last_activity);
            if idle_dur >= Duration::from_millis(LIVENESS_TIMEOUT_MS) {
                to_close.push(conn_id);
            } else if conn.handshaken
                && idle_dur >= Duration::from_millis(PING_INTERVAL_MS)
                && conn.last_ping_sent.is_none_or(|t| {
                    now.saturating_duration_since(t) >= Duration::from_millis(PING_INTERVAL_MS)
                })
            {
                to_ping.push(conn_id);
            }
        }
        for conn_id in to_close {
            self.close_peer(conn_id);
        }
        for conn_id in to_ping {
            if let Some(conn) = self.peers.get_mut(&conn_id) {
                conn.last_ping_sent = Some(now);
            }
            self.send_control_envelope(
                conn_id,
                &Envelope::Ping {
                    ts_ms: now_unix_ms(),
                },
                false,
                now,
            );
        }

        // 2. Expire timed-out forwarded `command.invoke` calls.
        for expired in self.pending_forwards.drain_expired(now) {
            if let Some(target) = self.peers.get_mut(&expired.target_conn_id) {
                target.inflight_to_peer = target.inflight_to_peer.saturating_sub(1);
            }
            if let Some(caller) = self.peers.get_mut(&expired.caller_conn_id) {
                caller.inflight_from_peer = caller.inflight_from_peer.saturating_sub(1);
            }
            self.send_control_envelope(
                expired.caller_conn_id,
                &Envelope::ResErr {
                    id: expired.caller_req_id,
                    error: ErrorObject::new(
                        ErrorCode::Timeout,
                        format!("Command '{}' timed out.", expired.command),
                    )
                    .with_retryable(true),
                },
                false,
                now,
            );
        }

        self.expire_cold_start_invokes(now);

        // 3. Close idle lazy loopback session back to 0 TCP ports.
        if let Some(ref lb) = self.loopback
            && lb.is_idle_expired(now)
        {
            self.close_loopback();
        }

        // 4. Advance lifecycle / ui.close / live update.apply deadlines & health checks.
        self.tick_lifecycle_ops(now);
    }

    fn close_peer(&mut self, conn_id: ConnId) {
        let Some(conn) = self.peers.remove(&conn_id) else {
            return;
        };
        let fd = conn.stream.as_raw_fd();
        self.fd_to_conn.remove(&fd);
        self.pid_to_conns.retain(|_, conns| {
            conns.retain(|&cid| cid != conn_id);
            !conns.is_empty()
        });
        let _ = delete_kevent(self.kq.as_raw_fd(), fd as usize, libc::EVFILT_READ);
        if conn.write_armed {
            let _ = delete_kevent(self.kq.as_raw_fd(), fd as usize, libc::EVFILT_WRITE);
        }
        let disconnect_actions = self.router.on_disconnect(conn_id);

        let now = Instant::now();
        self.execute_actions(disconnect_actions, now);
        self.on_lifecycle_peer_disconnect(conn_id, now);
        for orphaned in self.pending_forwards.drain_for_target(conn_id) {
            if let Some(caller) = self.peers.get_mut(&orphaned.caller_conn_id) {
                caller.inflight_from_peer = caller.inflight_from_peer.saturating_sub(1);
            }
            self.send_control_envelope(
                orphaned.caller_conn_id,
                &Envelope::ResErr {
                    id: orphaned.caller_req_id,
                    error: ErrorObject::new(
                        ErrorCode::Unavailable,
                        "Target product disconnected before replying.",
                    )
                    .with_retryable(true),
                },
                false,
                now,
            );
        }
    }
}

fn mask_signals_for_kqueue() {
    // SAFETY: `sigemptyset`, `sigaddset`, and `pthread_sigmask` operate on valid stack `sigset_t`.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGHUP);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

pub(crate) fn apply_kevents(kq: RawFd, changes: &[libc::kevent]) -> Result<(), CtlError> {
    if changes.is_empty() {
        return Ok(());
    }
    // SAFETY: `changes` is a valid slice and `kq` is an open kqueue FD.
    let rc = unsafe {
        libc::kevent(
            kq,
            changes.as_ptr(),
            changes.len() as libc::c_int,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(CtlError::io(
            "kevent(apply)",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

fn delete_kevent(kq: RawFd, ident: usize, filter: i16) -> Result<(), CtlError> {
    let ev = libc::kevent {
        ident,
        filter,
        flags: libc::EV_DELETE,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    apply_kevents(kq, &[ev])
}

pub(crate) fn trigger_wake(kq: RawFd) {
    let ev = libc::kevent {
        ident: WAKE_IDENT,
        filter: libc::EVFILT_USER,
        flags: 0,
        fflags: libc::NOTE_TRIGGER,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: best-effort `EVFILT_USER` wakeup on reactor kqueue FD.
    unsafe {
        libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
    }
}

fn zero_kevent() -> libc::kevent {
    libc::kevent {
        ident: 0,
        filter: 0,
        flags: 0,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}
