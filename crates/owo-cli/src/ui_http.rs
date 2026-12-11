//! Isolated local-only HTTP/1.1 transports for `owo ui`.
//!
//! - **Transport A (`UiUnixServer`):** `0600` `AF_UNIX` socket verified by `getpeereid()`
//!   (`owo-ipc`, zero TCP ports, for `OwO Mux` `owo-ui://` `WKWebView`).
//! - **Transport B (`UiLoopbackServer`):** Strictly ephemeral loopback-only `TcpListener`
//!   (`127.0.0.1:0`) protected by `ui_guard` (`Host`/`Origin` allowlist, 32-hex CSPRNG
//!   `X-OwO-Token`, strict CSP, 64 KiB body cap, idle/close auto-exit).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use owo_config::bootstrap_ui_config_dir;
use owo_ctl::{CommandInvokeParams, CommandInvokeResult};
use owo_ipc::{IpcError, UnixIpcListener, verify_socket_file};
use serde_json::{Map, Value, json};

use crate::ctl_client::{connect_owod_client, is_fallback_eligible, owod_call_typed};
use crate::discovery::discover_validated_manifests;
use crate::ui_api::{
    ApiReply, UiAppState, dynamic_surfaces_from_manifests, mux_call_is_orchestrate,
    require_signed_components_in, surface_title_from_manifests,
};
use crate::ui_approvals::generate_csprng_hex;
use crate::ui_assets::{
    embedded_asset, render_color_overrides_css, render_hardware_fallback_html,
    render_index_html_with_options,
};
use crate::ui_guard::{
    ApiEndpoint, CORE_SURFACES, Denial, MAX_HEADER_BYTES, Method, Request, Route, STRICT_CSP,
    TransportMode, UiTarget, is_valid_header_name, is_valid_surface_name, route,
    route_with_surfaces, surface_label, validate_loopback_addr, validate_subpath,
};
use crate::ui_hardware_bundle::{
    HardwareBundleLoad, load_hardware_bundle_from_dir, resolve_hardware_bundle_with_manifests,
    resolve_surface_bundle_with_manifests,
};

const CONNECTION_TOTAL_DEADLINE: Duration = Duration::from_secs(5);
const CONNECTION_READ_SLICE: Duration = Duration::from_millis(250);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_BROWSER_IDLE_SECS: u64 = 600;
const DEFAULT_UNIX_IDLE_SECS: u64 = 1800;
const DETACHED_READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Transport B: Hardened ephemeral `127.0.0.1:0` loopback HTTP/1.1 server for standalone browsers.
pub struct UiLoopbackServer {
    listener: TcpListener,
    port: u16,
    token: String,
    state: UiAppState,
    hardware_bundle: HardwareBundleLoad,
    idle_timeout: Duration,
}

impl UiLoopbackServer {
    /// Binds strictly on `127.0.0.1:0` with a fresh 32-hex CSPRNG session token.
    pub fn bind_ephemeral(state: UiAppState, idle_timeout: Duration) -> Result<Self, String> {
        let addr = validate_loopback_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let listener = TcpListener::bind(addr).map_err(|e| format!("loopback bind failed: {e}"))?;
        let local = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect loopback addr: {e}"))?;
        validate_loopback_addr(local)?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set non-blocking loopback listener: {e}"))?;

        let token = generate_csprng_hex(16);
        let manifests = state.discover_manifests();
        let hardware_bundle = resolve_hardware_bundle_with_manifests(
            &state.config_dir,
            &state.runtime_dir,
            &manifests,
        );
        Ok(Self {
            listener,
            port: local.port(),
            token,
            state,
            hardware_bundle,
            idle_timeout,
        })
    }

    /// Overrides the `owo-hardware` UI bundle directory (verified fail-closed immediately).
    #[must_use]
    pub fn with_hardware_bundle_dir(mut self, dir: PathBuf) -> Self {
        self.hardware_bundle = load_hardware_bundle_from_dir(&dir);
        self
    }

    /// Ephemeral local port bound on `127.0.0.1`.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Per-session 32-hex CSPRNG token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Builds the browser launch URL using URL-fragment token handoff (never sent in HTTP requests).
    #[must_use]
    pub fn url_for_surface(&self, surface: &str) -> String {
        self.url_for_target(surface, None)
    }

    /// Builds the browser launch URL with an optional validated client-side subpath (`#t=<token>/<path>`).
    #[must_use]
    pub fn url_for_target(&self, surface: &str, path: Option<&str>) -> String {
        let safe_surface = if is_valid_surface_name(surface) {
            surface
        } else {
            crate::ui_guard::DEFAULT_SURFACE
        };
        let mut url = format!(
            "http://127.0.0.1:{}/{}#t={}",
            self.port, safe_surface, self.token
        );
        if let Some(p) = path
            && validate_subpath(p).is_ok()
        {
            url.push('/');
            url.push_str(p);
        }
        url
    }

    /// Raw file descriptor of the non-blocking loopback listener for `kqueue` integration.
    #[must_use]
    pub fn listener_raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    /// Accepts at most one pending loopback connection without blocking and returns a worker job
    /// that serves the HTTP/1.1 request off the caller's reactor thread.
    ///
    /// The returned closure returns `true` if `/api/bye` requested closing the loopback listener.
    pub fn try_accept_job(&self) -> Result<Option<Box<dyn FnOnce() -> bool + Send>>, String> {
        match self.listener.accept() {
            Ok((mut stream, peer)) => {
                if !peer.ip().is_loopback() {
                    return Ok(Some(Box::new(|| false)));
                }
                let _ = stream.set_nonblocking(false);
                let port = self.port;
                let token = self.token.clone();
                let state = self.state.clone();
                let hardware_bundle = self.hardware_bundle.clone();
                Ok(Some(Box::new(move || {
                    let mode = TransportMode::Loopback {
                        port,
                        token: &token,
                    };
                    let deadline = Instant::now() + CONNECTION_TOTAL_DEADLINE;
                    let _ = stream.set_read_timeout(Some(CONNECTION_READ_SLICE));
                    let _ = stream.set_write_timeout(Some(CONNECTION_TOTAL_DEADLINE));
                    matches!(
                        handle_http_stream(
                            &mut stream,
                            mode,
                            &state,
                            &hardware_bundle,
                            deadline,
                            true,
                        ),
                        Ok(true)
                    )
                })))
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(format!("loopback accept failed: {err}")),
        }
    }

    /// Accepts and handles at most one pending loopback HTTP/1.1 connection without blocking.
    ///
    /// Returns `Ok(Some(true))` if `/api/bye` requested shutdown, `Ok(Some(false))` if a normal
    /// request was served, or `Ok(None)` if no connection was ready (`WouldBlock`).
    pub fn try_accept_one(&self) -> Result<Option<bool>, String> {
        let mode = TransportMode::Loopback {
            port: self.port,
            token: &self.token,
        };
        match self.listener.accept() {
            Ok((mut stream, peer)) => {
                if !peer.ip().is_loopback() {
                    return Ok(Some(false));
                }
                let _ = stream.set_nonblocking(false);
                let deadline = Instant::now() + CONNECTION_TOTAL_DEADLINE;
                let _ = stream.set_read_timeout(Some(CONNECTION_READ_SLICE));
                let _ = stream.set_write_timeout(Some(CONNECTION_TOTAL_DEADLINE));
                let should_close = matches!(
                    handle_http_stream(
                        &mut stream,
                        mode,
                        &self.state,
                        &self.hardware_bundle,
                        deadline,
                        true,
                    ),
                    Ok(true)
                );
                Ok(Some(should_close))
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(format!("loopback accept failed: {err}")),
        }
    }

    /// Serves requests until `/api/bye` or `idle_timeout` elapses.
    pub fn serve(self) -> Result<(), String> {
        let mode = TransportMode::Loopback {
            port: self.port,
            token: &self.token,
        };
        let mut last_activity = Instant::now();

        loop {
            match self.listener.accept() {
                Ok((mut stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    last_activity = Instant::now();
                    let _ = stream.set_nonblocking(false);
                    let deadline = Instant::now() + CONNECTION_TOTAL_DEADLINE;
                    let _ = stream.set_read_timeout(Some(CONNECTION_READ_SLICE));
                    let _ = stream.set_write_timeout(Some(CONNECTION_TOTAL_DEADLINE));
                    if matches!(
                        handle_http_stream(
                            &mut stream,
                            mode,
                            &self.state,
                            &self.hardware_bundle,
                            deadline,
                            true,
                        ),
                        Ok(true)
                    ) {
                        return Ok(());
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if !self.idle_timeout.is_zero() && last_activity.elapsed() >= self.idle_timeout
                    {
                        return Ok(());
                    }
                    thread::sleep(POLL_INTERVAL);
                }
                Err(err) => return Err(format!("loopback accept failed: {err}")),
            }
        }
    }
}

/// Transport A: Zero-TCP-port `0600` `AF_UNIX` HTTP/1.1 server (`getpeereid()` verified via `owo-ipc`).
pub struct UiUnixServer {
    listener: UnixIpcListener,
    state: UiAppState,
    hardware_bundle: HardwareBundleLoad,
    idle_timeout: Duration,
}

impl UiUnixServer {
    /// Binds a `0600` `AF_UNIX` listener at `socket_path` inside a verified `0700` directory.
    pub fn bind(
        socket_path: &Path,
        state: UiAppState,
        idle_timeout: Duration,
    ) -> Result<Self, String> {
        let listener = UnixIpcListener::bind(socket_path).map_err(|e| e.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set non-blocking AF_UNIX listener: {e}"))?;
        let manifests = state.discover_manifests();
        let hardware_bundle = resolve_hardware_bundle_with_manifests(
            &state.config_dir,
            &state.runtime_dir,
            &manifests,
        );
        Ok(Self {
            listener,
            state,
            hardware_bundle,
            idle_timeout,
        })
    }

    /// Overrides the `owo-hardware` UI bundle directory (verified fail-closed immediately).
    #[must_use]
    pub fn with_hardware_bundle_dir(mut self, dir: PathBuf) -> Self {
        self.hardware_bundle = load_hardware_bundle_from_dir(&dir);
        self
    }

    /// Bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        self.listener.path()
    }

    /// Serves peer-verified `AF_UNIX` requests until `/api/bye` or `idle_timeout` elapses.
    pub fn serve(self) -> Result<(), String> {
        let mode = TransportMode::UnixSocket;
        let mut last_activity = Instant::now();

        loop {
            match self.listener.accept_verified() {
                Ok((mut stream, peer)) => {
                    // shortcut: enforces getpeereid() same-UID via owo-ipc; add SecCodeCopyGuestWithAttributes
                    // designated-requirement check on peer.audit_token once Developer ID distribution ships.
                    // Only the Mux that spawned this server may make orchestrate-tier Mux calls; any other
                    // same-UID process (an agent in a Mux PTY) would otherwise pass Mux's gate as us.
                    let peer_is_parent =
                        peer.pid == Some(std::os::unix::process::parent_id().cast_signed());
                    last_activity = Instant::now();
                    let _ = stream.set_nonblocking(false);
                    let deadline = Instant::now() + CONNECTION_TOTAL_DEADLINE;
                    let _ = stream.set_read_timeout(Some(CONNECTION_READ_SLICE));
                    let _ = stream.set_write_timeout(Some(CONNECTION_TOTAL_DEADLINE));
                    if matches!(
                        handle_http_stream(
                            &mut stream,
                            mode,
                            &self.state,
                            &self.hardware_bundle,
                            deadline,
                            peer_is_parent
                        ),
                        Ok(true)
                    ) {
                        return Ok(());
                    }
                }
                Err(IpcError::Io { source, .. }) if source.kind() == io::ErrorKind::WouldBlock => {
                    if !self.idle_timeout.is_zero() && last_activity.elapsed() >= self.idle_timeout
                    {
                        return Ok(());
                    }
                    thread::sleep(POLL_INTERVAL);
                }
                Err(IpcError::PeerUidMismatch { .. } | IpcError::PeerVerification(_)) => {
                    // Fail-closed: reject unverified peer and continue serving.
                }
                Err(err) => return Err(err.to_string()),
            }
        }
    }
}

/// Serves one already-authenticated `AF_UNIX` HTTP/1.1 request stream (`ui.sock`).
///
/// `peer_is_orchestrator` MUST be verified by the caller via `registered_mux_pid` +
/// `LOCAL_PEERTOKEN` + offline `Security.framework` + `is_pid_descendant_of()` (`OWOD.md` §4.2).
/// Returns `Ok(true)` if `/api/bye` requested shutdown.
pub fn serve_unix_http_stream(
    stream: &mut UnixStream,
    state: &UiAppState,
    hardware_bundle: &HardwareBundleLoad,
    peer_is_orchestrator: bool,
) -> Result<bool, String> {
    let _ = stream.set_nonblocking(false);
    let deadline = Instant::now() + CONNECTION_TOTAL_DEADLINE;
    let _ = stream.set_read_timeout(Some(CONNECTION_READ_SLICE));
    let _ = stream.set_write_timeout(Some(CONNECTION_TOTAL_DEADLINE));
    handle_http_stream(
        stream,
        TransportMode::UnixSocket,
        state,
        hardware_bundle,
        deadline,
        peer_is_orchestrator,
    )
}

/// Resolves `owo-mux` from explicit known local install locations (avoids untrusted `$PATH` hijack).
fn resolve_owo_mux_binary() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let h = PathBuf::from(home);
        candidates.push(h.join(".local").join("bin").join("owo-mux"));
        candidates.push(h.join(".cargo").join("bin").join("owo-mux"));
    }
    candidates.push(PathBuf::from("/opt/homebrew/bin/owo-mux"));
    candidates.into_iter().find(|p| p.is_file())
}

/// Checks if `OwO Mux` is live and attempts to open `surface` inside its terminal-space `WKWebView`.
///
/// Always redirects stdio to null so calling this from `owo mcp` never corrupts JSON-RPC streams.
#[must_use]
pub fn try_open_in_mux(surface: &str, runtime_dir: &Path) -> bool {
    try_open_in_mux_path(surface, None, runtime_dir)
}

/// Checks if `OwO Mux` is live and attempts to open `surface` (with optional validated subpath)
/// inside its terminal-space `WKWebView`.
///
/// Resolution order (closes GAP-2 & GAP-3):
/// 1. `owod.sock` `command.invoke("mux.open_ui_surface")` (zero subprocess spawn).
/// 2. Standalone fallback (only on `ENOENT`/`ECONNREFUSED`/`UNAVAILABLE`, never on security
///    denials): canonical `<runtime_dir>/mux/control.sock` first, then 1-release compat
///    `<runtime_dir>/../owo-mux/control.sock`, spawning `owo-mux ctl ui open`.
#[must_use]
pub fn try_open_in_mux_path(surface: &str, path: Option<&str>, runtime_dir: &Path) -> bool {
    if !is_valid_surface_name(surface) {
        return false;
    }
    if let Some(p) = path
        && validate_subpath(p).is_err()
    {
        return false;
    }

    // 1. Primary path: route through `owod.sock` without spawning `owo-mux`.
    let mut args = Map::new();
    args.insert("surface".to_owned(), Value::String(surface.to_owned()));
    if let Some(p) = path {
        args.insert("path".to_owned(), Value::String(p.to_owned()));
    }
    let owod_res = connect_owod_client(runtime_dir, "owo-ui", "origin:ui", Duration::from_secs(2))
        .and_then(|mut client| {
            let params = CommandInvokeParams {
                command: "mux.open_ui_surface".to_owned(),
                arguments: args,
                timeout_ms: Some(2_000),
                approval_token: None,
            };
            owod_call_typed::<_, CommandInvokeResult>(&mut client, "command.invoke", &params)
        });
    match owod_res {
        Ok(_) => return true,
        Err(err) if is_fallback_eligible(&err) => {
            // Fall through to standalone fallback when `owod` is absent or `mux` is offline.
        }
        Err(_) => {
            // Fail closed: never downgrade to legacy subprocess on security/policy denials.
            return false;
        }
    }

    // 2. Guarded standalone fallback: canonical `owo/mux/control.sock` before 1-release compat
    // `owo-mux/control.sock` (GAP-2).
    let candidates = [
        Some(runtime_dir.join("mux").join("control.sock")),
        runtime_dir
            .parent()
            .map(|p| p.join("owo-mux").join("control.sock")),
    ];
    let mux_live = candidates
        .iter()
        .flatten()
        .any(|sock| verify_socket_file(sock).is_ok());
    if !mux_live {
        return false;
    }

    let Some(bin) = resolve_owo_mux_binary() else {
        return false;
    };

    let mut cmd = Command::new(bin);
    cmd.arg("ctl")
        .arg("ui")
        .arg("open")
        .arg("--surface")
        .arg(surface);
    if let Some(p) = path {
        cmd.arg("--path").arg(p);
    }

    let Ok(mut child) = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => return false,
        }
    }
}

/// Executes `owo ui ...` CLI subcommand.
pub fn run_ui_command(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    args: &[String],
) -> Result<(), String> {
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "-h" | "--help" | "help" => {
                print!("{}", ui_usage());
                return Ok(());
            }
            "serve-socket" => {
                return run_serve_socket(config_dir, runtime_dir, app_search_dirs, &args[1..]);
            }
            _ => {}
        }
    }

    let manifests =
        discover_validated_manifests(app_search_dirs, require_signed_components_in(config_dir));
    let dynamic_surfaces = dynamic_surfaces_from_manifests(&manifests);

    let mut target = UiTarget::default_overview();
    let mut target_set = false;
    let mut force_browser = false;
    let mut no_open = false;
    let mut detach = false;
    let mut as_json = false;
    let mut idle_secs = DEFAULT_BROWSER_IDLE_SECS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--browser" => force_browser = true,
            "--no-open" => no_open = true,
            "--detach" => detach = true,
            "--json" => as_json = true,
            "--idle-timeout-secs" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--idle-timeout-secs requires a non-negative integer")?;
                idle_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --idle-timeout-secs '{raw}'"))?;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown ui flag '{flag}'\n\n{}", ui_usage()));
            }
            pos => {
                if target_set {
                    return Err(format!("unexpected ui argument '{pos}'\n\n{}", ui_usage()));
                }
                target = UiTarget::parse_with_surfaces(pos, &dynamic_surfaces)?;
                target_set = true;
            }
        }
        i += 1;
    }

    if let Err(err) = bootstrap_ui_config_dir(config_dir) {
        eprintln!("owo ui: config bootstrap skipped: {err}");
    }

    if !force_browser
        && !no_open
        && try_open_in_mux_path(&target.surface, target.path.as_deref(), runtime_dir)
    {
        if as_json {
            emit_launch_json("mux", None)?;
        }
        return Ok(());
    }

    if detach {
        let (port, url) = spawn_detached_loopback(config_dir, runtime_dir, &target, idle_secs)?;
        finish_browser_launch(&target.surface, port, &url, no_open, as_json)?;
        return Ok(());
    }

    let state = UiAppState::new(
        config_dir.to_path_buf(),
        runtime_dir.to_path_buf(),
        app_search_dirs.to_vec(),
    );
    let server = UiLoopbackServer::bind_ephemeral(state, Duration::from_secs(idle_secs))?;
    let url = server.url_for_target(&target.surface, target.path.as_deref());
    finish_browser_launch(&target.surface, server.port(), &url, no_open, as_json)?;
    server.serve()
}

/// Launch options for opening standalone suite UI surfaces on one loopback server.
#[derive(Debug, Clone, Copy)]
pub struct StandaloneSuiteOptions {
    pub detach: bool,
    pub no_open: bool,
    pub as_json: bool,
    pub idle_secs: u64,
}

/// Opens one or more standalone UI surfaces for a workspace suite on a single loopback server.
pub fn open_standalone_surfaces(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    suite_slug: &str,
    surfaces: &[String],
    opts: StandaloneSuiteOptions,
) -> Result<(), String> {
    let Some(first) = surfaces.first() else {
        if opts.as_json {
            let text = serde_json::to_string(&json!({
                "opened_in": "none",
                "suite": suite_slug,
                "urls": [],
            }))
            .map_err(|e| e.to_string())?;
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{text}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        } else {
            println!(
                "Suite '{suite_slug}' has no standalone UI surfaces to open (OwO Mux is not running)."
            );
        }
        return Ok(());
    };

    if let Err(err) = bootstrap_ui_config_dir(config_dir) {
        eprintln!("owo open: config bootstrap skipped: {err}");
    }

    if opts.detach {
        let first_target = UiTarget {
            surface: first.clone(),
            path: None,
        };
        let (port, first_url) =
            spawn_detached_loopback(config_dir, runtime_dir, &first_target, opts.idle_secs)?;
        let token = first_url
            .split_once("#t=")
            .map(|(_, tok)| tok)
            .filter(|tok| !tok.is_empty())
            .ok_or_else(|| "detached ui server readiness url missing session token".to_string())?;
        let urls: Vec<String> = surfaces
            .iter()
            .map(|s| format!("http://127.0.0.1:{port}/{s}#t={token}"))
            .collect();
        finish_suite_browser_launch(suite_slug, port, &urls, opts.no_open, opts.as_json)?;
        return Ok(());
    }

    let state = UiAppState::new(
        config_dir.to_path_buf(),
        runtime_dir.to_path_buf(),
        app_search_dirs.to_vec(),
    );
    let server = UiLoopbackServer::bind_ephemeral(state, Duration::from_secs(opts.idle_secs))?;
    let urls: Vec<String> = surfaces.iter().map(|s| server.url_for_surface(s)).collect();
    finish_suite_browser_launch(suite_slug, server.port(), &urls, opts.no_open, opts.as_json)?;
    server.serve()
}

fn finish_suite_browser_launch(
    suite_slug: &str,
    port: u16,
    urls: &[String],
    no_open: bool,
    as_json: bool,
) -> Result<(), String> {
    if !no_open {
        for url in urls {
            open_browser_url(url);
        }
    }
    if as_json {
        let opened_in = if no_open { "none" } else { "browser" };
        let payload = json!({
            "opened_in": opened_in,
            "suite": suite_slug,
            "urls": urls,
        });
        let text = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{text}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    } else {
        println!(
            "OwO UI suite '{suite_slug}' listening on 127.0.0.1:{port} ({} tab(s))",
            urls.len()
        );
        if no_open {
            for url in urls {
                println!("Open in browser: {url}");
            }
        }
    }
    Ok(())
}

fn finish_browser_launch(
    surface: &str,
    port: u16,
    url: &str,
    no_open: bool,
    as_json: bool,
) -> Result<(), String> {
    if !no_open {
        open_browser_url(url);
    }
    if as_json {
        let opened_in = if no_open { "none" } else { "browser" };
        emit_launch_json(opened_in, Some(url))?;
    } else {
        println!("OwO UI ({surface}) listening on 127.0.0.1:{port}");
        if no_open {
            println!("Open in browser: {url}");
        }
    }
    Ok(())
}

fn emit_launch_json(opened_in: &str, url: Option<&str>) -> Result<(), String> {
    let payload = match url {
        Some(u) => json!({ "opened_in": opened_in, "url": u }),
        None => json!({ "opened_in": opened_in }),
    };
    let text = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{text}").map_err(|e| e.to_string())?;
    stdout.flush().map_err(|e| e.to_string())
}

fn open_browser_url(url: &str) {
    let _ = Command::new("/usr/bin/open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn spawn_detached_loopback(
    config_dir: &Path,
    runtime_dir: &Path,
    target: &UiTarget,
    idle_secs: u64,
) -> Result<(u16, String), String> {
    let exe = std::env::current_exe().map_err(|e| format!("failed to locate owo binary: {e}"))?;
    let mut child = Command::new(exe)
        .arg("ui")
        .arg(target.to_arg())
        .arg("--browser")
        .arg("--no-open")
        .arg("--json")
        .arg("--idle-timeout-secs")
        .arg(idle_secs.to_string())
        .env("OWO_CONFIG_DIR", config_dir)
        .env("OWO_RUNTIME_DIR", runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("failed to spawn detached ui server: {e}"))?;

    let ready = read_detached_ready(&mut child);
    if ready.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    ready
}

fn read_detached_ready(child: &mut std::process::Child) -> Result<(u16, String), String> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "detached ui server missing readiness pipe".to_string())?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let res = reader.read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });

    let line = match rx.recv_timeout(DETACHED_READY_TIMEOUT) {
        Ok(Ok(line)) => line,
        Ok(Err(err)) => {
            return Err(format!(
                "failed reading detached ui server readiness: {err}"
            ));
        }
        Err(_) => return Err("timed out waiting for detached ui server to start".to_string()),
    };
    parse_detached_ready_json(&line)
        .ok_or_else(|| "detached ui server exited before becoming ready".to_string())
}

fn parse_detached_ready_json(line: &str) -> Option<(u16, String)> {
    let payload: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    let url = payload.get("url")?.as_str()?;
    let rest = url.strip_prefix("http://127.0.0.1:")?;
    let (port_str, _) = rest.split_once('/')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((port, url.to_string()))
}

fn run_serve_socket(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    args: &[String],
) -> Result<(), String> {
    let mut socket_path = runtime_dir.join("ui.sock");
    let mut idle_secs = DEFAULT_UNIX_IDLE_SECS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                let raw = args.get(i).ok_or("--socket requires a path")?;
                socket_path = PathBuf::from(raw);
            }
            "--idle-timeout-secs" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--idle-timeout-secs requires a non-negative integer")?;
                idle_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --idle-timeout-secs '{raw}'"))?;
            }
            other => {
                return Err(format!(
                    "unknown serve-socket flag '{other}'\n\n{}",
                    ui_usage()
                ));
            }
        }
        i += 1;
    }

    if let Err(err) = bootstrap_ui_config_dir(config_dir) {
        eprintln!("owo ui serve-socket: config bootstrap skipped: {err}");
    }

    let state = UiAppState::new(
        config_dir.to_path_buf(),
        runtime_dir.to_path_buf(),
        app_search_dirs.to_vec(),
    );
    let server = UiUnixServer::bind(&socket_path, state, Duration::from_secs(idle_secs))?;
    println!(
        "OwO UI AF_UNIX server listening at {} (0600, getpeereid verified)",
        server.socket_path().display()
    );
    server.serve()
}

fn ui_usage() -> &'static str {
    "Usage:\n  owo ui [<surface>[/<path>]] [--detach] [--json] [--browser] [--no-open] [--idle-timeout-secs <n>]\n  owo ui serve-socket [--socket <path>] [--idle-timeout-secs <n>]\n"
}

fn handle_http_stream<S: Read + Write>(
    stream: &mut S,
    mode: TransportMode<'_>,
    state: &UiAppState,
    hardware_bundle: &HardwareBundleLoad,
    deadline: Instant,
    peer_is_parent: bool,
) -> Result<bool, String> {
    let (header_bytes, leftover) = match read_header_block(stream, deadline) {
        Ok(pair) => pair,
        Err(denial) => {
            let _ = write_denial(stream, denial);
            return Ok(false);
        }
    };

    let Ok(header_str) = std::str::from_utf8(&header_bytes) else {
        let _ = write_denial(stream, Denial::BadRequest);
        return Ok(false);
    };

    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        let _ = write_denial(stream, Denial::BadRequest);
        return Ok(false);
    };
    if req_line.contains(['\r', '\n']) {
        let _ = write_denial(stream, Denial::BadRequest);
        return Ok(false);
    }

    let mut parts = req_line.split(' ');
    let (Some(method_str), Some(target), Some(proto)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = write_denial(stream, Denial::BadRequest);
        return Ok(false);
    };
    if parts.next().is_some() || target.is_empty() || (proto != "HTTP/1.1" && proto != "HTTP/1.0") {
        let _ = write_denial(stream, Denial::BadRequest);
        return Ok(false);
    }

    let method = match method_str {
        "GET" => Method::Get,
        "POST" => Method::Post,
        _ => Method::Other,
    };

    let mut host_header: Option<&str> = None;
    let mut origin_header: Option<&str> = None;
    let mut token_header: Option<&str> = None;
    let mut embedded_header: Option<&str> = None;
    let mut content_length_header: Option<&str> = None;
    let mut has_transfer_encoding = false;

    for line in lines {
        if line.is_empty() || line.contains(['\r', '\n']) {
            let _ = write_denial(stream, Denial::BadRequest);
            return Ok(false);
        }
        let Some((name, value)) = line.split_once(':') else {
            let _ = write_denial(stream, Denial::BadRequest);
            return Ok(false);
        };
        if !is_valid_header_name(name) {
            let _ = write_denial(stream, Denial::BadRequest);
            return Ok(false);
        }
        let trimmed = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                let _ = write_denial(stream, Denial::BadRequest);
                return Ok(false);
            }
            host_header = Some(trimmed);
        } else if name.eq_ignore_ascii_case("origin") {
            if origin_header.is_some() {
                let _ = write_denial(stream, Denial::BadRequest);
                return Ok(false);
            }
            origin_header = Some(trimmed);
        } else if name.eq_ignore_ascii_case("x-owo-token") {
            if token_header.is_some() {
                let _ = write_denial(stream, Denial::BadRequest);
                return Ok(false);
            }
            token_header = Some(trimmed);
        } else if name.eq_ignore_ascii_case("x-owo-embedded") {
            if embedded_header.is_some() {
                let _ = write_denial(stream, Denial::BadRequest);
                return Ok(false);
            }
            embedded_header = Some(trimmed);
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length_header.is_some() {
                let _ = write_denial(stream, Denial::BadRequest);
                return Ok(false);
            }
            content_length_header = Some(trimmed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
    }

    let req = Request {
        method,
        target,
        host_header,
        origin_header,
        token_header,
        content_length_header,
        has_transfer_encoding,
    };

    // First validate Host/Origin/Token and built-in routes with zero filesystem I/O.
    // Only scan drop-in component manifests when a non-embedded GET path needs dynamic surface lookup.
    let mut discovered_manifests = None;
    let routed = match route(&req, mode) {
        Ok(Route::Static(rel)) if embedded_asset(&rel).is_some() => Route::Static(rel),
        Ok(Route::Static(_)) if method == Method::Get => {
            let manifests = state.discover_manifests();
            let dyn_surfaces = dynamic_surfaces_from_manifests(&manifests);
            discovered_manifests = Some(manifests);
            match route_with_surfaces(&req, mode, &dyn_surfaces) {
                Ok(r) => r,
                Err(denial) => {
                    let _ = write_denial(stream, denial);
                    return Ok(false);
                }
            }
        }
        Ok(r) => r,
        Err(denial) => {
            let _ = write_denial(stream, denial);
            return Ok(false);
        }
    };

    match routed {
        Route::Index { surface } => {
            let embedded = is_embedded_request(mode, target, embedded_header);
            let theme = match mode {
                TransportMode::UnixSocket => state.current_theme_preset(),
                TransportMode::Loopback { .. } => "owo_brass",
            };
            let html = match surface.as_str() {
                "hardware" => {
                    let dynamic_hw;
                    let effective_hw = match hardware_bundle {
                        HardwareBundleLoad::Loaded(_) => hardware_bundle,
                        existing => {
                            let manifests =
                                discovered_manifests.unwrap_or_else(|| state.discover_manifests());
                            dynamic_hw = resolve_hardware_bundle_with_manifests(
                                &state.config_dir,
                                &state.runtime_dir,
                                &manifests,
                            );
                            match (&dynamic_hw, existing) {
                                (HardwareBundleLoad::Loaded(_), _) => &dynamic_hw,
                                (_, HardwareBundleLoad::Missing) => &dynamic_hw,
                                _ => existing,
                            }
                        }
                    };
                    match effective_hw {
                        HardwareBundleLoad::Loaded(bundle) => {
                            apply_embedded_attr(bundle.render_index_html(theme), embedded)
                        }
                        HardwareBundleLoad::Invalid(_) => apply_embedded_attr(
                            render_hardware_fallback_html(theme, "invalid"),
                            embedded,
                        ),
                        HardwareBundleLoad::Missing => apply_embedded_attr(
                            render_hardware_fallback_html(theme, "missing"),
                            embedded,
                        ),
                    }
                }
                other if CORE_SURFACES.contains(&other) => {
                    render_index_html_with_options(other, surface_label(other), theme, embedded)
                }
                other => {
                    let manifests =
                        discovered_manifests.unwrap_or_else(|| state.discover_manifests());
                    match resolve_surface_bundle_with_manifests(
                        other,
                        &state.config_dir,
                        &state.runtime_dir,
                        &manifests,
                    ) {
                        HardwareBundleLoad::Loaded(bundle) => {
                            apply_embedded_attr(bundle.render_index_html(theme), embedded)
                        }
                        HardwareBundleLoad::Invalid(reason) => {
                            let body = match mode {
                                TransportMode::UnixSocket => json!({
                                    "error": "surface_bundle_invalid",
                                    "surface": other,
                                    "detail": reason,
                                }),
                                // Pre-auth loopback never discloses local filesystem paths or validation details.
                                TransportMode::Loopback { .. } => json!({
                                    "error": "surface_bundle_invalid",
                                    "surface": other,
                                }),
                            };
                            let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                            write_http_response(
                                stream,
                                503,
                                "Service Unavailable",
                                "application/json; charset=utf-8",
                                &bytes,
                            )?;
                            return Ok(false);
                        }
                        HardwareBundleLoad::Missing => {
                            let title = match mode {
                                TransportMode::UnixSocket => {
                                    surface_title_from_manifests(other, &manifests)
                                }
                                // Pre-auth loopback HTML never leaks local manifest metadata; client updates title after auth.
                                TransportMode::Loopback { .. } => surface_label(other).to_string(),
                            };
                            render_index_html_with_options(other, &title, theme, embedded)
                        }
                    }
                }
            };
            write_http_response(
                stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            )?;
            Ok(false)
        }
        Route::Static(rel) => {
            if rel == "theme-overrides.css" {
                let lkg = owo_config::LkgConfigStore::new(&state.config_dir, None);
                let css = lkg
                    .current()
                    .map(|eff| render_color_overrides_css(&eff.theme.color_overrides))
                    .unwrap_or_default();
                write_http_response(stream, 200, "OK", "text/css; charset=utf-8", css.as_bytes())?;
                return Ok(false);
            }
            if let Some(asset) = embedded_asset(&rel) {
                write_http_response(stream, 200, "OK", asset.content_type, asset.bytes)?;
                return Ok(false);
            }
            if let Some(sub) = rel.strip_prefix("hardware/") {
                let dynamic_hw;
                let effective_hw = match hardware_bundle {
                    HardwareBundleLoad::Loaded(_) => hardware_bundle,
                    _ => {
                        let manifests =
                            discovered_manifests.unwrap_or_else(|| state.discover_manifests());
                        dynamic_hw = resolve_hardware_bundle_with_manifests(
                            &state.config_dir,
                            &state.runtime_dir,
                            &manifests,
                        );
                        &dynamic_hw
                    }
                };
                if let HardwareBundleLoad::Loaded(bundle) = effective_hw {
                    if let Some(asset) = bundle.asset(sub) {
                        write_http_response(stream, 200, "OK", asset.content_type, asset.bytes)?;
                        return Ok(false);
                    }
                    if let Some(asset) = embedded_asset(sub) {
                        write_http_response(stream, 200, "OK", asset.content_type, asset.bytes)?;
                        return Ok(false);
                    }
                }
                write_denial(stream, Denial::NotFound)?;
                return Ok(false);
            }
            if let HardwareBundleLoad::Loaded(bundle) = hardware_bundle
                && let Some(asset) = bundle.asset(&rel)
            {
                write_http_response(stream, 200, "OK", asset.content_type, asset.bytes)?;
                return Ok(false);
            }
            if let Some((surface, sub)) = rel.split_once('/')
                && !CORE_SURFACES.contains(&surface)
            {
                let manifests = discovered_manifests.unwrap_or_else(|| state.discover_manifests());
                if let HardwareBundleLoad::Loaded(bundle) = resolve_surface_bundle_with_manifests(
                    surface,
                    &state.config_dir,
                    &state.runtime_dir,
                    &manifests,
                ) {
                    if let Some(asset) = bundle.asset(sub) {
                        write_http_response(stream, 200, "OK", asset.content_type, asset.bytes)?;
                        return Ok(false);
                    }
                    if let Some(asset) = embedded_asset(sub) {
                        write_http_response(stream, 200, "OK", asset.content_type, asset.bytes)?;
                        return Ok(false);
                    }
                }
            }
            write_denial(stream, Denial::NotFound)?;
            Ok(false)
        }
        Route::Api {
            endpoint,
            body_length,
        } => {
            let body = match read_exact_body(stream, leftover, body_length, deadline) {
                Ok(b) => b,
                Err(_) => {
                    let _ = write_denial(stream, Denial::BadRequest);
                    return Ok(false);
                }
            };
            let reply = match endpoint {
                ApiEndpoint::MuxTool(tool)
                    if !peer_is_parent && mux_call_is_orchestrate(tool, &body) =>
                {
                    ApiReply::forbidden(format!(
                        "{tool}: only the OwO Mux that started this server may change hosts, add-ons or agent permissions"
                    ))
                }
                ApiEndpoint::MuxWorkspacesLaunch if !peer_is_parent => ApiReply::forbidden(
                    "launch_preset: only the OwO Mux that started this server may launch workspace presets",
                ),
                _ => state.dispatch_api(endpoint, &body),
            };
            let bytes = serde_json::to_vec(&reply.body).map_err(|e| e.to_string())?;
            write_http_response(
                stream,
                reply.status,
                status_reason(reply.status),
                "application/json; charset=utf-8",
                &bytes,
            )?;
            Ok(reply.should_shutdown)
        }
    }
}

fn is_embedded_request(
    mode: TransportMode<'_>,
    target: &str,
    embedded_header: Option<&str>,
) -> bool {
    if let Some((_, query)) = target.split_once('?') {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "embedded"
            {
                if v == "1" || v.eq_ignore_ascii_case("true") {
                    return true;
                }
                if v == "0" || v.eq_ignore_ascii_case("false") {
                    return false;
                }
            }
        }
    }
    if let Some(hdr) = embedded_header {
        if hdr == "1" || hdr.eq_ignore_ascii_case("true") {
            return true;
        }
        if hdr == "0" || hdr.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    matches!(mode, TransportMode::UnixSocket)
}

fn apply_embedded_attr(html: String, embedded: bool) -> String {
    if !embedded || html.contains("data-owo-embedded=\"true\"") {
        return html;
    }
    html.replacen("<html ", "<html data-owo-embedded=\"true\" ", 1)
}

fn read_header_block<R: Read>(
    stream: &mut R,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>), Denial> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HEADER_BYTES {
                return Err(Denial::PayloadTooLarge);
            }
            let leftover = buf[pos + 4..].to_vec();
            buf.truncate(pos);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_HEADER_BYTES + 4 {
            return Err(Denial::PayloadTooLarge);
        }
        if Instant::now() >= deadline {
            return Err(Denial::BadRequest);
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Denial::BadRequest),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return Err(Denial::BadRequest),
        }
    }
}

fn read_exact_body<R: Read>(
    stream: &mut R,
    leftover: Vec<u8>,
    expected_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, io::Error> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    if leftover.len() >= expected_len {
        return Ok(leftover[..expected_len].to_vec());
    }
    let mut body = Vec::with_capacity(expected_len);
    body.extend_from_slice(&leftover);
    while body.len() < expected_len {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        }
        let need = expected_len - body.len();
        let mut chunk = [0u8; 4096];
        let cap = chunk.len().min(need);
        match stream.read(&mut chunk[..cap]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP body",
                ));
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(body)
}

fn write_denial<W: Write>(stream: &mut W, denial: Denial) -> Result<(), String> {
    let body = serde_json::to_vec(&json!({ "error": denial.code() })).map_err(|e| e.to_string())?;
    write_http_response(
        stream,
        denial.status(),
        denial.reason(),
        "application/json; charset=utf-8",
        &body,
    )
}

fn write_http_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), String> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
Content-Type: {content_type}\r\n\
Content-Length: {}\r\n\
Content-Security-Policy: {STRICT_CSP}\r\n\
X-Content-Type-Options: nosniff\r\n\
Referrer-Policy: no-referrer\r\n\
Cache-Control: no-store\r\n\
Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

const fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    }
}
