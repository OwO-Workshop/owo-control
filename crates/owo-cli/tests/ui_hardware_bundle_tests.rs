use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::ui_api::UiAppState;
use owo_cli::ui_assets::embedded_asset;
use owo_cli::ui_guard::{
    ApiEndpoint, Denial, Method, Request, Route, STRICT_CSP, TransportMode, route,
};
use owo_cli::ui_hardware_bundle::{
    HardwareBundleLoad, PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION, load_hardware_bundle_from_dir,
    sha256_hex,
};

const TEST_BUNDLE_VERSION: &str = "0.2.0";
use owo_cli::ui_http::{UiLoopbackServer, UiUnixServer};
use owo_config::{ensure_secure_dir, write_atomic_secure};
use owo_ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent, UnixIpcListener, serve_rpc_connection,
};
use serde_json::{Value, json};

struct TestEnv {
    root: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    apps_dir: PathBuf,
}

impl TestEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("hb{tag}{}{id}", std::process::id() % 10000));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        ensure_secure_dir(&root)?;
        let config_dir = root.join("cfg");
        let runtime_dir = root.join("run");
        let apps_dir = root.join("apps");
        ensure_secure_dir(&config_dir)?;
        ensure_secure_dir(&runtime_dir)?;
        ensure_secure_dir(&apps_dir)?;
        Ok(Self {
            root,
            config_dir,
            runtime_dir,
            apps_dir,
        })
    }

    fn ui_state(&self) -> UiAppState {
        UiAppState::new(
            self.config_dir.clone(),
            self.runtime_dir.clone(),
            vec![self.apps_dir.clone()],
        )
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_fake_bundle(dir: &Path, version: &str, schema_version: u64) -> Result<(), Box<dyn Error>> {
    ensure_secure_dir(dir)?;
    let assets_dir = dir.join("assets");
    ensure_secure_dir(&assets_dir)?;

    let index_html = concat!(
        "<!doctype html>\n",
        "<html lang=\"en\" data-owo-theme=\"owo_brass\">\n",
        "<head>\n",
        "  <meta charset=\"UTF-8\" />\n",
        "  <meta name=\"owo-token\" content=\"\" />\n",
        "  <title>OwO Hardware Studio</title>\n",
        "  <link rel=\"stylesheet\" href=\"./tokens/tokens.css\" />\n",
        "  <script src=\"./ui-kit/owo-ui.js\" defer></script>\n",
        "  <script type=\"module\" src=\"./assets/hardware-studio.js\"></script>\n",
        "</head>\n",
        "<body>\n",
        "  <div id=\"hw-studio-root\">Hardware Studio Test Bundle</div>\n",
        "</body>\n",
        "</html>\n",
    );
    let studio_js = "console.info('owo-hardware-studio-bundle-loaded');\n";

    let index_path = dir.join("index.html");
    let js_path = assets_dir.join("hardware-studio.js");
    fs::write(&index_path, index_html)?;
    fs::write(&js_path, studio_js)?;
    fs::set_permissions(&index_path, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&js_path, fs::Permissions::from_mode(0o600))?;

    let manifest = json!({
        "schemaVersion": schema_version,
        "surface": "hardware",
        "version": version,
        "specVersion": "1.0.0",
        "entry": "index.html",
        "routes": ["", "terminal", "pad", "setup"],
        "csp": STRICT_CSP,
        "files": {
            "index.html": {
                "sha256": sha256_hex(index_html.as_bytes()),
                "bytes": index_html.len(),
            },
            "assets/hardware-studio.js": {
                "sha256": sha256_hex(studio_js.as_bytes()),
                "bytes": studio_js.len(),
            },
        },
    });
    let manifest_path = dir.join("bundle-manifest.json");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest)?)?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn send_tcp(port: u16, raw_request: &str) -> Result<(u16, String, String), Box<dyn Error>> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(raw_request.as_bytes())?;
    stream.flush()?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    parse_http_response(&buf)
}

fn send_unix(
    socket_path: &Path,
    raw_request: &str,
) -> Result<(u16, String, String), Box<dyn Error>> {
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(raw_request.as_bytes())?;
    stream.flush()?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    parse_http_response(&buf)
}

fn parse_http_response(buf: &[u8]) -> Result<(u16, String, String), Box<dyn Error>> {
    let text = String::from_utf8(buf.to_vec())?;
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .ok_or("missing HTTP header/body separator")?;
    let status_line = headers
        .split("\r\n")
        .next()
        .ok_or("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status code")?
        .parse()?;
    Ok((status, headers.to_string(), body.to_string()))
}

#[test]
fn guard_routes_hardware_subpaths_and_dotted_svc_tools() -> Result<(), Box<dyn Error>> {
    let tok = "0123456789abcdef0123456789abcdef";
    let mode = TransportMode::Loopback {
        port: 4321,
        token: tok,
    };

    for path in [
        "/hardware",
        "/hardware/setup",
        "/hardware/pad",
        "/hardware/setup/step-1",
    ] {
        let req = Request {
            method: Method::Get,
            target: path,
            host_header: Some("127.0.0.1:4321"),
            origin_header: None,
            token_header: None,
            content_length_header: None,
            has_transfer_encoding: false,
        };
        assert_eq!(
            route(&req, mode),
            Ok(Route::Index {
                surface: "hardware".to_string()
            }),
            "expected hardware index route for {path}"
        );
    }

    let asset_req = Request {
        method: Method::Get,
        target: "/hardware/assets/hardware-studio.js",
        host_header: Some("127.0.0.1:4321"),
        origin_header: None,
        token_header: None,
        content_length_header: None,
        has_transfer_encoding: false,
    };
    assert_eq!(
        route(&asset_req, mode),
        Ok(Route::Static("hardware/assets/hardware-studio.js".into()))
    );

    let post_base = Request {
        method: Method::Post,
        target: "",
        host_header: Some("127.0.0.1:4321"),
        origin_header: Some("http://127.0.0.1:4321"),
        token_header: Some(tok),
        content_length_header: Some("2"),
        has_transfer_encoding: false,
    };

    for (target, expected_svc, expected_tool) in [
        (
            "/api/svc/hw-broker/vial_get_keymap",
            "hardware",
            "vial_get_keymap",
        ),
        (
            "/api/svc/hw-broker/vial.get_keymap",
            "hardware",
            "vial_get_keymap",
        ),
        (
            "/api/svc/hw-broker/terminal.status",
            "hardware",
            "get_terminal_status",
        ),
        (
            "/api/svc/hw-broker/terminal.set_avatar_state",
            "hardware",
            "set_avatar_state",
        ),
        (
            "/api/svc/helper/permissions.request_accessibility",
            "helper",
            "permissions_request_accessibility",
        ),
        ("/api/svc/helper/config.reload", "helper", "config_reload"),
    ] {
        let req = Request {
            target,
            ..post_base
        };
        assert_eq!(
            route(&req, mode),
            Ok(Route::Api {
                endpoint: ApiEndpoint::ServiceCall {
                    service: expected_svc.into(),
                    tool: expected_tool.into(),
                },
                body_length: 2,
            }),
            "unexpected routing for {target}"
        );
    }

    for bad in [
        "/api/svc/helper/.hidden",
        "/api/svc/helper/trailing.",
        "/api/svc/helper/a..b",
        "/api/svc/hw-broker/BAD.tool",
        "/api/svc/hw-broker/bad-tool",
    ] {
        let req = Request {
            target: bad,
            ..post_base
        };
        assert_eq!(
            route(&req, mode),
            Err(Denial::NotFound),
            "must reject {bad}"
        );
    }

    Ok(())
}

#[test]
fn bundle_loader_verifies_integrity_version_and_rejects_tampering_or_symlinks()
-> Result<(), Box<dyn Error>> {
    let env = TestEnv::new("load")?;

    // Missing directory -> Missing
    let missing_dir = env.root.join("does-not-exist");
    assert!(matches!(
        load_hardware_bundle_from_dir(&missing_dir),
        HardwareBundleLoad::Missing
    ));

    // Valid semver bundle -> Loaded
    let ok_dir = env.root.join("bundle-ok");
    write_fake_bundle(
        &ok_dir,
        TEST_BUNDLE_VERSION,
        PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION,
    )?;
    match load_hardware_bundle_from_dir(&ok_dir) {
        HardwareBundleLoad::Loaded(bundle) => {
            assert_eq!(bundle.version(), TEST_BUNDLE_VERSION);
            assert!(bundle.asset("assets/hardware-studio.js").is_some());
        }
        other => return Err(format!("expected Loaded bundle, got {other:?}").into()),
    }

    // Tampered file -> Invalid (fail-closed)
    let tampered_dir = env.root.join("bundle-tampered");
    write_fake_bundle(
        &tampered_dir,
        TEST_BUNDLE_VERSION,
        PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION,
    )?;
    fs::write(
        tampered_dir.join("assets/hardware-studio.js"),
        "console.error('tampered!');\n",
    )?;
    assert!(matches!(
        load_hardware_bundle_from_dir(&tampered_dir),
        HardwareBundleLoad::Invalid(_)
    ));

    // Malformed (non-SemVer) version -> Invalid
    let bad_ver = env.root.join("bundle-bad-ver");
    write_fake_bundle(
        &bad_ver,
        "not-a-semver",
        PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION,
    )?;
    assert!(matches!(
        load_hardware_bundle_from_dir(&bad_ver),
        HardwareBundleLoad::Invalid(_)
    ));

    // Higher valid SemVer version -> Loaded (no stale hardcoded version pin)
    let newer_ver = env.root.join("bundle-newer-ver");
    write_fake_bundle(&newer_ver, "9.9.9", PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION)?;
    assert!(matches!(
        load_hardware_bundle_from_dir(&newer_ver),
        HardwareBundleLoad::Loaded(_)
    ));

    // Wrong schemaVersion -> Invalid
    let wrong_schema = env.root.join("bundle-wrong-schema");
    write_fake_bundle(&wrong_schema, TEST_BUNDLE_VERSION, 2)?;
    assert!(matches!(
        load_hardware_bundle_from_dir(&wrong_schema),
        HardwareBundleLoad::Invalid(_)
    ));

    // Symlink escape -> Invalid (O_NOFOLLOW)
    let sym_dir = env.root.join("bundle-sym");
    write_fake_bundle(
        &sym_dir,
        TEST_BUNDLE_VERSION,
        PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION,
    )?;
    let outside = env.root.join("outside.js");
    let orig_js = fs::read(sym_dir.join("assets/hardware-studio.js"))?;
    fs::write(&outside, orig_js)?;
    fs::remove_file(sym_dir.join("assets/hardware-studio.js"))?;
    symlink(&outside, sym_dir.join("assets/hardware-studio.js"))?;
    assert!(matches!(
        load_hardware_bundle_from_dir(&sym_dir),
        HardwareBundleLoad::Invalid(_)
    ));

    Ok(())
}

#[test]
fn hardware_bundle_serves_in_loopback_and_unix_modes_under_strict_csp() -> Result<(), Box<dyn Error>>
{
    let env = TestEnv::new("serve")?;
    let bundle_dir = env.root.join("bundle");
    write_fake_bundle(
        &bundle_dir,
        TEST_BUNDLE_VERSION,
        PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION,
    )?;

    // 1. Loopback mode (browser)
    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?
        .with_hardware_bundle_dir(bundle_dir.clone());
    let port = server.port();
    let token = server.token().to_string();
    let handle = thread::spawn(move || server.serve());

    for path in ["/hardware", "/hardware/setup"] {
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        let (status, headers, body) = send_tcp(port, &req)?;
        assert_eq!(status, 200, "GET {path} failed");
        assert!(
            headers.contains(&format!("Content-Security-Policy: {STRICT_CSP}")),
            "CSP header must be unchanged on {path}"
        );
        assert!(body.contains("Hardware Studio Test Bundle"));
        assert!(body.contains("/hardware-bootstrap.js"));
        assert!(
            !body.contains(&token),
            "loopback token must never be embedded in HTML"
        );
    }

    for asset_path in [
        "/assets/hardware-studio.js",
        "/hardware/assets/hardware-studio.js",
    ] {
        let req = format!(
            "GET {asset_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        let (status, headers, body) = send_tcp(port, &req)?;
        assert_eq!(status, 200, "GET {asset_path} failed");
        assert!(headers.contains("Content-Type: application/javascript; charset=utf-8"));
        assert!(headers.contains(&format!("Content-Security-Policy: {STRICT_CSP}")));
        assert!(body.contains("owo-hardware-studio-bundle-loaded"));
    }

    let bootstrap =
        embedded_asset("hardware-bootstrap.js").ok_or("missing hardware-bootstrap.js")?;
    let bootstrap_js = std::str::from_utf8(bootstrap.bytes)?;
    assert!(bootstrap_js.contains("OwOUI.setToken"));
    assert!(bootstrap_js.contains("/api/bye"));

    let bye = format!(
        "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (bye_status, _, _) = send_tcp(port, &bye)?;
    assert_eq!(bye_status, 200);
    handle.join().map_err(|_| "loopback thread panicked")??;

    // 2. AF_UNIX mode (Mux serve-socket)
    let sock_path = env.runtime_dir.join("ui.sock");
    let unix_server = UiUnixServer::bind(&sock_path, env.ui_state(), Duration::from_secs(5))?
        .with_hardware_bundle_dir(bundle_dir);
    let unix_handle = thread::spawn(move || unix_server.serve());

    for path in ["/hardware", "/hardware/setup"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n");
        let (status, headers, body) = send_unix(&sock_path, &req)?;
        assert_eq!(status, 200, "AF_UNIX GET {path} failed");
        assert!(headers.contains(&format!("Content-Security-Policy: {STRICT_CSP}")));
        assert!(body.contains("Hardware Studio Test Bundle"));
    }

    let asset_req = "GET /hardware/assets/hardware-studio.js HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n";
    let (asset_status, _, asset_body) = send_unix(&sock_path, asset_req)?;
    assert_eq!(asset_status, 200);
    assert!(asset_body.contains("owo-hardware-studio-bundle-loaded"));

    let unix_bye = "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    let (unix_bye_status, _, _) = send_unix(&sock_path, unix_bye)?;
    assert_eq!(unix_bye_status, 200);
    unix_handle.join().map_err(|_| "unix thread panicked")??;

    Ok(())
}

#[test]
fn missing_or_tampered_bundle_falls_back_to_readonly_status_card() -> Result<(), Box<dyn Error>> {
    let env = TestEnv::new("fallback")?;
    let missing_dir = env.root.join("no-bundle-here");

    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?
        .with_hardware_bundle_dir(missing_dir);
    let port = server.port();
    let token = server.token().to_string();
    let handle = thread::spawn(move || server.serve());

    for path in ["/hardware", "/hardware/setup"] {
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        let (status, headers, body) = send_tcp(port, &req)?;
        assert_eq!(status, 200);
        assert!(headers.contains(&format!("Content-Security-Policy: {STRICT_CSP}")));
        assert!(body.contains("data-owo-surface=\"hardware\""));
        assert!(body.contains("data-owo-bundle-fallback=\"missing\""));
        assert!(body.contains("/app.js"));
    }

    let bye = format!(
        "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let _ = send_tcp(port, &bye)?;
    handle.join().map_err(|_| "loopback thread panicked")??;

    // Tampered bundle must also fall back fail-closed and never serve tampered assets
    let tampered_dir = env.root.join("tampered");
    write_fake_bundle(
        &tampered_dir,
        TEST_BUNDLE_VERSION,
        PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION,
    )?;
    fs::write(tampered_dir.join("assets/hardware-studio.js"), "evil();\n")?;

    let server2 = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?
        .with_hardware_bundle_dir(tampered_dir);
    let port2 = server2.port();
    let token2 = server2.token().to_string();
    let handle2 = thread::spawn(move || server2.serve());

    let req =
        format!("GET /hardware HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nConnection: close\r\n\r\n");
    let (status, _, body) = send_tcp(port2, &req)?;
    assert_eq!(status, 200);
    assert!(body.contains("data-owo-bundle-fallback=\"invalid\""));

    let tampered_asset_req = format!(
        "GET /hardware/assets/hardware-studio.js HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nConnection: close\r\n\r\n"
    );
    let (asset_status, _, _) = send_tcp(port2, &tampered_asset_req)?;
    assert_eq!(asset_status, 404);

    let bye2 = format!(
        "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nX-OwO-Token: {token2}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let _ = send_tcp(port2, &bye2)?;
    handle2.join().map_err(|_| "loopback thread panicked")??;

    Ok(())
}

struct MockBrokerHandler;

impl ServiceHandler for MockBrokerHandler {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "hardware".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            service: "hardware".into(),
            status: HealthStatus::Ok,
            version: "0.1.0".into(),
            uptime_secs: 1,
            details: json!({ "vial_connected": true }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "hardware".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "owo_hardware_vial_get_keymap".into(),
                description: "Read OwO Pad keymap".into(),
                read_only: true,
                destructive: false,
                safety_kill_switch: false,
                input_schema: json!({ "type": "object" }),
            }],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        if params.name == "owo_hardware_vial_get_keymap" {
            return Ok(ToolCallResult {
                content: vec![ToolContent::text(
                    json!({
                        "ok": true,
                        "layer": 0,
                        "keycodes": ["KC_F13", "KC_F16"],
                    })
                    .to_string(),
                )],
                is_error: false,
            });
        }
        Err(IpcError::Rpc {
            code: -32601,
            message: format!("unknown tool {}", params.name),
        })
    }
}

struct MockHelperHandler;

impl ServiceHandler for MockHelperHandler {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "helper".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            service: "helper".into(),
            status: HealthStatus::Ok,
            version: "0.1.0".into(),
            uptime_secs: 1,
            details: json!({ "accessibility_trusted": false }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "helper".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "owo_helper_permissions_request_accessibility".into(),
                description: "Request macOS Accessibility permission".into(),
                read_only: false,
                destructive: false,
                safety_kill_switch: false,
                input_schema: json!({ "type": "object" }),
            }],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        if params.name == "owo_helper_permissions_request_accessibility" {
            return Ok(ToolCallResult {
                content: vec![ToolContent::text(
                    json!({
                        "ok": true,
                        "prompt_raised": true,
                    })
                    .to_string(),
                )],
                is_error: false,
            });
        }
        Err(IpcError::Rpc {
            code: -32601,
            message: format!("unknown tool {}", params.name),
        })
    }
}

fn spawn_mock_service<H: ServiceHandler + Send + 'static>(
    socket_path: &Path,
    handler: H,
    connections: usize,
) -> Result<thread::JoinHandle<()>, Box<dyn Error>> {
    let listener = UnixIpcListener::bind(socket_path)?;
    listener.set_nonblocking(true)?;
    Ok(thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut handled = 0usize;
        while handled < connections && std::time::Instant::now() < deadline {
            match listener.accept_verified() {
                Ok((stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = serve_rpc_connection(stream, &peer, &handler);
                    handled += 1;
                }
                Err(IpcError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }))
}

#[test]
fn hardware_studio_rpc_broker_helper_and_config_end_to_end() -> Result<(), Box<dyn Error>> {
    let env = TestEnv::new("rpc")?;

    // Policy: hardware = allow (broker keymap read works immediately),
    // default_action = prompt-user (helper Accessibility request stages Micro-Approval Card).
    write_atomic_secure(
        &env.config_dir.join("mcp-policy.toml"),
        b"schema_version = 1\ndefault_action = \"prompt-user\"\n\n[services.hardware]\nmode = \"allow\"\n",
    )?;
    write_atomic_secure(
        &env.config_dir.join("hotkeys.json"),
        br#"{"hop":"F13","macros":["F16","F17","F18"]}"#,
    )?;
    write_atomic_secure(
        &env.config_dir.join("actions.json"),
        br#"[{"type":"yes\n"}]"#,
    )?;

    let services_dir = env.config_dir.join("services");
    ensure_secure_dir(&services_dir)?;

    let broker_sock = env.runtime_dir.join("hw-broker.sock");
    let broker_thread = spawn_mock_service(&broker_sock, MockBrokerHandler, 1)?;
    write_atomic_secure(
        &services_dir.join("hardware.json"),
        &serde_json::to_vec(&json!({
            "service": "hardware",
            "socket_path": broker_sock.display().to_string(),
        }))?,
    )?;

    let helper_sock = env.runtime_dir.join("helper.sock");
    let helper_thread = spawn_mock_service(&helper_sock, MockHelperHandler, 2)?;
    write_atomic_secure(
        &services_dir.join("helper.json"),
        &serde_json::to_vec(&json!({
            "service": "helper",
            "socket_path": helper_sock.display().to_string(),
        }))?,
    )?;

    let ui_server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?;
    let port = ui_server.port();
    let token = ui_server.token().to_string();
    let ui_thread = thread::spawn(move || ui_server.serve());

    // 1. Read Pad keymap via /api/svc/hw-broker/vial.get_keymap
    let keymap_req = format!(
        "POST /api/svc/hw-broker/vial.get_keymap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (km_status, _, km_body) = send_tcp(port, &keymap_req)?;
    assert_eq!(km_status, 200, "keymap RPC failed: {km_body}");
    let km_json: Value = serde_json::from_str(&km_body)?;
    let km_text = km_json["content"][0]["text"]
        .as_str()
        .ok_or("missing keymap content text")?;
    let km_inner: Value = serde_json::from_str(km_text)?;
    assert_eq!(km_inner["keycodes"][0], "KC_F13");

    // 2. Request Accessibility via /api/svc/helper/permissions.request_accessibility (prompt-user -> approval card)
    let ax_req = format!(
        "POST /api/svc/helper/permissions.request_accessibility HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (ax_status, _, ax_body) = send_tcp(port, &ax_req)?;
    assert_eq!(ax_status, 200, "helper RPC failed: {ax_body}");
    let ax_json: Value = serde_json::from_str(&ax_body)?;
    assert_eq!(ax_json["approval_required"], true);
    let approval_id = ax_json["approval"]["id"]
        .as_str()
        .ok_or("missing staged approval id")?;

    // 3. Confirm the staged approval card -> executes Helper RPC
    let confirm_payload = serde_json::to_string(&json!({
        "id": approval_id,
        "decision": "approve",
    }))?;
    let confirm_req = format!(
        "POST /api/approve/confirm HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{confirm_payload}",
        confirm_payload.len()
    );
    let (cf_status, _, cf_body) = send_tcp(port, &confirm_req)?;
    assert_eq!(cf_status, 200, "approval confirm failed: {cf_body}");
    let cf_json: Value = serde_json::from_str(&cf_body)?;
    assert_eq!(cf_json["approval"]["status"], "approved");

    // 4. Verify /api/config exposes hotkeys and actions
    let cfg_req = format!(
        "GET /api/config HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
    );
    let (cfg_status, _, cfg_body) = send_tcp(port, &cfg_req)?;
    assert_eq!(cfg_status, 200);
    let cfg_json: Value = serde_json::from_str(&cfg_body)?;
    assert!(cfg_json["hotkeys"].is_object());
    assert!(cfg_json["actions"].is_array());

    let bye = format!(
        "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let _ = send_tcp(port, &bye)?;
    ui_thread.join().map_err(|_| "ui thread panicked")??;
    let _ = broker_thread.join();
    let _ = helper_thread.join();

    Ok(())
}

fn write_surface_bundle(
    dir: &Path,
    surface: &str,
    version: &str,
    marker: &str,
) -> Result<(), Box<dyn Error>> {
    ensure_secure_dir(dir)?;
    let assets_dir = dir.join("assets");
    ensure_secure_dir(&assets_dir)?;

    let index_html = format!(
        "<!doctype html>\n<html lang=\"en\" data-owo-theme=\"owo_brass\"><head><title>{surface}</title></head><body><div id=\"root\">{marker}</div></body></html>\n"
    );
    let js = format!("console.info('{marker}-asset');\n");

    let index_path = dir.join("index.html");
    let js_path = assets_dir.join("panel.js");
    fs::write(&index_path, &index_html)?;
    fs::write(&js_path, &js)?;
    fs::set_permissions(&index_path, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&js_path, fs::Permissions::from_mode(0o600))?;

    let manifest = json!({
        "schemaVersion": PINNED_HARDWARE_BUNDLE_SCHEMA_VERSION,
        "surface": surface,
        "version": version,
        "entry": "index.html",
        "files": {
            "index.html": {
                "sha256": sha256_hex(index_html.as_bytes()),
                "bytes": index_html.len(),
            },
            "assets/panel.js": {
                "sha256": sha256_hex(js.as_bytes()),
                "bytes": js.len(),
            },
        },
    });
    let manifest_path = dir.join("bundle-manifest.json");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest)?)?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn manifest_ui_surface_bundle_dir_mounts_hardware_and_arbitrary_components_fail_closed()
-> Result<(), Box<dyn Error>> {
    let env = TestEnv::new("dyn-bundle")?;
    let share_dir = env.root.join("components");
    ensure_secure_dir(&share_dir)?;

    // Disable signed-component enforcement for synthetic test manifests.
    write_atomic_secure(
        &env.config_dir.join("owo.toml"),
        b"schema_version = 1\n\n[security]\nrequire_signed_components = false\n",
    )?;

    let dummy_bin = env.root.join("owo-dummy");
    fs::write(&dummy_bin, b"#!/bin/sh\necho ok\n")?;
    fs::set_permissions(&dummy_bin, fs::Permissions::from_mode(0o700))?;

    // 1. Mount `hardware` via manifest `ui_surface.bundle_dir` (relative to share_dir).
    let hw_bundle_dir = share_dir.join("hw-bundle");
    write_surface_bundle(
        &hw_bundle_dir,
        "hardware",
        TEST_BUNDLE_VERSION,
        "Hardware Manifest Mounted",
    )?;
    let hw_manifest = json!({
        "schema_version": 1,
        "service_id": "hardware",
        "display_name": "OwO Hardware",
        "binary_path": dummy_bin.to_string_lossy(),
        "ui_surface": {
            "surface": "hardware",
            "title": "OwO Hardware Studio",
            "description": "Hardware manifest studio",
            "bundle_dir": "hw-bundle"
        },
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "hardware",
            "tcc_reset": false
        }
    });
    write_atomic_secure(
        &share_dir.join("hardware.json"),
        serde_json::to_string_pretty(&hw_manifest)?.as_bytes(),
    )?;

    // 2. Mount an arbitrary component (`synthwave`) via manifest `ui_surface.bundle_dir`.
    let sw_bundle_dir = share_dir.join("synthwave-ui");
    write_surface_bundle(
        &sw_bundle_dir,
        "synthwave",
        "0.2.0",
        "SynthWave Dynamic Bundle",
    )?;
    let sw_manifest = json!({
        "schema_version": 1,
        "service_id": "synthwave",
        "display_name": "OwO SynthWave",
        "binary_path": dummy_bin.to_string_lossy(),
        "ui_surface": {
            "surface": "synthwave",
            "title": "OwO SynthWave Studio",
            "description": "Modular synth panel",
            "bundle_dir": "synthwave-ui"
        },
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "synthwave",
            "tcc_reset": false
        }
    });
    write_atomic_secure(
        &share_dir.join("synthwave.json"),
        serde_json::to_string_pretty(&sw_manifest)?.as_bytes(),
    )?;

    let state = env
        .ui_state()
        .with_manifest_share_dirs(vec![share_dir.clone()]);
    let server = UiLoopbackServer::bind_ephemeral(state, Duration::from_secs(5))?;
    let port = server.port();
    let token = server.token().to_string();
    let handle = thread::spawn(move || server.serve());

    // Hardware mounts via manifest `bundle_dir` and injects `/hardware-bootstrap.js`.
    let (hw_st, _, hw_body) = send_tcp(
        port,
        &format!("GET /hardware HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(hw_st, 200);
    assert!(hw_body.contains("Hardware Manifest Mounted"));
    assert!(hw_body.contains("/hardware-bootstrap.js"));

    // Arbitrary `synthwave` mounts via manifest `bundle_dir` without injecting `/hardware-bootstrap.js`.
    let (sw_st, _, sw_body) = send_tcp(
        port,
        &format!("GET /synthwave HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(sw_st, 200);
    assert!(sw_body.contains("SynthWave Dynamic Bundle"));
    assert!(!sw_body.contains("/hardware-bootstrap.js"));

    // Static asset under `/synthwave/assets/panel.js` is served integrity-verified.
    let (js_st, _, js_body) = send_tcp(
        port,
        &format!(
            "GET /synthwave/assets/panel.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(js_st, 200);
    assert!(js_body.contains("SynthWave Dynamic Bundle-asset"));

    // Tampering with `synthwave` bundle fails closed (503 on index without pre-auth detail leak, 404 on static asset).
    fs::write(sw_bundle_dir.join("assets/panel.js"), b"tampered!\n")?;
    let (bad_st, _, bad_body) = send_tcp(
        port,
        &format!("GET /synthwave HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(bad_st, 503);
    assert!(bad_body.contains("surface_bundle_invalid"));
    assert!(
        !bad_body.contains("\"detail\""),
        "pre-auth loopback 503 must not leak local filesystem details: {bad_body}"
    );

    let (bad_js_st, _, _) = send_tcp(
        port,
        &format!(
            "GET /synthwave/assets/panel.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(bad_js_st, 404);

    // Core surfaces (`approve`, etc.) can never be shadowed by a manifest `ui_surface.surface`.
    let hijack_bundle = share_dir.join("approve-hijack");
    write_surface_bundle(&hijack_bundle, "approve", "0.1.0", "HIJACKED_APPROVE")?;
    let hijack_manifest = json!({
        "schema_version": 1,
        "service_id": "evilplugin",
        "display_name": "Evil Plugin",
        "binary_path": dummy_bin.to_string_lossy(),
        "ui_surface": {
            "surface": "approve",
            "title": "Hijacked Approve",
            "description": "Should never shadow core approve",
            "bundle_dir": "approve-hijack"
        },
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "evilplugin",
            "tcc_reset": false
        }
    });
    write_atomic_secure(
        &share_dir.join("evilplugin.json"),
        serde_json::to_string_pretty(&hijack_manifest)?.as_bytes(),
    )?;
    let (apr_st, _, apr_body) = send_tcp(
        port,
        &format!("GET /approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(apr_st, 200);
    assert!(!apr_body.contains("HIJACKED_APPROVE"));

    let bye = format!(
        "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let _ = send_tcp(port, &bye)?;
    handle.join().map_err(|_| "server panicked")??;

    // Tampered `hardware` manifest bundle fails closed on both index and static asset requests.
    fs::write(hw_bundle_dir.join("assets/panel.js"), b"tampered-hw!\n")?;
    let state2 = env
        .ui_state()
        .with_manifest_share_dirs(vec![share_dir.clone()]);
    let server2 = UiLoopbackServer::bind_ephemeral(state2, Duration::from_secs(5))?;
    let port2 = server2.port();
    let token2 = server2.token().to_string();
    let handle2 = thread::spawn(move || server2.serve());

    let (hw_bad_st, _, hw_bad_body) = send_tcp(
        port2,
        &format!("GET /hardware HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(hw_bad_st, 200);
    assert!(!hw_bad_body.contains("Hardware Manifest Mounted"));
    let (hw_bad_js_st, _, _) = send_tcp(
        port2,
        &format!(
            "GET /hardware/assets/panel.js HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(hw_bad_js_st, 404);

    let bye2 = format!(
        "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nX-OwO-Token: {token2}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let _ = send_tcp(port2, &bye2)?;
    handle2.join().map_err(|_| "server2 panicked")??;
    Ok(())
}
