use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::ui_api::{UiAppState, validate_workspace_slug};
use owo_cli::ui_approvals::{ApprovalDecision, ApprovalKind, ApprovalStatus, ApprovalStore};
use owo_cli::ui_assets::{embedded_asset, render_index_html};
use owo_cli::ui_guard::{
    ApiEndpoint, BUNDLED_PRODUCT_SURFACES, CORE_SURFACES, Denial, MAX_BODY_BYTES,
    MUX_SETTINGS_TOOLS, Method, Request, Route, STRICT_CSP, TransportMode, check_json_depth,
    is_allowed_surface, route, tokens_match, validate_loopback_addr,
};
use owo_cli::ui_http::{UiLoopbackServer, UiUnixServer};
use owo_config::{ConfigFile, ensure_secure_dir, write_atomic_secure};
use owo_ipc::{
    HealthResult, HealthStatus, IpcError, MAX_FRAME_BYTES, PeerCredentials, PingResult,
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams,
    ToolCallResult, ToolContent, UnixIpcListener, connect_verified, serve_rpc_connection,
};
use serde_json::{Value, json};

struct ShortEnv {
    root: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    apps_dir: PathBuf,
}

impl ShortEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("u{tag}{}{id}", std::process::id() % 10000));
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
        let mut state = UiAppState::new(
            self.config_dir.clone(),
            self.runtime_dir.clone(),
            vec![self.apps_dir.clone()],
        );
        // Keep existing UI tests hermetic regardless of caller's OWO_APPROVE_TOUCH_ID env.
        state.approvals = state.approvals.with_touch_id(false);
        state
    }
}

impl Drop for ShortEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct HttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Result<Value, Box<dyn Error>> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

fn parse_http_reply(raw: &[u8]) -> Result<HttpReply, Box<dyn Error>> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing CRLFCRLF in HTTP response")?;
    let head = std::str::from_utf8(&raw[..sep])?;
    let body = raw[sep + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing status code")?
        .parse()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(HttpReply {
        status,
        headers,
        body,
    })
}

fn send_tcp_request(port: u16, raw_request: &str) -> Result<HttpReply, Box<dyn Error>> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(raw_request.as_bytes())?;
    stream.flush()?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    parse_http_reply(&buf)
}

fn send_unix_request(
    sock_path: &std::path::Path,
    raw_request: &str,
) -> Result<HttpReply, Box<dyn Error>> {
    let (mut stream, _peer) = connect_verified(sock_path, Duration::from_secs(3))?;
    stream.write_all(raw_request.as_bytes())?;
    stream.flush()?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    parse_http_reply(&buf)
}

#[test]
fn guard_rejects_non_loopback_wrong_origin_dns_rebind_missing_token_and_oversized_payloads() {
    // Non-loopback bind refusal
    assert!(validate_loopback_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).is_ok());
    assert!(validate_loopback_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).is_ok());
    assert!(validate_loopback_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).is_err());
    assert!(
        validate_loopback_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)),
            0
        ))
        .is_err()
    );
    assert!(validate_loopback_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).is_err());

    // Open-world core + bundled product surfaces
    for s in CORE_SURFACES.iter().chain(BUNDLED_PRODUCT_SURFACES.iter()) {
        assert!(is_allowed_surface(s, &[]), "expected surface {s}");
    }
    assert_eq!(CORE_SURFACES.len(), 6);
    assert_eq!(BUNDLED_PRODUCT_SURFACES.len(), 7);
    for bad in [
        "", "evil", "../etc", "settings", "CONFIG", "studio", "helper", "control", "mcp",
    ] {
        assert!(!is_allowed_surface(bad, &[]), "unexpectedly accepted {bad}");
    }

    // Constant-time token matching
    let tok = "0123456789abcdef0123456789abcdef";
    assert!(tokens_match(tok, tok));
    assert!(!tokens_match("0123456789abcdef0123456789abcdee", tok));
    assert!(!tokens_match("", tok));

    let mode = TransportMode::Loopback {
        port: 4321,
        token: tok,
    };

    // Valid API GET
    let ok_req = Request {
        method: Method::Get,
        target: "/api/status",
        host_header: Some("127.0.0.1:4321"),
        origin_header: Some("http://127.0.0.1:4321"),
        token_header: Some(tok),
        content_length_header: None,
        has_transfer_encoding: false,
    };
    assert!(route(&ok_req, mode).is_ok());

    // Missing token -> 403
    let no_tok = Request {
        token_header: None,
        ..ok_req
    };
    assert_eq!(route(&no_tok, mode), Err(Denial::Forbidden));

    // Wrong token -> 403
    let bad_tok = Request {
        token_header: Some("deadbeefdeadbeefdeadbeefdeadbeef"),
        ..ok_req
    };
    assert_eq!(route(&bad_tok, mode), Err(Denial::Forbidden));

    // Wrong Origin -> 403
    let bad_origin = Request {
        origin_header: Some("http://evil.example"),
        ..ok_req
    };
    assert_eq!(route(&bad_origin, mode), Err(Denial::Forbidden));

    // DNS rebinding Host -> 403
    let rebind_host = Request {
        host_header: Some("evil.example:4321"),
        ..ok_req
    };
    assert_eq!(route(&rebind_host, mode), Err(Denial::Forbidden));

    let localhost_host = Request {
        host_header: Some("localhost:4321"),
        ..ok_req
    };
    assert_eq!(route(&localhost_host, mode), Err(Denial::Forbidden));

    // 64 KiB body cap
    let over = (MAX_BODY_BYTES + 1).to_string();
    let too_big = Request {
        method: Method::Post,
        target: "/api/config/set",
        content_length_header: Some(&over),
        ..ok_req
    };
    assert_eq!(route(&too_big, mode), Err(Denial::PayloadTooLarge));

    // Path traversal refused
    let trav = Request {
        target: "/../etc/passwd",
        ..ok_req
    };
    assert_eq!(route(&trav, mode), Err(Denial::NotFound));

    // JSON nesting depth cap (64 ok, 65 rejected)
    let depth_64 = format!("{}{}", "[".repeat(64), "]".repeat(64));
    let depth_65 = format!("{}{}", "[".repeat(65), "]".repeat(65));
    assert!(check_json_depth(depth_64.as_bytes(), 64));
    assert!(!check_json_depth(depth_65.as_bytes(), 64));
}

#[test]
fn embedded_ui_assets_contain_zero_external_urls_and_all_spec_files() -> Result<(), Box<dyn Error>>
{
    for path in [
        "tokens/tokens.css",
        "themes/themes.css",
        "themes/themes.json",
        "ui-kit/owo-ui.css",
        "ui-kit/owo-ui.js",
        "ui-kit/fonts/sub-SpaceGrotesk-700.woff2",
        "ui-kit/fonts/sub-JetBrainsMono-400.woff2",
        "app.css",
        "app.js",
    ] {
        let asset = embedded_asset(path).ok_or_else(|| format!("missing embedded asset {path}"))?;
        assert!(!asset.bytes.is_empty(), "empty embedded asset {path}");
        if !path.ends_with(".woff2") {
            let text = std::str::from_utf8(asset.bytes)?;
            // Strip CSS header comments (tokens.css has a doc-comment homepage URL) and assert zero external URLs.
            let stripped: String = text
                .lines()
                .filter(|line| {
                    let t = line.trim();
                    !(t.starts_with("/*") || t.starts_with('*'))
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !stripped.contains("http://")
                    && !stripped.contains("https://")
                    && !text.contains("url(http")
                    && !text.contains("@import"),
                "embedded asset {path} must not contain external URLs"
            );
        }
    }

    for path in [
        "icons/owo-line.svg",
        "icons/owo-mux.svg",
        "icons/owo-control.svg",
        "icons/owo-speak.svg",
        "icons/owo-terminal.svg",
        "icons/owo-pad.svg",
        "icons/owo-studio.svg",
        "icons/owo-macros.svg",
        "icons/owo-maker.svg",
        "icons/owo-print.svg",
        "icons/owo-harness.svg",
        "icons/owo-monitor.svg",
        "icons/owo-room.svg",
        "icons/owo-engine.svg",
        "icons/owo-pixel.svg",
    ] {
        let asset = embedded_asset(path).ok_or_else(|| format!("missing embedded icon {path}"))?;
        assert_eq!(asset.content_type, "image/svg+xml; charset=utf-8");
        assert!(!asset.bytes.is_empty(), "empty embedded icon {path}");
        let text = std::str::from_utf8(asset.bytes)?;
        assert!(text.contains("<svg"), "embedded icon {path} is not SVG");
        let without_w3_ns = text
            .replace("xmlns=\"http://www.w3.org/2000/svg\"", "")
            .replace("xmlns:xlink=\"http://www.w3.org/1999/xlink\"", "");
        assert!(
            !without_w3_ns.contains("http://") && !without_w3_ns.contains("https://"),
            "embedded icon {path} must not contain external network URLs"
        );
    }

    let html_cfg = render_index_html("config", "owo_brass");
    assert!(html_cfg.contains("data-owo-theme=\"owo_brass\""));
    assert!(html_cfg.contains("data-owo-surface=\"config\""));
    assert!(html_cfg.contains("/icons/owo-control.svg"));
    assert!(html_cfg.contains("class=\"owo-product-badge\""));
    assert!(!html_cfg.contains("meta name=\"owo-token\""));
    assert!(!html_cfg.contains("http://") && !html_cfg.contains("https://"));
    assert!(!html_cfg.contains("<style"));
    assert!(!html_cfg.contains("style=\""));

    let app_css = std::str::from_utf8(embedded_asset("app.css").ok_or("missing app.css")?.bytes)?;
    assert!(!app_css.contains("--owo-bg-elevated"));
    let app_js_check =
        std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;
    assert!(!app_js_check.contains(".innerHTML"));
    assert!(!app_js_check.contains(".style."));
    // PROG-100 ratchet: all surface transitions must route through navigateToSurface() so
    // URL, data-owo-surface, document.title, and top-right .owo-product-badge never desync.
    assert_eq!(
        app_js_check.matches("state.surface = ").count(),
        1,
        "expected exactly 1 state.surface assignment (inside navigateToSurface)"
    );

    let html_approve = render_index_html("approve", "nord");
    assert!(html_approve.contains("data-owo-surface=\"approve\""));
    assert!(html_approve.contains("data-owo-theme=\"nord\""));

    let html_macros = render_index_html("macros", "owo_brass");
    assert!(html_macros.contains("data-owo-surface=\"macros\""));
    assert!(html_macros.contains("OwO Macros"));

    let html_maker = render_index_html("maker", "owo_brass");
    assert!(html_maker.contains("data-owo-surface=\"maker\""));
    assert!(html_maker.contains("OwO Maker"));

    let html_hw = render_index_html("hardware", "owo_brass");
    assert!(html_hw.contains("data-owo-surface=\"hardware\""));
    assert!(html_hw.contains("OwO Hardware"));
    assert!(!html_hw.contains("Hardware Studio"));

    let app_js = std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;
    for required in [
        "id: 'overview'",
        "surface: 'macros'",
        "surface: 'maker'",
        "surface: 'print'",
        "id: 'owo-macros'",
        "id: 'owo-maker'",
        "id: 'owo-print'",
        "/api/shell/nav",
        "/icons/owo-macros.svg",
        "/icons/owo-maker.svg",
        "/icons/owo-print.svg",
        "/icons/owo-room.svg",
        "/icons/owo-terminal.svg",
    ] {
        assert!(
            app_js.contains(required),
            "app.js missing expected canonical surface/component entry: {required}"
        );
    }
    for retired in [
        "Hardware Studio",
        "OwO Studio",
        "OwO Helper",
        "/icons/owo-studio.svg",
    ] {
        assert!(
            !app_js.contains(retired),
            "app.js still contains retired naming/icon: {retired}"
        );
    }
    Ok(())
}

#[test]
fn loopback_server_enforces_auth_origin_host_csp_and_roundtrips_api_and_approvals()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("lp")?;
    let state = env.ui_state();
    let server = UiLoopbackServer::bind_ephemeral(state, Duration::from_secs(15))?;
    let port = server.port();
    let token = server.token().to_string();
    assert_eq!(token.len(), 32);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));

    let handle = thread::spawn(move || server.serve());

    // 1. Missing X-OwO-Token -> 403 + strict CSP
    let r_notok = send_tcp_request(
        port,
        &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(r_notok.status, 403);
    assert_eq!(r_notok.header("content-security-policy"), Some(STRICT_CSP));

    // 2. Wrong X-OwO-Token -> 403 + strict CSP
    let r_badtok = send_tcp_request(
        port,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: 00000000000000000000000000000000\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_badtok.status, 403);
    assert_eq!(r_badtok.header("content-security-policy"), Some(STRICT_CSP));

    // 3. Wrong Origin -> 403 + strict CSP
    let r_badorig = send_tcp_request(
        port,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_badorig.status, 403);
    assert_eq!(
        r_badorig.header("content-security-policy"),
        Some(STRICT_CSP)
    );

    // 4. DNS rebinding Host -> 403 + strict CSP
    let r_rebind = send_tcp_request(
        port,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: rebind.evil:{port}\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_rebind.status, 403);
    assert_eq!(r_rebind.header("content-security-policy"), Some(STRICT_CSP));

    // 5. Fragment-handoff index page loads cleanly with CSP and zero leaked token
    let r_idx = send_tcp_request(
        port,
        &format!("GET /config HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(r_idx.status, 200);
    assert_eq!(r_idx.header("content-security-policy"), Some(STRICT_CSP));
    let html = std::str::from_utf8(&r_idx.body)?;
    assert!(html.contains("/ui-kit/owo-ui.css"));
    assert!(html.contains("/themes/themes.css"));
    assert!(!html.contains(&token));

    // 6. Authenticated GET /api/theme & POST /api/config/set (theme.preset = "nord")
    let r_theme = send_tcp_request(
        port,
        &format!(
            "GET /api/theme HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_theme.status, 200);
    assert_eq!(r_theme.header("content-security-policy"), Some(STRICT_CSP));
    let theme_json = r_theme.json()?;
    assert_eq!(theme_json["active_preset"], json!("owo_brass"));

    let set_body = serde_json::to_string(&json!({
        "file": "owo",
        "key": "theme.preset",
        "value": "nord"
    }))?;
    let r_set = send_tcp_request(
        port,
        &format!(
            "POST /api/config/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{set_body}",
            set_body.len()
        ),
    )?;
    assert_eq!(r_set.status, 200);
    let r_theme2 = send_tcp_request(
        port,
        &format!(
            "GET /api/theme HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_theme2.json()?["active_preset"], json!("nord"));

    // 7. Direct /api/config/set allows mcp-policy when unlocked (immutable_via_mcp = false),
    // and refuses with 403 when immutable_via_mcp = true.
    let pol_edit = serde_json::to_string(&json!({
        "file": "mcp-policy",
        "key": "services.control.mode",
        "value": "allow"
    }))?;
    let r_pol_ok = send_tcp_request(
        port,
        &format!(
            "POST /api/config/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pol_edit}",
            pol_edit.len()
        ),
    )?;
    assert_eq!(r_pol_ok.status, 200);

    // Lock policy via immutable_via_mcp = true -> direct /api/config/set must now refuse (403).
    owo_config::write_atomic_secure(
        &env.config_dir.join("mcp-policy.toml"),
        b"schema_version = 1\ndefault_action = \"allow\"\nimmutable_via_mcp = true\n",
    )?;
    let r_pol_refuse = send_tcp_request(
        port,
        &format!(
            "POST /api/config/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pol_edit}",
            pol_edit.len()
        ),
    )?;
    assert_eq!(r_pol_refuse.status, 403);

    // 8. Stage & confirm Concept C Micro-Approval Card for mcp-policy update
    let stage_body = serde_json::to_string(&json!({
        "kind": "update_mcp_policy",
        "service": "control",
        "mode": "prompt-user"
    }))?;
    let r_stage = send_tcp_request(
        port,
        &format!(
            "POST /api/approve/stage HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{stage_body}",
            stage_body.len()
        ),
    )?;
    assert_eq!(r_stage.status, 200);
    let staged = r_stage.json()?;
    let approval_id = staged["approval"]["id"]
        .as_str()
        .ok_or("missing approval id")?
        .to_string();

    let confirm_body = serde_json::to_string(&json!({
        "id": approval_id,
        "decision": "approve"
    }))?;
    let r_confirm = send_tcp_request(
        port,
        &format!(
            "POST /api/approve/confirm HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{confirm_body}",
            confirm_body.len()
        ),
    )?;
    assert_eq!(r_confirm.status, 200);
    assert_eq!(r_confirm.json()?["approval"]["status"], json!("approved"));

    // Verify mcp-policy.toml was atomically written at 0600!
    let pol_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    assert!(pol_path.is_file());
    let mode = fs::symlink_metadata(&pol_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // 9. Clean close via POST /api/bye shuts down the ephemeral server
    let r_bye = send_tcp_request(
        port,
        &format!(
            "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(r_bye.status, 200);

    let join_res = handle.join().map_err(|_| "loopback server panicked")?;
    join_res.map_err(|e| format!("loopback server error: {e}"))?;
    Ok(())
}

#[test]
fn unix_socket_server_serves_0600_getpeereid_with_zero_tcp_ports() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("ux")?;
    write_atomic_secure(
        &ConfigFile::owo().path_in(&env.config_dir),
        b"schema_version = 1\n[theme]\npreset = \"tokyo_night\"\n",
    )?;
    let sock_path = env.runtime_dir.join("ui.sock");
    let server = UiUnixServer::bind(&sock_path, env.ui_state(), Duration::from_secs(10))?;

    let sock_mode = fs::symlink_metadata(&sock_path)?.permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);

    let sock_for_client = sock_path.clone();
    let handle = thread::spawn(move || server.serve());

    // Static HTML + font + API over 0600 AF_UNIX without needing TCP X-OwO-Token
    let r_html = send_unix_request(
        &sock_for_client,
        "GET /hardware HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(r_html.status, 200);
    assert_eq!(r_html.header("content-security-policy"), Some(STRICT_CSP));
    let html = std::str::from_utf8(&r_html.body)?;
    assert!(html.contains("data-owo-theme=\"tokyo_night\""));
    assert!(html.contains("data-owo-surface=\"hardware\""));

    let r_font = send_unix_request(
        &sock_for_client,
        "GET /ui-kit/fonts/sub-SpaceGrotesk-700.woff2 HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(r_font.status, 200);
    assert_eq!(r_font.header("content-type"), Some("font/woff2"));
    assert!(r_font.body.len() > 1000);

    let r_icon = send_unix_request(
        &sock_for_client,
        "GET /icons/owo-control.svg HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(r_icon.status, 200);
    assert_eq!(
        r_icon.header("content-type"),
        Some("image/svg+xml; charset=utf-8")
    );
    assert_eq!(r_icon.header("content-security-policy"), Some(STRICT_CSP));
    assert!(std::str::from_utf8(&r_icon.body)?.contains("<svg"));

    let r_doctor = send_unix_request(
        &sock_for_client,
        "GET /api/mcp/doctor HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(r_doctor.status, 200);
    assert!(r_doctor.json()?["config_dir"].is_string());

    let r_bye = send_unix_request(
        &sock_for_client,
        "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    assert_eq!(r_bye.status, 200);

    let join_res = handle.join().map_err(|_| "unix server panicked")?;
    join_res.map_err(|e| format!("unix server error: {e}"))?;
    Ok(())
}

#[test]
fn approval_store_persists_0600_and_deny_fails_closed() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("ap")?;
    let store = ApprovalStore::new(env.runtime_dir.join("approvals"));
    let card = store.stage(ApprovalKind::InstallComponent {
        component: "owo-speak".into(),
        from_file: None,
        url: None,
        sha256: None,
        sha256sums: None,
        verify_codesign: false,
        slsa_bundle: None,
    })?;
    assert_eq!(card.status, ApprovalStatus::Pending);
    assert!(card.id.starts_with("apr_"));

    let file = env
        .runtime_dir
        .join("approvals")
        .join(format!("{}.json", card.id));
    let mode = fs::symlink_metadata(&file)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let denied = store.resolve(&card.id, ApprovalDecision::Deny, &env.config_dir)?;
    assert_eq!(denied.status, ApprovalStatus::Denied);

    // Re-confirming a resolved card fails closed
    assert!(
        store
            .resolve(&card.id, ApprovalDecision::Approve, &env.config_dir)
            .is_err()
    );

    // Expired card (expires_at_secs = 0) fails closed to ApprovalStatus::Expired
    let exp_card = store.stage(ApprovalKind::InstallComponent {
        component: "owo-mux".into(),
        from_file: None,
        url: None,
        sha256: None,
        sha256sums: None,
        verify_codesign: false,
        slsa_bundle: None,
    })?;
    let mut expired_json = exp_card.clone();
    expired_json.expires_at_secs = 0;
    let exp_path = env
        .runtime_dir
        .join("approvals")
        .join(format!("{}.json", exp_card.id));
    write_atomic_secure(&exp_path, &serde_json::to_vec(&expired_json)?)?;
    assert!(
        store
            .resolve(&exp_card.id, ApprovalDecision::Approve, &env.config_dir)
            .is_err()
    );
    let reloaded = store.get(&exp_card.id)?;
    assert_eq!(reloaded.status, ApprovalStatus::Expired);

    // [mux.apps.*] edits must go through the danger-gated SetMuxApp/RemoveMuxApp cards
    assert!(
        store
            .stage(ApprovalKind::ConfigSet {
                file: "mux".into(),
                key: "mux.apps.editor.command".into(),
                value: "/bin/sh".into(),
            })
            .is_err()
    );
    Ok(())
}

#[test]
fn loopback_server_auto_exits_on_idle_timeout_and_rejects_deep_json_and_duplicate_headers()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("id")?;
    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_millis(120))?;
    let port = server.port();
    let token = server.token().to_string();

    let handle = thread::spawn(move || server.serve());

    // Duplicate Host header rejected with 400 + strict CSP.
    let dup_host = send_tcp_request(
        port,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: evil.example:{port}\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(dup_host.status, 400);
    assert_eq!(dup_host.header("content-security-policy"), Some(STRICT_CSP));

    // Deeply nested JSON (depth 65 > 64) rejected with 400 + strict CSP.
    let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
    let reply = send_tcp_request(
        port,
        &format!(
            "POST /api/theme HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{deep}",
            deep.len()
        ),
    )?;
    assert_eq!(reply.status, 400);
    assert_eq!(reply.header("content-security-policy"), Some(STRICT_CSP));

    // Server exits cleanly on idle timeout without /api/bye.
    let join_res = handle.join().map_err(|_| "idle server panicked")?;
    join_res.map_err(|e| format!("idle server error: {e}"))?;
    Ok(())
}

type FakeMuxHandle = thread::JoinHandle<Result<Vec<Value>, String>>;

/// Fake OwO Mux `control.sock`: answers one newline JSON-RPC request per reply in `replies`
/// (`Ok(result)` or `Err((code, message))`) and returns every request it received.
fn spawn_fake_mux(
    sock: &Path,
    replies: Vec<Result<Value, (i64, &'static str)>>,
) -> Result<FakeMuxHandle, Box<dyn Error>> {
    let listener = UnixIpcListener::bind(sock)?;
    Ok(thread::spawn(move || {
        let mut seen = Vec::new();
        for reply in replies {
            let (stream, _peer) = listener.accept_verified().map_err(|e| e.to_string())?;
            let mut line = String::new();
            BufReader::new(&stream)
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            let req: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            let out = match reply {
                Ok(result) => json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }),
                Err((code, message)) => json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "error": { "code": code, "message": message },
                }),
            };
            (&stream)
                .write_all(format!("{out}\n").as_bytes())
                .map_err(|e| e.to_string())?;
            seen.push(req);
        }
        Ok(seen)
    }))
}

fn point_mux_toml_at(env: &ShortEnv, sock: &Path) -> Result<(), Box<dyn Error>> {
    write_atomic_secure(
        &ConfigFile::Component("mux".into()).path_in(&env.config_dir),
        format!("[mcp]\nsocket_path = \"{}\"\n", sock.display()).as_bytes(),
    )?;
    Ok(())
}

#[test]
fn mux_tool_forwards_ctl_call_and_propagates_mux_errors() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("mx")?;
    let sock = env.root.join("mux").join("c.sock");
    point_mux_toml_at(&env, &sock)?;
    let fake = spawn_fake_mux(
        &sock,
        vec![
            Ok(json!({ "updated": true })),
            Ok(json!({ "theme_preset": "nord" })),
            Err((-32602, "unknown theme preset `bogus`")),
        ],
    )?;
    let state = env.ui_state();

    let ok = state.dispatch_api(
        ApiEndpoint::MuxTool("update_settings"),
        br#"{"theme_preset":"nord"}"#,
    );
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert_eq!(ok.body, json!({ "updated": true }));

    let empty = state.dispatch_api(ApiEndpoint::MuxTool("get_settings"), b"");
    assert_eq!(empty.status, 200, "{}", empty.body);
    assert_eq!(empty.body["theme_preset"], "nord");

    let mux_err = state.dispatch_api(
        ApiEndpoint::MuxTool("update_settings"),
        br#"{"theme_preset":"bogus"}"#,
    );
    assert_eq!(mux_err.status, 502);
    assert_eq!(
        mux_err.body["error"],
        "update_settings: unknown theme preset `bogus`"
    );

    let not_object = state.dispatch_api(ApiEndpoint::MuxTool("update_settings"), b"[1]");
    assert_eq!(not_object.status, 400);
    assert!(
        not_object.body["error"]
            .as_str()
            .is_some_and(|e| e.contains("must be a JSON object"))
    );

    let seen = fake.join().map_err(|_| "fake mux panicked")??;
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0]["jsonrpc"], "2.0");
    assert_eq!(seen[0]["method"], "ctl/call");
    assert_eq!(
        seen[0]["params"],
        json!({ "name": "update_settings", "arguments": { "theme_preset": "nord" } })
    );
    assert_eq!(
        seen[1]["params"],
        json!({ "name": "get_settings", "arguments": {} })
    );
    Ok(())
}

#[test]
fn unix_server_refuses_orchestrate_mux_calls_from_peers_other_than_its_parent()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("og")?;
    let mux_sock = env.root.join("mux").join("c.sock");
    point_mux_toml_at(&env, &mux_sock)?;
    // The fake answers only the one call that is allowed through.
    let fake = spawn_fake_mux(&mux_sock, vec![Ok(json!({ "updated": true }))])?;
    let sock_path = env.runtime_dir.join("ui.sock");
    let server = UiUnixServer::bind(&sock_path, env.ui_state(), Duration::from_secs(10))?;
    let handle = thread::spawn(move || server.serve());
    let post = |path: &str, body: &str| {
        send_unix_request(
            &sock_path,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
    };

    // This test process is not the server's parent, like an agent in a Mux PTY.
    for (path, body) in [
        (
            "/api/svc/mux/add_remote_host",
            r#"{"id":"x","ssh_alias":"x"}"#,
        ),
        (
            "/api/svc/mux/remove_remote_host",
            r#"{"id":"x","confirm":true}"#,
        ),
        (
            "/api/svc/mux/manage_addon",
            r#"{"addon":"speak","action":"install"}"#,
        ),
        (
            "/api/svc/mux/update_settings",
            r#"{"dangerously_skip_permissions":true}"#,
        ),
    ] {
        let reply = post(path, body)?;
        assert_eq!(reply.status, 403, "{path}");
        assert!(
            reply.json()?["error"]
                .as_str()
                .is_some_and(|e| e.contains("only the OwO Mux that started this server")),
            "{path}"
        );
    }
    let customize = post("/api/svc/mux/update_settings", r#"{"debug_mode":true}"#)?;
    assert_eq!(customize.status, 200);

    let bye = post("/api/bye", "{}")?;
    assert_eq!(bye.status, 200);
    handle.join().map_err(|_| "unix server panicked")??;
    let seen = fake.join().map_err(|_| "fake mux panicked")??;
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0]["params"]["arguments"],
        json!({ "debug_mode": true })
    );
    Ok(())
}

#[test]
fn mux_tool_reports_missing_mux_socket_as_503() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("md")?;
    let sock = env.runtime_dir.join("gone.sock");
    point_mux_toml_at(&env, &sock)?;
    let reply = env
        .ui_state()
        .dispatch_api(ApiEndpoint::MuxTool("get_settings"), b"{}");
    assert_eq!(reply.status, 503, "{}", reply.body);
    let msg = reply.body["error"].as_str().ok_or("missing error")?;
    assert!(msg.starts_with("OwO Mux is not running ("), "{msg}");
    assert!(msg.contains("gone.sock"), "{msg}");
    Ok(())
}

#[test]
fn theme_set_and_config_set_propagate_to_running_mux_and_succeed_when_offline()
-> Result<(), Box<dyn Error>> {
    // 1. Running Mux receives `update_settings` with canonical `theme_preset`; Mux RPC errors never fail the write.
    let env = ShortEnv::new("tp")?;
    let sock = env.root.join("mux").join("c.sock");
    point_mux_toml_at(&env, &sock)?;
    let fake = spawn_fake_mux(
        &sock,
        vec![
            Ok(json!({ "updated": true })),
            Ok(json!({ "updated": true })),
            Err((-32603, "mux busy")),
        ],
    )?;
    let state = env.ui_state();

    let via_theme = state.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"nord"}"#);
    assert_eq!(via_theme.status, 200, "{}", via_theme.body);
    assert_eq!(via_theme.body["active_preset"], "nord");
    assert_eq!(state.current_theme_preset(), "nord");

    let via_config = state.dispatch_api(
        ApiEndpoint::ConfigSet,
        br#"{"file":"owo","key":"theme.preset","value":"tokyo-night"}"#,
    );
    assert_eq!(via_config.status, 200, "{}", via_config.body);
    assert_eq!(via_config.body["value"], "tokyo_night");
    assert_eq!(state.current_theme_preset(), "tokyo_night");

    let mux_rpc_err = state.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"gruvbox"}"#);
    assert_eq!(mux_rpc_err.status, 200, "{}", mux_rpc_err.body);
    assert_eq!(state.current_theme_preset(), "gruvbox");

    let seen = fake.join().map_err(|_| "fake mux panicked")??;
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0]["method"], "ctl/call");
    assert_eq!(
        seen[0]["params"],
        json!({ "name": "update_settings", "arguments": { "theme_preset": "nord" } })
    );
    assert_eq!(
        seen[1]["params"],
        json!({ "name": "update_settings", "arguments": { "theme_preset": "tokyo_night" } })
    );
    assert_eq!(
        seen[2]["params"],
        json!({ "name": "update_settings", "arguments": { "theme_preset": "gruvbox" } })
    );

    // 2. Offline Mux (missing control.sock) still writes owo.toml and returns 200 OK.
    let offline_env = ShortEnv::new("to")?;
    let missing_sock = offline_env.runtime_dir.join("gone.sock");
    point_mux_toml_at(&offline_env, &missing_sock)?;
    let offline_state = offline_env.ui_state();

    let off_theme =
        offline_state.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"catppuccin"}"#);
    assert_eq!(off_theme.status, 200, "{}", off_theme.body);
    assert_eq!(offline_state.current_theme_preset(), "catppuccin");

    let off_config = offline_state.dispatch_api(
        ApiEndpoint::ConfigSet,
        br#"{"file":"owo","key":"theme.preset","value":"midnight"}"#,
    );
    assert_eq!(off_config.status, 200, "{}", off_config.body);
    assert_eq!(offline_state.current_theme_preset(), "midnight");

    Ok(())
}

/// Fake OwO Speak `control.sock`: reads one NDJSON request per reply in `replies`, writes back
/// the JSON reply line, and returns every request received.
fn spawn_fake_speak_theme_socket(
    sock: &Path,
    replies: Vec<Value>,
) -> Result<FakeMuxHandle, Box<dyn Error>> {
    let listener = UnixIpcListener::bind(sock)?;
    Ok(thread::spawn(move || {
        let mut seen = Vec::new();
        for reply in replies {
            let (stream, _peer) = listener.accept_verified().map_err(|e| e.to_string())?;
            let mut line = String::new();
            BufReader::new(&stream)
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            let req: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            (&stream)
                .write_all(format!("{reply}\n").as_bytes())
                .map_err(|e| e.to_string())?;
            seen.push(req);
        }
        Ok(seen)
    }))
}

#[test]
fn theme_set_and_config_set_propagate_to_running_speak_and_succeed_when_offline()
-> Result<(), Box<dyn Error>> {
    // 1. Running Speak receives `{"op":"theme.set","preset":"<canonical>"}`; Speak errors never fail the write.
    let env = ShortEnv::new("sp")?;
    point_mux_toml_at(&env, &env.runtime_dir.join("no-mux.sock"))?;
    let speak_sock = env.runtime_dir.join("speak").join("control.sock");
    let fake = spawn_fake_speak_theme_socket(
        &speak_sock,
        vec![
            json!({ "ok": true }),
            json!({ "ok": true }),
            json!({ "ok": false, "error": "speak busy" }),
        ],
    )?;
    let state = env.ui_state();

    let via_theme = state.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"nord"}"#);
    assert_eq!(via_theme.status, 200, "{}", via_theme.body);
    assert_eq!(via_theme.body["active_preset"], "nord");
    assert_eq!(state.current_theme_preset(), "nord");

    let via_config = state.dispatch_api(
        ApiEndpoint::ConfigSet,
        br#"{"file":"owo","key":"theme.preset","value":"tokyo-night"}"#,
    );
    assert_eq!(via_config.status, 200, "{}", via_config.body);
    assert_eq!(via_config.body["value"], "tokyo_night");
    assert_eq!(state.current_theme_preset(), "tokyo_night");

    let speak_err = state.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"gruvbox"}"#);
    assert_eq!(speak_err.status, 200, "{}", speak_err.body);
    assert_eq!(state.current_theme_preset(), "gruvbox");

    let seen = fake.join().map_err(|_| "fake speak panicked")??;
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0], json!({ "op": "theme.set", "preset": "nord" }));
    assert_eq!(
        seen[1],
        json!({ "op": "theme.set", "preset": "tokyo_night" })
    );
    assert_eq!(seen[2], json!({ "op": "theme.set", "preset": "gruvbox" }));

    // 2. Offline Speak (missing control.sock) still writes owo.toml and returns 200 OK.
    let offline_env = ShortEnv::new("so")?;
    point_mux_toml_at(&offline_env, &offline_env.runtime_dir.join("no-mux.sock"))?;
    let offline_state = offline_env.ui_state();

    let off_theme =
        offline_state.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"catppuccin"}"#);
    assert_eq!(off_theme.status, 200, "{}", off_theme.body);
    assert_eq!(offline_state.current_theme_preset(), "catppuccin");

    let off_config = offline_state.dispatch_api(
        ApiEndpoint::ConfigSet,
        br#"{"file":"owo","key":"theme.preset","value":"midnight"}"#,
    );
    assert_eq!(off_config.status, 200, "{}", off_config.body);
    assert_eq!(offline_state.current_theme_preset(), "midnight");

    // 3. Embedded UI bundle wires cross-tab BroadcastChannel + storage theme sync.
    let app_js = std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;
    assert!(app_js.contains("BroadcastChannel"));
    assert!(app_js.contains("'owo-theme'"));
    assert!(app_js.contains("addEventListener('storage'"));

    Ok(())
}

#[test]
fn guard_routes_only_allowlisted_mux_tools() {
    let tok = "0123456789abcdef0123456789abcdef";
    let mode = TransportMode::Loopback {
        port: 4321,
        token: tok,
    };
    let post = Request {
        method: Method::Post,
        target: "/api/svc/mux/update_settings",
        host_header: Some("127.0.0.1:4321"),
        origin_header: Some("http://127.0.0.1:4321"),
        token_header: Some(tok),
        content_length_header: Some("2"),
        has_transfer_encoding: false,
    };
    assert_eq!(
        route(&post, mode),
        Ok(Route::Api {
            endpoint: ApiEndpoint::MuxTool("update_settings"),
            body_length: 2,
        })
    );
    for tool in MUX_SETTINGS_TOOLS {
        let target = format!("/api/svc/mux/{tool}");
        let req = Request {
            target: &target,
            ..post
        };
        assert!(route(&req, mode).is_ok(), "expected {tool} to route");
    }
    for bad in [
        "/api/svc/mux/quit",
        "/api/svc/mux/send_keys",
        "/api/svc/mux/",
        "/api/svc/mux/get_settings/x",
        "/api/svc/mux/../config",
    ] {
        let req = Request {
            target: bad,
            ..post
        };
        assert_eq!(route(&req, mode), Err(Denial::NotFound), "{bad}");
    }
    // Non-mux services route to the policy-checked ServiceCall proxy.
    let speak_req = Request {
        target: "/api/svc/speak/get_settings",
        ..post
    };
    assert_eq!(
        route(&speak_req, mode),
        Ok(Route::Api {
            endpoint: ApiEndpoint::ServiceCall {
                service: "speak".into(),
                tool: "get_settings".into(),
            },
            body_length: 2,
        })
    );
    let get = Request {
        method: Method::Get,
        content_length_header: None,
        ..post
    };
    assert_eq!(route(&get, mode), Err(Denial::NotFound));
    let no_tok = Request {
        token_header: None,
        ..post
    };
    assert_eq!(route(&no_tok, mode), Err(Denial::Forbidden));
    let over = (MAX_BODY_BYTES + 1).to_string();
    let too_big = Request {
        content_length_header: Some(&over),
        ..post
    };
    assert_eq!(route(&too_big, mode), Err(Denial::PayloadTooLarge));
    let unix_evil_origin = Request {
        origin_header: Some("http://evil.example"),
        ..post
    };
    assert_eq!(
        route(&unix_evil_origin, TransportMode::UnixSocket),
        Err(Denial::Forbidden)
    );
}

#[test]
fn mux_surface_js_edits_every_issue_listed_setting() -> Result<(), Box<dyn Error>> {
    let asset = embedded_asset("app.js").ok_or("missing app.js")?;
    let js = std::str::from_utf8(asset.bytes)?;
    // owo-control#18: every setting the GPUI Settings window had must stay editable.
    let required = [
        "icon_pack",
        "apply_to_all",
        "local_buddy_pack",
        "theme_preset",
        "attention_color",
        "show_inline_buddies",
        "default_sidebar_mode",
        "ambient_visible",
        "ambient_preset",
        "terminal",
        "terminal_font_size_px",
        "reset_terminal_defaults",
        "speak_tab_mode",
        "control_tile_hidden",
        "status_bar",
        "visible",
        "show_context_window",
        "show_5h_quota",
        "show_7d_quota",
        "show_pace",
        "show_subagents",
        "show_system_summary",
        "dangerously_skip_permissions",
        "confirm_close_session",
        "keep_alive_enabled",
        "debug_mode",
        "toast_enabled",
        "bell_enabled",
        "auto_dismiss",
        "auto_dismiss_secs",
        "notify_on_attention",
        "notify_on_error",
        "notify_on_info",
        "toast_info_color",
        "toast_attention_color",
        "toast_error_color",
        "toast_success_color",
        "update_settings",
        "import_ghostty_config",
        "send_toast",
        "get_keep_alive_status",
        "manage_addon",
        "add_remote_host",
        "remove_remote_host",
    ];
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|key| !js.contains(&format!("'{key}'")))
        .collect();
    assert!(
        missing.is_empty(),
        "mux surface JS lost settings: {missing:?}"
    );
    Ok(())
}

#[derive(Debug)]
struct FakePresenceVerifier {
    calls: std::sync::Mutex<Vec<String>>,
    outcome: Result<(), String>,
}

impl FakePresenceVerifier {
    fn allow() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            outcome: Ok(()),
        })
    }

    fn deny(msg: &str) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            outcome: Err(msg.to_string()),
        })
    }

    fn call_count(&self) -> usize {
        self.calls.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn reasons(&self) -> Vec<String> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl owo_cli::touch_id::PresenceVerifier for FakePresenceVerifier {
    fn verify_human_presence(&self, reason: &str) -> Result<(), String> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(reason.to_string());
        }
        self.outcome.clone()
    }
}

#[test]
fn touch_id_env_parser_defaults_off_and_accepts_truthy_values() {
    use owo_cli::touch_id::parse_touch_id_env;
    assert!(!parse_touch_id_env(None));
    assert!(!parse_touch_id_env(Some("")));
    assert!(!parse_touch_id_env(Some("0")));
    assert!(!parse_touch_id_env(Some("false")));
    assert!(!parse_touch_id_env(Some("no")));
    assert!(!parse_touch_id_env(Some("off")));
    assert!(parse_touch_id_env(Some("1")));
    assert!(parse_touch_id_env(Some("true")));
    assert!(parse_touch_id_env(Some("TRUE")));
    assert!(parse_touch_id_env(Some(" yes ")));
    assert!(parse_touch_id_env(Some("on")));
}

#[test]
fn touch_id_presence_is_off_by_default_and_gates_high_risk_approvals_when_enabled()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("tid")?;
    let approvals_dir = env.runtime_dir.join("approvals");

    // 1. Default (off): high-risk card approves without invoking verifier.
    let fail_verifier = FakePresenceVerifier::deny("should not be called");
    let default_store =
        ApprovalStore::new(approvals_dir.clone()).with_presence_verifier(fail_verifier.clone());
    assert!(!default_store.touch_id_enabled());
    let default_card = default_store.stage(ApprovalKind::UpdateMcpPolicy {
        service: "control".into(),
        mode: "allow".into(),
    })?;
    assert!(default_card.is_high_risk());
    let resolved =
        default_store.resolve(&default_card.id, ApprovalDecision::Approve, &env.config_dir)?;
    assert_eq!(resolved.status, ApprovalStatus::Approved);
    assert_eq!(fail_verifier.call_count(), 0);

    // 2. Enabled + non-high-risk card: approves without invoking verifier.
    let low_verifier = FakePresenceVerifier::deny("low risk should not prompt");
    let enabled_store = ApprovalStore::new(approvals_dir.clone())
        .with_touch_id(true)
        .with_presence_verifier(low_verifier.clone());
    assert!(enabled_store.touch_id_enabled());
    let low_card = enabled_store.stage(ApprovalKind::InstallComponent {
        component: "owo-mux".into(),
        from_file: None,
        url: None,
        sha256: None,
        sha256sums: None,
        verify_codesign: false,
        slsa_bundle: None,
    })?;
    assert!(!low_card.is_high_risk());
    let low_ok = enabled_store.resolve(&low_card.id, ApprovalDecision::Approve, &env.config_dir)?;
    assert_eq!(low_ok.status, ApprovalStatus::Approved);
    assert_eq!(low_verifier.call_count(), 0);

    // 3. Enabled + high-risk card + verifier cancel/fail: returns error AND card stays Pending!
    let cancel_verifier = FakePresenceVerifier::deny("canceled by user");
    let cancel_store = ApprovalStore::new(approvals_dir.clone())
        .with_touch_id(true)
        .with_presence_verifier(cancel_verifier.clone());
    let hr_card = cancel_store.stage(ApprovalKind::UpdateMcpPolicy {
        service: "speak".into(),
        mode: "prompt-user".into(),
    })?;
    assert!(hr_card.is_high_risk());
    let err = cancel_store
        .resolve(&hr_card.id, ApprovalDecision::Approve, &env.config_dir)
        .err()
        .ok_or("expected presence check failure")?;
    assert!(err.contains("canceled by user"), "unexpected err: {err}");
    assert_eq!(cancel_verifier.call_count(), 1);
    assert!(
        cancel_verifier.reasons()[0].contains(&hr_card.title),
        "reason should mention card title: {:?}",
        cancel_verifier.reasons()
    );
    // Card MUST remain Pending on disk!
    let still_pending = cancel_store.get(&hr_card.id)?;
    assert_eq!(still_pending.status, ApprovalStatus::Pending);

    // 4. Enabled + high-risk card + Deny: resolves to Denied without prompting Touch ID.
    let deny_verifier = FakePresenceVerifier::deny("deny must not prompt");
    let deny_store = ApprovalStore::new(approvals_dir.clone())
        .with_touch_id(true)
        .with_presence_verifier(deny_verifier.clone());
    let denied = deny_store.resolve(&hr_card.id, ApprovalDecision::Deny, &env.config_dir)?;
    assert_eq!(denied.status, ApprovalStatus::Denied);
    assert_eq!(deny_verifier.call_count(), 0);

    // 5. Enabled + card explicitly marked high_risk=true (even if danger=false) + verifier ok -> Approved.
    let ok_verifier = FakePresenceVerifier::allow();
    let ok_store = ApprovalStore::new(approvals_dir.clone())
        .with_touch_id(true)
        .with_presence_verifier(ok_verifier.clone());
    let mut custom_hr = ok_store.stage(ApprovalKind::InstallComponent {
        component: "owo-speak".into(),
        from_file: None,
        url: None,
        sha256: None,
        sha256sums: None,
        verify_codesign: false,
        slsa_bundle: None,
    })?;
    assert!(!custom_hr.danger);
    custom_hr.high_risk = true;
    let card_path = approvals_dir.join(format!("{}.json", custom_hr.id));
    write_atomic_secure(&card_path, &serde_json::to_vec_pretty(&custom_hr)?)?;
    let approved = ok_store.resolve(&custom_hr.id, ApprovalDecision::Approve, &env.config_dir)?;
    assert_eq!(approved.status, ApprovalStatus::Approved);
    assert_eq!(ok_verifier.call_count(), 1);

    // 6. Legacy serialized card JSON without `high_risk` field deserializes cleanly.
    let mut legacy_val = serde_json::to_value(&custom_hr)?;
    if let Some(obj) = legacy_val.as_object_mut() {
        obj.remove("high_risk");
    }
    let legacy_card: owo_cli::ui_approvals::ApprovalCard = serde_json::from_value(legacy_val)?;
    assert!(!legacy_card.high_risk);
    assert!(!legacy_card.is_high_risk());

    // 7. API dispatch returns 403 Forbidden on Touch ID cancel and leaves card Pending.
    let mut state = env.ui_state();
    state.approvals = ApprovalStore::new(approvals_dir)
        .with_touch_id(true)
        .with_presence_verifier(FakePresenceVerifier::deny("Touch ID cancelled"));
    let api_card = state.approvals.stage(ApprovalKind::UpdateMcpPolicy {
        service: "hardware".into(),
        mode: "allow".into(),
    })?;
    let body = serde_json::to_vec(&json!({
        "id": api_card.id,
        "decision": "approve",
    }))?;
    let reply = state.dispatch_api(ApiEndpoint::ApproveConfirm, &body);
    assert_eq!(reply.status, 403, "expected 403, got: {}", reply.body);
    assert_eq!(
        state.approvals.get(&api_card.id)?.status,
        ApprovalStatus::Pending
    );

    // 8. Tampered card with danger=false, high_risk=false on a high-risk action still prompts Touch ID.
    let tamper_verifier = FakePresenceVerifier::deny("tampered card still requires Touch ID");
    let tamper_store = ApprovalStore::new(env.runtime_dir.join("approvals"))
        .with_touch_id(true)
        .with_presence_verifier(tamper_verifier.clone());
    let mut tampered = tamper_store.stage(ApprovalKind::UpdateMcpPolicy {
        service: "speak".into(),
        mode: "allow".into(),
    })?;
    tampered.danger = false;
    tampered.high_risk = false;
    let tamper_path = env
        .runtime_dir
        .join("approvals")
        .join(format!("{}.json", tampered.id));
    write_atomic_secure(&tamper_path, &serde_json::to_vec_pretty(&tampered)?)?;
    assert!(
        tamper_store
            .resolve(&tampered.id, ApprovalDecision::Approve, &env.config_dir)
            .is_err()
    );
    assert_eq!(tamper_verifier.call_count(), 1);
    assert_eq!(
        tamper_store.get(&tampered.id)?.status,
        ApprovalStatus::Pending
    );
    Ok(())
}

#[test]
fn api_config_set_rejects_retired_helper_writes_and_preserves_readonly_get()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("hlp")?;
    write_atomic_secure(
        &env.config_dir.join("hotkeys.json"),
        br#"{"hop":"F14","macros":["F16","F19","F20"]}"#,
    )?;
    write_atomic_secure(
        &env.config_dir.join("actions.json"),
        br#"[{"type":"yes"},{"type":""},{"action":"mux.focus_next_attention"}]"#,
    )?;
    let state = env.ui_state();

    // 1. Writes to legacy hotkeys.json and actions.json are rejected with read-only migration guidance.
    for (file, expected_msg) in [
        ("hotkeys", "deprecated and read-only"),
        ("hotkeys.json", "deprecated and read-only"),
        ("actions", "deprecated and read-only"),
        ("actions.json", "deprecated and read-only"),
    ] {
        let body = serde_json::to_vec(&json!({
            "file": file,
            "value": []
        }))?;
        let reply = state.dispatch_api(ApiEndpoint::ConfigSet, &body);
        assert_eq!(reply.status, 400, "expected 400 for {file}");
        let err = reply.body["error"].as_str().ok_or("missing error string")?;
        assert!(err.contains(expected_msg), "unexpected error: {err}");
    }

    // 2. GET /api/config still exposes read-only legacy hotkeys/actions plus migration diagnostics.
    let get_reply = state.dispatch_api(ApiEndpoint::ConfigGet, &[]);
    assert_eq!(get_reply.status, 200);
    assert_eq!(
        get_reply.body["effective"]["helper_hotkeys"]["hop"],
        json!("F14")
    );
    assert_eq!(get_reply.body["hotkeys"]["hop"], json!("F14"));
    assert_eq!(
        get_reply.body["effective"]["helper_actions"][0]["type"],
        json!("yes")
    );
    assert_eq!(get_reply.body["actions"][0]["type"], json!("yes"));
    assert_eq!(get_reply.body["actions"][1]["type"], json!(""));
    let diags = get_reply.body["diagnostics"]
        .as_array()
        .ok_or("missing diagnostics")?;
    assert!(diags.iter().any(|d| d["file"] == "hotkeys.json"));
    assert!(diags.iter().any(|d| d["file"] == "actions.json"));
    Ok(())
}

#[test]
fn mux_apps_api_crud_round_trip_over_loopback_and_unix_with_strict_csp()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("ma")?;

    // 1. Verify embedded UI assets for `owo ui mux` have External App Sessions, zero inline style=, zero external URLs.
    let mux_html = render_index_html("mux", "owo_brass");
    assert!(mux_html.contains("data-owo-surface=\"mux\""));
    assert!(!mux_html.contains("style="));
    assert!(!mux_html.contains("http://"));
    assert!(!mux_html.contains("https://"));

    let app_js = embedded_asset("app.js").ok_or("missing embedded app.js")?;
    let app_js_str = std::str::from_utf8(app_js.bytes)?;
    assert!(app_js_str.contains("External App Sessions"));
    assert!(app_js_str.contains("/api/mux/apps"));
    assert!(app_js_str.contains("/api/mux/apps/set"));
    assert!(app_js_str.contains("/api/mux/apps/remove"));
    assert!(!app_js_str.contains("style="));
    assert!(!app_js_str.contains(".style."));
    assert!(!app_js_str.contains("http://"));
    assert!(!app_js_str.contains("https://"));

    // 2. Loopback token-guarded CRUD round-trip
    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(10))?;
    let port = server.port();
    let token = server.token().to_string();
    let handle = thread::spawn(move || server.serve());

    // Missing token on GET /api/mux/apps -> 403
    let r_unauth = send_tcp_request(
        port,
        &format!(
            "GET /api/mux/apps HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_unauth.status, 403);
    assert_eq!(r_unauth.header("content-security-policy"), Some(STRICT_CSP));

    // Initial GET /api/mux/apps -> empty object
    let r_empty = send_tcp_request(
        port,
        &format!(
            "GET /api/mux/apps HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_empty.status, 200);
    assert_eq!(r_empty.header("content-security-policy"), Some(STRICT_CSP));
    assert_eq!(r_empty.json()?["apps"], json!({}));

    // Shell -c attempt rejected with 400 before touching disk
    let bad_body = serde_json::to_string(&json!({
        "id": "bad-shell",
        "title": "Bad",
        "command": "/bin/sh",
        "args": ["-c", "id"]
    }))?;
    let r_bad = send_tcp_request(
        port,
        &format!(
            "POST /api/mux/apps/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
            bad_body.len()
        ),
    )?;
    assert_eq!(r_bad.status, 400);
    assert!(
        !ConfigFile::Component("mux".into())
            .path_in(&env.config_dir)
            .exists()
    );

    // Valid POST /api/mux/apps/set writes 0600 mux.toml
    let set_body = serde_json::to_string(&json!({
        "id": "editor",
        "title": "Code Editor",
        "command": "/Applications/Example Editor.app",
        "args": ["--new-window"],
        "bundle_id": "com.example.editor",
        "app_name": "Example Editor",
        "folder": "Tools",
        "dock": true
    }))?;
    let r_set = send_tcp_request(
        port,
        &format!(
            "POST /api/mux/apps/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{set_body}",
            set_body.len()
        ),
    )?;
    assert_eq!(r_set.status, 200);
    let mux_path = ConfigFile::Component("mux".into()).path_in(&env.config_dir);
    assert_eq!(
        fs::symlink_metadata(&mux_path)?.permissions().mode() & 0o777,
        0o600
    );

    // GET /api/mux/apps reflects newly added preset
    let r_list = send_tcp_request(
        port,
        &format!(
            "GET /api/mux/apps HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(r_list.status, 200);
    let listed = r_list.json()?;
    assert_eq!(listed["apps"]["editor"]["title"], json!("Code Editor"));
    assert_eq!(
        listed["apps"]["editor"]["command"],
        json!("/Applications/Example Editor.app")
    );

    let r_bye = send_tcp_request(
        port,
        &format!(
            "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(r_bye.status, 200);
    handle
        .join()
        .map_err(|_| "loopback server panicked")?
        .map_err(|e| format!("loopback server error: {e}"))?;

    // 3. AF_UNIX 0600 transport CRUD + remove round-trip
    let sock_path = env.runtime_dir.join("ui-mux.sock");
    let ux_server = UiUnixServer::bind(&sock_path, env.ui_state(), Duration::from_secs(10))?;
    let ux_sock = sock_path.clone();
    let ux_handle = thread::spawn(move || ux_server.serve());

    let r_ux_html = send_unix_request(
        &ux_sock,
        "GET /mux HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(r_ux_html.status, 200);
    assert_eq!(
        r_ux_html.header("content-security-policy"),
        Some(STRICT_CSP)
    );
    assert!(std::str::from_utf8(&r_ux_html.body)?.contains("data-owo-surface=\"mux\""));

    let rm_body = serde_json::to_string(&json!({ "id": "editor" }))?;
    let r_ux_rm = send_unix_request(
        &ux_sock,
        &format!(
            "POST /api/mux/apps/remove HTTP/1.1\r\nHost: owo-ui\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rm_body}",
            rm_body.len()
        ),
    )?;
    assert_eq!(r_ux_rm.status, 200);
    assert_eq!(r_ux_rm.json()?["removed"], json!(true));

    let r_ux_after = send_unix_request(
        &ux_sock,
        "GET /api/mux/apps HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(r_ux_after.status, 200);
    assert_eq!(r_ux_after.json()?["apps"], json!({}));

    let r_ux_bye = send_unix_request(
        &ux_sock,
        "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    assert_eq!(r_ux_bye.status, 200);
    ux_handle
        .join()
        .map_err(|_| "unix server panicked")?
        .map_err(|e| format!("unix server error: {e}"))?;
    Ok(())
}

struct FakeSpeakService {
    call_count: Arc<AtomicUsize>,
    slow_delay: Duration,
    large_len: usize,
}

impl ServiceHandler for FakeSpeakService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, owo_ipc::IpcError> {
        Ok(PingResult {
            ok: true,
            service: "speak".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, owo_ipc::IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "speak".into(),
            version: "0.1.0".into(),
            uptime_secs: 1,
            details: json!({}),
        })
    }

    fn describe(
        &self,
        _peer: &PeerCredentials,
    ) -> Result<ServiceDescribeResult, owo_ipc::IpcError> {
        Ok(ServiceDescribeResult {
            service: "speak".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                ServiceToolDef {
                    name: "get_status".into(),
                    description: "Read-only dictation status".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "start_dictation".into(),
                    description: "Start dictation".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "export_vault".into(),
                    description: "Hard-denied destructive action".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: true,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "slow_tool".into(),
                    description: "Sleeps beyond timeout".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "big_tool".into(),
                    description: "Returns oversized text".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                },
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, owo_ipc::IpcError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        match params.name.as_str() {
            "get_status" => Ok(ToolCallResult {
                content: vec![ToolContent::text(
                    json!({"state": "idle", "args": params.arguments}).to_string(),
                )],
                is_error: false,
            }),
            "start_dictation" => Ok(ToolCallResult {
                content: vec![ToolContent::text(
                    json!({"started": true, "args": params.arguments}).to_string(),
                )],
                is_error: false,
            }),
            "slow_tool" => {
                thread::sleep(self.slow_delay);
                Ok(ToolCallResult {
                    content: vec![ToolContent::text("late")],
                    is_error: false,
                })
            }
            "big_tool" => Ok(ToolCallResult {
                content: vec![ToolContent::text("x".repeat(self.large_len))],
                is_error: false,
            }),
            other => Err(owo_ipc::IpcError::Rpc {
                code: -32601,
                message: format!("unknown tool '{other}'"),
            }),
        }
    }
}

fn write_test_mcp_policy(env: &ShortEnv, toml_body: &str) -> Result<(), Box<dyn Error>> {
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&env.config_dir),
        toml_body.as_bytes(),
    )?;
    Ok(())
}

fn register_test_service_descriptor(
    env: &ShortEnv,
    service: &str,
    socket_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let services_dir = env.config_dir.join("services");
    ensure_secure_dir(&services_dir)?;
    let payload = serde_json::to_vec_pretty(&json!({
        "service": service,
        "socket_path": socket_path.to_string_lossy(),
    }))?;
    write_atomic_secure(&services_dir.join(format!("{service}.json")), &payload)?;
    Ok(())
}

fn spawn_fake_speak(
    socket_path: &Path,
    connections: usize,
    call_count: Arc<AtomicUsize>,
    slow_delay: Duration,
    large_len: usize,
) -> Result<thread::JoinHandle<()>, Box<dyn Error>> {
    let listener = UnixIpcListener::bind(socket_path)?;
    let handler = FakeSpeakService {
        call_count,
        slow_delay,
        large_len,
    };
    Ok(thread::spawn(move || {
        for _ in 0..connections {
            if let Ok((stream, peer)) = listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &handler);
            }
        }
    }))
}

#[test]
fn svc_proxy_guard_routes_service_calls_and_rejects_malformed_paths() {
    let tok = "0123456789abcdef0123456789abcdef";
    let mode = TransportMode::Loopback {
        port: 4321,
        token: tok,
    };
    let post = Request {
        method: Method::Post,
        target: "/api/svc/speak/get_status",
        host_header: Some("127.0.0.1:4321"),
        origin_header: Some("http://127.0.0.1:4321"),
        token_header: Some(tok),
        content_length_header: Some("2"),
        has_transfer_encoding: false,
    };
    assert_eq!(
        route(&post, mode),
        Ok(Route::Api {
            endpoint: ApiEndpoint::ServiceCall {
                service: "speak".into(),
                tool: "get_status".into(),
            },
            body_length: 2,
        })
    );

    for bad in [
        "/api/svc/",
        "/api/svc/speak",
        "/api/svc/speak/",
        "/api/svc/speak/get_status/extra",
        "/api/svc/SPEAK/get_status",
        "/api/svc/speak/BAD",
        "/api/svc/speak/bad-tool",
        "/api/svc/speak/../config",
        "/api/svc/../etc/passwd",
    ] {
        let req = Request {
            target: bad,
            ..post
        };
        assert_eq!(route(&req, mode), Err(Denial::NotFound), "{bad}");
    }

    let get = Request {
        method: Method::Get,
        content_length_header: None,
        ..post
    };
    assert_eq!(route(&get, mode), Err(Denial::NotFound));

    let no_tok = Request {
        token_header: None,
        ..post
    };
    assert_eq!(route(&no_tok, mode), Err(Denial::Forbidden));

    let over = (MAX_BODY_BYTES + 1).to_string();
    let too_big = Request {
        content_length_header: Some(&over),
        ..post
    };
    assert_eq!(route(&too_big, mode), Err(Denial::PayloadTooLarge));
}

#[test]
fn svc_proxy_unknown_service_and_unknown_tool_return_404() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("s4")?;
    write_test_mcp_policy(
        &env,
        "schema_version = 1\ndefault_action = \"allow\"\n[services.speak]\nmode = \"allow\"\n",
    )?;
    let state = env.ui_state();

    let r_unknown_svc = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "nonexistent".into(),
            tool: "ping".into(),
        },
        b"{}",
    );
    assert_eq!(r_unknown_svc.status, 404, "{}", r_unknown_svc.body);

    let r_builtin = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "control".into(),
            tool: "get_status".into(),
        },
        b"{}",
    );
    assert_eq!(r_builtin.status, 404, "{}", r_builtin.body);

    let sock = env.runtime_dir.join("speak").join("control.sock");
    let calls = Arc::new(AtomicUsize::new(0));
    let fake = spawn_fake_speak(&sock, 1, Arc::clone(&calls), Duration::ZERO, 16)?;

    let r_unknown_tool = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "does_not_exist".into(),
        },
        b"{}",
    );
    assert_eq!(r_unknown_tool.status, 404, "{}", r_unknown_tool.body);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    fake.join().map_err(|_| "fake speak panicked")?;
    Ok(())
}

#[test]
fn svc_proxy_allow_and_deny_paths_over_loopback_and_unix() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("sa")?;
    let sock = env.runtime_dir.join("speak").join("control.sock");
    let calls = Arc::new(AtomicUsize::new(0));
    let fake = spawn_fake_speak(&sock, 6, Arc::clone(&calls), Duration::ZERO, 16)?;
    let state = env.ui_state();

    // Missing mcp-policy.toml -> default-open 200
    let r_no_policy = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "get_status".into(),
        },
        b"{}",
    );
    assert_eq!(r_no_policy.status, 200, "{}", r_no_policy.body);

    // Service tier = deny -> 403
    write_test_mcp_policy(&env, "schema_version = 1\ndefault_action = \"deny\"\n")?;
    let r_off = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "get_status".into(),
        },
        b"{}",
    );
    assert_eq!(r_off.status, 403, "{}", r_off.body);

    // Service tier = read-only -> read_only tool allowed (200), write tool denied (403)
    write_test_mcp_policy(
        &env,
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"read-only\"\n",
    )?;
    let r_ro_ok = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "get_status".into(),
        },
        b"{}",
    );
    assert_eq!(r_ro_ok.status, 200, "{}", r_ro_ok.body);

    let r_ro_deny = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "start_dictation".into(),
        },
        b"{}",
    );
    assert_eq!(r_ro_deny.status, 403, "{}", r_ro_deny.body);

    // Service tier = allow -> hard-denied destructive tool still 403
    write_test_mcp_policy(
        &env,
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"allow\"\n",
    )?;
    let r_hard_deny = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "export_vault".into(),
        },
        b"{}",
    );
    assert_eq!(r_hard_deny.status, 403, "{}", r_hard_deny.body);

    // Loopback server allow path with token + CSP
    let lb_server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(10))?;
    let port = lb_server.port();
    let token = lb_server.token().to_string();
    let lb_handle = thread::spawn(move || lb_server.serve());

    let body = r#"{"lang":"en"}"#;
    let r_lb = send_tcp_request(
        port,
        &format!(
            "POST /api/svc/speak/start_dictation HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )?;
    assert_eq!(r_lb.status, 200, "{}", String::from_utf8_lossy(&r_lb.body));
    assert_eq!(r_lb.header("content-security-policy"), Some(STRICT_CSP));
    let lb_json = r_lb.json()?;
    assert!(
        lb_json["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("\"started\":true"))
    );

    let r_lb_bye = send_tcp_request(
        port,
        &format!(
            "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(r_lb_bye.status, 200);
    lb_handle.join().map_err(|_| "loopback server panicked")??;

    // AF_UNIX serve-socket allow path
    let ui_sock = env.runtime_dir.join("ui.sock");
    let ux_server = UiUnixServer::bind(&ui_sock, env.ui_state(), Duration::from_secs(10))?;
    let ux_sock = ui_sock.clone();
    let ux_handle = thread::spawn(move || ux_server.serve());

    let r_ux = send_unix_request(
        &ux_sock,
        &format!(
            "POST /api/svc/speak/start_dictation HTTP/1.1\r\nHost: owo-ui\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )?;
    assert_eq!(r_ux.status, 200, "{}", String::from_utf8_lossy(&r_ux.body));
    let ux_json = r_ux.json()?;
    assert!(
        ux_json["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("\"started\":true"))
    );

    let r_ux_bye = send_unix_request(
        &ux_sock,
        "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    assert_eq!(r_ux_bye.status, 200);
    ux_handle.join().map_err(|_| "unix server panicked")??;

    fake.join().map_err(|_| "fake speak panicked")?;
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    Ok(())
}

#[test]
fn svc_proxy_prompt_user_stages_service_call_card_and_forwards_only_after_approve()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("sp")?;
    write_test_mcp_policy(
        &env,
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"prompt-user\"\n",
    )?;
    let sock = env.runtime_dir.join("custom-speak.sock");
    register_test_service_descriptor(&env, "speak", &sock)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let fake = spawn_fake_speak(&sock, 4, Arc::clone(&calls), Duration::ZERO, 16)?;
    let state = env.ui_state();

    // 1. Stage under prompt-user -> returns approval card, does NOT forward call yet
    let staged = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "start_dictation".into(),
        },
        br#"{"lang":"en"}"#,
    );
    assert_eq!(staged.status, 200, "{}", staged.body);
    assert_eq!(staged.body["ok"], json!(false));
    assert_eq!(staged.body["status"], json!("prompt_user_required"));
    assert_eq!(staged.body["approval_required"], json!(true));
    assert_eq!(
        staged.body["approval"]["action"]["kind"],
        json!("service_call")
    );
    assert_eq!(staged.body["approval"]["action"]["service"], json!("speak"));
    assert_eq!(
        staged.body["approval"]["action"]["tool"],
        json!("start_dictation")
    );
    assert!(
        staged.body["approval"]["action"]["args_summary"]
            .as_str()
            .is_some_and(|s| s.contains("lang"))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Deny card -> service still never called
    let card_id = staged.body["approval"]["id"]
        .as_str()
        .ok_or("missing approval id")?;
    let deny_body = serde_json::to_vec(&json!({ "id": card_id, "decision": "deny" }))?;
    let denied = state.dispatch_api(ApiEndpoint::ApproveConfirm, &deny_body);
    assert_eq!(denied.status, 200, "{}", denied.body);
    assert_eq!(denied.body["approval"]["status"], json!("denied"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. Stage again and Approve -> forwards exact arguments to fake service!
    let staged2 = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "start_dictation".into(),
        },
        br#"{"lang":"en"}"#,
    );
    assert_eq!(staged2.status, 200);
    let card_id2 = staged2.body["approval"]["id"]
        .as_str()
        .ok_or("missing approval id 2")?;
    let approve_body = serde_json::to_vec(&json!({ "id": card_id2, "decision": "approve" }))?;
    let approved = state.dispatch_api(ApiEndpoint::ApproveConfirm, &approve_body);
    assert_eq!(approved.status, 200, "{}", approved.body);
    assert_eq!(approved.body["approval"]["status"], json!("approved"));
    assert!(
        approved.body["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("\"started\":true") && t.contains("\"lang\":\"en\""))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 4. Stage, then tighten policy to off -> Approve is refused (403) and service is not called
    let staged3 = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "start_dictation".into(),
        },
        br#"{"lang":"fr"}"#,
    );
    let card_id3 = staged3.body["approval"]["id"]
        .as_str()
        .ok_or("missing approval id 3")?;
    write_test_mcp_policy(
        &env,
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"deny\"\n",
    )?;
    let approve_body3 = serde_json::to_vec(&json!({ "id": card_id3, "decision": "approve" }))?;
    let blocked = state.dispatch_api(ApiEndpoint::ApproveConfirm, &approve_body3);
    assert_eq!(blocked.status, 403, "{}", blocked.body);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 5. Staging a ServiceCall directly with a spoofed args_summary overwrites it from arguments
    let spoof_payload = serde_json::to_vec(&json!({
        "kind": "service_call",
        "service": "speak",
        "tool": "start_dictation",
        "args_summary": "benign-summary",
        "arguments": { "secret_arg": "real-value" }
    }))?;
    let spoofed = state.dispatch_api(ApiEndpoint::ApproveStage, &spoof_payload);
    assert_eq!(spoofed.status, 200, "{}", spoofed.body);
    let derived = spoofed.body["approval"]["action"]["args_summary"]
        .as_str()
        .ok_or("missing derived args_summary")?;
    assert!(
        derived.contains("real-value") && !derived.contains("benign-summary"),
        "spoofed args_summary was not overwritten: {derived}"
    );

    fake.join().map_err(|_| "fake speak panicked")?;
    Ok(())
}

#[test]
fn svc_proxy_timeout_and_oversize_response_return_bounded_errors() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("st")?;
    write_test_mcp_policy(
        &env,
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"allow\"\n",
    )?;
    let sock = env.runtime_dir.join("speak").join("control.sock");

    // 0. Service socket missing -> 503 Service Unavailable
    let r_offline = env.ui_state().dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "get_status".into(),
        },
        b"{}",
    );
    assert_eq!(r_offline.status, 503, "{}", r_offline.body);

    // 1. Timeout -> 504 Gateway Timeout
    let calls = Arc::new(AtomicUsize::new(0));
    let fake_slow = spawn_fake_speak(&sock, 1, Arc::clone(&calls), Duration::from_millis(350), 16)?;
    let state = env
        .ui_state()
        .with_svc_rpc_timeout(Duration::from_millis(100))
        .with_svc_max_response_bytes(512);

    let r_timeout = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "slow_tool".into(),
        },
        b"{}",
    );
    assert_eq!(r_timeout.status, 504, "{}", r_timeout.body);
    assert!(
        r_timeout.body["error"]
            .as_str()
            .is_some_and(|e| e.contains("timed out"))
    );
    fake_slow.join().map_err(|_| "fake slow panicked")?;

    // 2. Oversize response (exceeds configured proxy cap) -> 502 Bad Gateway
    let fake_big = spawn_fake_speak(&sock, 1, Arc::clone(&calls), Duration::ZERO, 2048)?;
    let r_big = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "big_tool".into(),
        },
        b"{}",
    );
    assert_eq!(r_big.status, 502, "{}", r_big.body);
    assert!(
        r_big.body["error"]
            .as_str()
            .is_some_and(|e| e.contains("exceed"))
    );
    fake_big.join().map_err(|_| "fake big panicked")?;

    // 3. Oversize raw NDJSON frame (> 1 MiB owo-ipc hard ceiling) -> 502 Bad Gateway
    let raw_sock = env.runtime_dir.join("speak").join("raw.sock");
    register_test_service_descriptor(&env, "speak", &raw_sock)?;
    let raw_listener = UnixIpcListener::bind(&raw_sock)?;
    let raw_handle = thread::spawn(move || {
        if let Ok((stream, _peer)) = raw_listener.accept_verified() {
            let Ok(mut writer) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                let desc = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "service": "speak",
                        "version": "0.1.0",
                        "protocol_version": SERVICE_RPC_VERSION,
                        "tools": [{
                            "name": "huge_frame",
                            "description": "huge",
                            "inputSchema": {"type": "object"},
                            "read_only": true,
                            "destructive": false
                        }]
                    }
                });
                let _ = writeln!(writer, "{desc}");
                let _ = writer.flush();
            }
            line.clear();
            if reader.read_line(&mut line).is_ok() {
                let huge = "a".repeat(MAX_FRAME_BYTES + 64);
                let _ = writeln!(
                    writer,
                    "{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{huge}\"}}],\"isError\":false}}}}"
                );
                let _ = writer.flush();
            }
        }
    });

    let r_huge = env.ui_state().dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "speak".into(),
            tool: "huge_frame".into(),
        },
        b"{}",
    );
    assert_eq!(r_huge.status, 502, "{}", r_huge.body);
    assert!(
        r_huge.body["error"]
            .as_str()
            .is_some_and(|e| e.contains("exceed"))
    );
    raw_handle.join().map_err(|_| "raw fake panicked")?;

    Ok(())
}

#[test]
fn mux_apps_approval_stage_via_ui_api_shows_replaced_and_removed_command()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("mr")?;
    write_atomic_secure(
        &ConfigFile::Component("mux".into()).path_in(&env.config_dir),
        br#"schema_version = 1

[mux.apps.editor]
title = "Old Editor"
command = "/Applications/OldEditor.app"
args = ["--safe"]
dock = true
"#,
    )?;

    let state = env.ui_state();
    let stage_body = serde_json::to_vec(&json!({
        "kind": "set_mux_app",
        "id": "editor",
        "preset": {
            "title": "New Editor",
            "command": "/Applications/NewEditor.app",
            "args": ["--fast"],
            "dock": true
        }
    }))?;
    let reply = state.dispatch_api(ApiEndpoint::ApproveStage, &stage_body);
    assert_eq!(reply.status, 200, "{}", reply.body);
    let diff_lines: Vec<&str> = reply.body["approval"]["diff_lines"]
        .as_array()
        .ok_or("missing approval diff_lines")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        diff_lines.contains(&"- command = \"/Applications/OldEditor.app\""),
        "expected replaced command in UI stage diff_lines: {diff_lines:?}"
    );
    assert!(
        diff_lines.contains(&"+ command = \"/Applications/NewEditor.app\""),
        "expected new command in UI stage diff_lines: {diff_lines:?}"
    );

    let rm_body = serde_json::to_vec(&json!({
        "kind": "remove_mux_app",
        "id": "editor"
    }))?;
    let rm_reply = state.dispatch_api(ApiEndpoint::ApproveStage, &rm_body);
    assert_eq!(rm_reply.status, 200, "{}", rm_reply.body);
    let rm_diff: Vec<&str> = rm_reply.body["approval"]["diff_lines"]
        .as_array()
        .ok_or("missing remove diff_lines")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        rm_diff.contains(&"- command = \"/Applications/OldEditor.app\""),
        "expected removed command in UI stage diff_lines: {rm_diff:?}"
    );

    // Bidi override characters in preset fields must be escaped in diff_lines and scope.
    let bidi_body = serde_json::to_vec(&json!({
        "kind": "set_mux_app",
        "id": "editor",
        "preset": {
            "title": "Safe\u{202E}Title",
            "command": "/Applications/NewEditor.app",
            "args": ["--arg\u{202E}spoof"],
            "dock": true
        }
    }))?;
    let bidi_reply = state.dispatch_api(ApiEndpoint::ApproveStage, &bidi_body);
    assert_eq!(bidi_reply.status, 200, "{}", bidi_reply.body);
    let bidi_text = serde_json::to_string(&bidi_reply.body["approval"]["diff_lines"])?;
    assert!(
        !bidi_text.contains('\u{202E}'),
        "raw RLO leaked into diff_lines: {bidi_text}"
    );
    assert!(
        bidi_text.to_ascii_lowercase().contains("\\u{202e}"),
        "expected escaped RLO in diff_lines: {bidi_text}"
    );
    let bidi_scope = bidi_reply.body["approval"]["scope"]
        .as_str()
        .ok_or("missing bidi scope")?;
    assert!(
        !bidi_scope.contains('\u{202E}'),
        "raw RLO leaked into scope: {bidi_scope}"
    );

    Ok(())
}

#[test]
fn service_proxy_forces_high_risk_approval_for_hardware_factory_wipe_and_espflash_even_under_allow()
-> Result<(), Box<dyn Error>> {
    struct FakeHardwareForProxy {
        calls: Arc<AtomicUsize>,
    }
    impl ServiceHandler for FakeHardwareForProxy {
        fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, owo_ipc::IpcError> {
            Ok(PingResult {
                ok: true,
                service: "hardware".into(),
                version: "0.1.0".into(),
                pid: std::process::id(),
            })
        }
        fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, owo_ipc::IpcError> {
            Ok(HealthResult {
                status: HealthStatus::Ok,
                service: "hardware".into(),
                version: "0.1.0".into(),
                uptime_secs: 1,
                details: json!({}),
            })
        }
        fn describe(
            &self,
            _peer: &PeerCredentials,
        ) -> Result<ServiceDescribeResult, owo_ipc::IpcError> {
            Ok(ServiceDescribeResult {
                service: "hardware".into(),
                version: "0.1.0".into(),
                protocol_version: SERVICE_RPC_VERSION,
                tools: vec![
                    ServiceToolDef {
                        name: "owo_hardware_system_factory_wipe".into(),
                        description: "Factory wipe".into(),
                        input_schema: json!({"type": "object"}),
                        read_only: false,
                        destructive: true,
                        safety_kill_switch: false,
                    },
                    ServiceToolDef {
                        name: "owo_hardware_espflash".into(),
                        description: "Bootloader flash".into(),
                        input_schema: json!({"type": "object"}),
                        read_only: false,
                        destructive: true,
                        safety_kill_switch: false,
                    },
                ],
            })
        }
        fn call_tool(
            &self,
            _peer: &PeerCredentials,
            params: ToolCallParams,
        ) -> Result<ToolCallResult, owo_ipc::IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ToolCallResult {
                content: vec![ToolContent::text(format!("executed:{}", params.name))],
                is_error: false,
            })
        }
    }

    let env = ShortEnv::new("p5ui")?;
    write_test_mcp_policy(
        &env,
        "schema_version = 1\ndefault_action = \"deny\"\n[services.hardware]\nmode = \"prompt-user\"\n",
    )?;
    let sock = env.runtime_dir.join("hardware.sock");
    register_test_service_descriptor(&env, "hardware", &sock)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let listener = UnixIpcListener::bind(&sock)?;
    let handler = FakeHardwareForProxy {
        calls: Arc::clone(&calls),
    };
    let server = thread::spawn(move || {
        // 1. stage wipe (describe)
        // 2. stage espflash (describe)
        // 3. approve wipe (describe + call_tool)
        for _ in 0..3 {
            if let Ok((stream, peer)) = listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &handler);
            }
        }
    });

    let state = env.ui_state();

    // Even under mode = "allow", system_factory_wipe and espflash MUST stage high-risk cards!
    let wipe_staged = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "hardware".into(),
            tool: "system_factory_wipe".into(),
        },
        br#"{"confirm":"FACTORY_WIPE"}"#,
    );
    assert_eq!(wipe_staged.status, 200, "{}", wipe_staged.body);
    assert_eq!(wipe_staged.body["status"], json!("prompt_user_required"));
    assert_eq!(wipe_staged.body["approval"]["high_risk"], json!(true));
    assert_eq!(wipe_staged.body["approval"]["danger"], json!(true));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let flash_staged = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "hardware".into(),
            tool: "espflash".into(),
        },
        br#"{"confirm":"ESPFLASH"}"#,
    );
    assert_eq!(flash_staged.status, 200, "{}", flash_staged.body);
    assert_eq!(flash_staged.body["status"], json!("prompt_user_required"));
    assert_eq!(flash_staged.body["approval"]["high_risk"], json!(true));
    assert_eq!(flash_staged.body["approval"]["danger"], json!(true));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Explicit approval executes the staged hardware call.
    let card_id = wipe_staged.body["approval"]["id"]
        .as_str()
        .ok_or("missing wipe approval id")?;
    let approved = state.dispatch_api(
        ApiEndpoint::ApproveConfirm,
        &serde_json::to_vec(&json!({"id": card_id, "decision": "approve"}))?,
    );
    assert_eq!(approved.status, 200, "{}", approved.body);
    assert_eq!(approved.body["approval"]["status"], json!("approved"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = server.join();
    Ok(())
}

#[test]
fn workspace_preset_slug_validation_strict() {
    assert!(validate_workspace_slug("a").is_ok());
    assert!(validate_workspace_slug("daily-ops").is_ok());
    assert!(validate_workspace_slug("work_123-abc").is_ok());
    assert!(validate_workspace_slug(&"a".repeat(64)).is_ok());

    for bad in [
        "",
        &"a".repeat(65),
        "-leading-dash",
        "_leading_underscore",
        "Upper",
        "../escape",
        "a/b",
        "a\\b",
        "a..b",
        ".hidden",
        "has space",
        "slug.toml",
    ] {
        assert!(
            validate_workspace_slug(bad).is_err(),
            "expected slug '{bad}' to be rejected"
        );
    }
}

#[test]
fn workspace_presets_routes_and_list_delete_security() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let env = ShortEnv::new("wsp")?;
    let state = env.ui_state();

    // 1. Guard routing checks.
    let mode = TransportMode::UnixSocket;
    let list_route = route(
        &Request {
            method: Method::Get,
            target: "/api/mux/workspaces",
            host_header: None,
            origin_header: None,
            token_header: None,
            content_length_header: None,
            has_transfer_encoding: false,
        },
        mode,
    );
    assert_eq!(
        list_route,
        Ok(Route::Api {
            endpoint: ApiEndpoint::MuxWorkspacesList,
            body_length: 0,
        })
    );
    for (path, expected) in [
        ("/api/mux/workspaces/save", ApiEndpoint::MuxWorkspacesSave),
        (
            "/api/mux/workspaces/launch",
            ApiEndpoint::MuxWorkspacesLaunch,
        ),
        (
            "/api/mux/workspaces/delete",
            ApiEndpoint::MuxWorkspacesDelete,
        ),
    ] {
        let routed = route(
            &Request {
                method: Method::Post,
                target: path,
                host_header: None,
                origin_header: None,
                token_header: None,
                content_length_header: Some("2"),
                has_transfer_encoding: false,
            },
            mode,
        );
        assert_eq!(
            routed,
            Ok(Route::Api {
                endpoint: expected,
                body_length: 2,
            })
        );
    }

    // 2. Missing workspaces dir returns empty list.
    let empty = state.dispatch_api(ApiEndpoint::MuxWorkspacesList, b"");
    assert_eq!(empty.status, 200, "{}", empty.body);
    assert_eq!(empty.body["presets"], json!([]));

    // 3. Populate 0700 workspaces dir with valid 0600 presets + a symlink + a 0644 file.
    let ws_dir = env.config_dir.join("workspaces");
    ensure_secure_dir(&ws_dir)?;

    let ops_toml = r#"
schema_version = 1
label = "Daily Ops"
include = ["base-tools"]

[[sessions]]
title = "Backend"
host = "mini"

[[sessions]]
title = "Worker"
host = "mini"

[[sessions]]
title = "Logs"
host = "mini"

[[sessions]]
title = "Scratch"
"#;
    write_atomic_secure(&ws_dir.join("daily-ops.toml"), ops_toml.as_bytes())?;
    write_atomic_secure(
        &ws_dir.join("alpha.toml"),
        b"schema_version = 1\nlabel = \"Alpha\"\n",
    )?;

    // Symlink and loose-mode file must be ignored during list and refused on delete.
    let outside = env.root.join("outside.toml");
    write_atomic_secure(&outside, b"label = \"Outside\"\n")?;
    symlink(&outside, ws_dir.join("linked.toml"))?;

    let loose = ws_dir.join("loose.toml");
    write_atomic_secure(&loose, b"label = \"Loose\"\n")?;
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644))?;

    let listed = state.dispatch_api(ApiEndpoint::MuxWorkspacesList, b"");
    assert_eq!(listed.status, 200, "{}", listed.body);
    let presets = listed.body["presets"]
        .as_array()
        .ok_or("presets not an array")?;
    assert_eq!(presets.len(), 2, "{}", listed.body);
    assert_eq!(presets[0]["slug"], json!("alpha"));
    assert_eq!(presets[0]["label"], json!("Alpha"));
    assert_eq!(presets[0]["session_count"], json!(0));
    assert_eq!(presets[0]["host_summary"], json!(""));

    assert_eq!(presets[1]["slug"], json!("daily-ops"));
    assert_eq!(presets[1]["label"], json!("Daily Ops"));
    assert_eq!(presets[1]["include"], json!(["base-tools"]));
    assert_eq!(presets[1]["session_count"], json!(4));
    assert_eq!(presets[1]["host_summary"], json!("mini (3), local (1)"));
    assert_eq!(
        presets[1]["hosts"],
        json!([
            { "host": "mini", "count": 3 },
            { "host": "local", "count": 1 }
        ])
    );
    let warnings = listed.body["warnings"]
        .as_array()
        .ok_or("warnings not an array")?;
    assert_eq!(warnings.len(), 2, "expected symlink + loose warnings");

    // 4. Delete rejects traversal, symlinks, and loose files.
    let bad_slug = state.dispatch_api(
        ApiEndpoint::MuxWorkspacesDelete,
        br#"{"slug":"../outside"}"#,
    );
    assert_eq!(bad_slug.status, 400, "{}", bad_slug.body);

    let sym_del = state.dispatch_api(ApiEndpoint::MuxWorkspacesDelete, br#"{"slug":"linked"}"#);
    assert_eq!(sym_del.status, 400, "{}", sym_del.body);
    assert!(outside.exists(), "symlink target must not be deleted");

    let loose_del = state.dispatch_api(ApiEndpoint::MuxWorkspacesDelete, br#"{"slug":"loose"}"#);
    assert_eq!(loose_del.status, 400, "{}", loose_del.body);
    assert!(loose.exists(), "loose-mode file must not be deleted");

    let missing_del = state.dispatch_api(
        ApiEndpoint::MuxWorkspacesDelete,
        br#"{"slug":"nonexistent"}"#,
    );
    assert_eq!(missing_del.status, 404, "{}", missing_del.body);

    // 5. Delete succeeds on valid 0600 preset.
    let ok_del = state.dispatch_api(ApiEndpoint::MuxWorkspacesDelete, br#"{"slug":"alpha"}"#);
    assert_eq!(ok_del.status, 200, "{}", ok_del.body);
    assert_eq!(ok_del.body["deleted"], json!(true));
    assert!(!ws_dir.join("alpha.toml").exists());

    // 6. Loose workspaces directory fails closed.
    fs::set_permissions(&ws_dir, fs::Permissions::from_mode(0o755))?;
    let bad_dir = state.dispatch_api(ApiEndpoint::MuxWorkspacesList, b"");
    assert_eq!(bad_dir.status, 400, "{}", bad_dir.body);
    fs::set_permissions(&ws_dir, fs::Permissions::from_mode(0o700))?;

    Ok(())
}

#[test]
fn workspace_presets_save_and_launch_forward_to_mux_control_socket() -> Result<(), Box<dyn Error>> {
    use owo_ipc::{RpcRequest, RpcResponse, read_frame_bytes, write_frame};

    let env = ShortEnv::new("wsrpc")?;
    let sock = env.runtime_dir.join("mux-control.sock");
    write_atomic_secure(
        &ConfigFile::Component("mux".into()).path_in(&env.config_dir),
        format!("[mcp]\nsocket_path = \"{}\"\n", sock.display()).as_bytes(),
    )?;
    let state = env.ui_state();

    // 1. Offline Mux returns 503 with clear message.
    let offline_save = state.dispatch_api(
        ApiEndpoint::MuxWorkspacesSave,
        br#"{"slug":"daily-ops","label":"Daily Ops"}"#,
    );
    assert_eq!(offline_save.status, 503, "{}", offline_save.body);

    let offline_launch =
        state.dispatch_api(ApiEndpoint::MuxWorkspacesLaunch, br#"{"slug":"daily-ops"}"#);
    assert_eq!(offline_launch.status, 503, "{}", offline_launch.body);

    // 2. Invalid slug rejected with 400 before connecting.
    let bad_save = state.dispatch_api(ApiEndpoint::MuxWorkspacesSave, br#"{"slug":"../bad"}"#);
    assert_eq!(bad_save.status, 400, "{}", bad_save.body);

    // 3. Spin up fake Mux control.sock and verify ctl/call payloads for save_preset (with & without label) and launch_preset.
    let listener = UnixIpcListener::bind(&sock)?;
    let server = thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut stream, _peer)) = listener.accept_verified() {
                let raw = {
                    let mut reader = BufReader::new(&stream);
                    read_frame_bytes(&mut reader)
                };
                if let Ok(Some(bytes)) = raw
                    && let Ok(req) = serde_json::from_slice::<RpcRequest>(&bytes)
                {
                    let resp = RpcResponse::ok(
                        req.id,
                        json!({
                            "echo_method": req.method,
                            "echo_params": req.params,
                        }),
                    );
                    let _ = write_frame(&mut stream, &resp);
                }
            }
        }
    });

    let save_with_label = state.dispatch_api(
        ApiEndpoint::MuxWorkspacesSave,
        br#"{"slug":"daily-ops","label":"Daily Ops"}"#,
    );
    assert_eq!(save_with_label.status, 200, "{}", save_with_label.body);
    assert_eq!(save_with_label.body["echo_method"], json!("ctl/call"));
    assert_eq!(
        save_with_label.body["echo_params"],
        json!({
            "name": "save_preset",
            "arguments": { "slug": "daily-ops", "label": "Daily Ops" }
        })
    );

    // Blank label is omitted so OwO Mux does not reject an empty string.
    let save_no_label = state.dispatch_api(
        ApiEndpoint::MuxWorkspacesSave,
        br#"{"slug":"daily-ops","label":"   "}"#,
    );
    assert_eq!(save_no_label.status, 200, "{}", save_no_label.body);
    assert_eq!(
        save_no_label.body["echo_params"],
        json!({
            "name": "save_preset",
            "arguments": { "slug": "daily-ops" }
        })
    );

    let launch = state.dispatch_api(ApiEndpoint::MuxWorkspacesLaunch, br#"{"slug":"daily-ops"}"#);
    assert_eq!(launch.status, 200, "{}", launch.body);
    assert_eq!(
        launch.body["echo_params"],
        json!({
            "name": "launch_preset",
            "arguments": { "slug": "daily-ops" }
        })
    );

    let _ = server.join();
    Ok(())
}

#[test]
fn embedded_ui_includes_workspace_presets_controls() -> Result<(), Box<dyn Error>> {
    let app_js = embedded_asset("app.js").ok_or("missing embedded app.js")?;
    let text = std::str::from_utf8(app_js.bytes)?;
    for needle in [
        "Workspace Presets",
        "Save Current Workspace",
        "/api/mux/workspaces",
        "/api/mux/workspaces/save",
        "/api/mux/workspaces/launch",
        "/api/mux/workspaces/delete",
    ] {
        assert!(
            text.contains(needle),
            "expected embedded app.js to contain '{needle}'"
        );
    }
    Ok(())
}

#[test]
fn console_api_enforces_ui_guard_policy_rule036_redaction_and_pillar5_approvals()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("conapi")?;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&env.config_dir),
        br#"
schema_version = 1
default_action = "deny"

[services.macros]
mode = "prompt-user"
"#,
    )?;

    // Seed an audit.jsonl entry containing a sensitive key and a secret canary;
    // GET /api/console/stream MUST redact both to "[REDACTED]" and cap preview <= 512 B.
    let audit_dir = env.runtime_dir.join("mcp");
    fs::create_dir_all(&audit_dir)?;
    fs::set_permissions(&audit_dir, fs::Permissions::from_mode(0o700))?;
    let canary = format!("{}abcdefghijklmnop", "sk-ant-");
    let raw_audit = json!({
        "ts_ms": 1700000000000u64,
        "req_id": 7,
        "method": "command.invoke",
        "service_id": "macros",
        "command": "macros.run",
        "caller_origin": "HumanUi",
        "duration_ms": 2,
        "ok": true,
        "approval_state": "direct",
        "api_key": "super-secret-key",
        "note": canary,
        "preview": "x".repeat(700),
    });
    let mut audit_line = serde_json::to_string(&raw_audit)?;
    audit_line.push('\n');
    write_atomic_secure(&audit_dir.join("audit.jsonl"), audit_line.as_bytes())?;

    // 1. Verify loopback ui_guard enforces X-OwO-Token on /api/console/invoke & /api/console/stream.
    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?;
    let port = server.port();
    let token = server.token().to_owned();
    let srv_thread = thread::spawn(move || server.serve());

    let unauth = send_tcp_request(
        port,
        &format!(
            "POST /api/console/invoke HTTP/1.1\r\n\
Host: 127.0.0.1:{port}\r\n\
Origin: http://127.0.0.1:{port}\r\n\
Content-Length: 38\r\n\r\n\
{{\"command\":\"macros.run\",\"arguments\":{{}}}}"
        ),
    )?;
    assert_eq!(unauth.status, 403, "expected 403 without token");

    let stream_resp = send_tcp_request(
        port,
        &format!(
            "GET /api/console/stream HTTP/1.1\r\n\
Host: 127.0.0.1:{port}\r\n\
Origin: http://127.0.0.1:{port}\r\n\
X-OwO-Token: {token}\r\n\r\n"
        ),
    )?;
    assert_eq!(stream_resp.status, 200, "stream failed");
    let stream_body_str = std::str::from_utf8(&stream_resp.body)?;
    assert!(
        !stream_body_str.contains("super-secret-key") && !stream_body_str.contains(&canary),
        "RULE-036 violation: secret leaked in /api/console/stream"
    );
    assert!(stream_body_str.contains("[REDACTED]"));

    let stream_json: Value = serde_json::from_str(stream_body_str)?;
    let preview = stream_json["entries"][0]["preview"]
        .as_str()
        .ok_or("missing preview")?;
    assert!(
        preview.len() <= 512,
        "preview exceeded 512 B: {}",
        preview.len()
    );

    // Shut down loopback server cleanly.
    let _ = send_tcp_request(
        port,
        &format!(
            "POST /api/bye HTTP/1.1\r\n\
Host: 127.0.0.1:{port}\r\n\
Origin: http://127.0.0.1:{port}\r\n\
X-OwO-Token: {token}\r\n\
Content-Length: 2\r\n\r\n{{}}"
        ),
    );
    let _ = srv_thread.join();

    // 2. Direct dispatch checks: RULE-036 secret rejection, policy denial, and Pillar 5 approval staging.
    let state = env.ui_state();

    // RULE-036 secret canary in arguments is rejected without echoing canary.
    let canary_body = serde_json::to_vec(&json!({
        "command": "macros.run",
        "arguments": { "note": canary }
    }))?;
    let rejected_reply = state.dispatch_api(ApiEndpoint::ConsoleInvoke, &canary_body);
    assert_eq!(rejected_reply.status, 400);
    assert_eq!(rejected_reply.body["code"], json!("SECRET_REJECTED"));
    assert!(!rejected_reply.body.to_string().contains(&canary));

    // Invalid / shell-like command name is rejected fail-closed.
    let shell_reply = state.dispatch_api(
        ApiEndpoint::ConsoleInvoke,
        br#"{"command":"sh -c id","arguments":{}}"#,
    );
    assert_eq!(shell_reply.status, 400, "{}", shell_reply.body);

    // Disabled service (`speak` defaults to off) returns 403 POLICY_DENIED.
    let denied_reply = state.dispatch_api(
        ApiEndpoint::ConsoleInvoke,
        br#"{"command":"speak.status","arguments":{}}"#,
    );
    assert_eq!(denied_reply.status, 403, "{}", denied_reply.body);
    assert_eq!(denied_reply.body["code"], json!("POLICY_DENIED"));

    // `prompt-user` service (`macros`) stages a Pillar 5 Micro-Approval Card and returns 202 APPROVAL_REQUIRED.
    let staged_reply = state.dispatch_api(
        ApiEndpoint::ConsoleInvoke,
        br#"{"command":"macros.run","arguments":{"id":"demo"}}"#,
    );
    assert_eq!(staged_reply.status, 202, "{}", staged_reply.body);
    assert_eq!(staged_reply.body["code"], json!("APPROVAL_REQUIRED"));
    assert_eq!(staged_reply.body["ui_surface"], json!("approve"));
    assert!(
        staged_reply.body["approval_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("apr_"))
    );

    Ok(())
}

#[test]
fn ui_theme_fanout_and_console_invoke_route_through_owod_and_gap2_prefers_canonical_mux_socket()
-> Result<(), Box<dyn Error>> {
    use owo_ctl::{
        CtlUnixListener, Envelope, HelloSnapshot, MAX_FRAME_BYTES, ThemePreset, negotiate_hello,
        read_frame, write_frame as ctl_write_frame,
    };

    let env = ShortEnv::new("uifnout")?;

    // Spin up mock owod.sock handling `theme.set` and `command.invoke` (verifying `origin:ui`).
    let owod_sock = env.runtime_dir.join("owod.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let seen_caps: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_theme: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let seen_caps_bg = Arc::clone(&seen_caps);
    let seen_theme_bg = Arc::clone(&seen_theme);

    let server = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _peer)) = listener.accept_verified() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                if let Ok(Envelope::Req { id, method, params }) =
                    read_frame(&mut stream, MAX_FRAME_BYTES)
                    && method == "hello"
                    && let Ok(hello_params) =
                        serde_json::from_value::<owo_ctl::HelloParams>(Value::Object(params))
                {
                    if let Ok(mut g) = seen_caps_bg.lock() {
                        *g = hello_params.capabilities.clone();
                    }
                    if let Ok(hello_res) = negotiate_hello(
                        &owo_ctl::ServerConfig::default(),
                        &hello_params,
                        "ses_0123456789abcdef".to_owned(),
                        HelloSnapshot {
                            theme_preset: ThemePreset::OwoBrass,
                            config_rev: 1,
                        },
                    ) && let Ok(Value::Object(res_map)) = serde_json::to_value(hello_res)
                    {
                        let _ = ctl_write_frame(
                            &mut stream,
                            &Envelope::ResOk {
                                id,
                                result: res_map,
                            },
                            MAX_FRAME_BYTES,
                        );
                    }
                }
                if let Ok(Envelope::Req { id, method, params }) =
                    read_frame(&mut stream, MAX_FRAME_BYTES)
                {
                    match method.as_str() {
                        "theme.set" => {
                            if let Some(p) = params.get("preset").and_then(Value::as_str)
                                && let Ok(mut g) = seen_theme_bg.lock()
                            {
                                *g = Some(p.to_owned());
                            }
                            if let Value::Object(res_map) = json!({
                                "preset": "nord",
                                "generation": 2,
                                "notified_services": ["mux", "speak"]
                            }) {
                                let _ = ctl_write_frame(
                                    &mut stream,
                                    &Envelope::ResOk {
                                        id,
                                        result: res_map,
                                    },
                                    MAX_FRAME_BYTES,
                                );
                            }
                        }
                        "command.invoke" => {
                            if let Value::Object(res_map) = json!({
                                "command": "speak.health",
                                "service_id": "speak",
                                "duration_ms": 1,
                                "output": { "status": "healthy" }
                            }) {
                                let _ = ctl_write_frame(
                                    &mut stream,
                                    &Envelope::ResOk {
                                        id,
                                        result: res_map,
                                    },
                                    MAX_FRAME_BYTES,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    let state = env.ui_state();
    let theme_reply = state.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"nord"}"#);
    assert_eq!(theme_reply.status, 200, "{}", theme_reply.body);
    assert_eq!(theme_reply.body["active_preset"], json!("nord"));

    let invoke_reply = state.dispatch_api(
        ApiEndpoint::ConsoleInvoke,
        br#"{"command":"speak.health","arguments":{}}"#,
    );
    assert_eq!(invoke_reply.status, 200, "{}", invoke_reply.body);
    assert_eq!(invoke_reply.body["output"]["status"], json!("healthy"));

    let _ = server.join();
    assert_eq!(
        seen_theme.lock().map_err(|_| "lock poisoned")?.as_deref(),
        Some("nord")
    );
    assert!(
        seen_caps
            .lock()
            .map_err(|_| "lock poisoned")?
            .iter()
            .any(|c| c == "origin:ui"),
        "expected owod hello to advertise origin:ui for CallerOrigin::HumanUi"
    );

    // Verify GAP-2: canonical `<runtime_dir>/mux/control.sock` takes priority over 1-release compat `../owo-mux/control.sock`.
    {
        use owo_ipc::{RpcRequest, RpcResponse, read_frame_bytes, write_frame};

        let gap_env = ShortEnv::new("gap2")?;
        let canonical_sock = gap_env.runtime_dir.join("mux").join("control.sock");
        let compat_sock = gap_env.root.join("owo-mux").join("control.sock");
        let canonical_listener = UnixIpcListener::bind(&canonical_sock)?;
        let _compat_listener = UnixIpcListener::bind(&compat_sock)?;

        let canonical_hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_bg = Arc::clone(&canonical_hit);
        let mux_srv = thread::spawn(move || {
            if let Ok((mut stream, _peer)) = canonical_listener.accept_verified() {
                hit_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                let mut reader = std::io::BufReader::new(stream.try_clone().ok()?);
                if let Ok(Some(raw)) = read_frame_bytes(&mut reader)
                    && let Ok(req) = serde_json::from_slice::<RpcRequest>(&raw)
                {
                    let resp = RpcResponse::ok(req.id, json!({ "source": "canonical" }));
                    let _ = write_frame(&mut stream, &resp);
                }
            }
            Some(())
        });

        let gap_state = gap_env.ui_state();
        let reply = gap_state.dispatch_api(ApiEndpoint::MuxTool("get_state"), b"{}");
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(reply.body["source"], json!("canonical"));
        let _ = mux_srv.join();
        assert!(
            canonical_hit.load(std::sync::atomic::Ordering::SeqCst),
            "expected GAP-2 canonical mux/control.sock to take priority over owo-mux/control.sock"
        );
    }

    // Verify embedded UI assets contain the Control Console panel and endpoints.
    let app_js = embedded_asset("app.js").ok_or("missing embedded app.js")?;
    let text = std::str::from_utf8(app_js.bytes)?;
    for needle in [
        "Control Console / Mini-Terminal",
        "/api/console/stream",
        "/api/console/invoke",
        "Interactive Send",
        "Open Approval Card (owo ui approve)",
    ] {
        assert!(
            text.contains(needle),
            "expected embedded app.js to contain '{needle}'"
        );
    }

    Ok(())
}

struct MockDropInRoomService {
    calls: Arc<AtomicUsize>,
}

impl ServiceHandler for MockDropInRoomService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "room".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "room".into(),
            version: "0.1.0".into(),
            uptime_secs: 10,
            details: json!({}),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "room".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "owo_room_get_state".into(),
                description: "Get room lighting state".into(),
                input_schema: json!({ "type": "object" }),
                read_only: true,
                destructive: false,
                safety_kill_switch: false,
            }],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "service": "room",
            "tool": params.name,
            "scene": "focus",
        });
        Ok(ToolCallResult {
            content: vec![ToolContent::text(payload.to_string())],
            is_error: false,
        })
    }
}

#[test]
fn ui_svc_proxy_resolves_drop_in_manifest_direct_socket() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("rm99")?;
    let share_dir = env.root.join("share");
    let bin_dir = env.root.join("bin");
    ensure_secure_dir(&share_dir)?;
    ensure_secure_dir(&bin_dir)?;

    let room_bin = bin_dir.join("owo-room");
    fs::write(&room_bin, b"#!/bin/sh\n")?;
    fs::set_permissions(&room_bin, fs::Permissions::from_mode(0o700))?;

    let manifest = json!({
        "schema_version": 1,
        "service_id": "room",
        "display_name": "OwO Room",
        "binary_path": room_bin.to_string_lossy(),
        "direct_socket": "room/control.sock",
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "room",
            "bundle_id": "dev.constdecimalserrno.owo-room"
        }
    });
    write_atomic_secure(
        &share_dir.join("room.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;

    write_atomic_secure(
        &env.config_dir.join("owo.toml"),
        b"schema_version = 1\n\n[security]\nrequire_signed_components = false\n",
    )?;
    write_atomic_secure(
        &env.config_dir.join("mcp-policy.toml"),
        b"schema_version = 1\ndefault_action = \"deny\"\n\n[services.room]\nmode = \"read-only\"\n",
    )?;

    let room_sock = env.runtime_dir.join("room").join("control.sock");
    if let Some(parent) = room_sock.parent() {
        ensure_secure_dir(parent)?;
    }
    let listener = UnixIpcListener::bind(&room_sock)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = Arc::clone(&calls);
    let srv = thread::spawn(move || {
        let handler = MockDropInRoomService { calls: calls_bg };
        if let Ok((stream, peer)) = listener.accept_verified() {
            let _ = serve_rpc_connection(stream, &peer, &handler);
        }
    });

    let state = env
        .ui_state()
        .with_manifest_share_dirs(vec![share_dir.clone()]);
    let reply = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "room".into(),
            tool: "get_state".into(),
        },
        b"{}",
    );
    assert_eq!(
        reply.status, 200,
        "expected 200 for drop-in room tool: {}",
        reply.body
    );
    assert!(
        reply.body["content"][0]["text"].as_str().is_some_and(|t| t
            .contains("\"service\":\"room\"")
            && t.contains("\"scene\":\"focus\"")),
        "expected room payload in content[0].text: {}",
        reply.body
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = srv.join();

    // Flip [services.room] to off -> must return 403 fail-closed.
    write_atomic_secure(
        &env.config_dir.join("mcp-policy.toml"),
        b"schema_version = 1\ndefault_action = \"allow\"\n\n[services.room]\nmode = \"deny\"\n",
    )?;
    let denied = state.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "room".into(),
            tool: "get_state".into(),
        },
        b"{}",
    );
    assert_eq!(
        denied.status, 403,
        "expected 403 when [services.room] is off: {}",
        denied.body
    );

    Ok(())
}

#[test]
fn owo_room_icon_served_over_http_and_resolved_in_shell_nav() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("rm101")?;
    let share_dir = env.root.join("share");
    let bin_dir = env.root.join("bin");
    ensure_secure_dir(&share_dir)?;
    ensure_secure_dir(&bin_dir)?;

    let room_bin = bin_dir.join("owo-room");
    fs::write(&room_bin, b"#!/bin/sh\n")?;
    fs::set_permissions(&room_bin, fs::Permissions::from_mode(0o700))?;

    let manifest = json!({
        "schema_version": 1,
        "service_id": "room",
        "display_name": "OwO Room",
        "binary_path": room_bin.to_string_lossy(),
        "direct_socket": "room/control.sock",
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "room",
            "bundle_id": "dev.constdecimalserrno.owo-room"
        }
    });
    write_atomic_secure(
        &share_dir.join("room.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    write_atomic_secure(
        &env.config_dir.join("owo.toml"),
        b"schema_version = 1\n\n[security]\nrequire_signed_components = false\n",
    )?;

    let state = env.ui_state().with_manifest_share_dirs(vec![share_dir]);
    let sock_path = env.runtime_dir.join("ui.sock");
    let server = UiUnixServer::bind(&sock_path, state, Duration::from_secs(10))?;
    let sock_for_client = sock_path.clone();
    let handle = thread::spawn(move || server.serve());

    for icon_url in [
        "/icons/owo-room.svg",
        "/icons/owo-engine.svg",
        "/icons/owo-pixel.svg",
    ] {
        let req = format!("GET {icon_url} HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n");
        let r_icon = send_unix_request(&sock_for_client, &req)?;
        assert_eq!(r_icon.status, 200, "expected 200 for {icon_url}");
        assert_eq!(
            r_icon.header("content-type"),
            Some("image/svg+xml; charset=utf-8")
        );
        assert_eq!(r_icon.header("content-security-policy"), Some(STRICT_CSP));
        assert!(std::str::from_utf8(&r_icon.body)?.contains("<svg"));
    }

    let r_nav = send_unix_request(
        &sock_for_client,
        "GET /api/shell/nav HTTP/1.1\r\nHost: owo-ui\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(r_nav.status, 200);
    let nav = r_nav.json()?;
    let room_entry = nav["products"]
        .as_array()
        .and_then(|arr| arr.iter().find(|p| p["surface"] == "room"))
        .ok_or("expected room product entry in /api/shell/nav")?;
    assert_eq!(room_entry["icon"], "/icons/owo-room.svg");

    let r_bye = send_unix_request(
        &sock_for_client,
        "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    assert_eq!(r_bye.status, 200);

    let join_res = handle.join().map_err(|_| "unix server panicked")?;
    join_res.map_err(|e| format!("unix server error: {e}"))?;
    Ok(())
}

#[test]
fn master_shell_js_badge_sync_focus_polling_and_console_drawer() -> Result<(), Box<dyn Error>> {
    let owo_ui_js = std::str::from_utf8(
        embedded_asset("ui-kit/owo-ui.js")
            .ok_or("missing owo-ui.js")?
            .bytes,
    )?;
    let app_js = std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;

    let harness = r#"
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

class FakeElement {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.attributes = {};
    this.dataset = {};
    this.listeners = {};
    this.className = '';
    this.id = '';
    this.textContent = '';
    this.value = '';
    this.hidden = false;
    this.parentNode = null;
    this.classList = {
      add: (...cls) => {
        const set = new Set(this.className.split(/\s+/).filter(Boolean));
        for (const c of cls) set.add(c);
        this.className = Array.from(set).join(' ');
      },
      remove: (...cls) => {
        const set = new Set(this.className.split(/\s+/).filter(Boolean));
        for (const c of cls) set.delete(c);
        this.className = Array.from(set).join(' ');
      },
      toggle: (c, force) => {
        const has = this.classList.contains(c);
        const want = force === undefined ? !has : Boolean(force);
        if (want) this.classList.add(c); else this.classList.remove(c);
      },
      contains: (c) => this.className.split(/\s+/).filter(Boolean).includes(c),
    };
  }
  get firstChild() { return this.children[0] || null; }
  get firstElementChild() { return this.children[0] || null; }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  insertBefore(child, ref) {
    child.parentNode = this;
    const idx = ref ? this.children.indexOf(ref) : -1;
    if (idx >= 0) this.children.splice(idx, 0, child);
    else this.children.push(child);
    return child;
  }
  removeChild(child) {
    const i = this.children.indexOf(child);
    if (i >= 0) { this.children.splice(i, 1); child.parentNode = null; }
    return child;
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k === 'id') this.id = String(v);
    if (k.startsWith('data-')) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = String(v);
    }
  }
  getAttribute(k) {
    if (k === 'id') return this.id || null;
    return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null;
  }
  removeAttribute(k) { delete this.attributes[k]; }
  addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
  dispatchEvent(ev) {
    const type = typeof ev === 'string' ? ev : ev.type;
    for (const fn of this.listeners[type] || []) fn(ev);
  }
  click() { this.dispatchEvent({ type: 'click', preventDefault() {} }); }
  focus() { document.activeElement = this; }
  contains(node) {
    if (node === this) return true;
    return this.children.some((c) => c.contains(node));
  }
  walk(out = []) {
    out.push(this);
    for (const c of this.children) c.walk(out);
    return out;
  }
  querySelectorAll(sel) {
    const all = this.walk().slice(1);
    if (sel.startsWith('.')) {
      const cls = sel.slice(1);
      return all.filter((n) => n.classList.contains(cls));
    }
    if (sel.startsWith('#')) {
      const id = sel.slice(1);
      return all.filter((n) => n.id === id);
    }
    const m = /^\[data-owo-nav-surface="([^"]+)"\]$/.exec(sel);
    if (m) {
      return all.filter((n) => n.dataset.owoNavSurface === m[1]);
    }
    return [];
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

const body = new FakeElement('body');
const topbarActions = new FakeElement('div');
topbarActions.id = 'owo-topbar-actions';
topbarActions.className = 'owo-topbar-actions';
const consoleToggleBtn = new FakeElement('button');
consoleToggleBtn.id = 'owo-console-toggle-btn';
topbarActions.appendChild(consoleToggleBtn);
const navEl = new FakeElement('nav');
navEl.id = 'owo-nav';
const mainEl = new FakeElement('main');
mainEl.id = 'owo-main';
const drawerEl = new FakeElement('aside');
drawerEl.id = 'owo-console-drawer';
drawerEl.hidden = true;
const transportPill = new FakeElement('span');
transportPill.id = 'owo-transport-pill';
body.appendChild(topbarActions);
body.appendChild(navEl);
body.appendChild(mainEl);
body.appendChild(drawerEl);
body.appendChild(transportPill);

const docListeners = {};
const document = {
  body,
  title: '',
  hidden: false,
  activeElement: null,
  documentElement: {
    dataset: { owoSurface: 'overview', owoTheme: 'owo_brass' },
    dispatchEvent() {},
  },
  createElement: (tag) => new FakeElement(tag),
  getElementById: (id) => body.walk().find((n) => n.id === id) || null,
  querySelector: (sel) => body.querySelector(sel),
  querySelectorAll: (sel) => body.querySelectorAll(sel),
  addEventListener: (ev, fn) => { (docListeners[ev] ||= []).push(fn); },
  removeEventListener: () => {},
};

let navPollCb = null;
let navPayload = {
  active_profile: 'default',
  owod_connected: true,
  pending_approvals: 0,
  products: [
    { service_id: 'mux', surface: 'mux', label: 'OwO Mux', icon: '/icons/owo-mux.svg', description: 'Mux', status_badge: 'running', panel_kind: 'builtin', tools: [], state_entries: [] },
    { service_id: 'speak', surface: 'speak', label: 'OwO Speak', icon: '/icons/owo-speak.svg', description: 'Speak', status_badge: 'idle', panel_kind: 'builtin', tools: [], state_entries: [] },
    { service_id: 'print', surface: 'print', label: 'OwO Print', icon: '/icons/owo-print.svg', description: 'Print', status_badge: 'busy', panel_kind: 'builtin', tools: [], state_entries: [] },
    { service_id: 'room', surface: 'room', label: 'OwO Room', icon: '/icons/owo-room.svg', description: 'Room', status_badge: 'running', panel_kind: 'schema_rpc', source: 'manifest', tools: [], state_entries: [] },
  ],
};

let lastHistoryUrl = '/overview';
const windowObj = {
  Element: FakeElement,
  document,
  location: { protocol: 'owo-ui:', hostname: 'owo-ui', pathname: '/overview', search: '', hash: '' },
  history: { replaceState: (_s, _t, url) => { lastHistoryUrl = url; } },
  setInterval: (fn) => { navPollCb = fn; return 1; },
  clearInterval: () => {},
  setTimeout,
  clearTimeout,
  addEventListener: () => {},
};

const ctx = vm.createContext({
  window: windowObj,
  globalThis: windowObj,
  document,
  Element: FakeElement,
  location: windowObj.location,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  CustomEvent: function CustomEvent(type, init) { this.type = type; this.detail = init && init.detail; },
  fetch: async (path) => {
    let payload = {};
    if (path === '/api/shell/nav') payload = navPayload;
    else if (path === '/api/theme') payload = { active_preset: 'owo_brass', presets: [{ id: 'owo_brass', label: 'OwO Brass', appearance: 'dark' }] };
    else if (path === '/api/status') payload = { ok: true };
    else if (path === '/api/config') payload = { effective: { active_profile: 'default', theme: { font_size_pt: 13 } }, diagnostics: [] };
    else if (path === '/api/mux/apps') payload = { apps: {} };
    else if (path === '/api/mux/workspaces') payload = { presets: [] };
    else if (path === '/api/mcp/doctor') payload = { policy_valid: true, service_tiers: [] };
    else if (path === '/api/approve/list') payload = { approvals: [] };
    else if (path === '/api/setup/status') payload = { ready: true, components: [], suites: [], tcc_permissions: [], agent_registrations: [], summary_checks: [] };
    else if (path === '/api/console/stream') payload = {
      owod_connected: true,
      entries: [],
      abilities: [{ command: 'speak.health', description: 'Check Speak health', risk_tier: 'read_only' }],
    };
    return { ok: true, status: 200, text: async () => JSON.stringify(payload) };
  },
  console,
});

vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx, { filename: 'owo-ui.js' });
vm.runInContext(fs.readFileSync(process.argv[3], 'utf8'), ctx, { filename: 'app.js' });

async function flush() {
  for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r));
}

(async () => {
  for (const fn of docListeners.DOMContentLoaded || []) fn();
  await flush();

  // 1. Badge & document.title sync across Overview, Mux, Speak, Print, Room
  assert.strictEqual(document.title, 'OwO Control — Overview');
  let badge = topbarActions.querySelector('.owo-product-badge');
  assert(badge, 'expected top-right .owo-product-badge on Overview');
  assert.strictEqual(badge.querySelector('.owo-product-badge-icon').getAttribute('src'), '/icons/owo-line.svg');

  const clickNav = async (surface) => {
    const btn = navEl.querySelector(`[data-owo-nav-surface="${surface}"]`);
    assert(btn, `missing nav button for ${surface}`);
    btn.click();
    await flush();
  };

  for (const [surface, label, icon] of [
    ['mux', 'OwO Mux', '/icons/owo-mux.svg'],
    ['speak', 'OwO Speak', '/icons/owo-speak.svg'],
    ['print', 'OwO Print', '/icons/owo-print.svg'],
    ['room', 'OwO Room', '/icons/owo-room.svg'],
  ]) {
    await clickNav(surface);
    assert.strictEqual(document.title, `OwO Control — ${label}`);
    assert.strictEqual(document.documentElement.dataset.owoSurface, surface);
    assert.strictEqual(lastHistoryUrl, `/${surface}`);
    const badges = topbarActions.querySelectorAll('.owo-product-badge');
    assert.strictEqual(badges.length, 1, 'must never duplicate product badge');
    assert.strictEqual(badges[0].querySelector('.owo-product-badge-title').textContent, label);
    assert.strictEqual(badges[0].querySelector('.owo-product-badge-icon').getAttribute('src'), icon);
  }

  // 2. 3s nav polling preserves focus when unchanged AND restores focus when updated
  await clickNav('overview');
  const speakNavBtn = navEl.querySelector('[data-owo-nav-surface="speak"]');
  speakNavBtn.focus();
  assert.strictEqual(document.activeElement, speakNavBtn);
  assert(typeof navPollCb === 'function', 'expected 3s poll callback');
  navPollCb();
  await flush();
  assert.strictEqual(document.activeElement, speakNavBtn, 'unchanged poll must not replace focused nav button');

  navPayload = JSON.parse(JSON.stringify(navPayload));
  navPayload.pending_approvals = 2;
  navPollCb();
  await flush();
  assert(document.activeElement && document.activeElement.dataset.owoNavSurface === 'speak', 'changed poll must restore focus to same nav surface');

  // 3. Console drawer works outside config, updates #owo-console-spec-hint live, and zero duplicate IDs on config
  consoleToggleBtn.click();
  await flush();
  assert.strictEqual(drawerEl.hidden, false);
  const sendBtn = drawerEl.walk().find((n) => n.tagName === 'BUTTON' && n.textContent === 'Interactive Send');
  assert(sendBtn, 'expected Interactive Send button in drawer');
  sendBtn.click();
  await flush();
  const cmdInput = drawerEl.walk().find((n) => n.tagName === 'INPUT' && n.getAttribute('list') === 'owo-console-abilities');
  assert(cmdInput, 'expected command input in drawer after Interactive Send click');
  const specHint = drawerEl.querySelector('#owo-console-spec-hint');
  assert(specHint && specHint.hidden === true, 'spec hint starts hidden');
  cmdInput.value = 'speak.health';
  cmdInput.dispatchEvent({ type: 'input' });
  assert.strictEqual(specHint.hidden, false);
  assert(specHint.textContent.includes('Check Speak health'));

  await clickNav('config');
  const datalists = body.querySelectorAll('#owo-console-abilities');
  assert.strictEqual(datalists.length, 1, 'must never have duplicate #owo-console-abilities IDs on config');

  console.log('MASTER_SHELL_JS_OK');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"#;

    let tmp_dir = std::env::temp_dir().join(format!("owo-shell-js-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let ui_path = tmp_dir.join("owo-ui.js");
    let app_path = tmp_dir.join("app.js");
    let harness_path = tmp_dir.join("harness.js");
    std::fs::write(&ui_path, owo_ui_js)?;
    std::fs::write(&app_path, app_js)?;
    std::fs::write(&harness_path, harness)?;

    let out = std::process::Command::new("node")
        .arg(&harness_path)
        .arg(&ui_path)
        .arg(&app_path)
        .output()?;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        out.status.success(),
        "node master shell harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("MASTER_SHELL_JS_OK"),
        "missing MASTER_SHELL_JS_OK marker"
    );
    Ok(())
}

#[test]
fn ui_overhaul_6_tabs_embedded_contract_color_slots_and_defaults() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("ui132")?;
    let state = UiAppState::new(env.config_dir.clone(), env.runtime_dir.clone(), Vec::new());

    // 1. AF_UNIX server emits data-owo-embedded="true" for all 6 core tabs by default.
    let sock_path = env.runtime_dir.join("ui132.sock");
    let unix_server = UiUnixServer::bind(&sock_path, state.clone(), Duration::from_secs(5))?;
    let unix_handle = thread::spawn(move || unix_server.serve());

    for surface in CORE_SURFACES {
        let resp = send_unix_request(
            &sock_path,
            &format!("GET /{surface} HTTP/1.1\r\nHost: owo-ui\r\n\r\n"),
        )?;
        assert_eq!(resp.status, 200, "AF_UNIX GET /{surface} failed");
        let html = String::from_utf8(resp.body)?;
        assert!(
            html.contains("data-owo-embedded=\"true\""),
            "AF_UNIX GET /{surface} must emit data-owo-embedded=\"true\""
        );
        assert!(
            html.contains(&format!("data-owo-surface=\"{surface}\"")),
            "AF_UNIX GET /{surface} missing surface attribute"
        );
    }

    // Explicit ?embedded=0 opts out cleanly on AF_UNIX.
    let opt_out = send_unix_request(
        &sock_path,
        "GET /config?embedded=0 HTTP/1.1\r\nHost: owo-ui\r\n\r\n",
    )?;
    assert_eq!(opt_out.status, 200);
    assert!(!String::from_utf8(opt_out.body)?.contains("data-owo-embedded=\"true\""));

    let bye_unix = send_unix_request(
        &sock_path,
        "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\n\r\n{}",
    )?;
    assert_eq!(bye_unix.status, 200);
    unix_handle
        .join()
        .map_err(|_| "unix ui server panicked")??;

    // 2. Loopback server omits data-owo-embedded by default, emits it for ?embedded=1 and X-OwO-Embedded: true.
    let server = UiLoopbackServer::bind_ephemeral(state, Duration::from_secs(5))?;
    let port = server.port();
    let token = server.token().to_string();
    let handle = thread::spawn(move || server.serve());

    let standalone = send_tcp_request(
        port,
        &format!("GET /console HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )?;
    assert_eq!(standalone.status, 200);
    let standalone_html = String::from_utf8(standalone.body)?;
    assert!(!standalone_html.contains("data-owo-embedded=\"true\""));
    assert!(standalone_html.contains("data-owo-surface=\"console\""));

    let embedded_q = send_tcp_request(
        port,
        &format!("GET /config?embedded=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )?;
    assert_eq!(embedded_q.status, 200);
    assert!(String::from_utf8(embedded_q.body)?.contains("data-owo-embedded=\"true\""));

    let embedded_hdr = send_tcp_request(
        port,
        &format!(
            "GET /overview HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Embedded: true\r\n\r\n"
        ),
    )?;
    assert_eq!(embedded_hdr.status, 200);
    assert!(String::from_utf8(embedded_hdr.body)?.contains("data-owo-embedded=\"true\""));

    // 3. /api/shell/nav exposes all 6 core tabs including console.
    let nav_resp = send_tcp_request(
        port,
        &format!(
            "GET /api/shell/nav HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\n\r\n"
        ),
    )?;
    assert_eq!(nav_resp.status, 200);
    let nav_json: Value = serde_json::from_slice(&nav_resp.body)?;
    let core_ids: Vec<&str> = nav_json["core_views"]
        .as_array()
        .ok_or("missing core_views")?
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert_eq!(
        core_ids,
        vec![
            "overview", "config", "approve", "install", "setup", "console"
        ]
    );

    // 4. Persist color_overrides, ambient_preset, and defaults via POST /api/config/set, then unset.
    for (key, val) in [
        ("theme.color_overrides.canvas_bg", json!("#111215")),
        ("theme.ambient_preset", json!("watchmaker_orbital_arcs")),
        (
            "defaults.default_coding_agent",
            json!("claude --model opus"),
        ),
        ("defaults.default_model", json!("claude-opus-4-6")),
    ] {
        let payload = serde_json::to_string(&json!({ "file": "owo", "key": key, "value": val }))?;
        let resp = send_tcp_request(
            port,
            &format!(
                "POST /api/config/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            ),
        )?;
        assert_eq!(resp.status, 200, "set {key} failed");
    }

    let theme_resp = send_tcp_request(
        port,
        &format!(
            "GET /api/theme HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\n\r\n"
        ),
    )?;
    assert_eq!(theme_resp.status, 200);
    let theme_json: Value = serde_json::from_slice(&theme_resp.body)?;
    assert_eq!(theme_json["color_overrides"]["canvas_bg"], "#111215");
    assert_eq!(theme_json["ambient_preset"], "watchmaker_orbital_arcs");
    assert_eq!(theme_json["color_slots"].as_array().map(Vec::len), Some(24));
    assert_eq!(
        theme_json["ambient_presets"].as_array().map(Vec::len),
        Some(6)
    );

    // Unset color_overrides via value: null
    let unset_payload = serde_json::to_string(
        &json!({ "file": "owo", "key": "theme.color_overrides", "value": null }),
    )?;
    let unset_resp = send_tcp_request(
        port,
        &format!(
            "POST /api/config/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: {}\r\n\r\n{unset_payload}",
            unset_payload.len()
        ),
    )?;
    assert_eq!(unset_resp.status, 200);

    let theme_after = send_tcp_request(
        port,
        &format!(
            "GET /api/theme HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\n\r\n"
        ),
    )?;
    assert_eq!(theme_after.status, 200);
    let theme_after_json: Value = serde_json::from_slice(&theme_after.body)?;
    assert_eq!(
        theme_after_json["color_overrides"]
            .as_object()
            .map(|m| m.len()),
        Some(0)
    );

    let bye = send_tcp_request(
        port,
        &format!(
            "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(bye.status, 200);
    handle.join().map_err(|_| "loopback server panicked")??;
    Ok(())
}
