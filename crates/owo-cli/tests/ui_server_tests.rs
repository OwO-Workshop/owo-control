use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::ui_api::UiAppState;
use owo_cli::ui_approvals::{ApprovalDecision, ApprovalKind, ApprovalStatus, ApprovalStore};
use owo_cli::ui_assets::{embedded_asset, render_index_html};
use owo_cli::ui_guard::{
    Denial, MAX_BODY_BYTES, Method, Request, STRICT_CSP, TransportMode, UiSurface,
    check_json_depth, route, tokens_match, validate_loopback_addr,
};
use owo_cli::ui_http::{UiLoopbackServer, UiUnixServer};
use owo_config::{ConfigFile, ensure_secure_dir, write_atomic_secure};
use owo_ipc::connect_verified;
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
        UiAppState::new(
            self.config_dir.clone(),
            self.runtime_dir.clone(),
            vec![self.apps_dir.clone()],
        )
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

    // Strict 7-surface enum
    for s in [
        "config", "mux", "speak", "hardware", "harness", "install", "approve",
    ] {
        assert!(UiSurface::parse(s).is_some(), "expected surface {s}");
    }
    for bad in ["", "evil", "../etc", "settings", "CONFIG"] {
        assert!(
            UiSurface::parse(bad).is_none(),
            "unexpectedly accepted {bad}"
        );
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

    let html_cfg = render_index_html(UiSurface::Config, "owo_brass");
    assert!(html_cfg.contains("data-owo-theme=\"owo_brass\""));
    assert!(html_cfg.contains("data-owo-surface=\"config\""));
    assert!(!html_cfg.contains("meta name=\"owo-token\""));
    assert!(!html_cfg.contains("http://") && !html_cfg.contains("https://"));

    let html_approve = render_index_html(UiSurface::Approve, "nord");
    assert!(html_approve.contains("data-owo-surface=\"approve\""));
    assert!(html_approve.contains("data-owo-theme=\"nord\""));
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

    // 7. Direct /api/config/set refuses mcp-policy (must stage Micro-Approval Card!)
    let bad_pol = serde_json::to_string(&json!({
        "file": "mcp-policy",
        "key": "services.control.mode",
        "value": "allow"
    }))?;
    let r_pol_refuse = send_tcp_request(
        port,
        &format!(
            "POST /api/config/set HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_pol}",
            bad_pol.len()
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
    let pol_path = ConfigFile::McpPolicy.path_in(&env.config_dir);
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
        &ConfigFile::Owo.path_in(&env.config_dir),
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

#[test]
fn mux_apps_api_crud_round_trip_over_loopback_and_unix_with_strict_csp()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("ma")?;

    // 1. Verify embedded UI assets for `owo ui mux` have External App Sessions, zero inline style=, zero external URLs.
    let mux_html = render_index_html(UiSurface::Mux, "owo_brass");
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
    assert!(!ConfigFile::Mux.path_in(&env.config_dir).exists());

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
    let mux_path = ConfigFile::Mux.path_in(&env.config_dir);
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
