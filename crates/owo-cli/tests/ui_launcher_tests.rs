use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_cli::ui_api::UiAppState;
use owo_cli::ui_guard::{
    BUNDLED_PRODUCT_SURFACES, MAX_SUBPATH_BYTES, Method, Request, Route, TransportMode, UiTarget,
    is_allowed_surface, route, surface_label, validate_subpath,
};
use owo_cli::ui_http::UiLoopbackServer;
use owo_config::ensure_secure_dir;
use owo_ipc::UnixIpcListener;
use serde_json::Value;

struct LauncherEnv {
    root: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    apps_dir: PathBuf,
}

impl LauncherEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("ul{tag}{}{id}", std::process::id() % 10000));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        ensure_secure_dir(&root)?;
        let home_dir = root.join("home");
        let config_dir = root.join("cfg");
        let runtime_dir = root.join("run");
        let apps_dir = root.join("apps");
        ensure_secure_dir(&home_dir)?;
        ensure_secure_dir(&config_dir)?;
        ensure_secure_dir(&runtime_dir)?;
        ensure_secure_dir(&apps_dir)?;
        Ok(Self {
            root,
            home_dir,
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

    fn owo_cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_owo"));
        cmd.env("HOME", &self.home_dir)
            .env("OWO_CONFIG_DIR", &self.config_dir)
            .env("OWO_RUNTIME_DIR", &self.runtime_dir);
        cmd
    }
}

impl Drop for LauncherEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn send_tcp_request(port: u16, raw_request: &str) -> Result<(u16, String), Box<dyn Error>> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(raw_request.as_bytes())?;
    stream.flush()?;

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8(buf)?;
    let status_line = text
        .split("\r\n")
        .next()
        .ok_or("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status code")?
        .parse()?;
    Ok((status, text))
}

struct ParsedLoopbackUrl {
    port: u16,
    surface: String,
    token: String,
    subpath: Option<String>,
}

fn parse_loopback_url(url: &str) -> Result<ParsedLoopbackUrl, Box<dyn Error>> {
    let rest = url
        .strip_prefix("http://127.0.0.1:")
        .ok_or_else(|| format!("unexpected loopback url prefix: {url}"))?;
    let (port_str, after_port) = rest
        .split_once('/')
        .ok_or_else(|| format!("missing path separator in url: {url}"))?;
    let port: u16 = port_str.parse()?;
    let (surface, fragment) = after_port
        .split_once("#t=")
        .ok_or_else(|| format!("missing #t= fragment in url: {url}"))?;
    let (token, subpath) = match fragment.split_once('/') {
        Some((tok, path)) => (tok.to_string(), Some(path.to_string())),
        None => (fragment.to_string(), None),
    };
    Ok(ParsedLoopbackUrl {
        port,
        surface: surface.to_string(),
        token,
        subpath,
    })
}

#[test]
fn macros_maker_and_hardware_surfaces_parsed_and_routed() -> Result<(), Box<dyn Error>> {
    assert!(is_allowed_surface("macros", &[]));
    assert_eq!(surface_label("macros"), "OwO Macros");
    assert!(BUNDLED_PRODUCT_SURFACES.contains(&"macros"));

    assert!(is_allowed_surface("maker", &[]));
    assert_eq!(surface_label("maker"), "OwO Maker");
    assert!(BUNDLED_PRODUCT_SURFACES.contains(&"maker"));

    assert!(is_allowed_surface("hardware", &[]));
    assert_eq!(surface_label("hardware"), "OwO Hardware");
    assert!(BUNDLED_PRODUCT_SURFACES.contains(&"hardware"));

    // Retired / non-canonical surface names must fail closed.
    for retired in ["studio", "hardware-studio", "helper", "control", "mcp"] {
        assert!(
            !is_allowed_surface(retired, &[]),
            "unexpectedly accepted retired or non-canonical surface {retired}"
        );
    }

    let mode = TransportMode::Loopback {
        port: 4321,
        token: "0123456789abcdef0123456789abcdef",
    };
    for (target, expected) in [
        ("/macros", "macros"),
        ("/maker", "maker"),
        ("/hardware", "hardware"),
    ] {
        let req = Request {
            method: Method::Get,
            target,
            host_header: Some("127.0.0.1:4321"),
            origin_header: None,
            token_header: None,
            content_length_header: None,
            has_transfer_encoding: false,
        };
        assert_eq!(
            route(&req, mode),
            Ok(Route::Index {
                surface: expected.to_string()
            })
        );
    }

    let macros_setup = UiTarget::parse("macros/setup")?;
    assert_eq!(macros_setup.surface, "macros");
    assert_eq!(macros_setup.path.as_deref(), Some("setup"));

    let maker_dfm = UiTarget::parse("maker/dfm")?;
    assert_eq!(maker_dfm.surface, "maker");
    assert_eq!(maker_dfm.path.as_deref(), Some("dfm"));

    Ok(())
}

#[test]
fn print_surface_parsed_and_routed() -> Result<(), Box<dyn Error>> {
    assert!(is_allowed_surface("print", &[]));
    assert_eq!(surface_label("print"), "OwO Print");
    assert!(BUNDLED_PRODUCT_SURFACES.contains(&"print"));

    let req = Request {
        method: Method::Get,
        target: "/print",
        host_header: Some("127.0.0.1:4321"),
        origin_header: None,
        token_header: None,
        content_length_header: None,
        has_transfer_encoding: false,
    };
    let mode = TransportMode::Loopback {
        port: 4321,
        token: "0123456789abcdef0123456789abcdef",
    };
    assert_eq!(
        route(&req, mode),
        Ok(Route::Index {
            surface: "print".to_string()
        })
    );
    Ok(())
}

#[test]
fn ui_target_and_subpath_validation() -> Result<(), Box<dyn Error>> {
    let bare = UiTarget::parse("print")?;
    assert_eq!(bare.surface, "print");
    assert_eq!(bare.path, None);

    let nested = UiTarget::parse("hardware/setup")?;
    assert_eq!(nested.surface, "hardware");
    assert_eq!(nested.path.as_deref(), Some("setup"));

    let deep = UiTarget::parse("hardware/setup/step-1_A")?;
    assert_eq!(deep.surface, "hardware");
    assert_eq!(deep.path.as_deref(), Some("setup/step-1_A"));

    let max_len_path = "a".repeat(MAX_SUBPATH_BYTES);
    assert_eq!(validate_subpath(&max_len_path), Ok(max_len_path.as_str()));

    let over_max = format!("hardware/{}", "a".repeat(MAX_SUBPATH_BYTES + 1));
    assert!(UiTarget::parse(&over_max).is_err());

    for bad in [
        "",
        "bogus",
        "bogus/setup",
        "hardware/",
        "hardware/setup/",
        "hardware//setup",
        "/hardware",
        "hardware/../x",
        "hardware/.",
        "hardware/..",
        "hardware/foo%2e%2e",
        "http://evil.com",
        "hardware/http:evil",
        "hardware/setup?x=1",
        "hardware/setup#x",
        "hardware/setup\n",
        "hardware/setup space",
        "hardware/a\\b",
        "hardware/--help",
        "hardware/-x",
    ] {
        assert!(
            UiTarget::parse(bad).is_err(),
            "expected UiTarget::parse({bad:?}) to fail"
        );
    }
    Ok(())
}

#[test]
fn url_for_target_encodes_token_and_optional_subpath() -> Result<(), Box<dyn Error>> {
    let env = LauncherEnv::new("url")?;
    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?;

    let bare_url = server.url_for_target("print", None);
    let parsed_bare = parse_loopback_url(&bare_url)?;
    assert_eq!(parsed_bare.port, server.port());
    assert_eq!(parsed_bare.surface, "print");
    assert_eq!(parsed_bare.token, server.token());
    assert_eq!(parsed_bare.subpath, None);

    let deep_url = server.url_for_target("hardware", Some("setup/step-1"));
    let parsed_deep = parse_loopback_url(&deep_url)?;
    assert_eq!(parsed_deep.port, server.port());
    assert_eq!(parsed_deep.surface, "hardware");
    assert_eq!(parsed_deep.token, server.token());
    assert_eq!(parsed_deep.subpath.as_deref(), Some("setup/step-1"));

    let sanitized_url = server.url_for_target("hardware", Some("../evil"));
    assert!(!sanitized_url.contains(".."));
    Ok(())
}

#[test]
fn cli_rejects_bogus_surface_and_traversal_subpath() -> Result<(), Box<dyn Error>> {
    let env = LauncherEnv::new("bad")?;

    for arg in ["bogus", "hardware/../x", "hardware/", "hardware/a%20b"] {
        let out = env
            .owo_cmd()
            .args(["ui", arg, "--detach", "--json"])
            .output()?;
        assert!(
            !out.status.success(),
            "expected `owo ui {arg}` to fail, got status {:?}",
            out.status
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("panicked"),
            "unexpected panic for `owo ui {arg}`: {stderr}"
        );
    }
    Ok(())
}

#[test]
fn cli_detach_json_browser_mode_serves_and_exits_on_bye() -> Result<(), Box<dyn Error>> {
    let env = LauncherEnv::new("brk")?;

    for (arg, expected_surface, expected_subpath) in [
        ("hardware/setup", "hardware", Some("setup")),
        ("print", "print", None),
    ] {
        let start = Instant::now();
        let out = env
            .owo_cmd()
            .args([
                "ui",
                arg,
                "--browser",
                "--no-open",
                "--detach",
                "--json",
                "--idle-timeout-secs",
                "120",
            ])
            .output()?;
        let elapsed = start.elapsed();
        assert!(
            out.status.success(),
            "`owo ui {arg}` failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            elapsed < Duration::from_secs(45),
            "`owo ui {arg} --detach` took too long (expected well under 120s idle timeout): {elapsed:?}"
        );

        let stdout = String::from_utf8(out.stdout)?;
        let payload: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(payload["opened_in"], Value::String("none".to_string()));
        let url = payload["url"]
            .as_str()
            .ok_or("missing url field in --json output")?;

        let parsed = parse_loopback_url(url)?;
        let port = parsed.port;
        let token = parsed.token;
        assert_eq!(parsed.surface, expected_surface);
        assert_eq!(parsed.subpath.as_deref(), expected_subpath);
        assert_eq!(token.len(), 32);

        let (status, resp) = send_tcp_request(
            port,
            &format!("GET /{expected_surface} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        )?;
        assert_eq!(status, 200);
        assert!(resp.contains(&format!("data-owo-surface=\"{expected_surface}\"")));

        let bye_req = format!(
            "POST /api/bye HTTP/1.1\r\n\
Host: 127.0.0.1:{port}\r\n\
Origin: http://127.0.0.1:{port}\r\n\
X-OwO-Token: {token}\r\n\
Content-Length: 2\r\n\r\n{{}}"
        );
        let (bye_status, _) = send_tcp_request(port, &bye_req)?;
        assert_eq!(bye_status, 200);

        let mut stopped = false;
        for _ in 0..40 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
                stopped = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            stopped,
            "detached loopback server on port {port} did not exit after /api/bye"
        );
    }

    Ok(())
}

#[test]
fn cli_detach_json_mux_live_passes_surface_and_path() -> Result<(), Box<dyn Error>> {
    let env = LauncherEnv::new("mux")?;

    let mux_dir = env.runtime_dir.join("mux");
    ensure_secure_dir(&mux_dir)?;
    let sock_path = mux_dir.join("control.sock");
    let _mux_listener = UnixIpcListener::bind(&sock_path)?;

    let local_bin = env.home_dir.join(".local").join("bin");
    fs::create_dir_all(&local_bin)?;
    let args_log = env.root.join("mux-args.txt");
    let mock_mux = local_bin.join("owo-mux");
    fs::write(
        &mock_mux,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nexit 0\n",
            args_log.display()
        ),
    )?;
    fs::set_permissions(&mock_mux, fs::Permissions::from_mode(0o700))?;

    let start = Instant::now();
    let out = env
        .owo_cmd()
        .args(["ui", "hardware/setup", "--detach", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "mux-live `owo ui hardware/setup` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        start.elapsed() < Duration::from_secs(45),
        "mux-live `owo ui hardware/setup --detach` took too long: {:?}",
        start.elapsed()
    );

    let payload: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(payload["opened_in"], Value::String("mux".to_string()));
    assert!(payload.get("url").is_none());
    assert_eq!(
        fs::read_to_string(&args_log)?.trim(),
        "ctl ui open --surface hardware --path setup"
    );

    let out_print = env
        .owo_cmd()
        .args(["ui", "print", "--detach", "--json"])
        .output()?;
    assert!(out_print.status.success());
    let payload_print: Value = serde_json::from_str(String::from_utf8(out_print.stdout)?.trim())?;
    assert_eq!(payload_print["opened_in"], Value::String("mux".to_string()));
    assert!(payload_print.get("url").is_none());
    assert_eq!(
        fs::read_to_string(&args_log)?.trim(),
        "ctl ui open --surface print"
    );

    // `--no-open` must skip Mux launch and return `opened_in: "none"` with a loopback URL.
    let out_no_open = env
        .owo_cmd()
        .args([
            "ui",
            "hardware/setup",
            "--no-open",
            "--detach",
            "--json",
            "--idle-timeout-secs",
            "15",
        ])
        .output()?;
    assert!(out_no_open.status.success());
    let payload_no_open: Value =
        serde_json::from_str(String::from_utf8(out_no_open.stdout)?.trim())?;
    assert_eq!(
        payload_no_open["opened_in"],
        Value::String("none".to_string())
    );
    let url_no_open = payload_no_open["url"]
        .as_str()
        .ok_or("missing url for --no-open")?;
    let parsed_no_open = parse_loopback_url(url_no_open)?;
    let bye_req = format!(
        "POST /api/bye HTTP/1.1\r\n\
Host: 127.0.0.1:{}\r\n\
Origin: http://127.0.0.1:{}\r\n\
X-OwO-Token: {}\r\n\
Content-Length: 2\r\n\r\n{{}}",
        parsed_no_open.port, parsed_no_open.port, parsed_no_open.token
    );
    let (bye_status, _) = send_tcp_request(parsed_no_open.port, &bye_req)?;
    assert_eq!(bye_status, 200);

    Ok(())
}

#[test]
fn cli_ui_first_run_bootstraps_policy_and_serves_valid_config() -> Result<(), Box<dyn Error>> {
    let env = LauncherEnv::new("boot")?;
    let policy_path = env.config_dir.join("mcp-policy.toml");
    assert!(!policy_path.exists());

    let out = env
        .owo_cmd()
        .args([
            "ui",
            "config",
            "--browser",
            "--no-open",
            "--detach",
            "--json",
            "--idle-timeout-secs",
            "60",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "`owo ui config` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // First-run `owo ui` must have auto-bootstrapped 0600 mcp-policy.toml.
    let meta = fs::symlink_metadata(&policy_path)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let payload: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    let url = payload["url"].as_str().ok_or("missing url")?;
    let parsed = parse_loopback_url(url)?;

    let cfg_req = format!(
        "GET /api/config HTTP/1.1\r\n\
Host: 127.0.0.1:{}\r\n\
X-OwO-Token: {}\r\n\r\n",
        parsed.port, parsed.token
    );
    let (cfg_status, cfg_resp) = send_tcp_request(parsed.port, &cfg_req)?;
    assert_eq!(cfg_status, 200);
    assert!(cfg_resp.contains("\"mcp_policy_valid\":true"));

    let bye_req = format!(
        "POST /api/bye HTTP/1.1\r\n\
Host: 127.0.0.1:{}\r\n\
Origin: http://127.0.0.1:{}\r\n\
X-OwO-Token: {}\r\n\
Content-Length: 2\r\n\r\n{{}}",
        parsed.port, parsed.port, parsed.token
    );
    let (bye_status, _) = send_tcp_request(parsed.port, &bye_req)?;
    assert_eq!(bye_status, 200);

    Ok(())
}

#[test]
fn cli_ui_routes_via_owod_mux_open_ui_surface_without_spawning_owo_mux()
-> Result<(), Box<dyn Error>> {
    use owo_ctl::{
        CtlUnixListener, Envelope, HelloSnapshot, MAX_FRAME_BYTES, ThemePreset, negotiate_hello,
        read_frame, write_frame as ctl_write_frame,
    };
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    let env = LauncherEnv::new("uiowod")?;

    // Place a sentinel `owo-mux` binary in `~/.local/bin` that MUST NOT be spawned when `owod` handles it.
    let bin_dir = env.home_dir.join(".local").join("bin");
    fs::create_dir_all(&bin_dir)?;
    let spawn_marker = env.root.join("mux-spawned.txt");
    let mock_mux = bin_dir.join("owo-mux");
    fs::write(
        &mock_mux,
        format!(
            "#!/bin/sh\necho SPAWNED > \"{}\"\nexit 0\n",
            spawn_marker.display()
        ),
    )?;
    fs::set_permissions(&mock_mux, fs::Permissions::from_mode(0o700))?;

    // Bind mock `owod.sock` handling `hello` + `command.invoke("mux.open_ui_surface")`.
    let owod_sock = env.runtime_dir.join("owod.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let seen_invoke: Arc<Mutex<Option<(String, Value)>>> = Arc::new(Mutex::new(None));
    let seen_bg = Arc::clone(&seen_invoke);

    let server = thread::spawn(move || {
        if let Ok((mut stream, _peer)) = listener.accept_verified() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            if let Ok(Envelope::Req { id, method, params }) =
                read_frame(&mut stream, MAX_FRAME_BYTES)
                && method == "hello"
                && let Ok(hello_params) = serde_json::from_value(Value::Object(params))
                && let Ok(hello_res) = negotiate_hello(
                    &owo_ctl::ServerConfig::default(),
                    &hello_params,
                    "ses_0123456789abcdef".to_owned(),
                    HelloSnapshot {
                        theme_preset: ThemePreset::OwoBrass,
                        config_rev: 1,
                    },
                )
                && let Ok(Value::Object(res_map)) = serde_json::to_value(hello_res)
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

            if let Ok(Envelope::Req { id, method, params }) =
                read_frame(&mut stream, MAX_FRAME_BYTES)
                && method == "command.invoke"
            {
                let cmd = params
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if let Ok(mut g) = seen_bg.lock() {
                    *g = Some((cmd, args));
                }
                if let Value::Object(res_map) = json!({
                    "command": "mux.open_ui_surface",
                    "service_id": "mux",
                    "duration_ms": 1,
                    "output": { "opened": true }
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
        }
    });

    let out = env
        .owo_cmd()
        .args(["ui", "hardware/setup", "--detach", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "owod-routed `owo ui hardware/setup` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = server.join();

    let payload: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(payload["opened_in"], Value::String("mux".to_string()));
    assert!(
        !spawn_marker.exists(),
        "owo-mux subprocess MUST NOT be spawned when owod handles mux.open_ui_surface"
    );

    let recorded = seen_invoke
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or("owod did not receive command.invoke")?;
    assert_eq!(recorded.0, "mux.open_ui_surface");
    assert_eq!(recorded.1["surface"], json!("hardware"));
    assert_eq!(recorded.1["path"], json!("setup"));

    Ok(())
}

#[test]
fn bare_owo_ui_serves_master_shell_at_overview_with_strict_csp_and_deep_links_same_shell()
-> Result<(), Box<dyn Error>> {
    let env = LauncherEnv::new("master")?;

    // Bare `owo ui` (no surface arg) launches the unified Master UI Shell at `overview`.
    let out = env
        .owo_cmd()
        .args([
            "ui",
            "--detach",
            "--json",
            "--browser",
            "--no-open",
            "--idle-timeout-secs",
            "20",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "bare `owo ui` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    let url = payload["url"]
        .as_str()
        .ok_or("missing url in bare owo ui json output")?;
    let parsed = parse_loopback_url(url)?;
    assert_eq!(parsed.surface, "overview");
    assert_eq!(parsed.subpath, None);

    // GET / and GET /overview serve Master UI Shell at overview with STRICT_CSP.
    for path in ["/", "/overview"] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            parsed.port
        );
        let (status, resp) = send_tcp_request(parsed.port, &req)?;
        assert_eq!(status, 200, "{path}: {resp}");
        assert!(
            resp.contains(&format!(
                "Content-Security-Policy: {}",
                owo_cli::ui_guard::STRICT_CSP
            )),
            "missing STRICT_CSP on {path}"
        );
        assert!(
            resp.contains("data-owo-surface=\"overview\""),
            "expected overview surface on {path}"
        );
        assert!(
            resp.contains("id=\"owo-console-toggle-btn\""),
            "expected Control Console toggle button on {path}"
        );
    }

    // Deep-link `/config` and `/print/h2c-desk` on the SAME loopback shell.
    for (path, expected_surface) in [("/config", "config"), ("/print/h2c-desk", "print")] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            parsed.port
        );
        let (status, resp) = send_tcp_request(parsed.port, &req)?;
        assert_eq!(status, 200, "{path}: {resp}");
        assert!(
            resp.contains(&format!("data-owo-surface=\"{expected_surface}\"")),
            "expected {expected_surface} on {path}"
        );
    }

    // GET /api/shell/nav returns core views + products in Pillar 1 standalone mode.
    let nav_req = format!(
        "GET /api/shell/nav HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-OwO-Token: {}\r\nConnection: close\r\n\r\n",
        parsed.port, parsed.token
    );
    let (nav_status, nav_resp) = send_tcp_request(parsed.port, &nav_req)?;
    assert_eq!(nav_status, 200, "{nav_resp}");
    let (_, nav_body) = nav_resp
        .split_once("\r\n\r\n")
        .ok_or("missing HTTP body separator")?;
    let nav_json: Value = serde_json::from_str(nav_body)?;
    assert_eq!(nav_json["default_surface"], serde_json::json!("overview"));
    assert_eq!(nav_json["owod_connected"], serde_json::json!(false));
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

    // Cleanly shut down detached loopback server.
    let bye_req = format!(
        "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nX-OwO-Token: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        parsed.port, parsed.port, parsed.token
    );
    let (bye_status, bye_resp) = send_tcp_request(parsed.port, &bye_req)?;
    assert_eq!(bye_status, 200, "{bye_resp}");
    Ok(())
}
