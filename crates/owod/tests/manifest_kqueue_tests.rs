use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_cli::config_cmd::run_config_command;
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_config::{
    ensure_secure_dir, register_manifest_schemas, sync_manifest_schemas, write_atomic_secure,
};
use owo_ctl::{ClientIdentity, CtlClient, Envelope, MAX_FRAME_BYTES, PeerRole, connect_verified};
use owod::{OwodReactor, ReactorConfig, bind_self_sockets};
use serde_json::{Value, json};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Short temp directory under `$TMPDIR` (keeps `AF_UNIX` `owod.sock` <= 103 B `SUN_LEN`).
struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Result<Self, String> {
        let base = std::env::temp_dir().join(format!(
            "owm-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if base.exists() {
            let _ = fs::remove_dir_all(&base);
        }
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        Ok(Self { path: base })
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn connect_with_retry(sock: &std::path::Path) -> Result<CtlClient<UnixStream>, String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match connect_verified(sock, Duration::from_secs(2)) {
            Ok((stream, peer)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                return Ok(CtlClient::from_stream(stream, peer));
            }
            Err(err) => {
                if Instant::now() >= deadline {
                    return Err(format!("timed out connecting to {}: {err}", sock.display()));
                }
                thread::sleep(Duration::from_millis(15));
            }
        }
    }
}

fn write_synthwave_manifest(
    share_dir: &std::path::Path,
    bin_path: &std::path::Path,
) -> Result<PathBuf, String> {
    let schema = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "SynthWave Config",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version"],
  "properties": {
    "schema_version": { "const": 1 },
    "tempo_bpm": { "type": "integer", "minimum": 40, "maximum": 240 },
    "preset": { "type": "string", "enum": ["analog", "fm", "brass"] }
  }
}"#;
    let schema_path = share_dir.join("synthwave.schema.json");
    fs::write(&schema_path, schema).map_err(|e| e.to_string())?;
    fs::set_permissions(&schema_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;

    let manifest = json!({
        "schema_version": 1,
        "service_id": "synthwave",
        "display_name": "OwO SynthWave",
        "binary_path": bin_path.to_string_lossy(),
        "config_file": "synthwave.toml",
        "config_schema_path": "synthwave.schema.json",
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "synthwave",
            "tcc_reset": false
        }
    });
    let manifest_path = share_dir.join("synthwave.json");
    let raw = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    fs::write(&manifest_path, raw).map_err(|e| e.to_string())?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    Ok(manifest_path)
}

#[test]
fn kqueue_manifest_add_and_remove_emits_registry_changed_and_triggers_mcp_list_changed()
-> Result<(), String> {
    let tmp = ShortTempDir::new("kq")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    let share_dir = tmp.path.join("share");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&share_dir).map_err(|e| e.to_string())?;

    let policy = r#"schema_version = 1
default_action = "deny"

[services.control]
mode = "read-only"

[services.config]
mode = "read-only"
"#;
    write_atomic_secure(&cfg_dir.join("mcp-policy.toml"), policy.as_bytes())
        .map_err(|e| e.to_string())?;

    let bin_path = tmp.path.join("owo-synthwave");
    fs::write(&bin_path, b"#!/bin/sh\necho ok\n").map_err(|e| e.to_string())?;
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;

    let mut rcfg = ReactorConfig::production(cfg_dir.clone(), rt_dir.clone(), 30);
    rcfg.app_search_dirs = Vec::new();
    rcfg.manifest_share_dirs = vec![share_dir.clone()];
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;

    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server_thread = thread::spawn(move || reactor.run());

    // 1. Connect a direct CtlClient observer to verify `registry.changed` notifications.
    let mut observer = connect_with_retry(&ctl_path)?;
    let hello = owo_ctl::HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.into(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        role: PeerRole::Client,
        client: ClientIdentity {
            service_id: None,
            version: "0.1.0".into(),
            pid: std::process::id(),
            instance_id: format!("obs-{}", std::process::id()),
        },
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        capabilities: vec!["events".into()],
    };
    observer.handshake(&hello).map_err(|e| e.to_string())?;

    // 2. Start `owo mcp` over OS pipes connected to our live `owod.sock` in `rt_dir`.
    let (in_r, mut in_w) = os_pipe_pair()?;
    let (out_r, out_w) = os_pipe_pair()?;
    let mcp_cfg = cfg_dir.clone();
    let mcp_rt = rt_dir.clone();
    let mcp_thread = thread::spawn(move || {
        let gateway = McpGateway::new(McpOptions {
            config_dir: mcp_cfg,
            runtime_dir: mcp_rt,
            services_filter: Vec::new(),
            profile: None,
            watch_kqueue: false,
        });
        gateway.serve(BufReader::new(in_r), out_w)
    });

    // Send MCP `initialize` so `owo mcp` opens its persistent `owod` session and event bridge.
    writeln!(
        in_w,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"test","version":"1.0"}}}}}}"#
    )
    .map_err(|e| e.to_string())?;
    in_w.flush().map_err(|e| e.to_string())?;

    let mut mcp_lines = BufReader::new(out_r);
    let mut init_line = String::new();
    mcp_lines
        .read_line(&mut init_line)
        .map_err(|e| e.to_string())?;
    let init_val: Value = serde_json::from_str(&init_line).map_err(|e| e.to_string())?;
    assert_eq!(init_val["id"], 1);

    // Give the MCP owod bridge thread a brief moment to complete handshake.
    thread::sleep(Duration::from_millis(80));

    // 3. Drop synthetic `synthwave.json` into watched manifest dir -> EVFILT_VNODE fires!
    let manifest_path = write_synthwave_manifest(&share_dir, &bin_path)?;

    // Expect `registry.changed` with `added: ["synthwave"]` on the direct `owod` observer.
    let mut saw_added = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Envelope::Notify { method, params, .. }) = observer.recv_envelope()
            && method == "registry.changed"
            && params
                .get("added")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v == "synthwave"))
        {
            saw_added = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        saw_added,
        "expected owod EVFILT_VNODE registry.changed (added: synthwave)"
    );

    // Expect `owo mcp` to forward `registry.changed` as `notifications/tools/list_changed`!
    let mut notif_line = String::new();
    mcp_lines
        .read_line(&mut notif_line)
        .map_err(|e| e.to_string())?;
    let notif_val: Value = serde_json::from_str(&notif_line).map_err(|e| e.to_string())?;
    assert_eq!(
        notif_val["method"], "notifications/tools/list_changed",
        "expected MCP tools/list_changed on manifest add, got: {notif_val}"
    );

    // 4. Verify `owo config set/get/validate` works end-to-end for `synthwave.toml`!
    let manifests = owo_config::discover_component_manifests_in_dirs(
        std::slice::from_ref(&share_dir),
        &[],
        false,
    );
    assert_eq!(register_manifest_schemas(&manifests), 1);
    let set_out = run_config_command(
        &cfg_dir,
        &["set".into(), "synthwave.tempo_bpm".into(), "128".into()],
    )?;
    assert!(set_out.contains("synthwave.toml"));
    let get_out = run_config_command(&cfg_dir, &["get".into(), "synthwave.tempo_bpm".into()])?;
    assert_eq!(get_out.trim(), "128");
    let val_out = run_config_command(&cfg_dir, &["validate".into(), "--json".into()])?;
    let val_json: Value = serde_json::from_str(&val_out).map_err(|e| e.to_string())?;
    assert_eq!(val_json["ok"], true);

    // 5. Remove `synthwave.json` -> EVFILT_VNODE emits `registry.changed` (`removed: ["synthwave"]`)!
    fs::remove_file(&manifest_path).map_err(|e| e.to_string())?;
    let mut saw_removed = false;
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline2 {
        if let Ok(Envelope::Notify { method, params, .. }) = observer.recv_envelope()
            && method == "registry.changed"
            && params
                .get("removed")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v == "synthwave"))
        {
            saw_removed = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        saw_removed,
        "expected owod EVFILT_VNODE registry.changed (removed: synthwave)"
    );

    let mut notif_line2 = String::new();
    mcp_lines
        .read_line(&mut notif_line2)
        .map_err(|e| e.to_string())?;
    let notif_val2: Value = serde_json::from_str(&notif_line2).map_err(|e| e.to_string())?;
    assert_eq!(
        notif_val2["method"], "notifications/tools/list_changed",
        "expected MCP tools/list_changed on manifest remove, got: {notif_val2}"
    );

    // Clean shutdown.
    drop(in_w);
    drop(mcp_lines);
    let _ = mcp_thread.join();
    shutdown.trigger();
    let _ = server_thread.join();
    sync_manifest_schemas(&[]);
    Ok(())
}

fn unix_http_request(ui_sock: &std::path::Path, req: &str) -> Result<String, String> {
    use std::io::Read;
    let mut stream = UnixStream::connect(ui_sock).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    String::from_utf8(buf).map_err(|e| e.to_string())
}

#[test]
fn master_ui_shell_discovers_synthetic_manifest_and_live_statetable_badge_without_recompile()
-> Result<(), String> {
    let tmp = ShortTempDir::new("ui78")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    let share_dir = tmp.path.join("share");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&share_dir).map_err(|e| e.to_string())?;

    // Allow unsigned synthetic component manifests in this local test sandbox.
    let owo_toml = "schema_version = 1\n\n[security]\nrequire_signed_components = false\n";
    write_atomic_secure(&cfg_dir.join("owo.toml"), owo_toml.as_bytes())
        .map_err(|e| e.to_string())?;

    let policy = r#"schema_version = 1
default_action = "deny"

[services.control]
mode = "read-only"

[services.config]
mode = "read-only"

[services.synthwave]
mode = "read-only"
"#;
    write_atomic_secure(&cfg_dir.join("mcp-policy.toml"), policy.as_bytes())
        .map_err(|e| e.to_string())?;

    let bin_path = tmp.path.join("owo-synthwave");
    fs::write(&bin_path, b"#!/bin/sh\necho ok\n").map_err(|e| e.to_string())?;
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

    // Drop a synthetic component manifest WITH a `ui_surface` panel descriptor (zero recompile!).
    let manifest = json!({
        "schema_version": 1,
        "service_id": "synthwave",
        "display_name": "OwO SynthWave",
        "binary_path": bin_path.to_string_lossy(),
        "config_file": "synthwave.toml",
        "ui_surface": {
            "surface": "synthwave",
            "title": "OwO SynthWave Studio",
            "description": "Modular analog synth patch bay",
            "bundle_dir": "synthwave-ui",
            "icon": "/icons/owo-line.svg"
        },
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "synthwave",
            "tcc_reset": false
        }
    });
    let manifest_path = share_dir.join("synthwave.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;

    let ctl_path = rt_dir.join("owod.sock");
    let ui_path = rt_dir.join("ui.sock");
    let (ctl_sock, ui_sock_opt) =
        bind_self_sockets(&ctl_path, Some(&ui_path)).map_err(|e| e.to_string())?;

    let mut rcfg = ReactorConfig::production(cfg_dir.clone(), rt_dir.clone(), 30);
    rcfg.app_search_dirs = Vec::new();
    rcfg.manifest_share_dirs = vec![share_dir.clone()];
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;

    let mut reactor = OwodReactor::new(ctl_sock, ui_sock_opt, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server_thread = thread::spawn(move || reactor.run());

    // Publish live state for `synthwave` into `owod`'s StateTable (#76).
    let mut publisher = connect_with_retry(&ctl_path)?;
    let hello = owo_ctl::HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.into(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        role: PeerRole::Product,
        client: ClientIdentity {
            service_id: Some("synthwave".to_string()),
            version: "0.9.0".to_string(),
            pid: std::process::id(),
            instance_id: format!("synthwave-{}", std::process::id()),
        },
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        capabilities: vec!["state.publish".to_string()],
    };
    publisher.handshake(&hello).map_err(|e| e.to_string())?;
    let reg = owo_ctl::RegisterParams {
        service_id: "synthwave".to_string(),
        version: "0.9.0".to_string(),
        pid: std::process::id(),
        direct_socket_path: None,
        capabilities: vec!["events".to_string(), "state".to_string()],
        abilities: owo_ctl::AbilityManifest::default(),
    };
    let reg_map = serde_json::to_value(&reg)
        .map_err(|e| e.to_string())?
        .as_object()
        .cloned()
        .ok_or_else(|| "expected object".to_string())?;
    publisher
        .call("register", reg_map)
        .map_err(|e| e.to_string())?;

    let pub_params = json!({
        "service_id": "synthwave",
        "key": "engine",
        "summary_state": "working",
        "payload": {
            "status": "busy",
            "version": "0.9.0",
            "summary": "rendering analog patch"
        }
    });
    let pub_map = pub_params
        .as_object()
        .cloned()
        .ok_or_else(|| "expected object".to_string())?;
    publisher
        .call("state.publish", pub_map)
        .map_err(|e| e.to_string())?;

    // 1. Query `GET /api/shell/nav` over `ui.sock` — must list `synthwave` + live `busy` badge!
    let nav_resp = unix_http_request(
        &ui_path,
        "GET /api/shell/nav HTTP/1.1\r\nHost: owo-ui\r\nOrigin: owo-ui://overview\r\nConnection: close\r\n\r\n",
    )?;
    assert!(nav_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{nav_resp}");
    let (_, nav_body) = nav_resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "missing body".to_string())?;
    let nav_json: Value = serde_json::from_str(nav_body).map_err(|e| e.to_string())?;
    assert_eq!(nav_json["owod_connected"], json!(true));
    let synth = nav_json["products"]
        .as_array()
        .and_then(|arr| arr.iter().find(|p| p["service_id"] == json!("synthwave")))
        .ok_or_else(|| format!("synthwave missing from /api/shell/nav: {nav_json}"))?;
    assert_eq!(synth["source"], json!("manifest"));
    assert_eq!(synth["surface"], json!("synthwave"));
    assert_eq!(synth["label"], json!("OwO SynthWave Studio"));
    assert_eq!(synth["status_badge"], json!("busy"));
    assert_eq!(synth["summary_state"], json!("working"));
    assert_eq!(synth["version"], json!("0.9.0"));
    assert_eq!(synth["health_summary"], json!("rendering analog patch"));

    // 2. Deep-link `GET /synthwave` and `GET /synthwave/presets` serve the Master UI Shell with STRICT_CSP.
    for path in ["/synthwave", "/synthwave/presets"] {
        let html_resp = unix_http_request(
            &ui_path,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: owo-ui\r\nOrigin: owo-ui://synthwave\r\nConnection: close\r\n\r\n"
            ),
        )?;
        assert!(
            html_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "{path}: {html_resp}"
        );
        assert!(html_resp.contains(&format!(
            "Content-Security-Policy: {}",
            owo_cli::ui_guard::STRICT_CSP
        )));
        assert!(html_resp.contains("data-owo-surface=\"synthwave\""));
        assert!(html_resp.contains("OwO SynthWave Studio"));
    }

    // 3. Unregistered surface fails closed with 404.
    let bad_resp = unix_http_request(
        &ui_path,
        "GET /unregistered_svc HTTP/1.1\r\nHost: owo-ui\r\nOrigin: owo-ui://overview\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        bad_resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{bad_resp}"
    );

    drop(publisher);
    shutdown.trigger();
    let _ = server_thread.join();
    sync_manifest_schemas(&[]);
    Ok(())
}

fn os_pipe_pair() -> Result<(fs::File, fs::File), String> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid 2-element `c_int` array passed to POSIX `pipe(2)`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // SAFETY: `pipe(2)` succeeded and returned two valid owned file descriptors.
    let reader = unsafe { std::os::fd::FromRawFd::from_raw_fd(fds[0]) };
    // SAFETY: `pipe(2)` succeeded and returned two valid owned file descriptors.
    let writer = unsafe { std::os::fd::FromRawFd::from_raw_fd(fds[1]) };
    Ok((reader, writer))
}
