//! Tier 2 integration tests for `owod` over real macOS `AF_UNIX` sockets (`ShortTempDir`,
//! `0700` dir, `0600` sockets, never `/tmp`).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_config::ensure_secure_dir;
use owo_ctl::{
    AbilityManifest, ClientIdentity, CommandSpec, CtlClient, Envelope, ErrorCode, MAX_FRAME_BYTES,
    MAX_SUN_PATH_BYTES, PeerRole, RegisterParams, RiskTier, darwin_user_temp_dir, read_frame,
    write_frame,
};
use owod::{ManagedSocket, OwodReactor, ReactorConfig, bind_self_sockets};
use serde_json::{Map, Value, json};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Result<Self, String> {
        let base = darwin_user_temp_dir().ok_or("darwin_user_temp_dir unavailable")?;
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("owd-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_secure_dir(&dir).map_err(|e| e.to_string())?;
        let sock_probe = dir.join("owod.sock");
        if sock_probe.as_os_str().len() > MAX_SUN_PATH_BYTES {
            return Err(format!("test dir too long: {}", sock_probe.display()));
        }
        Ok(Self { path: dir })
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_test_policy(config_dir: &std::path::Path) -> Result<(), String> {
    ensure_secure_dir(config_dir).map_err(|e| e.to_string())?;
    let pol = r#"schema_version = 1
default_action = "allow"

[services.speak]
mode = "allow"

[services.speak.actions]
wipe_vault = "prompt-user"
"#;
    let path = config_dir.join("mcp-policy.toml");
    fs::write(&path, pol).map_err(|e| e.to_string())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(())
}

fn json_map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn connect_with_retry(
    sock: &std::path::Path,
) -> Result<(UnixStream, owo_ctl::VerifiedPeer), String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match owo_ctl::connect_verified(sock, Duration::from_secs(1)) {
            Ok((stream, peer)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                return Ok((stream, peer));
            }
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(15));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn send_hello(
    client: &mut CtlClient<UnixStream>,
    role: PeerRole,
    service_id: Option<&str>,
) -> Result<(), String> {
    let params = owo_ctl::HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.into(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        role,
        client: ClientIdentity {
            service_id: service_id.map(str::to_owned),
            version: "0.1.0".into(),
            pid: std::process::id(),
            instance_id: format!("inst-{}", std::process::id()),
        },
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        capabilities: vec!["events".into(), "theme.fanout".into()],
    };
    client.handshake(&params).map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn owod_full_lifecycle_hello_register_abilities_invoke_theme_and_events() -> Result<(), String> {
    let tmp = ShortTempDir::new("full")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    write_test_policy(&cfg_dir)?;

    let ctl_path = rt_dir.join("owod.sock");
    let ui_path = rt_dir.join("ui.sock");
    let (ctl_sock, ui_sock) =
        bind_self_sockets(&ctl_path, Some(&ui_path)).map_err(|e| e.to_string())?;

    let mut rcfg = ReactorConfig::production(cfg_dir.clone(), rt_dir.clone(), 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, ui_sock, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();

    let server_thread = thread::spawn(move || reactor.run());

    // 1. Connect mock `speak` product, complete hello + register.
    let (speak_stream, speak_peer) = connect_with_retry(&ctl_path)?;
    let mut speak_writer = speak_stream.try_clone().map_err(|e| e.to_string())?;
    let mut speak = CtlClient::from_stream(speak_stream, speak_peer);
    send_hello(&mut speak, PeerRole::Product, Some("speak"))?;

    let reg = RegisterParams {
        service_id: "speak".into(),
        version: "0.2.0".into(),
        pid: std::process::id(),
        direct_socket_path: None,
        capabilities: vec!["events".into(), "theme.fanout".into()],
        abilities: AbilityManifest {
            commands: vec![
                CommandSpec {
                    name: "speak.status".into(),
                    description: "Read speak status".into(),
                    input_schema: json_map(json!({ "type": "object" })),
                    output_schema: json_map(json!({ "type": "object" })),
                    risk_tier: RiskTier::ReadOnly,
                    requires_approval: false,
                    async_job: false,
                    idempotent: false,
                    deprecated: false,
                    since_version: None,
                },
                CommandSpec {
                    name: "speak.wipe_vault".into(),
                    description: "Privileged vault wipe".into(),
                    input_schema: json_map(json!({ "type": "object" })),
                    output_schema: json_map(json!({ "type": "object" })),
                    risk_tier: RiskTier::Privileged,
                    requires_approval: true,
                    async_job: false,
                    idempotent: false,
                    deprecated: false,
                    since_version: None,
                },
            ],
            events: Vec::new(),
            surfaces: Vec::new(),
        },
    };
    let reg_map = json_map(serde_json::to_value(&reg).map_err(|e| e.to_string())?);
    let reg_res = speak.call("register", reg_map).map_err(|e| e.to_string())?;
    assert_eq!(reg_res.get("registered"), Some(&Value::Bool(true)));

    // Verify atomic 0600 offline ability cache was written.
    let cache_file = rt_dir.join("cache").join("abilities").join("speak.json");
    assert!(cache_file.exists());
    let mode = fs::metadata(&cache_file)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // 2. Connect a client caller, complete hello, subscribe to `speak.*`.
    let (caller_stream, caller_peer) = connect_with_retry(&ctl_path)?;
    let mut caller = CtlClient::from_stream(caller_stream, caller_peer);
    send_hello(&mut caller, PeerRole::Client, None)?;

    let sub_res = caller
        .call(
            "event.subscribe",
            json_map(json!({ "topics": ["speak.*", "control.approval.staged"] })),
        )
        .map_err(|e| e.to_string())?;
    assert!(sub_res.get("subscribed").is_some());

    // 3. `abilities.get` returns live `speak` manifest.
    let abil = caller
        .call("abilities.get", json_map(json!({ "service_id": "speak" })))
        .map_err(|e| e.to_string())?;
    let products = abil
        .get("products")
        .and_then(Value::as_array)
        .ok_or("missing products array")?;
    assert_eq!(products.len(), 1);
    assert_eq!(products[0].get("online"), Some(&Value::Bool(true)));

    // 4. `command.invoke` (read_only) forwards to `speak` with even daemon req.id and returns output.
    let invoke_req_id = caller
        .send_request(
            "command.invoke",
            json_map(json!({ "command": "speak.status", "arguments": {} })),
        )
        .map_err(|e| e.to_string())?;
    let fwd = speak.recv_envelope().map_err(|e| e.to_string())?;
    match fwd {
        Envelope::Req { id, method, .. } => {
            assert_eq!(id % 2, 0);
            assert_eq!(method, "command.invoke");
            write_frame(
                &mut speak_writer,
                &Envelope::ResOk {
                    id,
                    result: json_map(json!({ "dictating": false })),
                },
                MAX_FRAME_BYTES,
            )
            .map_err(|e| e.to_string())?;
        }
        other => return Err(format!("expected forwarded Req on speak, got {other:?}")),
    }
    let invoke_reply = caller.recv_envelope().map_err(|e| e.to_string())?;
    match invoke_reply {
        Envelope::ResOk { id, result } => {
            assert_eq!(id, invoke_req_id);
            assert_eq!(
                result.get("service_id"),
                Some(&Value::String("speak".into()))
            );
            assert_eq!(
                result.get("output").and_then(|o| o.get("dictating")),
                Some(&Value::Bool(false))
            );
        }
        other => return Err(format!("expected ResOk for command.invoke, got {other:?}")),
    }

    // 5. Privileged command stages Pillar 5 Micro-Approval Card (`APPROVAL_REQUIRED`) and emits `control.approval.staged`.
    let priv_err = caller.call(
        "command.invoke",
        json_map(json!({ "command": "speak.wipe_vault", "arguments": {} })),
    );
    assert!(priv_err.is_err());
    if let Err(owo_ctl::CtlError::Remote(obj)) = priv_err {
        assert_eq!(obj.code, ErrorCode::ApprovalRequired);
        assert!(
            obj.approval_id
                .as_deref()
                .is_some_and(|id| id.starts_with("apr_"))
        );
    } else {
        return Err("expected Remote(ApprovalRequired)".into());
    }
    let staged_ev = caller.recv_envelope().map_err(|e| e.to_string())?;
    match staged_ev {
        Envelope::Notify { method, params, .. } => {
            assert_eq!(method, "event.emit");
            assert_eq!(
                params.get("topic"),
                Some(&Value::String("control.approval.staged".into()))
            );
        }
        other => {
            return Err(format!(
                "expected control.approval.staged Notify, got {other:?}"
            ));
        }
    }

    // 6. RULE-036 secret canary fails closed with `SECRET_REJECTED` without echoing secret.
    let canary = format!("{}secretcanary123456", "sk-ant-");
    let secret_err = caller.call(
        "command.invoke",
        json_map(json!({ "command": "speak.status", "arguments": { "k": canary } })),
    );
    if let Err(owo_ctl::CtlError::Remote(obj)) = secret_err {
        assert_eq!(obj.code, ErrorCode::SecretRejected);
        assert!(!obj.message.contains("sk-ant-"));
    } else {
        return Err("expected Remote(SecretRejected)".into());
    }

    // 7. `theme.set` fans out `theme.set` notification to `speak`.
    let theme_res = caller
        .call("theme.set", json_map(json!({ "preset": "nord" })))
        .map_err(|e| e.to_string())?;
    assert_eq!(theme_res.get("preset"), Some(&Value::String("nord".into())));
    let pushed_theme = speak.recv_envelope().map_err(|e| e.to_string())?;
    match pushed_theme {
        Envelope::Notify { method, params, .. } => {
            assert_eq!(method, "theme.set");
            assert_eq!(params.get("preset"), Some(&Value::String("nord".into())));
        }
        other => return Err(format!("expected theme.set Notify on speak, got {other:?}")),
    }

    // 8. `event.emit` from `speak` fans out to subscribed `caller`.
    speak
        .send_notify(
            "event.emit",
            None,
            None,
            json_map(json!({
                "topic": "speak.state.changed",
                "source_service": "speak",
                "payload": { "state": "idle" }
            })),
        )
        .map_err(|e| e.to_string())?;
    // Drain any staged approval event first, then expect `speak.dictation.state`.
    let mut saw_speak_event = false;
    for _ in 0..4 {
        let ev = caller.recv_envelope().map_err(|e| e.to_string())?;
        if let Envelope::Notify { method, params, .. } = ev
            && method == "event.emit"
            && params.get("topic") == Some(&Value::String("speak.state.changed".into()))
        {
            saw_speak_event = true;
            break;
        }
    }
    assert!(saw_speak_event);

    // 9. Clean shutdown.
    shutdown.trigger();
    drop(caller);
    drop(speak);
    let join = server_thread
        .join()
        .map_err(|_| "reactor thread panicked".to_string())?;
    join.map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn owod_drains_cleanly_on_update_drain_without_unlinking_inherited_socket() -> Result<(), String> {
    let tmp = ShortTempDir::new("drain")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    write_test_policy(&cfg_dir)?;

    let ctl_path = rt_dir.join("owod.sock");
    let raw_listener = UnixListener::bind(&ctl_path).map_err(|e| e.to_string())?;
    fs::set_permissions(&ctl_path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    let inherited = ManagedSocket::from_inherited(raw_listener, Some(ctl_path.clone()))
        .map_err(|e| e.to_string())?;
    assert!(!inherited.owns_socket_file());

    let mut rcfg = ReactorConfig::production(cfg_dir, rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(inherited, None, rcfg).map_err(|e| e.to_string())?;
    let server_thread = thread::spawn(move || reactor.run());

    let (stream, peer) = connect_with_retry(&ctl_path)?;
    let mut client = CtlClient::from_stream(stream, peer);
    send_hello(&mut client, PeerRole::Client, None)?;

    let drain_res = client
        .call(
            "update.drain",
            json_map(json!({ "target_version": "0.2.0", "deadline_ms": 500 })),
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(drain_res.get("ready"), Some(&Value::Bool(true)));

    // Client receives `hub.draining` with `handoff_mode: "launchd_fd"`.
    let notice = client.recv_envelope().map_err(|e| e.to_string())?;
    match notice {
        Envelope::Notify { method, params, .. } => {
            assert_eq!(method, "hub.draining");
            assert_eq!(
                params.get("handoff_mode"),
                Some(&Value::String("launchd_fd".into()))
            );
        }
        other => return Err(format!("expected hub.draining Notify, got {other:?}")),
    }

    drop(client);
    let join = server_thread
        .join()
        .map_err(|_| "reactor thread panicked".to_string())?;
    join.map_err(|e| e.to_string())?;

    // Inherited socket MUST NOT have been unlinked!
    assert!(ctl_path.exists());
    Ok(())
}

#[test]
fn owod_exits_cleanly_after_idle_timeout_with_zero_peers() -> Result<(), String> {
    let tmp = ShortTempDir::new("idle")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;

    let mut rcfg = ReactorConfig::production(cfg_dir, rt_dir, 0);
    rcfg.idle_timeout = Duration::from_millis(200);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let start = Instant::now();
    let server_thread = thread::spawn(move || reactor.run());

    // Briefly connect and disconnect to verify timer re-arms and fires cleanly.
    let (stream, peer) = connect_with_retry(&ctl_path)?;
    let mut client = CtlClient::from_stream(stream, peer);
    send_hello(&mut client, PeerRole::Client, None)?;
    drop(client);

    let join = server_thread
        .join()
        .map_err(|_| "reactor thread panicked".to_string())?;
    join.map_err(|e| e.to_string())?;
    assert!(start.elapsed() < Duration::from_secs(3));
    Ok(())
}

#[test]
fn owod_rejects_oversize_probe_and_unhandshaken_request_and_serves_ui_sock() -> Result<(), String> {
    let tmp = ShortTempDir::new("sec")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    write_test_policy(&cfg_dir)?;

    let ctl_path = rt_dir.join("owod.sock");
    let ui_path = rt_dir.join("ui.sock");
    let (ctl_sock, ui_sock) =
        bind_self_sockets(&ctl_path, Some(&ui_path)).map_err(|e| e.to_string())?;

    let mut rcfg = ReactorConfig::production(cfg_dir, rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, ui_sock, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server_thread = thread::spawn(move || reactor.run());

    // 1. Pre-allocation OOM probe (`0xFFFF_FFFF`) is closed cleanly.
    let (mut raw_oom, _) = connect_with_retry(&ctl_path)?;
    raw_oom
        .write_all(&[0xFF, 0xFF, 0xFF, 0xFF])
        .map_err(|e| e.to_string())?;
    let mut probe = [0u8; 16];
    let n = raw_oom.read(&mut probe).unwrap_or(0);
    assert_eq!(n, 0);

    // 2. Non-`hello` frame #1 fails closed with `HANDSHAKE_REQUIRED`.
    let (mut raw_nohello, _) = connect_with_retry(&ctl_path)?;
    write_frame(
        &mut raw_nohello,
        &Envelope::Req {
            id: 1,
            method: "health.get".into(),
            params: Map::new(),
        },
        MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let resp = read_frame(&mut raw_nohello, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::HandshakeRequired),
        other => return Err(format!("expected HandshakeRequired, got {other:?}")),
    }

    // 3. Warm `ui.sock` responds to HTTP/1.1 `GET /api/status` over `0600` `AF_UNIX`.
    let (mut ui_stream, _) = connect_with_retry(&ui_path)?;
    ui_stream
        .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut http_resp = String::new();
    let _ = ui_stream.read_to_string(&mut http_resp);
    assert!(http_resp.starts_with("HTTP/1.1 200 OK"));

    // 4. LaunchAgent plist template satisfies OWOD.md §2.1 invariants.
    let plist_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("launchd")
        .join("dev.constdecimalserrno.owod.plist");
    let plist = fs::read_to_string(&plist_path).map_err(|e| e.to_string())?;
    assert!(plist.contains("<integer>384</integer>"));
    assert!(plist.contains("<key>OwoCtlSocket</key>"));
    assert!(plist.contains("<key>OwoUiSocket</key>"));
    assert!(plist.contains("<key>KeepAlive</key>\n  <false/>"));
    assert!(plist.contains("<key>RunAtLoad</key>\n  <false/>"));
    assert!(plist.contains("<key>ExitTimeOut</key>\n  <integer>5</integer>"));

    shutdown.trigger();
    let join = server_thread
        .join()
        .map_err(|_| "reactor thread panicked".to_string())?;
    join.map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn default_open_update_apply_and_opt_in_policy_transitions() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let tmp = ShortTempDir::new("updpol")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    let policy_path = cfg_dir.join("mcp-policy.toml");

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;

    let mut rcfg = ReactorConfig::production(cfg_dir.clone(), rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server_thread = thread::spawn(move || reactor.run());

    let call_apply = |token: Option<&str>| -> Result<Map<String, Value>, String> {
        let (stream, peer) = connect_with_retry(&ctl_path)?;
        let mut client = CtlClient::from_stream(stream, peer);
        send_hello(&mut client, PeerRole::Client, None)?;
        let mut m = Map::new();
        m.insert("dry_run".into(), Value::Bool(false));
        m.insert("components".into(), json!(["owo-speak"]));
        if let Some(t) = token {
            m.insert("approval_token".into(), Value::String(t.into()));
        }
        client.call("update.apply", m).map_err(|e| e.to_string())
    };

    // 1. Absent mcp-policy.toml -> default-open PolicyTier::Allow executes update.apply directly.
    assert!(!policy_path.exists());
    let direct = call_apply(None);
    assert!(
        direct.is_ok(),
        "absent mcp-policy.toml must allow update.apply directly: {direct:?}"
    );

    // 2. Opt-in prompt-user -> requires verified approval token and rejects forged tokens.
    owo_config::write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\n\n[services.control]\nmode = \"prompt-user\"\n",
    )
    .map_err(|e| e.to_string())?;
    let err_missing = call_apply(None)
        .err()
        .ok_or("prompt-user without token must fail")?;
    assert!(
        err_missing.contains("APPROVAL_REQUIRED"),
        "expected APPROVAL_REQUIRED, got: {err_missing}"
    );

    let err_forged = call_apply(Some("apr_forged00000000"))
        .err()
        .ok_or("prompt-user with forged token must fail")?;
    assert!(
        err_forged.contains("approval_token"),
        "expected invalid approval_token error for forged token, got: {err_forged}"
    );

    // 3. Opt-in read-only and deny -> PolicyDenied.
    for mode in ["read-only", "deny"] {
        let body = format!(
            "schema_version = 1\ndefault_action = \"allow\"\n\n[services.control]\nmode = \"{mode}\"\n"
        );
        owo_config::write_atomic_secure(&policy_path, body.as_bytes())
            .map_err(|e| e.to_string())?;
        let err = call_apply(None)
            .err()
            .ok_or_else(|| format!("{mode} must deny update.apply"))?;
        assert!(
            err.contains("POLICY_DENIED"),
            "expected POLICY_DENIED for {mode}, got: {err}"
        );
    }

    // 4. Adversarial 0644 policy file -> fails closed with PolicyDenied.
    owo_config::write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    let err_mode = call_apply(None)
        .err()
        .ok_or("0644 policy must fail closed")?;
    assert!(
        err_mode.contains("POLICY_DENIED"),
        "expected POLICY_DENIED for 0644 file, got: {err_mode}"
    );

    // 5. Restored 0600 allow -> executes directly again.
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    let restored = call_apply(None);
    assert!(
        restored.is_ok(),
        "restored 0600 allow must permit update.apply: {restored:?}"
    );

    shutdown.trigger();
    let join = server_thread
        .join()
        .map_err(|_| "reactor thread panicked".to_string())?;
    join.map_err(|e| e.to_string())?;
    Ok(())
}
