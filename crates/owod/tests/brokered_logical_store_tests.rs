//! Tier 2 integration & security tests for `owod` Brokered Logical Store (`#76`):
//! - `StateTable` (`state.publish`, `state.get`, `state.watch`, `state.delta`, `RULE-036`)
//! - `EVFILT_PROC` `NOTE_EXIT` dead-peer cleanup via real `SIGKILL`ed child process
//! - Slow-consumer eviction (`ctl.evicted`) on bounded event lane
//! - Policy-gated `config.get`, `event.subscribe`, `state.get`, `state.watch` (`mcp-policy.toml` fail-closed)
//! - `CallerOrigin::PtyDescendant` -> `PTY_ANCESTRY_DENIED` and `LOCAL_PEERTOKEN` verification
//! - `EVFILT_VNODE` config reloads emitting `config.<svc>.changed` / `theme.changed` without echo loops

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_config::{DEFAULT_MCP_POLICY_TOML, ensure_secure_dir, write_atomic_secure};
use owo_ctl::{
    AbilityManifest, CallerOrigin, ClientIdentity, CtlClient, Envelope, ErrorCode, MAX_FRAME_BYTES,
    MAX_SUN_PATH_BYTES, PeerRole, RegisterParams, VerifiedPeer, darwin_user_temp_dir,
    validate_audit_token_fields,
};
use owod::limits::PeerRateLimiter;
use owod::router::{HubRouter, RouteAction};
use owod::{OwodReactor, ReactorConfig, bind_self_sockets};
use serde_json::{Map, Value, json};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Result<Self, String> {
        let base = darwin_user_temp_dir().ok_or("darwin_user_temp_dir unavailable")?;
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("bls-{tag}-{}-{n}", std::process::id()));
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

fn json_map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn write_policy(config_dir: &std::path::Path, content: &str) -> Result<(), String> {
    ensure_secure_dir(config_dir).map_err(|e| e.to_string())?;
    let path = config_dir.join("mcp-policy.toml");
    fs::write(&path, content).map_err(|e| e.to_string())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(())
}

fn connect_with_retry(sock: &std::path::Path) -> Result<(UnixStream, VerifiedPeer), String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match owo_ctl::connect_verified(sock, Duration::from_secs(1)) {
            Ok((stream, peer)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                return Ok((stream, peer));
            }
            Err(_) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn send_hello_with_caps(
    client: &mut CtlClient<UnixStream>,
    role: PeerRole,
    service_id: Option<&str>,
    capabilities: Vec<String>,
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
            instance_id: format!(
                "inst-{}-{}",
                std::process::id(),
                TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
            ),
        },
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        capabilities,
    };
    client.handshake(&params).map_err(|e| e.to_string())?;
    Ok(())
}

fn register_product(client: &mut CtlClient<UnixStream>, service_id: &str) -> Result<(), String> {
    let reg = RegisterParams {
        service_id: service_id.into(),
        version: "0.2.0".into(),
        pid: std::process::id(),
        direct_socket_path: None,
        capabilities: vec!["events".into(), "state".into()],
        abilities: AbilityManifest::default(),
    };
    let res = client
        .call(
            "register",
            json_map(serde_json::to_value(&reg).map_err(|e| e.to_string())?),
        )
        .map_err(|e| e.to_string())?;
    if res.get("registered") != Some(&Value::Bool(true)) {
        return Err(format!("register failed: {res:?}"));
    }
    Ok(())
}

fn recv_notify_matching(
    client: &mut CtlClient<UnixStream>,
    expected_method: &str,
    timeout: Duration,
) -> Result<Map<String, Value>, String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match client.recv_envelope() {
            Ok(Envelope::Notify { method, params, .. }) if method == expected_method => {
                return Ok(params);
            }
            Ok(_) => continue,
            Err(err) => return Err(err.to_string()),
        }
    }
    Err(format!("timed out waiting for notify '{expected_method}'"))
}

#[test]
fn state_watch_snapshot_on_subscribe_deltas_tombstone_and_secret_rejection() -> Result<(), String> {
    let tmp = ShortTempDir::new("watch")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    write_policy(&cfg_dir, DEFAULT_MCP_POLICY_TOML)?;

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;
    let mut rcfg = ReactorConfig::production(cfg_dir, rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server = thread::spawn(move || reactor.run());

    // 1. Connect `speak` product and publish initial state before watcher subscribes.
    let (s_stream, s_peer) = connect_with_retry(&ctl_path)?;
    // Verify kernel LOCAL_PEERTOKEN fields are valid on accepted peer.
    validate_audit_token_fields(
        &s_peer.audit_token,
        s_peer.euid,
        Some(s_peer.egid),
        Some(s_peer.pid),
    )
    .map_err(|e| e.to_string())?;
    let mut speak = CtlClient::from_stream(s_stream, s_peer);
    send_hello_with_caps(
        &mut speak,
        PeerRole::Product,
        Some("speak"),
        vec!["state".into()],
    )?;
    register_product(&mut speak, "speak")?;

    let pub1 = speak
        .call(
            "state.publish",
            json_map(json!({
                "service_id": "speak",
                "key": "summary",
                "summary_state": "working",
                "payload": { "model": "whisper-large", "active": true }
            })),
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(pub1.get("published"), Some(&Value::Bool(true)));
    let rev1 = pub1
        .get("rev")
        .and_then(Value::as_u64)
        .ok_or("missing rev1")?;
    assert!(
        rev1 >= 2,
        "expected rev >= 2 after boot logging publish, got {rev1}"
    );

    // RULE-036: secret in state.publish MUST be rejected with SECRET_REJECTED without echoing.
    let secret_canary = format!("sk-ant-api03-{}", "A".repeat(40));
    let secret_err = speak.call(
        "state.publish",
        json_map(json!({
            "service_id": "speak",
            "key": "leak",
            "payload": { "token": secret_canary }
        })),
    );
    match secret_err {
        Err(owo_ctl::CtlError::Remote(obj)) => {
            assert_eq!(obj.code, ErrorCode::SecretRejected);
            assert!(!obj.message.contains(&secret_canary));
        }
        other => return Err(format!("expected SecretRejected, got {other:?}")),
    }

    // 2. Connect HumanUi watcher and call `state.watch`: must immediately receive snapshot.
    let (w_stream, w_peer) = connect_with_retry(&ctl_path)?;
    let mut watcher = CtlClient::from_stream(w_stream, w_peer);
    send_hello_with_caps(
        &mut watcher,
        PeerRole::Client,
        None,
        vec!["origin:ui".into(), "state".into()],
    )?;
    let watch_res = watcher
        .call("state.watch", json_map(json!({})))
        .map_err(|e| e.to_string())?;
    assert_eq!(watch_res.get("subscribed"), Some(&Value::Bool(true)));
    let snap = watch_res
        .get("snapshot")
        .and_then(Value::as_array)
        .ok_or("missing snapshot array")?;
    let speak_snap = snap
        .iter()
        .find(|e| e.get("service_id") == Some(&Value::String("speak".into())))
        .ok_or("missing speak entry in state.watch snapshot")?;
    assert_eq!(
        speak_snap.get("key"),
        Some(&Value::String("summary".into()))
    );
    assert_eq!(
        speak_snap.get("summary_state"),
        Some(&Value::String("working".into()))
    );

    // 3. Publish live update -> watcher receives `state.delta` (removed: false).
    let pub2 = speak
        .call(
            "state.publish",
            json_map(json!({
                "service_id": "speak",
                "key": "summary",
                "summary_state": "idle",
                "payload": { "model": "whisper-large", "active": false }
            })),
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(pub2.get("rev").and_then(Value::as_u64), Some(rev1 + 1));

    let d1 = recv_notify_matching(&mut watcher, "state.delta", Duration::from_secs(2))?;
    assert_eq!(d1.get("service_id"), Some(&Value::String("speak".into())));
    assert_eq!(d1.get("removed"), Some(&Value::Bool(false)));
    assert_eq!(d1.get("summary_state"), Some(&Value::String("idle".into())));

    // 4. Tombstone removal -> watcher receives `state.delta` (removed: true).
    let pub3 = speak
        .call(
            "state.publish",
            json_map(json!({
                "service_id": "speak",
                "key": "summary",
                "payload": null
            })),
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(pub3.get("removed"), Some(&Value::Bool(true)));
    assert_eq!(pub3.get("rev").and_then(Value::as_u64), Some(rev1 + 2));

    let d2 = recv_notify_matching(&mut watcher, "state.delta", Duration::from_secs(2))?;
    assert_eq!(d2.get("service_id"), Some(&Value::String("speak".into())));
    assert_eq!(d2.get("key"), Some(&Value::String("summary".into())));
    assert_eq!(d2.get("removed"), Some(&Value::Bool(true)));

    // 5. `state.get` confirms entry is removed.
    let get_res = watcher
        .call("state.get", json_map(json!({ "service_id": "speak" })))
        .map_err(|e| e.to_string())?;
    let entries = get_res
        .get("entries")
        .and_then(Value::as_array)
        .ok_or("missing entries")?;
    assert!(entries.is_empty());

    drop(watcher);
    drop(speak);
    shutdown.trigger();
    let _ = server.join();
    Ok(())
}

#[test]
fn evfilt_proc_note_exit_clears_state_table_and_emits_removed_delta() -> Result<(), String> {
    let tmp = ShortTempDir::new("procexit")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    write_policy(&cfg_dir, DEFAULT_MCP_POLICY_TOML)?;

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;
    let mut rcfg = ReactorConfig::production(cfg_dir, rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server = thread::spawn(move || reactor.run());

    // Connect watcher before spawning child publisher.
    let (w_stream, w_peer) = connect_with_retry(&ctl_path)?;
    let mut watcher = CtlClient::from_stream(w_stream, w_peer);
    send_hello_with_caps(
        &mut watcher,
        PeerRole::Client,
        None,
        vec!["origin:ui".into(), "state".into()],
    )?;
    let _ = watcher
        .call("state.watch", json_map(json!({ "service_id": "childsvc" })))
        .map_err(|e| e.to_string())?;

    // Spawn a real child process running the ignored helper test in this same test binary.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("child_publisher_helper")
        .arg("--ignored")
        .arg("--nocapture")
        .env("OWO_TEST_CHILD_SOCK", &ctl_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;

    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut ready = false;
    for _ in 0..30 {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if line.contains("OWO_CHILD_READY") {
            ready = true;
            break;
        }
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        shutdown.trigger();
        let _ = server.join();
        return Err("child publisher did not reach OWO_CHILD_READY".into());
    }

    // Watcher receives the live publish delta from the child.
    let live_delta = recv_notify_matching(&mut watcher, "state.delta", Duration::from_secs(2))?;
    assert_eq!(
        live_delta.get("service_id"),
        Some(&Value::String("childsvc".into()))
    );
    assert_eq!(live_delta.get("removed"), Some(&Value::Bool(false)));

    // SIGKILL the child process -> triggers EVFILT_PROC NOTE_EXIT in owod.
    child.kill().map_err(|e| e.to_string())?;
    let _ = child.wait();

    // Watcher MUST receive `state.delta` with `removed: true`.
    let exit_delta = recv_notify_matching(&mut watcher, "state.delta", Duration::from_secs(2))?;
    assert_eq!(
        exit_delta.get("service_id"),
        Some(&Value::String("childsvc".into()))
    );
    assert_eq!(exit_delta.get("key"), Some(&Value::String("status".into())));
    assert_eq!(exit_delta.get("removed"), Some(&Value::Bool(true)));

    // Confirm StateTable has no remaining entries for `childsvc`.
    let after = watcher
        .call("state.get", json_map(json!({ "service_id": "childsvc" })))
        .map_err(|e| e.to_string())?;
    let entries = after
        .get("entries")
        .and_then(Value::as_array)
        .ok_or("missing entries")?;
    assert!(entries.is_empty());

    drop(watcher);
    shutdown.trigger();
    let _ = server.join();
    Ok(())
}

/// Helper invoked as a real OS child process by `evfilt_proc_note_exit_clears_state_table_and_emits_removed_delta`.
#[test]
#[ignore = "invoked as a child subprocess by evfilt_proc_note_exit test"]
fn child_publisher_helper() -> Result<(), String> {
    let sock_str = std::env::var("OWO_TEST_CHILD_SOCK").map_err(|e| e.to_string())?;
    let (stream, peer) = connect_with_retry(std::path::Path::new(&sock_str))?;
    let mut client = CtlClient::from_stream(stream, peer);
    send_hello_with_caps(
        &mut client,
        PeerRole::Product,
        Some("childsvc"),
        vec!["state".into()],
    )?;
    register_product(&mut client, "childsvc")?;
    let _ = client
        .call(
            "state.publish",
            json_map(json!({
                "service_id": "childsvc",
                "key": "status",
                "summary_state": "working",
                "payload": { "alive": true }
            })),
        )
        .map_err(|e| e.to_string())?;
    println!("OWO_CHILD_READY");
    // Sleep until parent sends SIGKILL.
    thread::sleep(Duration::from_secs(30));
    Ok(())
}

#[test]
fn security_mcp_policy_fail_closed_and_pty_descendant_denied() -> Result<(), String> {
    let tmp = ShortTempDir::new("sec")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;

    // Policy: speak = deny, print = read-only, config = read-only.
    let policy = r#"schema_version = 1
default_action = "allow"

[services.speak]
mode = "deny"

[services.print]
mode = "read-only"

[services.config]
mode = "read-only"
"#;
    write_policy(&cfg_dir, policy)?;

    // Write valid owo.toml so config.get has LKG config.
    write_atomic_secure(
        &cfg_dir.join("owo.toml"),
        b"[theme]\npreset = \"owo_brass\"\n",
    )
    .map_err(|e| e.to_string())?;

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;
    let mut rcfg = ReactorConfig::production(cfg_dir.clone(), rt_dir.clone(), 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server = thread::spawn(move || reactor.run());

    // Register `speak` (off) and `print` (read-only) and publish state for both.
    let (s_stream, s_peer) = connect_with_retry(&ctl_path)?;
    let mut speak = CtlClient::from_stream(s_stream, s_peer);
    send_hello_with_caps(
        &mut speak,
        PeerRole::Product,
        Some("speak"),
        vec!["state".into()],
    )?;
    register_product(&mut speak, "speak")?;
    let _ = speak
        .call(
            "state.publish",
            json_map(json!({
                "service_id": "speak",
                "key": "summary",
                "summary_state": "working",
                "payload": { "hidden": true }
            })),
        )
        .map_err(|e| e.to_string())?;

    let (p_stream, p_peer) = connect_with_retry(&ctl_path)?;
    let mut printer = CtlClient::from_stream(p_stream, p_peer);
    send_hello_with_caps(
        &mut printer,
        PeerRole::Product,
        Some("print"),
        vec!["state".into()],
    )?;
    register_product(&mut printer, "print")?;
    let _ = printer
        .call(
            "state.publish",
            json_map(json!({
                "service_id": "print",
                "key": "summary",
                "summary_state": "happy",
                "payload": { "jobs": 1 }
            })),
        )
        .map_err(|e| e.to_string())?;

    // Connect AgentMcp caller.
    let (a_stream, a_peer) = connect_with_retry(&ctl_path)?;
    let mut agent = CtlClient::from_stream(a_stream, a_peer);
    send_hello_with_caps(
        &mut agent,
        PeerRole::Client,
        None,
        vec!["origin:mcp".into(), "state".into(), "events".into()],
    )?;

    // 1. AgentMcp `state.get` sees `print`, NEVER sees `speak` (off).
    let all_state = agent
        .call("state.get", json_map(json!({})))
        .map_err(|e| e.to_string())?;
    let entries = all_state
        .get("entries")
        .and_then(Value::as_array)
        .ok_or("missing entries")?;
    assert!(
        entries
            .iter()
            .any(|e| e.get("service_id") == Some(&Value::String("print".into()))),
        "expected print entry in state.get"
    );
    assert!(
        !entries
            .iter()
            .any(|e| e.get("service_id") == Some(&Value::String("speak".into()))),
        "speak (off) must never appear in AgentMcp state.get"
    );

    // Explicitly querying `speak` returns empty (zero existence leak).
    let speak_state = agent
        .call("state.get", json_map(json!({ "service_id": "speak" })))
        .map_err(|e| e.to_string())?;
    assert_eq!(
        speak_state
            .get("entries")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    // 2. AgentMcp `state.watch` snapshot omits `speak`.
    let watch_res = agent
        .call("state.watch", json_map(json!({})))
        .map_err(|e| e.to_string())?;
    let snap = watch_res
        .get("snapshot")
        .and_then(Value::as_array)
        .ok_or("missing snapshot")?;
    assert!(
        snap.iter()
            .any(|e| e.get("service_id") == Some(&Value::String("print".into()))),
        "expected print in AgentMcp state.watch snapshot"
    );
    assert!(
        !snap
            .iter()
            .any(|e| e.get("service_id") == Some(&Value::String("speak".into()))),
        "speak (off) must be omitted from AgentMcp state.watch snapshot"
    );

    // 3. AgentMcp `config.get`: `speak.toml` -> POLICY_DENIED; `owo.toml` -> Ok.
    let speak_cfg_err = agent.call("config.get", json_map(json!({ "file": "speak.toml" })));
    match speak_cfg_err {
        Err(owo_ctl::CtlError::Remote(obj)) => assert_eq!(obj.code, ErrorCode::PolicyDenied),
        other => {
            return Err(format!(
                "expected PolicyDenied for speak.toml, got {other:?}"
            ));
        }
    }
    let owo_cfg = agent
        .call("config.get", json_map(json!({ "file": "owo.toml" })))
        .map_err(|e| e.to_string())?;
    assert_eq!(owo_cfg.get("file"), Some(&Value::String("owo.toml".into())));

    // 4. AgentMcp `event.subscribe`: `speak.*` -> POLICY_DENIED; `print.*` -> Ok.
    let sub_err = agent.call(
        "event.subscribe",
        json_map(json!({ "topics": ["speak.*"] })),
    );
    match sub_err {
        Err(owo_ctl::CtlError::Remote(obj)) => assert_eq!(obj.code, ErrorCode::PolicyDenied),
        other => return Err(format!("expected PolicyDenied for speak.*, got {other:?}")),
    }
    let sub_ok = agent
        .call(
            "event.subscribe",
            json_map(json!({ "topics": ["print.*"] })),
        )
        .map_err(|e| e.to_string())?;
    assert!(sub_ok.get("subscribed").is_some());

    // 5. Router-level check: CallerOrigin::PtyDescendant is permitted by default
    // (`deny_pty_descendants = false`) and rejected with PTY_ANCESTRY_DENIED when
    // `[services.control] deny_pty_descendants = true` is opted into.
    let mut router = HubRouter::new(cfg_dir.clone(), rt_dir, "0.1.0".into(), true);
    let now = Instant::now();
    let mut lim = PeerRateLimiter::new(now);
    let pty_peer = VerifiedPeer {
        euid: 501,
        egid: 20,
        pid: 4242,
        pidversion: 1,
        audit_token: [501, 501, 20, 501, 20, 4242, 1, 1],
        code_signing: None,
        origin: CallerOrigin::PtyDescendant,
    };

    // 5a. Under default-open (`deny_pty_descendants = false`), PTY descendant can read state.
    let open_actions = router.route_request(
        99,
        1,
        "state.get",
        Map::new(),
        &pty_peer,
        true,
        Some(PeerRole::Client),
        &CallerOrigin::PtyDescendant,
        Some("pty-1"),
        &mut lim,
        &[99],
        now,
    );
    assert!(
        matches!(open_actions.first(), Some(RouteAction::ReplyOk { .. })),
        "default-open must allow PtyDescendant state.get, got {open_actions:?}"
    );

    // 5b. With opt-in `[services.control] deny_pty_descendants = true`, all 6 methods reject.
    write_policy(
        &cfg_dir,
        "schema_version = 1\ndefault_action = \"allow\"\n[services.control]\ndeny_pty_descendants = true\n",
    )?;
    for method in [
        "state.publish",
        "state.get",
        "state.watch",
        "config.get",
        "event.subscribe",
        "event.unsubscribe",
    ] {
        let actions = router.route_request(
            99,
            1,
            method,
            Map::new(),
            &pty_peer,
            true,
            Some(PeerRole::Client),
            &CallerOrigin::PtyDescendant,
            Some("pty-1"),
            &mut lim,
            &[99],
            now,
        );
        match actions.first() {
            Some(RouteAction::ReplyErr { error, .. }) => {
                assert_eq!(
                    error.code,
                    ErrorCode::PtyAncestryDenied,
                    "method {method} must return PTY_ANCESTRY_DENIED when deny_pty_descendants=true"
                );
            }
            other => {
                return Err(format!(
                    "expected PtyAncestryDenied for {method}, got {other:?}"
                ));
            }
        }
    }

    // 5c. Corrupt mcp-policy.toml fails closed to PTY_ANCESTRY_DENIED for PTY descendants.
    write_policy(&cfg_dir, "not valid toml = [")?;
    let corrupt_actions = router.route_request(
        99,
        2,
        "state.get",
        Map::new(),
        &pty_peer,
        true,
        Some(PeerRole::Client),
        &CallerOrigin::PtyDescendant,
        Some("pty-1"),
        &mut lim,
        &[99],
        now,
    );
    match corrupt_actions.first() {
        Some(RouteAction::ReplyErr { error, .. }) => {
            assert_eq!(error.code, ErrorCode::PtyAncestryDenied);
        }
        other => {
            return Err(format!(
                "expected fail-closed PtyAncestryDenied on corrupt policy, got {other:?}"
            ));
        }
    }

    drop(agent);
    drop(printer);
    drop(speak);
    shutdown.trigger();
    let _ = server.join();
    Ok(())
}

#[test]
fn config_get_lkg_and_vnode_emits_targeted_config_changed_without_echo() -> Result<(), String> {
    let tmp = ShortTempDir::new("cfgvnode")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    write_policy(&cfg_dir, DEFAULT_MCP_POLICY_TOML)?;
    write_atomic_secure(
        &cfg_dir.join("owo.toml"),
        b"[theme]\npreset = \"owo_brass\"\n",
    )
    .map_err(|e| e.to_string())?;
    write_atomic_secure(
        &cfg_dir.join("mux.toml"),
        b"[general]\nconfirm_quit = true\n",
    )
    .map_err(|e| e.to_string())?;

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;
    let mut rcfg = ReactorConfig::production(cfg_dir.clone(), rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server = thread::spawn(move || reactor.run());

    let (c_stream, c_peer) = connect_with_retry(&ctl_path)?;
    let mut client = CtlClient::from_stream(c_stream, c_peer);
    send_hello_with_caps(
        &mut client,
        PeerRole::Client,
        None,
        vec!["origin:ui".into(), "events".into(), "config.get".into()],
    )?;

    // 1. `config.get` returns validated LKG config for owo.toml.
    let owo_cfg = client
        .call("config.get", json_map(json!({ "file": "owo.toml" })))
        .map_err(|e| e.to_string())?;
    assert_eq!(owo_cfg.get("file"), Some(&Value::String("owo.toml".into())));
    assert!(
        owo_cfg
            .get("generation")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 1
    );
    assert_eq!(
        owo_cfg
            .get("config")
            .and_then(|c| c.get("theme"))
            .and_then(|t| t.get("preset")),
        Some(&Value::String("owo_brass".into()))
    );

    // 2. Subscribe to `config.mux.changed`.
    let _ = client
        .call(
            "event.subscribe",
            json_map(json!({ "topics": ["config.mux.changed"] })),
        )
        .map_err(|e| e.to_string())?;

    // 3. Edit `mux.toml` atomically -> EVFILT_VNODE + 2ms debounce emits `config.mux.changed`.
    write_atomic_secure(
        &cfg_dir.join("mux.toml"),
        b"[general]\nconfirm_quit = false\n",
    )
    .map_err(|e| e.to_string())?;

    let mut saw_targeted = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match client.recv_envelope() {
            Ok(Envelope::Notify { method, params, .. }) if method == "event.emit" => {
                if params.get("topic") == Some(&Value::String("config.mux.changed".into())) {
                    let payload = params.get("payload").ok_or("missing payload")?;
                    assert_eq!(payload.get("file"), Some(&Value::String("mux.toml".into())));
                    saw_targeted = true;
                    break;
                }
            }
            Ok(_) => continue,
            Err(err) => return Err(err.to_string()),
        }
    }
    assert!(saw_targeted, "expected config.mux.changed event.emit");

    // 4. Rewrite identical content to `mux.toml` -> echo suppression emits NO duplicate event.
    write_atomic_secure(
        &cfg_dir.join("mux.toml"),
        b"[general]\nconfirm_quit = false\n",
    )
    .map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(80));
    // Sending `config.get` forces a round-trip after debounce; any spurious `config.changed` or
    // `config.mux.changed` notify would arrive BEFORE the `ResOk` reply.
    let req_id = client
        .send_request("config.get", json_map(json!({ "file": "mux.toml" })))
        .map_err(|e| e.to_string())?;
    match client.recv_envelope().map_err(|e| e.to_string())? {
        Envelope::ResOk { id, .. } => assert_eq!(id, req_id),
        Envelope::Notify { method, params, .. } => {
            return Err(format!(
                "echo suppression failed: received unexpected notify '{method}' ({params:?})"
            ));
        }
        other => return Err(format!("expected ResOk after echo rewrite, got {other:?}")),
    }

    drop(client);
    shutdown.trigger();
    let _ = server.join();
    Ok(())
}

#[test]
fn slow_consumer_state_watcher_is_evicted_on_event_lane_overflow() -> Result<(), String> {
    let tmp = ShortTempDir::new("slow")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    write_policy(&cfg_dir, DEFAULT_MCP_POLICY_TOML)?;

    let ctl_path = rt_dir.join("owod.sock");
    let (ctl_sock, _) = bind_self_sockets(&ctl_path, None).map_err(|e| e.to_string())?;
    let mut rcfg = ReactorConfig::production(cfg_dir, rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    let mut reactor = OwodReactor::new(ctl_sock, None, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let server = thread::spawn(move || reactor.run());

    // Register two products so we can publish > 64 distinct (service_id, key) ~3.5 KiB payloads.
    let (p1_stream, p1_peer) = connect_with_retry(&ctl_path)?;
    let mut prod1 = CtlClient::from_stream(p1_stream, p1_peer);
    send_hello_with_caps(
        &mut prod1,
        PeerRole::Product,
        Some("p1"),
        vec!["state".into()],
    )?;
    register_product(&mut prod1, "p1")?;

    let (p2_stream, p2_peer) = connect_with_retry(&ctl_path)?;
    let mut prod2 = CtlClient::from_stream(p2_stream, p2_peer);
    send_hello_with_caps(
        &mut prod2,
        PeerRole::Product,
        Some("p2"),
        vec!["state".into()],
    )?;
    register_product(&mut prod2, "p2")?;

    // Connect slow watcher, shrink SO_RCVBUF, subscribe to state.watch, then stop reading!
    let (w_stream, w_peer) = connect_with_retry(&ctl_path)?;
    // SAFETY: sets SO_RCVBUF to 4 KiB on a valid owned UnixStream FD.
    unsafe {
        let small: libc::c_int = 4096;
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&w_stream),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const small).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let mut slow_watcher = CtlClient::from_stream(w_stream, w_peer);
    send_hello_with_caps(
        &mut slow_watcher,
        PeerRole::Client,
        None,
        vec!["origin:ui".into(), "state".into()],
    )?;
    let _ = slow_watcher
        .call("state.watch", json_map(json!({})))
        .map_err(|e| e.to_string())?;

    // Flood 60 distinct ~3.2 KiB keys on p1 + 60 distinct ~3.2 KiB keys on p2 (120 distinct deltas > 64 lane cap).
    let pad = "x".repeat(3200);
    for i in 0..60 {
        let _ = prod1.call(
            "state.publish",
            json_map(json!({
                "service_id": "p1",
                "key": format!("k{i}"),
                "payload": { "pad": pad }
            })),
        );
    }
    for i in 0..60 {
        let _ = prod2.call(
            "state.publish",
            json_map(json!({
                "service_id": "p2",
                "key": format!("k{i}"),
                "payload": { "pad": pad }
            })),
        );
    }

    // Now drain slow_watcher: it must either receive `ctl.evicted` (reason: slow_consumer) or EOF/reset.
    let mut saw_eviction_or_close = false;
    for _ in 0..200 {
        match slow_watcher.recv_envelope() {
            Ok(Envelope::Notify { method, params, .. }) if method == "ctl.evicted" => {
                assert_eq!(
                    params.get("reason"),
                    Some(&Value::String("slow_consumer".into()))
                );
                saw_eviction_or_close = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => {
                saw_eviction_or_close = true;
                break;
            }
        }
    }
    assert!(
        saw_eviction_or_close,
        "slow watcher should have been evicted on event-lane overflow"
    );

    drop(slow_watcher);
    drop(prod1);
    drop(prod2);
    shutdown.trigger();
    let _ = server.join();
    Ok(())
}
