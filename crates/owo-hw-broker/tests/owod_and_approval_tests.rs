use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_ctl::{
    CAPABILITY_LIFECYCLE, CtlServerSession, CtlUnixListener, Envelope, HelloSnapshot,
    LifecycleCloseWindowsResult, LifecycleQuitResult, PeerAuthPolicy, PeerRole, RegisterParams,
    RegisterResult, RiskTier, ServerConfig, StateDeltaParams, StateEntry, StatePublishParams,
    StateWatchResult, SummaryState, ThemePreset, UpdateDrainResult, UpdatePrepareResult,
    is_valid_approval_id,
};
use owo_hw_broker::{
    BrokerError, BrokerExitReason, BrokerServerConfig, BuddyMirrorState, HardwareBroker,
    HardwareTransport, MAX_APPROVAL_FILES_SCAN, MockVialHidTransport,
    build_presence_publish_params, default_broker_socket_path, hardware_ability_manifest,
    serve_broker_until, serve_broker_with_listener, summary_state_as_avatar,
    verify_and_consume_hardware_approval,
};
use owo_ipc::UnixIpcListener;
use serde_json::{Map, Value, json};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn short_test_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("OWO_TEST_SOCK_DIR")
        .filter(|v| !v.is_empty() && v.len() < 55)
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("RUNNER_TEMP")
                .filter(|v| !v.is_empty() && v.len() < 55)
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("target/s"));
    fs::create_dir_all(&base)?;
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("o-{tag}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

#[derive(Clone, Default)]
struct RecordingTerminalTransport {
    avatar_states: Arc<Mutex<Vec<String>>>,
    connected: bool,
}

impl RecordingTerminalTransport {
    fn new(connected: bool) -> Self {
        Self {
            avatar_states: Arc::new(Mutex::new(Vec::new())),
            connected,
        }
    }

    fn recorded_states(&self) -> Vec<String> {
        self.avatar_states
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl HardwareTransport for RecordingTerminalTransport {
    fn is_connected(&self) -> bool {
        self.connected
    }

    fn port_path(&self) -> Option<&str> {
        self.connected.then_some("/dev/cu.usbmodem303A2")
    }

    fn send_command(&mut self, command: &Value) -> Result<Value, BrokerError> {
        if !self.connected {
            return Err(BrokerError::Disconnected("not connected".into()));
        }
        let cmd = command.get("cmd").and_then(Value::as_str).unwrap_or("");
        if cmd == "avatar.set"
            && let Some(state) = command.get("state").and_then(Value::as_str)
            && let Ok(mut guard) = self.avatar_states.lock()
        {
            guard.push(state.to_string());
        }
        Ok(json!({
            "ok": true,
            "cmd": cmd,
            "connected": true,
        }))
    }

    fn disconnect(&mut self) {
        self.connected = false;
    }
}

#[test]
fn hardware_ability_manifest_is_valid_and_matches_pillar5_risk_tiers()
-> Result<(), Box<dyn std::error::Error>> {
    let manifest = hardware_ability_manifest();
    manifest.validate()?;
    assert_eq!(manifest.commands.len(), 40);
    assert_eq!(manifest.surfaces.len(), 3);
    let surface_paths: Vec<Option<&str>> = manifest
        .surfaces
        .iter()
        .map(|s| s.path.as_deref())
        .collect();
    assert_eq!(
        surface_paths,
        vec![Some("terminal"), Some("pad"), Some("viewer")]
    );
    assert!(manifest.surfaces.iter().all(|s| s.surface == "hardware"));

    for viewer_cmd in [
        "hardware.viewer_get_state",
        "hardware.viewer_set_view",
        "hardware.viewer_set_camera",
        "hardware.viewer_set_blowout",
        "hardware.viewer_select_parts",
        "hardware.viewer_set_schematic",
        "hardware.viewer_reset",
        "hardware.viewer_capture_screenshot",
        "hardware.viewer_ack_state",
    ] {
        let spec = manifest
            .commands
            .iter()
            .find(|c| c.name == viewer_cmd)
            .ok_or_else(|| format!("missing {viewer_cmd}"))?;
        assert_eq!(spec.risk_tier, RiskTier::ReadOnly);
        assert!(!spec.requires_approval);
    }

    let wipe = manifest
        .commands
        .iter()
        .find(|c| c.name == "hardware.system_factory_wipe")
        .ok_or("missing hardware.system_factory_wipe")?;
    assert_eq!(wipe.risk_tier, RiskTier::Physical);
    assert!(wipe.requires_approval);

    let vial_write = manifest
        .commands
        .iter()
        .find(|c| c.name == "hardware.vial_set_keymap")
        .ok_or("missing hardware.vial_set_keymap")?;
    assert!(vial_write.requires_approval);

    let status = manifest
        .commands
        .iter()
        .find(|c| c.name == "hardware.get_terminal_status")
        .ok_or("missing hardware.get_terminal_status")?;
    assert_eq!(status.risk_tier, RiskTier::ReadOnly);
    assert!(!status.requires_approval);

    let default_sock = default_broker_socket_path()?;
    assert!(default_sock.ends_with("hardware/broker.sock"));
    Ok(())
}

#[test]
fn buddy_mirror_state_aggregates_all_six_states_and_ignores_hardware_self_updates() {
    assert_eq!(summary_state_as_avatar(SummaryState::Idle), "idle");
    assert_eq!(summary_state_as_avatar(SummaryState::Thinking), "thinking");
    assert_eq!(summary_state_as_avatar(SummaryState::Working), "working");
    assert_eq!(summary_state_as_avatar(SummaryState::Happy), "happy");
    assert_eq!(summary_state_as_avatar(SummaryState::Alert), "alert");
    assert_eq!(summary_state_as_avatar(SummaryState::Sleeping), "sleeping");

    let mut mirror = BuddyMirrorState::new();
    let initial = vec![
        StateEntry {
            service_id: "hardware".into(),
            key: "presence".into(),
            summary_state: Some(SummaryState::Sleeping),
            payload: Map::new(),
            updated_at_unix_ms: 1,
        },
        StateEntry {
            service_id: "mux".into(),
            key: "session".into(),
            summary_state: Some(SummaryState::Thinking),
            payload: Map::new(),
            updated_at_unix_ms: 2,
        },
    ];
    assert_eq!(
        mirror.apply_snapshot(&initial),
        Some(SummaryState::Thinking)
    );

    // Hardware's own delta is ignored.
    let self_delta = StateDeltaParams {
        service_id: "hardware".into(),
        key: "presence".into(),
        removed: false,
        summary_state: Some(SummaryState::Alert),
        payload: None,
        updated_at_unix_ms: 3,
    };
    assert_eq!(mirror.apply_delta(&self_delta), None);
    assert_eq!(mirror.effective_state(), SummaryState::Thinking);

    // Higher-priority Working overrides Thinking; Alert overrides Working.
    let working_delta = StateDeltaParams {
        service_id: "print".into(),
        key: "job".into(),
        removed: false,
        summary_state: Some(SummaryState::Working),
        payload: None,
        updated_at_unix_ms: 4,
    };
    assert_eq!(
        mirror.apply_delta(&working_delta),
        Some(SummaryState::Working)
    );

    let alert_delta = StateDeltaParams {
        service_id: "speak".into(),
        key: "mic".into(),
        removed: false,
        summary_state: Some(SummaryState::Alert),
        payload: None,
        updated_at_unix_ms: 5,
    };
    assert_eq!(mirror.apply_delta(&alert_delta), Some(SummaryState::Alert));

    // Removing Alert restores Working; removing Print restores Thinking; removing Mux restores Idle.
    let remove_alert = StateDeltaParams {
        removed: true,
        summary_state: None,
        ..alert_delta
    };
    assert_eq!(
        mirror.apply_delta(&remove_alert),
        Some(SummaryState::Working)
    );

    let remove_working = StateDeltaParams {
        removed: true,
        summary_state: None,
        ..working_delta
    };
    assert_eq!(
        mirror.apply_delta(&remove_working),
        Some(SummaryState::Thinking)
    );

    let remove_mux = StateDeltaParams {
        service_id: "mux".into(),
        key: "session".into(),
        removed: true,
        summary_state: None,
        payload: None,
        updated_at_unix_ms: 6,
    };
    assert_eq!(mirror.apply_delta(&remove_mux), Some(SummaryState::Idle));
}

#[test]
fn hw_broker_registers_on_owod_publishes_presence_mirrors_state_watch_and_handles_invoke()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("owod")?;
    let owod_sock = root.join("owod.sock");
    let broker_sock = root.join("broker.sock");

    let listener = CtlUnixListener::bind(&owod_sock)?;

    let transport = RecordingTerminalTransport::new(true);
    let recorded_ref = transport.clone();
    let broker = Arc::new(HardwareBroker::with_vial(
        transport,
        MockVialHidTransport::default(),
        Duration::from_millis(500),
        None,
    ));

    // Verify presence payload helper directly too.
    let presence = broker.presence_snapshot()?;
    let pub_params = build_presence_publish_params(&presence);
    pub_params.validate()?;
    assert_eq!(pub_params.service_id, "hardware");
    assert_eq!(pub_params.key, "presence");
    assert_eq!(pub_params.summary_state, Some(SummaryState::Idle));

    let shutdown = Arc::new(AtomicBool::new(false));
    let server_cfg = BrokerServerConfig::new(broker_sock, None)
        .with_owod_socket(Some(owod_sock))
        .with_owod_peer_policy(PeerAuthPolicy::default());

    let broker_bg = Arc::clone(&broker);
    let shutdown_bg = Arc::clone(&shutdown);
    let broker_thread =
        thread::spawn(move || serve_broker_until(&server_cfg, broker_bg, shutdown_bg));

    // Mock owod hub session accepting owo-hw-broker.
    let (stream, peer) = listener.accept_verified()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut session = CtlServerSession::new(stream, peer);

    // 1. Handshake (`hello`).
    let hello = session.accept_hello(
        &ServerConfig::default(),
        "ses_0123456789abcdef".into(),
        HelloSnapshot {
            theme_preset: ThemePreset::OwoBrass,
            config_rev: 1,
        },
    )?;
    assert_eq!(hello.role, PeerRole::Product);
    assert_eq!(hello.client.service_id.as_deref(), Some("hardware"));

    // 2. `register` with AbilityManifest.
    let Envelope::Req { id, method, params } = session.recv_envelope()? else {
        return Err("expected register request".into());
    };
    assert_eq!(method, "register");
    let reg: RegisterParams = serde_json::from_value(Value::Object(params))?;
    reg.validate()?;
    assert_eq!(reg.service_id, "hardware");
    assert_eq!(reg.abilities.commands.len(), 40);
    let reg_res = RegisterResult {
        registered: true,
        service_id: "hardware".into(),
        registry_rev: 1,
    };
    let Value::Object(reg_res_map) = serde_json::to_value(&reg_res)? else {
        return Err("register result not object".into());
    };
    session.send_response_ok(id, reg_res_map)?;

    // 3. `state.publish` with live USB/HID presence.
    let Envelope::Req { id, method, params } = session.recv_envelope()? else {
        return Err("expected state.publish request".into());
    };
    assert_eq!(method, "state.publish");
    let state_pub: StatePublishParams = serde_json::from_value(Value::Object(params))?;
    state_pub.validate()?;
    assert_eq!(state_pub.service_id, "hardware");
    assert_eq!(state_pub.key, "presence");
    assert_eq!(state_pub.summary_state, Some(SummaryState::Idle));
    assert_eq!(
        state_pub.payload.get("terminal_connected"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        state_pub.payload.get("vial_connected"),
        Some(&Value::Bool(true))
    );
    let mut pub_ok = Map::new();
    pub_ok.insert("published".into(), Value::Bool(true));
    session.send_response_ok(id, pub_ok.clone())?;

    // 3b. Initial `state.publish` for declarative `viewer_state`.
    let Envelope::Req { id, method, params } = session.recv_envelope()? else {
        return Err("expected viewer_state state.publish request".into());
    };
    assert_eq!(method, "state.publish");
    let viewer_pub: StatePublishParams = serde_json::from_value(Value::Object(params))?;
    assert_eq!(viewer_pub.service_id, "hardware");
    assert_eq!(viewer_pub.key, "viewer_state");
    assert_eq!(
        viewer_pub.payload.get("schema_version"),
        Some(&Value::from(1))
    );
    assert_eq!(viewer_pub.payload.get("revision"), Some(&Value::from(0)));
    session.send_response_ok(id, pub_ok)?;

    // 4. `state.watch` subscription returning initial snapshot (`mux` = Working).
    let Envelope::Req { id, method, .. } = session.recv_envelope()? else {
        return Err("expected state.watch request".into());
    };
    assert_eq!(method, "state.watch");
    let watch_res = StateWatchResult {
        subscribed: true,
        snapshot: vec![StateEntry {
            service_id: "mux".into(),
            key: "active".into(),
            summary_state: Some(SummaryState::Working),
            payload: Map::new(),
            updated_at_unix_ms: 100,
        }],
    };
    let Value::Object(watch_res_map) = serde_json::to_value(&watch_res)? else {
        return Err("watch result not object".into());
    };
    session.send_response_ok(id, watch_res_map)?;

    // 5. Push live `state.delta` (speak = Alert -> removed -> mux removed).
    let send_delta = |sess: &mut CtlServerSession<_>,
                      delta: &StateDeltaParams|
     -> Result<(), Box<dyn std::error::Error>> {
        let Value::Object(map) = serde_json::to_value(delta)? else {
            return Err("delta not object".into());
        };
        sess.send_notify("state.delta", Some(1), Some(200), map)?;
        Ok(())
    };
    send_delta(
        &mut session,
        &StateDeltaParams {
            service_id: "speak".into(),
            key: "dictation".into(),
            removed: false,
            summary_state: Some(SummaryState::Alert),
            payload: None,
            updated_at_unix_ms: 101,
        },
    )?;
    send_delta(
        &mut session,
        &StateDeltaParams {
            service_id: "speak".into(),
            key: "dictation".into(),
            removed: true,
            summary_state: None,
            payload: None,
            updated_at_unix_ms: 102,
        },
    )?;
    send_delta(
        &mut session,
        &StateDeltaParams {
            service_id: "mux".into(),
            key: "active".into(),
            removed: true,
            summary_state: None,
            payload: None,
            updated_at_unix_ms: 103,
        },
    )?;

    // 6. Forward `command.invoke` (`hardware.get_terminal_status`) and verify reply.
    let mut invoke_params = Map::new();
    invoke_params.insert(
        "command".into(),
        Value::String("hardware.get_terminal_status".into()),
    );
    invoke_params.insert("arguments".into(), Value::Object(Map::new()));
    let invoke_id = session.send_request("command.invoke", invoke_params)?;
    let Envelope::ResOk { id: res_id, result } = session.recv_envelope()? else {
        return Err("expected ResOk for command.invoke".into());
    };
    assert_eq!(res_id, invoke_id);
    assert_eq!(result.get("ok"), Some(&Value::Bool(true)));
    assert_eq!(
        result.get("cmd"),
        Some(&Value::String("device.info".into()))
    );

    // Verify OwO Terminal received the full 6-state Buddy sequence: working -> alert -> working -> idle.
    let states = recorded_ref.recorded_states();
    assert_eq!(states, vec!["working", "alert", "working", "idle"]);

    shutdown.store(true, Ordering::Release);
    drop(session);
    drop(listener);
    let reason = broker_thread.join().map_err(|_| "broker panicked")??;
    assert_eq!(reason, BrokerExitReason::ShutdownRequested);
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn inherited_launchd_socket_is_not_unlinked_on_broker_exit()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("inh")?;
    let sock_path = root.join("broker.sock");
    let raw_listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let inherited = UnixIpcListener::from_inherited(raw_listener, sock_path.clone())?;
    assert!(!inherited.owns_socket_file());

    let shutdown = Arc::new(AtomicBool::new(false));
    let broker = Arc::new(HardwareBroker::new(RecordingTerminalTransport::new(true)));
    let cfg = BrokerServerConfig::new(sock_path.clone(), Some(Duration::from_millis(80)));

    let reason = serve_broker_with_listener(inherited, &cfg, broker, shutdown)?;
    assert_eq!(reason, BrokerExitReason::IdleTimeout);
    assert!(
        sock_path.exists(),
        "launchd-inherited socket must remain on disk after idle exit"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn approval_scan_cap_is_256_and_uses_canonical_owo_ctl_approval_ids()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(MAX_APPROVAL_FILES_SCAN, 256);

    let root = short_test_dir("apr")?;
    let approvals_dir = root.join("approvals");
    fs::create_dir_all(&approvals_dir)?;
    fs::set_permissions(&approvals_dir, fs::Permissions::from_mode(0o700))?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let future = now + 300;
    let args = json!({"layer": 0, "row": 0, "col": 0, "keycode": 42});

    // Uppercase hex ID is rejected by canonical owo_ctl::is_valid_approval_id (`^apr_[0-9a-f]{16,64}$`).
    let upper_id = "apr_AAAABBBBCCCCDDDD";
    assert!(!is_valid_approval_id(upper_id));
    let upper_card = json!({
        "id": upper_id,
        "status": "approved",
        "expires_at_secs": future,
        "danger": false,
        "high_risk": false,
        "action": {
            "kind": "service_call",
            "service": "hardware",
            "tool": "vial_set_keymap",
            "arguments": args,
        }
    });
    let upper_path = approvals_dir.join(format!("{upper_id}.json"));
    fs::write(&upper_path, serde_json::to_vec_pretty(&upper_card)?)?;
    fs::set_permissions(&upper_path, fs::Permissions::from_mode(0o600))?;

    let mut consumed = HashMap::new();
    assert!(
        verify_and_consume_hardware_approval(
            Some(&approvals_dir),
            "vial_set_keymap",
            &args,
            &mut consumed,
            false,
        )
        .is_err(),
        "uppercase hex approval ID must be rejected"
    );

    // 64-hex lowercase ID is accepted by canonical owo_ctl::is_valid_approval_id (previously capped at 32).
    let long_id = "apr_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(is_valid_approval_id(long_id));
    let long_card = json!({
        "id": long_id,
        "status": "approved",
        "expires_at_secs": future,
        "danger": false,
        "high_risk": false,
        "action": {
            "kind": "service_call",
            "service": "hardware",
            "tool": "vial_set_keymap",
            "arguments": args,
        }
    });
    let long_path = approvals_dir.join(format!("{long_id}.json"));
    fs::write(&long_path, serde_json::to_vec_pretty(&long_card)?)?;
    fs::set_permissions(&long_path, fs::Permissions::from_mode(0o600))?;

    verify_and_consume_hardware_approval(
        Some(&approvals_dir),
        "vial_set_keymap",
        &args,
        &mut consumed,
        false,
    )?;

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

fn accept_broker_bridge_session(
    listener: &CtlUnixListener,
) -> Result<
    (
        CtlServerSession<std::os::unix::net::UnixStream>,
        owo_ctl::HelloParams,
        RegisterParams,
    ),
    Box<dyn std::error::Error>,
> {
    let (stream, peer) = listener.accept_verified()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut session = CtlServerSession::new(stream, peer);

    let hello = session.accept_hello(
        &ServerConfig::default(),
        "ses_0123456789abcdef".into(),
        HelloSnapshot {
            theme_preset: ThemePreset::OwoBrass,
            config_rev: 1,
        },
    )?;

    let Envelope::Req { id, method, params } = session.recv_envelope()? else {
        return Err("expected register request".into());
    };
    assert_eq!(method, "register");
    let reg: RegisterParams = serde_json::from_value(Value::Object(params))?;
    let Value::Object(reg_res_map) = serde_json::to_value(RegisterResult {
        registered: true,
        service_id: "hardware".into(),
        registry_rev: 1,
    })?
    else {
        return Err("register result not object".into());
    };
    session.send_response_ok(id, reg_res_map)?;

    let mut pub_ok = Map::new();
    pub_ok.insert("published".into(), Value::Bool(true));
    for _ in 0..2 {
        let Envelope::Req { id, method, .. } = session.recv_envelope()? else {
            return Err("expected state.publish request".into());
        };
        assert_eq!(method, "state.publish");
        session.send_response_ok(id, pub_ok.clone())?;
    }
    let Envelope::Req { id, method, .. } = session.recv_envelope()? else {
        return Err("expected state.watch request".into());
    };
    assert_eq!(method, "state.watch");
    let Value::Object(watch_res_map) = serde_json::to_value(StateWatchResult {
        subscribed: true,
        snapshot: Vec::new(),
    })?
    else {
        return Err("watch result not object".into());
    };
    session.send_response_ok(id, watch_res_map)?;
    Ok((session, hello, reg))
}

#[test]
fn hw_broker_advertises_lifecycle_and_handles_prepare_and_quit_ack_before_exit()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("lifeq")?;
    let owod_sock = root.join("owod.sock");
    let broker_sock = root.join("broker.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;

    let broker = Arc::new(HardwareBroker::with_vial(
        RecordingTerminalTransport::new(true),
        MockVialHidTransport::default(),
        Duration::from_millis(500),
        None,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_cfg = BrokerServerConfig::new(broker_sock, None)
        .with_owod_socket(Some(owod_sock))
        .with_owod_peer_policy(PeerAuthPolicy::default());

    let broker_bg = Arc::clone(&broker);
    let shutdown_bg = Arc::clone(&shutdown);
    let broker_thread =
        thread::spawn(move || serve_broker_until(&server_cfg, broker_bg, shutdown_bg));

    let (mut session, hello, reg) = accept_broker_bridge_session(&listener)?;
    assert!(
        hello.capabilities.iter().any(|c| c == CAPABILITY_LIFECYCLE),
        "hello must advertise 'lifecycle' capability: {:?}",
        hello.capabilities
    );
    assert!(
        reg.capabilities.iter().any(|c| c == CAPABILITY_LIFECYCLE),
        "register must advertise 'lifecycle' capability: {:?}",
        reg.capabilities
    );

    let mut prep_params = Map::new();
    prep_params.insert("target_version".into(), Value::String("0.4.0".into()));
    let prep_id = session.send_request("update.prepare", prep_params)?;
    let Envelope::ResOk { id, result } = session.recv_envelope()? else {
        return Err("expected ResOk for update.prepare".into());
    };
    assert_eq!(id, prep_id);
    let prep_res: UpdatePrepareResult = serde_json::from_value(Value::Object(result))?;
    assert!(prep_res.ready);

    let mut close_params = Map::new();
    close_params.insert("all".into(), Value::Bool(true));
    let close_id = session.send_request("lifecycle.close_windows", close_params)?;
    let Envelope::ResOk { id, result } = session.recv_envelope()? else {
        return Err("expected ResOk for lifecycle.close_windows".into());
    };
    assert_eq!(id, close_id);
    let close_res: LifecycleCloseWindowsResult = serde_json::from_value(Value::Object(result))?;
    assert_eq!(close_res.closed_count, 0);

    let mut quit_params = Map::new();
    quit_params.insert("reason".into(), Value::String("component.stop".into()));
    quit_params.insert("deadline_ms".into(), Value::from(2_000));
    let quit_id = session.send_request("lifecycle.quit", quit_params)?;
    let Envelope::ResOk { id, result } = session.recv_envelope()? else {
        return Err("expected ResOk for lifecycle.quit".into());
    };
    assert_eq!(id, quit_id);
    let quit_res: LifecycleQuitResult = serde_json::from_value(Value::Object(result))?;
    quit_res.validate()?;
    assert!(quit_res.accepted);
    assert!(quit_res.exiting);

    let exit_reason = broker_thread
        .join()
        .map_err(|_| "broker thread panicked")??;
    assert_eq!(exit_reason, BrokerExitReason::ShutdownRequested);
    assert!(shutdown.load(Ordering::Acquire));
    assert!(!broker.presence_snapshot()?.terminal_connected);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn hw_broker_update_drain_flushes_ack_before_exit_and_disconnects_transports()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("lifed")?;
    let owod_sock = root.join("owod.sock");
    let broker_sock = root.join("broker.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;

    let broker = Arc::new(HardwareBroker::with_vial(
        RecordingTerminalTransport::new(true),
        MockVialHidTransport::default(),
        Duration::from_millis(500),
        None,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_cfg = BrokerServerConfig::new(broker_sock, None)
        .with_owod_socket(Some(owod_sock))
        .with_owod_peer_policy(PeerAuthPolicy::default());

    let broker_bg = Arc::clone(&broker);
    let shutdown_bg = Arc::clone(&shutdown);
    let broker_thread =
        thread::spawn(move || serve_broker_until(&server_cfg, broker_bg, shutdown_bg));

    let (mut session, _hello, _reg) = accept_broker_bridge_session(&listener)?;

    let mut drain_params = Map::new();
    drain_params.insert("target_version".into(), Value::String("0.4.0".into()));
    drain_params.insert("deadline_ms".into(), Value::from(2_000));
    let drain_id = session.send_request("update.drain", drain_params)?;
    let Envelope::ResOk { id, result } = session.recv_envelope()? else {
        return Err("expected ResOk for update.drain".into());
    };
    assert_eq!(id, drain_id);
    let drain_res: UpdateDrainResult = serde_json::from_value(Value::Object(result))?;
    assert!(drain_res.ready);
    assert_eq!(drain_res.flushed, Some(true));
    assert_eq!(drain_res.exiting, Some(true));

    let exit_reason = broker_thread
        .join()
        .map_err(|_| "broker thread panicked")??;
    assert_eq!(exit_reason, BrokerExitReason::ShutdownRequested);
    assert!(shutdown.load(Ordering::Acquire));
    assert!(!broker.presence_snapshot()?.terminal_connected);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
