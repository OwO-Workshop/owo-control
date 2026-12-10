//! Integration & security tests for One-CLI schema-driven dispatch (`owo <service> <action>`),
//! dynamic `--help`, `owo abilities`, `owo health`, `owo run`, Pillar 1 standalone `control.sock`
//! fallback, fail-closed security invariants, version-mismatch self-heal, and `owo monitor`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::ctl_client::OwodClientConfig;
use owo_cli::monitor::resolve_monitor_binary;
use owo_cli::one_cli::{
    OneCliContext, run_abilities_command, run_dynamic_service_command, run_health_command,
    run_invoke_command,
};
use owo_config::{ensure_secure_dir, write_atomic_secure};
use owo_ctl::{
    AbilitiesGetResult, AbilityManifest, CommandInvokeResult, CommandSpec, CtlUnixListener,
    Envelope, ErrorCode, ErrorObject, FleetHealthEntry, FleetHealthStatus, HealthGetResult,
    HelloResult, HelloSnapshot, MAX_FRAME_BYTES, PROTOCOL_NAME, PeerAuthPolicy,
    ProductAbilitiesRecord, RiskTier, ServiceHealthStatus, ThemePreset, read_frame, write_frame,
};
use owo_ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent, UnixIpcListener, serve_rpc_connection,
};
use serde_json::{Map, Value, json};

fn unique_test_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = owo_ctl::darwin_user_temp_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join(format!("o72-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = ensure_secure_dir(&dir);
    dir
}

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|v| (*v).to_string()).collect()
}

fn sample_command_spec() -> CommandSpec {
    let Value::Object(input_schema) = json!({
        "type": "object",
        "required": ["label"],
        "properties": {
            "label": {
                "type": "string",
                "description": "Session label"
            },
            "count": {
                "type": "integer",
                "minimum": 1,
                "default": 1,
                "description": "Repeat count"
            },
            "force": {
                "type": "boolean",
                "description": "Force execution"
            }
        }
    }) else {
        return CommandSpec {
            name: "mux.echo".into(),
            description: "Echo".into(),
            input_schema: Map::new(),
            output_schema: Map::new(),
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        };
    };
    let Value::Object(output_schema) = json!({"type": "object"}) else {
        return CommandSpec {
            name: "mux.echo".into(),
            description: "Echo".into(),
            input_schema,
            output_schema: Map::new(),
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        };
    };
    CommandSpec {
        name: "mux.echo".into(),
        description: "Echo a labeled payload".into(),
        input_schema,
        output_schema,
        risk_tier: RiskTier::ReadOnly,
        requires_approval: false,
        async_job: false,
        idempotent: false,
        deprecated: false,
        since_version: None,
    }
}

fn sample_abilities_record(online: bool) -> ProductAbilitiesRecord {
    ProductAbilitiesRecord {
        service_id: "mux".into(),
        version: "0.2.0".into(),
        online,
        pid: online.then_some(4242),
        protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
        negotiated_protocol_version: online.then(|| owo_ctl::PROTOCOL_VERSION_STR.into()),
        transport: Some(if online {
            owo_ctl::ProtocolTransport::Owod
        } else {
            owo_ctl::ProtocolTransport::Offline
        }),
        protocol_compat: Some(owo_ctl::ProtocolCompat::Current),
        capabilities: vec!["command.invoke".into()],
        abilities: AbilityManifest {
            commands: vec![sample_command_spec()],
            events: vec![],
            surfaces: vec![],
        },
    }
}

fn hello_result(version: &str) -> Map<String, Value> {
    let res = HelloResult {
        protocol: PROTOCOL_NAME.into(),
        negotiated_protocol_version: owo_ctl::PROTOCOL_VERSION,
        server_protocol_version: owo_ctl::PROTOCOL_VERSION,
        server_min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        protocol_compat: Some(owo_ctl::ProtocolCompat::Current),
        daemon_version: version.into(),
        session_id: "ses_0123456789abcdef".into(),
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        ping_interval_ms: 15_000,
        idle_timeout_ms: 120_000,
        capabilities: vec!["abilities".into(), "command.invoke".into()],
        snapshot: HelloSnapshot {
            theme_preset: ThemePreset::OwoBrass,
            config_rev: 1,
        },
    };
    match serde_json::to_value(res) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

/// Spawns a mock `owod` server handling `max_conns` sequential connections.
fn spawn_mock_owod<F>(socket_path: &Path, max_conns: usize, handler: F) -> thread::JoinHandle<()>
where
    F: Fn(usize, &str, &Map<String, Value>) -> Result<Map<String, Value>, ErrorObject>
        + Send
        + 'static,
{
    let listener = match CtlUnixListener::bind(socket_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("CtlUnixListener::bind failed: {e}");
            return thread::spawn(|| {});
        }
    };
    thread::spawn(move || {
        for conn_idx in 0..max_conns {
            let Ok((mut stream, _peer)) = listener.accept_verified() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            while let Ok(env) = read_frame(&mut stream, MAX_FRAME_BYTES) {
                if let Envelope::Req { id, method, params } = env {
                    let reply = match handler(conn_idx, &method, &params) {
                        Ok(result) => Envelope::ResOk { id, result },
                        Err(error) => Envelope::ResErr { id, error },
                    };
                    if write_frame(&mut stream, &reply, MAX_FRAME_BYTES).is_err() {
                        break;
                    }
                }
            }
        }
    })
}

/// Mock Pillar 1 standalone `control.sock` Service RPC v1 handler.
struct MockControlService {
    invocations: Arc<AtomicUsize>,
}

impl ServiceHandler for MockControlService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "mux".into(),
            version: "0.2.0-standalone".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "mux".into(),
            version: "0.2.0-standalone".into(),
            uptime_secs: 42,
            details: json!({}),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "mux".into(),
            version: "0.2.0-standalone".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "owo_mux_echo".into(),
                description: "Echo a labeled payload".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["label"],
                    "properties": {
                        "label": { "type": "string", "description": "Session label" },
                        "count": { "type": "integer", "minimum": 1 }
                    }
                }),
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
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "via": "control.sock",
            "tool": params.name,
            "arguments": params.arguments,
        });
        Ok(ToolCallResult {
            content: vec![ToolContent::text(payload.to_string())],
            is_error: false,
        })
    }
}

fn spawn_mock_control_sock(
    socket_path: &Path,
    max_conns: usize,
    invocations: Arc<AtomicUsize>,
) -> thread::JoinHandle<()> {
    let listener = match UnixIpcListener::bind(socket_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("UnixIpcListener::bind failed: {e}");
            return thread::spawn(|| {});
        }
    };
    thread::spawn(move || {
        let handler = MockControlService { invocations };
        for _ in 0..max_conns {
            let Ok((stream, peer)) = listener.accept_verified() else {
                break;
            };
            let _ = serve_rpc_connection(stream, &peer, &handler);
        }
    })
}

fn write_allow_mcp_policy(config_dir: &Path) {
    let _ = ensure_secure_dir(config_dir);
    let policy = r#"schema_version = 1
default_action = "read-only"
fail_closed_on_invalid = true
immutable_via_mcp = true

[services.mux]
mode = "allow"
"#;
    let _ = write_atomic_secure(&config_dir.join("mcp-policy.toml"), policy.as_bytes());
}

fn test_ctx(base: &Path, owod_sock: PathBuf) -> OneCliContext {
    let config_dir = base.join("config");
    let runtime_dir = base.join("runtime");
    let _ = ensure_secure_dir(&config_dir);
    let _ = ensure_secure_dir(&runtime_dir);
    write_allow_mcp_policy(&config_dir);
    OneCliContext {
        config_dir,
        runtime_dir,
        app_dirs: vec![],
        owod: OwodClientConfig {
            socket_path: owod_sock,
            expected_version: env!("CARGO_PKG_VERSION").to_string(),
            connect_timeout: Duration::from_millis(250),
            version_heal_retry_delay: Duration::from_millis(25),
            auth_policy: PeerAuthPolicy::default(),
        },
        allow_cold_start: false,
    }
}

#[test]
fn live_owod_dispatch_abilities_health_run_and_help() {
    let base = unique_test_dir("owod");
    let owod_sock = base.join("owod.sock");
    let ctx = test_ctx(&base, owod_sock.clone());

    let handle = spawn_mock_owod(&owod_sock, 6, |_conn, method, params| match method {
        "hello" => Ok(hello_result(env!("CARGO_PKG_VERSION"))),
        "abilities.get" => {
            let res = AbilitiesGetResult {
                products: vec![sample_abilities_record(true)],
            };
            match serde_json::to_value(res) {
                Ok(Value::Object(m)) => Ok(m),
                _ => Err(ErrorObject::new(ErrorCode::InternalError, "encode failed")),
            }
        }
        "health.get" => {
            let res = HealthGetResult {
                daemon_status: ServiceHealthStatus::Healthy,
                daemon_uptime_secs: 99,
                daemon_version: Some(env!("CARGO_PKG_VERSION").into()),
                daemon_protocol_version: Some(owo_ctl::PROTOCOL_VERSION),
                daemon_min_protocol_version: Some(owo_ctl::MIN_PROTOCOL_VERSION),
                services: vec![FleetHealthEntry {
                    service_id: "mux".into(),
                    status: FleetHealthStatus::Healthy,
                    version: "0.2.0".into(),
                    protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
                    negotiated_protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
                    transport: Some(owo_ctl::ProtocolTransport::Owod),
                    protocol_compat: Some(owo_ctl::ProtocolCompat::Current),
                    uptime_secs: 50,
                    heartbeat_age_ms: Some(10),
                    ui_hang_count: None,
                    subsystems: vec![],
                    last_error: None,
                }],
            };
            match serde_json::to_value(res) {
                Ok(Value::Object(m)) => Ok(m),
                _ => Err(ErrorObject::new(ErrorCode::InternalError, "encode failed")),
            }
        }
        "command.invoke" => {
            let mut output = Map::new();
            output.insert("via".into(), json!("owod"));
            output.insert(
                "echo".into(),
                params.get("arguments").cloned().unwrap_or(json!({})),
            );
            let res = CommandInvokeResult {
                command: params
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("mux.echo")
                    .into(),
                service_id: "mux".into(),
                duration_ms: Some(2),
                output,
            };
            match serde_json::to_value(res) {
                Ok(Value::Object(m)) => Ok(m),
                _ => Err(ErrorObject::new(ErrorCode::InternalError, "encode failed")),
            }
        }
        other => Err(ErrorObject::new(
            ErrorCode::MethodNotFound,
            format!("unexpected {other}"),
        )),
    });

    // 1. `owo abilities --json` (1 conn)
    let abilities_out = run_abilities_command(&ctx, &s(&["--json"]));
    assert!(abilities_out.is_ok(), "abilities failed: {abilities_out:?}");
    assert!(
        abilities_out
            .as_ref()
            .is_ok_and(|out| out.contains("\"service_id\": \"mux\""))
    );

    // 2. `owo health --json` (1 conn)
    let health_out = run_health_command(&ctx, &s(&["--probe-live", "--json"]));
    assert!(health_out.is_ok(), "health failed: {health_out:?}");
    assert!(
        health_out
            .as_ref()
            .is_ok_and(|out| out.contains("\"daemon_uptime_secs\": 99"))
    );

    // 3. `owo run mux.echo --args '{"label":"hi"}' --json` (1 conn)
    let run_out = run_invoke_command(
        &ctx,
        &s(&["mux.echo", "--args", r#"{"label":"hi"}"#, "--json"]),
    );
    assert!(run_out.is_ok(), "run failed: {run_out:?}");
    assert!(
        run_out
            .as_ref()
            .is_ok_and(|out| out.contains("\"via\": \"owod\"") && out.contains("\"label\": \"hi\""))
    );

    // 4. `owo mux echo --label world --count 3 --force --json` (2 conns: abilities.get + command.invoke)
    let dyn_out = run_dynamic_service_command(
        &ctx,
        "mux",
        &s(&[
            "echo", "--label", "world", "--count", "3", "--force", "--json",
        ]),
    );
    assert!(dyn_out.is_ok(), "dynamic dispatch failed: {dyn_out:?}");
    assert!(dyn_out.as_ref().is_ok_and(|out| {
        out.contains("\"via\": \"owod\"")
            && out.contains("\"label\": \"world\"")
            && out.contains("\"count\": 3")
            && out.contains("\"force\": true")
    }));

    // 5. `owo mux --help` (1 conn)
    let help_out = run_dynamic_service_command(&ctx, "mux", &s(&["--help"]));
    assert!(help_out.is_ok(), "service help failed: {help_out:?}");
    assert!(
        help_out
            .as_ref()
            .is_ok_and(|out| out.contains("echo") && out.contains("[read-only]"))
    );

    let _ = handle.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn standalone_pillar_1_fallback_over_control_sock_when_owod_absent() {
    let base = unique_test_dir("standalone");
    // owod.sock does NOT exist -> ENOENT triggers Pillar 1 fallback.
    let ctx = test_ctx(&base, base.join("missing-owod.sock"));

    let mux_sock = ctx.runtime_dir.join("mux").join("control.sock");
    let _ = ensure_secure_dir(mux_sock.parent().unwrap_or(&ctx.runtime_dir));
    let invocations = Arc::new(AtomicUsize::new(0));
    let handle = spawn_mock_control_sock(&mux_sock, 5, Arc::clone(&invocations));

    // 1. `owo abilities --service mux --json` (1 conn)
    let ab = run_abilities_command(&ctx, &s(&["--service", "mux", "--json"]));
    assert!(ab.is_ok(), "standalone abilities failed: {ab:?}");
    assert!(
        ab.as_ref()
            .is_ok_and(|out| out.contains("0.2.0-standalone"))
    );

    // 2. `owo health --service mux --json` (1 conn)
    let hl = run_health_command(&ctx, &s(&["--service", "mux", "--json"]));
    assert!(hl.is_ok(), "standalone health failed: {hl:?}");
    assert!(
        hl.as_ref()
            .is_ok_and(|out| out.contains("\"uptime_secs\": 42"))
    );

    // 3. `owo run mux.echo --args '{"label":"solo"}' --json` (1 conn)
    let run_out = run_invoke_command(
        &ctx,
        &s(&["mux.echo", "--args", r#"{"label":"solo"}"#, "--json"]),
    );
    assert!(run_out.is_ok(), "standalone run failed: {run_out:?}");
    assert!(
        run_out
            .as_ref()
            .is_ok_and(|out| out.contains("\"via\": \"control.sock\""))
    );

    // 4. `owo mux echo --label direct --count 2 --json` (2 conns: describe + call_tool)
    let dyn_out = run_dynamic_service_command(
        &ctx,
        "mux",
        &s(&["echo", "--label", "direct", "--count", "2", "--json"]),
    );
    assert!(dyn_out.is_ok(), "standalone dynamic failed: {dyn_out:?}");
    assert!(dyn_out.as_ref().is_ok_and(|out| {
        out.contains("\"via\": \"control.sock\"") && out.contains("\"label\": \"direct\"")
    }));

    assert_eq!(invocations.load(Ordering::SeqCst), 2);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn offline_cached_manifest_powers_help_and_blocks_no_start_invoke() {
    let base = unique_test_dir("offline");
    let ctx = test_ctx(&base, base.join("missing-owod.sock"));

    let cache_dir = ctx.runtime_dir.join("cache").join("abilities");
    let _ = ensure_secure_dir(&cache_dir);
    let cached = sample_abilities_record(false);
    let bytes = serde_json::to_vec_pretty(&cached).unwrap_or_default();
    let _ = write_atomic_secure(&cache_dir.join("mux.json"), &bytes);

    let svc_help = run_dynamic_service_command(&ctx, "mux", &s(&["--help"]));
    assert!(
        svc_help.is_ok(),
        "offline service help failed: {svc_help:?}"
    );
    assert!(
        svc_help
            .as_ref()
            .is_ok_and(|out| out.contains("offline") && out.contains("echo"))
    );

    let act_help = run_dynamic_service_command(&ctx, "mux", &s(&["echo", "--help"]));
    assert!(act_help.is_ok(), "offline action help failed: {act_help:?}");
    assert!(
        act_help
            .as_ref()
            .is_ok_and(|out| out.contains("--label <string> (required)"))
    );

    let blocked =
        run_dynamic_service_command(&ctx, "mux", &s(&["echo", "--label", "x", "--no-start"]));
    assert!(blocked.is_err());
    assert!(blocked.err().is_some_and(|e| e.contains("offline")));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn security_denials_from_owod_fail_closed_and_never_fall_back_to_control_sock() {
    let base = unique_test_dir("failclosed");
    let owod_sock = base.join("owod.sock");
    let ctx = test_ctx(&base, owod_sock.clone());

    // Start a live standalone control.sock that MUST NEVER be touched.
    let mux_sock = ctx.runtime_dir.join("mux").join("control.sock");
    let _ = ensure_secure_dir(mux_sock.parent().unwrap_or(&ctx.runtime_dir));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let _ctrl_handle = spawn_mock_control_sock(&mux_sock, 1, Arc::clone(&fallback_hits));

    // Mock owod returns 4 distinct security denials in order:
    // 0: POLICY_DENIED, 1: APPROVAL_REQUIRED, 2: PTY_ANCESTRY_DENIED, 3: SECRET_REJECTED
    let owod_handle = spawn_mock_owod(&owod_sock, 4, |conn_idx, method, _params| match method {
        "hello" => Ok(hello_result(env!("CARGO_PKG_VERSION"))),
        "command.invoke" => match conn_idx {
            0 => Err(ErrorObject::new(ErrorCode::PolicyDenied, "policy off")),
            1 => Err(
                ErrorObject::new(ErrorCode::ApprovalRequired, "needs human click")
                    .with_approval_id("apr_abcdef0123456789"),
            ),
            2 => Err(ErrorObject::new(
                ErrorCode::PtyAncestryDenied,
                "blocked PTY descendant",
            )),
            _ => Err(ErrorObject::new(
                ErrorCode::SecretRejected,
                "secret detected",
            )),
        },
        _ => Err(ErrorObject::new(ErrorCode::MethodNotFound, "unknown")),
    });

    let err0 = run_invoke_command(&ctx, &s(&["mux.echo", "--args", r#"{"label":"a"}"#]));
    assert!(err0.as_ref().is_err_and(|e| e.contains("POLICY_DENIED")));

    let err1 = run_invoke_command(&ctx, &s(&["mux.echo", "--args", r#"{"label":"b"}"#]));
    assert!(err1.as_ref().is_err_and(|e| {
        e.contains("APPROVAL_REQUIRED")
            && e.contains("apr_abcdef0123456789")
            && e.contains("owo ui approve")
    }));

    let err2 = run_invoke_command(&ctx, &s(&["mux.echo", "--args", r#"{"label":"c"}"#]));
    assert!(
        err2.as_ref()
            .is_err_and(|e| e.contains("PTY_ANCESTRY_DENIED"))
    );

    let err3 = run_invoke_command(&ctx, &s(&["mux.echo", "--args", r#"{"label":"d"}"#]));
    assert!(err3.as_ref().is_err_and(|e| e.contains("SECRET_REJECTED")));

    // Security invariant: control.sock MUST have zero invocations.
    assert_eq!(
        fallback_hits.load(Ordering::SeqCst),
        0,
        "security denial must NEVER fall back to control.sock"
    );

    let _ = owod_handle.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn unavailable_draining_hub_falls_back_cleanly_to_control_sock() {
    let base = unique_test_dir("drainfb");
    let owod_sock = base.join("owod.sock");
    let ctx = test_ctx(&base, owod_sock.clone());

    let mux_sock = ctx.runtime_dir.join("mux").join("control.sock");
    let _ = ensure_secure_dir(mux_sock.parent().unwrap_or(&ctx.runtime_dir));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let ctrl_handle = spawn_mock_control_sock(&mux_sock, 1, Arc::clone(&fallback_hits));

    let owod_handle = spawn_mock_owod(&owod_sock, 1, |_conn_idx, method, _params| match method {
        "hello" => Ok(hello_result(env!("CARGO_PKG_VERSION"))),
        "command.invoke" => Err(ErrorObject::new(
            ErrorCode::Unavailable,
            "owod is draining; retry after reconnect",
        )
        .with_retryable(true)),
        _ => Err(ErrorObject::new(ErrorCode::MethodNotFound, "unknown")),
    });

    let res = run_invoke_command(
        &ctx,
        &s(&["mux.echo", "--args", r#"{"label":"draining"}"#, "--json"]),
    );
    assert!(
        res.is_ok(),
        "expected UNAVAILABLE fallback to succeed: {res:?}"
    );
    assert!(
        res.as_ref()
            .is_ok_and(|out| out.contains("\"via\": \"control.sock\""))
    );
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);

    let _ = owod_handle.join();
    let _ = ctrl_handle.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn version_mismatch_triggers_update_drain_and_single_retry() {
    let base = unique_test_dir("verheal");
    let owod_sock = base.join("owod.sock");
    let ctx = test_ctx(&base, owod_sock.clone());

    let saw_drain = Arc::new(AtomicBool::new(false));
    let saw_drain_clone = Arc::clone(&saw_drain);

    let handle = spawn_mock_owod(&owod_sock, 2, move |conn_idx, method, params| {
        match (conn_idx, method) {
            // Connection 0: stale daemon version -> expects `update.drain`.
            (0, "hello") => Ok(hello_result("0.0.1-stale")),
            (0, "update.drain") => {
                if params.get("target_version").and_then(Value::as_str)
                    == Some(env!("CARGO_PKG_VERSION"))
                    && params.get("deadline_ms").and_then(Value::as_u64) == Some(2000)
                {
                    saw_drain_clone.store(true, Ordering::SeqCst);
                }
                let mut res = Map::new();
                res.insert("ready".into(), json!(true));
                res.insert("flushed".into(), json!(true));
                res.insert("exiting".into(), json!(true));
                Ok(res)
            }
            // Connection 1: freshly activated matching daemon version -> serves `abilities.get`.
            (1, "hello") => Ok(hello_result(env!("CARGO_PKG_VERSION"))),
            (1, "abilities.get") => {
                let res = AbilitiesGetResult {
                    products: vec![sample_abilities_record(true)],
                };
                match serde_json::to_value(res) {
                    Ok(Value::Object(m)) => Ok(m),
                    _ => Err(ErrorObject::new(ErrorCode::InternalError, "encode failed")),
                }
            }
            _ => Err(ErrorObject::new(ErrorCode::MethodNotFound, "unexpected")),
        }
    });

    let out = run_abilities_command(&ctx, &s(&["--json"]));
    assert!(out.is_ok(), "version-heal retry failed: {out:?}");
    assert!(
        saw_drain.load(Ordering::SeqCst),
        "expected update.drain call"
    );
    assert!(
        out.as_ref()
            .is_ok_and(|text| text.contains("\"service_id\": \"mux\""))
    );

    let _ = handle.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn monitor_resolution_prefers_relative_libexec_and_reports_clear_error_when_absent() {
    let base = unique_test_dir("monint");
    let exe = base.join("bin").join("owo");
    let libexec = base.join("libexec");
    let _ = fs::create_dir_all(base.join("bin"));
    let _ = fs::create_dir_all(&libexec);

    let mon = libexec.join("owo-monitor");
    assert!(fs::write(&mon, "#!/bin/sh\necho ok\n").is_ok());
    assert!(fs::set_permissions(&mon, fs::Permissions::from_mode(0o755)).is_ok());

    let found = resolve_monitor_binary(Some(&exe), Some(&base));
    assert_eq!(found, Ok(mon.clone()));

    let _ = fs::remove_file(&mon);
    if !Path::new("/opt/homebrew/opt/owo/libexec/owo-monitor").is_file()
        && !Path::new("/opt/homebrew/libexec/owo-monitor").is_file()
    {
        let missing = resolve_monitor_binary(Some(&exe), Some(&base));
        assert!(missing.is_err());
        assert!(missing.err().is_some_and(|e| {
            e.contains("owo-monitor helper not found") && e.contains(&mon.display().to_string())
        }));
    }

    let _ = fs::remove_dir_all(&base);
}

struct MockRoomService {
    invocations: Arc<AtomicUsize>,
}

impl ServiceHandler for MockRoomService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "room".into(),
            version: "0.1.0-standalone".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "room".into(),
            version: "0.1.0-standalone".into(),
            uptime_secs: 7,
            details: json!({}),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "room".into(),
            version: "0.1.0-standalone".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "owo_room_set_scene".into(),
                description: "Apply a lighting scene".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["scene"],
                    "properties": {
                        "scene": { "type": "string", "description": "Scene name" }
                    }
                }),
                read_only: false,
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
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "via": "room-manifest",
            "tool": params.name,
            "arguments": params.arguments,
        });
        Ok(ToolCallResult {
            content: vec![ToolContent::text(payload.to_string())],
            is_error: false,
        })
    }
}

fn spawn_mock_room_sock(
    socket_path: &Path,
    max_conns: usize,
    invocations: Arc<AtomicUsize>,
) -> thread::JoinHandle<()> {
    let listener = match UnixIpcListener::bind(socket_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("UnixIpcListener::bind failed: {e}");
            return thread::spawn(|| {});
        }
    };
    thread::spawn(move || {
        let handler = MockRoomService { invocations };
        for _ in 0..max_conns {
            let Ok((stream, peer)) = listener.accept_verified() else {
                break;
            };
            let _ = serve_rpc_connection(stream, &peer, &handler);
        }
    })
}

#[test]
fn drop_in_manifest_direct_socket_and_extra_policy_tier_work_in_standalone_cli() {
    use std::process::Command;

    let base = unique_test_dir("room99");
    let home = base.join("home");
    let config_dir = base.join("cfg");
    let runtime_dir = base.join("run");
    let share_dir = base.join("share");
    let bin_dir = base.join("bin");
    for d in [&home, &config_dir, &runtime_dir, &share_dir, &bin_dir] {
        let _ = ensure_secure_dir(d);
    }

    let room_bin = bin_dir.join("owo-room");
    assert!(fs::write(&room_bin, "#!/bin/sh\n").is_ok());
    assert!(fs::set_permissions(&room_bin, fs::Permissions::from_mode(0o700)).is_ok());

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
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
    assert!(write_atomic_secure(&share_dir.join("room.json"), &manifest_bytes).is_ok());

    // Local dev mode: allow unsigned drop-in manifests in owo.toml.
    assert!(
        write_atomic_secure(
            &config_dir.join("owo.toml"),
            b"schema_version = 1\n\n[security]\nrequire_signed_components = false\n",
        )
        .is_ok()
    );

    // default_action is read-only, while [services.room] is allow -> mutating tool must succeed.
    assert!(
        write_atomic_secure(
            &config_dir.join("mcp-policy.toml"),
            b"schema_version = 1\ndefault_action = \"read-only\"\n\n[services.room]\nmode = \"allow\"\n",
        )
        .is_ok()
    );

    let room_sock = runtime_dir.join("room").join("control.sock");
    let _ = ensure_secure_dir(room_sock.parent().unwrap_or(&runtime_dir));
    let hits = Arc::new(AtomicUsize::new(0));
    // Expect 2 connections: 1 for allow-tier invoke, 1 for off-tier describe before POLICY_DENIED.
    let room_handle = spawn_mock_room_sock(&room_sock, 2, Arc::clone(&hits));

    let allow_out = Command::new(env!("CARGO_BIN_EXE_owo"))
        .args([
            "run",
            "room.set_scene",
            "--args",
            r#"{"scene":"focus"}"#,
            "--json",
        ])
        .env("HOME", &home)
        .env("OWO_CONFIG_DIR", &config_dir)
        .env("OWO_RUNTIME_DIR", &runtime_dir)
        .env("OWO_COMPONENT_DIRS", &share_dir)
        .output();
    assert!(allow_out.is_ok(), "failed to spawn owo: {allow_out:?}");
    if let Ok(out) = allow_out {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected standalone room.set_scene to succeed with [services.room] allow\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("\"via\": \"room-manifest\""),
            "expected mock room response in stdout: {stdout}"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Flip [services.room] to off -> must fail closed with POLICY_DENIED.
    assert!(
        write_atomic_secure(
            &config_dir.join("mcp-policy.toml"),
            b"schema_version = 1\ndefault_action = \"allow\"\n\n[services.room]\nmode = \"off\"\n",
        )
        .is_ok()
    );
    let deny_out = Command::new(env!("CARGO_BIN_EXE_owo"))
        .args([
            "run",
            "room.set_scene",
            "--args",
            r#"{"scene":"focus"}"#,
            "--json",
        ])
        .env("HOME", &home)
        .env("OWO_CONFIG_DIR", &config_dir)
        .env("OWO_RUNTIME_DIR", &runtime_dir)
        .env("OWO_COMPONENT_DIRS", &share_dir)
        .output();
    assert!(deny_out.is_ok(), "failed to spawn owo: {deny_out:?}");
    if let Ok(out) = deny_out {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "expected standalone room.set_scene to fail when [services.room] is off"
        );
        assert!(
            stderr.contains("POLICY_DENIED"),
            "expected POLICY_DENIED in stderr: {stderr}"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Fail-closed signature check: require_signed_components = true ignores unsigned room.json.
    assert!(
        write_atomic_secure(
            &config_dir.join("owo.toml"),
            b"schema_version = 1\n\n[security]\nrequire_signed_components = true\n",
        )
        .is_ok()
    );
    assert!(
        write_atomic_secure(
            &config_dir.join("mcp-policy.toml"),
            b"schema_version = 1\ndefault_action = \"allow\"\n\n[services.room]\nmode = \"allow\"\n",
        )
        .is_ok()
    );
    let unsigned_out = Command::new(env!("CARGO_BIN_EXE_owo"))
        .args([
            "run",
            "room.set_scene",
            "--args",
            r#"{"scene":"focus"}"#,
            "--json",
        ])
        .env("HOME", &home)
        .env("OWO_CONFIG_DIR", &config_dir)
        .env("OWO_RUNTIME_DIR", &runtime_dir)
        .env("OWO_COMPONENT_DIRS", &share_dir)
        .output();
    assert!(
        unsigned_out.is_ok(),
        "failed to spawn owo: {unsigned_out:?}"
    );
    if let Ok(out) = unsigned_out {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "expected unsigned room.json to be ignored when require_signed_components = true"
        );
        assert!(
            stderr.contains("no direct control.sock was found"),
            "expected missing socket error in stderr: {stderr}"
        );
    }

    let _ = room_handle.join();
    let _ = fs::remove_dir_all(&base);
}
