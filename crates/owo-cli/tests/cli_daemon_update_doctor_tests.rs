//! Integration tests for `owo daemon`, centralized `owo update` orchestration (with Pillar 1
//! standalone fallback and fail-closed security gates), and extended `owo doctor` (`#74`).

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::ctl_client::OwodClientConfig;
use owo_cli::daemon::{
    DaemonPaths, LaunchctlRunner, OWOD_LAUNCH_AGENT_LABEL, run_daemon_command_with,
};
use owo_cli::doctor::{render_system_doctor_text, run_system_doctor_with_owod};
use owo_cli::install::{InstallPaths, SystemOps};
use owo_cli::setup::{UpdateOptions, render_update_text, run_update_with_owod};
use owo_config::{ensure_secure_dir, write_atomic_secure};
use owo_ctl::{
    CtlUnixListener, Envelope, ErrorCode, ErrorObject, FleetHealthEntry, FleetHealthStatus,
    HealthGetResult, HelloResult, HelloSnapshot, MAX_FRAME_BYTES, PROTOCOL_NAME, PeerAuthPolicy,
    ServiceHealthStatus, ThemePreset, read_frame, write_frame,
};
use serde_json::{Map, Value, json};

fn unique_test_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = owo_ctl::darwin_user_temp_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join(format!("o74-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = ensure_secure_dir(&dir);
    dir
}

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|v| (*v).to_string()).collect()
}

struct RecordingLaunchctl {
    calls: RefCell<Vec<Vec<String>>>,
}

impl RecordingLaunchctl {
    fn new() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl LaunchctlRunner for RecordingLaunchctl {
    fn run(&self, args: &[&str]) -> Result<(bool, String), String> {
        self.calls
            .borrow_mut()
            .push(args.iter().map(|s| (*s).to_string()).collect());
        Ok((true, String::new()))
    }
}

struct MockSystemOps {
    fetch_calls: RefCell<Vec<Vec<String>>>,
}

impl MockSystemOps {
    fn new() -> Self {
        Self {
            fetch_calls: RefCell::new(Vec::new()),
        }
    }
}

impl SystemOps for MockSystemOps {
    fn run_owo_fetch(&self, args: &[String]) -> Result<String, String> {
        self.fetch_calls.borrow_mut().push(args.to_vec());
        Ok(r#"{"latest_tag":"v0.9.0"}"#.to_string())
    }

    fn delete_keychain_service(&self, _service: &str) -> Result<usize, String> {
        Ok(0)
    }

    fn bootout_launch_agent(&self, _uid: u32, _label: &str) -> Result<(), String> {
        Ok(())
    }

    fn reset_tcc(&self, _bundle_id: &str) -> Result<(), String> {
        Ok(())
    }

    fn remove_file(&self, _path: &Path) -> Result<(), String> {
        Ok(())
    }

    fn remove_dir_all(&self, _path: &Path) -> Result<(), String> {
        Ok(())
    }

    fn rename_atomic(&self, _from: &Path, _to: &Path) -> Result<(), String> {
        Ok(())
    }

    fn current_uid(&self) -> u32 {
        501
    }
}

fn hello_result_map(version: &str) -> Map<String, Value> {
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
        capabilities: vec!["abilities".into(), "update".into()],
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

fn health_result_map() -> Map<String, Value> {
    let res = HealthGetResult {
        daemon_status: ServiceHealthStatus::Healthy,
        daemon_uptime_secs: 42,
        daemon_version: Some(env!("CARGO_PKG_VERSION").into()),
        daemon_protocol_version: Some(owo_ctl::PROTOCOL_VERSION),
        daemon_min_protocol_version: Some(owo_ctl::MIN_PROTOCOL_VERSION),
        services: vec![
            FleetHealthEntry {
                service_id: "mux".into(),
                version: "0.2.0".into(),
                status: FleetHealthStatus::Healthy,
                protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
                negotiated_protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
                transport: Some(owo_ctl::ProtocolTransport::Owod),
                protocol_compat: Some(owo_ctl::ProtocolCompat::Current),
                uptime_secs: 30,
                heartbeat_age_ms: Some(100),
                ui_hang_count: Some(0),
                subsystems: vec![],
                last_error: None,
            },
            FleetHealthEntry {
                service_id: "speak".into(),
                version: "0.2.0".into(),
                status: FleetHealthStatus::Healthy,
                protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
                negotiated_protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
                transport: Some(owo_ctl::ProtocolTransport::Owod),
                protocol_compat: Some(owo_ctl::ProtocolCompat::Current),
                uptime_secs: 15,
                heartbeat_age_ms: Some(50),
                ui_hang_count: Some(0),
                subsystems: vec![],
                last_error: None,
            },
        ],
    };
    match serde_json::to_value(res) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

struct MockOwod {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    drain_called: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockOwod {
    fn start<F>(socket_path: PathBuf, handler: F) -> Result<Self, String>
    where
        F: Fn(&str, &Map<String, Value>) -> Result<Map<String, Value>, ErrorObject>
            + Send
            + Sync
            + 'static,
    {
        let listener = CtlUnixListener::bind(&socket_path).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let drain_called = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let drain_bg = Arc::clone(&drain_called);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept_verified() {
                    Ok((mut stream, _peer)) => {
                        if stop_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let h = Arc::clone(&handler);
                        let drain_flag = Arc::clone(&drain_bg);
                        while let Ok(env) = read_frame(&mut stream, MAX_FRAME_BYTES) {
                            let Envelope::Req { id, method, params } = env else {
                                break;
                            };
                            if method == "update.drain" {
                                drain_flag.store(true, Ordering::SeqCst);
                            }
                            let reply = if method == "hello" {
                                Envelope::ResOk {
                                    id,
                                    result: hello_result_map(env!("CARGO_PKG_VERSION")),
                                }
                            } else {
                                match h(&method, &params) {
                                    Ok(result) => Envelope::ResOk { id, result },
                                    Err(error) => Envelope::ResErr { id, error },
                                }
                            };
                            if write_frame(&mut stream, &reply, MAX_FRAME_BYTES).is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            socket_path,
            stop,
            drain_called,
            handle: Some(handle),
        })
    }

    fn ctl_config(&self) -> OwodClientConfig {
        OwodClientConfig {
            socket_path: self.socket_path.clone(),
            expected_version: env!("CARGO_PKG_VERSION").into(),
            connect_timeout: Duration::from_secs(1),
            version_heal_retry_delay: Duration::ZERO,
            auth_policy: PeerAuthPolicy::default(),
        }
    }
}

impl Drop for MockOwod {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Poke the blocking accept loop so the thread exits promptly.
        let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[test]
fn daemon_install_status_drain_restart_and_uninstall_lifecycle() -> Result<(), String> {
    let root = unique_test_dir("daemon-life");
    let home = root.join("home");
    let rt = root.join("rt");
    let libexec = root.join("libexec");
    fs::create_dir_all(&libexec).map_err(|e| e.to_string())?;
    let fake_owod_bin = libexec.join("owod");
    fs::write(&fake_owod_bin, "#!/bin/sh\n").map_err(|e| e.to_string())?;

    let paths = DaemonPaths::resolve_with(None, Some(&rt), &home, Some(&root))?;
    let absent_cfg = OwodClientConfig {
        socket_path: paths.owod_socket.clone(),
        expected_version: env!("CARGO_PKG_VERSION").into(),
        connect_timeout: Duration::from_millis(100),
        version_heal_retry_delay: Duration::ZERO,
        auth_policy: PeerAuthPolicy::default(),
    };
    let runner = RecordingLaunchctl::new();

    // 1. Before install: `owo daemon status --json` -> `not_installed`, returns Ok (exit 0).
    let out_not_installed = run_daemon_command_with(
        &s(&["status", "--json"]),
        &paths,
        &absent_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let parsed: Value = serde_json::from_str(&out_not_installed).map_err(|e| e.to_string())?;
    assert_eq!(parsed["state"], "not_installed");
    assert_eq!(parsed["plist_installed"], false);

    // 2. `owo daemon install --json` writes 0644 plist, ensures 0700 dirs, calls bootout+bootstrap.
    let out_install = run_daemon_command_with(
        &s(&["install", "--json"]),
        &paths,
        &absent_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let inst_val: Value = serde_json::from_str(&out_install).map_err(|e| e.to_string())?;
    assert_eq!(inst_val["status"], "installed");
    assert!(paths.plist_path.is_file());
    let mode = fs::metadata(&paths.plist_path)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o644);
    assert_eq!(runner.calls.borrow().len(), 2);
    assert_eq!(runner.calls.borrow()[0][0], "bootout");
    assert_eq!(runner.calls.borrow()[1][0], "bootstrap");

    // 3. Installed but daemon stopped: `status --json` -> `stopped`, returns Ok (exit 0).
    let out_stopped = run_daemon_command_with(
        &s(&["status", "--json"]),
        &paths,
        &absent_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let stopped_val: Value = serde_json::from_str(&out_stopped).map_err(|e| e.to_string())?;
    assert_eq!(stopped_val["state"], "stopped");
    assert_eq!(stopped_val["plist_installed"], true);

    // 4. Restart while stopped falls back to `launchctl kickstart -k`.
    let out_restart = run_daemon_command_with(
        &s(&["restart", "--json"]),
        &paths,
        &absent_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let restart_val: Value = serde_json::from_str(&out_restart).map_err(|e| e.to_string())?;
    assert_eq!(restart_val["status"], "restarted");
    assert_eq!(
        runner.calls.borrow().last().map(|c| c.as_slice()),
        Some(
            [
                "kickstart".to_string(),
                "-k".to_string(),
                format!("gui/501/{OWOD_LAUNCH_AGENT_LABEL}"),
            ]
            .as_slice()
        )
    );

    // 5. With live mock `owod`: `status --json` -> `running` with version, pid, connected_services.
    let mock = MockOwod::start(paths.owod_socket.clone(), |method, _params| match method {
        "health.get" => Ok(health_result_map()),
        "update.drain" => {
            let Value::Object(m) = json!({
                "ready": true,
                "flushed": false,
                "exiting": true,
            }) else {
                return Ok(Map::new());
            };
            Ok(m)
        }
        other => Err(ErrorObject::new(
            ErrorCode::MethodNotFound,
            format!("unexpected {other}"),
        )),
    })?;
    let live_cfg = mock.ctl_config();

    let out_running = run_daemon_command_with(
        &s(&["status", "--json"]),
        &paths,
        &live_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let run_val: Value = serde_json::from_str(&out_running).map_err(|e| e.to_string())?;
    assert_eq!(run_val["state"], "running");
    assert_eq!(run_val["version"], env!("CARGO_PKG_VERSION"));
    assert!(run_val["pid"].as_u64().is_some());
    assert_eq!(run_val["connected_services"], json!(["mux", "speak"]));

    // 6. `owo daemon drain --json` sends `update.drain` to mock `owod`.
    let out_drain = run_daemon_command_with(
        &s(&["drain", "--json"]),
        &paths,
        &live_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let drain_val: Value = serde_json::from_str(&out_drain).map_err(|e| e.to_string())?;
    assert_eq!(drain_val["status"], "draining");
    assert!(mock.drain_called.load(Ordering::SeqCst));

    // 6b. `--dry-run` on `drain` / `restart` fails closed (never silently mutates).
    let dry_drain = run_daemon_command_with(
        &s(&["drain", "--dry-run"]),
        &paths,
        &live_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    );
    assert!(dry_drain.is_err());

    // 7. `owo daemon uninstall --json` removes plist cleanly.
    let out_uninstall = run_daemon_command_with(
        &s(&["uninstall", "--json"]),
        &paths,
        &live_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let uninst_val: Value = serde_json::from_str(&out_uninstall).map_err(|e| e.to_string())?;
    assert_eq!(uninst_val["status"], "uninstalled");
    assert!(!paths.plist_path.exists());

    drop(mock);
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn update_orchestration_via_owod_and_standalone_fallback() -> Result<(), String> {
    let root = unique_test_dir("update-orch");
    let cfg_dir = root.join("cfg");
    let rt_dir = root.join("rt");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    let paths = InstallPaths::from_defaults(cfg_dir.clone(), rt_dir.clone())?;
    let ops = MockSystemOps::new();

    let mock_sock = rt_dir.join("owod.sock");
    let mock = MockOwod::start(mock_sock, |method, params| match method {
        "update.check" => {
            assert_eq!(
                params.get("mode").and_then(Value::as_str),
                Some("explicit_user")
            );
            let Value::Object(m) = json!({
                "mode": "explicit_user",
                "channel": "release",
                "checked_at_unix_ms": 1_700_000_000_000u64,
                "updates_available": 2,
                "components": [],
                "diffs": [
                    {
                        "service_id": "speak",
                        "current_version": "0.1.0",
                        "target_version": "0.2.0",
                        "channel": "release",
                        "sha256": "a".repeat(64),
                        "requires_restart": true,
                        "blocked_reason": null
                    },
                    {
                        "service_id": "print",
                        "current_version": "0.1.0",
                        "target_version": "0.2.0",
                        "channel": "release",
                        "sha256": "b".repeat(64),
                        "requires_restart": true,
                        "blocked_reason": "active_print_job"
                    }
                ]
            }) else {
                return Ok(Map::new());
            };
            Ok(m)
        }
        "update.apply" => {
            let dry_run = params
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let outcome = if dry_run { "planned" } else { "updated" };
            let Value::Object(m) = json!({
                "plan_id": "upd_0123456789abcdef",
                "dry_run": dry_run,
                "order": ["print", "speak", "mux", "owod"],
                "results": [
                    {
                        "service_id": "print",
                        "from_version": "0.1.0",
                        "to_version": "0.2.0",
                        "outcome": if dry_run { "planned" } else { "refused_busy" },
                        "rolled_back": false,
                        "reason": if dry_run { Value::Null } else { json!("active_print_job") }
                    },
                    {
                        "service_id": "speak",
                        "from_version": "0.1.0",
                        "to_version": "0.2.0",
                        "outcome": outcome,
                        "rolled_back": false
                    },
                    {
                        "service_id": "mux",
                        "from_version": "0.1.0",
                        "to_version": "0.2.0",
                        "outcome": if dry_run { "planned" } else { "rolled_back" },
                        "rolled_back": !dry_run,
                        "reason": if dry_run { Value::Null } else { json!("health verification failed") }
                    },
                    {
                        "service_id": "owod",
                        "from_version": "0.1.0",
                        "to_version": "0.2.0",
                        "outcome": outcome,
                        "rolled_back": false
                    }
                ]
            }) else {
                return Ok(Map::new());
            };
            Ok(m)
        }
        other => Err(ErrorObject::new(
            ErrorCode::MethodNotFound,
            format!("unexpected {other}"),
        )),
    })?;
    let live_cfg = mock.ctl_config();

    // 1. `owo update --check --channel release` via `owod`.
    let check_opts = UpdateOptions {
        check_only: true,
        channel: Some("release".into()),
        ..UpdateOptions::default()
    };
    let check_rep = run_update_with_owod(
        &check_opts,
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &ops,
        Some(&live_cfg),
        false,
    )?;
    assert_eq!(check_rep.orchestrated_via, "owod");
    assert_eq!(check_rep.items.len(), 2);
    assert_eq!(check_rep.items[0].component, "speak");
    assert_eq!(check_rep.items[0].latest_tag.as_deref(), Some("0.2.0"));
    assert_eq!(check_rep.items[0].requires_restart, Some(true));
    assert_eq!(
        check_rep.items[1].blocked_reason.as_deref(),
        Some("active_print_job")
    );

    // 2. `owo update --dry-run` via `owod` returns leaf -> mux -> owod order.
    let dry_opts = UpdateOptions {
        dry_run: true,
        ..UpdateOptions::default()
    };
    let dry_rep = run_update_with_owod(
        &dry_opts,
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &ops,
        Some(&live_cfg),
        false,
    )?;
    assert_eq!(dry_rep.orchestrated_via, "owod");
    assert_eq!(dry_rep.order, vec!["print", "speak", "mux", "owod"]);
    assert_eq!(dry_rep.plan_id.as_deref(), Some("upd_0123456789abcdef"));

    // 3. `owo update` without `--yes` on non-TTY fails closed.
    let no_yes_opts = UpdateOptions::default();
    let err = run_update_with_owod(
        &no_yes_opts,
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &ops,
        Some(&live_cfg),
        false,
    );
    assert!(err.is_err());

    // 4. `owo update --yes` via `owod` surfaces busy refusal & rollback status.
    let yes_opts = UpdateOptions {
        yes: true,
        ..UpdateOptions::default()
    };
    let apply_rep = run_update_with_owod(
        &yes_opts,
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &ops,
        Some(&live_cfg),
        false,
    )?;
    assert_eq!(apply_rep.orchestrated_via, "owod");
    assert_eq!(apply_rep.items[0].status, "refused_busy");
    assert_eq!(apply_rep.items[2].status, "rolled_back");
    assert_eq!(apply_rep.items[2].rolled_back, Some(true));
    let rendered = render_update_text(&apply_rep);
    assert!(rendered.contains("print -> speak -> mux -> owod"));
    assert!(rendered.contains("rollback: restored previous version"));

    drop(mock);

    // 5. Pillar 1 standalone fallback when `owod.sock` is absent (`ENOENT`).
    let absent_cfg = OwodClientConfig {
        socket_path: rt_dir.join("missing-owod.sock"),
        expected_version: env!("CARGO_PKG_VERSION").into(),
        connect_timeout: Duration::from_millis(50),
        version_heal_retry_delay: Duration::ZERO,
        auth_policy: PeerAuthPolicy::default(),
    };
    let fb_rep = run_update_with_owod(
        &check_opts,
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &ops,
        Some(&absent_cfg),
        false,
    )?;
    assert_eq!(fb_rep.orchestrated_via, "standalone");
    assert!(!ops.fetch_calls.borrow().is_empty());

    // 6. Fail-closed: `APPROVAL_REQUIRED` from `owod` MUST NOT fall back to standalone.
    let gate_sock = rt_dir.join("gate-owod.sock");
    let gate_mock = MockOwod::start(gate_sock, |method, _| match method {
        "update.check" => {
            let Value::Object(m) = json!({
                "mode": "explicit_user",
                "channel": "release",
                "checked_at_unix_ms": 1u64,
                "updates_available": 0,
                "components": [],
                "diffs": []
            }) else {
                return Ok(Map::new());
            };
            Ok(m)
        }
        "update.apply" => Err(ErrorObject::new(
            ErrorCode::ApprovalRequired,
            "update.apply requires a Micro-Approval Card",
        )),
        _ => Err(ErrorObject::new(ErrorCode::MethodNotFound, "unknown")),
    })?;
    let before_calls = ops.fetch_calls.borrow().len();
    let gate_err = run_update_with_owod(
        &yes_opts,
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &ops,
        Some(&gate_mock.ctl_config()),
        false,
    );
    assert!(
        gate_err
            .as_ref()
            .is_err_and(|e| e.contains("APPROVAL_REQUIRED")),
        "expected APPROVAL_REQUIRED fail-closed error, got {gate_err:?}"
    );
    assert_eq!(
        ops.fetch_calls.borrow().len(),
        before_calls,
        "fail-closed error must never fall back to standalone owo-fetch"
    );

    drop(gate_mock);
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn doctor_reports_owod_status_and_stays_healthy_in_standalone_mode() -> Result<(), String> {
    let root = unique_test_dir("doctor-owod");
    let cfg_dir = root.join("cfg");
    let rt_dir = root.join("rt");
    let home = root.join("home");
    let libexec = root.join("libexec");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&libexec).map_err(|e| e.to_string())?;
    // Write a valid 0600 mcp-policy.toml so MCP doctor is healthy.
    write_atomic_secure(
        &cfg_dir.join("mcp-policy.toml"),
        b"schema_version = 1\ndefault_action = \"deny\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(libexec.join("owod"), "#!/bin/sh\n").map_err(|e| e.to_string())?;
    fs::write(libexec.join("owo-fetch"), "#!/bin/sh\n").map_err(|e| e.to_string())?;

    let paths = DaemonPaths::resolve_with(None, Some(&rt_dir), &home, Some(&root))?;
    let absent_cfg = OwodClientConfig {
        socket_path: paths.owod_socket.clone(),
        expected_version: env!("CARGO_PKG_VERSION").into(),
        connect_timeout: Duration::from_millis(50),
        version_heal_retry_delay: Duration::ZERO,
        auth_policy: PeerAuthPolicy::default(),
    };

    // 1. Pillar 1 standalone mode (no LaunchAgent, no owod.sock): MUST be `healthy: true`.
    let standalone = run_system_doctor_with_owod(
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &absent_cfg,
        std::slice::from_ref(&libexec),
    );
    assert!(
        standalone.healthy,
        "Pillar 1 standalone install must stay healthy: {standalone:?}"
    );
    assert!(standalone.owod.ok);
    assert_eq!(standalone.owod.state, "not_installed");
    assert_eq!(standalone.owod.libexec_helpers.len(), 3);
    assert!(standalone.owod.libexec_helpers[0].found); // owod
    assert!(standalone.owod.libexec_helpers[1].found); // owo-fetch
    assert!(!standalone.owod.libexec_helpers[2].found); // owo-hw-broker
    let text = render_system_doctor_text(&standalone);
    assert!(text.contains("OwO Daemon (owod):"));
    assert!(text.contains("not_installed"));

    // 2. Live mock `owod` + valid LaunchAgent plist -> `healthy: true`, `state: "running"`.
    let runner = RecordingLaunchctl::new();
    let _ = run_daemon_command_with(
        &s(&["install"]),
        &paths,
        &absent_cfg,
        501,
        std::slice::from_ref(&libexec),
        &runner,
    )?;
    let mock = MockOwod::start(paths.owod_socket.clone(), |method, _| match method {
        "health.get" => Ok(health_result_map()),
        _ => Err(ErrorObject::new(ErrorCode::MethodNotFound, "unknown")),
    })?;
    let live = run_system_doctor_with_owod(
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &mock.ctl_config(),
        std::slice::from_ref(&libexec),
    );
    assert!(live.healthy, "live owod doctor should be healthy: {live:?}");
    assert_eq!(live.owod.state, "running");
    assert!(live.owod.launch_agent.installed);
    assert!(live.owod.launch_agent.sock_path_mode_ok);
    assert!(live.owod.owod_socket.sun_len_ok);
    assert!(live.owod.owod_socket.permissions_ok);
    assert_eq!(live.owod.connected_services, vec!["mux", "speak"]);

    // 3. Corrupt `SockPathMode` in plist -> `healthy: false`, `owod.ok: false`.
    let bad_plist = fs::read_to_string(&paths.plist_path)
        .map_err(|e| e.to_string())?
        .replace("<integer>384</integer>", "<integer>438</integer>");
    fs::write(&paths.plist_path, bad_plist).map_err(|e| e.to_string())?;
    let broken = run_system_doctor_with_owod(
        &cfg_dir,
        &rt_dir,
        &[],
        &paths,
        &mock.ctl_config(),
        std::slice::from_ref(&libexec),
    );
    assert!(!broken.healthy);
    assert!(!broken.owod.ok);
    assert!(!broken.owod.launch_agent.sock_path_mode_ok);

    // 4. Insecure 0755 socket parent dir MUST fail closed even when socket file is absent.
    let bad_rt = root.join("bad-rt");
    fs::create_dir_all(&bad_rt).map_err(|e| e.to_string())?;
    fs::set_permissions(&bad_rt, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let bad_paths = DaemonPaths::resolve_with(None, Some(&bad_rt), &home, Some(&root))?;
    let bad_dir_report = run_system_doctor_with_owod(
        &cfg_dir,
        &rt_dir,
        &[],
        &bad_paths,
        &absent_cfg,
        std::slice::from_ref(&libexec),
    );
    assert!(!bad_dir_report.healthy);
    assert!(!bad_dir_report.owod.ok);
    assert!(!bad_dir_report.owod.owod_socket.permissions_ok);
    assert!(render_system_doctor_text(&bad_dir_report).contains("INSECURE"));

    // 5. Verify JSON serialization works cleanly.
    let json_str = serde_json::to_string_pretty(&standalone).map_err(|e| e.to_string())?;
    let json_val: Value = serde_json::from_str(&json_str).map_err(|e| e.to_string())?;
    assert_eq!(json_val["healthy"], true);
    assert_eq!(json_val["owod"]["state"], "not_installed");

    drop(mock);
    let _ = fs::remove_dir_all(&root);
    Ok(())
}
