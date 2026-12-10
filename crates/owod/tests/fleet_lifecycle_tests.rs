//! Integration & Sim tests for `[LIFE-02]` fleet lifecycle RPCs (`component.{list,start,stop,restart}`,
//! `ui.close`) and live peer `update.apply` orchestration (`update.prepare -> update.drain -> swap ->
//! relaunch -> health.get` + rollback).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_config::ensure_secure_dir;
use owo_ctl::{
    AbilityManifest, CAPABILITY_LIFECYCLE, CallerOrigin, ClientIdentity, ComponentActionResult,
    ComponentListResult, ComponentState, CtlClient, Envelope, LifecycleQuitResult, MAX_FRAME_BYTES,
    MAX_SUN_PATH_BYTES, PeerRole, RegisterParams, UiCloseResult, UpdateApplyOutcome,
    UpdateApplyParams, UpdateApplyResult, UpdateDrainResult, UpdatePrepareResult, UpdateSource,
    VerifiedPeer, darwin_user_temp_dir, read_frame, write_frame,
};
use owod::state::UpdateInventory;
use owod::updater::{UpdateOrchestrator, UpdatePeerDriver};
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
        let dir = base.join(format!("life-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_secure_dir(&dir).map_err(|e| e.to_string())?;
        if dir.join("owod.sock").as_os_str().len() > MAX_SUN_PATH_BYTES {
            return Err(format!("test dir too long: {}", dir.display()));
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

fn connect_with_retry(sock: &Path) -> Result<(UnixStream, VerifiedPeer), String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match owo_ctl::connect_verified(sock, Duration::from_secs(1)) {
            Ok((stream, peer)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
                return Ok((stream, peer));
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn write_demo_manifest(share_dir: &Path, bin_path: &Path) -> Result<(), String> {
    ensure_secure_dir(share_dir).map_err(|e| e.to_string())?;
    let manifest = json!({
        "schema_version": 1,
        "service_id": "demo",
        "display_name": "OwO Demo",
        "binary_path": bin_path.to_string_lossy(),
        "default_policy_tier": "allow",
        "purge_metadata": {
            "runtime_dir": "demo"
        },
        "cold_start": {
            "kind": "libexec"
        }
    });
    let path = share_dir.join("demo.json");
    fs::write(
        &path,
        serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(())
}

/// Child subprocess helper for real kernel `EVFILT_PROC` `NOTE_EXIT` lifecycle tests.
#[test]
#[ignore = "invoked as a child subprocess by component_list_stop_and_restart_observe_note_exit_and_cold_start"]
fn child_lifecycle_peer_helper() -> Result<(), Box<dyn std::error::Error>> {
    let sock = PathBuf::from(std::env::var("OWO_TEST_OWOD_SOCK")?);
    let svc = std::env::var("OWO_TEST_SERVICE_ID")?;
    let mode = std::env::var("OWO_TEST_PEER_MODE")?;

    let (stream, peer) = connect_with_retry(&sock)?;
    let mut client = CtlClient::from_stream(stream, peer);
    let caps = if mode == "lifecycle" {
        vec![CAPABILITY_LIFECYCLE.to_string()]
    } else {
        Vec::new()
    };
    let hello = owo_ctl::HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.into(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Product,
        client: ClientIdentity {
            service_id: Some(svc.clone()),
            version: "0.1.0".into(),
            pid: std::process::id(),
            instance_id: format!("child-{svc}-{}", std::process::id()),
        },
        capabilities: caps.clone(),
    };
    client.handshake(&hello)?;

    let reg = RegisterParams {
        service_id: svc,
        version: "0.1.0".into(),
        pid: std::process::id(),
        direct_socket_path: None,
        capabilities: caps,
        abilities: AbilityManifest::default(),
    };
    client.call("register", json_map(serde_json::to_value(&reg)?))?;

    println!("READY");
    let _ = std::io::stdout().flush();

    let mut stream = client.into_inner();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    if mode == "lifecycle" {
        loop {
            match read_frame(&mut stream, MAX_FRAME_BYTES) {
                Ok(Envelope::Req { id, method, .. }) if method == "lifecycle.quit" => {
                    let ack = LifecycleQuitResult {
                        accepted: true,
                        exiting: true,
                    };
                    let reply = Envelope::ResOk {
                        id,
                        result: json_map(serde_json::to_value(&ack)?),
                    };
                    write_frame(&mut stream, &reply, MAX_FRAME_BYTES)?;
                    let _ = stream.flush();
                    std::process::exit(0);
                }
                Ok(Envelope::Ping { ts_ms }) => {
                    write_frame(&mut stream, &Envelope::Pong { ts_ms }, MAX_FRAME_BYTES)?;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    } else {
        // Non-lifecycle peer: sleep until SIGTERM terminates this child process.
        thread::sleep(Duration::from_secs(10));
    }
    Ok(())
}

fn spawn_child_peer(
    sock: &Path,
    service_id: &str,
    mode: &str,
) -> Result<std::process::Child, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "--nocapture",
            "child_lifecycle_peer_helper",
        ])
        .env("OWO_TEST_OWOD_SOCK", sock)
        .env("OWO_TEST_SERVICE_ID", service_id)
        .env("OWO_TEST_PEER_MODE", mode)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut saw_ready = false;
    while reader.read_line(&mut line)? > 0 {
        if line.trim() == "READY" {
            saw_ready = true;
            break;
        }
        line.clear();
    }
    if !saw_ready {
        let _ = child.kill();
        return Err("child helper exited before reporting READY".into());
    }
    Ok(child)
}

#[test]
fn component_list_stop_and_restart_observe_note_exit_and_cold_start()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = ShortTempDir::new("comp")?;
    let cfg_dir = dir.path.join("cfg");
    let run_dir = dir.path.join("run");
    let share_dir = dir.path.join("share");
    ensure_secure_dir(&cfg_dir)?;
    ensure_secure_dir(&run_dir)?;

    let demo_bin = dir.path.join("demo-bin.sh");
    fs::write(&demo_bin, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&demo_bin, fs::Permissions::from_mode(0o755))?;
    write_demo_manifest(&share_dir, &demo_bin)?;

    let ctl_sock_path = dir.path.join("owod.sock");
    let ui_sock_path = dir.path.join("ui.sock");
    let (ctl_sock, ui_sock) = bind_self_sockets(&ctl_sock_path, Some(&ui_sock_path))?;
    let mut rcfg = ReactorConfig::production(cfg_dir, run_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    rcfg.manifest_share_dirs = vec![share_dir];
    rcfg.app_search_dirs = Vec::new();

    let mut reactor = OwodReactor::new(ctl_sock, ui_sock, rcfg)?;
    let shutdown = reactor.shutdown_handle();
    let handle = thread::spawn(move || reactor.run());

    let (stream, peer) = connect_with_retry(&ctl_sock_path)?;
    let mut cli = CtlClient::from_stream(stream, peer);
    cli.handshake(&owo_ctl::HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.into(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Client,
        client: ClientIdentity {
            service_id: None,
            version: "0.1.0".into(),
            pid: std::process::id(),
            instance_id: "cli-comp-test".into(),
        },
        capabilities: Vec::new(),
    })?;

    // 1. component.list shows stopped manifest when include_stopped=true, hides when false.
    let list_all: ComponentListResult =
        serde_json::from_value(Value::Object(cli.call("component.list", Map::new())?))?;
    let demo_stopped = list_all
        .components
        .iter()
        .find(|c| c.service_id == "demo")
        .ok_or("demo missing from component.list")?;
    assert_eq!(demo_stopped.state, ComponentState::Stopped);
    assert!(demo_stopped.cold_start_supported);

    let list_running_only: ComponentListResult = serde_json::from_value(Value::Object(cli.call(
        "component.list",
        json_map(json!({ "include_stopped": false })),
    )?))?;
    assert!(
        !list_running_only
            .components
            .iter()
            .any(|c| c.service_id == "demo")
    );

    // 2. component.start cold-starts stopped libexec component.
    let started: ComponentActionResult = serde_json::from_value(Value::Object(
        cli.call("component.start", json_map(json!({ "service_id": "demo" })))?,
    ))?;
    assert_eq!(started.state, ComponentState::Starting);
    assert_eq!(started.previous_state, Some(ComponentState::Stopped));
    assert!(started.pid.is_some());

    // 3. Spawn live child peer advertising `"lifecycle"` -> component.stop sends lifecycle.quit
    //    and observes kernel EVFILT_PROC NOTE_EXIT before replying Stopped.
    let mut child = spawn_child_peer(&ctl_sock_path, "demo", "lifecycle")?;
    let child_pid = child.id();

    let list_live: ComponentListResult =
        serde_json::from_value(Value::Object(cli.call("component.list", Map::new())?))?;
    let demo_live = list_live
        .components
        .iter()
        .find(|c| c.service_id == "demo")
        .ok_or("live demo missing")?;
    assert_eq!(demo_live.state, ComponentState::Running);
    assert_eq!(demo_live.pid, Some(child_pid));

    let stopped: ComponentActionResult = serde_json::from_value(Value::Object(cli.call(
        "component.stop",
        json_map(json!({ "service_id": "demo", "timeout_ms": 4_000 })),
    )?))?;
    assert_eq!(stopped.state, ComponentState::Stopped);
    assert_eq!(stopped.previous_state, Some(ComponentState::Running));
    // Child must already have exited when NOTE_EXIT fired!
    let status = child.wait()?;
    assert!(status.success(), "lifecycle child should exit 0: {status}");

    // 4. Spawn non-lifecycle child peer -> component.restart falls back to SIGTERM, observes
    //    NOTE_EXIT, and relaunches via cold_start!
    let mut sig_child = spawn_child_peer(&ctl_sock_path, "demo", "sigterm")?;
    let restarted: ComponentActionResult = serde_json::from_value(Value::Object(cli.call(
        "component.restart",
        json_map(json!({ "service_id": "demo", "timeout_ms": 4_000 })),
    )?))?;
    assert_eq!(restarted.state, ComponentState::Starting);
    assert_eq!(restarted.previous_state, Some(ComponentState::Running));
    assert!(restarted.pid.is_some());
    let _ = sig_child.wait()?;

    shutdown.trigger();
    let _ = handle.join();
    Ok(())
}

#[test]
fn ui_close_tears_down_loopback_session_and_forwards_lifecycle_close_windows()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = ShortTempDir::new("uiclose")?;
    let cfg_dir = dir.path.join("cfg");
    let run_dir = dir.path.join("run");
    ensure_secure_dir(&cfg_dir)?;
    ensure_secure_dir(&run_dir)?;

    let ctl_sock_path = dir.path.join("owod.sock");
    let ui_sock_path = dir.path.join("ui.sock");
    let (ctl_sock, ui_sock) = bind_self_sockets(&ctl_sock_path, Some(&ui_sock_path))?;
    let mut rcfg = ReactorConfig::production(cfg_dir, run_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    rcfg.manifest_share_dirs = Vec::new();
    rcfg.app_search_dirs = Vec::new();

    let mut reactor = OwodReactor::new(ctl_sock, ui_sock, rcfg)?;
    let _loopback_url = reactor.open_loopback_session("config", None)?;
    assert!(reactor.has_loopback_session());
    let shutdown = reactor.shutdown_handle();
    let handle = thread::spawn(move || -> Result<bool, String> {
        reactor.run().map_err(|e| e.to_string())?;
        Ok(reactor.has_loopback_session())
    });

    // Connect a mock UI peer advertising `"lifecycle"`.
    let sock_for_peer = ctl_sock_path.clone();
    let peer_ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peer_ready_bg = std::sync::Arc::clone(&peer_ready);
    let peer_thread = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = connect_with_retry(&sock_for_peer)?;
        let mut client = CtlClient::from_stream(stream, peer);
        client
            .handshake(&owo_ctl::HelloParams {
                protocol: owo_ctl::PROTOCOL_NAME.into(),
                protocol_version: owo_ctl::PROTOCOL_VERSION,
                min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
                spec_version: None,
                max_frame_bytes: MAX_FRAME_BYTES as u32,
                role: PeerRole::Product,
                client: ClientIdentity {
                    service_id: Some("mux".into()),
                    version: "0.1.0".into(),
                    pid: std::process::id(),
                    instance_id: "mock-mux-uiclose".into(),
                },
                capabilities: vec![CAPABILITY_LIFECYCLE.into()],
            })
            .map_err(|e| e.to_string())?;
        let reg = RegisterParams {
            service_id: "mux".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
            direct_socket_path: None,
            capabilities: vec![CAPABILITY_LIFECYCLE.into()],
            abilities: AbilityManifest::default(),
        };
        client
            .call(
                "register",
                json_map(serde_json::to_value(&reg).map_err(|e| e.to_string())?),
            )
            .map_err(|e| e.to_string())?;
        peer_ready_bg.store(true, Ordering::Release);
        let mut s = client.into_inner();
        let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
        if let Ok(Envelope::Req { id, method, .. }) = read_frame(&mut s, MAX_FRAME_BYTES)
            && method == "lifecycle.close_windows"
        {
            let reply = Envelope::ResOk {
                id,
                result: json_map(json!({ "closed_count": 2, "hidden": false })),
            };
            write_frame(&mut s, &reply, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
            let _ = s.flush();
        }
        Ok(())
    });

    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while !peer_ready.load(Ordering::Acquire) && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(peer_ready.load(Ordering::Acquire));

    let (stream, peer) = connect_with_retry(&ctl_sock_path)?;
    let mut cli = CtlClient::from_stream(stream, peer);
    cli.handshake(&owo_ctl::HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.into(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Client,
        client: ClientIdentity {
            service_id: None,
            version: "0.1.0".into(),
            pid: std::process::id(),
            instance_id: "cli-uiclose".into(),
        },
        capabilities: Vec::new(),
    })?;

    // Empty and conflicting ui.close params MUST fail closed with INVALID_PARAMS.
    let empty_err = cli.call("ui.close", Map::new());
    assert!(empty_err.is_err());
    let conflict_err = cli.call(
        "ui.close",
        json_map(json!({ "surface": "config", "all": true })),
    );
    assert!(conflict_err.is_err());

    // Valid ui.close { all: true } closes 1 loopback session + 2 peer windows = 3.
    let res: UiCloseResult = serde_json::from_value(Value::Object(
        cli.call("ui.close", json_map(json!({ "all": true })))?,
    ))?;
    assert_eq!(res.closed_count, 3);

    let _ = peer_thread.join();
    shutdown.trigger();
    let still_has_loopback = handle.join().map_err(|_| "reactor panicked")??;
    assert!(
        !still_has_loopback,
        "LazyLoopbackSession must be torn down after ui.close"
    );
    Ok(())
}

struct MockUpdateDriver {
    busy: bool,
    health_ok: bool,
    swap_paths: Option<(PathBuf, PathBuf)>,
    prepared: Vec<String>,
    drained: Vec<String>,
    relaunched: Vec<String>,
}

impl UpdatePeerDriver for MockUpdateDriver {
    fn prepare_peer(
        &mut self,
        service_id: &str,
        _target_version: &str,
        _force: bool,
    ) -> Result<UpdatePrepareResult, String> {
        self.prepared.push(service_id.to_owned());
        Ok(UpdatePrepareResult {
            ready: !self.busy,
            busy_reason: self.busy.then(|| "active_print_job".into()),
            retry_after_ms: self.busy.then_some(5_000),
        })
    }

    fn drain_peer(
        &mut self,
        service_id: &str,
        _target_version: &str,
    ) -> Result<UpdateDrainResult, String> {
        self.drained.push(service_id.to_owned());
        Ok(UpdateDrainResult {
            ready: true,
            flushed: Some(true),
            exiting: Some(true),
            busy_reason: None,
        })
    }

    fn staged_swap_paths(&self, _service_id: &str) -> Option<(PathBuf, PathBuf)> {
        self.swap_paths.clone()
    }

    fn relaunch_peer(&mut self, service_id: &str) -> Result<(), String> {
        self.relaunched.push(service_id.to_owned());
        Ok(())
    }

    fn verify_health(&mut self, _service_id: &str) -> bool {
        self.health_ok
    }
}

#[test]
fn live_update_apply_pipeline_handles_busy_force_swap_relaunch_and_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = ShortTempDir::new("upd")?;
    let target_bin = dir.path.join("owo-print");
    let staged_bin = dir.path.join("owo-print.staged");
    fs::write(&target_bin, b"v0.1.0-binary")?;
    fs::write(&staged_bin, b"v0.2.0-binary")?;

    let mut inv = UpdateInventory::default();
    inv.upsert_registered("print", "0.1.0");
    inv.set_available("print", Some("0.2.0".into()), UpdateSource::OwoFetch, 1);

    let mut orch = UpdateOrchestrator::default();

    // 1. Busy peer refused when force=false; drain & swap are NOT executed.
    let mut busy_driver = MockUpdateDriver {
        busy: true,
        health_ok: true,
        swap_paths: Some((target_bin.clone(), staged_bin.clone())),
        prepared: Vec::new(),
        drained: Vec::new(),
        relaunched: Vec::new(),
    };
    let (res_busy, _) = orch
        .execute_live_apply(
            &mut inv,
            &UpdateApplyParams {
                components: Some(vec!["print".into()]),
                channel: None,
                dry_run: Some(false),
                force: Some(false),
                confirmed: Some(true),
                approval_token: None,
            },
            &CallerOrigin::LocalCli,
            true,
            false,
            &mut busy_driver,
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(res_busy.results[0].outcome, UpdateApplyOutcome::RefusedBusy);
    assert_eq!(busy_driver.prepared, vec!["print"]);
    assert!(busy_driver.drained.is_empty());
    assert_eq!(fs::read(&target_bin)?, b"v0.1.0-binary");

    // 2. force=true with failing post-relaunch health.get -> automatic rollback!
    let mut rollback_driver = MockUpdateDriver {
        busy: true,
        health_ok: false,
        swap_paths: Some((target_bin.clone(), staged_bin.clone())),
        prepared: Vec::new(),
        drained: Vec::new(),
        relaunched: Vec::new(),
    };
    let (res_rb, _) = orch
        .execute_live_apply(
            &mut inv,
            &UpdateApplyParams {
                components: Some(vec!["print".into()]),
                channel: None,
                dry_run: Some(false),
                force: Some(true),
                confirmed: Some(true),
                approval_token: None,
            },
            &CallerOrigin::LocalCli,
            true,
            false,
            &mut rollback_driver,
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(res_rb.results[0].outcome, UpdateApplyOutcome::RolledBack);
    assert_eq!(res_rb.results[0].rolled_back, Some(true));
    assert_eq!(rollback_driver.drained, vec!["print"]);
    assert_eq!(rollback_driver.relaunched.len(), 2); // relaunch new + relaunch rolled-back
    assert_eq!(fs::read(&target_bin)?, b"v0.1.0-binary");

    // 3. Healthy post-relaunch verification -> committed Updated with new binary!
    fs::write(&staged_bin, b"v0.2.0-binary")?;
    let mut ok_driver = MockUpdateDriver {
        busy: false,
        health_ok: true,
        swap_paths: Some((target_bin.clone(), staged_bin.clone())),
        prepared: Vec::new(),
        drained: Vec::new(),
        relaunched: Vec::new(),
    };
    let (res_ok, _) = orch
        .execute_live_apply(
            &mut inv,
            &UpdateApplyParams {
                components: Some(vec!["print".into()]),
                channel: None,
                dry_run: Some(false),
                force: Some(false),
                confirmed: Some(true),
                approval_token: None,
            },
            &CallerOrigin::LocalCli,
            true,
            false,
            &mut ok_driver,
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(res_ok.results[0].outcome, UpdateApplyOutcome::Updated);
    assert_eq!(res_ok.results[0].rolled_back, Some(false));
    assert_eq!(fs::read(&target_bin)?, b"v0.2.0-binary");
    Ok(())
}

#[test]
fn owod_live_update_apply_queries_peer_prepare_and_refuses_busy_over_socket()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = ShortTempDir::new("upd-live")?;
    let cfg_dir = dir.path.join("cfg");
    let run_dir = dir.path.join("run");
    ensure_secure_dir(&cfg_dir)?;
    ensure_secure_dir(&run_dir)?;

    let ctl_sock_path = dir.path.join("owod.sock");
    let ui_sock_path = dir.path.join("ui.sock");
    let (ctl_sock, ui_sock) = bind_self_sockets(&ctl_sock_path, Some(&ui_sock_path))?;
    let mut rcfg = ReactorConfig::production(cfg_dir, run_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    rcfg.manifest_share_dirs = Vec::new();
    rcfg.app_search_dirs = Vec::new();

    let mut reactor = OwodReactor::new(ctl_sock, ui_sock, rcfg)?;
    let shutdown = reactor.shutdown_handle();
    let handle = thread::spawn(move || reactor.run());

    let sock_for_peer = ctl_sock_path.clone();
    let peer_ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peer_ready_bg = std::sync::Arc::clone(&peer_ready);
    let peer_thread = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = connect_with_retry(&sock_for_peer)?;
        let mut client = CtlClient::from_stream(stream, peer);
        client
            .handshake(&owo_ctl::HelloParams {
                protocol: owo_ctl::PROTOCOL_NAME.into(),
                protocol_version: owo_ctl::PROTOCOL_VERSION,
                min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
                spec_version: None,
                max_frame_bytes: MAX_FRAME_BYTES as u32,
                role: PeerRole::Product,
                client: ClientIdentity {
                    service_id: Some("print".into()),
                    version: "0.1.0".into(),
                    pid: std::process::id(),
                    instance_id: "mock-print-upd".into(),
                },
                capabilities: vec![CAPABILITY_LIFECYCLE.into()],
            })
            .map_err(|e| e.to_string())?;
        let reg = RegisterParams {
            service_id: "print".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
            direct_socket_path: None,
            capabilities: vec![CAPABILITY_LIFECYCLE.into()],
            abilities: AbilityManifest::default(),
        };
        client
            .call(
                "register",
                json_map(serde_json::to_value(&reg).map_err(|e| e.to_string())?),
            )
            .map_err(|e| e.to_string())?;
        peer_ready_bg.store(true, Ordering::Release);
        let mut s = client.into_inner();
        let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
        if let Ok(Envelope::Req { id, method, .. }) = read_frame(&mut s, MAX_FRAME_BYTES)
            && method == "update.prepare"
        {
            let reply = Envelope::ResOk {
                id,
                result: json_map(json!({
                    "ready": false,
                    "busy_reason": "nozzle_hot",
                    "retry_after_ms": 5000
                })),
            };
            write_frame(&mut s, &reply, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
            let _ = s.flush();
        }
        Ok(())
    });

    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while !peer_ready.load(Ordering::Acquire) && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(peer_ready.load(Ordering::Acquire));

    let (stream, peer) = connect_with_retry(&ctl_sock_path)?;
    let mut cli = CtlClient::from_stream(stream, peer);
    cli.handshake(&owo_ctl::HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.into(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Client,
        client: ClientIdentity {
            service_id: None,
            version: "0.1.0".into(),
            pid: std::process::id(),
            instance_id: "cli-upd-live".into(),
        },
        capabilities: Vec::new(),
    })?;

    let apply_res: UpdateApplyResult = serde_json::from_value(Value::Object(cli.call(
        "update.apply",
        json_map(json!({ "components": ["print"], "dry_run": false, "force": false })),
    )?))?;
    assert_eq!(apply_res.results.len(), 1);
    assert_eq!(apply_res.results[0].service_id, "print");
    assert_eq!(
        apply_res.results[0].outcome,
        UpdateApplyOutcome::RefusedBusy
    );
    assert_eq!(apply_res.results[0].reason.as_deref(), Some("nozzle_hot"));

    let _ = peer_thread.join();
    shutdown.trigger();
    let _ = handle.join();
    Ok(())
}
