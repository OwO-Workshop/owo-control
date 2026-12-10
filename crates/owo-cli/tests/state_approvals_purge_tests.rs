//! End-to-end integration tests for issue #79:
//! - `owo state get|list|watch|query` (live mock `owod` + stopped-`owod` fallback + `:memory:` SQLite)
//! - `owo mcp` `owo_control_state_get` / `owo_control_state_list` (`mcp-policy.toml` + RULE-036 redaction)
//! - `ui_api.rs` `theme.set` fan-out via `owod` with no `owo-mux/control.sock` drift
//! - Generic drop-in manifest-driven Tier-2 `--purge-data` (Keychain first, fail-closed on Keychain error or symlink)

use std::error::Error;
use std::fs;
use std::io::{Cursor, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_cli::ctl_client::OwodClientConfig;
use owo_cli::install::{InstallPaths, SystemOps, UninstallOptions, run_uninstall_with_manifests};
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::state_cmd::{run_state_command, run_state_watch_with_writer};
use owo_cli::ui_api::UiAppState;
use owo_cli::ui_guard::ApiEndpoint;
use owo_config::{ensure_secure_dir, write_atomic_secure};
use owo_ctl::{
    Envelope, MAX_FRAME_BYTES, PROTOCOL_NAME, PROTOCOL_VERSION, darwin_user_temp_dir, read_frame,
    write_frame,
};
use serde_json::{Map, Value, json};

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut guard) = self.0.lock() {
            guard.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_test_dir(prefix: &str) -> Result<PathBuf, Box<dyn Error>> {
    let base = darwin_user_temp_dir().ok_or("missing darwin user temp dir")?;
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = base.join(format!("{prefix}-{}-{n}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    ensure_secure_dir(&dir)?;
    Ok(dir)
}

fn bind_secure_listener(sock_path: &Path) -> Result<UnixListener, Box<dyn Error>> {
    if let Some(parent) = sock_path.parent() {
        ensure_secure_dir(parent)?;
    }
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn spawn_mock_owod(
    sock_path: PathBuf,
    entries: Vec<Value>,
    watch_delta: Option<Value>,
    theme_seen: Arc<Mutex<Vec<String>>>,
) -> Result<(Arc<AtomicBool>, thread::JoinHandle<()>), Box<dyn Error>> {
    let listener = bind_secure_listener(&sock_path)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let entries_clone = entries.clone();
                    let delta_clone = watch_delta.clone();
                    let theme_seen_clone = Arc::clone(&theme_seen);

                    while let Ok(env) = read_frame(&mut stream, MAX_FRAME_BYTES) {
                        let Envelope::Req { id, method, params } = env else {
                            continue;
                        };
                        match method.as_str() {
                            "hello" => {
                                let mut res = Map::new();
                                res.insert("protocol".into(), json!(PROTOCOL_NAME));
                                res.insert(
                                    "negotiated_protocol_version".into(),
                                    json!(PROTOCOL_VERSION),
                                );
                                res.insert(
                                    "server_protocol_version".into(),
                                    json!(PROTOCOL_VERSION),
                                );
                                res.insert(
                                    "server_min_protocol_version".into(),
                                    json!(owo_ctl::MIN_PROTOCOL_VERSION),
                                );
                                res.insert(
                                    "protocol_compat".into(),
                                    json!(owo_ctl::ProtocolCompat::Current),
                                );
                                res.insert(
                                    "daemon_version".into(),
                                    json!(env!("CARGO_PKG_VERSION")),
                                );
                                res.insert(
                                    "session_id".into(),
                                    json!("ses_0123456789abcdef0123456789abcdef"),
                                );
                                res.insert("max_frame_bytes".into(), json!(MAX_FRAME_BYTES));
                                res.insert("ping_interval_ms".into(), json!(15_000));
                                res.insert("idle_timeout_ms".into(), json!(60_000));
                                res.insert(
                                    "capabilities".into(),
                                    json!(["state.table", "theme.fanout"]),
                                );
                                res.insert(
                                    "snapshot".into(),
                                    json!({ "theme_preset": "owo_brass", "config_rev": 1 }),
                                );
                                let _ = write_frame(
                                    &mut stream,
                                    &Envelope::ResOk { id, result: res },
                                    MAX_FRAME_BYTES,
                                );
                            }
                            "state.get" => {
                                let svc_filter = params.get("service_id").and_then(Value::as_str);
                                let key_filter = params.get("key").and_then(Value::as_str);
                                let filtered: Vec<Value> = entries_clone
                                    .iter()
                                    .filter(|e| {
                                        let svc_ok = svc_filter.is_none_or(|s| {
                                            e.get("service_id").and_then(Value::as_str) == Some(s)
                                        });
                                        let key_ok = key_filter.is_none_or(|k| {
                                            e.get("key").and_then(Value::as_str) == Some(k)
                                        });
                                        svc_ok && key_ok
                                    })
                                    .cloned()
                                    .collect();
                                let mut res = Map::new();
                                res.insert("entries".into(), Value::Array(filtered));
                                let _ = write_frame(
                                    &mut stream,
                                    &Envelope::ResOk { id, result: res },
                                    MAX_FRAME_BYTES,
                                );
                            }
                            "state.watch" => {
                                let mut res = Map::new();
                                res.insert("subscribed".into(), Value::Bool(true));
                                res.insert("snapshot".into(), Value::Array(entries_clone.clone()));
                                let _ = write_frame(
                                    &mut stream,
                                    &Envelope::ResOk { id, result: res },
                                    MAX_FRAME_BYTES,
                                );
                                if let Some(Value::Object(delta_map)) = delta_clone.clone() {
                                    // Sleep > 250 ms (default read timeout) to verify `owo state watch`
                                    // survives idle read timeouts without aborting.
                                    thread::sleep(Duration::from_millis(300));
                                    let _ = write_frame(
                                        &mut stream,
                                        &Envelope::Notify {
                                            method: "state.delta".into(),
                                            seq: Some(1),
                                            ts_ms: Some(1_700_000_005_000),
                                            params: delta_map,
                                        },
                                        MAX_FRAME_BYTES,
                                    );
                                }
                                break;
                            }
                            "theme.set" => {
                                let preset = params
                                    .get("preset")
                                    .and_then(Value::as_str)
                                    .unwrap_or("owo_brass")
                                    .to_string();
                                if let Ok(mut guard) = theme_seen_clone.lock() {
                                    guard.push(preset.clone());
                                }
                                let mut res = Map::new();
                                res.insert("preset".into(), json!(preset));
                                res.insert("generation".into(), json!(1));
                                res.insert("notified_services".into(), json!(["mux", "speak"]));
                                let _ = write_frame(
                                    &mut stream,
                                    &Envelope::ResOk { id, result: res },
                                    MAX_FRAME_BYTES,
                                );
                            }
                            _ => {
                                let _ = write_frame(
                                    &mut stream,
                                    &Envelope::ResOk {
                                        id,
                                        result: Map::new(),
                                    },
                                    MAX_FRAME_BYTES,
                                );
                            }
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok((stop, handle))
}

#[test]
fn state_get_list_watch_and_stopped_owod() -> Result<(), Box<dyn Error>> {
    let dir = unique_test_dir("owo-state-cli")?;
    let sock_path = dir.join("owod.sock");

    // 1. Graceful Pillar 1 standalone behavior when owod is stopped.
    let stopped_cfg = OwodClientConfig::for_socket(sock_path.clone());
    let stopped_list = run_state_command(&stopped_cfg, &["list".into(), "--json".into()])?;
    let stopped_json: Value = serde_json::from_str(&stopped_list)?;
    assert_eq!(stopped_json["owod_running"], json!(false));
    assert_eq!(stopped_json["entries"], json!([]));

    let stopped_human = run_state_command(&stopped_cfg, &["get".into(), "mux".into()])?;
    assert!(stopped_human.contains("owod is not running"));

    // 2. Live mock owod: state get, state list, state watch (snapshot + delta).
    let entries = vec![
        json!({
            "service_id": "mux",
            "key": "session",
            "summary_state": "working",
            "payload": { "tabs": 3 },
            "updated_at_unix_ms": 1_700_000_001_000u64,
        }),
        json!({
            "service_id": "speak",
            "key": "mic",
            "summary_state": "idle",
            "payload": { "muted": true },
            "updated_at_unix_ms": 1_700_000_002_000u64,
        }),
    ];
    let delta = json!({
        "service_id": "mux",
        "key": "session",
        "removed": false,
        "summary_state": "happy",
        "payload": { "tabs": 4 },
        "updated_at_unix_ms": 1_700_000_005_000u64,
    });
    let theme_seen = Arc::new(Mutex::new(Vec::new()));
    let (stop, handle) = spawn_mock_owod(sock_path.clone(), entries, Some(delta), theme_seen)?;

    let cfg = OwodClientConfig::for_socket(sock_path);
    let get_out = run_state_command(&cfg, &["get".into(), "mux.session".into(), "--json".into()])?;
    let get_val: Value = serde_json::from_str(&get_out)?;
    assert_eq!(get_val["owod_running"], json!(true));
    assert_eq!(get_val["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(get_val["entries"][0]["summary_state"], json!("working"));

    let list_out = run_state_command(&cfg, &["list".into()])?;
    assert!(list_out.contains("mux"));
    assert!(list_out.contains("[working ]"));
    assert!(list_out.contains("speak"));
    assert!(list_out.contains("[idle    ]"));

    let watch_stop = Arc::new(AtomicBool::new(false));
    let mut watch_buf = Vec::new();
    run_state_watch_with_writer(&cfg, None, None, true, &watch_stop, &mut watch_buf)?;
    let watch_text = String::from_utf8(watch_buf)?;
    let lines: Vec<Value> = watch_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["event"], json!("snapshot"));
    assert_eq!(lines[1]["event"], json!("snapshot"));
    assert_eq!(lines[2]["event"], json!("delta"));
    assert_eq!(lines[2]["delta"]["summary_state"], json!("happy"));

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn state_query_in_memory_enforces_readonly_and_zero_disk_files() -> Result<(), Box<dyn Error>> {
    let dir = unique_test_dir("owo-state-query")?;
    let sock_path = dir.join("owod.sock");
    let entries = vec![
        json!({
            "service_id": "mux",
            "key": "session",
            "summary_state": "working",
            "payload": { "tabs": 5 },
            "updated_at_unix_ms": 1_700_000_001_000u64,
        }),
        json!({
            "service_id": "hardware",
            "key": "deck",
            "summary_state": "alert",
            "payload": { "connected": false },
            "updated_at_unix_ms": 1_700_000_003_000u64,
        }),
    ];
    let theme_seen = Arc::new(Mutex::new(Vec::new()));
    let (stop, handle) = spawn_mock_owod(sock_path.clone(), entries, None, theme_seen)?;

    let before_entries: usize = fs::read_dir(&dir)?.count();
    let cfg = OwodClientConfig::for_socket(sock_path);

    let out = run_state_command(
        &cfg,
        &[
            "query".into(),
            "SELECT service, key, status FROM state WHERE status = 'alert'".into(),
            "--json".into(),
        ],
    )?;
    let val: Value = serde_json::from_str(&out)?;
    assert_eq!(val["owod_running"], json!(true));
    assert_eq!(val["rows"].as_array().map(Vec::len), Some(1));
    assert_eq!(val["rows"][0]["service"], json!("hardware"));
    assert_eq!(val["rows"][0]["status"], json!("alert"));

    // Write / ATTACH / PRAGMA must fail closed.
    let bad = run_state_command(
        &cfg,
        &[
            "query".into(),
            format!("ATTACH DATABASE '{}/evil.db' AS evil", dir.display()),
        ],
    );
    assert!(bad.is_err());

    let after_entries: usize = fs::read_dir(&dir)?.count();
    assert_eq!(
        before_entries, after_entries,
        "owo state query must create zero files on disk"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn mcp_state_tools_enforce_policy_and_rule036_redaction() -> Result<(), Box<dyn Error>> {
    let dir = unique_test_dir("owo-mcp-state")?;
    let config_dir = dir.join("config");
    let runtime_dir = dir.join("runtime");
    ensure_secure_dir(&config_dir)?;
    ensure_secure_dir(&runtime_dir)?;

    // Configure mcp-policy.toml: control=read-only, mux=read-only, speak=off.
    write_atomic_secure(
        &config_dir.join("mcp-policy.toml"),
        b"schema_version = 1\ndefault_action = \"deny\"\n[services.control]\nmode = \"read-only\"\n[services.mux]\nmode = \"read-only\"\n[services.speak]\nmode = \"deny\"\n[audit]\nenabled = false\n",
    )?;

    // Construct a synthetic secret token at runtime so ADR-0002 static grep stays clean.
    let synthetic_secret = ["ghp_", "0123456789abcdef0123456789"].concat();
    let entries = vec![
        json!({
            "service_id": "mux",
            "key": "session",
            "summary_state": "working",
            "payload": { "tabs": 2 },
            "updated_at_unix_ms": 1_700_000_001_000u64,
        }),
        json!({
            "service_id": "mux",
            "key": "leaked",
            "summary_state": "alert",
            "payload": { "token": synthetic_secret },
            "updated_at_unix_ms": 1_700_000_002_000u64,
        }),
        json!({
            "service_id": "speak",
            "key": "mic",
            "summary_state": "idle",
            "payload": { "muted": false },
            "updated_at_unix_ms": 1_700_000_003_000u64,
        }),
    ];
    let theme_seen = Arc::new(Mutex::new(Vec::new()));
    let (stop, handle) = spawn_mock_owod(runtime_dir.join("owod.sock"), entries, None, theme_seen)?;

    let reqs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_state_list", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_state_get", "arguments": {"service_id": "speak"}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_control_state_get", "arguments": {"service_id": "mux", "key": "leaked"}}}),
    ];
    let input = reqs
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?
        .join("\n")
        + "\n";

    let gateway = McpGateway::new(McpOptions {
        config_dir,
        runtime_dir,
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: false,
    });
    let output = SharedBuf::default();
    gateway.serve(Cursor::new(input.into_bytes()), output.clone())?;
    let raw_bytes = output.0.lock().map(|g| g.clone()).unwrap_or_default();
    let out_str = String::from_utf8(raw_bytes)?;
    let responses: Vec<Value> = out_str
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(responses.len(), 4);

    // 1. tools/list exposes both read-only state tools.
    let tool_names: Vec<&str> = responses[0]["result"]["tools"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t["name"].as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(tool_names.contains(&"owo_control_state_get"));
    assert!(tool_names.contains(&"owo_control_state_list"));

    // 2. state_list hides `speak` (`off`) and redacts the secret-bearing `mux.leaked` entry.
    let list_text = responses[1]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing state_list text")?;
    assert!(!list_text.contains(&synthetic_secret));
    let list_json: Value = serde_json::from_str(list_text)?;
    let list_entries = list_json["entries"]
        .as_array()
        .ok_or("missing entries array")?;
    assert_eq!(list_entries.len(), 2);
    assert!(
        list_entries
            .iter()
            .all(|e| e["service_id"] != json!("speak"))
    );

    // 3. state_get for `speak` (`off`) returns empty entries.
    let speak_text = responses[2]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing speak text")?;
    let speak_json: Value = serde_json::from_str(speak_text)?;
    assert_eq!(speak_json["entries"], json!([]));

    // 4. state_get for `mux.leaked` redacts under RULE-036.
    let leaked_text = responses[3]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing leaked text")?;
    assert!(!leaked_text.contains(&synthetic_secret));
    let leaked_json: Value = serde_json::from_str(leaked_text)?;
    assert_eq!(
        leaked_json["entries"][0]["payload"]["redacted"],
        json!(true)
    );

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ui_api_theme_set_routes_via_owod_without_legacy_mux_drift() -> Result<(), Box<dyn Error>> {
    let dir = unique_test_dir("owo-ui-theme")?;
    let config_dir = dir.join("config");
    let runtime_dir = dir.join("owo");
    let legacy_mux_dir = dir.join("owo-mux");
    ensure_secure_dir(&config_dir)?;
    ensure_secure_dir(&runtime_dir)?;
    ensure_secure_dir(&legacy_mux_dir)?;

    let theme_seen = Arc::new(Mutex::new(Vec::new()));
    let (stop, handle) = spawn_mock_owod(
        runtime_dir.join("owod.sock"),
        Vec::new(),
        None,
        Arc::clone(&theme_seen),
    )?;

    // Bind a sentinel listener at legacy `../owo-mux/control.sock` to prove zero drift/calls.
    let legacy_listener = bind_secure_listener(&legacy_mux_dir.join("control.sock"))?;
    legacy_listener.set_nonblocking(true)?;

    let api = UiAppState::new(config_dir.clone(), runtime_dir, Vec::new());
    let reply = api.dispatch_api(ApiEndpoint::ThemeSet, br#"{"preset":"nord"}"#);
    assert_eq!(reply.status, 200, "unexpected reply: {:?}", reply.body);

    let seen = theme_seen.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(seen, vec!["nord".to_string()]);
    assert!(
        legacy_listener.accept().is_err(),
        "legacy owo-mux/control.sock must not be dialed when owod handles theme.set"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

struct RecordingOps {
    events: Mutex<Vec<String>>,
    fail_keychain: bool,
}

impl RecordingOps {
    fn new(fail_keychain: bool) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            fail_keychain,
        }
    }

    fn record(&self, ev: String) {
        if let Ok(mut g) = self.events.lock() {
            g.push(ev);
        }
    }

    fn snapshot(&self) -> Vec<String> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl SystemOps for RecordingOps {
    fn run_owo_fetch(&self, _args: &[String]) -> Result<String, String> {
        Ok(String::new())
    }

    fn rename_atomic(&self, _from: &Path, _to: &Path) -> Result<(), String> {
        Ok(())
    }

    fn current_uid(&self) -> u32 {
        501
    }

    fn bootout_launch_agent(&self, _uid: u32, label: &str) -> Result<(), String> {
        self.record(format!("bootout:{label}"));
        Ok(())
    }

    fn delete_keychain_service(&self, service: &str) -> Result<usize, String> {
        self.record(format!("keychain:{service}"));
        if self.fail_keychain {
            return Err(format!("simulated Keychain failure for {service}"));
        }
        Ok(1)
    }

    fn reset_tcc(&self, bundle_id: &str) -> Result<(), String> {
        self.record(format!("tcc:{bundle_id}"));
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        self.record(format!("rm_file:{}", path.display()));
        fs::remove_file(path).map_err(|e| e.to_string())
    }

    fn remove_dir_all(&self, path: &Path) -> Result<(), String> {
        self.record(format!("rm_dir:{}", path.display()));
        fs::remove_dir_all(path).map_err(|e| e.to_string())
    }
}

#[test]
fn synthetic_manifest_tier2_purge_shreds_keychain_first_and_fails_closed()
-> Result<(), Box<dyn Error>> {
    let home = unique_test_dir("owo-synth-purge")?;
    let share_dir = home.join("share").join("owo").join("components");
    let config_dir = home.join(".config").join("owo");
    let runtime_dir = home.join("Library").join("Application Support").join("owo");
    let bin_dir = home.join(".local").join("bin");
    let launch_dir = home.join("Library").join("LaunchAgents");
    for d in [&share_dir, &config_dir, &runtime_dir, &bin_dir, &launch_dir] {
        ensure_secure_dir(d)?;
    }

    let synth_bin = bin_dir.join("owo-synth");
    fs::write(&synth_bin, b"#!/bin/sh\n")?;
    fs::set_permissions(&synth_bin, fs::Permissions::from_mode(0o700))?;

    let manifest_json = json!({
        "schema_version": 1,
        "service_id": "synth",
        "display_name": "OwO Synth",
        "binary_path": synth_bin.to_string_lossy(),
        "direct_socket": "synth/synth.sock",
        "config_file": "synth.toml",
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "synth",
            "bundle_id": "dev.constdecimalserrno.owo-synth",
            "keychain_service": "owo-synth-vault",
            "tcc_reset": true
        },
        "cold_start": {
            "kind": "launchd",
            "label": "dev.constdecimalserrno.owo-synth"
        }
    });
    write_atomic_secure(
        &share_dir.join("synth.json"),
        &serde_json::to_vec_pretty(&manifest_json)?,
    )?;

    let synth_rt = runtime_dir.join("synth");
    ensure_secure_dir(&synth_rt)?;
    fs::write(synth_rt.join("synth.sock"), b"sock")?;
    fs::write(synth_rt.join("vault.owoe"), b"encrypted")?;
    write_atomic_secure(&config_dir.join("synth.toml"), b"schema_version = 1\n")?;
    fs::write(
        launch_dir.join("dev.constdecimalserrno.owo-synth.plist"),
        b"<plist/>",
    )?;

    let paths = InstallPaths {
        home_dir: home.clone(),
        config_dir: config_dir.clone(),
        runtime_dir: runtime_dir.clone(),
        app_dirs: Vec::new(),
        bin_dirs: vec![bin_dir.clone()],
        launch_agents_dir: launch_dir.clone(),
    };
    let opts = UninstallOptions {
        component: "owo-synth".into(),
        purge_data: true,
        dry_run: false,
        assume_yes: true,
        as_json: false,
    };

    // 1. Keychain failure fails closed BEFORE touching any file on disk.
    let failing_ops = RecordingOps::new(true);
    let err = run_uninstall_with_manifests(
        &opts,
        &paths,
        std::slice::from_ref(&share_dir),
        false,
        &failing_ops,
    );
    assert!(err.is_err());
    assert!(synth_bin.exists());
    assert!(synth_rt.join("vault.owoe").exists());
    assert!(config_dir.join("synth.toml").exists());

    // 2. Symlink in target path fails closed BEFORE Keychain or disk mutations.
    let decoy = home.join("decoy.toml");
    fs::write(&decoy, b"keep")?;
    fs::remove_file(config_dir.join("synth.toml"))?;
    symlink(&decoy, config_dir.join("synth.toml"))?;
    let sym_ops = RecordingOps::new(false);
    let sym_err = run_uninstall_with_manifests(
        &opts,
        &paths,
        std::slice::from_ref(&share_dir),
        false,
        &sym_ops,
    );
    assert!(sym_err.is_err());
    assert!(
        sym_ops.snapshot().is_empty(),
        "symlink preflight must fail before any Keychain or disk op"
    );
    assert!(decoy.exists());

    // 3. Manifest with unsafe `runtime_dir = "."` must fail closed before touching Keychain or disk.
    let dot_share = home.join("share-dot");
    ensure_secure_dir(&dot_share)?;
    let dot_manifest = json!({
        "schema_version": 1,
        "service_id": "dotsynth",
        "display_name": "OwO Dot Synth",
        "binary_path": synth_bin.to_string_lossy(),
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": ".",
            "bundle_id": "dev.constdecimalserrno.owo-dotsynth",
            "tcc_reset": false
        }
    });
    write_atomic_secure(
        &dot_share.join("dotsynth.json"),
        &serde_json::to_vec_pretty(&dot_manifest)?,
    )?;
    let dot_opts = UninstallOptions {
        component: "owo-dotsynth".into(),
        purge_data: true,
        dry_run: false,
        assume_yes: true,
        as_json: false,
    };
    let dot_ops = RecordingOps::new(false);
    let dot_err = run_uninstall_with_manifests(
        &dot_opts,
        &paths,
        std::slice::from_ref(&dot_share),
        false,
        &dot_ops,
    );
    assert!(
        dot_err.is_err(),
        "runtime_dir='.' must be rejected fail-closed"
    );
    assert!(dot_ops.snapshot().is_empty());

    // Restore regular overlay TOML and run full Tier-2 purge.
    fs::remove_file(config_dir.join("synth.toml"))?;
    write_atomic_secure(&config_dir.join("synth.toml"), b"schema_version = 1\n")?;

    let ok_ops = RecordingOps::new(false);
    let report = run_uninstall_with_manifests(&opts, &paths, &[share_dir], false, &ok_ops)?;
    assert_eq!(report.component, "owo-synth");
    assert_eq!(report.tier, 2);
    assert_eq!(
        report.tcc_reset_bundle_id.as_deref(),
        Some("dev.constdecimalserrno.owo-synth")
    );
    assert!(
        report
            .keychain_services_shredded
            .iter()
            .any(|s| s == "owo-synth-vault")
    );

    // Verify Keychain crypto-shred ran STRICTLY FIRST before any rm_file / rm_dir / bootout / tcc.
    let events = ok_ops.snapshot();
    let first_non_keychain = events
        .iter()
        .position(|e| !e.starts_with("keychain:"))
        .unwrap_or(events.len());
    assert!(first_non_keychain >= 1);
    assert!(
        events[first_non_keychain..]
            .iter()
            .all(|e| !e.starts_with("keychain:")),
        "all Keychain shreds must precede every disk/launchd/TCC op: {events:?}"
    );
    assert!(!synth_bin.exists());
    assert!(!synth_rt.exists());
    assert!(!config_dir.join("synth.toml").exists());

    let _ = fs::remove_dir_all(&home);
    Ok(())
}
