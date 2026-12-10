//! 4-tier tests (`RULE-030`) for `owo-cli` SemVer 2.0.0 protocol reporting across:
//! - Tier 1: Classification matrix, `Info.plist` `protocol_version` parsing, report serialization.
//! - Tier 2: `owo status`, `owo doctor`, `owo daemon status`, `owo abilities`, `owo --version`,
//!   `owo mcp` (`initialize`, `tools/list`, `tools/call` `INCOMPATIBLE_PROTOCOL`, `list_services`),
//!   and `owo mcp doctor`.
//! - Tier 3: Multi-component fleet simulation mixing online `in-date`, online `outdated`,
//!   online `incompatible`, offline manifest-declared, and legacy `owo-ipc`-only services.

use std::fs;
use std::io::{self, Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| io::Error::other("shared writer lock poisoned"))?;
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

use owo_cli::ctl_client::{
    ComponentProtocolStatus, OwodClientConfig, OwodStatusProbe, build_fleet_protocol_report,
    protocol_status_label, protocol_upgrade_hint,
};
use owo_cli::daemon::{DaemonPaths, daemon_status, render_daemon_status_text};
use owo_cli::discovery::{DiscoverySnapshot, SocketProbe, inspect_app_bundle};
use owo_cli::doctor::{render_system_doctor_text, run_system_doctor_with_owod};
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::mcp_doctor::run_doctor as run_mcp_doctor;
use owo_cli::one_cli::{OneCliContext, run_abilities_command};
use owo_cli::status::{build_status_report, render_status_text};
use owo_config::{
    ComponentManifest, DiscoveredManifest, ManifestSourceKind, PolicyTier, PurgeMetadata,
};
use owo_ctl::{
    AbilitiesGetResult, AbilityManifest, CommandSpec, CtlUnixListener, Envelope, ErrorCode,
    ErrorObject, FleetHealthEntry, FleetHealthStatus, HealthGetResult, HelloResult, HelloSnapshot,
    MAX_FRAME_BYTES, MIN_PROTOCOL_VERSION, PROTOCOL_NAME, PROTOCOL_VERSION, PROTOCOL_VERSION_STR,
    PeerAuthPolicy, ProductAbilitiesRecord, ProtocolCompat, ProtocolTransport, ProtocolVersion,
    RiskTier, ServiceHealthStatus, ThemePreset, classify_compat, darwin_user_temp_dir, read_frame,
    write_frame,
};
use serde_json::{Map, Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Result<Self, String> {
        let base = darwin_user_temp_dir().unwrap_or_else(std::env::temp_dir);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("op3-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        Ok(Self { path: dir })
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_allow_policy(cfg_dir: &Path) -> Result<(), String> {
    let policy = r#"schema_version = 1
default_action = "deny"
fail_closed_on_invalid = true
immutable_via_mcp = true

[services.control]
mode = "read-only"

[services.mux]
mode = "allow"

[services.speak]
mode = "allow"

[services.print]
mode = "allow"
"#;
    let path = cfg_dir.join("mcp-policy.toml");
    fs::write(&path, policy).map_err(|e| e.to_string())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}

fn spawn_mock_owod(
    sock_path: &Path,
    max_conns: usize,
    services: Vec<FleetHealthEntry>,
    products: Vec<ProductAbilitiesRecord>,
) -> thread::JoinHandle<()> {
    let path = sock_path.to_path_buf();
    thread::spawn(move || {
        let Ok(listener) = CtlUnixListener::bind_with_policy(&path, PeerAuthPolicy::default())
        else {
            return;
        };
        for _ in 0..max_conns {
            let Ok((mut stream, _)) = listener.accept_verified() else {
                break;
            };
            while let Ok(env) = read_frame(&mut stream, MAX_FRAME_BYTES) {
                let Envelope::Req { id, method, .. } = env else {
                    continue;
                };
                let reply = match method.as_str() {
                    "hello" => {
                        let res = HelloResult {
                            protocol: PROTOCOL_NAME.into(),
                            negotiated_protocol_version: PROTOCOL_VERSION,
                            server_protocol_version: PROTOCOL_VERSION,
                            server_min_protocol_version: MIN_PROTOCOL_VERSION,
                            protocol_compat: Some(ProtocolCompat::Current),
                            daemon_version: env!("CARGO_PKG_VERSION").into(),
                            session_id: "ses_0123456789abcdef".into(),
                            max_frame_bytes: MAX_FRAME_BYTES as u32,
                            ping_interval_ms: 15_000,
                            idle_timeout_ms: 60_000,
                            capabilities: vec!["abilities".into(), "health".into()],
                            snapshot: HelloSnapshot {
                                theme_preset: ThemePreset::OwoBrass,
                                config_rev: 1,
                            },
                        };
                        match serde_json::to_value(res) {
                            Ok(Value::Object(m)) => Envelope::ResOk { id, result: m },
                            _ => Envelope::ResErr {
                                id,
                                error: ErrorObject::new(ErrorCode::InternalError, "encode"),
                            },
                        }
                    }
                    "health.get" => {
                        let res = HealthGetResult {
                            daemon_status: ServiceHealthStatus::Healthy,
                            daemon_uptime_secs: 77,
                            daemon_version: Some(env!("CARGO_PKG_VERSION").into()),
                            daemon_protocol_version: Some(PROTOCOL_VERSION),
                            daemon_min_protocol_version: Some(MIN_PROTOCOL_VERSION),
                            services: services.clone(),
                        };
                        match serde_json::to_value(res) {
                            Ok(Value::Object(m)) => Envelope::ResOk { id, result: m },
                            _ => Envelope::ResErr {
                                id,
                                error: ErrorObject::new(ErrorCode::InternalError, "encode"),
                            },
                        }
                    }
                    "abilities.get" => {
                        let res = AbilitiesGetResult {
                            products: products.clone(),
                        };
                        match serde_json::to_value(res) {
                            Ok(Value::Object(m)) => Envelope::ResOk { id, result: m },
                            _ => Envelope::ResErr {
                                id,
                                error: ErrorObject::new(ErrorCode::InternalError, "encode"),
                            },
                        }
                    }
                    _ => Envelope::ResErr {
                        id,
                        error: ErrorObject::new(ErrorCode::MethodNotFound, "unknown"),
                    },
                };
                if write_frame(&mut stream, &reply, MAX_FRAME_BYTES).is_err() {
                    break;
                }
            }
        }
    })
}

fn wait_for_sock(sock: &Path) {
    for _ in 0..100 {
        if sock.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn tier1_classification_matrix_and_info_plist_protocol_version() -> Result<(), String> {
    let server = ProtocolVersion::new(2, 1, 0);
    let min = ProtocolVersion::new(2, 0, 0);

    assert_eq!(
        protocol_status_label(
            classify_compat(Some("2.1.0"), server, min),
            Some(ProtocolTransport::Owod)
        ),
        "in-date"
    );
    assert_eq!(
        protocol_status_label(
            classify_compat(Some("2.0.0"), server, min),
            Some(ProtocolTransport::Owod)
        ),
        "outdated"
    );
    assert_eq!(
        protocol_status_label(
            classify_compat(Some("2.2.0"), server, min),
            Some(ProtocolTransport::Owod)
        ),
        "outdated"
    );
    assert_eq!(
        protocol_status_label(
            classify_compat(Some("1.0.0"), server, min),
            Some(ProtocolTransport::Owod)
        ),
        "incompatible"
    );
    assert_eq!(
        protocol_status_label(
            classify_compat(Some("3.0.0"), server, min),
            Some(ProtocolTransport::Owod)
        ),
        "incompatible"
    );
    // Legacy owo-ipc-only service (unknown version over LegacyControlSock) classifies as outdated + hint.
    assert_eq!(
        protocol_status_label(
            ProtocolCompat::Unknown,
            Some(ProtocolTransport::LegacyControlSock)
        ),
        "outdated"
    );
    assert!(
        protocol_upgrade_hint(
            "speak",
            ProtocolCompat::Unknown,
            Some(ProtocolTransport::LegacyControlSock)
        )
        .is_some()
    );

    // Info.plist OwOComponent.protocol_version extraction.
    let tmp = ShortTempDir::new("plist")?;
    let app = tmp.path.join("OwO Sample.app");
    let contents = app.join("Contents");
    fs::create_dir_all(&contents).map_err(|e| e.to_string())?;
    let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.constdecimalserrno.owo-sample</string>
  <key>CFBundleShortVersionString</key><string>0.2.0</string>
  <key>OwOComponent</key><dict>
    <key>product_id</key><string>sample</string>
    <key>protocol_version</key><string>2.0.0</string>
  </dict>
</dict></plist>"#;
    fs::write(contents.join("Info.plist"), plist).map_err(|e| e.to_string())?;
    let discovered = inspect_app_bundle(&app).ok_or("inspect_app_bundle returned None")?;
    assert_eq!(discovered.product_id.as_deref(), Some("sample"));
    assert_eq!(discovered.protocol_version.as_deref(), Some("2.0.0"));

    // Verify `owo --version` prints owo-ctl 2.0.0 and SPEC_VERSION.
    let out = Command::new(env!("CARGO_BIN_EXE_owo"))
        .arg("--version")
        .output()
        .map_err(|e| e.to_string())?;
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("owo-ctl {PROTOCOL_VERSION_STR}")),
        "expected owo-ctl {PROTOCOL_VERSION_STR} in --version: {stdout}"
    );
    assert!(
        stdout.contains("spec "),
        "expected SPEC_VERSION in --version: {stdout}"
    );
    Ok(())
}

#[test]
fn tier2_and_tier3_fleet_drift_across_status_doctor_daemon_abilities_and_mcp() -> Result<(), String>
{
    let tmp = ShortTempDir::new("fleet")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    for d in [&cfg_dir, &rt_dir] {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    write_allow_policy(&cfg_dir)?;

    let sock_path = rt_dir.join("owod.sock");
    let make_cmd = |svc: &str| CommandSpec {
        name: format!("{svc}.ping"),
        description: format!("Ping {svc}"),
        input_schema: Map::new(),
        output_schema: Map::new(),
        risk_tier: RiskTier::ReadOnly,
        requires_approval: false,
        async_job: false,
        idempotent: false,
        deprecated: false,
        since_version: None,
    };

    // Fleet mix:
    // - mux: online, in-date (2.0.0)
    // - speak: online, outdated (MinorBehind 1.0.0-legacy)
    // - print: online, incompatible (1.0.0)
    let health_entries = vec![
        FleetHealthEntry {
            service_id: "mux".into(),
            status: FleetHealthStatus::Healthy,
            version: "0.2.0".into(),
            protocol_version: Some("2.0.0".into()),
            negotiated_protocol_version: Some("2.0.0".into()),
            transport: Some(ProtocolTransport::Owod),
            protocol_compat: Some(ProtocolCompat::Current),
            uptime_secs: 10,
            heartbeat_age_ms: Some(10),
            ui_hang_count: None,
            subsystems: Vec::new(),
            last_error: None,
        },
        FleetHealthEntry {
            service_id: "speak".into(),
            status: FleetHealthStatus::Healthy,
            version: "0.2.0".into(),
            protocol_version: Some("1.0.0-legacy".into()),
            negotiated_protocol_version: Some("1.0.0-legacy".into()),
            transport: Some(ProtocolTransport::Owod),
            protocol_compat: Some(ProtocolCompat::LegacyV1),
            uptime_secs: 10,
            heartbeat_age_ms: Some(10),
            ui_hang_count: None,
            subsystems: Vec::new(),
            last_error: None,
        },
        FleetHealthEntry {
            service_id: "print".into(),
            status: FleetHealthStatus::Healthy,
            version: "0.1.0".into(),
            protocol_version: Some("1.0.0".into()),
            negotiated_protocol_version: None,
            transport: Some(ProtocolTransport::Owod),
            protocol_compat: Some(ProtocolCompat::Incompatible),
            uptime_secs: 10,
            heartbeat_age_ms: Some(10),
            ui_hang_count: None,
            subsystems: Vec::new(),
            last_error: None,
        },
    ];
    let products = vec![
        ProductAbilitiesRecord {
            service_id: "mux".into(),
            version: "0.2.0".into(),
            online: true,
            pid: Some(100),
            protocol_version: Some("2.0.0".into()),
            negotiated_protocol_version: Some("2.0.0".into()),
            transport: Some(ProtocolTransport::Owod),
            protocol_compat: Some(ProtocolCompat::Current),
            capabilities: vec!["command.invoke".into()],
            abilities: AbilityManifest {
                commands: vec![make_cmd("mux")],
                events: Vec::new(),
                surfaces: Vec::new(),
            },
        },
        ProductAbilitiesRecord {
            service_id: "speak".into(),
            version: "0.2.0".into(),
            online: true,
            pid: Some(101),
            protocol_version: Some("1.0.0-legacy".into()),
            negotiated_protocol_version: Some("1.0.0-legacy".into()),
            transport: Some(ProtocolTransport::Owod),
            protocol_compat: Some(ProtocolCompat::LegacyV1),
            capabilities: vec!["command.invoke".into()],
            abilities: AbilityManifest {
                commands: vec![make_cmd("speak")],
                events: Vec::new(),
                surfaces: Vec::new(),
            },
        },
        ProductAbilitiesRecord {
            service_id: "print".into(),
            version: "0.1.0".into(),
            online: true,
            pid: Some(102),
            protocol_version: Some("1.0.0".into()),
            negotiated_protocol_version: None,
            transport: Some(ProtocolTransport::Owod),
            protocol_compat: Some(ProtocolCompat::Incompatible),
            capabilities: vec!["command.invoke".into()],
            abilities: AbilityManifest {
                commands: vec![make_cmd("print")],
                events: Vec::new(),
                surfaces: Vec::new(),
            },
        },
    ];

    let server = spawn_mock_owod(&sock_path, 20, health_entries, products);
    wait_for_sock(&sock_path);

    // 1. `owo status` & `render_status_text`
    let status = build_status_report(&cfg_dir, &rt_dir, &[])?;
    assert!(status.fleet_protocol.owod_running);
    assert_eq!(status.fleet_protocol.protocol_version, PROTOCOL_VERSION_STR);
    let status_text = render_status_text(&status);
    assert!(status_text.contains("Protocol Compatibility"));
    assert!(status_text.contains("in-date"));
    assert!(status_text.contains("outdated"));
    assert!(status_text.contains("incompatible"));

    // 2. `owo daemon status`
    let daemon_paths = DaemonPaths {
        launch_agents_dir: tmp.path.join("la"),
        plist_path: tmp
            .path
            .join("la")
            .join("dev.constdecimalserrno.owod.plist"),
        runtime_dir: rt_dir.clone(),
        owod_socket: sock_path.clone(),
        ui_socket: rt_dir.join("ui.sock"),
        log_dir: tmp.path.join("logs"),
    };
    let ctl_cfg = OwodClientConfig::for_socket(sock_path.clone());
    let d_status = daemon_status(&daemon_paths, &ctl_cfg)?;
    assert_eq!(
        d_status.protocol_version.as_deref(),
        Some(PROTOCOL_VERSION_STR)
    );
    assert_eq!(d_status.components_protocol.len(), 3);
    let d_text = render_daemon_status_text(&d_status);
    assert!(d_text.contains("owo-ctl 2.0.0"));

    // 3. `owo doctor` — incompatible service makes owod.ok = false & healthy = false.
    let doc = run_system_doctor_with_owod(&cfg_dir, &rt_dir, &[], &daemon_paths, &ctl_cfg, &[]);
    assert!(
        !doc.owod.ok,
        "expected owod.ok = false on incompatible service"
    );
    assert!(
        !doc.healthy,
        "expected doctor healthy = false on incompatible service"
    );
    assert!(
        doc.recommendations
            .iter()
            .any(|r| r.contains("Incompatible") && r.contains("print"))
    );
    assert!(
        doc.recommendations
            .iter()
            .any(|r| r.contains("Outdated") && r.contains("speak"))
    );
    let doc_text = render_system_doctor_text(&doc);
    assert!(doc_text.contains("Fleet Compat"));

    // 4. `owo abilities` (both text and --json)
    let one_ctx = OneCliContext {
        config_dir: cfg_dir.clone(),
        runtime_dir: rt_dir.clone(),
        app_dirs: Vec::new(),
        owod: ctl_cfg.clone(),
        allow_cold_start: false,
    };
    let ab_text = run_abilities_command(&one_ctx, &[])?;
    assert!(ab_text.contains("owo-ctl=2.0.0 [in-date]"));
    assert!(ab_text.contains("owo-ctl=1.0.0-legacy [outdated]"));
    assert!(ab_text.contains("caps=[command.invoke]"));
    let ab_json_str = run_abilities_command(&one_ctx, &["--json".into()])?;
    let ab_json: Value = serde_json::from_str(&ab_json_str).map_err(|e| e.to_string())?;
    assert_eq!(
        ab_json["products"][0]["protocol_status"].as_str(),
        Some("in-date")
    );

    // 5. `owo mcp` — initialize, tools/list (excludes print, keeps speak with drift metadata),
    //    tools/call on print returns INCOMPATIBLE_PROTOCOL + upgrade_hint, list_services has drift.
    let gateway = McpGateway::new(McpOptions {
        config_dir: cfg_dir.clone(),
        runtime_dir: rt_dir.clone(),
        profile: None,
        services_filter: Vec::new(),
        watch_kqueue: false,
    });
    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"owo_print_ping","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"owo_control_list_services","arguments":{}}}),
    ];
    let input_buf: String = reqs.iter().map(|v| format!("{v}\n")).collect();
    let shared_out = SharedWriter::default();
    gateway
        .serve(Cursor::new(input_buf), shared_out.clone())
        .map_err(|e| e.to_string())?;
    let out_bytes = shared_out
        .0
        .lock()
        .map_err(|_| "shared writer lock poisoned".to_string())?
        .clone();
    let lines: Vec<Value> = String::from_utf8_lossy(&out_bytes)
        .lines()
        .map(|l| serde_json::from_str(l).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    assert_eq!(lines.len(), 4);

    // initialize
    assert_eq!(
        lines[0]["result"]["serverInfo"]["owoCtlProtocolVersion"].as_str(),
        Some(PROTOCOL_VERSION_STR)
    );
    // tools/list: mux & speak present (speak with drift metadata), print excluded
    let tools = lines[1]["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing array")?;
    assert!(tools.iter().any(|t| t["name"] == "owo_mux_ping"));
    let speak_tool = tools
        .iter()
        .find(|t| t["name"] == "owo_speak_ping")
        .ok_or("outdated speak tool must stay callable in tools/list")?;
    assert!(
        speak_tool["description"]
            .as_str()
            .unwrap_or_default()
            .contains("outdated"),
        "expected drift metadata on outdated speak tool: {speak_tool}"
    );
    assert!(
        !tools.iter().any(|t| t["name"] == "owo_print_ping"),
        "incompatible print tool must be excluded from tools/list"
    );
    // tools/call on incompatible print -> INCOMPATIBLE_PROTOCOL + upgrade_hint
    assert_eq!(
        lines[2]["error"]["data"]["code"].as_str(),
        Some("INCOMPATIBLE_PROTOCOL")
    );
    assert!(lines[2]["error"]["data"]["upgrade_hint"].as_str().is_some());
    // list_services includes protocol_status & upgrade_hint
    let list_text = lines[3]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("list_services missing text")?;
    assert!(list_text.contains("\"protocol_status\": \"in-date\""));
    assert!(list_text.contains("\"protocol_status\": \"outdated\""));
    assert!(list_text.contains("\"protocol_status\": \"incompatible\""));

    // 6. `owo mcp doctor` — healthy = false because active MCP-exposed `print` is incompatible.
    let mcp_doc = run_mcp_doctor(&cfg_dir, &rt_dir);
    assert!(!mcp_doc.healthy);
    assert!(!mcp_doc.components_protocol.is_empty());

    drop(server);

    // 7. Tier 3 pure fleet simulation: offline manifest + legacy owo-ipc socket + outdated-only.
    let sim_probe = OwodStatusProbe {
        daemon_version: "0.2.0".into(),
        daemon_pid: Some(123),
        daemon_status: "healthy".into(),
        daemon_uptime_secs: 50,
        protocol_version: "2.1.0".into(),
        min_protocol_version: "2.0.0".into(),
        capabilities: vec!["abilities".into()],
        connected_services: vec!["mux".into()],
        components_protocol: vec![ComponentProtocolStatus {
            service_id: "mux".into(),
            online: true,
            transport: "owod".into(),
            protocol_version: Some("2.0.0".into()),
            negotiated_protocol_version: Some("2.0.0".into()),
            protocol_compat: ProtocolCompat::MinorBehind,
            protocol_status: "outdated".into(),
            upgrade_hint: Some("Run `owo update`.".into()),
        }],
    };
    let sim_discovery = DiscoverySnapshot {
        owo_home: None,
        owo_home_exists: false,
        apps: Vec::new(),
        manifests: vec![DiscoveredManifest {
            manifest: ComponentManifest {
                schema_version: 1,
                protocol_version: Some("2.1.0".into()),
                min_protocol_version: Some("2.0.0".into()),
                spec_version: None,
                service_id: "maker".into(),
                display_name: "OwO Maker".into(),
                binary_path: "/usr/local/bin/owo-maker".into(),
                direct_socket: None,
                config_file: None,
                config_schema_path: None,
                ui_surface: None,
                csp_opt_in: Vec::new(),
                supports_mux_metal_stage: false,
                default_policy_tier: PolicyTier::Off,
                purge_metadata: PurgeMetadata {
                    runtime_dir: "maker".into(),
                    bundle_id: None,
                    keychain_service: None,
                    tcc_reset: false,
                },
                cold_start: None,
            },
            manifest_path: PathBuf::from("/tmp/maker.json"),
            root_dir: PathBuf::from("/tmp"),
            source_kind: ManifestSourceKind::ShareDir,
            code_signed: false,
            resolved_schema_path: None,
        }],
        sockets: vec![SocketProbe {
            service: "legacyipc".into(),
            socket_path: PathBuf::from("/tmp/legacy.sock"),
            source: "default".into(),
            exists: true,
            permissions_ok: true,
            reachable: true,
            peer_uid: Some(501),
            peer_pid: Some(999),
            ping: None,
            health: None,
            error: None,
        }],
    };
    let fleet = build_fleet_protocol_report(Some(&sim_probe), &sim_discovery);
    let maker_c = fleet
        .components
        .iter()
        .find(|c| c.service_id == "maker")
        .ok_or("missing offline maker")?;
    assert_eq!(maker_c.protocol_status, "in-date");
    assert!(!maker_c.online);
    let legacy_c = fleet
        .components
        .iter()
        .find(|c| c.service_id == "legacyipc")
        .ok_or("missing legacy owo-ipc service")?;
    assert_eq!(legacy_c.protocol_status, "outdated");
    assert!(legacy_c.upgrade_hint.is_some());

    Ok(())
}
