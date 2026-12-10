use std::error::Error;
use std::fs;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use owo_cli::ctl_client::{abilities_result_to_value, parse_abilities_result};
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::one_cli::is_builtin_command;
use owo_config::{ConfigFile, ensure_secure_dir, write_atomic_secure};
use owo_ctl::{
    AbilitiesGetResult, AbilityManifest, CommandSpec, CtlUnixListener, Envelope, EventSpec,
    HelloResult, HelloSnapshot, MAX_FRAME_BYTES, MIN_PROTOCOL_VERSION, PROTOCOL_NAME,
    PROTOCOL_VERSION, ProductAbilitiesRecord, ProtocolCompat, ProtocolTransport, RiskTier,
    StateEntry, StateGetResult, SummaryState, SurfaceSpec, ThemePreset, ThemeSetResult,
    UpdatePrepareResult, UpdateStatusResult, read_frame, write_frame,
};
use serde_json::{Map, Value, json};

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("lock poisoned"))?;
        g.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ShortEnv {
    root: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
}

impl ShortEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("p{tag}{}{id}", std::process::id() % 10000));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        ensure_secure_dir(&root)?;
        let config_dir = root.join("cfg");
        let runtime_dir = root.join("run");
        ensure_secure_dir(&config_dir)?;
        ensure_secure_dir(&runtime_dir)?;
        Ok(Self {
            root,
            config_dir,
            runtime_dir,
        })
    }

    fn write_policy(&self, toml: &str) -> Result<(), Box<dyn Error>> {
        write_atomic_secure(
            &self.config_dir.join(ConfigFile::mcp_policy().filename()),
            toml.as_bytes(),
        )?;
        Ok(())
    }

    fn write_owo_toml(&self, toml: &str) -> Result<(), Box<dyn Error>> {
        write_atomic_secure(
            &self.config_dir.join(ConfigFile::owo().filename()),
            toml.as_bytes(),
        )?;
        Ok(())
    }

    fn gateway(&self) -> McpGateway {
        McpGateway::new(McpOptions {
            config_dir: self.config_dir.clone(),
            runtime_dir: self.runtime_dir.clone(),
            services_filter: Vec::new(),
            profile: None,
            watch_kqueue: false,
        })
    }
}

impl Drop for ShortEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn mcp_roundtrip(gw: &McpGateway, reqs: &[Value]) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut input = String::new();
    for r in reqs {
        input.push_str(&serde_json::to_string(r)?);
        input.push('\n');
    }
    let out = SharedBuf::default();
    gw.serve(Cursor::new(input.into_bytes()), out.clone())?;
    let bytes = out.0.lock().map_err(|_| "lock poisoned")?.clone();
    let text = String::from_utf8(bytes)?;
    let mut replies = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        replies.push(serde_json::from_str::<Value>(line)?);
    }
    Ok(replies)
}

fn call_tool(gw: &McpGateway, name: &str, args: Value) -> Result<(bool, Value), Box<dyn Error>> {
    let replies = mcp_roundtrip(
        gw,
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        })],
    )?;
    let resp = replies.first().ok_or("missing JSON-RPC response")?;
    if let Some(err) = resp.get("error") {
        return Ok((true, err.clone()));
    }
    let res = resp.get("result").ok_or("missing result")?;
    let is_err = res.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let raw_text = res
        .get("content")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let parsed = serde_json::from_str::<Value>(raw_text)
        .unwrap_or_else(|_| Value::String(raw_text.to_string()));
    Ok((is_err, parsed))
}

struct MockOwod {
    stop: Arc<AtomicBool>,
    theme_set_seen: Arc<AtomicBool>,
    open_ui_path_seen: Arc<std::sync::Mutex<Option<String>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockOwod {
    fn start(runtime_dir: &std::path::Path) -> Result<Self, Box<dyn Error>> {
        let sock = runtime_dir.join("owod.sock");
        let listener = CtlUnixListener::bind(&sock)?;
        let stop = Arc::new(AtomicBool::new(false));
        let theme_set_seen = Arc::new(AtomicBool::new(false));
        let open_ui_path_seen = Arc::new(std::sync::Mutex::new(None));

        let stop_c = Arc::clone(&stop);
        let theme_c = Arc::clone(&theme_set_seen);
        let path_c = Arc::clone(&open_ui_path_seen);

        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept_verified() {
                    Ok((mut stream, _peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        while let Ok(env) = read_frame(&mut stream, MAX_FRAME_BYTES) {
                            match env {
                                Envelope::Req {
                                    id, method, params, ..
                                } => {
                                    let reply = match method.as_str() {
                                        "hello" => {
                                            let res = HelloResult {
                                                protocol: PROTOCOL_NAME.into(),
                                                negotiated_protocol_version: PROTOCOL_VERSION,
                                                server_protocol_version: PROTOCOL_VERSION,
                                                server_min_protocol_version: MIN_PROTOCOL_VERSION,
                                                protocol_compat: Some(ProtocolCompat::Current),
                                                daemon_version: "0.2.0-test".into(),
                                                session_id: "ses_0123456789abcdef".into(),
                                                max_frame_bytes: MAX_FRAME_BYTES as u32,
                                                ping_interval_ms: 15_000,
                                                idle_timeout_ms: 60_000,
                                                capabilities: vec![
                                                    "abilities.v1".into(),
                                                    "theme.fanout".into(),
                                                    "state.v1".into(),
                                                    "update.v1".into(),
                                                ],
                                                snapshot: HelloSnapshot {
                                                    theme_preset: ThemePreset::OwoBrass,
                                                    config_rev: 1,
                                                },
                                            };
                                            serde_json::to_value(res)
                                                .ok()
                                                .and_then(|v| v.as_object().cloned())
                                                .unwrap_or_default()
                                        }
                                        "abilities.get" => {
                                            let res = AbilitiesGetResult {
                                                products: vec![ProductAbilitiesRecord {
                                                    service_id: "harness".into(),
                                                    version: "0.2.0".into(),
                                                    online: true,
                                                    pid: Some(std::process::id()),
                                                    protocol_version: Some("2.0.0".into()),
                                                    negotiated_protocol_version: Some(
                                                        "2.0.0".into(),
                                                    ),
                                                    transport: Some(ProtocolTransport::Owod),
                                                    protocol_compat: Some(ProtocolCompat::Current),
                                                    capabilities: vec!["abilities.v1".into()],
                                                    abilities: AbilityManifest {
                                                        commands: vec![CommandSpec {
                                                            name: "harness.run_audit".into(),
                                                            description: "Run harness audit".into(),
                                                            input_schema: serde_json::from_value(
                                                                json!({
                                                                    "type": "object",
                                                                    "properties": {},
                                                                    "additionalProperties": false
                                                                }),
                                                            )
                                                            .unwrap_or_default(),
                                                            output_schema: Map::new(),
                                                            risk_tier: RiskTier::ReadOnly,
                                                            requires_approval: false,
                                                            async_job: false,
                                                            idempotent: true,
                                                            deprecated: false,
                                                            since_version: Some("2.0.0".into()),
                                                        }],
                                                        events: vec![EventSpec {
                                                            topic: "harness.audit.done".into(),
                                                            description: "Audit finished".into(),
                                                            payload_schema: None,
                                                        }],
                                                        surfaces: vec![SurfaceSpec {
                                                            surface: "harness".into(),
                                                            path: Some("audits".into()),
                                                            title: "Harness Audits".into(),
                                                            description: "Audit history".into(),
                                                            route_params: vec!["id".into()],
                                                        }],
                                                    },
                                                }],
                                            };
                                            abilities_result_to_value(&res)
                                                .as_object()
                                                .cloned()
                                                .unwrap_or_default()
                                        }
                                        "health.get" => {
                                            let mut m = Map::new();
                                            m.insert(
                                                "daemon_status".into(),
                                                Value::String("healthy".into()),
                                            );
                                            m.insert(
                                                "daemon_uptime_secs".into(),
                                                Value::from(42u64),
                                            );
                                            m.insert("services".into(), json!([]));
                                            m
                                        }
                                        "theme.set" => {
                                            theme_c.store(true, Ordering::SeqCst);
                                            let res = ThemeSetResult {
                                                preset: ThemePreset::OwoBrass,
                                                generation: 1,
                                                blake3: Some("0".repeat(64)),
                                                notified_services: vec!["mux".into()],
                                            };
                                            serde_json::to_value(res)
                                                .ok()
                                                .and_then(|v| v.as_object().cloned())
                                                .unwrap_or_default()
                                        }
                                        "state.get" => {
                                            let mut payload = Map::new();
                                            payload.insert(
                                                "mode".into(),
                                                Value::String("idle".into()),
                                            );
                                            let res = StateGetResult {
                                                entries: vec![StateEntry {
                                                    service_id: "mux".into(),
                                                    key: "status".into(),
                                                    summary_state: Some(SummaryState::Idle),
                                                    payload,
                                                    updated_at_unix_ms: 1_700_000_000_000,
                                                }],
                                            };
                                            serde_json::to_value(res)
                                                .ok()
                                                .and_then(|v| v.as_object().cloned())
                                                .unwrap_or_default()
                                        }
                                        "ui.close" => {
                                            let mut m = Map::new();
                                            m.insert("closed_count".into(), Value::from(2u64));
                                            m
                                        }
                                        "component.stop" => {
                                            let svc = params
                                                .get("service_id")
                                                .and_then(Value::as_str)
                                                .unwrap_or("unknown");
                                            let mut m = Map::new();
                                            m.insert(
                                                "service_id".into(),
                                                Value::String(svc.into()),
                                            );
                                            m.insert(
                                                "state".into(),
                                                Value::String("stopped".into()),
                                            );
                                            m.insert(
                                                "previous_state".into(),
                                                Value::String("running".into()),
                                            );
                                            m
                                        }
                                        "component.restart" => {
                                            let svc = params
                                                .get("service_id")
                                                .and_then(Value::as_str)
                                                .unwrap_or("unknown");
                                            let mut m = Map::new();
                                            m.insert(
                                                "service_id".into(),
                                                Value::String(svc.into()),
                                            );
                                            m.insert(
                                                "state".into(),
                                                Value::String("starting".into()),
                                            );
                                            m.insert("pid".into(), Value::from(4242u32));
                                            m.insert(
                                                "previous_state".into(),
                                                Value::String("running".into()),
                                            );
                                            m
                                        }
                                        "command.invoke" => {
                                            let cmd = params
                                                .get("command")
                                                .and_then(Value::as_str)
                                                .unwrap_or("");
                                            if cmd == "mux.open_ui_surface"
                                                && let Some(p) = params
                                                    .get("arguments")
                                                    .and_then(|a| a.get("path"))
                                                    .and_then(Value::as_str)
                                                && let Ok(mut g) = path_c.lock()
                                            {
                                                *g = Some(p.to_string());
                                            }
                                            let mut m = Map::new();
                                            m.insert("command".into(), Value::String(cmd.into()));
                                            m.insert(
                                                "service_id".into(),
                                                Value::String("mux".into()),
                                            );
                                            m.insert("duration_ms".into(), Value::from(1u64));
                                            m.insert("output".into(), json!({ "ok": true }));
                                            m
                                        }
                                        "update.status" => {
                                            let res = UpdateStatusResult {
                                                components: Vec::new(),
                                            };
                                            serde_json::to_value(res)
                                                .ok()
                                                .and_then(|v| v.as_object().cloned())
                                                .unwrap_or_default()
                                        }
                                        "update.prepare" => {
                                            let res = UpdatePrepareResult {
                                                ready: true,
                                                busy_reason: None,
                                                retry_after_ms: None,
                                            };
                                            serde_json::to_value(res)
                                                .ok()
                                                .and_then(|v| v.as_object().cloned())
                                                .unwrap_or_default()
                                        }
                                        _ => Map::new(),
                                    };
                                    let _ = write_frame(
                                        &mut stream,
                                        &Envelope::ResOk { id, result: reply },
                                        MAX_FRAME_BYTES,
                                    );
                                }
                                Envelope::Ping { ts_ms } => {
                                    let _ = write_frame(
                                        &mut stream,
                                        &Envelope::Pong { ts_ms },
                                        MAX_FRAME_BYTES,
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(owo_ctl::CtlError::Io { ref source, .. })
                        if source.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            stop,
            theme_set_seen,
            open_ui_path_seen,
            handle: Some(handle),
        })
    }
}

impl Drop for MockOwod {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn tier1_builtin_state_and_abilities_manifest_roundtrip_and_schemas() -> Result<(), Box<dyn Error>>
{
    // 1. Bug fix: is_builtin_command("state") == true
    assert!(is_builtin_command("state"));

    // 2. Bug fix: ProductAbilitiesRecord round-trips non-empty events, surfaces & CommandSpec metadata
    let orig = AbilitiesGetResult {
        products: vec![ProductAbilitiesRecord {
            service_id: "mux".into(),
            version: "2.0.0".into(),
            online: true,
            pid: Some(1234),
            protocol_version: Some("2.0.0".into()),
            negotiated_protocol_version: Some("2.0.0".into()),
            transport: Some(ProtocolTransport::Owod),
            protocol_compat: Some(ProtocolCompat::Current),
            capabilities: vec!["abilities.v1".into()],
            abilities: AbilityManifest {
                commands: vec![CommandSpec {
                    name: "mux.list_panes".into(),
                    description: "List panes".into(),
                    input_schema: Map::new(),
                    output_schema: Map::new(),
                    risk_tier: RiskTier::ReadOnly,
                    requires_approval: false,
                    async_job: false,
                    idempotent: true,
                    deprecated: false,
                    since_version: Some("2.0.0".into()),
                }],
                events: vec![EventSpec {
                    topic: "mux.pane.focused".into(),
                    description: "Focused pane changed".into(),
                    payload_schema: Some(serde_json::from_value(json!({ "type": "object" }))?),
                }],
                surfaces: vec![SurfaceSpec {
                    surface: "mux".into(),
                    path: Some("workspaces".into()),
                    title: "Mux Workspaces".into(),
                    description: "Manage presets".into(),
                    route_params: vec!["slug".into()],
                }],
            },
        }],
    };
    let val = abilities_result_to_value(&orig);
    let parsed = parse_abilities_result(&val).ok_or("failed to parse abilities result")?;
    assert_eq!(parsed.products.len(), 1);
    let p = &parsed.products[0];
    assert_eq!(p.abilities.events.len(), 1);
    assert_eq!(p.abilities.events[0].topic, "mux.pane.focused");
    assert!(p.abilities.events[0].payload_schema.is_some());
    assert_eq!(p.abilities.surfaces.len(), 1);
    assert_eq!(p.abilities.surfaces[0].path.as_deref(), Some("workspaces"));
    assert_eq!(p.abilities.surfaces[0].route_params, vec!["slug"]);
    assert!(p.abilities.commands[0].idempotent);
    assert_eq!(
        p.abilities.commands[0].since_version.as_deref(),
        Some("2.0.0")
    );

    // 3. Schema validation for all new/updated MCP tools
    let env = ShortEnv::new("t1")?;
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "allow"
[services.config]
mode = "allow"
[services.harness]
mode = "allow"
"#,
    )?;
    let gw = env.gateway();
    let replies = mcp_roundtrip(
        &gw,
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })],
    )?;
    let tools = replies[0]["result"]["tools"]
        .as_array()
        .ok_or("tools array missing")?;
    let mut by_name = std::collections::HashMap::new();
    for t in tools {
        let name = t["name"].as_str().ok_or("tool name missing")?;
        let schema = &t["inputSchema"];
        assert_eq!(schema["type"], "object", "schema type for {name}");
        assert_eq!(
            schema["additionalProperties"], false,
            "additionalProperties for {name}"
        );
        by_name.insert(name.to_string(), schema.clone());
    }

    for expected in [
        "owo_config_set",
        "owo_config_use_profile",
        "owo_config_show_profile",
        "owo_config_export_env",
        "owo_control_daemon_status",
        "owo_control_daemon_action",
        "owo_control_doctor",
        "owo_control_mcp_doctor",
        "owo_control_health",
        "owo_control_abilities",
        "owo_control_list_workspaces",
        "owo_control_save_workspace",
        "owo_control_launch_workspace",
        "owo_control_delete_workspace",
        "owo_control_list_approvals",
        "owo_control_state_query",
        "owo_control_list_themes",
        "owo_control_shell_nav",
        "owo_control_console_stream",
        "owo_control_update_status",
        "owo_control_update_prepare",
    ] {
        assert!(by_name.contains_key(expected), "missing tool {expected}");
    }

    assert!(by_name["owo_control_open_ui"]["properties"]["path"].is_object());
    assert!(by_name["owo_config_get"]["properties"]["file"].is_object());
    assert!(by_name["owo_config_get"]["properties"]["profile"].is_object());
    assert!(by_name["owo_config_validate"]["properties"]["file"].is_object());
    for prop in [
        "from_file",
        "url",
        "sha256",
        "sha256sums",
        "verify_codesign",
        "slsa_bundle",
    ] {
        assert!(
            by_name["owo_control_install_component"]["properties"][prop].is_object(),
            "missing install_component prop {prop}"
        );
    }
    for prop in ["channel", "all", "force", "sha256sums"] {
        assert!(by_name["owo_control_check_updates"]["properties"][prop].is_object());
        assert!(by_name["owo_control_apply_update"]["properties"][prop].is_object());
    }

    Ok(())
}

#[test]
fn tier2_and_tier3_live_owod_mcp_parity_and_workflow_sim() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("t23")?;
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "allow"
[services.config]
mode = "allow"
[services.harness]
mode = "allow"
[services.mux]
mode = "allow"
"#,
    )?;
    env.write_owo_toml(
        r#"
schema_version = 1
active_profile = "default"

[theme]
preset = "owo_brass"

[profiles.work.theme]
preset = "nord"
"#,
    )?;

    // Seed a workspace preset file (0600) so list & delete can operate on it.
    let ws_dir = env.config_dir.join("workspaces");
    ensure_secure_dir(&ws_dir)?;
    write_atomic_secure(
        &ws_dir.join("dev-layout.toml"),
        b"label = \"Dev Layout\"\npanes = []\n",
    )?;

    let owod = MockOwod::start(&env.runtime_dir)?;
    let gw = env.gateway();

    // 1. Dynamic harness tool discovery alongside built-in owo_harness_* tools
    let replies = mcp_roundtrip(
        &gw,
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })],
    )?;
    let tool_names: Vec<String> = replies[0]["result"]["tools"]
        .as_array()
        .ok_or("tools missing")?
        .iter()
        .filter_map(|t| t["name"].as_str().map(String::from))
        .collect();
    assert!(tool_names.contains(&"owo_harness_info".to_string()));
    assert!(tool_names.contains(&"owo_harness_run_audit".to_string()));

    // 2. Doctor, MCP doctor, daemon_status, health, abilities, shell_nav, console_stream, list_themes
    let (err, doc) = call_tool(&gw, "owo_control_doctor", json!({}))?;
    assert!(!err, "doctor failed: {doc}");
    let (err, mdoc) = call_tool(&gw, "owo_control_mcp_doctor", json!({}))?;
    assert!(!err, "mcp_doctor failed: {mdoc}");
    let (err, dstat) = call_tool(&gw, "owo_control_daemon_status", json!({}))?;
    assert!(!err, "daemon_status failed: {dstat}");
    assert_eq!(dstat["state"], "running");
    let (err, health) = call_tool(&gw, "owo_control_health", json!({ "probe_live": false }))?;
    assert!(!err, "health failed: {health}");
    let (err, ab) = call_tool(&gw, "owo_control_abilities", json!({ "offline": true }))?;
    assert!(!err, "abilities failed: {ab}");
    assert_eq!(
        ab["products"][0]["abilities"]["events"][0]["topic"],
        "harness.audit.done"
    );
    assert_eq!(
        ab["products"][0]["abilities"]["surfaces"][0]["path"],
        "audits"
    );
    let (err, themes) = call_tool(&gw, "owo_control_list_themes", json!({}))?;
    assert!(!err, "list_themes failed: {themes}");
    let (err, nav) = call_tool(&gw, "owo_control_shell_nav", json!({}))?;
    assert!(!err, "shell_nav failed: {nav}");
    let (err, console) = call_tool(&gw, "owo_control_console_stream", json!({}))?;
    assert!(!err, "console_stream failed: {console}");
    let (err, ustat) = call_tool(&gw, "owo_control_update_status", json!({}))?;
    assert!(!err, "update_status failed: {ustat}");
    assert_eq!(ustat["owod_running"], true);
    let (err, uprep) = call_tool(&gw, "owo_control_update_prepare", json!({ "force": false }))?;
    assert!(!err, "update_prepare failed: {uprep}");
    assert_eq!(uprep["prepare"]["ready"], true);

    // 3. State query (read-only :memory: SQLite)
    let (err, qres) = call_tool(
        &gw,
        "owo_control_state_query",
        json!({ "sql": "SELECT service, key FROM state" }),
    )?;
    assert!(!err, "state_query failed: {qres}");
    assert_eq!(qres["rows"][0]["service"], "mux");

    // 4. Config set, get (with file/profile), use_profile, show_profile, validate (with file), export_env
    let (err, cset) = call_tool(
        &gw,
        "owo_config_set",
        json!({ "file": "owo", "key": "theme.font_size_pt", "value": 15 }),
    )?;
    assert!(!err, "config_set failed: {cset}");
    let (err, cget) = call_tool(
        &gw,
        "owo_config_get",
        json!({ "file": "owo", "key": "theme.font_size_pt" }),
    )?;
    assert!(!err, "config_get failed: {cget}");
    assert_eq!(cget, json!(15));

    let (err, pget) = call_tool(
        &gw,
        "owo_config_get",
        json!({ "key": "theme.preset", "profile": "work" }),
    )?;
    assert!(!err, "config_get(profile=work) failed: {pget}");
    assert_eq!(pget, json!("nord"));

    let (err, puse) = call_tool(&gw, "owo_config_use_profile", json!({ "name": "work" }))?;
    assert!(!err, "use_profile failed: {puse}");
    let (err, pshow) = call_tool(&gw, "owo_config_show_profile", json!({}))?;
    assert!(!err, "show_profile failed: {pshow}");
    assert_eq!(pshow["active_profile"], "work");

    let (err, val_res) = call_tool(&gw, "owo_config_validate", json!({ "file": "owo" }))?;
    assert!(!err, "config_validate failed: {val_res}");
    assert_eq!(val_res["ok"], true);

    let (err, env_res) = call_tool(
        &gw,
        "owo_config_export_env",
        json!({ "format": "sh", "profile": "work" }),
    )?;
    assert!(!err, "export_env failed: {env_res}");
    assert!(
        env_res["rendered"]
            .as_str()
            .unwrap_or("")
            .contains("export OWO_")
    );

    // 5. set_theme routes through owod theme.set fan-out
    let (err, tres) = call_tool(
        &gw,
        "owo_control_set_theme",
        json!({ "preset": "owo_brass" }),
    )?;
    assert!(!err, "set_theme failed: {tres}");
    assert!(owod.theme_set_seen.load(Ordering::SeqCst));

    // 6. open_ui deep-link path reaches mux.open_ui_surface via owod
    let (err, uires) = call_tool(
        &gw,
        "owo_control_open_ui",
        json!({ "surface": "config", "path": "theme/presets" }),
    )?;
    assert!(!err, "open_ui failed: {uires}");
    assert_eq!(uires["path"], "theme/presets");
    assert_eq!(uires["ui_command"], "owo ui config/theme/presets");
    assert_eq!(uires["opened_in_mux"], true);
    let recorded_path = owod
        .open_ui_path_seen
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone();
    assert_eq!(recorded_path.as_deref(), Some("theme/presets"));

    // 7. Workspace list & delete
    let (err, ws_list) = call_tool(&gw, "owo_control_list_workspaces", json!({}))?;
    assert!(!err, "list_workspaces failed: {ws_list}");
    assert_eq!(ws_list["presets"].as_array().map(Vec::len), Some(1));
    let (err, ws_del) = call_tool(
        &gw,
        "owo_control_delete_workspace",
        json!({ "slug": "dev-layout" }),
    )?;
    assert!(!err, "delete_workspace failed: {ws_del}");
    assert!(!ws_dir.join("dev-layout.toml").exists());

    // 8. Tier 3 Sim: flip policy to prompt-user -> stage card -> list via owo_control_list_approvals
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "prompt-user"
[services.config]
mode = "prompt-user"
"#,
    )?;
    let (err, staged) = call_tool(
        &gw,
        "owo_config_set",
        json!({ "file": "owo", "key": "theme.font_size_pt", "value": 16 }),
    )?;
    assert!(!err, "prompt-user config_set failed: {staged}");
    assert_eq!(staged["status"], "prompt_user_required");
    let card_id = staged["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?
        .to_string();

    let (err, list_ap) = call_tool(
        &gw,
        "owo_control_list_approvals",
        json!({ "status": "pending" }),
    )?;
    assert!(!err, "list_approvals failed: {list_ap}");
    assert_eq!(list_ap["can_agent_self_approve"], false);
    assert!(
        list_ap["approvals"]
            .as_array()
            .ok_or("approvals array missing")?
            .iter()
            .any(|c| c["id"] == card_id)
    );

    Ok(())
}

#[test]
fn tier4_fuzz_traversal_secrets_malformed_paths_and_sql() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("t4")?;
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "allow"
[services.config]
mode = "allow"
"#,
    )?;
    let gw = env.gateway();

    // 1. Fuzz path-traversal workspace slugs
    for bad_slug in [
        "../escape",
        "foo/bar",
        "a\\b",
        "",
        ".hidden",
        "UPPER",
        "bad slug",
    ] {
        let (err, _) = call_tool(
            &gw,
            "owo_control_delete_workspace",
            json!({ "slug": bad_slug }),
        )?;
        assert!(err, "expected delete_workspace to reject '{bad_slug}'");
        let (err, _) = call_tool(
            &gw,
            "owo_control_save_workspace",
            json!({ "slug": bad_slug }),
        )?;
        assert!(err, "expected save_workspace to reject '{bad_slug}'");
        let (err, _) = call_tool(
            &gw,
            "owo_control_launch_workspace",
            json!({ "slug": bad_slug }),
        )?;
        assert!(err, "expected launch_workspace to reject '{bad_slug}'");
    }

    // 2. Fuzz invalid config keys, protected files, and RULE-036 secrets
    let (err, _) = call_tool(
        &gw,
        "owo_config_set",
        json!({ "file": "mcp-policy", "key": "services.speak.mode", "value": "allow" }),
    )?;
    assert!(err, "mcp-policy.toml must be rejected via owo_config_set");
    let (err, _) = call_tool(
        &gw,
        "owo_config_set",
        json!({ "file": "mux", "key": "mux.apps.evil.command", "value": "/bin/sh" }),
    )?;
    assert!(err, "[mux.*] must be rejected via owo_config_set");
    let synthetic_secrets = [
        format!("{}api03-1234567890abcdef1234567890", "sk-ant-"),
        format!("{}1234567890abcdefghijklmnopqrstuvwxyz1234", "ghp_"),
        format!("{}IOSFODNN7EXAMPLE", "AKIA"),
    ];
    for secret in &synthetic_secrets {
        let (err, _) = call_tool(
            &gw,
            "owo_config_set",
            json!({ "file": "owo", "key": "active_profile", "value": secret }),
        )?;
        assert!(err, "RULE-036 secret must be rejected under allow");
    }
    // Also verify RULE-036 secret rejection under prompt-user (never persisted to approval card).
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "allow"
[services.config]
mode = "prompt-user"
"#,
    )?;
    for secret in &synthetic_secrets {
        let (err, _) = call_tool(
            &gw,
            "owo_config_set",
            json!({ "file": "owo", "key": "active_profile", "value": secret }),
        )?;
        assert!(err, "RULE-036 secret must be rejected under prompt-user");
    }

    // 3. Fuzz malformed open_ui path values
    for bad_path in [
        "../etc/passwd",
        "/leading/slash",
        "trailing/",
        "//double",
        "a%2fb",
        "javascript:alert(1)",
        "foo\nbar",
        "a/../b",
        "",
    ] {
        let (err, _) = call_tool(
            &gw,
            "owo_control_open_ui",
            json!({ "surface": "config", "path": bad_path, "dry_run": true }),
        )?;
        assert!(err, "expected open_ui to reject path '{bad_path}'");
    }

    // 4. Fuzz malicious / non-SELECT SQL in owo_control_state_query
    for bad_sql in [
        "DROP TABLE state_entries",
        "DELETE FROM state_entries",
        "INSERT INTO state_entries VALUES ('a','b','idle','', '{}', 1, 0)",
        "ATTACH DATABASE 'evil.db' AS evil",
        "PRAGMA table_info(state_entries)",
        "SELECT 1; DROP TABLE state_entries",
        "SELECT load_extension('/tmp/evil.so')",
    ] {
        let (err, _) = call_tool(&gw, "owo_control_state_query", json!({ "sql": bad_sql }))?;
        assert!(err, "expected state_query to reject SQL: {bad_sql}");
    }

    Ok(())
}

#[test]
fn fleet_lifecycle_mcp_tools_list_policy_and_route_through_owod() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("life")?;
    let _mock = MockOwod::start(&env.runtime_dir)?;
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "allow"
[services.print]
mode = "allow"
"#,
    )?;
    let gw = env.gateway();

    // 1. tools/list exposes all 3 fleet lifecycle tools under allow.
    let list_replies = mcp_roundtrip(
        &gw,
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })],
    )?;
    let tool_names: Vec<String> = list_replies[0]["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str).map(String::from))
        .collect();
    for expected in [
        "owo_control_close_windows",
        "owo_control_stop_service",
        "owo_control_restart_service",
    ] {
        assert!(
            tool_names.iter().any(|n| n == expected),
            "tools/list missing {expected}"
        );
    }

    // 2. owo_control_close_windows rejects empty/conflicting params and routes valid call to ui.close.
    let (err_empty, _) = call_tool(&gw, "owo_control_close_windows", json!({}))?;
    assert!(err_empty, "empty close_windows must fail closed");
    let (err_conflict, _) = call_tool(
        &gw,
        "owo_control_close_windows",
        json!({ "surface": "config", "all": true }),
    )?;
    assert!(err_conflict, "conflicting close_windows must fail closed");

    let (err_close, close_val) =
        call_tool(&gw, "owo_control_close_windows", json!({ "all": true }))?;
    assert!(!err_close, "close_windows failed: {close_val}");
    assert_eq!(close_val["owod_running"], Value::Bool(true));
    assert_eq!(close_val["closed_count"], Value::from(2));

    // 3. owo_control_stop_service & owo_control_restart_service route through owod.sock.
    let (err_stop, stop_val) = call_tool(
        &gw,
        "owo_control_stop_service",
        json!({ "service_id": "print", "timeout_ms": 2000 }),
    )?;
    assert!(!err_stop, "stop_service failed: {stop_val}");
    assert_eq!(stop_val["owod_running"], Value::Bool(true));
    assert_eq!(stop_val["service_id"], Value::String("print".into()));
    assert_eq!(stop_val["state"], Value::String("stopped".into()));

    let (err_restart, restart_val) = call_tool(
        &gw,
        "owo_control_restart_service",
        json!({ "service_id": "print" }),
    )?;
    assert!(!err_restart, "restart_service failed: {restart_val}");
    assert_eq!(restart_val["owod_running"], Value::Bool(true));
    assert_eq!(restart_val["state"], Value::String("starting".into()));

    // 4. Target service read-only/off policy denies stop/restart even when control=allow.
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "allow"
[services.print]
mode = "read-only"
"#,
    )?;
    let (err_denied, _) = call_tool(
        &gw,
        "owo_control_stop_service",
        json!({ "service_id": "print" }),
    )?;
    assert!(
        err_denied,
        "stop_service must honor target service read-only policy"
    );

    // 5. control=prompt-user stages a Concept C Micro-Approval Card instead of executing.
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "prompt-user"
[services.print]
mode = "allow"
"#,
    )?;
    let (err_stage, stage_val) = call_tool(
        &gw,
        "owo_control_restart_service",
        json!({ "service_id": "print" }),
    )?;
    assert!(!err_stage, "prompt-user staging failed: {stage_val}");
    assert_eq!(
        stage_val["status"],
        Value::String("prompt_user_required".into())
    );

    // 6. control=read-only omits all 3 write tools from tools/list.
    env.write_policy(
        r#"
schema_version = 1
[services.control]
mode = "read-only"
"#,
    )?;
    let ro_list = mcp_roundtrip(
        &gw,
        &[json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} })],
    )?;
    let ro_names: Vec<String> = ro_list[0]["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str).map(String::from))
        .collect();
    for hidden in [
        "owo_control_close_windows",
        "owo_control_stop_service",
        "owo_control_restart_service",
    ] {
        assert!(
            !ro_names.iter().any(|n| n == hidden),
            "{hidden} must be hidden under read-only"
        );
    }

    Ok(())
}
