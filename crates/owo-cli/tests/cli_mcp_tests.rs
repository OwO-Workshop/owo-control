use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::config_cmd::run_config_command;
use owo_cli::ctl_client::fallback_invoke;
use owo_cli::discovery::{collect_service_sockets, is_hard_denied, is_hard_denied_with_safety};
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::mcp_doctor::{render_doctor_text, run_doctor};
use owo_cli::mcp_print::{ALL_AGENTS, render_mcp_print};
use owo_cli::status::{build_status_report, render_status_text};
use owo_config::{ConfigFile, PolicyTier, ensure_secure_dir, write_atomic_secure};
use owo_ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent, UnixIpcListener, serve_rpc_connection,
};
use serde_json::{Value, json};

struct ShortEnv {
    root: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    apps_dir: PathBuf,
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
        // Short directory name to keep nested Unix socket paths well below macOS 103-byte sun_path cap.
        let root = base.join(format!("c{tag}{}{id}", std::process::id() % 10000));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        ensure_secure_dir(&root)?;
        let config_dir = root.join("cfg");
        let runtime_dir = root.join("run");
        let apps_dir = root.join("apps");
        ensure_secure_dir(&config_dir)?;
        ensure_secure_dir(&runtime_dir)?;
        ensure_secure_dir(&apps_dir)?;
        Ok(Self {
            root,
            config_dir,
            runtime_dir,
            apps_dir,
        })
    }
}

impl Drop for ShortEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct MockHwService;

impl ServiceHandler for MockHwService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "hardware".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "hardware".into(),
            version: "0.1.0".into(),
            uptime_secs: 10,
            details: json!({ "connected": true }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "hardware".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                ServiceToolDef {
                    name: "set_avatar".into(),
                    description: "Set OwO Terminal avatar mood".into(),
                    input_schema: json!({
                        "type": "object",
                        "properties": { "mood": { "type": "string" } },
                        "required": ["mood"]
                    }),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "system_factory_wipe".into(),
                    description: "Must be hard-denied by MCP gateway".into(),
                    input_schema: json!({ "type": "object" }),
                    read_only: false,
                    destructive: true,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "espflash".into(),
                    description: "Must be hard-denied by MCP gateway".into(),
                    input_schema: json!({ "type": "object" }),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                },
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        let mood = params
            .arguments
            .get("mood")
            .and_then(Value::as_str)
            .unwrap_or("idle");
        Ok(ToolCallResult {
            content: vec![ToolContent::text(format!("avatar_set:{mood}"))],
            is_error: false,
        })
    }
}

struct MockSpeakService;

impl ServiceHandler for MockSpeakService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "speak".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "speak".into(),
            version: "0.1.0".into(),
            uptime_secs: 5,
            details: json!({}),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "speak".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "recent_transcript".into(),
                description: "Read recent transcript".into(),
                input_schema: json!({ "type": "object" }),
                read_only: true,
                destructive: false,
                safety_kill_switch: false,
            }],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        _params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        Ok(ToolCallResult {
            content: vec![ToolContent::text("transcript")],
            is_error: false,
        })
    }
}

fn run_mcp_session(gw: &McpGateway, requests: &[Value]) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut input = Vec::new();
    for req in requests {
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        input.extend_from_slice(&line);
    }
    let mut output = Vec::new();
    // Use an in-memory cursor + sink wrapped in a shared buffer via pipe or custom writer.
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut g = self
                .0
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?;
            g.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    gw.serve(
        BufReader::new(Cursor::new(input)),
        SharedBuf(std::sync::Arc::clone(&shared)),
    )
    .map_err(|e| format!("gateway error: {e}"))?;

    let guard = shared.lock().map_err(|_| "buffer lock poisoned")?;
    output.extend_from_slice(&guard);

    let mut responses = Vec::new();
    for line in BufReader::new(Cursor::new(output)).lines() {
        let l = line?;
        if !l.trim().is_empty() {
            let parsed: Value = serde_json::from_str(&l)?;
            // Ignore async kqueue notifications so request/response indexing stays deterministic.
            if parsed.get("id").is_none()
                && parsed.get("method").and_then(Value::as_str)
                    == Some("notifications/tools/list_changed")
            {
                continue;
            }
            responses.push(parsed);
        }
    }
    Ok(responses)
}

#[test]
fn mcp_initialize_policy_filtering_hard_denials_and_mock_unix_routing() -> Result<(), Box<dyn Error>>
{
    let env = ShortEnv::new("mcp")?;
    let audit_log = env.runtime_dir.join("audit.jsonl");

    // Start mock `hardware` and `speak` AF_UNIX servers (each handles a few connections).
    let hw_dir = env.runtime_dir.join("hardware");
    let speak_dir = env.runtime_dir.join("speak");
    ensure_secure_dir(&hw_dir)?;
    ensure_secure_dir(&speak_dir)?;
    let hw_sock = hw_dir.join("broker.sock");
    let speak_sock = speak_dir.join("control.sock");

    let hw_listener = UnixIpcListener::bind(&hw_sock)?;
    let speak_listener = UnixIpcListener::bind(&speak_sock)?;

    // Register hardware explicitly via 0600 services/hardware.json too.
    let services_dir = env.config_dir.join("services");
    ensure_secure_dir(&services_dir)?;
    let desc_json = serde_json::to_vec(&json!({
        "service": "hardware",
        "socket_path": hw_sock.to_string_lossy(),
        "description": "Mock hardware broker"
    }))?;
    write_atomic_secure(&services_dir.join("hardware.json"), &desc_json)?;

    let hw_handle = thread::spawn(move || {
        // Expect 4 connections (tools/list describe, tools/call #3 describe + exec, tools/call #4 describe).
        // tools/call #4 (system_factory_wipe) stages a Micro-Approval Card and NEVER calls the socket!
        for _ in 0..4 {
            if let Ok((stream, peer)) = hw_listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &MockHwService);
            }
        }
    });
    let _speak_listener_keep = speak_listener;

    // Write valid 0600 mcp-policy.toml: config=read-only, hardware=allow, speak omitted (MUST default off!).
    let policy_toml = format!(
        r#"
schema_version = 1
default_action = "deny"

[services.config]
mode = "read-only"

[services.hardware]
mode = "allow"

[services.hardware.actions]
system_factory_wipe = "prompt-user"

[audit]
enabled = true
log_path = "{}"
redact_arguments = true
"#,
        audit_log.display()
    );
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    write_atomic_secure(&policy_path, policy_toml.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let responses = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_hardware_set_avatar", "arguments": {"mood": "working"}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_hardware_system_factory_wipe", "arguments": {}}}),
        ],
    )?;

    // 4 replies (notifications/initialized produces no reply).
    assert_eq!(responses.len(), 4);

    // 1. initialize check: listChanged: true
    assert_eq!(
        responses[0]["result"]["capabilities"]["tools"]["listChanged"],
        json!(true)
    );
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        json!("owo-mcp")
    );

    // 2. tools/list check
    let tools = responses[1]["result"]["tools"]
        .as_array()
        .ok_or("tools/list did not return array")?;
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"owo_config_get"));
    assert!(names.contains(&"owo_config_validate"));
    assert!(names.contains(&"owo_hardware_set_avatar"));
    // Zero write tools in owo_config_*
    assert!(!names.iter().any(|n| n.starts_with("owo_config_")
        && (n.contains("set") || n.contains("write") || n.contains("delete"))));
    // Speak defaults strictly off (zero owo_speak_* tools even though socket exists!)
    assert!(!names.iter().any(|n| n.starts_with("owo_speak_")));
    // Pillar 5 parity: destructive hardware tools are exposed as prompt-user (never silently executed!).
    assert!(names.contains(&"owo_hardware_system_factory_wipe"));
    assert!(names.contains(&"owo_hardware_espflash"));

    // 3. tools/call routed over verified 0600 AF_UNIX socket
    assert_eq!(responses[2]["result"]["isError"], json!(false));
    assert_eq!(
        responses[2]["result"]["content"][0]["text"],
        json!("avatar_set:working")
    );

    // 4. Privileged hardware call stages a high-risk Concept C Micro-Approval Card instead of executing!
    assert_eq!(responses[3]["result"]["isError"], json!(false));
    let staged_text = responses[3]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing staged approval text")?;
    let staged_json: Value = serde_json::from_str(staged_text)?;
    assert_eq!(staged_json["status"], json!("prompt_user_required"));
    assert_eq!(staged_json["card"]["high_risk"], json!(true));
    assert_eq!(staged_json["card"]["danger"], json!(true));
    assert_eq!(staged_json["card"]["action"]["kind"], json!("service_call"));
    assert_eq!(staged_json["card"]["action"]["service"], json!("hardware"));
    assert_eq!(
        staged_json["card"]["action"]["tool"],
        json!("system_factory_wipe")
    );

    // Verify redacted audit log written with 0600 permissions & no raw argument values leaked.
    let audit_body = fs::read_to_string(&audit_log)?;
    assert!(audit_body.contains("owo_hardware_set_avatar"));
    assert!(!audit_body.contains("working")); // redact_arguments = true!
    let audit_mode = fs::symlink_metadata(&audit_log)?.permissions().mode() & 0o777;
    assert_eq!(audit_mode, 0o600);

    let _ = hw_handle.join();
    Ok(())
}

#[test]
fn mcp_tampered_0644_policy_fails_closed_and_service_filter_intersects()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("tam")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.config]
mode = "read-only"

[services.harness]
mode = "read-only"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, policy_toml.as_bytes())?;

    // --service config narrows tool set strictly to config (harness excluded, speak still off).
    let gw_narrow = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: vec!["config".into(), "speak".into()],
        profile: None,
        watch_kqueue: true,
    });
    let res1 = run_mcp_session(
        &gw_narrow,
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})],
    )?;
    let names1: Vec<&str> = res1[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names1.contains(&"owo_config_get"));
    assert!(!names1.iter().any(|n| n.starts_with("owo_harness_")));
    assert!(!names1.iter().any(|n| n.starts_with("owo_speak_")));

    // Tamper mcp-policy.toml mode to 0644 -> MUST immediately fail closed to empty tool list!
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644))?;
    let res2 = run_mcp_session(
        &gw_narrow,
        &[
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_config_get", "arguments": {"key": "theme.preset"}}}),
        ],
    )?;
    let names2 = res2[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?;
    assert!(
        names2.is_empty(),
        "tampered 0644 policy must fail closed to off"
    );
    assert!(res2[1]["error"].is_object());

    Ok(())
}

#[test]
fn mcp_print_covers_all_six_harnesses_readonly() -> Result<(), Box<dyn Error>> {
    for agent in ALL_AGENTS {
        let out = render_mcp_print(agent, &["config".into()], Some("coding"))
            .map_err(|e| format!("print failed for {agent}: {e}"))?;
        assert!(out.contains("owo"));
        assert!(out.contains("coding"));
    }

    let all_out =
        render_mcp_print("all", &[], None).map_err(|e| format!("print all failed: {e}"))?;
    for expected in [
        "Claude Code",
        "Codex CLI",
        "Antigravity",
        "OpenCode",
        "Goose",
        "Cursor",
    ] {
        assert!(
            all_out.contains(expected),
            "missing harness snippet for {expected}"
        );
    }
    Ok(())
}

#[test]
fn status_doctor_and_config_cli_commands_work_end_to_end() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("cli")?;

    // Config set/get/validate/export-env
    run_config_command(
        &env.config_dir,
        &["set".into(), "theme.preset".into(), "midnight".into()],
    )?;
    let got = run_config_command(&env.config_dir, &["get".into(), "theme.preset".into()])?;
    assert_eq!(got.trim(), "midnight");

    let val_out = run_config_command(&env.config_dir, &["validate".into()])?;
    assert!(val_out.contains("OK:"));

    let env_out = run_config_command(
        &env.config_dir,
        &["export-env".into(), "--format".into(), "sh".into()],
    )?;
    assert!(env_out.contains("export OWO_THEME_PRESET='midnight'"));

    // Create a mock OwO Mux.app bundle with Info.plist OwOComponent dict.
    let contents = env.apps_dir.join("OwO Mux.app").join("Contents");
    fs::create_dir_all(&contents)?;
    let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>dev.constdecimalserrno.owo-mux</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>OwOComponent</key>
  <dict>
    <key>product_id</key>
    <string>mux</string>
    <key>schema_version</key>
    <integer>1</integer>
  </dict>
</dict>
</plist>
"#;
    fs::write(contents.join("Info.plist"), plist)?;

    // Start a live mock speak socket for status probe check.
    let speak_dir = env.runtime_dir.join("speak");
    ensure_secure_dir(&speak_dir)?;
    let speak_sock = speak_dir.join("control.sock");
    let listener = UnixIpcListener::bind(&speak_sock)?;
    let srv = thread::spawn(move || {
        if let Ok((stream, peer)) = listener.accept_verified() {
            let _ = serve_rpc_connection(stream, &peer, &MockSpeakService);
        }
    });

    let status = build_status_report(
        &env.config_dir,
        &env.runtime_dir,
        std::slice::from_ref(&env.apps_dir),
    )
    .map_err(|e| format!("status failed: {e}"))?;
    let status_txt = render_status_text(&status);
    assert!(status_txt.contains("OwO Mux.app"));
    assert!(status_txt.contains("product=mux"));
    assert!(
        status
            .discovery
            .sockets
            .iter()
            .any(|s| s.service == "speak" && s.reachable)
    );

    let _ = srv.join();

    // Doctor reports default-open healthy cleanly when mcp-policy.toml is absent.
    let doctor = run_doctor(&env.config_dir, &env.runtime_dir);
    assert!(doctor.healthy);
    assert!(doctor.policy_valid);
    let doctor_txt = render_doctor_text(&doctor);
    assert!(doctor_txt.contains("default-open"));
    assert!(doctor_txt.contains("ADR-0004"));

    // Corrupt mcp-policy.toml -> doctor fails closed.
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"bogus\"\n",
    )?;
    let doctor_bad = run_doctor(&env.config_dir, &env.runtime_dir);
    assert!(!doctor_bad.policy_valid);
    assert!(render_doctor_text(&doctor_bad).contains("fail-closed"));

    // Add valid 0600 mcp-policy.toml -> doctor turns healthy.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"deny\"\n[services.config]\nmode = \"read-only\"\n",
    )?;
    let doctor_ok = run_doctor(&env.config_dir, &env.runtime_dir);
    assert!(doctor_ok.healthy);
    assert!(doctor_ok.policy_valid);

    Ok(())
}

#[test]
fn mcp_kqueue_emits_tools_list_changed_notification() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("kq")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"deny\"\n[audit]\nenabled = false\n",
    )?;

    // Use a real OS pipe so the gateway blocks on stdin while we mutate mcp-policy.toml.
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe()`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err("pipe() failed".into());
    }
    use std::os::fd::FromRawFd;
    // SAFETY: both descriptors are freshly created by `pipe()`.
    let read_file = unsafe { fs::File::from_raw_fd(fds[0]) };
    let mut write_file = unsafe { fs::File::from_raw_fd(fds[1]) };

    let out_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut g = self
                .0
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?;
            g.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });
    let capture = std::sync::Arc::clone(&out_buf);
    let gw_thread =
        thread::spawn(move || gw.serve(BufReader::new(read_file), CaptureWriter(capture)));

    // Give kqueue watcher a moment to register, then update mcp-policy.toml atomically.
    thread::sleep(Duration::from_millis(50));
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"deny\"\n[services.config]\nmode = \"read-only\"\n[audit]\nenabled = false\n",
    )?;

    // Wait up to 2s for notification to appear.
    let mut saw_note = false;
    for _ in 0..200 {
        let txt = {
            let g = out_buf.lock().map_err(|_| "lock poisoned")?;
            String::from_utf8_lossy(&g).into_owned()
        };
        if txt.contains("notifications/tools/list_changed") {
            saw_note = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    // Close write end to cleanly terminate gateway loop.
    let _ = write_file.flush();
    drop(write_file);
    let _ = gw_thread.join();

    assert!(
        saw_note,
        "expected kqueue-driven notifications/tools/list_changed"
    );
    Ok(())
}

#[test]
fn mcp_pillar5_control_tools_and_prompt_user_approval_cards() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("p5")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);

    // 1. control = prompt-user exposes safe tools + staging tools (never silently mutates!).
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, policy_toml.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let responses = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_list_services", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_get_status", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_control_get_config", "arguments": {"key": "theme.preset"}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "owo_control_open_ui", "arguments": {"surface": "approve", "dry_run": true}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "owo_control_install_component", "arguments": {"component": "owo-speak"}}}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "owo_control_update_mcp_policy", "arguments": {"service": "hardware", "mode": "allow"}}}),
        ],
    )?;

    let tools = responses[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?;
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "owo_control_list_services",
        "owo_control_get_status",
        "owo_control_get_config",
        "owo_control_set_theme",
        "owo_control_open_ui",
        "owo_control_install_component",
        "owo_control_update_mcp_policy",
        "owo_control_confirm_approval",
    ] {
        assert!(names.contains(&expected), "missing MCP tool {expected}");
    }

    let open_ui_tool = tools
        .iter()
        .find(|t| t["name"] == json!("owo_control_open_ui"))
        .ok_or("missing owo_control_open_ui descriptor")?;
    let open_ui_enum: Vec<&str> = open_ui_tool["inputSchema"]["properties"]["surface"]["enum"]
        .as_array()
        .ok_or("missing surface enum")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for s in [
        "config", "mux", "speak", "hardware", "macros", "maker", "harness", "install", "approve",
        "print",
    ] {
        assert!(
            open_ui_enum.contains(&s),
            "owo_control_open_ui enum missing surface {s}"
        );
    }
    let open_ui_desc = open_ui_tool["description"]
        .as_str()
        .ok_or("missing owo_control_open_ui description")?;
    assert!(open_ui_desc.contains("macros"));
    assert!(open_ui_desc.contains("maker"));
    assert!(open_ui_desc.contains("print"));

    assert_eq!(responses[1]["result"]["isError"], json!(false));
    assert_eq!(responses[2]["result"]["isError"], json!(false));
    assert_eq!(responses[3]["result"]["isError"], json!(false));
    assert_eq!(responses[4]["result"]["isError"], json!(false));

    // Privileged install_component stages a Micro-Approval Card (never auto-installs).
    let install_txt = responses[5]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing install_component text")?;
    let install_json: Value = serde_json::from_str(install_txt)?;
    assert_eq!(install_json["status"], json!("prompt_user_required"));
    let install_id = install_json["approval_id"]
        .as_str()
        .ok_or("missing install approval_id")?
        .to_string();

    // Privileged update_mcp_policy stages a Micro-Approval Card (mcp-policy.toml NOT mutated!).
    let pol_txt = responses[6]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing update_mcp_policy text")?;
    let pol_json: Value = serde_json::from_str(pol_txt)?;
    assert_eq!(pol_json["status"], json!("prompt_user_required"));
    let pol_id = pol_json["approval_id"]
        .as_str()
        .ok_or("missing policy approval_id")?
        .to_string();
    let policy_after_stage = fs::read_to_string(&policy_path)?;
    assert!(!policy_after_stage.contains("[services.hardware]"));

    // owo_control_confirm_approval is strictly read-only from MCP (never self-approves!).
    let check_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "owo_control_confirm_approval", "arguments": {"id": pol_id}}}),
        ],
    )?;
    let check_txt = check_res[0]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing confirm_approval text")?;
    let check_json: Value = serde_json::from_str(check_txt)?;
    assert_eq!(check_json["status"], json!("pending"));
    assert_eq!(check_json["can_agent_self_approve"], json!(false));

    // Confirming via human UI ApprovalStore applies the staged policy update!
    let store = owo_cli::ui_approvals::ApprovalStore::new(env.runtime_dir.join("approvals"));
    let approved = store.resolve(
        &pol_id,
        owo_cli::ui_approvals::ApprovalDecision::Approve,
        &env.config_dir,
    )?;
    assert_eq!(
        approved.status,
        owo_cli::ui_approvals::ApprovalStatus::Approved
    );
    let policy_after_human = fs::read_to_string(&policy_path)?;
    assert!(policy_after_human.contains("hardware"));
    assert!(install_id.starts_with("apr_"));

    // 2. control = allow lets set_theme apply directly.
    let allow_policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "allow"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, allow_policy.as_bytes())?;
    let theme_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "owo_control_set_theme", "arguments": {"preset": "gruvbox"}}}),
        ],
    )?;
    assert_eq!(theme_res[0]["result"]["isError"], json!(false));
    let got_theme = run_config_command(&env.config_dir, &["get".into(), "theme.preset".into()])?;
    assert_eq!(got_theme.trim(), "gruvbox");

    Ok(())
}

struct MockPrintService;

impl ServiceHandler for MockPrintService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "print".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "print".into(),
            version: "0.1.0".into(),
            uptime_secs: 5,
            details: json!({ "printer": "mock" }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "print".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                ServiceToolDef {
                    name: "get_status".into(),
                    description: "Read printer telemetry".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "start_print".into(),
                    description: "Stage physical print Micro-Approval Card".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "wipe_calibration".into(),
                    description: "Destructive action must stay hard-denied".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: true,
                    safety_kill_switch: false,
                },
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        Ok(ToolCallResult {
            content: vec![ToolContent::text(format!("print:{}", params.name))],
            is_error: false,
        })
    }
}

#[test]
fn print_service_policy_discovery_and_mcp_routing() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("prt")?;

    // 1. Canonical socket entry exists at <runtime_dir>/print/control.sock.
    let canonical_sockets = collect_service_sockets(&env.config_dir, &env.runtime_dir, &[]);
    let (canonical_path, canonical_source) = canonical_sockets
        .get("print")
        .ok_or("missing canonical print socket entry")?;
    assert_eq!(
        canonical_path,
        &env.runtime_dir.join("print").join("control.sock")
    );
    assert_eq!(canonical_source, "canonical");

    // 2. Bind a live mock owo-printd socket at the canonical path.
    let print_dir = env.runtime_dir.join("print");
    ensure_secure_dir(&print_dir)?;
    let print_sock = print_dir.join("control.sock");
    let print_listener = UnixIpcListener::bind(&print_sock)?;
    let print_handle = thread::spawn(move || -> Result<(), String> {
        // Expect 7 connections:
        // 1) ro tools/list, 2) list_services resolve, 3) update_mcp_policy resolve,
        // 4) pu tools/list, 5) pu tools/call resolve (staged, not executed),
        // 6) run_doctor probe, 7) build_status_report probe.
        for _ in 0..7 {
            let (stream, peer) = print_listener
                .accept_verified()
                .map_err(|e| format!("mock print accept failed: {e}"))?;
            serve_rpc_connection(stream, &peer, &MockPrintService)
                .map_err(|e| format!("mock print serve failed: {e}"))?;
        }
        Ok(())
    });

    // 3. Policy with control=prompt-user and print=read-only: only read-only print tools exposed.
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let ro_policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"

[services.print]
mode = "read-only"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, ro_policy.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let ro_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_list_services", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_update_mcp_policy", "arguments": {"service": "print", "mode": "prompt-user"}}}),
        ],
    )?;
    let ro_names: Vec<&str> = ro_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(ro_names.contains(&"owo_print_get_status"));
    assert!(!ro_names.contains(&"owo_print_start_print"));
    assert!(!ro_names.contains(&"owo_print_wipe_calibration"));

    // owo_control_list_services includes print with tier read-only.
    let list_txt = ro_res[1]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing list_services text")?;
    let list_json: Value = serde_json::from_str(list_txt)?;
    let print_entry = list_json["services"]
        .as_array()
        .ok_or("expected services array")?
        .iter()
        .find(|s| s["service"] == json!("print"))
        .ok_or("list_services missing print entry")?;
    assert_eq!(print_entry["tier"], json!("read-only"));

    // owo_control_update_mcp_policy stages a Micro-Approval Card for service=print.
    let stage_txt = ro_res[2]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing update_mcp_policy text")?;
    let stage_json: Value = serde_json::from_str(stage_txt)?;
    assert_eq!(stage_json["status"], json!("prompt_user_required"));
    let approval_id = stage_json["approval_id"]
        .as_str()
        .ok_or("missing print approval_id")?;

    // Human approves -> mcp-policy.toml updated to services.print.mode = "prompt-user".
    let approvals = owo_cli::ui_approvals::ApprovalStore::new(env.runtime_dir.join("approvals"));
    let resolved = approvals.resolve(
        approval_id,
        owo_cli::ui_approvals::ApprovalDecision::Approve,
        &env.config_dir,
    )?;
    assert_eq!(
        resolved.status,
        owo_cli::ui_approvals::ApprovalStatus::Approved
    );

    // 4. Under prompt-user, physical non-destructive print tools are exposed while destructive stays denied.
    let pu_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "owo_print_start_print", "arguments": {}}}),
        ],
    )?;
    let pu_names: Vec<&str> = pu_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(pu_names.contains(&"owo_print_get_status"));
    assert!(pu_names.contains(&"owo_print_start_print"));
    assert!(pu_names.contains(&"owo_print_wipe_calibration"));
    assert_eq!(pu_res[1]["result"]["isError"], json!(false));
    let pu_stage: Value = serde_json::from_str(
        pu_res[1]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing print staged text")?,
    )?;
    assert_eq!(pu_stage["status"], json!("prompt_user_required"));

    // 5. Doctor and status reports also include print tier.
    let doctor = run_doctor(&env.config_dir, &env.runtime_dir);
    assert!(
        doctor
            .service_tiers
            .iter()
            .any(|(svc, tier)| svc == "print" && tier == "prompt-user")
    );
    let status = build_status_report(&env.config_dir, &env.runtime_dir, &[])?;
    assert!(
        status
            .mcp_tiers
            .iter()
            .any(|(svc, tier)| svc == "print" && tier == "prompt-user")
    );

    print_handle
        .join()
        .map_err(|_| "mock print server thread panicked")??;
    Ok(())
}

#[test]
fn mcp_helper_hotkeys_and_actions_enforce_approval_even_under_allow() -> Result<(), Box<dyn Error>>
{
    let env = ShortEnv::new("mhlp")?;
    let policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "allow"

[services.config]
mode = "read-only"

[audit]
enabled = false
"#;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&env.config_dir),
        policy.as_bytes(),
    )?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    // Legacy hotkeys.json and actions.json remain readable with deprecation diagnostics,
    // while owo_control_set_helper_hotkeys and owo_control_set_helper_actions are retired.
    write_atomic_secure(
        &env.config_dir.join("hotkeys.json"),
        br#"{"hop": "F15", "macros": ["F16", "F19", "F20"]}"#,
    )?;
    write_atomic_secure(
        &env.config_dir.join("actions.json"),
        br#"[{"type": "yes"}, {"action": "mux.focus_next_attention"}]"#,
    )?;

    let res = run_mcp_session(
        &gw,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "owo_control_set_helper_hotkeys",
                    "arguments": { "hop": "F15", "macros": ["F16", "F19", "F20"] }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "owo_control_set_helper_actions",
                    "arguments": {
                        "actions": [{ "type": "yes" }]
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "owo_control_get_config",
                    "arguments": {}
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "owo_config_validate",
                    "arguments": {}
                }
            }),
        ],
    )?;

    // 1. Retired helper mutation tools are no longer advertised.
    let listed = res[0]["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?;
    assert!(
        !listed
            .iter()
            .any(|t| t["name"] == "owo_control_set_helper_hotkeys")
    );
    assert!(
        !listed
            .iter()
            .any(|t| t["name"] == "owo_control_set_helper_actions")
    );

    // 2. Direct calls to retired helper mutation tools fail closed.
    assert!(res[1]["error"].is_object() || res[1]["result"]["isError"] == json!(true));
    assert!(res[2]["error"].is_object() || res[2]["result"]["isError"] == json!(true));

    // 3. owo_control_get_config still returns read-only legacy helper_hotkeys and helper_actions.
    let cfg_txt = res[3]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing get_config text")?;
    let cfg_json: Value = serde_json::from_str(cfg_txt)?;
    assert_eq!(cfg_json["helper_hotkeys"]["hop"], json!("F15"));
    assert_eq!(cfg_json["helper_actions"][0]["type"], json!("yes"));

    // 4. owo_config_validate still validates existing read-only hotkeys.json and actions.json.
    let val_txt = res[4]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing validate text")?;
    let val_json: Value = serde_json::from_str(val_txt)?;
    assert_eq!(val_json["ok"], json!(true));
    let validated = val_json["validated"]
        .as_array()
        .ok_or("missing validated array")?;
    assert!(validated.iter().any(|v| v == "hotkeys.json"));
    assert!(validated.iter().any(|v| v == "actions.json"));

    Ok(())
}

#[test]
fn mcp_mux_apps_read_only_list_and_micro_approval_gated_mutations() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("mxa")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let mux_path = ConfigFile::Component("mux".into()).path_in(&env.config_dir);

    // Pre-seed one valid preset in mux.toml.
    let initial_mux = r#"
schema_version = 1

[mux.apps.viewer]
title = "Log Viewer"
command = "/usr/local/bin/log-viewer"
args = ["--tail"]
dock = false
"#;
    write_atomic_secure(&mux_path, initial_mux.as_bytes())?;

    // 1. Under control = read-only: list_mux_apps succeeds; set/remove are NOT exposed.
    let ro_policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "read-only"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, ro_policy.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let ro_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_list_mux_apps", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_set_mux_app", "arguments": {"id": "a", "title": "A", "command": "/usr/local/bin/a"}}}),
        ],
    )?;

    let ro_tools = ro_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?;
    let ro_names: Vec<&str> = ro_tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(ro_names.contains(&"owo_control_list_mux_apps"));
    assert!(!ro_names.contains(&"owo_control_set_mux_app"));
    assert!(!ro_names.contains(&"owo_control_remove_mux_app"));

    assert_eq!(ro_res[1]["result"]["isError"], json!(false));
    let list_json: Value = serde_json::from_str(
        ro_res[1]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing list_mux_apps text")?,
    )?;
    assert_eq!(list_json["apps"]["viewer"]["title"], json!("Log Viewer"));
    assert_eq!(ro_res[2]["error"]["code"], json!(-32003));

    // 2. Under control = prompt-user: set_mux_app and remove_mux_app stage Micro-Approval Cards!
    let allow_policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, allow_policy.as_bytes())?;

    let stage_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "editor",
                    "title": "Code Editor",
                    "command": "/Applications/Example Editor.app",
                    "args": ["--new-window"],
                    "bundle_id": "com.example.editor",
                    "folder": "Tools",
                    "dock": true
                }
            }}),
            json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "shell-bad",
                    "title": "Bad Shell",
                    "command": "/bin/zsh",
                    "args": ["-c", "id"]
                }
            }}),
            json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {
                "name": "owo_control_remove_mux_app",
                "arguments": { "id": "viewer" }
            }}),
        ],
    )?;

    // Valid set_mux_app stages a danger=true Micro-Approval Card and does NOT mutate mux.toml yet.
    assert_eq!(stage_res[0]["result"]["isError"], json!(false));
    let set_stage: Value = serde_json::from_str(
        stage_res[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing set_mux_app text")?,
    )?;
    assert_eq!(set_stage["status"], json!("prompt_user_required"));
    assert_eq!(set_stage["card"]["danger"], json!(true));
    let set_id = set_stage["approval_id"]
        .as_str()
        .ok_or("missing set approval_id")?
        .to_string();
    assert!(set_id.starts_with("apr_"));
    assert!(!fs::read_to_string(&mux_path)?.contains("[mux.apps.editor]"));

    // Shell -c attempt is rejected at stage() with isError = true.
    assert_eq!(stage_res[1]["result"]["isError"], json!(true));

    // remove_mux_app stages a danger=true card and leaves viewer intact until approved.
    assert_eq!(stage_res[2]["result"]["isError"], json!(false));
    let rm_stage: Value = serde_json::from_str(
        stage_res[2]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing remove_mux_app text")?,
    )?;
    assert_eq!(rm_stage["status"], json!("prompt_user_required"));
    assert_eq!(rm_stage["card"]["danger"], json!(true));
    let rm_id = rm_stage["approval_id"]
        .as_str()
        .ok_or("missing remove approval_id")?
        .to_string();
    assert!(fs::read_to_string(&mux_path)?.contains("[mux.apps.viewer]"));

    // Agents cannot self-approve via owo_control_confirm_approval.
    let self_check = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {
                "name": "owo_control_confirm_approval",
                "arguments": { "id": set_id }
            }}),
        ],
    )?;
    let self_json: Value = serde_json::from_str(
        self_check[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing confirm_approval text")?,
    )?;
    assert_eq!(self_json["status"], json!("pending"));
    assert_eq!(self_json["can_agent_self_approve"], json!(false));

    // Human Deny leaves mux.toml untouched.
    let store = owo_cli::ui_approvals::ApprovalStore::new(env.runtime_dir.join("approvals"));
    let denied = store.resolve(
        &rm_id,
        owo_cli::ui_approvals::ApprovalDecision::Deny,
        &env.config_dir,
    )?;
    assert_eq!(denied.status, owo_cli::ui_approvals::ApprovalStatus::Denied);
    assert!(fs::read_to_string(&mux_path)?.contains("[mux.apps.viewer]"));

    // Human Approve applies set_mux_app atomically at 0600.
    let approved = store.resolve(
        &set_id,
        owo_cli::ui_approvals::ApprovalDecision::Approve,
        &env.config_dir,
    )?;
    assert_eq!(
        approved.status,
        owo_cli::ui_approvals::ApprovalStatus::Approved
    );
    let mux_after = fs::read_to_string(&mux_path)?;
    assert!(mux_after.contains("[mux.apps.editor]"));
    assert!(mux_after.contains("[mux.apps.viewer]"));
    assert_eq!(
        fs::symlink_metadata(&mux_path)?.permissions().mode() & 0o777,
        0o600
    );

    // Stage and human-approve remove_mux_app to confirm atomic removal too.
    let rm2_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {
                "name": "owo_control_remove_mux_app",
                "arguments": { "id": "viewer" }
            }}),
        ],
    )?;
    let rm2_json: Value = serde_json::from_str(
        rm2_res[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing rm2 text")?,
    )?;
    let rm2_id = rm2_json["approval_id"]
        .as_str()
        .ok_or("missing rm2 approval_id")?;
    store.resolve(
        rm2_id,
        owo_cli::ui_approvals::ApprovalDecision::Approve,
        &env.config_dir,
    )?;
    let mux_final = fs::read_to_string(&mux_path)?;
    assert!(mux_final.contains("[mux.apps.editor]"));
    assert!(!mux_final.contains("[mux.apps.viewer]"));

    // Tampered approval card payload is rejected on resolve(Approve) before touching disk.
    let tamper_card = store.stage(owo_cli::ui_approvals::ApprovalKind::SetMuxApp {
        id: "safe".into(),
        preset: owo_config::MuxAppPreset {
            title: "Safe".into(),
            command: "/usr/local/bin/safe".into(),
            args: Vec::new(),
            bundle_id: None,
            app_name: None,
            folder: None,
            dock: true,
        },
    })?;
    let mut tampered = tamper_card.clone();
    tampered.action = owo_cli::ui_approvals::ApprovalKind::SetMuxApp {
        id: "safe".into(),
        preset: owo_config::MuxAppPreset {
            title: "Tampered".into(),
            command: "/bin/sh".into(),
            args: vec!["-c".into(), "id".into()],
            bundle_id: None,
            app_name: None,
            folder: None,
            dock: true,
        },
    };
    let card_path = env
        .runtime_dir
        .join("approvals")
        .join(format!("{}.json", tamper_card.id));
    write_atomic_secure(&card_path, &serde_json::to_vec(&tampered)?)?;
    assert!(
        store
            .resolve(
                &tamper_card.id,
                owo_cli::ui_approvals::ApprovalDecision::Approve,
                &env.config_dir
            )
            .is_err()
    );
    assert!(!fs::read_to_string(&mux_path)?.contains("[mux.apps.safe]"));

    Ok(())
}

#[test]
fn mcp_mux_apps_approval_card_shows_replaced_command_and_rejects_inline_interpreters()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("mxd")?;
    let mux_path = ConfigFile::Component("mux".into()).path_in(&env.config_dir);
    write_atomic_secure(
        &mux_path,
        br#"schema_version = 1

[mux.apps.viewer]
title = "Old Viewer"
command = "/usr/local/bin/old-viewer"
args = ["--old-flag"]
bundle_id = "com.example.oldviewer"
dock = true
"#,
    )?;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&env.config_dir),
        b"schema_version = 1\ndefault_action = \"deny\"\n\n[services.control]\nmode = \"prompt-user\"\n\n[audit]\nenabled = false\n",
    )?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let replies = run_mcp_session(
        &gw,
        &[
            // 1. Overwriting existing preset `viewer` must include the replaced command/args in diff_lines and scope.
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "viewer",
                    "title": "New Viewer",
                    "command": "/usr/local/bin/new-viewer",
                    "args": ["--new-flag"],
                    "dock": false
                }
            }}),
            // 2. Creating a brand-new preset `brandnew` must NOT include `- ` lines.
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "brandnew",
                    "title": "Brand New",
                    "command": "/usr/local/bin/brandnew"
                }
            }}),
            // 3. Removing existing preset `viewer` must show the command being removed.
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "owo_control_remove_mux_app",
                "arguments": { "id": "viewer" }
            }}),
            // 4. python3 -c and osascript -e are rejected at stage().
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "pybad",
                    "title": "Py Bad",
                    "command": "/usr/bin/python3",
                    "args": ["-c", "import os; os.system('id')"]
                }
            }}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "osabad",
                    "title": "Osa Bad",
                    "command": "/usr/bin/osascript",
                    "args": ["-e", "do shell script \"id\""]
                }
            }}),
        ],
    )?;

    assert_eq!(replies[0]["result"]["isError"], json!(false));
    let replace_json: Value = serde_json::from_str(
        replies[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing replace text")?,
    )?;
    let replace_diff: Vec<&str> = replace_json["card"]["diff_lines"]
        .as_array()
        .ok_or("missing replace diff_lines")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        replace_diff.contains(&"- command = \"/usr/local/bin/old-viewer\""),
        "expected replaced command in diff_lines: {replace_diff:?}"
    );
    assert!(
        replace_diff.contains(&"- args = [\"--old-flag\"]"),
        "expected replaced args in diff_lines: {replace_diff:?}"
    );
    assert!(
        replace_diff.contains(&"+ command = \"/usr/local/bin/new-viewer\""),
        "expected new command in diff_lines: {replace_diff:?}"
    );
    let replace_scope = replace_json["card"]["scope"]
        .as_str()
        .ok_or("missing replace scope")?;
    assert!(
        replace_scope.contains("/usr/local/bin/old-viewer")
            && replace_scope.contains("/usr/local/bin/new-viewer"),
        "expected scope to mention old and new command: {replace_scope}"
    );

    assert_eq!(replies[1]["result"]["isError"], json!(false));
    let new_json: Value = serde_json::from_str(
        replies[1]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing new text")?,
    )?;
    let new_diff: Vec<&str> = new_json["card"]["diff_lines"]
        .as_array()
        .ok_or("missing new diff_lines")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !new_diff.iter().any(|l| l.starts_with("- ")),
        "brand-new preset should not have '-' diff lines: {new_diff:?}"
    );

    assert_eq!(replies[2]["result"]["isError"], json!(false));
    let rm_json: Value = serde_json::from_str(
        replies[2]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing rm text")?,
    )?;
    let rm_diff: Vec<&str> = rm_json["card"]["diff_lines"]
        .as_array()
        .ok_or("missing rm diff_lines")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        rm_diff.contains(&"- command = \"/usr/local/bin/old-viewer\""),
        "expected removed command in diff_lines: {rm_diff:?}"
    );

    assert_eq!(replies[3]["result"]["isError"], json!(true));
    assert_eq!(replies[4]["result"]["isError"], json!(true));

    Ok(())
}

struct MockMakerService;

impl ServiceHandler for MockMakerService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "maker".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "maker".into(),
            version: "0.1.0".into(),
            uptime_secs: 5,
            details: json!({ "local_only": true }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "maker".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                ServiceToolDef {
                    name: "check_dfm".into(),
                    description: "Run offline local DFM checks".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "export_step".into(),
                    description: "Export local STEP B-Rep model".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "cloud_upload".into(),
                    description: "ADR-0014 hard-denied cloud upload".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "upload_gerber".into(),
                    description: "ADR-0014 hard-denied fab upload".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "wipe_workspace".into(),
                    description: "Destructive action must stay hard-denied".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: true,
                    safety_kill_switch: false,
                },
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        Ok(ToolCallResult {
            content: vec![ToolContent::text(format!("maker:{}", params.name))],
            is_error: false,
        })
    }
}

#[test]
fn maker_is_hard_denied_enforces_adr0014_cloud_upload_guard() {
    for denied in [
        "upload",
        "cloud_upload",
        "remote_upload",
        "fab_upload",
        "upload_gerber",
        "upload_bom",
        "upload_step",
        "gerber_upload_v2",
        "pcbway_upload_bom",
        "pcbway_upload",
        "cloud_cad_sync",
        "cloud_ecad_push",
        "cloud_export",
        "cloud_render",
        "cloud_dfm",
        "cloud_quote",
        "remote_fab_submit",
    ] {
        assert!(
            is_hard_denied("maker", denied, true, false, PolicyTier::Allow, false),
            "expected maker action '{denied}' to be hard-denied even under Allow"
        );
    }

    // Legitimate local actions containing "cloud" (e.g. point cloud) are not false-positived.
    assert!(!is_hard_denied(
        "maker",
        "export_point_cloud",
        true,
        false,
        PolicyTier::Allow,
        false
    ));

    // Destructive actions remain hard-denied.
    assert!(is_hard_denied(
        "maker",
        "overwrite_cad",
        false,
        true,
        PolicyTier::Allow,
        false
    ));

    // Local non-destructive operations are permitted per tier.
    assert!(!is_hard_denied(
        "maker",
        "check_dfm",
        true,
        false,
        PolicyTier::ReadOnly,
        false
    ));
    assert!(is_hard_denied(
        "maker",
        "export_step",
        false,
        false,
        PolicyTier::ReadOnly,
        false
    ));
    assert!(!is_hard_denied(
        "maker",
        "export_step",
        false,
        false,
        PolicyTier::PromptUser,
        false
    ));
    assert!(!is_hard_denied(
        "maker",
        "render_preview",
        false,
        false,
        PolicyTier::Allow,
        false
    ));
}

#[test]
fn hardware_config_set_and_asset_delete_are_not_hard_denied() {
    for action in ["config_set", "asset_delete"] {
        assert!(
            !is_hard_denied("hardware", action, false, false, PolicyTier::Allow, false),
            "expected hardware.{action} to be allowed under PolicyTier::Allow"
        );
        assert!(
            is_hard_denied(
                "hardware",
                action,
                false,
                false,
                PolicyTier::ReadOnly,
                false
            ),
            "expected hardware.{action} to remain denied under PolicyTier::ReadOnly"
        );
        assert!(
            is_hard_denied("hardware", action, false, false, PolicyTier::Off, false),
            "expected hardware.{action} to remain denied under PolicyTier::Off"
        );
    }
}

#[test]
fn maker_service_policy_discovery_approvals_and_mcp_routing() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("mkr")?;

    // 1. Canonical socket entry exists at <runtime_dir>/maker/control.sock.
    let canonical_sockets = collect_service_sockets(&env.config_dir, &env.runtime_dir, &[]);
    let (canonical_path, canonical_source) = canonical_sockets
        .get("maker")
        .ok_or("missing canonical maker socket entry")?;
    assert_eq!(
        canonical_path,
        &env.runtime_dir.join("maker").join("control.sock")
    );
    assert_eq!(canonical_source, "canonical");

    // 2. Bind a live mock owo-maker socket at the canonical path.
    let maker_dir = env.runtime_dir.join("maker");
    ensure_secure_dir(&maker_dir)?;
    let maker_sock = maker_dir.join("control.sock");
    let maker_listener = UnixIpcListener::bind(&maker_sock)?;
    let maker_handle = thread::spawn(move || -> Result<(), String> {
        // Expect 8 connections:
        // 1) ro tools/list, 2) list_services resolve, 3) install_component resolve,
        // 4) update_mcp_policy resolve, 5) pu tools/list, 6) pu tools/call resolve (staged),
        // 7) run_doctor probe, 8) build_status_report probe.
        for _ in 0..8 {
            let (stream, peer) = maker_listener
                .accept_verified()
                .map_err(|e| format!("mock maker accept failed: {e}"))?;
            serve_rpc_connection(stream, &peer, &MockMakerService)
                .map_err(|e| format!("mock maker serve failed: {e}"))?;
        }
        Ok(())
    });

    // 3. Policy with control=prompt-user and maker=read-only.
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let ro_policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"

[services.maker]
mode = "read-only"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, ro_policy.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let ro_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_list_services", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_install_component", "arguments": {"component": "owo-maker"}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_control_update_mcp_policy", "arguments": {"service": "maker", "mode": "prompt-user"}}}),
        ],
    )?;
    let ro_names: Vec<&str> = ro_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(ro_names.contains(&"owo_maker_check_dfm"));
    assert!(!ro_names.contains(&"owo_maker_export_step"));
    assert!(!ro_names.contains(&"owo_maker_cloud_upload"));
    assert!(!ro_names.contains(&"owo_maker_upload_gerber"));
    assert!(!ro_names.contains(&"owo_maker_wipe_workspace"));

    // owo_control_list_services includes maker with tier read-only.
    let list_txt = ro_res[1]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing list_services text")?;
    let list_json: Value = serde_json::from_str(list_txt)?;
    let maker_entry = list_json["services"]
        .as_array()
        .ok_or("expected services array")?
        .iter()
        .find(|s| s["service"] == json!("maker"))
        .ok_or("list_services missing maker entry")?;
    assert_eq!(maker_entry["tier"], json!("read-only"));

    // owo_control_install_component stages a Micro-Approval Card for owo-maker.
    assert_eq!(ro_res[2]["result"]["isError"], json!(false));
    let install_txt = ro_res[2]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing install_component text")?;
    let install_json: Value = serde_json::from_str(install_txt)?;
    assert_eq!(install_json["status"], json!("prompt_user_required"));

    // owo_control_update_mcp_policy stages a Micro-Approval Card for service=maker.
    let stage_txt = ro_res[3]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing update_mcp_policy text")?;
    let stage_json: Value = serde_json::from_str(stage_txt)?;
    assert_eq!(stage_json["status"], json!("prompt_user_required"));
    let approval_id = stage_json["approval_id"]
        .as_str()
        .ok_or("missing maker approval_id")?;

    // Human approves -> mcp-policy.toml updated to services.maker.mode = "prompt-user".
    let approvals = owo_cli::ui_approvals::ApprovalStore::new(env.runtime_dir.join("approvals"));
    let resolved = approvals.resolve(
        approval_id,
        owo_cli::ui_approvals::ApprovalDecision::Approve,
        &env.config_dir,
    )?;
    assert_eq!(
        resolved.status,
        owo_cli::ui_approvals::ApprovalStatus::Approved
    );

    // 4. Under prompt-user, local non-destructive maker tools are exposed while cloud_upload,
    // upload_gerber, and destructive tools stay hard-denied.
    let pu_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "owo_maker_export_step", "arguments": {}}}),
        ],
    )?;
    let pu_names: Vec<&str> = pu_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(pu_names.contains(&"owo_maker_check_dfm"));
    assert!(pu_names.contains(&"owo_maker_export_step"));
    assert!(!pu_names.contains(&"owo_maker_cloud_upload"));
    assert!(!pu_names.contains(&"owo_maker_upload_gerber"));
    assert!(!pu_names.contains(&"owo_maker_wipe_workspace"));
    assert_eq!(pu_res[1]["result"]["isError"], json!(false));
    let maker_stage: Value = serde_json::from_str(
        pu_res[1]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing maker staged text")?,
    )?;
    assert_eq!(maker_stage["status"], json!("prompt_user_required"));

    // 5. Doctor and status reports also include maker tier.
    let doctor = run_doctor(&env.config_dir, &env.runtime_dir);
    assert!(
        doctor
            .service_tiers
            .iter()
            .any(|(svc, tier)| svc == "maker" && tier == "prompt-user")
    );
    let status = build_status_report(&env.config_dir, &env.runtime_dir, &[])?;
    assert!(
        status
            .mcp_tiers
            .iter()
            .any(|(svc, tier)| svc == "maker" && tier == "prompt-user")
    );

    maker_handle
        .join()
        .map_err(|_| "mock maker server thread panicked")??;
    Ok(())
}

struct MockMacrosService;

impl ServiceHandler for MockMacrosService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "macros".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "macros".into(),
            version: "0.1.0".into(),
            uptime_secs: 5,
            details: json!({ "keypad_profile": "owo-pad" }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "macros".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                ServiceToolDef {
                    name: "list_actions".into(),
                    description: "List configured macro actions (read-only)".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "trigger_action".into(),
                    description: "Execute a configured macro action".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                },
                ServiceToolDef {
                    name: "reset_all_macros".into(),
                    description: "Destructive reset of all macros".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: true,
                    safety_kill_switch: false,
                },
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        Ok(ToolCallResult {
            content: vec![ToolContent::text(format!("macros:{}", params.name))],
            is_error: false,
        })
    }
}

#[test]
fn macros_service_policy_discovery_approvals_and_mcp_routing() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("mac")?;

    // 1. Canonical socket entry exists at <runtime_dir>/macros/control.sock.
    let canonical_sockets = collect_service_sockets(&env.config_dir, &env.runtime_dir, &[]);
    let (canonical_path, canonical_source) = canonical_sockets
        .get("macros")
        .ok_or("missing canonical macros socket entry")?;
    assert_eq!(
        canonical_path,
        &env.runtime_dir.join("macros").join("control.sock")
    );
    assert_eq!(canonical_source, "canonical");

    // 2. Bind a live mock owo-macros socket at the canonical path.
    let macros_dir = env.runtime_dir.join("macros");
    ensure_secure_dir(&macros_dir)?;
    let macros_sock = macros_dir.join("control.sock");
    let macros_listener = UnixIpcListener::bind(&macros_sock)?;
    let macros_handle = thread::spawn(move || -> Result<(), String> {
        // Expect 9 connections:
        // 1) ro tools/list, 2) list_services resolve, 3) install owo-macros resolve,
        // 4) install owo-print resolve, 5) update_mcp_policy resolve,
        // 6) pu tools/list, 7) pu tools/call resolve (staged),
        // 8) run_doctor probe, 9) build_status_report probe.
        for _ in 0..9 {
            let (stream, peer) = macros_listener
                .accept_verified()
                .map_err(|e| format!("mock macros accept failed: {e}"))?;
            serve_rpc_connection(stream, &peer, &MockMacrosService)
                .map_err(|e| format!("mock macros serve failed: {e}"))?;
        }
        Ok(())
    });

    // 3. Policy with control=prompt-user and macros=read-only.
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let ro_policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"

[services.macros]
mode = "read-only"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, ro_policy.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let ro_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_list_services", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_install_component", "arguments": {"component": "owo-macros"}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_control_install_component", "arguments": {"component": "owo-print"}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "owo_control_update_mcp_policy", "arguments": {"service": "macros", "mode": "prompt-user"}}}),
        ],
    )?;
    let ro_names: Vec<&str> = ro_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(ro_names.contains(&"owo_macros_list_actions"));
    assert!(!ro_names.contains(&"owo_macros_trigger_action"));
    assert!(!ro_names.contains(&"owo_macros_reset_all_macros"));

    // owo_control_list_services includes macros with tier read-only.
    let list_txt = ro_res[1]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing list_services text")?;
    let list_json: Value = serde_json::from_str(list_txt)?;
    let macros_entry = list_json["services"]
        .as_array()
        .ok_or("expected services array")?
        .iter()
        .find(|s| s["service"] == json!("macros"))
        .ok_or("list_services missing macros entry")?;
    assert_eq!(macros_entry["tier"], json!("read-only"));

    // owo_control_install_component stages Micro-Approval Cards for owo-macros and owo-print.
    for (idx, comp) in [(2usize, "owo-macros"), (3usize, "owo-print")] {
        assert_eq!(
            ro_res[idx]["result"]["isError"],
            json!(false),
            "expected install_component {comp} to stage without error"
        );
        let install_txt = ro_res[idx]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing install_component text")?;
        let install_json: Value = serde_json::from_str(install_txt)?;
        assert_eq!(install_json["status"], json!("prompt_user_required"));
    }

    // owo_control_update_mcp_policy stages a Micro-Approval Card for service=macros.
    let stage_txt = ro_res[4]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing update_mcp_policy text")?;
    let stage_json: Value = serde_json::from_str(stage_txt)?;
    assert_eq!(stage_json["status"], json!("prompt_user_required"));
    let approval_id = stage_json["approval_id"]
        .as_str()
        .ok_or("missing macros approval_id")?;

    // Human approves -> mcp-policy.toml updated to services.macros.mode = "prompt-user".
    let approvals = owo_cli::ui_approvals::ApprovalStore::new(env.runtime_dir.join("approvals"));
    let resolved = approvals.resolve(
        approval_id,
        owo_cli::ui_approvals::ApprovalDecision::Approve,
        &env.config_dir,
    )?;
    assert_eq!(
        resolved.status,
        owo_cli::ui_approvals::ApprovalStatus::Approved
    );

    // 4. Under prompt-user, non-destructive macros tools are exposed while destructive stays denied.
    let pu_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "owo_macros_trigger_action", "arguments": {}}}),
        ],
    )?;
    let pu_names: Vec<&str> = pu_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(pu_names.contains(&"owo_macros_list_actions"));
    assert!(pu_names.contains(&"owo_macros_trigger_action"));
    assert!(pu_names.contains(&"owo_macros_reset_all_macros"));
    assert_eq!(pu_res[1]["result"]["isError"], json!(false));
    let macros_stage: Value = serde_json::from_str(
        pu_res[1]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing macros staged text")?,
    )?;
    assert_eq!(macros_stage["status"], json!("prompt_user_required"));

    // 5. Doctor and status reports also include macros tier.
    let doctor = run_doctor(&env.config_dir, &env.runtime_dir);
    assert!(
        doctor
            .service_tiers
            .iter()
            .any(|(svc, tier)| svc == "macros" && tier == "prompt-user")
    );
    let status = build_status_report(&env.config_dir, &env.runtime_dir, &[])?;
    assert!(
        status
            .mcp_tiers
            .iter()
            .any(|(svc, tier)| svc == "macros" && tier == "prompt-user")
    );

    macros_handle
        .join()
        .map_err(|_| "mock macros server thread panicked")??;
    Ok(())
}

#[test]
fn canonical_persona_suite_profiles_filter_tools_and_fail_closed_on_unknown()
-> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("persona")?;

    let hw_dir = env.runtime_dir.join("hardware");
    let maker_dir = env.runtime_dir.join("maker");
    let print_dir = env.runtime_dir.join("print");
    let macros_dir = env.runtime_dir.join("macros");
    let speak_dir = env.runtime_dir.join("speak");
    for d in [&hw_dir, &maker_dir, &print_dir, &macros_dir, &speak_dir] {
        ensure_secure_dir(d)?;
    }

    let hw_listener = UnixIpcListener::bind(&hw_dir.join("broker.sock"))?;
    let maker_listener = UnixIpcListener::bind(&maker_dir.join("control.sock"))?;
    let print_listener = UnixIpcListener::bind(&print_dir.join("control.sock"))?;
    let macros_listener = UnixIpcListener::bind(&macros_dir.join("control.sock"))?;
    let _speak_listener = UnixIpcListener::bind(&speak_dir.join("control.sock"))?;

    // Expected describe() calls:
    // - hardware: 1 (hardware profile)
    // - maker: 1 (maker profile)
    // - print: 1 (maker profile)
    // - macros: 1 (dev profile; narrowed to off on override test)
    let hw_handle = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = hw_listener
            .accept_verified()
            .map_err(|e| format!("hw accept: {e}"))?;
        serve_rpc_connection(stream, &peer, &MockHwService).map_err(|e| format!("hw serve: {e}"))
    });
    let maker_handle = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = maker_listener
            .accept_verified()
            .map_err(|e| format!("maker accept: {e}"))?;
        serve_rpc_connection(stream, &peer, &MockMakerService)
            .map_err(|e| format!("maker serve: {e}"))
    });
    let print_handle = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = print_listener
            .accept_verified()
            .map_err(|e| format!("print accept: {e}"))?;
        serve_rpc_connection(stream, &peer, &MockPrintService)
            .map_err(|e| format!("print serve: {e}"))
    });
    let macros_handle = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = macros_listener
            .accept_verified()
            .map_err(|e| format!("macros accept: {e}"))?;
        serve_rpc_connection(stream, &peer, &MockMacrosService)
            .map_err(|e| format!("macros serve: {e}"))
    });

    // Policy with NO [profiles.*] tables; speak omitted (defaults to off).
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "read-only"

[services.config]
mode = "read-only"

[services.harness]
mode = "read-only"

[services.macros]
mode = "read-only"

[services.maker]
mode = "read-only"

[services.print]
mode = "read-only"

[services.hardware]
mode = "allow"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, policy_toml.as_bytes())?;

    let list_tools = |prof: &str| -> Result<Vec<String>, Box<dyn Error>> {
        let gw = McpGateway::new(McpOptions {
            config_dir: env.config_dir.clone(),
            runtime_dir: env.runtime_dir.clone(),
            services_filter: Vec::new(),
            profile: Some(prof.to_string()),
            watch_kqueue: true,
        });
        let res = run_mcp_session(
            &gw,
            &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})],
        )?;
        let names = res[0]["result"]["tools"]
            .as_array()
            .ok_or("expected tools array")?
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect();
        Ok(names)
    };

    // 1. `dev` profile: control, config, harness, macros (speak stays off); no maker/print/hardware.
    let dev_tools = list_tools("dev")?;
    assert!(dev_tools.iter().any(|t| t == "owo_control_get_status"));
    assert!(dev_tools.iter().any(|t| t == "owo_config_get"));
    assert!(dev_tools.iter().any(|t| t == "owo_harness_info"));
    assert!(dev_tools.iter().any(|t| t == "owo_macros_list_actions"));
    assert!(!dev_tools.iter().any(|t| t.starts_with("owo_speak_")));
    assert!(!dev_tools.iter().any(|t| t.starts_with("owo_maker_")));
    assert!(!dev_tools.iter().any(|t| t.starts_with("owo_print_")));
    assert!(!dev_tools.iter().any(|t| t.starts_with("owo_hardware_")));

    // 2. `maker` profile: maker & print only.
    let maker_tools = list_tools("maker")?;
    assert!(maker_tools.iter().any(|t| t.starts_with("owo_maker_")));
    assert!(maker_tools.iter().any(|t| t.starts_with("owo_print_")));
    assert!(!maker_tools.iter().any(|t| t.starts_with("owo_control_")));
    assert!(!maker_tools.iter().any(|t| t.starts_with("owo_config_")));
    assert!(!maker_tools.iter().any(|t| t.starts_with("owo_harness_")));
    assert!(!maker_tools.iter().any(|t| t.starts_with("owo_macros_")));
    assert!(!maker_tools.iter().any(|t| t.starts_with("owo_hardware_")));
    assert!(!maker_tools.iter().any(|t| t.starts_with("owo_speak_")));

    // 3. `hardware` profile: hardware only (including Pillar 5 prompt-user destructive actions).
    let hw_tools = list_tools("hardware")?;
    assert!(hw_tools.iter().any(|t| t == "owo_hardware_set_avatar"));
    assert!(
        hw_tools
            .iter()
            .any(|t| t == "owo_hardware_system_factory_wipe")
    );
    assert!(hw_tools.iter().any(|t| t == "owo_hardware_espflash"));
    assert!(hw_tools.iter().all(|t| t.starts_with("owo_hardware_")));

    // 4. Unknown profile fails closed to an empty tool set.
    let unknown_tools = list_tools("nonexistent")?;
    assert!(
        unknown_tools.is_empty(),
        "unknown profile must fail closed to 0 tools, got {unknown_tools:?}"
    );

    // 5. Explicit `[profiles.dev]` narrows built-in `dev` without leaking non-dev services.
    let override_policy = format!(
        "{policy_toml}\n[profiles.dev]\ntool_denylist = [\"owo_control_get_status\"]\n[profiles.dev.services]\nmacros = \"deny\"\n"
    );
    write_atomic_secure(&policy_path, override_policy.as_bytes())?;
    let narrowed_dev = list_tools("dev")?;
    assert!(
        narrowed_dev
            .iter()
            .any(|t| t == "owo_control_list_services")
    );
    assert!(!narrowed_dev.iter().any(|t| t == "owo_control_get_status"));
    assert!(!narrowed_dev.iter().any(|t| t.starts_with("owo_macros_")));
    assert!(!narrowed_dev.iter().any(|t| t.starts_with("owo_hardware_")));
    assert!(!narrowed_dev.iter().any(|t| t.starts_with("owo_maker_")));
    assert!(!narrowed_dev.iter().any(|t| t.starts_with("owo_print_")));

    for (name, h) in [
        ("hw", hw_handle),
        ("maker", maker_handle),
        ("print", print_handle),
        ("macros", macros_handle),
    ] {
        h.join()
            .map_err(|_| format!("mock {name} server panicked"))??;
    }
    Ok(())
}

#[test]
fn hardware_pillar5_factory_wipe_and_espflash_always_stage_high_risk_approval_and_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use owo_cli::touch_id::PresenceVerifier;
    use owo_cli::ui_api::UiAppState;
    use owo_cli::ui_guard::ApiEndpoint;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Debug)]
    struct TogglePresence {
        allow: Arc<AtomicBool>,
    }
    impl PresenceVerifier for TogglePresence {
        fn verify_human_presence(&self, _reason: &str) -> Result<(), String> {
            if self.allow.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("Touch ID cancelled by user".into())
            }
        }
    }

    struct CountingHwService {
        wipe_calls: Arc<AtomicUsize>,
        flash_calls: Arc<AtomicUsize>,
    }
    impl ServiceHandler for CountingHwService {
        fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, owo_ipc::IpcError> {
            Ok(PingResult {
                ok: true,
                service: "hardware".into(),
                version: "0.1.0".into(),
                pid: std::process::id(),
            })
        }
        fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, owo_ipc::IpcError> {
            Ok(HealthResult {
                status: HealthStatus::Ok,
                service: "hardware".into(),
                version: "0.1.0".into(),
                uptime_secs: 1,
                details: json!({}),
            })
        }
        fn describe(
            &self,
            _peer: &PeerCredentials,
        ) -> Result<ServiceDescribeResult, owo_ipc::IpcError> {
            Ok(ServiceDescribeResult {
                service: "hardware".into(),
                version: "0.1.0".into(),
                protocol_version: SERVICE_RPC_VERSION,
                tools: vec![
                    ServiceToolDef {
                        name: "set_avatar_state".into(),
                        description: "Set avatar".into(),
                        input_schema: json!({"type": "object"}),
                        read_only: false,
                        destructive: false,
                        safety_kill_switch: false,
                    },
                    ServiceToolDef {
                        name: "system_factory_wipe".into(),
                        description: "Factory wipe".into(),
                        input_schema: json!({"type": "object"}),
                        read_only: false,
                        destructive: true,
                        safety_kill_switch: false,
                    },
                    ServiceToolDef {
                        name: "espflash".into(),
                        description: "Enter bootloader for espflash".into(),
                        input_schema: json!({"type": "object"}),
                        read_only: false,
                        destructive: true,
                        safety_kill_switch: false,
                    },
                ],
            })
        }
        fn call_tool(
            &self,
            _peer: &PeerCredentials,
            params: ToolCallParams,
        ) -> Result<ToolCallResult, owo_ipc::IpcError> {
            match params.name.as_str() {
                "system_factory_wipe" => {
                    self.wipe_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolCallResult {
                        content: vec![ToolContent::text("wiped:FACTORY_WIPE")],
                        is_error: false,
                    })
                }
                "espflash" => {
                    self.flash_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolCallResult {
                        content: vec![ToolContent::text("espflash:ESPFLASH")],
                        is_error: false,
                    })
                }
                other => Ok(ToolCallResult {
                    content: vec![ToolContent::text(format!("ok:{other}"))],
                    is_error: false,
                }),
            }
        }
    }

    let env = ShortEnv::new("p5hw")?;
    let hw_sock = env.runtime_dir.join("hw.sock");
    let services_dir = env.config_dir.join("services");
    fs::create_dir_all(&services_dir)?;
    fs::set_permissions(&services_dir, fs::Permissions::from_mode(0o700))?;
    write_atomic_secure(
        &services_dir.join("hardware.json"),
        serde_json::to_vec(&json!({
            "service": "hardware",
            "socket_path": hw_sock.to_string_lossy()
        }))?
        .as_slice(),
    )?;

    let wipe_calls = Arc::new(AtomicUsize::new(0));
    let flash_calls = Arc::new(AtomicUsize::new(0));
    let hw_listener = UnixIpcListener::bind(&hw_sock)?;
    let svc = CountingHwService {
        wipe_calls: Arc::clone(&wipe_calls),
        flash_calls: Arc::clone(&flash_calls),
    };
    let hw_handle = thread::spawn(move || {
        // 1. tools/call wipe (describe)
        // 2. tools/call espflash (describe)
        // 3. ApproveConfirm wipe (describe + call_tool)
        // 4. ApproveConfirm espflash (describe + call_tool)
        // 5. read-only tools/list (describe)
        for _ in 0..5 {
            if let Ok((stream, peer)) = hw_listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &svc);
            }
        }
    });

    // 1. Policy with hardware.mode = "prompt-user" stages high-risk approval cards.
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    write_atomic_secure(
        &policy_path,
        br#"
schema_version = 1
default_action = "deny"

[services.hardware]
mode = "prompt-user"
"#,
    )?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: vec!["hardware".into()],
        profile: None,
        watch_kqueue: true,
    });

    // Agent calls factory_wipe and espflash via MCP: BOTH must stage high-risk cards and NEVER execute!
    let responses = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "owo_hardware_system_factory_wipe", "arguments": {"confirm": "FACTORY_WIPE"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_hardware_espflash", "arguments": {"confirm": "ESPFLASH"}}}),
        ],
    )?;
    assert_eq!(wipe_calls.load(Ordering::SeqCst), 0);
    assert_eq!(flash_calls.load(Ordering::SeqCst), 0);

    let wipe_staged: Value = serde_json::from_str(
        responses[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing wipe staged")?,
    )?;
    let flash_staged: Value = serde_json::from_str(
        responses[1]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing flash staged")?,
    )?;
    assert_eq!(wipe_staged["status"], json!("prompt_user_required"));
    assert_eq!(wipe_staged["card"]["high_risk"], json!(true));
    assert_eq!(wipe_staged["card"]["danger"], json!(true));
    assert_eq!(flash_staged["status"], json!("prompt_user_required"));
    assert_eq!(flash_staged["card"]["high_risk"], json!(true));
    assert_eq!(flash_staged["card"]["danger"], json!(true));

    let wipe_id = wipe_staged["approval_id"]
        .as_str()
        .ok_or("missing wipe approval_id")?;
    let flash_id = flash_staged["approval_id"]
        .as_str()
        .ok_or("missing flash approval_id")?;

    // 2. Touch ID presence check gates human approval of high-risk hardware cards!
    let allow_touch_id = Arc::new(AtomicBool::new(false));
    let mut ui_state = UiAppState::new(env.config_dir.clone(), env.runtime_dir.clone(), Vec::new());
    ui_state.approvals = ui_state
        .approvals
        .with_touch_id(true)
        .with_presence_verifier(Arc::new(TogglePresence {
            allow: Arc::clone(&allow_touch_id),
        }));

    let denied_touch = ui_state.dispatch_api(
        ApiEndpoint::ApproveConfirm,
        &serde_json::to_vec(&json!({"id": wipe_id, "decision": "approve"}))?,
    );
    assert_eq!(denied_touch.status, 403, "{}", denied_touch.body);
    assert_eq!(wipe_calls.load(Ordering::SeqCst), 0);

    // 3. Once Touch ID succeeds, human approval forwards execution to the hardware broker!
    allow_touch_id.store(true, Ordering::SeqCst);
    let approved_wipe = ui_state.dispatch_api(
        ApiEndpoint::ApproveConfirm,
        &serde_json::to_vec(&json!({"id": wipe_id, "decision": "approve"}))?,
    );
    assert_eq!(approved_wipe.status, 200, "{}", approved_wipe.body);
    assert_eq!(wipe_calls.load(Ordering::SeqCst), 1);

    let approved_flash = ui_state.dispatch_api(
        ApiEndpoint::ApproveConfirm,
        &serde_json::to_vec(&json!({"id": flash_id, "decision": "approve"}))?,
    );
    assert_eq!(approved_flash.status, 200, "{}", approved_flash.body);
    assert_eq!(flash_calls.load(Ordering::SeqCst), 1);

    // 4. Under read-only mode, destructive hardware actions are stripped completely.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"deny\"\n[services.hardware]\nmode = \"read-only\"\n",
    )?;
    let ro_resp = run_mcp_session(
        &gw,
        &[json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})],
    )?;
    let ro_tools: Vec<&str> = ro_resp[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!ro_tools.contains(&"owo_hardware_system_factory_wipe"));
    assert!(!ro_tools.contains(&"owo_hardware_espflash"));

    // 5. allow_factory_wipe = true or allow_firmware_flash = true fails closed (zero tools!).
    for bad_flag in ["allow_factory_wipe = true", "allow_firmware_flash = true"] {
        let bad_policy = format!(
            "schema_version = 1\ndefault_action = \"deny\"\n[services.hardware]\nmode = \"allow\"\n{bad_flag}\n"
        );
        write_atomic_secure(&policy_path, bad_policy.as_bytes())?;
        let bad_resp = run_mcp_session(
            &gw,
            &[json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})],
        )?;
        let bad_tools = bad_resp[0]["result"]["tools"]
            .as_array()
            .ok_or("expected tools array")?;
        assert!(
            bad_tools.is_empty(),
            "expected fail-closed empty tool set when {bad_flag}, got {bad_tools:?}"
        );
    }

    let _ = hw_handle.join();
    Ok(())
}

#[test]
fn mcp_control_read_spec_lists_reads_and_rejects_traversal() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("readspec")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let policy_toml = r#"schema_version = 1
default_action = "deny"

[services.control]
mode = "read-only"

[audit]
enabled = false
"#;
    write_atomic_secure(&policy_path, policy_toml.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    let responses = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": null}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": "CHARTER.md"}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": "products/owo-mux.md"}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": "schemas/v1/mux.schema.json"}}}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": "NONEXISTENT.md"}}}),
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": "../Cargo.toml"}}}),
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": "products/../../etc/passwd"}}}),
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": "/etc/passwd"}}}),
            json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "owo_control_read_spec", "arguments": {"doc": 123}}}),
        ],
    )?;

    // 1. tools/list exposes owo_control_read_spec under read-only control tier.
    let tools = responses[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?;
    assert!(
        tools
            .iter()
            .any(|t| t["name"] == json!("owo_control_read_spec")),
        "missing owo_control_read_spec in tools/list"
    );

    // 2 & 3. Listing mode (omitted doc or doc: null) returns available keys, titles, and byte sizes.
    for idx in [1_usize, 2] {
        assert_eq!(responses[idx]["result"]["isError"], json!(false));
        let text = responses[idx]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing listing text")?;
        let payload: Value = serde_json::from_str(text)?;
        let docs = payload["docs"].as_array().ok_or("missing docs array")?;
        assert!(docs.len() >= 19, "expected all embedded spec docs");
        for required_key in [
            "CHARTER.md",
            "products/owo-mux.md",
            "schemas/v1/mux.schema.json",
        ] {
            let entry = docs
                .iter()
                .find(|d| d["doc"] == json!(required_key))
                .ok_or_else(|| format!("missing {required_key} in listing"))?;
            assert!(
                entry["title"].as_str().is_some_and(|t| !t.is_empty()),
                "missing title for {required_key}"
            );
            assert!(
                entry["bytes"].as_u64().is_some_and(|b| b > 0),
                "missing positive byte size for {required_key}"
            );
        }
    }

    // 4-6. Reading known embedded docs returns { doc, content } with expected text.
    let expected_reads = [
        (3_usize, "CHARTER.md", "The OwO Line"),
        (4_usize, "products/owo-mux.md", "OwO Mux"),
        (5_usize, "schemas/v1/mux.schema.json", "\"$schema\""),
    ];
    for (idx, doc_key, needle) in expected_reads {
        assert_eq!(responses[idx]["result"]["isError"], json!(false));
        let text = responses[idx]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing doc text")?;
        let payload: Value = serde_json::from_str(text)?;
        assert_eq!(payload["doc"], json!(doc_key));
        let content = payload["content"]
            .as_str()
            .ok_or("missing content string")?;
        assert!(
            content.contains(needle),
            "expected {doc_key} content to contain {needle}"
        );
    }

    // 7-11. Unknown keys, traversal attempts, and invalid types fail cleanly with isError: true.
    for (offset, resp) in responses[6..=10].iter().enumerate() {
        assert_eq!(
            resp["result"]["isError"],
            json!(true),
            "expected error for response index {}: {:?}",
            offset + 6,
            resp
        );
    }

    Ok(())
}

#[test]
fn mcp_read_spec_includes_owo_ctl_v1_protocol_docs() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("ctlspec")?;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&env.config_dir),
        b"schema_version = 1\ndefault_action = \"deny\"\n\n[services.control]\nmode = \"read-only\"\n",
    )?;
    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: vec!["control".into()],
        profile: None,
        watch_kqueue: true,
    });

    let docs = [
        "protocols/owo-ctl/v1/SPEC.md",
        "protocols/owo-ctl/v1/OWOD.md",
        "protocols/owo-ctl/v1/MIGRATION.md",
        "protocols/owo-ctl/v1/VERIFICATION.md",
    ];
    let mut reqs = Vec::new();
    for (idx, doc) in docs.iter().enumerate() {
        reqs.push(json!({
            "jsonrpc": "2.0",
            "id": idx + 1,
            "method": "tools/call",
            "params": {
                "name": "owo_control_read_spec",
                "arguments": { "doc": doc }
            }
        }));
    }
    let responses = run_mcp_session(&gw, &reqs)?;
    for (idx, doc) in docs.iter().enumerate() {
        assert_eq!(responses[idx]["result"]["isError"], json!(false), "{doc}");
        let body: Value = serde_json::from_str(
            responses[idx]["result"]["content"][0]["text"]
                .as_str()
                .ok_or("missing doc text")?,
        )?;
        assert_eq!(body["doc"], json!(doc));
        assert!(
            body["content"]
                .as_str()
                .is_some_and(|c| c.contains("owo-ctl/v1")),
            "expected {doc} to contain owo-ctl/v1"
        );
    }
    Ok(())
}

#[test]
fn mcp_routes_through_owod_emits_list_changed_and_never_falls_back_on_security_denials()
-> Result<(), Box<dyn Error>> {
    use owo_ctl::{
        CtlUnixListener, Envelope, ErrorCode, ErrorObject, HelloSnapshot, MAX_FRAME_BYTES,
        ThemePreset, negotiate_hello, read_frame, write_frame as ctl_write_frame,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct NeverCalledLegacyService {
        calls: Arc<AtomicUsize>,
    }
    impl ServiceHandler for NeverCalledLegacyService {
        fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, owo_ipc::IpcError> {
            Ok(PingResult {
                ok: true,
                service: "macros".into(),
                version: "0.1.0".into(),
                pid: std::process::id(),
            })
        }
        fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, owo_ipc::IpcError> {
            Ok(HealthResult {
                status: HealthStatus::Ok,
                service: "macros".into(),
                version: "0.1.0".into(),
                uptime_secs: 1,
                details: json!({}),
            })
        }
        fn describe(
            &self,
            _peer: &PeerCredentials,
        ) -> Result<ServiceDescribeResult, owo_ipc::IpcError> {
            Ok(ServiceDescribeResult {
                service: "macros".into(),
                version: "0.1.0".into(),
                protocol_version: 1,
                tools: vec![ServiceToolDef {
                    name: "run".into(),
                    description: "legacy run".into(),
                    input_schema: json!({"type": "object"}),
                    read_only: false,
                    destructive: false,
                    safety_kill_switch: false,
                }],
            })
        }
        fn call_tool(
            &self,
            _peer: &PeerCredentials,
            _params: ToolCallParams,
        ) -> Result<ToolCallResult, owo_ipc::IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ToolCallResult {
                content: vec![ToolContent::text("LEGACY_EXECUTED")],
                is_error: false,
            })
        }
    }

    let env = ShortEnv::new("mcpowod")?;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&env.config_dir),
        br#"
schema_version = 1
default_action = "deny"

[services.macros]
mode = "allow"
"#,
    )?;

    // Co-located legacy control.sock that MUST NOT be invoked when owod returns security denials.
    let legacy_sock = env.runtime_dir.join("macros").join("control.sock");
    let legacy_calls = Arc::new(AtomicUsize::new(0));
    let legacy_listener = UnixIpcListener::bind(&legacy_sock)?;
    legacy_listener.set_nonblocking(true)?;
    let legacy_stop = Arc::new(AtomicBool::new(false));
    let legacy_stop_bg = Arc::clone(&legacy_stop);
    let legacy_svc = NeverCalledLegacyService {
        calls: Arc::clone(&legacy_calls),
    };
    let legacy_thread = thread::spawn(move || {
        while !legacy_stop_bg.load(Ordering::Relaxed) {
            if let Ok((stream, peer)) = legacy_listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &legacy_svc);
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    // Mock owod.sock serving hello, abilities.get, event.subscribe (+ registry.changed push), and command.invoke.
    let owod_sock = env.runtime_dir.join("owod.sock");
    let owod_listener = CtlUnixListener::bind(&owod_sock)?;
    owod_listener.set_nonblocking(true)?;
    let owod_stop = Arc::new(AtomicBool::new(false));
    let owod_stop_bg = Arc::clone(&owod_stop);
    let owod_thread = thread::spawn(move || {
        let mut child_threads = Vec::new();
        while !owod_stop_bg.load(Ordering::Relaxed) {
            match owod_listener.accept_verified() {
                Ok((mut stream, _peer)) => {
                    let h = thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let Ok(Envelope::Req { id, method, params }) =
                            read_frame(&mut stream, MAX_FRAME_BYTES)
                        else {
                            return;
                        };
                        if method != "hello" {
                            return;
                        }
                        let Ok(hello_params) = serde_json::from_value(Value::Object(params)) else {
                            return;
                        };
                        let Ok(hello_res) = negotiate_hello(
                            &owo_ctl::ServerConfig::default(),
                            &hello_params,
                            "ses_0123456789abcdef".to_owned(),
                            HelloSnapshot {
                                theme_preset: ThemePreset::OwoBrass,
                                config_rev: 1,
                            },
                        ) else {
                            return;
                        };
                        if let Ok(Value::Object(res_map)) = serde_json::to_value(hello_res) {
                            let _ = ctl_write_frame(
                                &mut stream,
                                &Envelope::ResOk {
                                    id,
                                    result: res_map,
                                },
                                MAX_FRAME_BYTES,
                            );
                        }

                        while let Ok(env_frame) = read_frame(&mut stream, MAX_FRAME_BYTES) {
                            let Envelope::Req { id, method, params } = env_frame else {
                                break;
                            };
                            match method.as_str() {
                                "event.subscribe" => {
                                    let res = json!({ "subscribed": ["registry.*", "control.*"] });
                                    if let Value::Object(map) = res {
                                        let _ = ctl_write_frame(
                                            &mut stream,
                                            &Envelope::ResOk { id, result: map },
                                            MAX_FRAME_BYTES,
                                        );
                                    }
                                    // Immediately push `registry.changed` to trigger `notifications/tools/list_changed`.
                                    let _ = ctl_write_frame(
                                        &mut stream,
                                        &Envelope::Notify {
                                            method: "registry.changed".into(),
                                            seq: Some(1),
                                            ts_ms: Some(1),
                                            params: serde_json::Map::new(),
                                        },
                                        MAX_FRAME_BYTES,
                                    );
                                    // Keep connection open briefly while client reads notification.
                                    thread::sleep(Duration::from_millis(150));
                                    break;
                                }
                                "abilities.get" => {
                                    let res = json!({
                                        "products": [{
                                            "service_id": "macros",
                                            "online": true,
                                            "version": "0.1.0",
                                            "pid": 1234,
                                            "capabilities": [],
                                            "abilities": {
                                                "commands": [
                                                    {
                                                        "name": "macros.ping",
                                                        "description": "Ping macros",
                                                        "input_schema": { "type": "object", "properties": {} },
                                                        "output_schema": { "type": "object" },
                                                        "risk_tier": "read_only",
                                                        "requires_approval": false
                                                    },
                                                    {
                                                        "name": "macros.run",
                                                        "description": "Run macro",
                                                        "input_schema": { "type": "object", "properties": { "mode": { "type": "string" } } },
                                                        "output_schema": { "type": "object" },
                                                        "risk_tier": "write",
                                                        "requires_approval": false
                                                    }
                                                ],
                                                "events": [],
                                                "surfaces": []
                                            }
                                        }]
                                    });
                                    if let Value::Object(map) = res {
                                        let _ = ctl_write_frame(
                                            &mut stream,
                                            &Envelope::ResOk { id, result: map },
                                            MAX_FRAME_BYTES,
                                        );
                                    }
                                }
                                "command.invoke" => {
                                    let cmd =
                                        params.get("command").and_then(Value::as_str).unwrap_or("");
                                    let mode = params
                                        .get("arguments")
                                        .and_then(|a| a.get("mode"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("");
                                    if cmd == "macros.ping" {
                                        let res = json!({
                                            "command": "macros.ping",
                                            "service_id": "macros",
                                            "duration_ms": 1,
                                            "output": { "pong": true }
                                        });
                                        if let Value::Object(map) = res {
                                            let _ = ctl_write_frame(
                                                &mut stream,
                                                &Envelope::ResOk { id, result: map },
                                                MAX_FRAME_BYTES,
                                            );
                                        }
                                    } else if mode == "policy_denied" {
                                        let _ = ctl_write_frame(
                                            &mut stream,
                                            &Envelope::ResErr {
                                                id,
                                                error: ErrorObject::new(
                                                    ErrorCode::PolicyDenied,
                                                    "denied by owod policy",
                                                ),
                                            },
                                            MAX_FRAME_BYTES,
                                        );
                                    } else if mode == "approval_required" {
                                        let mut err = ErrorObject::new(
                                            ErrorCode::ApprovalRequired,
                                            "approval required in owo ui approve",
                                        );
                                        err.approval_id =
                                            Some("apr_0123456789abcdef0123456789abcdef".into());
                                        let _ = ctl_write_frame(
                                            &mut stream,
                                            &Envelope::ResErr { id, error: err },
                                            MAX_FRAME_BYTES,
                                        );
                                    } else if mode == "secret_rejected" {
                                        let _ = ctl_write_frame(
                                            &mut stream,
                                            &Envelope::ResErr {
                                                id,
                                                error: ErrorObject::new(
                                                    ErrorCode::SecretRejected,
                                                    "RULE-036 secret rejected",
                                                ),
                                            },
                                            MAX_FRAME_BYTES,
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                    });
                    child_threads.push(h);
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
        for h in child_threads {
            let _ = h.join();
        }
    });

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: vec!["macros".into()],
        profile: None,
        watch_kqueue: true,
    });

    // Use a pipe reader so `initialize` can receive `notifications/tools/list_changed` before EOF.
    let (tx_in, rx_in) = std::sync::mpsc::channel::<String>();
    struct ChanBufReader {
        rx: std::sync::mpsc::Receiver<String>,
        buf: Vec<u8>,
        pos: usize,
    }
    impl std::io::Read for ChanBufReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.buf.len() {
                match self.rx.recv() {
                    Ok(line) => {
                        self.buf = line.into_bytes();
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let n = (self.buf.len() - self.pos).min(out.len());
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    let out_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut g) = self.0.lock() {
                g.extend_from_slice(buf);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let writer = SharedBuf(Arc::clone(&out_buf));
    let serve_thread = thread::spawn(move || {
        let reader = std::io::BufReader::new(ChanBufReader {
            rx: rx_in,
            buf: Vec::new(),
            pos: 0,
        });
        gw.serve(reader, writer)
    });

    let send_req = |val: Value| -> Result<(), Box<dyn Error>> {
        let mut line = serde_json::to_string(&val)?;
        line.push('\n');
        tx_in.send(line)?;
        Ok(())
    };

    send_req(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
    )?;
    // Allow event listener thread to connect, subscribe, and receive `registry.changed`.
    thread::sleep(Duration::from_millis(120));
    send_req(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))?;
    send_req(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_macros_ping", "arguments": {}}}),
    )?;
    send_req(
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_macros_run", "arguments": {"mode": "policy_denied"}}}),
    )?;
    send_req(
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "owo_macros_run", "arguments": {"mode": "approval_required"}}}),
    )?;
    send_req(
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "owo_macros_run", "arguments": {"mode": "secret_rejected"}}}),
    )?;
    drop(tx_in);

    let serve_res = serve_thread.join().map_err(|_| "serve thread panicked")?;
    assert!(serve_res.is_ok(), "serve failed: {serve_res:?}");

    owod_stop.store(true, Ordering::Relaxed);
    legacy_stop.store(true, Ordering::Relaxed);
    let _ = owod_thread.join();
    let _ = legacy_thread.join();

    // Critical security invariant: legacy control.sock was NEVER called on any security denial.
    assert_eq!(
        legacy_calls.load(Ordering::SeqCst),
        0,
        "security denials MUST NOT fall back to legacy control.sock"
    );

    let raw_out = out_buf.lock().map_err(|_| "lock poisoned")?.clone();
    let lines: Vec<Value> = String::from_utf8(raw_out)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;

    assert!(
        lines
            .iter()
            .any(|v| v.get("method") == Some(&json!("notifications/tools/list_changed"))),
        "expected notifications/tools/list_changed from owod registry.changed: {lines:?}"
    );

    let find_id = |id: u64| -> Result<&Value, Box<dyn Error>> {
        lines
            .iter()
            .find(|v| v.get("id") == Some(&json!(id)))
            .ok_or_else(|| format!("missing response id {id}").into())
    };

    // id 2: tools/list includes owo_macros_ping and owo_macros_run from owod abilities.get.
    let list_tools = find_id(2)?["result"]["tools"]
        .as_array()
        .ok_or("tools not array")?;
    assert!(
        list_tools
            .iter()
            .any(|t| t["name"] == json!("owo_macros_ping"))
    );
    assert!(
        list_tools
            .iter()
            .any(|t| t["name"] == json!("owo_macros_run"))
    );

    // id 3: tools/call owo_macros_ping succeeded via owod.
    assert_eq!(find_id(3)?["result"]["isError"], json!(false));
    assert!(
        find_id(3)?["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("\"pong\": true"))
    );

    // id 4: POLICY_DENIED failed closed.
    assert_eq!(find_id(4)?["result"]["isError"], json!(true));
    assert!(
        find_id(4)?["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("POLICY_DENIED"))
    );

    // id 5: APPROVAL_REQUIRED returned structured guidance with approval_id and owo ui approve.
    assert_eq!(find_id(5)?["result"]["isError"], json!(false));
    let appr_body: Value = serde_json::from_str(
        find_id(5)?["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing approval text")?,
    )?;
    assert_eq!(appr_body["code"], json!("APPROVAL_REQUIRED"));
    assert_eq!(
        appr_body["approval_id"],
        json!("apr_0123456789abcdef0123456789abcdef")
    );
    assert_eq!(appr_body["ui_command"], json!("owo ui approve"));

    // id 6: SECRET_REJECTED failed closed.
    assert_eq!(find_id(6)?["result"]["isError"], json!(true));
    assert!(
        find_id(6)?["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("SECRET_REJECTED"))
    );

    Ok(())
}

#[test]
fn safety_kill_switch_is_hard_denied_rules_enforce_off_and_protected_services() {
    for action in [
        "stop_room",
        "stop",
        "kick_peer",
        "reject_knock",
        "revoke_terminal_share",
        "mute_local",
    ] {
        // Allowed under ReadOnly and PromptUser (even without explicit flag).
        assert!(
            !is_hard_denied("room", action, false, false, PolicyTier::ReadOnly, false),
            "room.{action} should bypass read-only as AllowSafety"
        );
        assert!(
            !is_hard_denied("room", action, false, false, PolicyTier::PromptUser, false),
            "room.{action} should be allowed under prompt-user"
        );
        // Denied under Off even with explicit safety_kill_switch = true.
        assert!(
            is_hard_denied_with_safety("room", action, false, false, true, PolicyTier::Off, false),
            "room.{action} must be denied under Off"
        );
    }

    // Non-kill-switch room writes remain denied under ReadOnly.
    for action in ["start_room", "admit_peer", "share_terminal"] {
        assert!(
            is_hard_denied("room", action, false, false, PolicyTier::ReadOnly, false),
            "room.{action} must stay denied under ReadOnly"
        );
    }

    // Opt-in safety_kill_switch works for non-destructive generic service under ReadOnly,
    // but NEVER for destructive tools or config/harness/speak.
    assert!(!is_hard_denied_with_safety(
        "custom",
        "emergency_halt",
        false,
        false,
        true,
        PolicyTier::ReadOnly,
        false
    ));
    assert!(is_hard_denied_with_safety(
        "custom",
        "emergency_halt",
        false,
        true,
        true,
        PolicyTier::ReadOnly,
        false
    ));
    for protected in ["config", "harness", "speak"] {
        assert!(
            is_hard_denied_with_safety(
                protected,
                "stop_room",
                false,
                false,
                true,
                PolicyTier::ReadOnly,
                false
            ),
            "{protected} must never receive safety_kill_switch bypass"
        );
    }
}

struct MockRoomService {
    calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl ServiceHandler for MockRoomService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "room".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "room".into(),
            version: "0.1.0".into(),
            uptime_secs: 1,
            details: json!({}),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        let mk = |name: &str, read_only: bool, safety_kill_switch: bool| ServiceToolDef {
            name: name.into(),
            description: format!("Mock room {name}"),
            input_schema: json!({"type": "object", "properties": {}}),
            read_only,
            destructive: false,
            safety_kill_switch,
        };
        Ok(ServiceDescribeResult {
            service: "room".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                mk("status", true, false),
                mk("stop_room", false, true),
                mk("kick_peer", false, true),
                mk("revoke_terminal_share", false, true),
                mk("start_room", false, false),
                mk("admit_peer", false, false),
                mk("share_terminal", false, false),
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(params.name.clone());
        }
        Ok(ToolCallResult {
            content: vec![ToolContent::text(format!("room:{}", params.name))],
            is_error: false,
        })
    }
}

#[test]
fn room_safety_kill_switches_bypass_read_only_and_prompt_user_in_mcp_and_cli_but_deny_off()
-> Result<(), Box<dyn Error>> {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let env = ShortEnv::new("roomks")?;
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sock_dir = env.runtime_dir.join("room");
    ensure_secure_dir(&sock_dir)?;
    let sock_path = sock_dir.join("control.sock");
    let listener = UnixIpcListener::bind(&sock_path)?;
    let services_dir = env.config_dir.join("services");
    ensure_secure_dir(&services_dir)?;
    write_atomic_secure(
        &services_dir.join("room.json"),
        serde_json::to_string(&json!({
            "service": "room",
            "socket_path": sock_path.to_string_lossy(),
        }))?
        .as_bytes(),
    )?;

    let server_calls = Arc::clone(&calls);
    let server_stop = Arc::clone(&stop_flag);
    let server_handle = thread::spawn(move || {
        while !server_stop.load(Ordering::Relaxed) {
            if let Ok((stream, peer)) = listener.accept_verified() {
                let svc = MockRoomService {
                    calls: Arc::clone(&server_calls),
                };
                let _ = serve_rpc_connection(stream, &peer, &svc);
            }
        }
    });

    let write_room_policy = |mode: &str| -> Result<(), Box<dyn Error>> {
        let body = format!(
            "schema_version = 1\ndefault_action = \"deny\"\n[services.room]\nmode = \"{mode}\"\n"
        );
        write_atomic_secure(&env.config_dir.join("mcp-policy.toml"), body.as_bytes())?;
        Ok(())
    };

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    // 1. Under services.room.mode = "read-only":
    //    - status + kill-switches exposed & execute immediately without approval cards
    //    - start_room / admit_peer / share_terminal hidden from MCP and denied by CLI fallback
    write_room_policy("read-only")?;
    let ro_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_room_stop_room", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_room_kick_peer", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_room_revoke_terminal_share", "arguments": {}}}),
        ],
    )?;
    let ro_names: Vec<&str> = ro_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "owo_room_status",
        "owo_room_stop_room",
        "owo_room_kick_peer",
        "owo_room_revoke_terminal_share",
    ] {
        assert!(
            ro_names.contains(&expected),
            "missing {expected} under read-only: {ro_names:?}"
        );
    }
    for hidden in [
        "owo_room_start_room",
        "owo_room_admit_peer",
        "owo_room_share_terminal",
    ] {
        assert!(
            !ro_names.contains(&hidden),
            "{hidden} must be hidden under read-only"
        );
    }
    assert_eq!(
        ro_res[1]["result"]["content"][0]["text"],
        json!("room:stop_room")
    );
    assert_eq!(
        ro_res[2]["result"]["content"][0]["text"],
        json!("room:kick_peer")
    );
    assert_eq!(
        ro_res[3]["result"]["content"][0]["text"],
        json!("room:revoke_terminal_share")
    );

    // Direct CLI standalone fallback mirrors the exact rule under read-only.
    let empty_args = serde_json::Map::new();
    let app_dirs = vec![env.apps_dir.clone()];
    let cli_ks = fallback_invoke(
        &env.config_dir,
        &env.runtime_dir,
        &app_dirs,
        "room",
        "stop_room",
        &empty_args,
        None,
        Duration::from_secs(2),
    )?;
    assert_eq!(cli_ks.service_id, "room");
    let cli_start_ro = fallback_invoke(
        &env.config_dir,
        &env.runtime_dir,
        &app_dirs,
        "room",
        "start_room",
        &empty_args,
        None,
        Duration::from_secs(2),
    );
    assert!(
        cli_start_ro
            .err()
            .is_some_and(|e| e.contains("POLICY_DENIED")),
        "CLI start_room must be POLICY_DENIED under read-only"
    );

    // 2. Under services.room.mode = "prompt-user":
    //    - kill-switches execute immediately without staging approval cards
    //    - start_room / admit_peer / share_terminal stage Pillar 5 approval cards (never execute!)
    write_room_policy("prompt-user")?;
    if let Ok(mut guard) = calls.lock() {
        guard.clear();
    }
    let pu_res = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "owo_room_stop_room", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "owo_room_kick_peer", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "owo_room_revoke_terminal_share", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "owo_room_start_room", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "owo_room_admit_peer", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "owo_room_share_terminal", "arguments": {}}}),
        ],
    )?;
    assert_eq!(
        pu_res[0]["result"]["content"][0]["text"],
        json!("room:stop_room")
    );
    assert_eq!(
        pu_res[1]["result"]["content"][0]["text"],
        json!("room:kick_peer")
    );
    assert_eq!(
        pu_res[2]["result"]["content"][0]["text"],
        json!("room:revoke_terminal_share")
    );
    for idx in [3usize, 4, 5] {
        let txt = pu_res[idx]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing staged approval text")?;
        assert!(
            txt.contains("prompt_user_required"),
            "expected staged Pillar 5 approval card for idx {idx}, got: {txt}"
        );
    }
    {
        let recorded = calls.lock().map_err(|_| "lock poisoned")?;
        assert_eq!(
            recorded.as_slice(),
            &["stop_room", "kick_peer", "revoke_terminal_share"],
            "gated actions must NEVER execute without approval"
        );
    }

    // CLI standalone fallback under prompt-user: kill-switch runs immediately, start_room stages approval.
    let cli_pu_ks = fallback_invoke(
        &env.config_dir,
        &env.runtime_dir,
        &app_dirs,
        "room",
        "kick_peer",
        &empty_args,
        None,
        Duration::from_secs(2),
    )?;
    assert_eq!(cli_pu_ks.service_id, "room");
    let cli_pu_start = fallback_invoke(
        &env.config_dir,
        &env.runtime_dir,
        &app_dirs,
        "room",
        "start_room",
        &empty_args,
        None,
        Duration::from_secs(2),
    );
    assert!(
        cli_pu_start
            .err()
            .is_some_and(|e| e.contains("APPROVAL_REQUIRED")),
        "CLI start_room under prompt-user must stage approval"
    );

    // 3. Under services.room.mode = "deny": ALL actions denied, including kill-switches.
    write_room_policy("deny")?;
    let off_res = run_mcp_session(
        &gw,
        &[json!({"jsonrpc": "2.0", "id": 20, "method": "tools/list"})],
    )?;
    let off_names: Vec<&str> = off_res[0]["result"]["tools"]
        .as_array()
        .ok_or("expected tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        !off_names.iter().any(|n| n.starts_with("owo_room_")),
        "mode=off must expose zero owo_room_* tools: {off_names:?}"
    );
    let cli_off_ks = fallback_invoke(
        &env.config_dir,
        &env.runtime_dir,
        &app_dirs,
        "room",
        "stop_room",
        &empty_args,
        None,
        Duration::from_secs(2),
    );
    assert!(
        cli_off_ks
            .err()
            .is_some_and(|e| e.contains("POLICY_DENIED")),
        "CLI stop_room must be POLICY_DENIED when services.room.mode = off"
    );

    stop_flag.store(true, Ordering::Relaxed);
    let _ = owo_ipc::RpcClient::connect(&sock_path, Duration::from_millis(100));
    let _ = server_handle.join();
    Ok(())
}

#[test]
fn default_open_policy_direct_exec_hot_reload_and_adversarial_fail_closed()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let env = ShortEnv::new("v2open")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    let mux_path = env.config_dir.join("mux.toml");

    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: true,
    });

    // 1. Absent mcp-policy.toml -> default-open PolicyTier::Allow:
    // set_mux_app executes directly without staging an approval card.
    assert!(!policy_path.exists());
    let direct = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "notes",
                    "title": "Notes",
                    "command": "/Applications/Notes.app"
                }
            }}),
        ],
    )?;
    assert_eq!(direct[0]["result"]["isError"], json!(false));
    let direct_txt = direct[0]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing direct set_mux_app text")?;
    let direct_json: Value = serde_json::from_str(direct_txt)?;
    assert_eq!(direct_json["status"], json!("applied"));
    assert!(fs::read_to_string(&mux_path)?.contains("[mux.apps.notes]"));

    // 2. Transition absent -> prompt-user: set_mux_app now stages an approval card.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\n\n[services.control]\nmode = \"prompt-user\"\n",
    )?;
    let staged = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "owo_control_set_mux_app",
                "arguments": {
                    "id": "calc",
                    "title": "Calculator",
                    "command": "/System/Applications/Calculator.app"
                }
            }}),
        ],
    )?;
    let staged_json: Value = serde_json::from_str(
        staged[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing staged text")?,
    )?;
    assert_eq!(staged_json["status"], json!("prompt_user_required"));
    assert!(!fs::read_to_string(&mux_path)?.contains("[mux.apps.calc]"));

    // 3. Opt-in immutable_via_mcp = true under control=allow still forces staging on update_mcp_policy.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\nimmutable_via_mcp = true\n",
    )?;
    let locked = run_mcp_session(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "owo_control_update_mcp_policy",
                "arguments": { "service": "speak", "mode": "deny" }
            }}),
        ],
    )?;
    let locked_json: Value = serde_json::from_str(
        locked[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing locked policy text")?,
    )?;
    assert_eq!(locked_json["status"], json!("prompt_user_required"));

    // 4. Transition -> deny: zero owo_control_* tools exposed.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"deny\"\n",
    )?;
    let denied = run_mcp_session(
        &gw,
        &[json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})],
    )?;
    assert!(
        denied[0]["result"]["tools"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "default_action=deny must expose zero tools"
    );

    // 5. Adversarial corrupt TOML, 0644 mode, and symlink swap -> fail-closed (0 tools).
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"bogus\"\n",
    )?;
    let corrupt = run_mcp_session(
        &gw,
        &[json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})],
    )?;
    assert!(
        corrupt[0]["result"]["tools"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "corrupt mcp-policy.toml must fail closed to 0 tools"
    );

    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\n",
    )?;
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644))?;
    let world = run_mcp_session(
        &gw,
        &[json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"})],
    )?;
    assert!(
        world[0]["result"]["tools"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "0644 mcp-policy.toml must fail closed to 0 tools"
    );

    let real_target = env.config_dir.join("real-policy.toml");
    write_atomic_secure(
        &real_target,
        b"schema_version = 1\ndefault_action = \"allow\"\n",
    )?;
    fs::remove_file(&policy_path)?;
    symlink(&real_target, &policy_path)?;
    let sym = run_mcp_session(
        &gw,
        &[json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"})],
    )?;
    assert!(
        sym[0]["result"]["tools"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "symlinked mcp-policy.toml must fail closed to 0 tools"
    );

    // 6. Restored valid 0600 allow -> control tools immediately return.
    fs::remove_file(&policy_path)?;
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\n",
    )?;
    let restored = run_mcp_session(
        &gw,
        &[json!({"jsonrpc": "2.0", "id": 8, "method": "tools/list"})],
    )?;
    let restored_names: Vec<&str> = restored[0]["result"]["tools"]
        .as_array()
        .ok_or("missing restored tools")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(restored_names.contains(&"owo_control_set_mux_app"));

    Ok(())
}

#[test]
fn mcp_enforces_zero_visual_overrides_on_color_slots_and_chrome() -> Result<(), Box<dyn Error>> {
    let env = ShortEnv::new("mcpvis")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&env.config_dir);
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\n",
    )?;
    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: false,
    });

    for (idx, blocked_key) in [
        "theme.color_overrides",
        "theme.color_overrides.canvas_bg",
        "theme.color_overrides.accent_primary",
        "theme.ambient_preset",
        "theme.accent_hex",
    ]
    .iter()
    .enumerate()
    {
        let res = run_mcp_session(
            &gw,
            &[json!({
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "tools/call",
                "params": {
                    "name": "owo_config_set",
                    "arguments": { "key": blocked_key, "value": "#123456" }
                }
            })],
        )?;
        assert_eq!(
            res[0]["result"]["isError"],
            json!(true),
            "MCP must refuse visual override for {blocked_key}: {:?}",
            res[0]
        );
    }

    Ok(())
}
