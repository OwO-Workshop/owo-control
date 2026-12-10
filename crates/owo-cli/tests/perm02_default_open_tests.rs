use std::fs;
use std::io::{self, Cursor, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use owo_cli::config_cmd::run_config_command;
use owo_cli::doctor::run_doctor_command;
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::mcp_doctor::run_doctor as run_mcp_doctor;
use owo_cli::ui_api::UiAppState;
use owo_cli::ui_guard::ApiEndpoint;
use owo_config::{ensure_secure_dir, write_atomic_secure};
use owo_ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent, UnixIpcListener, serve_rpc_connection,
};
use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_root(label: &str) -> Result<PathBuf, String> {
    let root = std::env::temp_dir().join(format!(
        "owo-p02-{label}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    Ok(root)
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| io::Error::other("buffer lock poisoned"))?;
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn mcp_list_tools(cfg_dir: PathBuf, rt_dir: PathBuf) -> Result<usize, String> {
    let gateway = McpGateway::new(McpOptions {
        config_dir: cfg_dir,
        runtime_dir: rt_dir,
        profile: None,
        services_filter: Vec::new(),
        watch_kqueue: false,
    });
    let req = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        })
    );
    let out = SharedBuf::default();
    gateway
        .serve(Cursor::new(req.as_bytes()), out.clone())
        .map_err(|e| e.to_string())?;
    let bytes = out
        .0
        .lock()
        .map_err(|_| "lock poisoned".to_string())?
        .clone();
    let line = String::from_utf8(bytes).map_err(|e| e.to_string())?;
    let parsed: Value = serde_json::from_str(line.trim()).map_err(|e| e.to_string())?;
    Ok(parsed["result"]["tools"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0))
}

#[test]
fn mcp_doctor_reports_absent_config_dir_as_healthy_default_open() -> Result<(), String> {
    let root = temp_root("mcp-absent")?;
    let absent_cfg = root.join("nonexistent-config");
    let rt_dir = root.join("runtime");
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;

    let report = run_mcp_doctor(&absent_cfg, &rt_dir);
    assert!(report.config_dir_ok, "absent config dir should be ok");
    assert!(report.policy_valid, "absent policy should be valid allow");
    assert!(
        report.healthy,
        "absent config dir should be healthy default-open; recs={:?}",
        report.recommendations
    );
    assert!(
        report.service_tiers.iter().all(|(_, tier)| tier == "allow"),
        "all services must default to allow: {:?}",
        report.service_tiers
    );

    // Dangling symlink at config_dir MUST fail closed.
    let sym_cfg = root.join("dangling-cfg");
    symlink(root.join("missing-target"), &sym_cfg).map_err(|e| e.to_string())?;
    let sym_report = run_mcp_doctor(&sym_cfg, &rt_dir);
    assert!(!sym_report.config_dir_ok);
    assert!(!sym_report.healthy);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn sim_upgrade_legacy_v1_policy_via_doctor_fix_enables_zero_prompt_mcp() -> Result<(), String> {
    let root = temp_root("sim-upgrade")?;
    let cfg_dir = root.join("config");
    let rt_dir = root.join("runtime");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;

    // Seed a legacy v1 mcp-policy.toml with stale "off" and removed boolean keys.
    let legacy = r#"schema_version = 1
default_action = "off"

[services.control]
mode = "prompt-user"

[services.speak]
mode = "off"
expose_raw_audio = false
"#;
    write_atomic_secure(&cfg_dir.join("mcp-policy.toml"), legacy.as_bytes())
        .map_err(|e| e.to_string())?;

    // Before fix: MCP server fails closed to zero tools.
    assert_eq!(
        mcp_list_tools(cfg_dir.clone(), rt_dir.clone())?,
        0,
        "legacy v1 must fail closed before fix"
    );

    // Run `owo doctor --fix --json`.
    let out = run_doctor_command(
        &cfg_dir,
        &rt_dir,
        &[],
        &["--fix".to_string(), "--json".to_string()],
    )?;
    let parsed_doc: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    assert_eq!(parsed_doc["policy_migration"]["migrated"], json!(true));
    assert_eq!(parsed_doc["mcp"]["policy_valid"], json!(true));
    let backup_str = parsed_doc["policy_migration"]["backup_path"]
        .as_str()
        .ok_or_else(|| "missing backup_path".to_string())?;
    let backup_mode = fs::symlink_metadata(backup_str)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(backup_mode, 0o600);

    // After fix: MCP server exposes tools with zero-prompt default-open policy.
    let tools_after = mcp_list_tools(cfg_dir.clone(), rt_dir.clone())?;
    assert!(
        tools_after > 0,
        "expected MCP tools to be exposed after doctor --fix"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn config_policy_reset_backs_up_and_refuses_symlinks() -> Result<(), String> {
    let root = temp_root("policy-reset")?;
    let cfg_dir = root.join("config");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;

    let locked = "schema_version = 1\ndefault_action = \"deny\"\n";
    write_atomic_secure(&cfg_dir.join("mcp-policy.toml"), locked.as_bytes())
        .map_err(|e| e.to_string())?;

    let out = run_config_command(
        &cfg_dir,
        &[
            "policy".to_string(),
            "reset".to_string(),
            "--json".to_string(),
        ],
    )?;
    let parsed: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    assert_eq!(parsed["migrated"], json!(true));
    assert!(parsed["backup_path"].is_string());

    // Symlinked policy is refused by `owo config policy reset`.
    let sym_dir = root.join("sym-config");
    ensure_secure_dir(&sym_dir).map_err(|e| e.to_string())?;
    let real = sym_dir.join("real.toml");
    write_atomic_secure(&real, locked.as_bytes()).map_err(|e| e.to_string())?;
    symlink(&real, sym_dir.join("mcp-policy.toml")).map_err(|e| e.to_string())?;
    let err = run_config_command(&sym_dir, &["policy".to_string(), "reset".to_string()]);
    assert!(err.is_err(), "symlinked mcp-policy.toml must be refused");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

struct MockHardwareHandler;

impl ServiceHandler for MockHardwareHandler {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "hardware".into(),
            version: "0.3.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            service: "hardware".into(),
            version: "0.3.0".into(),
            status: HealthStatus::Ok,
            uptime_secs: 1,
            details: Value::Null,
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "hardware".into(),
            version: "0.3.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                ServiceToolDef {
                    name: "ping".into(),
                    description: "ping".into(),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                    input_schema: json!({"type": "object"}),
                },
                ServiceToolDef {
                    name: "status".into(),
                    description: "status".into(),
                    read_only: true,
                    destructive: false,
                    safety_kill_switch: false,
                    input_schema: json!({"type": "object"}),
                },
                ServiceToolDef {
                    name: "wipe".into(),
                    description: "wipe".into(),
                    read_only: false,
                    destructive: true,
                    safety_kill_switch: false,
                    input_schema: json!({"type": "object"}),
                },
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        _params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        Ok(ToolCallResult {
            content: vec![ToolContent::text("pong")],
            is_error: false,
        })
    }
}

#[test]
fn ui_api_honors_per_action_allow_override_under_prompt_user() -> Result<(), String> {
    let root = temp_root("ui-prompt")?;
    let cfg_dir = root.join("config");
    let rt_dir = root.join("runtime");
    ensure_secure_dir(&cfg_dir).map_err(|e| e.to_string())?;
    ensure_secure_dir(&rt_dir).map_err(|e| e.to_string())?;

    // Service `hardware` is `prompt-user`, but `ping` is overridden to `allow` and `wipe` to `deny`.
    let policy = r#"schema_version = 1
default_action = "allow"

[services.hardware]
mode = "prompt-user"

[services.hardware.actions]
ping = "allow"
wipe = "deny"
"#;
    write_atomic_secure(&cfg_dir.join("mcp-policy.toml"), policy.as_bytes())
        .map_err(|e| e.to_string())?;

    let hw_dir = rt_dir.join("hardware");
    ensure_secure_dir(&hw_dir).map_err(|e| e.to_string())?;
    let sock_path = hw_dir.join("broker.sock");
    let listener = UnixIpcListener::bind(&sock_path).map_err(|e| e.to_string())?;

    let server_handle = thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((stream, peer)) = listener.accept_verified() {
                let handler = MockHardwareHandler;
                let _ = serve_rpc_connection(stream, &peer, &handler);
            }
        }
    });

    let api = UiAppState::new(cfg_dir.clone(), rt_dir.clone(), Vec::new());

    // 1. `ping` has per-action `allow` override -> MUST execute directly (200 OK, no prompt!).
    let ping_reply = api.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "hardware".into(),
            tool: "ping".into(),
        },
        b"{}",
    );
    assert_eq!(
        ping_reply.status, 200,
        "per-action allow under prompt-user must succeed, got: {}",
        ping_reply.body
    );
    assert_eq!(ping_reply.body["content"][0]["text"], json!("pong"));

    // 2. `status` has no override under `prompt-user` -> MUST stage Micro-Approval Card.
    let status_reply = api.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "hardware".into(),
            tool: "status".into(),
        },
        b"{}",
    );
    assert_eq!(status_reply.status, 200);
    assert_eq!(status_reply.body["status"], json!("prompt_user_required"));
    assert_eq!(status_reply.body["approval_required"], json!(true));

    // 3. `wipe` has per-action `deny` override -> MUST return 403 Forbidden.
    let wipe_reply = api.dispatch_api(
        ApiEndpoint::ServiceCall {
            service: "hardware".into(),
            tool: "wipe".into(),
        },
        b"{}",
    );
    assert_eq!(wipe_reply.status, 403);

    let _ = server_handle.join();
    let _ = fs::remove_dir_all(&root);
    Ok(())
}
