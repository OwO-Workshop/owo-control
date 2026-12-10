use std::error::Error;
use std::fs;
use std::io::{self, Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use owo_cli::install::{InstallPaths, SystemOps, run_uninstall_all};
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::setup::{
    SetupOptions, UpdateOptions, parse_setup_options, render_setup_text, render_update_text,
    run_setup, run_update,
};
use owo_cli::ui_api::UiAppState;
use owo_cli::ui_approvals::{ApprovalDecision, ApprovalStatus, ApprovalStore};
use owo_cli::ui_assets::render_index_html;
use owo_cli::ui_guard::{ApiEndpoint, Method, Request, Route, TransportMode, route};
use owo_config::write_atomic_secure;
use serde_json::{Value, json};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TestSandbox {
    root: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    app_dir: PathBuf,
    bin_dir: PathBuf,
}

impl TestSandbox {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir()
            .join("owo-cli-setup-tests")
            .join(format!("{label}-{}-{id}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let home_dir = root.join("home");
        let config_dir = home_dir.join(".config").join("owo");
        let runtime_dir = home_dir
            .join("Library")
            .join("Application Support")
            .join("owo");
        let app_dir = home_dir.join("Applications");
        let bin_dir = home_dir.join(".local").join("bin");
        let launch_agents = home_dir.join("Library").join("LaunchAgents");

        for dir in [
            &home_dir,
            &config_dir,
            &runtime_dir,
            &app_dir,
            &bin_dir,
            &launch_agents,
        ] {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }

        Ok(Self {
            root,
            home_dir,
            config_dir,
            runtime_dir,
            app_dir,
            bin_dir,
        })
    }

    fn install_paths(&self) -> InstallPaths {
        InstallPaths {
            home_dir: self.home_dir.clone(),
            config_dir: self.config_dir.clone(),
            runtime_dir: self.runtime_dir.clone(),
            app_dirs: vec![self.app_dir.clone()],
            bin_dirs: vec![self.bin_dir.clone()],
            launch_agents_dir: self.home_dir.join("Library").join("LaunchAgents"),
        }
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct MockOps {
    fetch_calls: Mutex<Vec<Vec<String>>>,
    fetch_result: Result<String, String>,
    create_staged_on_fetch: bool,
}

impl MockOps {
    fn ok(output: &str) -> Self {
        Self {
            fetch_calls: Mutex::new(Vec::new()),
            fetch_result: Ok(output.to_string()),
            create_staged_on_fetch: false,
        }
    }

    fn with_staged_artifact(mut self) -> Self {
        self.create_staged_on_fetch = true;
        self
    }

    fn err(msg: &str) -> Self {
        Self {
            fetch_calls: Mutex::new(Vec::new()),
            fetch_result: Err(msg.to_string()),
            create_staged_on_fetch: false,
        }
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.fetch_calls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl SystemOps for MockOps {
    fn run_owo_fetch(&self, args: &[String]) -> Result<String, String> {
        if let Ok(mut g) = self.fetch_calls.lock() {
            g.push(args.to_vec());
        }
        if self.create_staged_on_fetch
            && self.fetch_result.is_ok()
            && let Some(pos) = args.iter().position(|a| a == "--out")
            && let Some(out_path) = args.get(pos + 1)
        {
            fs::write(out_path, b"verified-update-binary").map_err(|e| e.to_string())?;
        }
        self.fetch_result.clone()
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

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        fs::remove_file(path).map_err(|e| e.to_string())
    }

    fn remove_dir_all(&self, path: &Path) -> Result<(), String> {
        fs::remove_dir_all(path).map_err(|e| e.to_string())
    }

    fn rename_atomic(&self, from: &Path, to: &Path) -> Result<(), String> {
        fs::rename(from, to).map_err(|e| e.to_string())
    }

    fn current_uid(&self) -> u32 {
        501
    }
}

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuffer {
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

fn send_mcp_requests(
    gateway: &McpGateway,
    requests: &[Value],
) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut input = String::new();
    for req in requests {
        input.push_str(&serde_json::to_string(req)?);
        input.push('\n');
    }
    let output = SharedBuffer::default();
    gateway.serve(Cursor::new(input.into_bytes()), output.clone())?;
    let bytes = output.0.lock().map_err(|_| "buffer lock poisoned")?.clone();
    let raw = String::from_utf8(bytes)?;
    let mut replies = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        replies.push(serde_json::from_str(line)?);
    }
    Ok(replies)
}

#[test]
fn setup_wizard_dry_run_reports_suites_tcc_agents_and_defaults_auto_updates_off()
-> Result<(), Box<dyn Error>> {
    let sb = TestSandbox::new("setup-dry-run")?;
    let paths = sb.install_paths();
    let ops = MockOps::ok("unused");

    let opts = SetupOptions {
        suite: Some("dev".into()),
        dry_run: true,
        ..SetupOptions::default()
    };
    let report = run_setup(
        &opts,
        &sb.config_dir,
        &sb.runtime_dir,
        std::slice::from_ref(&sb.app_dir),
        &paths,
        &ops,
    )?;

    assert_eq!(report.selected_suite.as_deref(), Some("dev"));
    assert_eq!(report.suites.len(), 3);
    assert!(!report.updates_policy.auto_check);
    assert!(!report.updates_policy.auto_apply);
    assert_eq!(report.tcc_permissions.len(), 3);
    assert!(!report.planned_actions.is_empty());
    assert!(
        ops.calls().is_empty(),
        "setup dry-run must never call owo-fetch"
    );

    let rendered = render_setup_text(&report, false);
    assert!(rendered.contains("OwO Setup Wizard"));
    assert!(rendered.contains("Step 1 — Installed Components"));
    assert!(rendered.contains("Step 2 — Persona Suites"));
    assert!(rendered.contains("Step 3 — macOS TCC Permissions"));
    assert!(rendered.contains("Step 4 — Coding Agent MCP Registration"));
    assert!(rendered.contains("Step 5 — Readiness Summary"));

    // Invalid Persona Suite fails closed.
    let bad_opts = SetupOptions {
        suite: Some("unknown-suite".into()),
        ..SetupOptions::default()
    };
    assert!(
        run_setup(
            &bad_opts,
            &sb.config_dir,
            &sb.runtime_dir,
            std::slice::from_ref(&sb.app_dir),
            &paths,
            &ops,
        )
        .is_err()
    );

    // parse_setup_options handles --ui and --help cleanly.
    let parsed_ui = parse_setup_options(&["--ui".to_string()])?
        .ok_or("expected Some(SetupOptions) for --ui")?;
    assert!(parsed_ui.open_ui);
    assert!(parse_setup_options(&["--help".to_string()])?.is_none());

    Ok(())
}

#[test]
fn update_dry_run_check_and_airgap_fail_closed() -> Result<(), Box<dyn Error>> {
    let sb = TestSandbox::new("update-modes")?;
    let paths = sb.install_paths();

    // 1. Dry-run makes zero Zone B2 owo-fetch calls.
    let dry_ops = MockOps::ok("unused");
    let dry_opts = UpdateOptions {
        component: Some("owo-control".into()),
        dry_run: true,
        ..UpdateOptions::default()
    };
    let dry_report = run_update(
        &dry_opts,
        &sb.config_dir,
        &sb.runtime_dir,
        std::slice::from_ref(&sb.app_dir),
        &paths,
        &dry_ops,
    )?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.items.len(), 1);
    assert_eq!(dry_report.items[0].status, "dry_run_planned");
    assert!(dry_ops.calls().is_empty());
    assert!(render_update_text(&dry_report).contains("dry-run"));

    // 2. Explicit --check delegates to Zone B2 `owo-fetch check-release`.
    let check_ops = MockOps::ok(
        r#"{"repo":"OwO-Workshop/owo-control","latest_tag":"v0.2.0","release_url":"https://github.com/OwO-Workshop/owo-control/releases/tag/v0.2.0"}"#,
    );
    let check_opts = UpdateOptions {
        component: Some("owo-control".into()),
        check_only: true,
        ..UpdateOptions::default()
    };
    let check_report = run_update(
        &check_opts,
        &sb.config_dir,
        &sb.runtime_dir,
        std::slice::from_ref(&sb.app_dir),
        &paths,
        &check_ops,
    )?;
    assert_eq!(check_report.items[0].latest_tag.as_deref(), Some("v0.2.0"));
    assert_eq!(check_report.items[0].status, "update_available");
    assert_eq!(
        check_ops.calls(),
        vec![vec![
            "check-release".to_string(),
            "owo-control".to_string(),
            "--json".to_string()
        ]]
    );

    // 3. Air-gap --from-file Zone B3 update succeeds when verification passes and commits atomically.
    let bundle = sb.home_dir.join("owo-print.owo-pkg");
    fs::write(&bundle, b"fake-bundle")?;
    let dest = sb.bin_dir.join("owo-print");
    let airgap_ops = MockOps::ok("verified [air-gap-file]").with_staged_artifact();
    let airgap_opts = UpdateOptions {
        component: Some("owo-print".into()),
        from_file: Some(bundle.clone()),
        sha256: Some("a".repeat(64)),
        output_path: Some(dest.clone()),
        ..UpdateOptions::default()
    };
    let airgap_report = run_update(
        &airgap_opts,
        &sb.config_dir,
        &sb.runtime_dir,
        std::slice::from_ref(&sb.app_dir),
        &paths,
        &airgap_ops,
    )?;
    assert_eq!(airgap_report.items[0].status, "updated_verified");
    assert_eq!(airgap_report.items[0].zone_mode, "zone-b3-air-gap");
    assert_eq!(fs::read(&dest)?, b"verified-update-binary");

    // 4. Air-gap Zone B3 verification failure fails closed and never overwrites destination.
    let fail_ops = MockOps::err("SHA-256 mismatch");
    let fail_opts = UpdateOptions {
        component: Some("owo-print".into()),
        from_file: Some(bundle),
        sha256: Some("b".repeat(64)),
        output_path: Some(dest.clone()),
        ..UpdateOptions::default()
    };
    let err = run_update(
        &fail_opts,
        &sb.config_dir,
        &sb.runtime_dir,
        std::slice::from_ref(&sb.app_dir),
        &paths,
        &fail_ops,
    );
    assert!(err.is_err());
    assert_eq!(fs::read(&dest)?, b"verified-update-binary");

    Ok(())
}

#[test]
fn uninstall_all_dry_run_orders_owo_control_last() -> Result<(), Box<dyn Error>> {
    let sb = TestSandbox::new("uninstall-all")?;
    let paths = sb.install_paths();
    let ops = MockOps::ok("unused");

    let reports = run_uninstall_all(false, true, &paths, &ops)?;
    assert_eq!(
        reports.len(),
        owo_cli::ui_approvals::allowed_components().len()
    );
    assert!(reports.len() >= 10);
    assert!(reports.iter().any(|r| r.component == "owo-room"));
    assert_eq!(
        reports.last().map(|r| r.component.as_str()),
        Some("owo-control")
    );
    assert!(reports.iter().all(|r| r.dry_run && r.tier == 1));
    Ok(())
}

#[test]
fn ui_setup_surface_and_api_setup_status_work_under_strict_csp() -> Result<(), Box<dyn Error>> {
    let sb = TestSandbox::new("ui-setup")?;

    // Guard routes `/setup` and `/api/setup/status`.
    let mode = TransportMode::UnixSocket;
    let page_route = route(
        &Request {
            method: Method::Get,
            target: "/setup",
            host_header: None,
            origin_header: None,
            token_header: None,
            content_length_header: None,
            has_transfer_encoding: false,
        },
        mode,
    );
    assert_eq!(
        page_route,
        Ok(Route::Index {
            surface: "setup".to_string()
        })
    );

    let api_route = route(
        &Request {
            method: Method::Get,
            target: "/api/setup/status",
            host_header: None,
            origin_header: None,
            token_header: None,
            content_length_header: None,
            has_transfer_encoding: false,
        },
        mode,
    );
    assert_eq!(
        api_route,
        Ok(Route::Api {
            endpoint: ApiEndpoint::SetupStatus,
            body_length: 0
        })
    );

    let html = render_index_html("setup", "owo_brass");
    assert!(html.contains("data-owo-surface=\"setup\""));
    assert!(html.contains("Setup Wizard"));
    assert!(!html.contains("style="));

    let state = UiAppState::new(
        sb.config_dir.clone(),
        sb.runtime_dir.clone(),
        vec![sb.app_dir.clone()],
    );
    let reply = state.dispatch_api(ApiEndpoint::SetupStatus, b"");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["updates_policy"]["auto_check"], json!(false));
    assert_eq!(reply.body["updates_policy"]["auto_apply"], json!(false));
    assert!(reply.body["suites"].is_array());
    assert!(reply.body["components"].is_array());
    Ok(())
}

#[test]
fn mcp_exposes_setup_update_and_uninstall_with_pillar5_micro_approvals()
-> Result<(), Box<dyn Error>> {
    let sb = TestSandbox::new("mcp-setup-update")?;
    let policy = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"
"#;
    write_atomic_secure(&sb.config_dir.join("mcp-policy.toml"), policy.as_bytes())?;

    let gw = McpGateway::new(McpOptions {
        config_dir: sb.config_dir.clone(),
        runtime_dir: sb.runtime_dir.clone(),
        services_filter: Vec::new(),
        profile: None,
        watch_kqueue: false,
    });

    let replies = send_mcp_requests(
        &gw,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "owo_control_setup_status", "arguments": {"suite": "maker"}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "owo_control_check_updates", "arguments": {"component": "owo-control"}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "owo_control_apply_update", "arguments": {"component": "owo-mux", "version": "v0.3.0"}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "owo_control_uninstall_component", "arguments": {"component": "owo-speak", "purge_data": false}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "owo_control_uninstall_component", "arguments": {"component": "owo-speak", "purge_data": true}}}),
        ],
    )?;

    let tools = replies[0]["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?;
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "owo_control_setup_status",
        "owo_control_check_updates",
        "owo_control_apply_update",
        "owo_control_uninstall_component",
    ] {
        assert!(names.contains(&expected), "missing MCP tool {expected}");
    }

    // Read-only setup_status returns structured JSON.
    let setup_text = replies[1]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing setup_status text")?;
    let setup_val: Value = serde_json::from_str(setup_text)?;
    assert_eq!(setup_val["selected_suite"], json!("maker"));

    // Read-only check_updates defaults to offline dry-run.
    let check_text = replies[2]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing check_updates text")?;
    let check_val: Value = serde_json::from_str(check_text)?;
    assert_eq!(check_val["dry_run"], json!(true));
    assert_eq!(check_val["items"][0]["status"], json!("dry_run_planned"));

    // apply_update stages a Micro-Approval Card (never silently applies).
    let update_text = replies[3]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing apply_update text")?;
    let update_val: Value = serde_json::from_str(update_text)?;
    assert_eq!(update_val["status"], json!("prompt_user_required"));
    let update_id = update_val["approval_id"]
        .as_str()
        .ok_or("missing update approval_id")?;

    // Tier-1 uninstall stages a non-high-risk card; Tier-2 purge stages a high-risk card.
    let t1_text = replies[4]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing tier-1 uninstall text")?;
    let t1_val: Value = serde_json::from_str(t1_text)?;
    assert_eq!(t1_val["status"], json!("prompt_user_required"));
    assert_eq!(t1_val["card"]["high_risk"], json!(false));

    let t2_text = replies[5]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing tier-2 uninstall text")?;
    let t2_val: Value = serde_json::from_str(t2_text)?;
    assert_eq!(t2_val["status"], json!("prompt_user_required"));
    assert_eq!(t2_val["card"]["high_risk"], json!(true));
    let t2_id = t2_val["approval_id"]
        .as_str()
        .ok_or("missing tier-2 approval_id")?;

    // Approving cards via ApprovalStore resolves cleanly.
    let store = ApprovalStore::new(sb.runtime_dir.join("approvals"));
    let resolved_update = store.resolve(update_id, ApprovalDecision::Approve, &sb.config_dir)?;
    assert_eq!(resolved_update.status, ApprovalStatus::Approved);
    let resolved_t2 = store.resolve(t2_id, ApprovalDecision::Deny, &sb.config_dir)?;
    assert_eq!(resolved_t2.status, ApprovalStatus::Denied);

    Ok(())
}
