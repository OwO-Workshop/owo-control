use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use owo_cli::ui_api::UiAppState;
use owo_cli::ui_assets::{embedded_asset, render_index_html};
use owo_cli::ui_guard::{
    Method, Request, Route, STRICT_CSP, TransportMode, UiSurface, UiTarget, route,
};
use owo_cli::ui_http::{UiLoopbackServer, UiUnixServer};
use owo_config::{ConfigFile, ensure_secure_dir, write_atomic_secure};
use owo_ipc::{
    HealthResult, HealthStatus, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent, UnixIpcListener, serve_rpc_connection,
};
use serde_json::{Value, json};

struct PrintTestEnv {
    root: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    apps_dir: PathBuf,
}

impl PrintTestEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("up{tag}{}{id}", std::process::id() % 10000));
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

    fn ui_state(&self) -> UiAppState {
        UiAppState::new(
            self.config_dir.clone(),
            self.runtime_dir.clone(),
            vec![self.apps_dir.clone()],
        )
    }

    fn write_mcp_policy(&self, toml_body: &str) -> Result<(), Box<dyn Error>> {
        write_atomic_secure(
            &ConfigFile::mcp_policy().path_in(&self.config_dir),
            toml_body.as_bytes(),
        )?;
        Ok(())
    }
}

impl Drop for PrintTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct FakePrintService {
    calls: Arc<Mutex<Vec<(String, Value)>>>,
}

impl FakePrintService {
    fn tool_def(name: &str, read_only: bool, destructive: bool) -> ServiceToolDef {
        ServiceToolDef {
            name: name.to_string(),
            description: format!("Fake {name} tool"),
            input_schema: json!({ "type": "object" }),
            read_only,
            destructive,
        }
    }
}

impl ServiceHandler for FakePrintService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, owo_ipc::IpcError> {
        Ok(PingResult {
            ok: true,
            service: "print".to_string(),
            version: "0.4.0".to_string(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, owo_ipc::IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "print".to_string(),
            version: "0.4.0".to_string(),
            uptime_secs: 10,
            details: json!({}),
        })
    }

    fn describe(
        &self,
        _peer: &PeerCredentials,
    ) -> Result<ServiceDescribeResult, owo_ipc::IpcError> {
        Ok(ServiceDescribeResult {
            service: "print".to_string(),
            version: "0.4.0".to_string(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                Self::tool_def("owo_print_list_printers", true, false),
                Self::tool_def("owo_print_get_status", true, false),
                Self::tool_def("owo_print_get_ams_vortek", true, false),
                Self::tool_def("owo_print_get_camera_frame", true, false),
                Self::tool_def("owo_print_list_slices", true, false),
                Self::tool_def("owo_print_get_plate_preview", true, false),
                Self::tool_def("owo_print_upload_and_start_print", false, false),
                Self::tool_def("owo_print_pause_print", false, false),
                Self::tool_def("owo_print_resume_print", false, false),
                Self::tool_def("owo_print_stop_print", false, false),
                Self::tool_def("owo_print_list_approvals", true, false),
                Self::tool_def("owo_print_queue_list", true, false),
                Self::tool_def("owo_print_queue_add", false, false),
                Self::tool_def("owo_print_queue_remove", false, false),
                Self::tool_def("owo_print_queue_reorder", false, false),
                Self::tool_def("owo_print_queue_start_next", false, false),
                Self::tool_def("owo_print_queue_confirm_plate_cleared", false, false),
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, owo_ipc::IpcError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push((params.name.clone(), params.arguments.clone()));
        }

        let payload = match params.name.as_str() {
            "owo_print_list_printers" => json!({
                "printers": [
                    {
                        "id": "h2c-desk",
                        "name": "H2C Desk",
                        "model": "bambu_h2c",
                        "backend": "bambu-lan",
                        "default": true,
                        "backend_registered": true,
                        "gcode_state": "RUNNING"
                    }
                ]
            }),
            "owo_print_get_status" => json!({
                "gcode_state": "RUNNING",
                "status_pill": "alert",
                "print_percent": 42,
                "remaining_minutes": 18,
                "layer_num": 54,
                "total_layer_num": 120,
                "subtask_name": "bracket_v2.gcode.3mf",
                "bed_temp_c": 55.0,
                "bed_target_temp_c": 55.0,
                "chamber_temp_c": 31.0,
                "chamber_target_temp_c": 35.0,
                "active_extruder": 0,
                "nozzles": [
                    { "index": 0, "is_active": true, "temp_c": 219.5, "target_temp_c": 220.0, "diameter_mm": 0.4 }
                ],
                "filament_runout": false,
                "spaghetti_detected": true,
                "alert_banners": [
                    {
                        "kind": "spaghetti_detected",
                        "severity": "critical",
                        "title": "Spaghetti defect detected",
                        "message": "AI vision detected a possible spaghetti print defect."
                    }
                ],
                "thermal_history": [
                    { "timestamp_unix_ms": 1700000000000u64, "nozzle_c": 215.0, "nozzle_target_c": 220.0, "bed_c": 54.0, "bed_target_c": 55.0, "chamber_c": 30.0, "chamber_target_c": 35.0 },
                    { "timestamp_unix_ms": 1700000005000u64, "nozzle_c": 219.5, "nozzle_target_c": 220.0, "bed_c": 55.0, "bed_target_c": 55.0, "chamber_c": 31.0, "chamber_target_c": 35.0 }
                ],
                "telemetry_age_ms": 250
            }),
            "owo_print_get_ams_vortek" => json!({
                "printer_id": "h2c-desk",
                "active_extruder": 0,
                "ams_units": [
                    {
                        "id": 0,
                        "humidity": 2,
                        "temp_c": 26.5,
                        "trays": [
                            { "id": 0, "material": "PLA", "color_rgba": "FFFFFFFF", "remain_percent": 82 }
                        ]
                    }
                ],
                "vt_tray": null,
                "vortek": null
            }),
            "owo_print_get_camera_frame" => json!({
                "printer_id": "h2c-desk",
                "content_type": "image/jpeg",
                "data_url": "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2Q==",
                "width": 320,
                "height": 180,
                "captured_at": "2026-12-07T19:00:00Z"
            }),
            "owo_print_list_slices" => json!({
                "slices": [
                    {
                        "name": "bracket_v2.gcode.3mf",
                        "size_bytes": 184320,
                        "modified_at": "2026-12-07T18:55:00Z"
                    }
                ]
            }),
            "owo_print_get_plate_preview" => json!({
                "file": "bracket_v2.gcode.3mf",
                "plate_count": 1,
                "plate": {
                    "index": 1,
                    "layer_count": 120,
                    "prediction_secs": 2400,
                    "weight_grams": 34.2,
                    "object_count": 2,
                    "nozzle_diameters": [0.4],
                    "gcode_nozzle_temp_c": 220.0,
                    "gcode_bed_temp_c": 55.0,
                    "filaments": [
                        { "id": 1, "type": "PLA", "color": "#FFFFFF", "used_g": 34.2, "used_m": 11.4 }
                    ]
                },
                "thumbnail": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
                "warnings": []
            }),
            "owo_print_upload_and_start_print" => json!({
                "approval_id": "apr-print-1",
                "status": "pending",
                "tool": "owo_print_upload_and_start_print",
                "expires_at_secs": 1800000120u64,
                "remaining_secs": 120
            }),
            "owo_print_pause_print" => json!({
                "approval_id": "apr-pause-1",
                "status": "pending",
                "tool": "owo_print_pause_print",
                "expires_at_secs": 1800000120u64,
                "remaining_secs": 120
            }),
            "owo_print_resume_print" => json!({
                "approval_id": "apr-resume-1",
                "status": "pending",
                "tool": "owo_print_resume_print",
                "expires_at_secs": 1800000120u64,
                "remaining_secs": 120
            }),
            "owo_print_stop_print" => json!({
                "approval_id": "apr-stop-1",
                "status": "pending",
                "tool": "owo_print_stop_print",
                "danger": true,
                "expires_at_secs": 1800000120u64,
                "remaining_secs": 120
            }),
            "owo_print_list_approvals" => json!({
                "approvals": [
                    {
                        "approval_id": "apr-print-1",
                        "status": "pending",
                        "tool": "owo_print_upload_and_start_print",
                        "summary": "Upload and start bracket_v2.gcode.3mf on h2c-desk",
                        "danger": false,
                        "printer": { "id": "h2c-desk", "name": "H2C Desk", "model": "bambu_h2c" },
                        "ams_mapping_diff": [
                            {
                                "filament_index": 1,
                                "target_slot": "ams0:0",
                                "ams_id": 0,
                                "slot_id": 0,
                                "expected_material": "PLA",
                                "expected_color": "#FFFFFF",
                                "loaded_material": "PETG",
                                "loaded_color": "000000FF",
                                "remain_percent": 75,
                                "status": "mismatch",
                                "summary": "Filament 1 -> ams0:0: expects PLA, loaded PETG"
                            }
                        ],
                        "has_ams_mismatch": true,
                        "expires_at": "2026-12-07T19:05:00Z",
                        "expires_at_secs": 1800000120u64,
                        "remaining_secs": 95,
                        "can_agent_self_approve": false
                    }
                ]
            }),
            "owo_print_queue_list" => json!({
                "plates": {
                    "h2c-desk": { "state": "awaiting_plate_clear" }
                },
                "jobs": [
                    {
                        "id": "job-1",
                        "printer_id": "h2c-desk",
                        "title": "bracket_v2.gcode.3mf",
                        "file_path": "prints/bracket_v2.gcode.3mf",
                        "position": 1
                    }
                ]
            }),
            "owo_print_queue_add" => json!({
                "job_id": "job-2",
                "printer_id": params.arguments["printer_id"].as_str().unwrap_or("h2c-desk"),
                "title": params.arguments["title"].as_str().unwrap_or("lid.gcode.3mf"),
                "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
            }),
            "owo_print_queue_reorder" => json!({
                "job_id": params.arguments["job_id"].as_str().unwrap_or("job-2"),
                "position": params.arguments["position"].as_u64().unwrap_or(1)
            }),
            "owo_print_queue_remove" => json!({
                "removed": {
                    "id": params.arguments["job_id"].as_str().unwrap_or("job-2"),
                    "printer_id": "h2c-desk",
                    "title": "lid.gcode.3mf"
                }
            }),
            "owo_print_queue_start_next" => json!({
                "approval_id": "apr-qstart-1",
                "status": "pending",
                "expires_at_secs": 1800000120u64,
                "remaining_secs": 120
            }),
            "owo_print_queue_confirm_plate_cleared" => json!({
                "approval_id": "apr-qclear-1",
                "status": "pending",
                "expires_at_secs": 1800000120u64,
                "remaining_secs": 120
            }),
            other => {
                return Err(owo_ipc::IpcError::Rpc {
                    code: -32601,
                    message: format!("unknown tool '{other}'"),
                });
            }
        };

        Ok(ToolCallResult {
            content: vec![ToolContent::text(payload.to_string())],
            is_error: false,
        })
    }
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Result<Value, Box<dyn Error>> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

fn send_unix_request(socket: &Path, raw: &str) -> Result<HttpResp, Box<dyn Error>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(raw.as_bytes())?;
    stream.flush()?;

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing HTTP header terminator")?;
    let head = String::from_utf8(buf[..split].to_vec())?;
    let body = buf[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status code")?
        .parse()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(HttpResp {
        status,
        headers,
        body,
    })
}

fn post_svc(ui_sock: &Path, action: &str, body: &Value) -> Result<Value, Box<dyn Error>> {
    let body_str = serde_json::to_string(body)?;
    let resp = send_unix_request(
        ui_sock,
        &format!(
            "POST /api/svc/print/{action} HTTP/1.1\r\nHost: owo-ui\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        ),
    )?;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(resp.header("content-security-policy"), Some(STRICT_CSP));
    let envelope = resp.json()?;
    let text = envelope["content"][0]["text"]
        .as_str()
        .ok_or("missing content[0].text in service RPC reply")?;
    Ok(serde_json::from_str(text)?)
}

#[test]
fn print_route_target_and_loopback_url() -> Result<(), Box<dyn Error>> {
    let target = UiTarget::parse("print/h2c-desk")?;
    assert_eq!(target.surface, UiSurface::Print);
    assert_eq!(target.path.as_deref(), Some("h2c-desk"));
    assert_eq!(target.to_arg(), "print/h2c-desk");

    let env = PrintTestEnv::new("rt")?;
    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?;
    let url = server.url_for_target(UiSurface::Print, Some("h2c-desk"));
    assert!(
        url.starts_with(&format!("http://127.0.0.1:{}/print#t=", server.port())),
        "unexpected loopback url: {url}"
    );
    assert!(
        url.ends_with("/h2c-desk"),
        "expected /h2c-desk subpath fragment in url: {url}"
    );

    let req_unix = Request {
        method: Method::Get,
        target: "/print",
        host_header: Some("owo-ui"),
        origin_header: Some("owo-ui://print"),
        token_header: None,
        content_length_header: None,
        has_transfer_encoding: false,
    };
    assert_eq!(
        route(&req_unix, TransportMode::UnixSocket),
        Ok(Route::Index {
            surface: UiSurface::Print
        })
    );
    Ok(())
}

#[test]
fn print_service_rpc_over_unix_server_covers_dashboard_and_print_08d_contract()
-> Result<(), Box<dyn Error>> {
    let env = PrintTestEnv::new("rpc")?;
    env.write_mcp_policy(
        "schema_version = 1\ndefault_action = \"off\"\n[services.print]\nmode = \"allow\"\n",
    )?;

    let print_sock = env.runtime_dir.join("print").join("control.sock");
    let listener = UnixIpcListener::bind(&print_sock)?;
    let calls = Arc::new(Mutex::new(Vec::new()));
    let handler = FakePrintService {
        calls: Arc::clone(&calls),
    };
    let expected_calls = 12;
    let print_handle = thread::spawn(move || {
        for _ in 0..expected_calls {
            if let Ok((stream, peer)) = listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &handler);
            }
        }
    });

    let ui_sock = env.runtime_dir.join("ui.sock");
    let ux_server = UiUnixServer::bind(&ui_sock, env.ui_state(), Duration::from_secs(10))?;
    let ux_handle = thread::spawn(move || ux_server.serve());

    let fleet = post_svc(&ui_sock, "list_printers", &json!({}))?;
    assert_eq!(fleet["printers"][0]["id"], "h2c-desk");

    let status = post_svc(&ui_sock, "get_status", &json!({ "printer_id": "h2c-desk" }))?;
    assert_eq!(status["status_pill"], "alert");
    assert_eq!(status["spaghetti_detected"], true);
    assert_eq!(status["alert_banners"][0]["kind"], "spaghetti_detected");
    assert_eq!(status["thermal_history"].as_array().map(Vec::len), Some(2));

    let ams = post_svc(
        &ui_sock,
        "get_ams_vortek",
        &json!({ "printer_id": "h2c-desk" }),
    )?;
    assert_eq!(ams["ams_units"][0]["trays"][0]["material"], "PLA");

    let cam = post_svc(
        &ui_sock,
        "get_camera_frame",
        &json!({ "printer_id": "h2c-desk" }),
    )?;
    assert!(
        cam["data_url"]
            .as_str()
            .is_some_and(|u| u.starts_with("data:image/jpeg;base64,"))
    );

    let slices = post_svc(&ui_sock, "list_slices", &json!({}))?;
    assert_eq!(slices["slices"][0]["name"], "bracket_v2.gcode.3mf");

    let preview = post_svc(
        &ui_sock,
        "get_plate_preview",
        &json!({ "slice_name": "bracket_v2.gcode.3mf", "printer_id": "h2c-desk" }),
    )?;
    assert_eq!(preview["plate"]["layer_count"], 120);

    let stop = post_svc(&ui_sock, "stop_print", &json!({ "printer_id": "h2c-desk" }))?;
    assert_eq!(stop["approval_id"], "apr-stop-1");
    assert_eq!(stop["danger"], true);

    let approvals = post_svc(&ui_sock, "list_approvals", &json!({}))?;
    assert_eq!(approvals["approvals"][0]["has_ams_mismatch"], true);
    assert_eq!(
        approvals["approvals"][0]["ams_mapping_diff"][0]["status"],
        "mismatch"
    );
    assert_eq!(approvals["approvals"][0]["remaining_secs"], 95);

    let queue = post_svc(&ui_sock, "queue_list", &json!({ "printer_id": "h2c-desk" }))?;
    assert_eq!(queue["jobs"][0]["id"], "job-1");

    let q_add = post_svc(
        &ui_sock,
        "queue_add",
        &json!({ "file_path": "prints/lid.gcode.3mf", "printer_id": "h2c-desk", "title": "Lid" }),
    )?;
    assert_eq!(q_add["job_id"], "job-2");

    let q_reorder = post_svc(
        &ui_sock,
        "queue_reorder",
        &json!({ "job_id": "job-2", "position": 1 }),
    )?;
    assert_eq!(q_reorder["position"], 1);

    let q_remove = post_svc(&ui_sock, "queue_remove", &json!({ "job_id": "job-2" }))?;
    assert_eq!(q_remove["removed"]["id"], "job-2");

    let r_bye = send_unix_request(
        &ui_sock,
        "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    assert_eq!(r_bye.status, 200);
    ux_handle.join().map_err(|_| "unix server panicked")??;
    print_handle.join().map_err(|_| "fake print panicked")?;

    let recorded = calls.lock().map_err(|_| "mutex poisoned")?;
    assert_eq!(recorded.len(), expected_calls);
    Ok(())
}

#[test]
fn embedded_print_ui_assets_strict_csp_and_contract() -> Result<(), Box<dyn Error>> {
    let html = render_index_html(UiSurface::Print, "owo_brass");
    assert!(html.contains(r#"data-owo-surface="print""#));
    assert!(!html.contains("style="));
    assert!(!html.contains("<style"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));

    let css = std::str::from_utf8(embedded_asset("app.css").ok_or("missing app.css")?.bytes)?;
    for selector in [
        ".owo-print-camera",
        ".owo-print-alert",
        ".owo-print-sparkline",
        ".owo-print-ams-grid",
        ".owo-print-diff-row",
        ".owo-print-next-job",
    ] {
        assert!(css.contains(selector), "missing CSS selector {selector}");
    }
    assert!(!css.contains("http://"));
    assert!(!css.contains("https://"));

    let js = std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;
    for required in [
        "/api/svc/print/",
        "list_printers",
        "get_status",
        "get_ams_vortek",
        "get_camera_frame",
        "pause_print",
        "resume_print",
        "stop_print",
        "list_slices",
        "get_plate_preview",
        "upload_and_start_print",
        "list_approvals",
        "queue_list",
        "queue_add",
        "queue_remove",
        "queue_reorder",
        "queue_start_next",
        "queue_confirm_plate_cleared",
        "thermal_history",
        "alert_banners",
        "ams_mapping_diff",
        "remaining_secs",
    ] {
        assert!(
            js.contains(required),
            "app.js missing print token: {required}"
        );
    }
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("eval("));
    assert!(!js.contains(".style."));
    assert!(!js.contains("setAttribute('style'"));
    assert!(!js.contains("http://"));
    assert!(!js.contains("https://"));
    Ok(())
}

#[test]
fn app_js_print_dashboard_controls_slices_and_approvals_runtime_behavior()
-> Result<(), Box<dyn Error>> {
    if Command::new("node").arg("--version").output().is_err() {
        return Ok(());
    }

    let js = std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;
    let env = PrintTestEnv::new("js")?;
    let harness_path = env.root.join("harness.mjs");
    let app_path = env.root.join("app.js");
    fs::write(&app_path, js)?;

    let harness = r#"
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const appSource = fs.readFileSync(process.argv[2], 'utf8');

class FakeClassList {
  constructor(el) { this.el = el; }
  _parts() { return (this.el.className || '').split(/\s+/).filter(Boolean); }
  add(...names) {
    const set = new Set(this._parts());
    for (const n of names) set.add(n);
    this.el.className = Array.from(set).join(' ');
  }
  remove(...names) {
    const set = new Set(this._parts());
    for (const n of names) set.delete(n);
    this.el.className = Array.from(set).join(' ');
  }
  contains(name) { return this._parts().includes(name); }
  toggle(name, force) {
    const has = this.contains(name);
    const next = force === undefined ? !has : Boolean(force);
    if (next) this.add(name); else this.remove(name);
    return next;
  }
}

class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.src = '';
    this.disabled = false;
    this.children = [];
    this.attrs = {};
    this.dataset = {};
    this.listeners = {};
    this.parentNode = null;
    this.classList = new FakeClassList(this);
  }
  get firstChild() { return this.children[0] || null; }
  get isConnected() { return true; }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k.startsWith('data-')) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = String(v);
    }
  }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  addEventListener(type, fn) {
    if (!this.listeners[type]) this.listeners[type] = [];
    this.listeners[type].push(fn);
  }
  dispatch(type, ev = {}) {
    for (const fn of (this.listeners[type] || [])) fn(ev);
  }
  findAll(pred, out = []) {
    if (pred(this)) out.push(this);
    for (const c of this.children) c.findAll(pred, out);
    return out;
  }
}

const byId = {
  'owo-nav': new FakeElement('nav'),
  'owo-main': new FakeElement('main'),
  'owo-transport-pill': new FakeElement('span'),
  'owo-refresh-btn': new FakeElement('button'),
  'owo-close-btn': new FakeElement('button'),
};

const docListeners = {};
const winListeners = {};
const intervals = new Map();
const timeouts = new Map();
let nextTimerId = 1;
const toasts = [];
const rpcCalls = [];
const confirmCalls = [];
let confirmDecision = false;

const document = {
  documentElement: new FakeElement('html'),
  createElement: (tag) => new FakeElement(tag),
  getElementById: (id) => byId[id] || null,
  addEventListener: (t, fn) => { (docListeners[t] ||= []).push(fn); },
};
document.documentElement.dataset.owoSurface = 'print';
document.documentElement.dataset.owoTheme = 'owo_brass';

function wrapRpc(obj) {
  return { content: [{ type: 'text', text: JSON.stringify(obj) }], is_error: false };
}

const storage = new Map();
const windowObj = {
  location: {
    pathname: '/print',
    hash: '#t=0123456789abcdef0123456789abcdef/h2c-desk',
  },
  history: {
    replaceState(_s, _t, url) {
      const idx = url.indexOf('#');
      windowObj.location.hash = idx >= 0 ? url.slice(idx) : '';
    },
  },
  sessionStorage: {
    setItem: (k, v) => storage.set(k, v),
    getItem: (k) => storage.get(k) || null,
  },
  addEventListener: (t, fn) => { (winListeners[t] ||= []).push(fn); },
  navigator: {
    clipboard: { writeText: async () => {} },
  },
  OwOUI: {
    setToken: () => {},
    getToken: () => '0123456789abcdef0123456789abcdef',
    transport: () => 'loopback',
    applyTheme: (p) => p,
    toast: (msg, kind) => toasts.push({ msg, kind }),
    confirmApproval: async (cfg) => {
      confirmCalls.push(cfg);
      return confirmDecision;
    },
    async call(path, body) {
      if (path === '/api/theme') return { active_preset: 'owo_brass', presets: [] };
      if (path === '/api/status') return { discovery: { sockets: [] } };
      if (path === '/api/config') return { effective: { theme: { preset: 'owo_brass' } }, diagnostics: [] };
      if (path === '/api/mux/apps') return { apps: {} };
      if (path === '/api/mcp/doctor') return { overall_ok: true, policy_valid: true, service_tiers: [] };
      if (path === '/api/approve/list') return { approvals: [] };
      if (path.startsWith('/api/svc/print/')) {
        const action = path.slice('/api/svc/print/'.length);
        rpcCalls.push({ action, body });
        switch (action) {
          case 'list_printers':
            return wrapRpc({
              printers: [
                { id: 'x1c-lab', name: 'X1C Lab', model: 'bambu_x1c', backend: 'bambu-lan', default: true, gcode_state: 'IDLE' },
                { id: 'h2c-desk', name: 'H2C Desk', model: 'bambu_h2c', backend: 'bambu-lan', default: false, gcode_state: 'RUNNING' },
              ],
            });
          case 'get_status':
            return wrapRpc({
              gcode_state: 'RUNNING',
              status_pill: 'alert',
              print_percent: 64,
              remaining_minutes: 12,
              layer_num: 80,
              total_layer_num: 125,
              subtask_name: 'gearbox.gcode.3mf',
              bed_temp_c: 55.0,
              bed_target_temp_c: 55.0,
              chamber_temp_c: 32.0,
              chamber_target_temp_c: 35.0,
              active_extruder: 0,
              nozzles: [{ index: 0, is_active: true, temp_c: 220.0, target_temp_c: 220.0, diameter_mm: 0.4 }],
              filament_runout: true,
              spaghetti_detected: true,
              alert_banners: [
                { kind: 'spaghetti_detected', severity: 'critical', title: 'Spaghetti defect detected', message: 'Check bed immediately.' },
                { kind: 'filament_runout', severity: 'warning', title: 'Filament runout detected', message: 'Load a replacement spool.' },
              ],
              thermal_history: [
                { timestamp_unix_ms: 1700000000000, nozzle_c: 210.0, nozzle_target_c: 220.0, bed_c: 50.0, bed_target_c: 55.0, chamber_c: 29.0, chamber_target_c: 35.0 },
                { timestamp_unix_ms: 1700000005000, nozzle_c: 215.0, nozzle_target_c: 220.0, bed_c: 53.0, bed_target_c: 55.0, chamber_c: 31.0, chamber_target_c: 35.0 },
                { timestamp_unix_ms: 1700000010000, nozzle_c: 220.0, nozzle_target_c: 220.0, bed_c: 55.0, bed_target_c: 55.0, chamber_c: 32.0, chamber_target_c: 35.0 },
              ],
              telemetry_age_ms: 400,
            });
          case 'get_ams_vortek':
            return wrapRpc({
              printer_id: body.printer_id,
              active_extruder: 0,
              ams_units: [{ id: 0, humidity: 2, temp_c: 27.0, trays: [{ id: 0, material: 'PLA', color_rgba: 'FFFFFFFF', remain_percent: 80 }] }],
              vt_tray: null,
              vortek: null,
            });
          case 'get_camera_frame':
            return wrapRpc({
              printer_id: body.printer_id || 'h2c-desk',
              content_type: 'image/jpeg',
              data_url: 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2Q==',
              width: 320,
              height: 180,
              captured_at: '2026-12-07T19:00:00Z',
            });
          case 'list_slices':
            return wrapRpc({
              slices: [{ name: 'gearbox.gcode.3mf', size_bytes: 204800, modified_at: '2026-12-07T18:50:00Z' }],
            });
          case 'get_plate_preview':
            return wrapRpc({
              file: body.slice_name || body.path || 'plate.gcode.3mf',
              plate_count: 1,
              plate: {
                index: 1,
                layer_count: 125,
                prediction_secs: 3600,
                weight_grams: 45.0,
                object_count: 1,
                nozzle_diameters: [0.4],
                gcode_nozzle_temp_c: 220,
                gcode_bed_temp_c: 0,
                filaments: [{ id: 1, type: 'PLA', color: '#FFFFFF', used_g: 45.0, used_m: 15.0 }],
              },
              thumbnail: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
              warnings: ['Slot 0 has PETG loaded'],
            });
          case 'upload_and_start_print':
            return wrapRpc({ approval_id: 'apr-stage-1', status: 'pending', remaining_secs: 120, expires_at_secs: 1800000120 });
          case 'pause_print':
            return wrapRpc({ approval_id: 'apr-pause-1', status: 'pending', remaining_secs: 120, expires_at_secs: 1800000120 });
          case 'resume_print':
            return wrapRpc({ approval_id: 'apr-resume-1', status: 'pending', remaining_secs: 120, expires_at_secs: 1800000120 });
          case 'stop_print':
            return wrapRpc({ approval_id: 'apr-stop-1', status: 'pending', danger: true, remaining_secs: 120, expires_at_secs: 1800000120 });
          case 'list_approvals':
            return wrapRpc({
              approvals: [
                {
                  approval_id: 'apr-1',
                  status: 'pending',
                  tool: 'owo_print_upload_and_start_print',
                  summary: 'Start gearbox.gcode.3mf on h2c-desk',
                  danger: false,
                  printer: { id: 'h2c-desk', name: 'H2C Desk', model: 'bambu_h2c' },
                  ams_mapping_diff: [
                    {
                      filament_index: 1,
                      target_slot: 'ams0:0',
                      expected_material: 'PLA',
                      loaded_material: 'PETG',
                      remain_percent: 75,
                      status: 'mismatch',
                      summary: 'Filament 1 -> ams0:0: expects PLA, loaded PETG',
                    },
                  ],
                  has_ams_mismatch: true,
                  expires_at: '2026-12-07T19:05:00Z',
                  expires_at_secs: 1800000120,
                  remaining_secs: 2,
                  can_agent_self_approve: false,
                },
                {
                  approval_id: 'apr-qclear-1',
                  status: 'pending',
                  tool: 'owo_print_queue_confirm_plate_cleared',
                  summary: 'Confirm the build plate on h2c-desk is clear (now awaiting_plate_clear)',
                  danger: false,
                  printer: { id: 'h2c-desk', name: 'H2C Desk', model: 'bambu_h2c' },
                  current_telemetry: {
                    bed_temp_c: 55.0,
                    bed_target_temp_c: 55.0,
                    chamber_temp_c: 32.0,
                    nozzles: [{ index: 0, is_active: true, temp_c: 220.0, target_temp_c: 220.0 }],
                  },
                  ams_mapping_diff: [],
                  has_ams_mismatch: false,
                  expires_at: '2026-12-07T19:05:00Z',
                  expires_at_secs: 1800000120,
                  remaining_secs: 90,
                  can_agent_self_approve: false,
                },
                {
                  approval_id: 'apr-qclear-old',
                  status: 'approved',
                  tool: 'owo_print_queue_confirm_plate_cleared',
                  summary: 'Old approved plate-clear card on x1c-lab',
                  danger: false,
                  printer: { id: 'x1c-lab', name: 'X1C Lab', model: 'bambu_x1c' },
                  ams_mapping_diff: [],
                  has_ams_mismatch: false,
                  expires_at: '2026-12-07T18:00:00Z',
                  expires_at_secs: 1699999000,
                  remaining_secs: 0,
                  can_agent_self_approve: false,
                },
              ],
            });
          case 'queue_list':
            return wrapRpc({
              plates: {
                'h2c-desk': { state: 'awaiting_plate_clear' },
                'x1c-lab': { state: 'ready' },
              },
              jobs: [
                { id: 'job-1', printer_id: 'h2c-desk', title: 'gearbox.gcode.3mf', file_path: 'prints/gearbox.gcode.3mf', position: 1 },
                { id: 'job-2', printer_id: 'h2c-desk', title: 'lid.gcode.3mf', file_path: 'prints/lid.gcode.3mf', position: 2 },
                { id: 'job-other', printer_id: 'x1c-lab', title: 'other.gcode.3mf', file_path: 'prints/other.gcode.3mf', position: 3 },
              ],
            });
          case 'queue_add':
            return wrapRpc({ job_id: 'job-3', printer_id: body.printer_id || 'h2c-desk', title: body.title || 'cover.gcode.3mf', sha256: 'abc' });
          case 'queue_reorder':
            return wrapRpc({ job_id: body.job_id, position: body.position });
          case 'queue_remove':
            return wrapRpc({ removed: { id: body.job_id, printer_id: 'h2c-desk' } });
          case 'queue_start_next':
            return wrapRpc({ approval_id: 'apr-q-next', status: 'pending', remaining_secs: 120, expires_at_secs: 1800000120 });
          case 'queue_confirm_plate_cleared':
            return wrapRpc({ approval_id: 'apr-q-clear', status: 'pending', remaining_secs: 120, expires_at_secs: 1800000120 });
          default:
            throw new Error(`unexpected print action ${action}`);
        }
      }
      throw new Error(`unexpected api path ${path}`);
    },
  },
};

let fakeNowMs = 1700000000000;
const FakeDate = Object.assign(
  function (...args) {
    return args.length === 0 ? new Date(fakeNowMs) : new Date(...args);
  },
  { now: () => fakeNowMs }
);

const sandbox = {
  window: windowObj,
  document,
  navigator: windowObj.navigator,
  setTimeout(fn, ms) {
    const id = nextTimerId++;
    timeouts.set(id, { fn, ms });
    return id;
  },
  clearTimeout(id) { timeouts.delete(id); },
  setInterval(fn, ms) {
    const id = nextTimerId++;
    intervals.set(id, { fn, ms });
    return id;
  },
  clearInterval(id) { intervals.delete(id); },
  console,
  Promise,
  JSON,
  Date: FakeDate,
  Set,
  Map,
  Array,
  Object,
  Number,
  String,
  Boolean,
  RegExp,
  Error,
  Math,
};

vm.runInNewContext(appSource, sandbox, { filename: 'app.js' });

async function flush() {
  for (let i = 0; i < 12; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

for (const fn of (docListeners.DOMContentLoaded || [])) fn();
await flush();

// 1. Deep link hydrated to #/h2c-desk and selected h2c-desk (not default x1c-lab).
assert.equal(windowObj.location.hash, '#/h2c-desk');
const statusCall = rpcCalls.find((c) => c.action === 'get_status');
assert.ok(statusCall, 'expected get_status call');
assert.equal(statusCall.body.printer_id, 'h2c-desk');

const main = byId['owo-main'];

// 2. Alert banners (2 telemetry + 1 next-job plate preview warning), thermal sparklines, camera image, AMS mismatch diff rendered.
const alerts = main.findAll((e) => e.classList.contains('owo-print-alert'));
assert.equal(alerts.length, 3, 'expected 3 alert banners (spaghetti + runout + next-job warning)');

const sparklines = main.findAll((e) => e.classList.contains('owo-print-sparkline'));
assert.ok(sparklines.length >= 2, 'expected nozzle and bed thermal sparklines');

const camImgs = main.findAll((e) => e.tagName === 'IMG' && e.classList.contains('owo-print-camera'));
assert.equal(camImgs.length, 1, 'expected camera image');
assert.equal(camImgs[0].src.startsWith('data:image/jpeg;base64,'), true);

const diffRows = main.findAll((e) => e.classList.contains('owo-print-diff-row'));
assert.equal(diffRows.length, 1, 'expected AMS mapping diff row');
assert.equal(diffRows[0].children[0].textContent.includes('expects PLA, loaded PETG'), true);

// 3. Stop/Cancel uses OwOUI.confirmApproval({ danger: true }); cancel must NOT call stop_print.
const stopBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'stop')[0];
assert.ok(stopBtn, 'expected Stop/Cancel button');
confirmDecision = false;
stopBtn.dispatch('click');
await flush();
assert.equal(confirmCalls.length, 1);
assert.equal(confirmCalls[0].danger, true);
assert.equal(rpcCalls.some((c) => c.action === 'stop_print'), false, 'denied Stop must not call stop_print');

// Confirming Stop calls stop_print.
confirmDecision = true;
stopBtn.dispatch('click');
await flush();
assert.equal(confirmCalls.length, 2);
assert.equal(rpcCalls.some((c) => c.action === 'stop_print' && c.body.printer_id === 'h2c-desk'), true);

// 4. Pause and Resume call their respective staging tools.
const pauseBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'pause')[0];
const resumeBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'resume')[0];
assert.ok(pauseBtn && resumeBtn, 'expected Pause and Resume buttons');
pauseBtn.dispatch('click');
resumeBtn.dispatch('click');
await flush();
assert.equal(rpcCalls.some((c) => c.action === 'pause_print' && c.body.printer_id === 'h2c-desk'), true);
assert.equal(rpcCalls.some((c) => c.action === 'resume_print' && c.body.printer_id === 'h2c-desk'), true);

// 5. Slice preview and stage print.
const previewBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'preview-slice')[0];
assert.ok(previewBtn, 'expected slice Preview button');
previewBtn.dispatch('click');
await flush();
assert.equal(
  rpcCalls.some((c) => c.action === 'get_plate_preview' && c.body.slice_name === 'gearbox.gcode.3mf' && c.body.printer_id === 'h2c-desk'),
  true
);

const stageBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'stage-slice')[0];
assert.ok(stageBtn, 'expected slice Stage Print button');
stageBtn.dispatch('click');
await flush();
assert.equal(
  rpcCalls.some((c) => c.action === 'upload_and_start_print' && c.body.slice_name === 'gearbox.gcode.3mf' && c.body.printer_id === 'h2c-desk'),
  true
);

// 6. Queue actions (all 6 owo_print_queue_* tools).
const startNextBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'queue-start-next')[0];
const clearPlateBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'queue-confirm-plate-cleared')[0];
assert.ok(startNextBtn && clearPlateBtn, 'expected queue action buttons');
startNextBtn.dispatch('click');
clearPlateBtn.dispatch('click');
await flush();
assert.equal(rpcCalls.some((c) => c.action === 'queue_start_next' && c.body.printer_id === 'h2c-desk'), true);
assert.equal(rpcCalls.some((c) => c.action === 'queue_confirm_plate_cleared' && c.body.printer_id === 'h2c-desk'), true);

// 6b. Plate-clear Micro-Approval Card displays next queued job's plate preview, temps, and Vortek/AMS filament mapping.
assert.equal(
  rpcCalls.some((c) => c.action === 'get_plate_preview' && c.body.path === 'prints/gearbox.gcode.3mf' && c.body.printer_id === 'h2c-desk'),
  true,
  'expected automatic get_plate_preview fetch for head queued job next to plate-clear card'
);
assert.equal(
  rpcCalls.some((c) => c.action === 'get_plate_preview' && c.body.path === 'prints/other.gcode.3mf'),
  false,
  'closed/approved plate-clear cards must not fetch get_plate_preview'
);
assert.equal(
  main.findAll((e) => e.getAttribute('data-job-id') === 'job-other').length,
  0,
  'selected printer queue card must filter out jobs for other printers'
);
const nextJobPanels = main.findAll((e) => e.getAttribute('data-plate-clear-next-job') === 'job-1');
assert.equal(nextJobPanels.length, 1, 'expected next-job preview panel inside plate-clear approval card');
const nextJobImgs = nextJobPanels[0].findAll((e) => e.tagName === 'IMG' && e.classList.contains('owo-print-preview-img'));
assert.equal(nextJobImgs.length, 1, 'expected next-job plate preview thumbnail inside plate-clear card');
assert.equal(nextJobImgs[0].src.startsWith('data:image/png;base64,'), true);
const nextJobText = nextJobPanels[0].findAll(() => true).map((n) => n.textContent).join(' ');
assert.equal(nextJobText.includes('220°C'), true, `expected nozzle temp in next-job panel: ${nextJobText}`);
assert.equal(nextJobText.includes('Bed 0°C'), true, `expected 0°C cool-plate bed temp in next-job panel: ${nextJobText}`);
assert.equal(nextJobText.includes('PLA'), true, `expected filament material in next-job panel: ${nextJobText}`);
assert.equal(nextJobText.includes('AMS 0 : Slot 0'), true, `expected loaded AMS tray in next-job panel: ${nextJobText}`);
assert.equal(nextJobText.includes('Slot 0 has PETG loaded'), true, `expected AMS/Vortek warning in next-job panel: ${nextJobText}`);

// 6c. Queue add, reorder (up/down), and remove controls.
const addPathInput = main.findAll((e) => e.tagName === 'INPUT' && e.getAttribute('data-print-input') === 'queue-add-path')[0];
const addTitleInput = main.findAll((e) => e.tagName === 'INPUT' && e.getAttribute('data-print-input') === 'queue-add-title')[0];
const addQueueBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'queue-add')[0];
assert.ok(addPathInput && addTitleInput && addQueueBtn, 'expected queue add inputs and button');
addPathInput.value = 'prints/cover.gcode.3mf';
addTitleInput.value = 'Cover';
addQueueBtn.dispatch('click');
await flush();
assert.equal(
  rpcCalls.some((c) => c.action === 'queue_add' && c.body.file_path === 'prints/cover.gcode.3mf' && c.body.printer_id === 'h2c-desk' && c.body.title === 'Cover'),
  true,
  'expected queue_add RPC call'
);

const moveDownBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'queue-move-down' && e.getAttribute('data-job-id') === 'job-1')[0];
const moveUpBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'queue-move-up' && e.getAttribute('data-job-id') === 'job-2')[0];
const removeJobBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-print-action') === 'queue-remove' && e.getAttribute('data-job-id') === 'job-2')[0];
assert.ok(moveDownBtn && moveUpBtn && removeJobBtn, 'expected queue reorder and remove buttons');
moveDownBtn.dispatch('click');
moveUpBtn.dispatch('click');
removeJobBtn.dispatch('click');
await flush();
assert.equal(rpcCalls.some((c) => c.action === 'queue_reorder' && c.body.job_id === 'job-1' && c.body.position === 2), true, 'expected queue_reorder down call');
assert.equal(rpcCalls.some((c) => c.action === 'queue_reorder' && c.body.job_id === 'job-2' && c.body.position === 1), true, 'expected queue_reorder up call');
assert.equal(rpcCalls.some((c) => c.action === 'queue_remove' && c.body.job_id === 'job-2'), true, 'expected queue_remove call');

// 7. Live TTL countdown ticks down to 0s and marks approval expired (and stays expired across re-renders).
assert.ok(intervals.size >= 1, 'expected 1s TTL countdown interval');
const ttlTimer = Array.from(intervals.values())[0];
fakeNowMs += 1000;
ttlTimer.fn();
fakeNowMs += 1000;
ttlTimer.fn();
const ttlBadges = main.findAll((e) => e.getAttribute('data-approval-ttl') === 'apr-1');
assert.equal(ttlBadges.length, 1, 'expected TTL badge for apr-1');
assert.equal(ttlBadges[0].textContent.toLowerCase().includes('expired'), true, `expected expired TTL badge, got: ${ttlBadges[0].textContent}`);
const copyCmdBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-approval-copy') === 'apr-1')[0];
assert.ok(copyCmdBtn, 'expected approval copy button');
assert.equal(copyCmdBtn.disabled, true, 'expired approval action must be disabled client-side');

// Verify plate preview thumbnails rendered from real `thumbnail` field (slice preview + plate-clear next-job preview) and 0C cool plate bed temp is not lost.
const previewImgs = main.findAll((e) => e.tagName === 'IMG' && e.classList.contains('owo-print-preview-img'));
assert.equal(previewImgs.length, 2, 'expected 2 plate preview thumbnail images (slice + plate-clear next job)');
assert.equal(previewImgs[0].src.startsWith('data:image/png;base64,'), true);
assert.equal(previewImgs[1].src.startsWith('data:image/png;base64,'), true);
const bedZeroNodes = main.findAll((e) => e.textContent.includes('Bed 0°C'));
assert.ok(bedZeroNodes.length >= 1, 'expected 0°C cool-plate bed temp to render as 0°C');

// Verify AMS tray uses real `tray.id` (Slot 0, not Slot undefined).
const amsTrayHeaders = main.findAll((e) => e.classList.contains('owo-print-ams-tray'));
assert.equal(amsTrayHeaders.length, 1, 'expected 1 AMS tray');
assert.equal(amsTrayHeaders[0].children[0].textContent, 'AMS 0 : Slot 0');

console.log('ALL_PRINT_JS_TESTS_PASSED');
"#;
    fs::write(&harness_path, harness)?;

    let out = Command::new("node")
        .arg(&harness_path)
        .arg(&app_path)
        .output()?;
    assert!(
        out.status.success(),
        "node print harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ALL_PRINT_JS_TESTS_PASSED"));
    Ok(())
}
