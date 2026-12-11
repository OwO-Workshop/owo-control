use std::error::Error;
use std::fs;
use std::io::{self, Cursor, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::one_cli::is_builtin_command;
use owo_config::{ConfigFile, ensure_secure_dir, write_atomic_secure};
use owo_ctl::{
    CtlUnixListener, Envelope, ErrorCode, ErrorObject, HelloSnapshot, MAX_FRAME_BYTES,
    ServerConfig, ThemePreset, negotiate_hello, read_frame, write_frame as ctl_write_frame,
};
use serde_json::{Value, json};

struct OpenTestEnv {
    root: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
}

impl OpenTestEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("op{tag}{}{id}", std::process::id() % 10000));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        ensure_secure_dir(&root)?;
        let home_dir = root.join("home");
        let config_dir = root.join("cfg");
        let runtime_dir = root.join("run");
        ensure_secure_dir(&home_dir)?;
        ensure_secure_dir(&config_dir)?;
        ensure_secure_dir(&runtime_dir)?;
        Ok(Self {
            root,
            home_dir,
            config_dir,
            runtime_dir,
        })
    }

    fn owo_cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_owo"));
        cmd.env("HOME", &self.home_dir)
            .env("OWO_CONFIG_DIR", &self.config_dir)
            .env("OWO_RUNTIME_DIR", &self.runtime_dir);
        cmd
    }
}

impl Drop for OpenTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

type SeenInvoke = Arc<Mutex<Option<(String, Value)>>>;

fn spawn_mock_owod(
    runtime_dir: &std::path::Path,
    deny: bool,
) -> Result<(SeenInvoke, thread::JoinHandle<()>), Box<dyn Error>> {
    let owod_sock = runtime_dir.join("owod.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let seen: SeenInvoke = Arc::new(Mutex::new(None));
    let seen_bg = Arc::clone(&seen);

    let handle = thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _peer)) = listener.accept_verified() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut handled_invoke = false;
            for _ in 0..4 {
                let Ok(Envelope::Req { id, method, params }) =
                    read_frame(&mut stream, MAX_FRAME_BYTES)
                else {
                    break;
                };
                if method == "hello" {
                    if let Ok(hello_params) = serde_json::from_value(Value::Object(params))
                        && let Ok(hello_res) = negotiate_hello(
                            &ServerConfig::default(),
                            &hello_params,
                            "ses_0123456789abcdef".to_owned(),
                            HelloSnapshot {
                                theme_preset: ThemePreset::OwoBrass,
                                config_rev: 1,
                            },
                        )
                        && let Ok(Value::Object(res_map)) = serde_json::to_value(hello_res)
                    {
                        let _ = ctl_write_frame(
                            &mut stream,
                            &Envelope::ResOk {
                                id,
                                result: res_map,
                            },
                            MAX_FRAME_BYTES,
                        );
                    }
                } else if method == "command.invoke" {
                    let cmd = params
                        .get("command")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let args = params
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    if let Ok(mut g) = seen_bg.lock() {
                        *g = Some((cmd.clone(), args));
                    }
                    if deny {
                        let _ = ctl_write_frame(
                            &mut stream,
                            &Envelope::ResErr {
                                id,
                                error: ErrorObject::new(
                                    ErrorCode::PolicyDenied,
                                    "policy denied mux.open_suite",
                                ),
                            },
                            MAX_FRAME_BYTES,
                        );
                    } else if let Value::Object(res_map) = json!({
                        "command": cmd,
                        "service_id": "mux",
                        "duration_ms": 2,
                        "output": { "suite": "ok", "folder": "Suite", "session_ids": ["s1", "s2"] }
                    }) {
                        let _ = ctl_write_frame(
                            &mut stream,
                            &Envelope::ResOk {
                                id,
                                result: res_map,
                            },
                            MAX_FRAME_BYTES,
                        );
                    }
                    handled_invoke = true;
                    break;
                } else {
                    let _ = ctl_write_frame(
                        &mut stream,
                        &Envelope::ResErr {
                            id,
                            error: ErrorObject::new(
                                ErrorCode::Unavailable,
                                "mock owod ignores non-invoke method",
                            ),
                        },
                        MAX_FRAME_BYTES,
                    );
                }
            }
            if handled_invoke {
                break;
            }
        }
    });

    Ok((seen, handle))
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

fn run_mcp_session(env: &OpenTestEnv, requests: &[Value]) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut input = String::new();
    for req in requests {
        input.push_str(&serde_json::to_string(req)?);
        input.push('\n');
    }
    let out = SharedBuf::default();
    let gw = McpGateway::new(McpOptions {
        config_dir: env.config_dir.clone(),
        runtime_dir: env.runtime_dir.clone(),
        profile: None,
        services_filter: vec!["control".into()],
        watch_kqueue: false,
    });
    gw.serve(Cursor::new(input.as_bytes()), out.clone())?;
    let bytes = out.0.lock().map_err(|_| "buffer lock poisoned")?.clone();
    let text = String::from_utf8(bytes)?;
    let mut replies = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        replies.push(serde_json::from_str(line)?);
    }
    Ok(replies)
}

#[test]
fn open_is_registered_builtin_and_help_succeeds() -> Result<(), Box<dyn Error>> {
    assert!(is_builtin_command("open"));
    let env = OpenTestEnv::new("help")?;
    let out = env.owo_cmd().args(["open", "--help"]).output()?;
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("owo open <tool|suite>"));
    Ok(())
}

#[test]
fn owo_open_single_tool_routes_to_ui_in_mux_and_standalone() -> Result<(), Box<dyn Error>> {
    let env = OpenTestEnv::new("tool")?;

    // 1. With mock owod.sock, `owo open speak` routes through `owo ui speak` -> `mux.open_ui_surface`.
    let (seen, server) = spawn_mock_owod(&env.runtime_dir, false)?;
    let out = env
        .owo_cmd()
        .args(["open", "speak", "--workspace", "projects/demo", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "owo open speak failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = server.join();

    let payload: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(payload["opened_in"], json!("mux"));
    let recorded = seen
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or("owod did not receive mux.open_ui_surface")?;
    assert_eq!(recorded.0, "mux.open_ui_surface");
    assert_eq!(recorded.1["surface"], json!("speak"));

    // 2. Without owod.sock, `owo open control` maps to `overview` standalone loopback.
    let env2 = OpenTestEnv::new("toolfb")?;
    let out2 = env2
        .owo_cmd()
        .args([
            "open",
            "control",
            "--detach",
            "--no-open",
            "--idle-timeout-secs",
            "1",
            "--json",
        ])
        .output()?;
    assert!(
        out2.status.success(),
        "owo open control fallback failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let payload2: Value = serde_json::from_str(String::from_utf8(out2.stdout)?.trim())?;
    assert_eq!(payload2["opened_in"], json!("none"));
    let url = payload2["url"].as_str().ok_or("missing fallback url")?;
    assert!(url.contains("/overview#t="), "unexpected url: {url}");

    Ok(())
}

#[test]
fn owo_open_suite_dispatches_mux_open_suite_for_builtin_and_custom() -> Result<(), Box<dyn Error>> {
    let env = OpenTestEnv::new("suite")?;

    // 1. Built-in suite `game` with `--workspace`.
    let (seen, server) = spawn_mock_owod(&env.runtime_dir, false)?;
    let out = env
        .owo_cmd()
        .args(["open", "game", "--workspace", "games/rpg", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "owo open game failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = server.join();

    let payload: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(payload["opened_in"], json!("mux"));
    assert_eq!(payload["suite"], json!("game"));
    assert_eq!(payload["workspace"], json!("games/rpg"));

    let recorded = seen
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or("owod did not receive mux.open_suite")?;
    assert_eq!(recorded.0, "mux.open_suite");
    assert_eq!(
        recorded.1,
        json!({"suite": "game", "workspace": "games/rpg"})
    );

    // 2. User-defined `[suites.bench]` with folder_name and default workspace.
    let env2 = OpenTestEnv::new("custom")?;
    let owo_toml = r#"schema_version = 1

[suites.bench]
label = "Bench Suite"
sessions = ["terminal", "hardware", "print"]
folder_name = "Bench"
workspace = "lab/bench"
"#;
    write_atomic_secure(
        &ConfigFile::owo().path_in(&env2.config_dir),
        owo_toml.as_bytes(),
    )?;
    let (seen2, server2) = spawn_mock_owod(&env2.runtime_dir, false)?;
    let out2 = env2.owo_cmd().args(["open", "bench", "--json"]).output()?;
    assert!(
        out2.status.success(),
        "owo open bench failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let _ = server2.join();

    let recorded2 = seen2
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or("owod did not receive custom mux.open_suite")?;
    assert_eq!(recorded2.0, "mux.open_suite");
    assert_eq!(
        recorded2.1,
        json!({
            "suite": "bench",
            "workspace": "lab/bench",
            "folder_name": "Bench",
        })
    );

    Ok(())
}

#[test]
fn owo_open_suite_standalone_fallback_and_fail_closed_denial() -> Result<(), Box<dyn Error>> {
    // 1. When Mux/owod is offline, `owo open hardware` opens all non-terminal UI surfaces on one server.
    let env = OpenTestEnv::new("suitefb")?;
    let out = env
        .owo_cmd()
        .args([
            "open",
            "hardware",
            "--detach",
            "--no-open",
            "--idle-timeout-secs",
            "1",
            "--json",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "owo open hardware fallback failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(payload["opened_in"], json!("none"));
    assert_eq!(payload["suite"], json!("hardware"));
    let urls = payload["urls"]
        .as_array()
        .ok_or("expected urls array in suite fallback")?;
    assert_eq!(urls.len(), 3);
    assert!(urls[0].as_str().is_some_and(|u| u.contains("/hardware#t=")));
    assert!(urls[1].as_str().is_some_and(|u| u.contains("/maker#t=")));
    assert!(urls[2].as_str().is_some_and(|u| u.contains("/print#t=")));

    // 2. Built-in `game` suite (`pixel`/`engine` not installed) degrades cleanly with empty urls.
    let out_game = env
        .owo_cmd()
        .args([
            "open",
            "game",
            "--detach",
            "--no-open",
            "--idle-timeout-secs",
            "1",
            "--json",
        ])
        .output()?;
    assert!(
        out_game.status.success(),
        "owo open game fallback failed: {}",
        String::from_utf8_lossy(&out_game.stderr)
    );
    let payload_game: Value = serde_json::from_str(String::from_utf8(out_game.stdout)?.trim())?;
    assert_eq!(payload_game["opened_in"], json!("none"));
    assert_eq!(payload_game["suite"], json!("game"));
    assert_eq!(payload_game["urls"], json!([]));

    // 3. Security/policy denial from owod MUST fail closed without falling back to browser tabs.
    let env_deny = OpenTestEnv::new("suitedeny")?;
    let (_seen, server) = spawn_mock_owod(&env_deny.runtime_dir, true)?;
    let out_deny = env_deny
        .owo_cmd()
        .args(["open", "print", "--json"])
        .output()?;
    let _ = server.join();
    assert!(
        !out_deny.status.success(),
        "expected fail-closed exit on PermissionDenied"
    );

    // 3. Traversal workspace and unknown target fail closed.
    let bad_ws = env
        .owo_cmd()
        .args(["open", "print", "--workspace", "../escape"])
        .output()?;
    assert!(!bad_ws.status.success());

    let unknown = env.owo_cmd().args(["open", "nonexistent_tool"]).output()?;
    assert!(!unknown.status.success());

    Ok(())
}

#[test]
fn mcp_open_suite_lists_dispatches_falls_back_and_validates() -> Result<(), Box<dyn Error>> {
    let env = OpenTestEnv::new("mcpsuite")?;
    let owo_toml = r#"schema_version = 1

[suites.custom_lab]
label = "Custom Lab"
sessions = ["terminal", "control", "maker"]
folder_name = "Lab"
workspace = "work/lab"
"#;
    write_atomic_secure(
        &ConfigFile::owo().path_in(&env.config_dir),
        owo_toml.as_bytes(),
    )?;

    // 1. tools/list advertises owo_control_open_suite with required suite + optional workspace.
    let list_replies = run_mcp_session(
        &env,
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})],
    )?;
    let tools = list_replies[0]["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?;
    let open_suite = tools
        .iter()
        .find(|t| t["name"] == json!("owo_control_open_suite"))
        .ok_or("missing owo_control_open_suite tool")?;
    assert_eq!(open_suite["inputSchema"]["required"], json!(["suite"]));
    assert!(open_suite["inputSchema"]["properties"]["workspace"].is_object());

    // 2. Live dispatch over mock owod.sock sends mux.open_suite with suite + workspace.
    let (seen, server) = spawn_mock_owod(&env.runtime_dir, false)?;
    let call_replies = run_mcp_session(
        &env,
        &[json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "owo_control_open_suite",
                "arguments": { "suite": "custom_lab", "workspace": "work/override" }
            }
        })],
    )?;
    let _ = server.join();
    let text = call_replies[0]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing tool response text")?;
    let body: Value = serde_json::from_str(text)?;
    assert_eq!(body["suite"], json!("custom_lab"));
    assert_eq!(body["workspace"], json!("work/override"));
    assert_eq!(body["opened_in_mux"], json!(true));
    assert_eq!(body["transport"], json!("owod-command-invoke"));

    let recorded = seen
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or("owod did not receive mcp mux.open_suite")?;
    assert_eq!(recorded.0, "mux.open_suite");
    assert_eq!(
        recorded.1,
        json!({
            "suite": "custom_lab",
            "workspace": "work/override",
            "folder_name": "Lab",
        })
    );

    // 3. Offline fallback + dry_run + invalid suite + traversal workspace.
    let env_off = OpenTestEnv::new("mcpoff")?;
    let off_replies = run_mcp_session(
        &env_off,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "owo_control_open_suite", "arguments": { "suite": "print" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "owo_control_open_suite", "arguments": { "suite": "unknown_suite" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "owo_control_open_suite", "arguments": { "suite": "print", "workspace": "../bad" } }
            }),
        ],
    )?;
    let off_body: Value = serde_json::from_str(
        off_replies[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing offline response text")?,
    )?;
    assert_eq!(off_body["opened_in_mux"], json!(false));
    assert_eq!(off_body["transport"], json!("standalone-cli"));
    assert_eq!(off_body["cli_command"], json!("owo open print"));

    assert_eq!(off_replies[1]["result"]["isError"], json!(true));
    assert_eq!(off_replies[2]["result"]["isError"], json!(true));

    Ok(())
}
