use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::ui_api::UiAppState;
use owo_cli::ui_assets::embedded_asset;
use owo_cli::ui_http::UiUnixServer;
use owo_config::{ConfigFile, ensure_secure_dir, write_atomic_secure};
use owo_ipc::{
    HealthResult, HealthStatus, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent, UnixIpcListener, serve_rpc_connection,
};
use serde_json::{Value, json};

struct SpeakTestEnv {
    root: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    apps_dir: PathBuf,
}

impl SpeakTestEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("us{tag}{}{id}", std::process::id() % 10000));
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

impl Drop for SpeakTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct FakeSpeakRpcService {
    call_count: Arc<AtomicUsize>,
}

impl ServiceHandler for FakeSpeakRpcService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, owo_ipc::IpcError> {
        Ok(PingResult {
            ok: true,
            service: "speak".to_string(),
            version: "0.3.2".to_string(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, owo_ipc::IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "speak".to_string(),
            version: "0.3.2".to_string(),
            uptime_secs: 1,
            details: json!({}),
        })
    }

    fn describe(
        &self,
        _peer: &PeerCredentials,
    ) -> Result<ServiceDescribeResult, owo_ipc::IpcError> {
        let def = |name: &str, read_only: bool| ServiceToolDef {
            name: name.to_string(),
            description: format!("Speak RPC {name}"),
            input_schema: json!({ "type": "object" }),
            read_only,
            destructive: false,
            safety_kill_switch: false,
        };
        Ok(ServiceDescribeResult {
            service: "speak".to_string(),
            version: "0.3.2".to_string(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![
                def("owo_speak_dictation_start", false),
                def("owo_speak_dictation_stop", false),
                def("owo_speak_meeting_start", false),
                def("owo_speak_meeting_stop", false),
                def("owo_speak_transcript_copy_last", false),
                def("owo_speak_transcript_flag_last", false),
                def("owo_speak_permissions_status", true),
                def("owo_speak_permissions_request", false),
                def("owo_speak_permissions_open_settings", false),
            ],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, owo_ipc::IpcError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let payload = match params.name.as_str() {
            "owo_speak_dictation_start" => json!({ "active": true, "state": "listening" }),
            "owo_speak_dictation_stop" => json!({ "active": false, "state": "idle" }),
            "owo_speak_meeting_start" => json!({ "active": true, "elapsed_secs": 0 }),
            "owo_speak_meeting_stop" => json!({ "active": false, "elapsed_secs": 42 }),
            "owo_speak_transcript_copy_last" => json!({ "copied": true, "record_id": "rec-1" }),
            "owo_speak_transcript_flag_last" => json!({ "flagged": true, "trace_id": "tr-1" }),
            "owo_speak_permissions_status" => json!({
                "microphone": "granted",
                "accessibility": "not_trusted",
                "audio_capture": "unverified_until_capture"
            }),
            "owo_speak_permissions_request" => {
                let perm = params
                    .arguments
                    .get("permission")
                    .and_then(Value::as_str)
                    .unwrap_or("microphone");
                json!({
                    "permission": perm,
                    "action": "prompted",
                    "status": "granted"
                })
            }
            "owo_speak_permissions_open_settings" => {
                let perm = params
                    .arguments
                    .get("permission")
                    .and_then(Value::as_str)
                    .unwrap_or("microphone");
                json!({
                    "permission": perm,
                    "opened": true
                })
            }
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

fn spawn_fake_speak_service(
    runtime_dir: &Path,
    connections: usize,
) -> Result<(Arc<AtomicUsize>, thread::JoinHandle<()>), Box<dyn Error>> {
    let speak_dir = runtime_dir.join("speak");
    ensure_secure_dir(&speak_dir)?;
    let sock_path = speak_dir.join("control.sock");
    let listener = UnixIpcListener::bind(&sock_path)?;
    let call_count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&call_count);
    let handle = thread::spawn(move || {
        let handler = FakeSpeakRpcService {
            call_count: count_clone,
        };
        for _ in 0..connections {
            if let Ok((stream, peer)) = listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &handler);
            }
        }
    });
    Ok((call_count, handle))
}

fn unix_http_request(
    sock: &Path,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn Error>> {
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let payload = body.unwrap_or("");
    let raw = if method == "POST" {
        format!(
            "POST {path} HTTP/1.1\r\nHost: owo-ui\r\nOrigin: owo-ui://speak\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: owo-ui\r\nOrigin: owo-ui://speak\r\nConnection: close\r\n\r\n"
        )
    };
    stream.write_all(raw.as_bytes())?;
    stream.flush()?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let (head, body_part) = response
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("missing HTTP status")?;
    Ok((status, body_part.to_string()))
}

#[test]
fn speak_config_set_canonical_v1_keys_writes_0600_toml_and_surfaces_in_get_config()
-> Result<(), Box<dyn Error>> {
    let env = SpeakTestEnv::new("cfg")?;
    let ui_sock = env.runtime_dir.join("ui.sock");
    let server = UiUnixServer::bind(&ui_sock, env.ui_state(), Duration::from_secs(10))?;
    let handle = thread::spawn(move || server.serve());

    let updates = [
        ("pill.trigger_mode", "pad-talk-key"),
        ("pill.enabled", "false"),
        ("pill.position", "top-center"),
        ("cleanup.enabled", "false"),
        ("cleanup.model", "qwen3-1.7b"),
        ("asr.model", "whisper-large-v3-turbo-mlx"),
        ("meetings.enabled", "false"),
        ("public_glossary", r#"["OwO","CoreML","Parakeet"]"#),
    ];

    for (key, value) in updates {
        let req_body = json!({ "file": "speak", "key": key, "value": value }).to_string();
        let (status, body) =
            unix_http_request(&ui_sock, "POST", "/api/config/set", Some(&req_body))?;
        assert_eq!(status, 200, "set {key}={value} failed: {body}");
    }

    let speak_toml_path = ConfigFile::Component("speak".into()).path_in(&env.config_dir);
    let mode = fs::metadata(&speak_toml_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "speak.toml must be written with 0600 mode");

    let (status, cfg_body) = unix_http_request(&ui_sock, "GET", "/api/config", None)?;
    assert_eq!(status, 200, "GET /api/config failed: {cfg_body}");
    let cfg: Value = serde_json::from_str(&cfg_body)?;
    assert_eq!(
        cfg["effective"]["speak"]["pill"]["trigger_mode"],
        "pad-talk-key"
    );
    assert_eq!(cfg["effective"]["speak"]["pill"]["enabled"], false);
    assert_eq!(cfg["effective"]["speak"]["pill"]["position"], "top-center");
    assert_eq!(cfg["effective"]["speak"]["cleanup"]["enabled"], false);
    assert_eq!(cfg["effective"]["speak"]["cleanup"]["model"], "qwen3-1.7b");
    assert_eq!(
        cfg["effective"]["speak"]["asr"]["model"],
        "whisper-large-v3-turbo-mlx"
    );
    assert_eq!(cfg["effective"]["speak"]["meetings"]["enabled"], false);
    assert_eq!(
        cfg["effective"]["speak"]["public_glossary"],
        json!(["OwO", "CoreML", "Parakeet"])
    );

    // Invalid enum value must fail closed with HTTP 400.
    let bad =
        json!({ "file": "speak", "key": "pill.trigger_mode", "value": "invalid-mode" }).to_string();
    let (bad_status, _bad_body) =
        unix_http_request(&ui_sock, "POST", "/api/config/set", Some(&bad))?;
    assert_eq!(bad_status, 400);

    let _ = unix_http_request(&ui_sock, "POST", "/api/bye", Some("{}"));
    handle.join().map_err(|_| "server thread panicked")??;
    Ok(())
}

#[test]
fn speak_rpc_actions_and_permissions_enforce_allow_prompt_user_and_off_policies()
-> Result<(), Box<dyn Error>> {
    let env = SpeakTestEnv::new("rpc")?;
    let (calls, svc_handle) = spawn_fake_speak_service(&env.runtime_dir, 11)?;

    let ui_sock = env.runtime_dir.join("ui.sock");
    let server = UiUnixServer::bind(&ui_sock, env.ui_state(), Duration::from_secs(10))?;
    let ui_handle = thread::spawn(move || server.serve());

    // 1. Default off policy -> 403 fail closed without hitting control.sock.
    env.write_mcp_policy("schema_version = 1\ndefault_action = \"deny\"\n")?;
    let (st_off, _) = unix_http_request(
        &ui_sock,
        "POST",
        "/api/svc/speak/dictation.start",
        Some("{}"),
    )?;
    assert_eq!(st_off, 403);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Allow policy -> all actions & permissions proxy through /api/svc/speak/*.
    env.write_mcp_policy(
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"allow\"\n",
    )?;
    let rpc_cases = [
        ("dictation.start", json!({}), "listening"),
        ("dictation.stop", json!({}), "idle"),
        ("meeting.start", json!({}), "\"active\":true"),
        ("meeting.stop", json!({}), "\"elapsed_secs\":42"),
        ("transcript.copy_last", json!({}), "\"copied\":true"),
        ("transcript.flag_last", json!({}), "\"flagged\":true"),
        (
            "permissions.status",
            json!({}),
            "\"microphone\":\"granted\"",
        ),
        (
            "permissions.request",
            json!({ "permission": "accessibility" }),
            "\"action\":\"prompted\"",
        ),
        (
            "permissions.open_settings",
            json!({ "permission": "audio_capture" }),
            "\"opened\":true",
        ),
    ];
    for (tool, args, expected_substr) in rpc_cases {
        let path = format!("/api/svc/speak/{tool}");
        let body_str = args.to_string();
        let (st, resp) = unix_http_request(&ui_sock, "POST", &path, Some(&body_str))?;
        assert_eq!(st, 200, "POST {path} failed: {resp}");
        let parsed: Value = serde_json::from_str(&resp)?;
        let inner = parsed["content"][0]["text"]
            .as_str()
            .ok_or("missing content[0].text in service RPC reply")?;
        assert!(
            inner.contains(expected_substr),
            "POST {path} inner payload missing {expected_substr}: {inner}"
        );
    }

    // 3. prompt-user policy -> stages Concept C approval card, then confirm executes RPC.
    env.write_mcp_policy(
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"prompt-user\"\n",
    )?;
    let calls_before = calls.load(Ordering::SeqCst);
    let (st_prompt, prompt_body) = unix_http_request(
        &ui_sock,
        "POST",
        "/api/svc/speak/permissions.request",
        Some(r#"{"permission":"microphone"}"#),
    )?;
    assert_eq!(st_prompt, 200, "prompt-user stage failed: {prompt_body}");
    let staged: Value = serde_json::from_str(&prompt_body)?;
    assert_eq!(staged["approval_required"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before,
        "prompt-user must not execute RPC before approval"
    );
    let card_id = staged["approval"]["id"]
        .as_str()
        .ok_or("missing staged approval id")?;

    let confirm_body = json!({ "id": card_id, "decision": "approve" }).to_string();
    let (st_confirm, confirm_resp) = unix_http_request(
        &ui_sock,
        "POST",
        "/api/approve/confirm",
        Some(&confirm_body),
    )?;
    assert_eq!(st_confirm, 200, "approval confirm failed: {confirm_resp}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before + 1,
        "confirming approval card must execute the staged speak RPC"
    );

    let _ = unix_http_request(&ui_sock, "POST", "/api/bye", Some("{}"));
    ui_handle
        .join()
        .map_err(|_| "ui server thread panicked")??;
    svc_handle
        .join()
        .map_err(|_| "speak service thread panicked")?;
    Ok(())
}

#[test]
fn speak_overview_js_renders_settings_actions_permissions_and_socket_card()
-> Result<(), Box<dyn Error>> {
    let env = SpeakTestEnv::new("js")?;
    let app_js = embedded_asset("app.js").ok_or("missing embedded app.js")?;
    let app_path = env.root.join("app.js");
    fs::write(&app_path, app_js.bytes)?;

    let harness_path = env.root.join("speak_harness.mjs");
    let harness = r#"
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const appSource = fs.readFileSync(process.argv[2], 'utf8');

class FakeClassList {
  constructor(el) { this.el = el; this.set = new Set(); }
  _sync(str) {
    this.set = new Set(String(str || '').split(/\s+/).filter(Boolean));
  }
  add(...names) { names.forEach((n) => this.set.add(n)); }
  remove(...names) { names.forEach((n) => this.set.delete(n)); }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) { this.set.delete(name); return false; }
      this.set.add(name); return true;
    }
    if (force) { this.set.add(name); } else { this.set.delete(name); }
    return Boolean(force);
  }
  contains(name) { return this.set.has(name); }
}

class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = {};
    this.dataset = {};
    this.listeners = {};
    this.classList = new FakeClassList(this);
    this._text = '';
    this.value = '';
    this.checked = false;
    this.selected = false;
    this.type = '';
    this.disabled = false;
    this.scrollTop = 0;
    this.scrollHeight = 100;
    this.clientHeight = 100;
  }
  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur === docRoot) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  get className() { return Array.from(this.classList.set).join(' '); }
  set className(val) { this.classList._sync(val); }
  get firstChild() { return this.children[0] || null; }
  get textContent() {
    if (this.children.length === 0) return this._text;
    return this.children.map((c) => c.textContent).join('');
  }
  set textContent(val) {
    this._text = String(val ?? '');
    this.children = [];
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    if (this.tagName === 'SELECT' && child.tagName === 'OPTION' && child.selected) {
      this.value = child.value;
    }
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
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  dispatch(type, ev = {}) {
    ev.preventDefault = ev.preventDefault || (() => {});
    for (const fn of (this.listeners[type] || [])) fn(ev);
  }
  findAll(pred, out = []) {
    if (pred(this)) out.push(this);
    for (const c of this.children) c.findAll(pred, out);
    return out;
  }
}

const docRoot = new FakeElement('html');
docRoot.dataset.owoSurface = 'speak';
docRoot.dataset.owoTheme = 'owo_brass';

const byId = {};
for (const id of ['owo-nav', 'owo-main', 'owo-transport-pill', 'owo-refresh-btn', 'owo-quit-btn']) {
  const el = new FakeElement('div');
  el.id = id;
  docRoot.appendChild(el);
  byId[id] = el;
}

const docListeners = {};
const document = {
  documentElement: docRoot,
  createElement: (tag) => new FakeElement(tag),
  getElementById: (id) => byId[id] || null,
  addEventListener: (t, fn) => { (docListeners[t] ||= []).push(fn); },
};

const configSetCalls = [];
const svcCalls = [];
const toasts = [];
let speakCfg = {
  schema_version: 1,
  pill: { trigger_mode: 'fn-hold-or-double-tap', enabled: true, position: 'bottom-center', waveform_fps: 120 },
  cleanup: { enabled: true, model: 'qwen3-0.6b' },
  asr: { model: 'parakeet-tdt-0.6b-ane' },
  meetings: { enabled: true },
  public_glossary: ['OwO'],
};
let forcePromptUser = false;

const windowObj = {
  location: { pathname: '/speak', hash: '#/overview' },
  history: { replaceState() {} },
  sessionStorage: { setItem() {}, getItem() { return null; } },
  addEventListener() {},
  navigator: { clipboard: { writeText: async () => {} } },
  OwOUI: {
    setToken: () => {},
    getToken: () => '0123456789abcdef0123456789abcdef',
    transport: () => 'owo-ui',
    applyTheme: (p) => p,
    toast: (msg, kind) => toasts.push({ msg, kind }),
    async call(path, body) {
      if (path === '/api/theme') return { active_preset: 'owo_brass', presets: [] };
      if (path === '/api/status') {
        return {
          discovery: {
            sockets: [{ service: 'speak', socket_path: '/run/speak/control.sock', exists: true, permissions_ok: true, reachable: true }],
          },
        };
      }
      if (path === '/api/config') {
        return { effective: { theme: { preset: 'owo_brass' }, speak: speakCfg }, diagnostics: [] };
      }
      if (path === '/api/config/set') {
        configSetCalls.push(body);
        if (body.file === 'speak') {
          const [tbl, leaf] = body.key.split('.');
          if (leaf) {
            speakCfg[tbl] = Object.assign({}, speakCfg[tbl], {
              [leaf]: body.value === 'true' ? true : body.value === 'false' ? false : body.value,
            });
          } else if (body.key === 'public_glossary') {
            speakCfg.public_glossary = JSON.parse(body.value);
          }
        }
        return { ok: true };
      }
      if (path === '/api/mux/apps') return { apps: {} };
      if (path === '/api/mcp/doctor') return { overall_ok: true, policy_valid: true, checks: [] };
      if (path === '/api/approve/list') return { approvals: [] };
      if (path === '/api/setup/status') return { installed: [] };
      if (path === '/api/svc/speak/live_snapshot') {
        return { content: [{ type: 'text', text: JSON.stringify({ mode: 'idle', record_id: null, entries: [] }) }], is_error: false };
      }
      if (path.startsWith('/api/svc/speak/')) {
        const tool = path.slice('/api/svc/speak/'.length);
        svcCalls.push({ tool, body });
        if (forcePromptUser) {
          return { ok: false, status: 'prompt_user_required', approval_required: true, approval: { id: 'apr-speak-1' } };
        }
        if (tool === 'permissions.status') {
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                microphone: 'granted',
                accessibility: 'not_trusted',
                audio_capture: 'unverified_until_capture',
              }),
            }],
            is_error: false,
          };
        }
        if (tool === 'permissions.request') {
          return {
            content: [{ type: 'text', text: JSON.stringify({ permission: body.permission, action: 'prompted', status: 'granted' }) }],
            is_error: false,
          };
        }
        if (tool === 'permissions.open_settings') {
          return {
            content: [{ type: 'text', text: JSON.stringify({ permission: body.permission, opened: true }) }],
            is_error: false,
          };
        }
        return {
          content: [{ type: 'text', text: JSON.stringify({ active: true, state: 'listening', copied: true, flagged: true }) }],
          is_error: false,
        };
      }
      throw new Error(`unexpected api path ${path}`);
    },
  },
};

const sandbox = {
  window: windowObj,
  document,
  navigator: windowObj.navigator,
  setTimeout: () => 1,
  clearTimeout: () => {},
  console,
  Promise,
  JSON,
  Date,
  Set,
  Map,
  Array,
  Object,
  Number,
  String,
  Boolean,
  RegExp,
  Error,
};

vm.runInNewContext(appSource, sandbox, { filename: 'app.js' });

async function flush() {
  for (let i = 0; i < 12; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

for (const fn of (docListeners.DOMContentLoaded || [])) fn();
await flush();

const main = byId['owo-main'];

// 1. Settings card: change pill.trigger_mode -> POST /api/config/set { file: 'speak', key: 'pill.trigger_mode', value: 'pad-talk-key' }.
const triggerSel = main.findAll((e) => e.getAttribute('data-speak-key') === 'pill.trigger_mode')[0];
assert.ok(triggerSel, 'expected pill.trigger_mode select');
assert.equal(triggerSel.value, 'fn-hold-or-double-tap');
triggerSel.value = 'pad-talk-key';
triggerSel.dispatch('change');
await flush();
assert.equal(configSetCalls.some((c) => c.file === 'speak' && c.key === 'pill.trigger_mode' && c.value === 'pad-talk-key'), true);

// 2. Settings card: save public_glossary with deduplication.
const glossaryInput = main.findAll((e) => e.getAttribute('data-speak-key') === 'public_glossary')[0];
assert.ok(glossaryInput, 'expected public_glossary input');
glossaryInput.value = 'OwO, CoreML, OwO, Rust';
const glossarySave = main.findAll((e) => e.getAttribute('data-speak-save') === 'public_glossary')[0];
assert.ok(glossarySave, 'expected Save Glossary button');
glossarySave.dispatch('click');
await flush();
assert.equal(
  configSetCalls.some((c) => c.file === 'speak' && c.key === 'public_glossary' && c.value === '["OwO","CoreML","Rust"]'),
  true
);

// 3. Actions card: all 6 Service RPC actions call /api/svc/speak/<tool>.
for (const tool of ['dictation.start', 'dictation.stop', 'meeting.start', 'meeting.stop', 'transcript.copy_last', 'transcript.flag_last']) {
  const btn = main.findAll((e) => e.getAttribute('data-speak-action') === tool)[0];
  assert.ok(btn, `expected action button for ${tool}`);
  btn.dispatch('click');
  await flush();
  assert.equal(svcCalls.some((c) => c.tool === tool), true, `expected RPC call for ${tool}`);
}

// 4. Permissions card: auto-fetched permissions.status and supports Request + Open Settings.
assert.equal(svcCalls.some((c) => c.tool === 'permissions.status'), true, 'expected initial permissions.status call');
const reqAccBtn = main.findAll((e) => e.getAttribute('data-speak-perm-request') === 'accessibility')[0];
assert.ok(reqAccBtn, 'expected Request button for accessibility');
reqAccBtn.dispatch('click');
await flush();
assert.equal(
  svcCalls.some((c) => c.tool === 'permissions.request' && c.body.permission === 'accessibility'),
  true
);

const openAudioBtn = main.findAll((e) => e.getAttribute('data-speak-perm-settings') === 'audio_capture')[0];
assert.ok(openAudioBtn, 'expected Open Settings button for audio_capture');
openAudioBtn.dispatch('click');
await flush();
assert.equal(
  svcCalls.some((c) => c.tool === 'permissions.open_settings' && c.body.permission === 'audio_capture'),
  true
);

// 5. prompt-user approval_required notice renders Review Approval button.
forcePromptUser = true;
const dictStartBtn = main.findAll((e) => e.getAttribute('data-speak-action') === 'dictation.start')[0];
dictStartBtn.dispatch('click');
await flush();
const reviewBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.textContent === 'Review Approval')[0];
assert.ok(reviewBtn, 'expected Review Approval button when action requires Concept C approval');

// 6. Read-only AF_UNIX socket status card is still present.
const headers = main.findAll((e) => e.tagName === 'H2').map((e) => e.textContent);
assert.equal(headers.some((h) => h.includes('Local 0600 AF_UNIX Status (speak)')), true);

console.log('ALL_SPEAK_JS_TESTS_PASSED');
"#;
    fs::write(&harness_path, harness)?;

    let out = Command::new("node")
        .arg(&harness_path)
        .arg(&app_path)
        .output()?;
    assert!(
        out.status.success(),
        "node speak harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ALL_SPEAK_JS_TESTS_PASSED"));
    Ok(())
}
