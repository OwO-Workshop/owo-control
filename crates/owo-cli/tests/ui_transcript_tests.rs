use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_cli::ui_api::UiAppState;
use owo_cli::ui_assets::{embedded_asset, render_index_html};
use owo_cli::ui_guard::{Method, Request, Route, STRICT_CSP, TransportMode, UiTarget, route};
use owo_cli::ui_http::{UiLoopbackServer, UiUnixServer};
use owo_config::{ConfigFile, ensure_secure_dir, write_atomic_secure};
use owo_ipc::{
    HealthResult, HealthStatus, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent, UnixIpcListener, serve_rpc_connection,
};
use serde_json::{Value, json};

struct TranscriptTestEnv {
    root: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    apps_dir: PathBuf,
}

impl TranscriptTestEnv {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("ut{tag}{}{id}", std::process::id() % 10000));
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

impl Drop for TranscriptTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct FakeLiveSpeakService {
    call_count: Arc<AtomicUsize>,
}

impl ServiceHandler for FakeLiveSpeakService {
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
        Ok(ServiceDescribeResult {
            service: "speak".to_string(),
            version: "0.3.2".to_string(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "owo_speak_live_snapshot".to_string(),
                description: "Read-only live transcript feed cursor".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "after_seq": { "type": "integer", "minimum": 0 }
                    }
                }),
                read_only: true,
                destructive: false,
                safety_kill_switch: false,
            }],
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, owo_ipc::IpcError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        if params.name != "owo_speak_live_snapshot" {
            return Err(owo_ipc::IpcError::Rpc {
                code: -32601,
                message: format!("unknown tool '{}'", params.name),
            });
        }
        let after_seq = params
            .arguments
            .get("after_seq")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let payload = if after_seq == 0 {
            json!({
                "mode": "meeting",
                "record_id": "mtg-001",
                "entries": [
                    {
                        "seq": 1,
                        "timestamp_ms": 1733500001000u64,
                        "speaker": "Me",
                        "text": "Can everyone hear",
                        "is_final": false
                    }
                ]
            })
        } else {
            json!({
                "mode": "meeting",
                "record_id": "mtg-001",
                "entries": [
                    {
                        "seq": 2,
                        "timestamp_ms": 1733500002500u64,
                        "speaker": "Me",
                        "text": "Can everyone hear me?",
                        "is_final": true
                    },
                    {
                        "seq": 3,
                        "timestamp_ms": 1733500005000u64,
                        "speaker": "Speaker 1",
                        "text": "Loud and clear.",
                        "is_final": true
                    },
                    {
                        "seq": 4,
                        "timestamp_ms": 1733500008000u64,
                        "speaker": "Speaker 2",
                        "text": "Let's start.",
                        "is_final": true
                    }
                ]
            })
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

#[test]
fn speak_meeting_route_target_and_loopback_url() -> Result<(), Box<dyn Error>> {
    let target = UiTarget::parse("speak/meeting")?;
    assert_eq!(target.surface, "speak");
    assert_eq!(target.path.as_deref(), Some("meeting"));
    assert_eq!(target.to_arg(), "speak/meeting");

    let env = TranscriptTestEnv::new("rt")?;
    let server = UiLoopbackServer::bind_ephemeral(env.ui_state(), Duration::from_secs(5))?;
    let url = server.url_for_target("speak", Some("meeting"));
    assert!(
        url.starts_with(&format!("http://127.0.0.1:{}/speak#t=", server.port())),
        "unexpected loopback url: {url}"
    );
    assert!(
        url.ends_with("/meeting"),
        "expected /meeting subpath fragment in url: {url}"
    );

    let req_unix = Request {
        method: Method::Get,
        target: "/speak",
        host_header: Some("owo-ui"),
        origin_header: Some("owo-ui://speak"),
        token_header: None,
        content_length_header: None,
        has_transfer_encoding: false,
    };
    assert_eq!(
        route(&req_unix, TransportMode::UnixSocket),
        Ok(Route::Index {
            surface: "speak".to_string()
        })
    );
    Ok(())
}

#[test]
fn speak_live_snapshot_rpc_over_unix_server_with_seq_cursor() -> Result<(), Box<dyn Error>> {
    let env = TranscriptTestEnv::new("rpc")?;
    env.write_mcp_policy(
        "schema_version = 1\ndefault_action = \"deny\"\n[services.speak]\nmode = \"read-only\"\n",
    )?;

    let speak_sock = env.runtime_dir.join("speak").join("control.sock");
    let listener = UnixIpcListener::bind(&speak_sock)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let handler = FakeLiveSpeakService {
        call_count: Arc::clone(&calls),
    };
    let speak_handle = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((stream, peer)) = listener.accept_verified() {
                let _ = serve_rpc_connection(stream, &peer, &handler);
            }
        }
    });

    let ui_sock = env.runtime_dir.join("ui.sock");
    let ux_server = UiUnixServer::bind(&ui_sock, env.ui_state(), Duration::from_secs(10))?;
    let ux_handle = thread::spawn(move || ux_server.serve());

    let body1 = r#"{"after_seq":0}"#;
    let r1 = send_unix_request(
        &ui_sock,
        &format!(
            "POST /api/svc/speak/live_snapshot HTTP/1.1\r\nHost: owo-ui\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
            body1.len()
        ),
    )?;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.body));
    assert_eq!(r1.header("content-security-policy"), Some(STRICT_CSP));
    let j1 = r1.json()?;
    let snap1: Value = serde_json::from_str(
        j1["content"][0]["text"]
            .as_str()
            .ok_or("missing content[0].text in first live_snapshot")?,
    )?;
    assert_eq!(snap1["mode"], "meeting");
    assert_eq!(snap1["entries"][0]["seq"], 1);
    assert_eq!(snap1["entries"][0]["is_final"], false);

    let body2 = r#"{"after_seq":1}"#;
    let r2 = send_unix_request(
        &ui_sock,
        &format!(
            "POST /api/svc/speak/live_snapshot HTTP/1.1\r\nHost: owo-ui\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
            body2.len()
        ),
    )?;
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.body));
    let j2 = r2.json()?;
    let snap2: Value = serde_json::from_str(
        j2["content"][0]["text"]
            .as_str()
            .ok_or("missing content[0].text in second live_snapshot")?,
    )?;
    assert_eq!(snap2["entries"].as_array().map(Vec::len), Some(3));
    assert_eq!(snap2["entries"][1]["speaker"], "Speaker 1");
    assert_eq!(snap2["entries"][2]["speaker"], "Speaker 2");

    let r_bye = send_unix_request(
        &ui_sock,
        "POST /api/bye HTTP/1.1\r\nHost: owo-ui\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    assert_eq!(r_bye.status, 200);
    ux_handle.join().map_err(|_| "unix server panicked")??;
    speak_handle.join().map_err(|_| "fake speak panicked")?;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn embedded_speak_ui_assets_strict_csp_and_live_transcript_contract() -> Result<(), Box<dyn Error>>
{
    let html = render_index_html("speak", "owo_brass");
    assert!(html.contains(r#"data-owo-surface="speak""#));
    assert!(!html.contains("style="));
    assert!(!html.contains("<style"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));

    let css = std::str::from_utf8(embedded_asset("app.css").ok_or("missing app.css")?.bytes)?;
    for selector in [
        ".owo-transcript-viewport",
        ".owo-transcript-turn",
        ".owo-speaker-pill",
        ".owo-speaker-pill--me",
        ".owo-speaker-pill--s1",
        ".owo-speaker-pill--s2",
        ".owo-speaker-pill--s3",
        ".owo-speaker-pill--others",
        ".owo-transcript-turn.is-partial",
        ".owo-transcript-turn.is-flagged",
    ] {
        assert!(css.contains(selector), "missing CSS selector {selector}");
    }
    assert!(!css.contains("http://"));
    assert!(!css.contains("https://"));

    let js = std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;
    assert!(js.contains("/api/svc/speak/live_snapshot"));
    assert!(js.contains("Meeting live"));
    assert!(js.contains("Listening"));
    assert!(js.contains("Jump to live"));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("eval("));
    assert!(!js.contains(".style."));
    assert!(!js.contains("setAttribute('style'"));
    assert!(!js.contains("http://"));
    assert!(!js.contains("https://"));
    Ok(())
}

#[test]
fn app_js_speak_meeting_and_live_transcript_runtime_behavior() -> Result<(), Box<dyn Error>> {
    let node_ok = Command::new("node").arg("--version").output();
    if node_ok.is_err() {
        return Ok(());
    }

    let js = std::str::from_utf8(embedded_asset("app.js").ok_or("missing app.js")?.bytes)?;

    let env = TranscriptTestEnv::new("js")?;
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
    this.children = [];
    this.attrs = {};
    this.dataset = {};
    this.listeners = {};
    this.parentNode = null;
    this.scrollTop = 0;
    this.scrollHeight = 400;
    this.clientHeight = 200;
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
const timers = new Map();
let nextTimerId = 1;
const copiedTexts = [];
const toasts = [];
const liveCalls = [];
let pollStep = 0;

const document = {
  documentElement: new FakeElement('html'),
  createElement: (tag) => new FakeElement(tag),
  getElementById: (id) => byId[id] || null,
  addEventListener: (t, fn) => { (docListeners[t] ||= []).push(fn); },
};
document.documentElement.dataset.owoSurface = 'speak';
document.documentElement.dataset.owoTheme = 'owo_brass';

const storage = new Map();
const windowObj = {
  location: {
    pathname: '/speak',
    hash: '#t=0123456789abcdef0123456789abcdef/meeting',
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
    clipboard: {
      writeText: async (text) => { copiedTexts.push(text); },
    },
  },
  OwOUI: {
    setToken: () => {},
    getToken: () => '0123456789abcdef0123456789abcdef',
    transport: () => 'loopback',
    applyTheme: (p) => p,
    toast: (msg, kind) => toasts.push({ msg, kind }),
    async call(path, body) {
      if (path === '/api/theme') return { active_preset: 'owo_brass', presets: [] };
      if (path === '/api/status') return { discovery: { services: [], apps: [] } };
      if (path === '/api/config') return { effective: { theme: { preset: 'owo_brass' } }, diagnostics: [] };
      if (path === '/api/mux/apps') return { apps: {} };
      if (path === '/api/mcp/doctor') return { overall_ok: true, policy_valid: true, checks: [] };
      if (path === '/api/approve/list') return { approvals: [] };
      if (path === '/api/svc/speak/live_snapshot') {
        liveCalls.push(body);
        pollStep += 1;
        if (pollStep === 1) {
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                mode: 'meeting',
                record_id: 'mtg-42',
                entries: [
                  { seq: 1, timestamp_ms: 1733500001000, speaker: 'Me', text: 'Hello team', is_final: false },
                ],
              }),
            }],
            is_error: false,
          };
        }
        if (pollStep === 2) {
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                mode: 'meeting',
                record_id: 'mtg-42',
                entries: [
                  { seq: 2, timestamp_ms: 1733500002500, speaker: 'Me', text: 'Hello team, welcome.', is_final: true },
                  { seq: 3, timestamp_ms: 1733500004000, speaker: 'Speaker 1', text: 'Thanks!', is_final: true },
                  { seq: 4, timestamp_ms: 1733500006000, speaker: 'Speaker 2', text: 'Ready here.', is_final: true },
                  { seq: 5, timestamp_ms: 1733500008000, speaker: 'Speaker 3', text: 'Same.', is_final: true },
                  { seq: 6, timestamp_ms: 1733500010000, speaker: 'Others', text: 'Background note.', is_final: true },
                ],
              }),
            }],
            is_error: false,
          };
        }
        if (pollStep === 3) {
          // Empty delta while still in same meeting -> must NOT tear down viewport DOM.
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                mode: 'meeting',
                record_id: 'mtg-42',
                entries: [],
              }),
            }],
            is_error: false,
          };
        }
        if (pollStep === 4) {
          // Session ends -> idle with null record_id.
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                mode: 'idle',
                record_id: null,
                entries: [],
              }),
            }],
            is_error: false,
          };
        }
        if (pollStep === 5) {
          // New meeting starts -> must reset prior finals & flaggedSeqs.
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                mode: 'meeting',
                record_id: 'mtg-43',
                entries: [
                  { seq: 1, timestamp_ms: 1733500100000, speaker: 'Me', text: 'Second meeting.', is_final: true },
                ],
              }),
            }],
            is_error: false,
          };
        }
        return {
          ok: false,
          status: 'prompt_user_required',
          approval_required: true,
          approval: { id: 'apr-1' },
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
  setTimeout(fn, ms) {
    const id = nextTimerId++;
    timers.set(id, { fn, ms });
    return id;
  },
  clearTimeout(id) { timers.delete(id); },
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
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

for (const fn of (docListeners.DOMContentLoaded || [])) fn();
await flush();

// 1. Deep-link fragment hydrated to #/meeting and focused meeting view rendered.
assert.equal(windowObj.location.hash, '#/meeting');
const main = byId['owo-main'];
const meetingPanels = main.findAll((e) => e.getAttribute('data-owo-speak-tab') === 'meeting');
assert.equal(meetingPanels.length, 1, 'expected meeting-focused speak panel');

// 2. First poll sent after_seq: 0 and rendered partial turn for Me + Meeting live badge.
assert.equal(liveCalls.length, 1);
assert.equal(liveCalls[0].after_seq, 0);
let turns = main.findAll((e) => e.classList.contains('owo-transcript-turn'));
assert.equal(turns.length, 1);
assert.equal(turns[0].classList.contains('is-partial'), true);
assert.equal(turns[0].findAll((e) => e.classList.contains('owo-speaker-pill--me')).length, 1);
const pills = main.findAll((e) => e.classList.contains('owo-pill') && e.textContent === 'Meeting live');
assert.equal(pills.length >= 1, true, 'expected Meeting live state pill');

// 3. Fire next poll timer -> sends after_seq: 1, promotes partial to final + renders all speakers.
assert.equal(timers.size, 1, 'expected one scheduled poll timer');
const [firstTimerId, firstTimer] = timers.entries().next().value;
timers.delete(firstTimerId);
firstTimer.fn();
await flush();

assert.equal(liveCalls.length, 2);
assert.equal(liveCalls[1].after_seq, 1);
turns = main.findAll((e) => e.classList.contains('owo-transcript-turn'));
assert.equal(turns.length, 5, 'partial for Me should be replaced by final turn');
assert.equal(turns.some((t) => t.classList.contains('is-partial')), false);
assert.equal(main.findAll((e) => e.classList.contains('owo-speaker-pill--me')).length, 1);
assert.equal(main.findAll((e) => e.classList.contains('owo-speaker-pill--s1')).length, 1);
assert.equal(main.findAll((e) => e.classList.contains('owo-speaker-pill--s2')).length, 1);
assert.equal(main.findAll((e) => e.classList.contains('owo-speaker-pill--s3')).length, 1);
assert.equal(main.findAll((e) => e.classList.contains('owo-speaker-pill--others')).length, 1);

// 4. Auto-scroll followed to bottom, then pauses on manual scroll-up and resumes on Jump to live.
const viewport = main.findAll((e) => e.classList.contains('owo-transcript-viewport'))[0];
assert.ok(viewport, 'expected transcript viewport');
assert.equal(viewport.scrollTop, viewport.scrollHeight);
viewport.scrollTop = 0;
viewport.dispatch('scroll');
const jumpBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.textContent === 'Jump to live')[0];
assert.ok(jumpBtn, 'expected Jump to live button after scrolling up');
jumpBtn.dispatch('click');
assert.equal(viewport.scrollTop, viewport.scrollHeight);

// 5. Flag & Copy actions work on a turn.
const flagBtn = turns[0].findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-action') === 'flag')[0];
assert.ok(flagBtn, 'expected per-turn Flag button');
flagBtn.dispatch('click');
assert.equal(turns[0].classList.contains('is-flagged'), true);
assert.equal(flagBtn.getAttribute('aria-pressed'), 'true');

const copyBtn = turns[0].findAll((e) => e.tagName === 'BUTTON' && e.getAttribute('data-action') === 'copy')[0];
assert.ok(copyBtn, 'expected per-turn Copy button');
copyBtn.dispatch('click');
await flush();
assert.equal(copiedTexts.length, 1);
assert.equal(copiedTexts[0].includes('Me: Hello team, welcome.'), true);

// 6. Third poll returns empty entries -> viewport DOM MUST NOT be rebuilt.
assert.equal(timers.size, 1);
const [t3Id, t3] = timers.entries().next().value;
timers.delete(t3Id);
t3.fn();
await flush();
assert.equal(liveCalls.length, 3);
assert.equal(liveCalls[2].after_seq, 6);
assert.equal(
  main.findAll((e) => e.classList.contains('owo-transcript-viewport'))[0],
  viewport,
  'no-op poll must not tear down viewport DOM'
);

// 7. Fourth poll goes idle (record_id: null), fifth starts mtg-43 -> resets prior turns.
const [t4Id, t4] = timers.entries().next().value;
timers.delete(t4Id);
t4.fn();
await flush();
const [t5Id, t5] = timers.entries().next().value;
timers.delete(t5Id);
t5.fn();
await flush();
turns = main.findAll((e) => e.classList.contains('owo-transcript-turn'));
assert.equal(turns.length, 1, 'new meeting after idle must reset prior meeting turns');
assert.equal(turns[0].findAll((e) => e.classList.contains('owo-transcript-text'))[0].textContent, 'Second meeting.');

// 8. Sixth poll returns approval_required: true -> poller stops and Retry button resumes.
assert.equal(timers.size, 1);
const [t6Id, t6] = timers.entries().next().value;
timers.delete(t6Id);
t6.fn();
await flush();
assert.equal(timers.size, 0, 'poller must stop on approval_required to prevent card spam');
const retryBtn = main.findAll((e) => e.tagName === 'BUTTON' && e.textContent === 'Retry')[0];
assert.ok(retryBtn, 'expected Retry button alongside Review Approval');

console.log('ALL_TRANSCRIPT_JS_TESTS_PASSED');
"#;
    fs::write(&harness_path, harness)?;

    let out = Command::new("node")
        .arg(&harness_path)
        .arg(&app_path)
        .output()?;
    assert!(
        out.status.success(),
        "node transcript harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ALL_TRANSCRIPT_JS_TESTS_PASSED"));
    Ok(())
}
