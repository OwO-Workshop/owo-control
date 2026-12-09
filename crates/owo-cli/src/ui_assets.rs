//! Compile-time embedded `.owo-spec/` UI assets and strict-CSP local SPA shell.
//!
//! Zero external URLs, zero runtime CDN fetches, zero inline scripts or styles.

use std::sync::OnceLock;

use crate::ui_guard::UiSurface;

include!(concat!(env!("OUT_DIR"), "/embedded_ui_assets_z.rs"));

unsafe extern "C" {
    fn uncompress(
        dest: *mut u8,
        dest_len: *mut libc::c_ulong,
        source: *const u8,
        source_len: libc::c_ulong,
    ) -> libc::c_int;
}

fn inflate_ui_asset(slot: &'static OnceLock<Vec<u8>>, entry: (usize, &[u8])) -> &'static [u8] {
    slot.get_or_init(|| {
        let (expected_len, compressed) = entry;
        let mut out = vec![0u8; expected_len];
        let mut dest_len = expected_len as libc::c_ulong;
        // SAFETY: `out` has capacity `expected_len` and `compressed` is a valid slice of
        // `compressed.len()` bytes; system `libz::uncompress` writes at most `dest_len` bytes.
        let rc = unsafe {
            uncompress(
                out.as_mut_ptr(),
                &mut dest_len,
                compressed.as_ptr(),
                compressed.len() as libc::c_ulong,
            )
        };
        if rc == 0 {
            out.truncate(dest_len as usize);
            out
        } else {
            Vec::new()
        }
    })
    .as_slice()
}

static THEMES_CSS_CACHE: OnceLock<Vec<u8>> = OnceLock::new();
static OWO_UI_CSS_CACHE: OnceLock<Vec<u8>> = OnceLock::new();
static OWO_UI_JS_CACHE: OnceLock<Vec<u8>> = OnceLock::new();

/// Embedded static asset with MIME content type.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedAsset {
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

const TOKENS_CSS: &str = include_str!("../../../.owo-spec/tokens/tokens.css");
/// Canonical shared theme catalog synced from `.owo-spec/themes/themes.json`.
pub const THEMES_JSON: &str = include_str!("../../../.owo-spec/themes/themes.json");
const FONT_SPACE_GROTESK: &[u8] =
    include_bytes!("../../../.owo-spec/ui-kit/fonts/sub-SpaceGrotesk-700.woff2");
const FONT_JETBRAINS_MONO: &[u8] =
    include_bytes!("../../../.owo-spec/ui-kit/fonts/sub-JetBrainsMono-400.woff2");

const ICON_OWO_LINE: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-line.svg");
const ICON_OWO_MUX: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-mux.svg");
const ICON_OWO_CONTROL: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-control.svg");
const ICON_OWO_SPEAK: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-speak.svg");
const ICON_OWO_TERMINAL: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-terminal.svg");
const ICON_OWO_PAD: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-pad.svg");
const ICON_OWO_STUDIO: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-studio.svg");
const ICON_OWO_MACROS: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-macros.svg");
const ICON_OWO_MAKER: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-maker.svg");
const ICON_OWO_PRINT: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-print.svg");
const ICON_OWO_HARNESS: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-harness.svg");
const ICON_OWO_MONITOR: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-monitor.svg");

/// Canonical 9 shared theme preset identifiers matching `.owo-spec/themes/themes.json`.
pub const CANONICAL_THEME_PRESETS: [&str; 9] = [
    "owo_brass",
    "midnight",
    "nord",
    "gruvbox",
    "catppuccin",
    "tokyo_night",
    "monochrome_dark",
    "slate_light",
    "monochrome_light",
];

/// Normalizes a theme preset or alias into one of the 9 canonical preset IDs.
#[must_use]
pub fn normalize_theme_preset(raw: &str) -> Option<&'static str> {
    let lowered = raw.trim().to_ascii_lowercase();
    match lowered.as_str() {
        "owo_brass" | "owo-brass" | "owobrass" | "default" => Some("owo_brass"),
        "midnight" => Some("midnight"),
        "nord" => Some("nord"),
        "gruvbox" | "gruvbox-dark" | "gruvbox_dark" => Some("gruvbox"),
        "catppuccin" | "catppuccin-mocha" | "catppuccin_mocha" => Some("catppuccin"),
        "tokyo_night" | "tokyo-night" => Some("tokyo_night"),
        "monochrome_dark" | "monochrome-dark" | "mono-dark" | "mono_dark" => {
            Some("monochrome_dark")
        }
        "slate_light" | "slate-light" | "light" => Some("slate_light"),
        "monochrome_light" | "monochrome-light" | "mono-light" | "mono_light" => {
            Some("monochrome_light")
        }
        _ => None,
    }
}

/// Returns `"light"` for light presets and `"dark"` for dark presets.
#[must_use]
pub fn theme_color_scheme(preset: &str) -> &'static str {
    match normalize_theme_preset(preset) {
        Some("slate_light" | "monochrome_light") => "light",
        _ => "dark",
    }
}

const APP_CSS: &str = r#"
.owo-kv {
  display: grid;
  grid-template-columns: 160px minmax(0, 1fr);
  gap: 8px 12px;
  font-size: 13px;
}

.owo-kv-key {
  color: var(--owo-text-muted, #8c8f96);
  font-weight: 600;
}

.owo-kv-val {
  color: var(--owo-text-primary, #eceae4);
  word-break: break-word;
}

.owo-swatch-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
  gap: 8px;
}

.owo-swatch-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border: 1px solid var(--owo-border-subtle, #262930);
  border-radius: var(--owo-radius-md, 6px);
  background: var(--owo-bg-surface, #121417);
  color: var(--owo-text-primary, #eceae4);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}

.owo-swatch-btn.is-active {
  border-color: var(--owo-accent-primary, #c8a86b);
  background: var(--owo-bg-surface-active, #1f2228);
}

.owo-status-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.owo-status-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
}

.owo-form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}

.owo-field--full {
  grid-column: 1 / -1;
}

.owo-app-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.owo-empty {
  padding: 16px;
  border: 1px dashed var(--owo-border-subtle, #262930);
  border-radius: var(--owo-radius-md, 6px);
  color: var(--owo-text-muted, #8c8f96);
  font-size: 13px;
}

.owo-brand-icon,
.owo-nav-icon,
.owo-surface-icon,
.owo-component-icon {
  flex: none;
  border-radius: 5px;
  display: block;
}

.owo-nav-item-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.owo-surface-heading {
  display: flex;
  align-items: center;
  gap: 10px;
}

.owo-component-lead {
  display: flex;
  align-items: center;
  gap: 10px;
}

.owo-transcript-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.owo-transcript-viewport {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 440px;
  min-height: 180px;
  overflow-y: auto;
  padding: 10px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
}

.owo-transcript-viewport--focused {
  max-height: 68vh;
  min-height: 320px;
}

.owo-transcript-turn {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 8px 10px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-panel, #17191d);
}

.owo-transcript-turn.is-partial {
  border-style: dashed;
  opacity: 0.86;
}

.owo-transcript-turn.is-flagged {
  border-left: 3px solid var(--owo-state-working, #e3b341);
  background: rgb(var(--owo-state-working-rgb, 227 179 65) / 0.08);
}

.owo-transcript-turn-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.owo-transcript-turn-meta,
.owo-transcript-turn-actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.owo-transcript-time {
  font-family: var(--owo-font-mono, 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 11px;
  font-variant-numeric: tabular-nums;
  color: var(--owo-text-muted, #8c8f96);
}

.owo-transcript-text {
  color: var(--owo-text-primary, #eceae4);
  font-size: 13px;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
}

.owo-transcript-turn.is-partial .owo-transcript-text {
  font-style: italic;
  color: var(--owo-text-secondary, #b8b6b0);
}

.owo-speaker-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 8px;
  border-radius: var(--owo-radius-pill, 999px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
  font-family: var(--owo-font-mono, 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 11px;
  font-weight: 600;
  line-height: 1.5;
}

.owo-speaker-pill--me {
  color: var(--owo-accent-primary, #c8a86b);
  border-color: rgb(var(--owo-accent-primary-rgb, 200 168 107) / 0.5);
  background: rgb(var(--owo-accent-primary-rgb, 200 168 107) / 0.14);
}

.owo-speaker-pill--s1 {
  color: var(--owo-state-thinking, #39c5cf);
  border-color: rgb(var(--owo-state-thinking-rgb, 57 197 207) / 0.45);
  background: rgb(var(--owo-state-thinking-rgb, 57 197 207) / 0.12);
}

.owo-speaker-pill--s2 {
  color: var(--owo-state-happy, #56d364);
  border-color: rgb(var(--owo-state-happy-rgb, 86 211 100) / 0.45);
  background: rgb(var(--owo-state-happy-rgb, 86 211 100) / 0.12);
}

.owo-speaker-pill--s3 {
  color: var(--owo-state-working, #e3b341);
  border-color: rgb(var(--owo-state-working-rgb, 227 179 65) / 0.45);
  background: rgb(var(--owo-state-working-rgb, 227 179 65) / 0.12);
}

.owo-speaker-pill--s4 {
  color: var(--owo-state-idle, #7c5cff);
  border-color: rgb(var(--owo-state-idle-rgb, 124 92 255) / 0.45);
  background: rgb(var(--owo-state-idle-rgb, 124 92 255) / 0.12);
}

.owo-speaker-pill--others {
  color: var(--owo-text-muted, #8c8f96);
  border-color: var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
}

.owo-btn-sm {
  padding: 3px 8px;
  font-size: 11px;
}

.owo-hidden {
  display: none;
}

.owo-print-alert {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 12px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
}

.owo-print-alert--critical {
  border-color: rgb(var(--owo-state-alert-rgb, 255 106 92) / 0.6);
  border-left: 3px solid var(--owo-state-alert, #ff6a5c);
  background: rgb(var(--owo-state-alert-rgb, 255 106 92) / 0.12);
}

.owo-print-alert--warning {
  border-color: rgb(var(--owo-state-working-rgb, 227 179 65) / 0.55);
  border-left: 3px solid var(--owo-state-working, #e3b341);
  background: rgb(var(--owo-state-working-rgb, 227 179 65) / 0.1);
}

.owo-print-metrics {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 8px;
}

.owo-print-metric {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 8px 10px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
}

.owo-print-sparkline {
  font-family: var(--owo-font-mono, 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 13px;
  letter-spacing: 1px;
  color: var(--owo-accent-primary, #c8a86b);
}

.owo-print-camera,
.owo-print-preview-img {
  display: block;
  max-width: 100%;
  max-height: 280px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
}

.owo-print-ams-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 8px;
}

.owo-print-ams-tray {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 8px 10px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
  font-size: 12px;
}

.owo-print-diff-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.owo-print-diff-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 10px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
  font-size: 12px;
}

.owo-print-diff-row--mismatch {
  border-left: 3px solid var(--owo-state-alert, #ff6a5c);
  background: rgb(var(--owo-state-alert-rgb, 255 106 92) / 0.1);
}

.owo-print-diff-row--match {
  border-left: 3px solid var(--owo-state-happy, #56d364);
}

.owo-print-card-expired {
  opacity: 0.65;
}

.owo-print-next-job {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--owo-radius-md, 6px);
  border: 1px solid var(--owo-border-subtle, #262930);
  background: var(--owo-bg-surface, #121417);
}
"#;

const APP_JS: &str = r#"
(function bootOwOControlUI() {
  'use strict';

  const SURFACES = [
    { id: 'config', label: 'Config', icon: '/icons/owo-control.svg', subtitle: 'Shared hub configuration (~/.config/owo/owo.toml)' },
    { id: 'mux', label: 'OwO Mux', icon: '/icons/owo-mux.svg', subtitle: 'Live OwO Mux settings over its 0600 control socket' },
    { id: 'speak', label: 'OwO Speak', icon: '/icons/owo-speak.svg', subtitle: 'Dictation overlay, Touch ID policy & vault status' },
    { id: 'hardware', label: 'OwO Hardware', icon: '/icons/owo-terminal.svg', subtitle: 'USB CDC broker, OwO Terminal & OwO Pad controls' },
    { id: 'macros', label: 'OwO Macros', icon: '/icons/owo-macros.svg', subtitle: 'Global hotkeys, keypad profiles, actions & permissions' },
    { id: 'maker', label: 'OwO Maker', icon: '/icons/owo-maker.svg', subtitle: 'Local CAD, ECAD, Blender & offline DFM toolchain' },
    { id: 'harness', label: 'OwO Harness', icon: '/icons/owo-harness.svg', subtitle: 'Zone A workspace ($OWO_HOME) & read-only skills' },
    { id: 'install', label: 'Installer', icon: '/icons/owo-line.svg', subtitle: 'Modular 3-Zone component installation (Micro-Approval gated)' },
    { id: 'setup', label: 'Setup Wizard', icon: '/icons/owo-line.svg', subtitle: 'Guided Apple Silicon onboarding, Persona Suites & lifecycle toggles' },
    { id: 'approve', label: 'Approvals', icon: '/icons/owo-control.svg', subtitle: 'Concept C Micro-Approval Cards for trust-boundary actions' },
    { id: 'print', label: 'OwO Print', icon: '/icons/owo-print.svg', subtitle: 'Local LAN slicer, printer telemetry & safety-gated print jobs' },
  ];

  const COMPONENTS = [
    { id: 'owo-mux', title: 'OwO Mux', icon: '/icons/owo-mux.svg', desc: 'Native Apple Silicon Agent Cockpit & WKWebView host' },
    { id: 'owo-speak', title: 'OwO Speak', icon: '/icons/owo-speak.svg', desc: 'Offline local dictation & floating Fn Metal pill' },
    { id: 'owo-hardware', title: 'OwO Hardware', icon: '/icons/owo-terminal.svg', desc: 'OwO Terminal & OwO Pad configurator and USB CDC bridge' },
    { id: 'owo-macros', title: 'OwO Macros', icon: '/icons/owo-macros.svg', desc: 'Headless global-hotkey, keypad profile & macro daemon' },
    { id: 'owo-maker', title: 'OwO Maker', icon: '/icons/owo-maker.svg', desc: 'Local-only build123d, KiCad 10, Blender & offline DFM toolchain' },
    { id: 'owo-print', title: 'OwO Print', icon: '/icons/owo-print.svg', desc: 'Local LAN 3D printing, slicing & Micro-Approval safety gates' },
    { id: 'owo-harness', title: 'OwO Harness', icon: '/icons/owo-harness.svg', desc: 'Zone A agent workflow rules, skills & OwO Monitor' },
    { id: 'owo-mcp', title: 'OwO MCP', icon: '/icons/owo-control.svg', desc: 'Standalone zero-network MCP stdio router' },
  ];

  const state = {
    surface: document.documentElement.dataset.owoSurface || 'config',
    themes: [],
    activePreset: document.documentElement.dataset.owoTheme || 'owo_brass',
    status: null,
    config: null,
    muxApps: {},
    editingMuxAppId: null,
    muxWorkspaces: [],
    muxWorkspacesError: null,
    doctor: null,
    approvals: [],
    setupStatus: null,
    selectedSuite: 'dev',
    consoleMode: 'stream',
    consoleOwodConnected: false,
    consoleEntries: [],
    consoleAbilities: [],
    consoleCommand: '',
    consoleArgsText: '{}',
    consoleApprovalToken: '',
    consoleResult: null,
    consoleError: null,
    consoleLoaded: false,
  };

  const THEME_CHANNEL_NAME = 'owo-theme';
  const THEME_STORAGE_KEY = 'owo_theme_preset';
  let themeChannel = null;

  function applySyncedTheme(preset) {
    if (typeof preset !== 'string' || !preset) {
      return;
    }
    const applied = window.OwOUI.applyTheme(preset);
    if (applied === state.activePreset) {
      return;
    }
    state.activePreset = applied;
    if (state.surface === 'config') {
      renderMain();
    }
  }

  function broadcastTheme(preset) {
    if (typeof preset !== 'string' || !preset) {
      return;
    }
    if (themeChannel) {
      try {
        themeChannel.postMessage({ preset });
      } catch (_err) {
        // Ignore closed or unsupported broadcast channels.
      }
    }
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.setItem(THEME_STORAGE_KEY, preset);
      }
    } catch (_err) {
      // Ignore restricted storage contexts.
    }
  }

  function wireThemeSync() {
    if (typeof BroadcastChannel !== 'undefined') {
      try {
        themeChannel = new BroadcastChannel(THEME_CHANNEL_NAME);
        themeChannel.addEventListener('message', (event) => {
          const data = event && event.data;
          const next = data && typeof data.preset === 'string'
            ? data.preset
            : (typeof data === 'string' ? data : null);
          if (next) {
            applySyncedTheme(next);
          }
        });
      } catch (_err) {
        themeChannel = null;
      }
    }
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('storage', (event) => {
        if (event && event.key === THEME_STORAGE_KEY && typeof event.newValue === 'string' && event.newValue) {
          applySyncedTheme(event.newValue);
        }
      });
    }
  }

  function hydrateFragmentToken() {
    const STORAGE_KEY = 'owo_ui_session_token';
    const hash = typeof window !== 'undefined' ? window.location.hash : '';
    let token = null;
    if (hash && hash.startsWith('#t=')) {
      // `#t=<token>/<subpath>` hands off the token and keeps the deep link as `#/<subpath>`.
      const parts = /^([0-9a-f]{32,128})(\/[a-z0-9_-]+(?:\/[a-z0-9_-]+)*)?$/i.exec(hash.slice(3).trim());
      if (parts) {
        const candidate = parts[1];
        token = candidate;
        try {
          window.sessionStorage.setItem(STORAGE_KEY, candidate);
        } catch (_err) {
          // Ignore restricted storage contexts.
        }
        try {
          window.history.replaceState(null, '', window.location.pathname + (parts[2] ? `#${parts[2]}` : ''));
        } catch (_err) {
          // Ignore restricted history APIs.
        }
      }
    }
    if (!token) {
      try {
        const stored = window.sessionStorage.getItem(STORAGE_KEY);
        if (stored && /^[0-9a-f]{32,128}$/i.test(stored)) {
          token = stored;
        }
      } catch (_err) {
        // Ignore restricted storage contexts.
      }
    }
    if (token) {
      try {
        window.OwOUI.setToken(token);
      } catch (_err) {
        // Fail closed; API calls will surface error cleanly.
      }
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function pillClass(tierOrState) {
    switch (tierOrState) {
      case 'live':
      case 'allow':
      case 'approved':
      case 'healthy':
      case 'happy':
      case 'ready':
      case 'match':
        return 'owo-pill owo-pill--happy';
      case 'read-only':
      case 'thinking':
        return 'owo-pill owo-pill--thinking';
      case 'prompt-user':
      case 'pending':
      case 'working':
      case 'printing':
      case 'awaiting_plate_clear':
        return 'owo-pill owo-pill--working';
      case 'denied':
      case 'error':
      case 'insecure':
      case 'alert':
      case 'mismatch':
      case 'missing':
      case 'expired':
        return 'owo-pill owo-pill--alert';
      case 'sleeping':
        return 'owo-pill owo-pill--sleeping';
      default:
        return 'owo-pill owo-pill--idle';
    }
  }

  function makeCard(title, badgeText, badgeKind) {
    const card = el('section', 'owo-card');
    const hdr = el('div', 'owo-card-header');
    hdr.appendChild(el('h2', '', title));
    if (badgeText) {
      hdr.appendChild(el('span', pillClass(badgeKind), badgeText));
    }
    const body = el('div', 'owo-card-body');
    card.appendChild(hdr);
    card.appendChild(body);
    return { card, body };
  }

  function makeIcon(src, className, size) {
    const img = el('img', className);
    img.src = src;
    img.alt = '';
    img.width = size;
    img.height = size;
    return img;
  }

  function renderNav() {
    const nav = document.getElementById('owo-nav');
    if (!nav) {
      return;
    }
    clear(nav);
    nav.appendChild(el('div', 'owo-nav-heading', 'Surfaces'));
    const pendingCount = state.approvals.filter((a) => a.status === 'pending').length;

    for (const item of SURFACES) {
      const btn = el('button', 'owo-nav-item');
      btn.type = 'button';
      if (state.surface === item.id) {
        btn.classList.add('is-active');
        btn.setAttribute('aria-current', 'page');
      }
      const lead = el('span', 'owo-nav-item-label');
      lead.appendChild(makeIcon(item.icon, 'owo-nav-icon', 18));
      lead.appendChild(el('span', '', item.label));
      btn.appendChild(lead);
      if (item.id === 'approve' && pendingCount > 0) {
        btn.appendChild(el('span', 'owo-pill owo-pill--working', String(pendingCount)));
      }
      btn.addEventListener('click', () => {
        state.surface = item.id;
        document.documentElement.dataset.owoSurface = item.id;
        renderNav();
        renderMain();
      });
      nav.appendChild(btn);
    }
  }

  async function refreshMuxWorkspaces() {
    try {
      const res = await window.OwOUI.call('/api/mux/workspaces');
      state.muxWorkspaces = res && Array.isArray(res.presets) ? res.presets : [];
      state.muxWorkspacesError = null;
    } catch (err) {
      state.muxWorkspaces = [];
      state.muxWorkspacesError = err && err.message ? err.message : 'Failed to load workspace presets';
    }
    renderMain();
  }

  async function refreshAll() {
    const [themeRes, statusRes, configRes, muxAppsRes, muxWorkspacesRes, doctorRes, approveRes, setupRes] = await Promise.all([
      window.OwOUI.call('/api/theme'),
      window.OwOUI.call('/api/status'),
      window.OwOUI.call('/api/config'),
      window.OwOUI.call('/api/mux/apps'),
      window.OwOUI.call('/api/mux/workspaces').catch((err) => ({ __error: err && err.message ? err.message : 'Failed to load workspace presets' })),
      window.OwOUI.call('/api/mcp/doctor'),
      window.OwOUI.call('/api/approve/list'),
      window.OwOUI.call('/api/setup/status'),
    ]);

    if (themeRes && Array.isArray(themeRes.presets)) {
      state.themes = themeRes.presets;
    }
    if (themeRes && typeof themeRes.active_preset === 'string') {
      state.activePreset = window.OwOUI.applyTheme(themeRes.active_preset);
    }
    state.status = statusRes;
    state.config = configRes;
    state.muxApps = muxAppsRes && muxAppsRes.apps && typeof muxAppsRes.apps === 'object' ? muxAppsRes.apps : {};
    if (state.editingMuxAppId && !Object.prototype.hasOwnProperty.call(state.muxApps, state.editingMuxAppId)) {
      state.editingMuxAppId = null;
    }
    if (muxWorkspacesRes && muxWorkspacesRes.__error) {
      state.muxWorkspaces = [];
      state.muxWorkspacesError = muxWorkspacesRes.__error;
    } else {
      state.muxWorkspaces = muxWorkspacesRes && Array.isArray(muxWorkspacesRes.presets) ? muxWorkspacesRes.presets : [];
      state.muxWorkspacesError = null;
    }
    state.doctor = doctorRes;
    state.approvals = approveRes && Array.isArray(approveRes.approvals) ? approveRes.approvals : [];
    state.setupStatus = setupRes || null;
    mux.loaded = false;
    printState.loaded = false;
    speakLive.approvalRequired = false;
    speakLive.policyDenied = false;
    speakControl.permLoaded = false;
    speakControl.permApprovalRequired = false;
    speakControl.permPolicyDenied = false;
    speakControl.permError = null;
    speakControl.actionApprovalRequired = false;
    speakControl.actionMessage = null;

    const transportEl = document.getElementById('owo-transport-pill');
    if (transportEl) {
      const mode = window.OwOUI.transport();
      transportEl.className = mode === 'owo-ui' ? 'owo-pill owo-pill--happy' : 'owo-pill owo-pill--thinking';
      transportEl.textContent = mode === 'owo-ui' ? 'AF_UNIX 0600' : '127.0.0.1 Token';
    }

    renderNav();
    renderMain();
  }

  function renderThemeCard() {
    const { card, body } = makeCard('Shared Theme Preset', state.activePreset, 'read-only');
    body.appendChild(
      el('p', '', 'Applies instantly across OwO Control WebViews, OwO Mux, and OwO Speak via ~/.config/owo/owo.toml.')
    );
    const grid = el('div', 'owo-swatch-grid');
    for (const preset of state.themes) {
      const btn = el('button', 'owo-swatch-btn');
      btn.type = 'button';
      if (preset.id === state.activePreset) {
        btn.classList.add('is-active');
      }
      btn.appendChild(el('span', '', preset.label || preset.id));
      btn.appendChild(el('span', 'owo-mono owo-muted', preset.appearance || 'dark'));
      btn.addEventListener('click', async () => {
        try {
          const res = await window.OwOUI.call('/api/theme', { preset: preset.id });
          if (res && typeof res.active_preset === 'string') {
            state.activePreset = window.OwOUI.applyTheme(res.active_preset);
            broadcastTheme(state.activePreset);
            window.OwOUI.toast(`Theme set to ${state.activePreset}`, 'ok');
            await refreshAll();
          }
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
      grid.appendChild(btn);
    }
    body.appendChild(grid);
    return card;
  }

  function renderConfigSurface(container) {
    container.appendChild(renderThemeCard());

    const eff = state.config && state.config.effective ? state.config.effective : {};
    const theme = eff.theme || {};
    const { card, body } = makeCard('Hub Configuration (owo.toml)', eff.active_profile || 'default', 'read-only');

    const form = el('form', 'owo-stack');
    const grid = el('div', 'owo-form-grid');

    const fields = [
      { key: 'theme.accent_hex', label: 'Accent Hex', value: theme.accent_hex || '#C8A86B' },
      { key: 'theme.font_family_mono', label: 'Monospace Font', value: theme.font_family_mono || 'JetBrains Mono' },
      { key: 'theme.font_size_pt', label: 'Font Size (pt)', value: String(theme.font_size_pt || 13) },
      { key: 'active_profile', label: 'Active Profile', value: eff.active_profile || 'default' },
    ];

    const inputs = [];
    for (const f of fields) {
      const wrap = el('label', 'owo-field');
      wrap.appendChild(el('span', 'owo-label', f.label));
      const input = el('input', 'owo-input');
      input.type = 'text';
      input.value = f.value;
      input.dataset.key = f.key;
      wrap.appendChild(input);
      grid.appendChild(wrap);
      inputs.push(input);
    }

    form.appendChild(grid);
    const actions = el('div', 'owo-row');
    const saveBtn = el('button', 'owo-btn owo-btn-primary', 'Save owo.toml');
    saveBtn.type = 'submit';
    actions.appendChild(saveBtn);
    form.appendChild(actions);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        for (const inp of inputs) {
          await window.OwOUI.call('/api/config/set', {
            file: 'owo',
            key: inp.dataset.key,
            value: inp.value.trim(),
          });
        }
        window.OwOUI.toast('Saved ~/.config/owo/owo.toml (0600 atomic write)', 'ok');
        await refreshAll();
      } catch (err) {
        window.OwOUI.toast(err.message, 'error');
      }
    });

    body.appendChild(form);
    container.appendChild(card);
    const diags = (state.config && Array.isArray(state.config.diagnostics)) ? state.config.diagnostics : [];
    if (diags.length > 0) {
      const { card: diagCard, body: diagBody } = makeCard(
        'Config Diagnostics',
        `${diags.length} ${diags.length === 1 ? 'issue' : 'issues'}`,
        'pending'
      );
      diagBody.appendChild(
        el(
          'p',
          '',
          'Some files in ~/.config/owo/ could not be loaded cleanly. Last-Known-Good settings remain active; restart owo ui to auto-tighten legacy 0644 permissions or fix invalid TOML below.'
        )
      );
      const diagList = el('div', 'owo-status-list');
      for (const d of diags) {
        const row = el('div', 'owo-status-row');
        row.appendChild(el('span', 'owo-mono', d.file || 'config'));
        row.appendChild(el('span', 'owo-muted', d.message || 'Validation error'));
        diagList.appendChild(row);
      }
      diagBody.appendChild(diagList);
      container.appendChild(diagCard);
    }
    container.appendChild(renderAutoUpdatesCard());
    container.appendChild(renderPolicyCard());
    container.appendChild(renderControlConsoleCard());
  }

  async function refreshConsoleStream() {
    try {
      const res = await window.OwOUI.call('/api/console/stream');
      state.consoleOwodConnected = Boolean(res && res.owod_connected);
      state.consoleEntries = Array.isArray(res && res.entries) ? res.entries : [];
      state.consoleAbilities = Array.isArray(res && res.abilities) ? res.abilities : [];
      state.consoleLoaded = true;
      if (state.surface === 'config') {
        renderMain();
      }
    } catch (err) {
      state.consoleError = err && err.message ? err.message : 'Failed to load console stream';
      state.consoleLoaded = true;
      if (state.surface === 'config') {
        renderMain();
      }
    }
  }

  function validateConsoleArgsAgainstSchema(argsObj, spec) {
    if (!spec || !spec.input_schema || typeof spec.input_schema !== 'object') {
      return null;
    }
    const required = Array.isArray(spec.input_schema.required) ? spec.input_schema.required : [];
    for (const key of required) {
      if (!Object.prototype.hasOwnProperty.call(argsObj, key)) {
        return `Missing required argument '${key}' for ${spec.command}`;
      }
    }
    return null;
  }

  function renderControlConsoleCard() {
    if (!state.consoleLoaded) {
      state.consoleLoaded = true;
      refreshConsoleStream();
    }
    const badgeText = state.consoleOwodConnected ? 'owod live' : 'standalone';
    const badgeVariant = state.consoleOwodConnected ? 'live' : 'read-only';
    const { card, body } = makeCard('Control Console / Mini-Terminal', badgeText, badgeVariant);
    card.dataset.owoPanel = 'control-console';

    const toolbar = el('div', 'owo-row');
    const streamBtn = el(
      'button',
      state.consoleMode === 'stream' ? 'owo-btn owo-btn-primary' : 'owo-btn',
      'Live Stream'
    );
    streamBtn.type = 'button';
    streamBtn.addEventListener('click', () => {
      state.consoleMode = 'stream';
      renderMain();
    });

    const sendBtn = el(
      'button',
      state.consoleMode === 'send' ? 'owo-btn owo-btn-primary' : 'owo-btn',
      'Interactive Send'
    );
    sendBtn.type = 'button';
    sendBtn.addEventListener('click', () => {
      state.consoleMode = 'send';
      renderMain();
    });

    const refreshBtn = el('button', 'owo-btn', 'Refresh');
    refreshBtn.type = 'button';
    refreshBtn.addEventListener('click', () => {
      refreshConsoleStream();
    });

    toolbar.appendChild(streamBtn);
    toolbar.appendChild(sendBtn);
    toolbar.appendChild(refreshBtn);
    body.appendChild(toolbar);

    if (state.consoleMode === 'stream') {
      body.appendChild(
        el(
          'p',
          'owo-muted',
          'Redacted 256-entry control-plane stream (RULE-036 scrubbed, <= 512 B preview, zero shell execution).'
        )
      );
      const list = el('div', 'owo-status-list');
      if (state.consoleEntries.length === 0) {
        list.appendChild(el('p', 'owo-muted', 'No control-plane events recorded yet.'));
      } else {
        const recent = state.consoleEntries.slice(-50).reverse();
        for (const entry of recent) {
          const row = el('div', 'owo-status-row');
          const label = [
            entry.ts_ms ? `${entry.ts_ms}ms` : '',
            entry.req_id != null ? `#${entry.req_id}` : '',
            entry.method || 'command.invoke',
            entry.command || entry.service_id || '',
          ]
            .filter(Boolean)
            .join(' ');
          row.appendChild(el('span', 'owo-mono', label));
          const meta = [
            entry.caller_origin || 'unknown',
            entry.duration_ms != null ? `${entry.duration_ms}ms` : '',
            entry.ok ? 'ok' : (entry.error_code || 'err'),
            entry.approval_state || '',
          ]
            .filter(Boolean)
            .join(' | ');
          row.appendChild(el('span', 'owo-muted', meta));
          list.appendChild(row);
          if (entry.preview) {
            list.appendChild(el('pre', 'owo-mono', String(entry.preview)));
          }
        }
      }
      body.appendChild(list);
      return card;
    }

    const form = el('form', 'owo-stack');
    const datalist = el('datalist', '');
    datalist.id = 'owo-console-abilities';
    for (const ab of state.consoleAbilities) {
      const opt = el('option', '');
      opt.value = ab.command;
      datalist.appendChild(opt);
    }
    form.appendChild(datalist);

    const cmdWrap = el('label', 'owo-field');
    cmdWrap.appendChild(el('span', 'owo-label', 'Command (<service_id>.<action>)'));
    const cmdInput = el('input', 'owo-input owo-mono');
    cmdInput.type = 'text';
    cmdInput.setAttribute('list', 'owo-console-abilities');
    cmdInput.placeholder = 'e.g. speak.health, mux.open_session, print.status';
    cmdInput.value = state.consoleCommand;
    cmdInput.addEventListener('input', () => {
      state.consoleCommand = cmdInput.value;
    });
    cmdWrap.appendChild(cmdInput);
    form.appendChild(cmdWrap);

    const matchedSpec = state.consoleAbilities.find((a) => a.command === state.consoleCommand.trim());
    if (matchedSpec) {
      form.appendChild(
        el(
          'p',
          'owo-muted',
          `${matchedSpec.description || matchedSpec.command} (risk: ${matchedSpec.risk_tier || 'read_only'})`
        )
      );
    }

    const argsWrap = el('label', 'owo-field');
    argsWrap.appendChild(el('span', 'owo-label', 'Arguments (JSON object)'));
    const argsInput = el('textarea', 'owo-input owo-mono');
    argsInput.rows = 4;
    argsInput.value = state.consoleArgsText;
    argsInput.addEventListener('input', () => {
      state.consoleArgsText = argsInput.value;
    });
    argsWrap.appendChild(argsInput);
    form.appendChild(argsWrap);

    const tokWrap = el('label', 'owo-field');
    tokWrap.appendChild(el('span', 'owo-label', 'Approval Token (optional, apr_...)'));
    const tokInput = el('input', 'owo-input owo-mono');
    tokInput.type = 'text';
    tokInput.placeholder = 'Leave blank unless re-submitting an approved card';
    tokInput.value = state.consoleApprovalToken;
    tokInput.addEventListener('input', () => {
      state.consoleApprovalToken = tokInput.value;
    });
    tokWrap.appendChild(tokInput);
    form.appendChild(tokWrap);

    const actions = el('div', 'owo-row');
    const runBtn = el('button', 'owo-btn owo-btn-primary', 'Invoke Command');
    runBtn.type = 'submit';
    actions.appendChild(runBtn);
    form.appendChild(actions);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      state.consoleError = null;
      state.consoleResult = null;
      const command = state.consoleCommand.trim();
      let parsedArgs;
      try {
        parsedArgs = JSON.parse(state.consoleArgsText.trim() || '{}');
      } catch (err) {
        state.consoleError = `Invalid JSON arguments: ${err.message}`;
        renderMain();
        return;
      }
      if (!parsedArgs || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
        state.consoleError = 'Arguments must be a JSON object.';
        renderMain();
        return;
      }
      const spec = state.consoleAbilities.find((a) => a.command === command);
      const schemaErr = validateConsoleArgsAgainstSchema(parsedArgs, spec);
      if (schemaErr) {
        state.consoleError = schemaErr;
        renderMain();
        return;
      }
      const payload = { command, arguments: parsedArgs };
      if (state.consoleApprovalToken.trim()) {
        payload.approval_token = state.consoleApprovalToken.trim();
      }
      try {
        const res = await window.OwOUI.call('/api/console/invoke', payload);
        state.consoleResult = res;
        refreshConsoleStream();
      } catch (err) {
        state.consoleError = err && err.message ? err.message : 'Console invoke failed';
        renderMain();
      }
    });

    body.appendChild(form);

    if (state.consoleError) {
      body.appendChild(el('p', 'owo-muted', `Error: ${state.consoleError}`));
    }
    if (state.consoleResult) {
      if (state.consoleResult.code === 'APPROVAL_REQUIRED') {
        const box = el('div', 'owo-stack');
        box.appendChild(
          el(
            'p',
            'owo-muted',
            `Approval required (${state.consoleResult.approval_id || 'staged'}): review and confirm in Approvals.`
          )
        );
        const openApprove = el('button', 'owo-btn owo-btn-primary', 'Open Approval Card (owo ui approve)');
        openApprove.type = 'button';
        openApprove.addEventListener('click', () => {
          state.surface = 'approve';
          document.documentElement.dataset.owoSurface = 'approve';
          refreshAll();
        });
        box.appendChild(openApprove);
        body.appendChild(box);
      } else {
        body.appendChild(el('pre', 'owo-mono', JSON.stringify(state.consoleResult, null, 2)));
      }
    }

    return card;
  }

  async function stagePolicyEnable(service, mode) {
    try {
      await window.OwOUI.call('/api/approve/stage', {
        kind: 'update_mcp_policy',
        service,
        mode,
      });
      window.OwOUI.toast(`Staged policy update: ${service} -> ${mode}`, 'ok');
      state.surface = 'approve';
      document.documentElement.dataset.owoSurface = 'approve';
      renderNav();
      await refreshAll();
    } catch (err) {
      window.OwOUI.toast(err.message, 'error');
    }
  }

  function renderAutoUpdatesCard() {
    const updates = (state.config && state.config.effective && state.config.effective.owo && state.config.effective.owo.updates) || {
      auto_check: false,
      auto_apply: false,
    };
    const autoCheck = Boolean(updates.auto_check);
    const autoApply = Boolean(updates.auto_apply);
    const { card, body } = makeCard(
      'Opt-In Auto-Updates (OFF by Default)',
      autoCheck || autoApply ? 'opt-in active' : 'zero-network default',
      autoCheck || autoApply ? 'working' : 'healthy'
    );
    body.appendChild(
      el(
        'p',
        '',
        'Auto-updates are strictly opt-in and OFF by default in ~/.config/owo/owo.toml. Even when enabled via Micro-Approval Card, checks/downloads run exclusively through Zone B2 owo-fetch + Zone B3 offline verifier.'
      )
    );
    const list = el('div', 'owo-status-list');
    const items = [
      { key: 'updates.auto_check', label: 'Background release checks (auto_check)', current: autoCheck },
      { key: 'updates.auto_apply', label: 'Auto-apply verified updates (auto_apply)', current: autoApply },
    ];
    for (const item of items) {
      const row = el('div', 'owo-status-row');
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', item.label));
      info.appendChild(el('span', 'owo-muted owo-mono', `${item.key} = ${item.current}`));
      row.appendChild(info);

      const right = el('div', 'owo-row');
      right.appendChild(el('span', pillClass(item.current ? 'working' : 'off'), item.current ? 'true' : 'false'));
      const nextVal = !item.current;
      const btn = el('button', 'owo-btn', nextVal ? 'Stage Enable' : 'Stage Disable');
      btn.type = 'button';
      btn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/approve/stage', {
            kind: 'config_set',
            file: 'owo',
            key: item.key,
            value: String(nextVal),
          });
          window.OwOUI.toast(`Staged ${item.key} = ${nextVal}`, 'ok');
          state.surface = 'approve';
          await refreshAll();
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
      right.appendChild(btn);
      row.appendChild(right);
      list.appendChild(row);
    }
    body.appendChild(list);
    return card;
  }

  function renderPolicyCard() {
    const doctor = state.doctor || {};
    const valid = Boolean(doctor.policy_valid);
    const { card, body } = makeCard(
      'MCP Policy (mcp-policy.toml)',
      valid ? 'valid 0600' : 'fail-closed',
      valid ? 'healthy' : 'pending'
    );
    body.appendChild(
      el('p', '', 'Every policy tier change stages a Concept C Micro-Approval Card before touching ~/.config/owo/mcp-policy.toml.')
    );

    if (!valid) {
      const notice = el('div', 'owo-status-row');
      notice.appendChild(
        el(
          'span',
          'owo-muted',
          'mcp-policy.toml is missing or invalid, so services are fail-closed. Stage a default policy entry in 1 click to initialize it.'
        )
      );
      const initBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Initialize Policy');
      initBtn.type = 'button';
      initBtn.addEventListener('click', () => stagePolicyEnable('control', 'prompt-user'));
      notice.appendChild(initBtn);
      body.appendChild(notice);
    }

    const list = el('div', 'owo-status-list');
    const tiers = Array.isArray(doctor.service_tiers) ? doctor.service_tiers : [];
    for (const pair of tiers) {
      const svc = pair[0];
      const tier = pair[1];
      const row = el('div', 'owo-status-row');
      row.appendChild(el('span', 'owo-mono', svc));

      const right = el('div', 'owo-row');
      right.appendChild(el('span', pillClass(tier), tier));

      const sel = el('select', 'owo-select');
      for (const optVal of ['off', 'read-only', 'prompt-user', 'allow']) {
        const opt = document.createElement('option');
        opt.value = optVal;
        opt.textContent = optVal;
        if (optVal === tier) {
          opt.selected = true;
        }
        sel.appendChild(opt);
      }
      const stageBtn = el('button', 'owo-btn', 'Stage Change');
      stageBtn.type = 'button';
      stageBtn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/approve/stage', {
            kind: 'update_mcp_policy',
            service: svc,
            mode: sel.value,
          });
          window.OwOUI.toast(`Staged policy update for ${svc} -> ${sel.value}`, 'ok');
          state.surface = 'approve';
          await refreshAll();
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });

      right.appendChild(sel);
      right.appendChild(stageBtn);
      row.appendChild(right);
      list.appendChild(row);
    }
    body.appendChild(list);
    return card;
  }

  function renderMuxAppsCard() {
    const entries = Object.entries(state.muxApps || {});
    const { card, body } = makeCard(
      'External App Sessions',
      `${entries.length} ${entries.length === 1 ? 'preset' : 'presets'}`,
      'live'
    );
    body.appendChild(
      el(
        'p',
        '',
        'Declarative [mux.apps.<id>] launchers in ~/.config/owo/mux.toml (argv-only, zero shell evaluation, 0600 atomic writes).'
      )
    );

    if (entries.length === 0) {
      body.appendChild(
        el('div', 'owo-empty', 'No external app presets configured in ~/.config/owo/mux.toml yet.')
      );
    } else {
      const list = el('div', 'owo-status-list');
      for (const [id, app] of entries) {
        const row = el('div', 'owo-status-row');
        const left = el('div', 'owo-stack');

        const titleRow = el('div', 'owo-row');
        titleRow.appendChild(el('strong', '', app.title || id));
        titleRow.appendChild(el('code', '', id));
        left.appendChild(titleRow);

        const argvParts = [app.command].concat(Array.isArray(app.args) ? app.args : []);
        left.appendChild(el('code', '', argvParts.join(' ')));

        const meta = el('div', 'owo-app-meta');
        const dockMode = app.dock === false ? 'floating' : 'docked';
        meta.appendChild(el('span', pillClass(app.dock === false ? 'idle' : 'live'), dockMode));
        if (app.folder) {
          meta.appendChild(el('span', 'owo-pill owo-pill--thinking', `folder: ${app.folder}`));
        }
        if (app.bundle_id) {
          meta.appendChild(el('span', 'owo-muted owo-mono', `bundle: ${app.bundle_id}`));
        }
        if (app.app_name) {
          meta.appendChild(el('span', 'owo-muted owo-mono', `app: ${app.app_name}`));
        }
        left.appendChild(meta);
        row.appendChild(left);

        const right = el('div', 'owo-row');
        const editBtn = el('button', 'owo-btn', 'Edit');
        editBtn.type = 'button';
        editBtn.addEventListener('click', () => {
          state.editingMuxAppId = id;
          renderMain();
        });
        const removeBtn = el('button', 'owo-btn owo-btn-danger', 'Remove');
        removeBtn.type = 'button';
        removeBtn.addEventListener('click', async () => {
          try {
            await window.OwOUI.call('/api/mux/apps/remove', { id });
            if (state.editingMuxAppId === id) {
              state.editingMuxAppId = null;
            }
            window.OwOUI.toast(`Removed preset '${id}' from mux.toml`, 'ok');
            await refreshAll();
          } catch (err) {
            window.OwOUI.toast(err.message, 'error');
          }
        });
        right.appendChild(editBtn);
        right.appendChild(removeBtn);
        row.appendChild(right);
        list.appendChild(row);
      }
      body.appendChild(list);
    }

    const editingId = state.editingMuxAppId;
    const editingApp = editingId && state.muxApps[editingId] ? state.muxApps[editingId] : null;

    const form = el('form', 'owo-stack');
    form.appendChild(
      el('h3', '', editingId ? `Edit Preset: ${editingId}` : 'Add External App Preset')
    );

    const grid = el('div', 'owo-form-grid');

    function makeTextField(label, value, placeholder, disabled) {
      const wrap = el('label', 'owo-field');
      wrap.appendChild(el('span', 'owo-label', label));
      const input = el('input', 'owo-input');
      input.type = 'text';
      input.value = value || '';
      if (placeholder) {
        input.placeholder = placeholder;
      }
      if (disabled) {
        input.disabled = true;
      }
      wrap.appendChild(input);
      grid.appendChild(wrap);
      return input;
    }

    const idInput = makeTextField('Preset ID (slug)', editingId || '', 'example-app', Boolean(editingId));
    const titleInput = makeTextField('Title', editingApp ? editingApp.title : '', 'Example App', false);
    const cmdInput = makeTextField(
      'Command Path (absolute or ~/...)',
      editingApp ? editingApp.command : '',
      '/Applications/Example.app',
      false
    );
    const folderInput = makeTextField('Sidebar Folder (optional)', editingApp ? editingApp.folder : '', 'Tools', false);
    const bundleInput = makeTextField(
      'Bundle ID (optional)',
      editingApp ? editingApp.bundle_id : '',
      'com.example.app',
      false
    );
    const appNameInput = makeTextField(
      'App Name (optional)',
      editingApp ? editingApp.app_name : '',
      'Example',
      false
    );

    const dockWrap = el('label', 'owo-field');
    dockWrap.appendChild(el('span', 'owo-label', 'Dock Mode'));
    const dockSelect = el('select', 'owo-select');
    const optDock = document.createElement('option');
    optDock.value = 'true';
    optDock.textContent = 'Docked (Center Stage)';
    const optFloat = document.createElement('option');
    optFloat.value = 'false';
    optFloat.textContent = 'Floating (Standalone)';
    if (editingApp && editingApp.dock === false) {
      optFloat.selected = true;
    } else {
      optDock.selected = true;
    }
    dockSelect.appendChild(optDock);
    dockSelect.appendChild(optFloat);
    dockWrap.appendChild(dockSelect);
    grid.appendChild(dockWrap);

    const argsWrap = el('label', 'owo-field owo-field--full');
    argsWrap.appendChild(el('span', 'owo-label', 'Arguments (one argv entry per line, optional)'));
    const argsInput = el('textarea', 'owo-textarea');
    argsInput.placeholder = '--flag\n--profile=default';
    argsInput.value = editingApp && Array.isArray(editingApp.args) ? editingApp.args.join('\n') : '';
    argsWrap.appendChild(argsInput);
    grid.appendChild(argsWrap);

    form.appendChild(grid);

    const actions = el('div', 'owo-row');
    const saveBtn = el(
      'button',
      'owo-btn owo-btn-primary',
      editingId ? 'Update Preset' : 'Save Preset'
    );
    saveBtn.type = 'submit';
    actions.appendChild(saveBtn);

    if (editingId) {
      const cancelBtn = el('button', 'owo-btn owo-btn-ghost', 'Cancel Edit');
      cancelBtn.type = 'button';
      cancelBtn.addEventListener('click', () => {
        state.editingMuxAppId = null;
        renderMain();
      });
      actions.appendChild(cancelBtn);
    }

    form.appendChild(actions);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const id = (editingId || idInput.value).trim();
      const title = titleInput.value.trim();
      const command = cmdInput.value.trim();
      const args = argsInput.value
        .split('\n')
        .filter((line) => line.length > 0);
      const payload = {
        id,
        title,
        command,
        args,
        dock: dockSelect.value !== 'false',
      };
      const bundleId = bundleInput.value.trim();
      const appName = appNameInput.value.trim();
      const folder = folderInput.value.trim();
      if (bundleId.length > 0) {
        payload.bundle_id = bundleId;
      }
      if (appName.length > 0) {
        payload.app_name = appName;
      }
      if (folder.length > 0) {
        payload.folder = folder;
      }

      try {
        await window.OwOUI.call('/api/mux/apps/set', payload);
        state.editingMuxAppId = null;
        window.OwOUI.toast(`Saved preset '${id}' to ~/.config/owo/mux.toml (0600 atomic write)`, 'ok');
        await refreshAll();
      } catch (err) {
        window.OwOUI.toast(err.message, 'error');
      }
    });

    body.appendChild(form);
    return card;
  }

  function renderProductSurface(container, productId) {
    const status = state.status || {};
    const discovery = status.discovery || {};
    const sockets = Array.isArray(discovery.sockets) ? discovery.sockets : [];
    const matching = sockets.filter((s) => s.service === productId);
    const allSockets = matching.length > 0 ? matching : sockets;

    if (productId === 'hardware') {
      const fbMode = document.documentElement.dataset.owoBundleFallback || 'missing';
      const fbBadge = fbMode === 'invalid' ? 'integrity failed' : 'bundle missing';
      const fbKind = fbMode === 'invalid' ? 'insecure' : 'idle';
      const fbMsg = fbMode === 'invalid'
        ? 'OwO Hardware bundle failed pinned version or SHA-256 integrity verification. Showing read-only local status card.'
        : 'OwO Hardware bundle is not installed. Showing read-only local status card. Install OwO Hardware or set OWO_HARDWARE_BUNDLE_DIR to enable Terminal and Pad controls.';
      const fbCard = makeCard('OwO Hardware Bundle (Fallback)', fbBadge, fbKind);
      fbCard.body.appendChild(el('p', 'owo-muted', fbMsg));
      container.appendChild(fbCard.card);
    }

    const { card, body } = makeCard(`Local 0600 AF_UNIX Status (${productId})`, productId, 'read-only');
    if (allSockets.length === 0) {
      body.appendChild(el('div', 'owo-empty', 'No local sockets discovered.'));
    } else {
      const list = el('div', 'owo-status-list');
      for (const sock of allSockets) {
        const row = el('div', 'owo-status-row');
        const left = el('div', 'owo-stack');
        left.appendChild(el('strong', '', sock.service));
        left.appendChild(el('code', '', sock.socket_path));
        row.appendChild(left);
        const stateLabel = sock.reachable ? 'live' : sock.exists && !sock.permissions_ok ? 'insecure' : 'offline';
        row.appendChild(el('span', pillClass(stateLabel), stateLabel));
        list.appendChild(row);
      }
      body.appendChild(list);
    }
    container.appendChild(card);

    if (productId === 'harness') {
      const hCard = makeCard('$OWO_HOME (Trust Zone A)', discovery.owo_home_exists ? 'present' : 'absent', discovery.owo_home_exists ? 'healthy' : 'idle');
      const kv = el('div', 'owo-kv');
      kv.appendChild(el('div', 'owo-kv-key', 'Resolved Path'));
      kv.appendChild(el('code', 'owo-kv-val', discovery.owo_home || 'unset'));
      kv.appendChild(el('div', 'owo-kv-key', 'Zone Policy'));
      kv.appendChild(el('div', 'owo-kv-val', 'Pull-only rules/skills; zero silent execution from Zone B1.'));
      hCard.body.appendChild(kv);
      container.appendChild(hCard.card);
    }
  }

  const MUX_TABS = [
    { id: 'appearance', label: 'Appearance' },
    { id: 'terminal', label: 'Terminal' },
    { id: 'workspace', label: 'Workspace' },
    { id: 'alerts', label: 'Alerts' },
    { id: 'hosts', label: 'Hosts' },
    { id: 'apps', label: 'Apps' },
  ];

  const MUX_READS = {
    settings: 'get_settings',
    state: 'get_state',
    palettes: 'list_palettes',
    ambients: 'list_ambients',
    themes: 'list_terminal_themes',
    keepAlive: 'get_keep_alive_status',
  };

  const MUX_ICON_PACKS = [
    { id: 'owo_standard', label: 'OwO Standard' },
    { id: 'agent', label: 'Agent (matches each Session)' },
  ];

  const MUX_ADDONS = ['speak', 'control', 'hardware', 'harness'];

  const MUX_STATUS_BAR = [
    ['visible', 'Show status bar'],
    ['show_context_window', 'Context window'],
    ['show_5h_quota', '5h quota'],
    ['show_7d_quota', '7d quota'],
    ['show_pace', 'Pace'],
    ['show_subagents', 'Subagents'],
    ['show_system_summary', 'System summary'],
  ];

  const MUX_NOTIFY_TOGGLES = [
    ['toast_enabled', 'Show toasts'],
    ['bell_enabled', 'macOS Bell'],
    ['auto_dismiss', 'Auto-dismiss toasts'],
    ['notify_on_attention', 'Notify on needs-attention'],
    ['notify_on_error', 'Notify on error'],
    ['notify_on_info', 'Notify on info'],
  ];

  const MUX_TOAST_COLORS = [
    ['toast_info_color', 'info', 'Info toast color'],
    ['toast_attention_color', 'attention', 'Attention toast color'],
    ['toast_error_color', 'error', 'Error toast color'],
    ['toast_success_color', 'success', 'Success toast color'],
  ];

  // Terminal fields whose JSON type alone does not say which values Mux accepts.
  const MUX_TERMINAL_CHOICES = {
    cursor_style: ['block', 'bar', 'underline', 'block_hollow'],
    clipboard_write_policy: ['allow', 'deny'],
    cursor_blink: [null, true, false],
  };

  const mux = { loaded: false, loading: false, data: {}, errors: {} };

  function muxTab() {
    const m = /^#\/([a-z]+)$/.exec(window.location.hash || '');
    return m && MUX_TABS.some((t) => t.id === m[1]) ? m[1] : 'appearance';
  }

  function muxCall(tool, args) {
    return window.OwOUI.call(`/api/svc/mux/${tool}`, args || {});
  }

  async function loadMux() {
    const keys = Object.keys(MUX_READS);
    const results = await Promise.allSettled(keys.map((k) => muxCall(MUX_READS[k])));
    mux.data = {};
    mux.errors = {};
    keys.forEach((k, i) => {
      if (results[i].status === 'fulfilled') {
        mux.data[k] = results[i].value;
      } else {
        mux.errors[k] = results[i].reason;
      }
    });
    mux.loaded = true;
  }

  async function rereadMux(keys) {
    for (const k of keys) {
      try {
        mux.data[k] = await muxCall(MUX_READS[k]);
        delete mux.errors[k];
      } catch (err) {
        mux.errors[k] = err;
      }
    }
    renderMain();
  }

  async function muxRun(tool, args, okMessage, rereadKeys) {
    try {
      await muxCall(tool, args);
      window.OwOUI.toast(okMessage, 'ok');
    } catch (err) {
      window.OwOUI.toast(err.message, 'error');
    }
    await rereadMux(rereadKeys || ['settings']);
  }

  // Number('') is 0 and Number('x') is NaN (sent as null), so refuse both here.
  function muxNumber(v, label, apply) {
    const n = Number(v);
    if (v.trim() === '' || !Number.isFinite(n)) {
      window.OwOUI.toast(`${label}: enter a number`, 'error');
      return undefined;
    }
    return apply(n);
  }

  function muxSet(patch, label) {
    return muxRun('update_settings', patch, `Saved ${label}`, ['settings']);
  }

  function muxField(label, control) {
    const wrap = el('label', 'owo-field');
    wrap.appendChild(el('span', 'owo-label', label));
    wrap.appendChild(control);
    return wrap;
  }

  function muxCheckbox(checked, onChange) {
    const input = el('input');
    input.type = 'checkbox';
    input.checked = Boolean(checked);
    input.addEventListener('change', () => onChange(input.checked));
    return input;
  }

  function muxToggle(label, checked, onChange) {
    const wrap = el('label', 'owo-row');
    wrap.appendChild(muxCheckbox(checked, onChange));
    wrap.appendChild(el('span', '', label));
    return wrap;
  }

  // Options carry JSON-encoded values so null and boolean choices survive the <select> round trip.
  function muxSelect(options, value, onChange) {
    const sel = el('select', 'owo-select');
    const current = JSON.stringify(value === undefined ? null : value);
    let matched = false;
    for (const o of options) {
      const opt = el('option', '', o.label);
      opt.value = JSON.stringify(o.id);
      if (opt.value === current) {
        opt.selected = true;
        matched = true;
      }
      sel.appendChild(opt);
    }
    if (!matched) {
      const opt = el('option', '', `${value} (current)`);
      opt.value = current;
      opt.selected = true;
      sel.insertBefore(opt, sel.firstChild);
    }
    sel.addEventListener('change', () => onChange(JSON.parse(sel.value)));
    return sel;
  }

  function muxInput(type, value, onCommit) {
    const input = el('input', 'owo-input');
    input.type = type;
    input.value = value === null || value === undefined ? '' : String(value);
    input.addEventListener('change', () => onCommit(input.value));
    return input;
  }

  function muxButton(label, cls, onClick) {
    const btn = el('button', cls, label);
    btn.type = 'button';
    btn.addEventListener('click', onClick);
    return btn;
  }

  function muxColor(label, value, fallback, onSet, onReset) {
    const row = el('div', 'owo-row');
    row.appendChild(muxInput('color', value || fallback || '#000000', onSet));
    row.appendChild(el('span', 'owo-mono owo-muted', value || `default ${fallback || ''}`));
    row.appendChild(muxButton('Reset', 'owo-btn owo-btn-ghost', onReset));
    return muxField(label, row);
  }

  function muxErrorNote(container, key) {
    const err = mux.errors[key];
    if (err) {
      container.appendChild(el('div', 'owo-empty', `${MUX_READS[key]} failed: ${err.message}`));
    }
  }

  function muxCatalog(list, currentCustomId) {
    const builtIn = list && Array.isArray(list.built_in) ? list.built_in : [];
    const custom = list && Array.isArray(list.custom) ? list.custom : [];
    const known = custom.some((p) => p.id === currentCustomId);
    return builtIn
      .map((p) => ({ id: p.id, label: p.label || p.id }))
      .concat(custom.map((p) => ({ id: `custom:${p.id}`, label: `${p.label || p.id} (custom)` })))
      .concat(currentCustomId && !known ? [{ id: `custom:${currentCustomId}`, label: `${currentCustomId} (custom)` }] : []);
  }

  function renderMuxAppearance(container, s) {
    const buddy = makeCard('Buddy Icon Pack', s.icon_pack, 'read-only');
    const grid = el('div', 'owo-form-grid');
    grid.appendChild(muxField('Icon pack', muxSelect(MUX_ICON_PACKS, s.icon_pack, (v) => muxSet({ 'icon_pack': v }, 'icon pack'))));
    grid.appendChild(muxField('Unlocked local pack id', muxInput('text', s.active_local_pack_id, (v) => {
      if (v.trim()) {
        muxSet({ 'local_buddy_pack': v.trim() }, 'local Buddy pack');
      }
    })));
    buddy.body.appendChild(grid);
    buddy.body.appendChild(muxButton(`Reset per-Session Buddy overrides (${s.session_override_count || 0})`, 'owo-btn', () => {
      if (window.confirm('Apply the workspace Buddy to every Session and clear per-Session overrides?')) {
        muxSet({ 'apply_to_all': true }, 'Buddy for all Sessions');
      }
    }));
    container.appendChild(buddy.card);

    const theme = makeCard('Theme', s.theme_preset, 'read-only');
    const tgrid = el('div', 'owo-form-grid');
    const themeValue = s.custom_palette_id ? `custom:${s.custom_palette_id}` : s.theme_preset;
    tgrid.appendChild(muxField('Theme preset or saved palette', muxSelect(
      muxCatalog(mux.data.palettes, s.custom_palette_id), themeValue,
      (v) => muxSet({ 'theme_preset': v }, 'theme')
    )));
    tgrid.appendChild(muxColor('Needs-Attention color', s.attention_color, s.effective_attention_color,
      (v) => muxSet({ 'attention_color': v }, 'attention color'),
      () => muxSet({ 'attention_color': null }, 'attention color (default)')));
    theme.body.appendChild(tgrid);
    muxErrorNote(theme.body, 'palettes');
    container.appendChild(theme.card);

    const iface = makeCard('Interface');
    const igrid = el('div', 'owo-form-grid');
    igrid.appendChild(muxToggle('Inline Sidebar Buddies', s.show_inline_buddies, (v) => muxSet({ 'show_inline_buddies': v }, 'inline Buddies')));
    igrid.appendChild(muxField('Default sidebar mode', muxSelect(
      [{ id: 'expanded', label: 'Expanded' }, { id: 'condensed', label: 'Condensed' }],
      s.default_sidebar_mode, (v) => muxSet({ 'default_sidebar_mode': v }, 'sidebar mode')
    )));
    iface.body.appendChild(igrid);
    container.appendChild(iface.card);

    const amb = makeCard('Ambient Bar', s.ambient_visible ? 'visible' : 'hidden', s.ambient_visible ? 'healthy' : 'idle');
    const agrid = el('div', 'owo-form-grid');
    agrid.appendChild(muxToggle('Show ambient bar', s.ambient_visible, (v) => muxSet({ 'ambient_visible': v }, 'ambient bar')));
    const ambValue = s.custom_ambient_id ? `custom:${s.custom_ambient_id}` : s.ambient_preset;
    agrid.appendChild(muxField('Ambient preset or saved ambient', muxSelect(
      muxCatalog(mux.data.ambients, s.custom_ambient_id), ambValue,
      (v) => muxSet({ 'ambient_preset': v }, 'ambient preset')
    )));
    amb.body.appendChild(agrid);
    muxErrorNote(amb.body, 'ambients');
    container.appendChild(amb.card);
  }

  function muxTerminalControl(key, value) {
    const set = (v) => muxSet({ 'terminal': { [key]: v } }, `terminal ${key}`);
    if (key === 'ansi_palette_preset') {
      const presets = mux.data.themes && Array.isArray(mux.data.themes.presets) ? mux.data.themes.presets : [];
      return muxSelect(presets.map((p) => ({ id: p.id, label: p.label || p.id })), value, set);
    }
    if (MUX_TERMINAL_CHOICES[key]) {
      return muxSelect(MUX_TERMINAL_CHOICES[key].map((c) => ({ id: c, label: c === null ? 'default' : String(c) })), value, set);
    }
    if (typeof value === 'boolean') {
      return muxCheckbox(value, set);
    }
    if (typeof value === 'number') {
      return muxInput('number', value, (v) => (v.trim() === '' ? set(null) : muxNumber(v, key, set)));
    }
    if (value && typeof value === 'object') {
      const area = el('textarea', 'owo-textarea owo-mono');
      area.value = JSON.stringify(value);
      area.addEventListener('change', () => {
        try {
          set(JSON.parse(area.value || 'null'));
        } catch (err) {
          window.OwOUI.toast(`terminal ${key}: invalid JSON: ${err.message}`, 'error');
        }
      });
      return area;
    }
    return muxInput('text', value, (v) => set(v.trim() === '' ? null : v.trim()));
  }

  function renderMuxTerminal(container, s) {
    const term = s.terminal && typeof s.terminal === 'object' ? s.terminal : {};
    const { card, body } = makeCard('Terminal', `${s.terminal_font_size_px} px`, 'read-only');
    const grid = el('div', 'owo-form-grid');
    grid.appendChild(muxField('Font size (px, 9-28)', muxInput('number', s.terminal_font_size_px,
      (v) => muxNumber(v, 'font size', (n) => muxSet({ 'terminal_font_size_px': n }, 'font size')))));
    for (const [key, value] of Object.entries(term)) {
      if (key !== 'font_size_px') {
        grid.appendChild(muxField(key.replace(/_/g, ' '), muxTerminalControl(key, value)));
      }
    }
    body.appendChild(grid);
    muxErrorNote(body, 'themes');
    const actions = el('div', 'owo-row');
    actions.appendChild(muxButton('Import Ghostty config', 'owo-btn owo-btn-primary', () => {
      muxRun('import_ghostty_config', {}, 'Imported Ghostty config', ['settings', 'themes']);
    }));
    actions.appendChild(muxButton('Reset terminal defaults', 'owo-btn owo-btn-danger', () => {
      if (window.confirm('Reset every terminal setting to its default?')) {
        muxSet({ 'reset_terminal_defaults': true }, 'terminal defaults');
      }
    }));
    body.appendChild(actions);
    container.appendChild(card);
  }

  function renderMuxWorkspacesCard() {
    const presets = Array.isArray(state.muxWorkspaces) ? state.muxWorkspaces : [];
    const { card, body } = makeCard(
      'Workspace Presets',
      `${presets.length} ${presets.length === 1 ? 'preset' : 'presets'}`,
      'live'
    );
    body.appendChild(
      el(
        'p',
        'owo-muted',
        'Declarative ~/.config/owo/workspaces/<slug>.toml presets for saving and launching multi-host OwO Mux workspaces.'
      )
    );
    if (state.muxWorkspacesError) {
      body.appendChild(el('p', 'owo-muted', state.muxWorkspacesError));
    }

    if (presets.length === 0) {
      body.appendChild(
        el('div', 'owo-empty', 'No workspace presets saved in ~/.config/owo/workspaces/ yet.')
      );
    } else {
      const list = el('div', 'owo-status-list');
      for (const preset of presets) {
        const row = el('div', 'owo-status-row');
        const left = el('div', 'owo-stack');

        const titleRow = el('div', 'owo-row');
        titleRow.appendChild(el('strong', '', preset.label || preset.slug));
        titleRow.appendChild(el('code', '', preset.slug));
        left.appendChild(titleRow);

        const meta = el('div', 'owo-app-meta');
        const count = typeof preset.session_count === 'number' ? preset.session_count : 0;
        const summaryParts = [];
        if (preset.host_summary) {
          summaryParts.push(preset.host_summary);
        } else {
          summaryParts.push(`${count} ${count === 1 ? 'session' : 'sessions'}`);
        }
        meta.appendChild(el('span', 'owo-mono owo-muted', summaryParts.join(' · ')));
        if (Array.isArray(preset.include) && preset.include.length > 0) {
          meta.appendChild(el('span', 'owo-pill owo-pill--thinking', `includes: ${preset.include.join(', ')}`));
        }
        left.appendChild(meta);
        row.appendChild(left);

        const right = el('div', 'owo-row');
        const launchBtn = el('button', 'owo-btn owo-btn-primary', 'Launch');
        launchBtn.type = 'button';
        launchBtn.addEventListener('click', async () => {
          try {
            await window.OwOUI.call('/api/mux/workspaces/launch', { slug: preset.slug });
            window.OwOUI.toast(`Launched workspace preset '${preset.slug}'`, 'ok');
          } catch (err) {
            window.OwOUI.toast(err.message, 'error');
          }
        });
        const deleteBtn = el('button', 'owo-btn owo-btn-danger', 'Delete');
        deleteBtn.type = 'button';
        deleteBtn.addEventListener('click', async () => {
          if (!window.confirm(`Delete workspace preset '${preset.slug}'?`)) {
            return;
          }
          try {
            await window.OwOUI.call('/api/mux/workspaces/delete', { slug: preset.slug });
            window.OwOUI.toast(`Deleted workspace preset '${preset.slug}'`, 'ok');
            await refreshMuxWorkspaces();
          } catch (err) {
            window.OwOUI.toast(err.message, 'error');
          }
        });
        right.appendChild(launchBtn);
        right.appendChild(deleteBtn);
        row.appendChild(right);
        list.appendChild(row);
      }
      body.appendChild(list);
    }

    const form = el('form', 'owo-stack');
    form.appendChild(el('h3', '', 'Save Current Workspace'));
    const grid = el('div', 'owo-form-grid');

    const slugInput = el('input', 'owo-input');
    slugInput.type = 'text';
    slugInput.placeholder = 'daily-ops';
    slugInput.setAttribute('aria-label', 'Workspace preset slug');
    grid.appendChild(muxField('Slug ([a-z0-9][a-z0-9_-]*)', slugInput));

    const labelInput = el('input', 'owo-input');
    labelInput.type = 'text';
    labelInput.placeholder = 'Daily Ops (optional)';
    labelInput.setAttribute('aria-label', 'Workspace preset label');
    grid.appendChild(muxField('Label (optional)', labelInput));

    form.appendChild(grid);
    const submitRow = el('div', 'owo-row');
    const saveBtn = el('button', 'owo-btn owo-btn-primary', 'Save');
    saveBtn.type = 'submit';
    submitRow.appendChild(saveBtn);
    form.appendChild(submitRow);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const slug = slugInput.value.trim();
      if (!slug) {
        window.OwOUI.toast('Enter a preset slug', 'error');
        return;
      }
      const payload = { slug };
      const label = labelInput.value.trim();
      if (label) {
        payload.label = label;
      }
      try {
        await window.OwOUI.call('/api/mux/workspaces/save', payload);
        slugInput.value = '';
        labelInput.value = '';
        window.OwOUI.toast(`Saved workspace preset '${slug}'`, 'ok');
        await refreshMuxWorkspaces();
      } catch (err) {
        window.OwOUI.toast(err.message, 'error');
      }
    });

    body.appendChild(form);
    return card;
  }

  function renderMuxWorkspace(container, s) {
    container.appendChild(renderMuxWorkspacesCard());

    const tiles = makeCard('Context Tiles & Apps');
    const tgrid = el('div', 'owo-form-grid');
    const seg = el('div', 'owo-segmented');
    for (const mode of ['auto', 'always', 'hidden']) {
      const btn = muxButton(mode, 'owo-segment', () => muxSet({ 'speak_tab_mode': mode }, 'Speak tab mode'));
      btn.setAttribute('aria-pressed', String(s.speak_tab_mode === mode));
      seg.appendChild(btn);
    }
    tgrid.appendChild(muxField('OwO Speak Dictation tab', seg));
    tgrid.appendChild(muxToggle('Hide the OwO Control tile', s.control_tile_hidden, (v) => muxSet({ 'control_tile_hidden': v }, 'Control tile')));
    tiles.body.appendChild(tgrid);
    const installed = Array.isArray(s.installed_addons) ? s.installed_addons : [];
    const list = el('div', 'owo-status-list');
    for (const addon of MUX_ADDONS) {
      const has = installed.includes(addon);
      const row = el('div', 'owo-status-row');
      row.appendChild(el('strong', '', `OwO ${addon}`));
      const right = el('div', 'owo-row');
      right.appendChild(el('span', pillClass(has ? 'healthy' : 'idle'), has ? 'installed' : 'not installed'));
      right.appendChild(has
        ? muxButton('Uninstall', 'owo-btn owo-btn-danger', () => {
          if (window.confirm(`Uninstall OwO ${addon}?`)) {
            muxRun('manage_addon', { addon, action: 'uninstall', confirm: true }, `Uninstall of ${addon} started; Refresh to see the result`);
          }
        })
        : muxButton('Install', 'owo-btn', () => {
          muxRun('manage_addon', { addon, action: 'install' }, `Install of ${addon} started; Refresh to see the result`);
        }));
      row.appendChild(right);
      list.appendChild(row);
    }
    tiles.body.appendChild(list);
    container.appendChild(tiles.card);

    const bar = s.status_bar || {};
    const sb = makeCard('Bottom Status Bar', bar.visible ? 'visible' : 'hidden', bar.visible ? 'healthy' : 'idle');
    const sgrid = el('div', 'owo-form-grid');
    for (const [key, label] of MUX_STATUS_BAR) {
      sgrid.appendChild(muxToggle(label, bar[key], (v) => muxSet({ 'status_bar': { [key]: v } }, `status bar ${label}`)));
    }
    sb.body.appendChild(sgrid);
    container.appendChild(sb.card);

    const ka = mux.data.keepAlive || {};
    const agents = makeCard('Agents, Keep Alive & Developer');
    const agrid = el('div', 'owo-form-grid');
    agrid.appendChild(muxToggle('Dangerously skip permissions', s.dangerously_skip_permissions, (v) => muxSet({ 'dangerously_skip_permissions': v }, 'skip permissions')));
    agrid.appendChild(muxToggle('Hold × to close a Session', s.confirm_close_session, (v) => muxSet({ 'confirm_close_session': v }, 'hold to close')));
    agrid.appendChild(muxToggle('Keep Alive (prevent sleep)', s.keep_alive_enabled, (v) =>
      muxRun('update_settings', { 'keep_alive_enabled': v }, 'Saved Keep Alive', ['settings', 'keepAlive'])));
    agrid.appendChild(muxToggle('Debug Mode', s.debug_mode, (v) => muxSet({ 'debug_mode': v }, 'Debug Mode')));
    agents.body.appendChild(agrid);
    if (ka.headline) {
      agents.body.appendChild(el('p', 'owo-muted', `Keep Alive: ${ka.headline}`));
    }
    muxErrorNote(agents.body, 'keepAlive');
    container.appendChild(agents.card);
  }

  function renderMuxAlerts(container, s) {
    const n = s.notifications || {};
    const effective = n.effective_colors || {};
    const { card, body } = makeCard('Alerts', n.toast_enabled ? 'toasts on' : 'toasts off', n.toast_enabled ? 'healthy' : 'idle');
    const grid = el('div', 'owo-form-grid');
    for (const [key, label] of MUX_NOTIFY_TOGGLES) {
      grid.appendChild(muxToggle(label, n[key], (v) => muxSet({ [key]: v }, label)));
    }
    grid.appendChild(muxField('Auto-dismiss after (s, 2-60)', muxInput('number', n.auto_dismiss_secs,
      (v) => muxNumber(v, 'auto-dismiss seconds', (n) => muxSet({ 'auto_dismiss_secs': n }, 'auto-dismiss seconds')))));
    for (const [key, kind, label] of MUX_TOAST_COLORS) {
      grid.appendChild(muxColor(label, n[key], effective[kind],
        (v) => muxSet({ [key]: v }, label),
        () => muxSet({ [key]: null }, `${label} (default)`)));
    }
    body.appendChild(grid);
    body.appendChild(muxButton('Send test notification', 'owo-btn owo-btn-primary', () => {
      muxRun('send_toast', { kind: 'info', title: 'OwO Mux test notification', body: 'Sent from owo ui mux' }, 'Test notification sent');
    }));
    container.appendChild(card);
  }

  function hostPill(status) {
    switch (status) {
      case 'local':
      case 'connected':
        return 'healthy';
      case 'connecting':
      case 'reconnecting':
        return 'pending';
      default:
        return 'error';
    }
  }

  function renderMuxHosts(container) {
    const hosts = mux.data.state && Array.isArray(mux.data.state.hosts) ? mux.data.state.hosts : [];
    const { card, body } = makeCard('Hosts', String(hosts.length), 'read-only');
    muxErrorNote(body, 'state');
    const list = el('div', 'owo-status-list');
    for (const h of hosts) {
      const row = el('div', 'owo-status-row');
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', `${h.label || h.id} (${h.id})`));
      info.appendChild(el('span', 'owo-mono owo-muted', h.ssh_alias ? `ssh ${h.ssh_alias}` : h.kind || ''));
      if (h.connection_error) {
        info.appendChild(el('span', 'owo-muted', h.connection_error));
      }
      row.appendChild(info);
      const right = el('div', 'owo-row');
      right.appendChild(el('span', pillClass(hostPill(h.connection_status)), h.connection_status || 'unknown'));
      if (h.kind !== 'local') {
        right.appendChild(muxButton('Remove', 'owo-btn owo-btn-danger', () => {
          if (window.confirm(`Remove host ${h.id}? Its Sessions are detached.`)) {
            muxRun('remove_remote_host', { host_id: h.id, confirm: true }, `Removed ${h.id}`, ['state']);
          }
        }));
      }
      row.appendChild(right);
      list.appendChild(row);
    }
    body.appendChild(list);
    container.appendChild(card);

    const add = makeCard('Add Remote SSH Host');
    const form = el('form', 'owo-stack');
    const grid = el('div', 'owo-form-grid');
    const fields = [
      ['host_id', 'Host id'],
      ['ssh_alias', 'SSH alias (a Host entry in your ssh config)'],
      ['label', 'Label'],
      ['tmux_session', 'tmux session'],
      ['default_working_directory', 'Working directory'],
    ];
    const inputs = {};
    for (const [key, label] of fields) {
      inputs[key] = muxInput('text', '', () => {});
      grid.appendChild(muxField(label, inputs[key]));
    }
    form.appendChild(grid);
    const submit = el('button', 'owo-btn owo-btn-primary', 'Add host');
    submit.type = 'submit';
    form.appendChild(submit);
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const args = {};
      for (const [key] of fields) {
        const v = inputs[key].value.trim();
        if (v) {
          args[key] = v;
        }
      }
      muxRun('add_remote_host', args, `Added host ${args.host_id || ''}`, ['state']);
    });
    add.body.appendChild(form);
    container.appendChild(add.card);
  }

  function renderMuxSurface(container) {
    if (!mux.loaded) {
      container.appendChild(el('div', 'owo-empty', 'Loading OwO Mux settings...'));
      if (!mux.loading) {
        mux.loading = true;
        loadMux().finally(() => {
          mux.loading = false;
          renderMain();
        });
      }
      return;
    }
    const s = mux.data.settings;
    if (!s) {
      const err = mux.errors.settings;
      const down = Boolean(err && err.status === 503);
      const { card, body } = makeCard(down ? 'OwO Mux is not running' : 'OwO Mux settings unavailable', 'offline', 'error');
      body.appendChild(el('p', '', down
        ? 'Start OwO Mux, then press Refresh. Settings are read and written live over its control socket.'
        : 'get_settings failed, so no settings can be shown or edited.'));
      body.appendChild(el('code', '', err ? err.message : 'no reply'));
      container.appendChild(card);
      container.appendChild(renderMuxWorkspacesCard());
      container.appendChild(renderMuxAppsCard());
      renderProductSurface(container, 'mux');
      return;
    }
    const tab = muxTab();
    const seg = el('div', 'owo-segmented');
    for (const t of MUX_TABS) {
      const btn = muxButton(t.label, 'owo-segment', () => {
        window.location.hash = `#/${t.id}`;
      });
      btn.setAttribute('aria-pressed', String(t.id === tab));
      seg.appendChild(btn);
    }
    container.appendChild(seg);
    switch (tab) {
      case 'terminal':
        renderMuxTerminal(container, s);
        break;
      case 'workspace':
        renderMuxWorkspace(container, s);
        break;
      case 'alerts':
        renderMuxAlerts(container, s);
        break;
      case 'hosts':
        renderMuxHosts(container);
        break;
      case 'apps':
        container.appendChild(renderMuxAppsCard());
        break;
      default:
        renderMuxAppearance(container, s);
        break;
    }
  }

  const SPEAK_TABS = [
    { id: 'overview', label: 'Overview' },
    { id: 'meeting', label: 'Live Meeting' },
  ];

  const MAX_LIVE_TRANSCRIPT_TURNS = 500;
  const SPEAK_POLL_ACTIVE_MS = 500;
  const SPEAK_POLL_BACKOFF_MS = 3000;

  const speakLive = {
    timerId: null,
    inFlight: false,
    mode: 'idle',
    recordId: null,
    lastRecordId: null,
    lastSeq: 0,
    finals: [],
    partials: new Map(),
    flaggedSeqs: new Set(),
    flaggedOnly: false,
    autoScroll: true,
    errorMessage: null,
    approvalRequired: false,
    policyDenied: false,
    hostEl: null,
    viewportEl: null,
    jumpBtnEl: null,
  };

  function speakTab() {
    const hash = window.location.hash || '';
    return /^#\/meeting$/i.test(hash) ? 'meeting' : 'overview';
  }

  function speakerPillClass(speaker) {
    const label = String(speaker || 'Others').trim();
    if (/^me$/i.test(label)) {
      return 'owo-speaker-pill owo-speaker-pill--me';
    }
    const numbered = /^speaker\s+(\d+)$/i.exec(label);
    if (numbered) {
      const n = Number.parseInt(numbered[1], 10);
      const slot = Number.isFinite(n) && n > 0 ? ((n - 1) % 4) + 1 : 1;
      return `owo-speaker-pill owo-speaker-pill--s${slot}`;
    }
    return 'owo-speaker-pill owo-speaker-pill--others';
  }

  function speakSessionBadge(mode) {
    switch (mode) {
      case 'meeting':
        return { label: 'Meeting live', kind: 'live' };
      case 'dictation':
        return { label: 'Listening', kind: 'read-only' };
      default:
        return { label: 'Idle', kind: 'idle' };
    }
  }

  function pad2(n) {
    return n < 10 ? `0${n}` : String(n);
  }

  function formatTranscriptTime(timestampMs) {
    if (typeof timestampMs !== 'number' || !Number.isFinite(timestampMs) || timestampMs < 0) {
      return '--:--:--';
    }
    if (timestampMs >= 1000000000000) {
      const d = new Date(timestampMs);
      return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
    }
    const totalSecs = Math.floor(timestampMs / 1000);
    const hrs = Math.floor(totalSecs / 3600);
    const mins = Math.floor((totalSecs % 3600) / 60);
    const secs = totalSecs % 60;
    return hrs > 0 ? `${pad2(hrs)}:${pad2(mins)}:${pad2(secs)}` : `${pad2(mins)}:${pad2(secs)}`;
  }

  function formatTurnPlainText(entry) {
    return `[${formatTranscriptTime(entry.timestamp_ms)}] ${entry.speaker}: ${entry.text}`;
  }

  function copyTranscriptText(text, okLabel) {
    if (navigator && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(
        () => window.OwOUI.toast(okLabel, 'ok'),
        (err) => window.OwOUI.toast(`Clipboard error: ${err.message || err}`, 'error')
      );
      return;
    }
    window.OwOUI.toast('Clipboard API unavailable in this WebView.', 'warn');
  }

  function unwrapServicePayload(raw) {
    if (raw && Array.isArray(raw.content) && raw.content[0] && typeof raw.content[0].text === 'string') {
      return JSON.parse(raw.content[0].text);
    }
    return raw;
  }

  function applySpeakSnapshot(payload) {
    if (!payload || typeof payload !== 'object') {
      return false;
    }
    let changed = false;
    const nextMode = payload.mode === 'meeting' || payload.mode === 'dictation' ? payload.mode : 'idle';
    const nextRecordId = typeof payload.record_id === 'string' && payload.record_id.length > 0 ? payload.record_id : null;
    if (
      payload.reset === true ||
      (nextRecordId && speakLive.lastRecordId && nextRecordId !== speakLive.lastRecordId)
    ) {
      speakLive.finals = [];
      speakLive.partials.clear();
      speakLive.flaggedSeqs.clear();
      speakLive.lastSeq = 0;
      changed = true;
    }
    if (speakLive.mode !== nextMode) {
      speakLive.mode = nextMode;
      changed = true;
    }
    if (speakLive.recordId !== nextRecordId) {
      speakLive.recordId = nextRecordId;
      changed = true;
    }
    if (nextRecordId) {
      speakLive.lastRecordId = nextRecordId;
    }

    if (Array.isArray(payload.entries) && payload.entries.length > 0) {
      for (const rawEntry of payload.entries) {
        if (!rawEntry || typeof rawEntry !== 'object') {
          continue;
        }
        const seq = typeof rawEntry.seq === 'number' && Number.isFinite(rawEntry.seq) ? rawEntry.seq : 0;
        if (seq > speakLive.lastSeq) {
          speakLive.lastSeq = seq;
        }
        const entry = {
          seq,
          timestamp_ms: typeof rawEntry.timestamp_ms === 'number' ? rawEntry.timestamp_ms : 0,
          speaker: String(rawEntry.speaker || 'Others'),
          text: String(rawEntry.text || ''),
          is_final: Boolean(rawEntry.is_final),
        };
        if (entry.is_final) {
          const prevPartial = speakLive.partials.get(entry.speaker);
          if (prevPartial && prevPartial.seq <= entry.seq) {
            speakLive.partials.delete(entry.speaker);
            speakLive.flaggedSeqs.delete(prevPartial.seq);
          }
          const idx = speakLive.finals.findIndex((item) => item.seq === entry.seq);
          if (idx >= 0) {
            speakLive.finals[idx] = entry;
          } else {
            speakLive.finals.push(entry);
          }
          changed = true;
        } else {
          const prevPartial = speakLive.partials.get(entry.speaker);
          if (!prevPartial || entry.seq >= prevPartial.seq) {
            speakLive.partials.set(entry.speaker, entry);
            changed = true;
          }
        }
      }
      speakLive.finals.sort((a, b) => a.seq - b.seq);
      if (speakLive.finals.length > MAX_LIVE_TRANSCRIPT_TURNS) {
        const evicted = speakLive.finals.splice(0, speakLive.finals.length - MAX_LIVE_TRANSCRIPT_TURNS);
        for (const item of evicted) {
          speakLive.flaggedSeqs.delete(item.seq);
        }
      }
    }

    if (nextMode === 'idle' && speakLive.partials.size > 0) {
      for (const partial of speakLive.partials.values()) {
        speakLive.flaggedSeqs.delete(partial.seq);
      }
      speakLive.partials.clear();
      changed = true;
    }
    return changed;
  }

  function stopSpeakPolling() {
    if (speakLive.timerId !== null) {
      clearTimeout(speakLive.timerId);
      speakLive.timerId = null;
    }
  }

  function scheduleSpeakPoll(delayMs) {
    stopSpeakPolling();
    if (state.surface !== 'speak' || speakLive.approvalRequired || speakLive.policyDenied) {
      return;
    }
    speakLive.timerId = setTimeout(() => {
      speakLive.timerId = null;
      pollSpeakLive();
    }, delayMs);
  }

  async function pollSpeakLive() {
    if (state.surface !== 'speak' || speakLive.inFlight || speakLive.approvalRequired || speakLive.policyDenied) {
      return;
    }
    speakLive.inFlight = true;
    let nextDelay = SPEAK_POLL_ACTIVE_MS;
    try {
      const prevError = speakLive.errorMessage;
      const raw = await window.OwOUI.call('/api/svc/speak/live_snapshot', { after_seq: speakLive.lastSeq });
      if (raw && raw.approval_required) {
        speakLive.approvalRequired = true;
        speakLive.errorMessage = 'OwO Speak live transcript requires approval (prompt-user policy).';
        stopSpeakPolling();
        renderSpeakLiveCard();
        return;
      }
      if (raw && (raw.isError === true || raw.is_error === true)) {
        const errText =
          Array.isArray(raw.content) && raw.content[0] && typeof raw.content[0].text === 'string'
            ? raw.content[0].text
            : 'OwO Speak live_snapshot returned an error.';
        speakLive.errorMessage = errText;
        nextDelay = SPEAK_POLL_BACKOFF_MS;
        if (prevError !== speakLive.errorMessage) {
          renderSpeakLiveCard();
        }
        return;
      }
      const snap = unwrapServicePayload(raw);
      speakLive.errorMessage = null;
      const changed = applySpeakSnapshot(snap);
      if (changed || prevError !== null) {
        renderSpeakLiveCard();
      }
    } catch (err) {
      const prevError = speakLive.errorMessage;
      if (err && err.status === 403) {
        speakLive.policyDenied = true;
        speakLive.errorMessage = err.message || 'OwO Speak service is disabled by mcp-policy.toml.';
        stopSpeakPolling();
        renderSpeakLiveCard();
        return;
      }
      speakLive.errorMessage = 'Waiting for OwO Speak live transcript on control.sock...';
      nextDelay = SPEAK_POLL_BACKOFF_MS;
      if (prevError !== speakLive.errorMessage) {
        renderSpeakLiveCard();
      }
    } finally {
      speakLive.inFlight = false;
      if (state.surface === 'speak' && !speakLive.approvalRequired && !speakLive.policyDenied) {
        scheduleSpeakPoll(nextDelay);
      }
    }
  }

  function updateJumpButtonVisibility() {
    if (!speakLive.jumpBtnEl) {
      return;
    }
    speakLive.jumpBtnEl.classList.toggle('owo-hidden', speakLive.autoScroll);
  }

  function renderSpeakLiveCard() {
    const host = speakLive.hostEl;
    if (!host || !host.isConnected) {
      return;
    }
    const prevScrollTop = speakLive.viewportEl ? speakLive.viewportEl.scrollTop : 0;
    clear(host);

    const focused = speakTab() === 'meeting';
    const badge = speakSessionBadge(speakLive.mode);
    const { card, body } = makeCard(
      focused ? 'Live Meeting Transcript' : 'Live Transcript',
      badge.label,
      badge.kind
    );

    const toolbar = el('div', 'owo-transcript-toolbar');
    const metaRow = el('div', 'owo-row');
    const visibleTurns = speakLive.finals
      .concat(Array.from(speakLive.partials.values()).sort((a, b) => a.seq - b.seq))
      .filter((entry) => !speakLive.flaggedOnly || speakLive.flaggedSeqs.has(entry.seq));

    if (speakLive.recordId) {
      metaRow.appendChild(el('code', 'owo-mono', speakLive.recordId));
    }
    metaRow.appendChild(
      el(
        'span',
        'owo-muted',
        `${speakLive.finals.length} finalized${speakLive.flaggedSeqs.size > 0 ? ` · ${speakLive.flaggedSeqs.size} flagged` : ''}`
      )
    );
    toolbar.appendChild(metaRow);

    const actions = el('div', 'owo-row');
    const flaggedBtn = el(
      'button',
      'owo-btn owo-btn-ghost owo-btn-sm',
      speakLive.flaggedOnly ? 'Show all' : 'Flagged only'
    );
    flaggedBtn.type = 'button';
    flaggedBtn.setAttribute('aria-pressed', String(speakLive.flaggedOnly));
    flaggedBtn.addEventListener('click', () => {
      speakLive.flaggedOnly = !speakLive.flaggedOnly;
      renderSpeakLiveCard();
    });
    actions.appendChild(flaggedBtn);

    const copyAllBtn = el('button', 'owo-btn owo-btn-sm', 'Copy all');
    copyAllBtn.type = 'button';
    copyAllBtn.addEventListener('click', () => {
      const source = speakLive.flaggedOnly
        ? speakLive.finals.filter((entry) => speakLive.flaggedSeqs.has(entry.seq))
        : speakLive.finals;
      if (source.length === 0) {
        window.OwOUI.toast('No finalized transcript turns to copy yet.', 'warn');
        return;
      }
      copyTranscriptText(source.map(formatTurnPlainText).join('\n'), `Copied ${source.length} transcript turns`);
    });
    actions.appendChild(copyAllBtn);

    const jumpBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Jump to live');
    jumpBtn.type = 'button';
    jumpBtn.classList.toggle('owo-hidden', speakLive.autoScroll);
    jumpBtn.addEventListener('click', () => {
      speakLive.autoScroll = true;
      if (speakLive.viewportEl) {
        speakLive.viewportEl.scrollTop = speakLive.viewportEl.scrollHeight;
      }
      updateJumpButtonVisibility();
    });
    speakLive.jumpBtnEl = jumpBtn;
    actions.appendChild(jumpBtn);

    toolbar.appendChild(actions);
    body.appendChild(toolbar);

    if (speakLive.errorMessage) {
      const notice = el('div', 'owo-status-row');
      notice.appendChild(el('span', 'owo-muted', speakLive.errorMessage));
      if (speakLive.approvalRequired) {
        const noticeActions = el('div', 'owo-row');
        const approveBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Review Approval');
        approveBtn.type = 'button';
        approveBtn.addEventListener('click', () => {
          stopSpeakPolling();
          state.surface = 'approve';
          document.documentElement.dataset.owoSurface = 'approve';
          renderNav();
          refreshAll();
        });
        noticeActions.appendChild(approveBtn);
        const retryBtn = el('button', 'owo-btn owo-btn-sm', 'Retry');
        retryBtn.type = 'button';
        retryBtn.addEventListener('click', () => {
          speakLive.approvalRequired = false;
          speakLive.errorMessage = null;
          pollSpeakLive();
        });
        noticeActions.appendChild(retryBtn);
        notice.appendChild(noticeActions);
      } else if (speakLive.policyDenied) {
        const noticeActions = el('div', 'owo-row');
        const enableBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Enable Speak (read-only)');
        enableBtn.type = 'button';
        enableBtn.addEventListener('click', () => stagePolicyEnable('speak', 'read-only'));
        noticeActions.appendChild(enableBtn);
        const retryBtn = el('button', 'owo-btn owo-btn-sm', 'Retry');
        retryBtn.type = 'button';
        retryBtn.addEventListener('click', () => {
          speakLive.policyDenied = false;
          speakLive.errorMessage = null;
          pollSpeakLive();
        });
        noticeActions.appendChild(retryBtn);
        notice.appendChild(noticeActions);
      }
      body.appendChild(notice);
    }

    const viewport = el(
      'div',
      focused ? 'owo-transcript-viewport owo-transcript-viewport--focused' : 'owo-transcript-viewport'
    );
    viewport.setAttribute('role', 'log');
    viewport.setAttribute('aria-live', 'polite');

    if (visibleTurns.length === 0) {
      viewport.appendChild(
        el(
          'div',
          'owo-empty',
          speakLive.flaggedOnly
            ? 'No flagged turns yet.'
            : 'Listening for live speech turns from OwO Speak over control.sock. Start dictation or Meeting Mode to watch turns stream in real time.'
        )
      );
    } else {
      for (const entry of visibleTurns) {
        const isFlagged = speakLive.flaggedSeqs.has(entry.seq);
        const turn = el('article', 'owo-transcript-turn');
        if (!entry.is_final) {
          turn.classList.add('is-partial');
        }
        if (isFlagged) {
          turn.classList.add('is-flagged');
        }

        const head = el('div', 'owo-transcript-turn-head');
        const meta = el('div', 'owo-transcript-turn-meta');
        meta.appendChild(el('span', speakerPillClass(entry.speaker), entry.speaker));
        meta.appendChild(el('span', 'owo-transcript-time', formatTranscriptTime(entry.timestamp_ms)));
        if (!entry.is_final) {
          meta.appendChild(el('span', 'owo-pill owo-pill--thinking', 'live'));
        }
        head.appendChild(meta);

        const turnActions = el('div', 'owo-transcript-turn-actions');
        const copyBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', 'Copy');
        copyBtn.type = 'button';
        copyBtn.setAttribute('data-action', 'copy');
        copyBtn.addEventListener('click', () => {
          copyTranscriptText(formatTurnPlainText(entry), `Copied ${entry.speaker} turn`);
        });
        turnActions.appendChild(copyBtn);

        const flagBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', isFlagged ? 'Flagged' : 'Flag');
        flagBtn.type = 'button';
        flagBtn.setAttribute('data-action', 'flag');
        flagBtn.setAttribute('aria-pressed', String(isFlagged));
        flagBtn.addEventListener('click', () => {
          const nowFlagged = !speakLive.flaggedSeqs.has(entry.seq);
          if (nowFlagged) {
            speakLive.flaggedSeqs.add(entry.seq);
          } else {
            speakLive.flaggedSeqs.delete(entry.seq);
          }
          turn.classList.toggle('is-flagged', nowFlagged);
          flagBtn.setAttribute('aria-pressed', String(nowFlagged));
          flagBtn.textContent = nowFlagged ? 'Flagged' : 'Flag';
          window.OwOUI.toast(
            nowFlagged ? `Flagged turn #${entry.seq}` : `Unflagged turn #${entry.seq}`,
            'ok'
          );
          if (speakLive.flaggedOnly && !nowFlagged) {
            renderSpeakLiveCard();
          }
        });
        turnActions.appendChild(flagBtn);

        head.appendChild(turnActions);
        turn.appendChild(head);
        turn.appendChild(el('div', 'owo-transcript-text', entry.text));
        viewport.appendChild(turn);
      }
    }

    viewport.addEventListener('scroll', () => {
      const atBottom = viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight <= 24;
      if (atBottom !== speakLive.autoScroll) {
        speakLive.autoScroll = atBottom;
        updateJumpButtonVisibility();
      }
    });

    speakLive.viewportEl = viewport;
    body.appendChild(viewport);
    host.appendChild(card);

    if (speakLive.autoScroll) {
      viewport.scrollTop = viewport.scrollHeight;
    } else {
      viewport.scrollTop = prevScrollTop;
    }
  }

  const speakControl = {
    permLoaded: false,
    permInFlight: false,
    permissions: null,
    permError: null,
    permApprovalRequired: false,
    permPolicyDenied: false,
    permHostEl: null,
    actionApprovalRequired: false,
    actionMessage: null,
    actionHostEl: null,
  };

  const SPEAK_TRIGGER_MODES = [
    { value: 'fn-hold-or-double-tap', label: 'Fn (hold or double-tap)' },
    { value: 'pad-talk-key', label: 'OwO Pad talk key' },
    { value: 'custom', label: 'Custom' },
  ];

  const SPEAK_PILL_POSITIONS = [
    { value: 'bottom-center', label: 'Bottom center' },
    { value: 'top-center', label: 'Top center' },
    { value: 'cursor', label: 'Near cursor' },
  ];

  const SPEAK_ASR_MODELS = [
    { value: 'parakeet-tdt-0.6b-ane', label: 'Parakeet TDT 0.6B (ANE)' },
    { value: 'whisper-large-v3-turbo-mlx', label: 'Whisper Large v3 Turbo (MLX)' },
  ];

  const SPEAK_CLEANUP_MODELS = [
    { value: 'qwen3-0.6b', label: 'Qwen3 0.6B' },
    { value: 'qwen3-1.7b', label: 'Qwen3 1.7B' },
  ];

  const SPEAK_PERMISSIONS = [
    { id: 'microphone', label: 'Microphone' },
    { id: 'accessibility', label: 'Accessibility' },
    { id: 'audio_capture', label: 'System Audio' },
  ];

  function speakPermissionKind(status) {
    switch (status) {
      case 'granted':
      case 'trusted':
      case 'active_audio_detected':
        return 'healthy';
      case 'denied':
      case 'not_trusted':
      case 'tap_unavailable':
      case 'silent_zero_detected':
        return 'denied';
      case 'not_determined':
      case 'unverified_until_capture':
        return 'pending';
      default:
        return 'idle';
    }
  }

  function openApproveSurface() {
    stopSpeakPolling();
    state.surface = 'approve';
    document.documentElement.dataset.owoSurface = 'approve';
    renderNav();
    refreshAll();
  }

  async function callSpeakRpc(tool, args) {
    const raw = await window.OwOUI.call(`/api/svc/speak/${tool}`, args || {});
    if (raw && raw.approval_required) {
      return { approvalRequired: true, approval: raw.approval || null };
    }
    if (raw && (raw.isError === true || raw.is_error === true)) {
      const errText =
        Array.isArray(raw.content) && raw.content[0] && typeof raw.content[0].text === 'string'
          ? raw.content[0].text
          : `OwO Speak ${tool} returned an error.`;
      throw new Error(errText);
    }
    return { approvalRequired: false, data: unwrapServicePayload(raw) };
  }

  async function saveSpeakSetting(key, value, label) {
    try {
      await window.OwOUI.call('/api/config/set', {
        file: 'speak',
        key,
        value: String(value),
      });
      window.OwOUI.toast(`Saved ${label} to ~/.config/owo/speak.toml`, 'ok');
      await refreshAll();
    } catch (err) {
      window.OwOUI.toast(err.message || `Failed to save ${key}`, 'error');
    }
  }

  function makeSpeakSelectRow(label, key, options, currentValue) {
    const row = el('div', 'owo-status-row');
    const info = el('div', 'owo-stack');
    info.appendChild(el('strong', '', label));
    info.appendChild(el('span', 'owo-muted owo-mono', key));
    row.appendChild(info);

    const sel = el('select', 'owo-select');
    sel.setAttribute('data-speak-key', key);
    for (const optDef of options) {
      const opt = document.createElement('option');
      opt.value = optDef.value;
      opt.textContent = optDef.label;
      if (optDef.value === currentValue) {
        opt.selected = true;
      }
      sel.appendChild(opt);
    }
    sel.addEventListener('change', () => {
      saveSpeakSetting(key, sel.value, label);
    });
    row.appendChild(sel);
    return row;
  }

  function makeSpeakToggleRow(label, key, currentBool) {
    const row = el('div', 'owo-status-row');
    const info = el('div', 'owo-stack');
    info.appendChild(el('strong', '', label));
    info.appendChild(el('span', 'owo-muted owo-mono', `${key} = ${currentBool}`));
    row.appendChild(info);

    const right = el('div', 'owo-row');
    right.appendChild(el('span', pillClass(currentBool ? 'healthy' : 'idle'), currentBool ? 'on' : 'off'));
    const btn = el('button', 'owo-btn owo-btn-sm', currentBool ? 'Disable' : 'Enable');
    btn.type = 'button';
    btn.setAttribute('data-speak-key', key);
    btn.setAttribute('aria-pressed', String(currentBool));
    btn.addEventListener('click', () => {
      saveSpeakSetting(key, !currentBool, label);
    });
    right.appendChild(btn);
    row.appendChild(right);
    return row;
  }

  function renderSpeakSettingsCard() {
    const speakCfg = (state.config && state.config.effective && state.config.effective.speak) || {};
    const pillCfg = speakCfg.pill && typeof speakCfg.pill === 'object' ? speakCfg.pill : {};
    const cleanupCfg = speakCfg.cleanup && typeof speakCfg.cleanup === 'object' ? speakCfg.cleanup : {};
    const asrCfg = speakCfg.asr && typeof speakCfg.asr === 'object' ? speakCfg.asr : {};
    const meetingsCfg = speakCfg.meetings && typeof speakCfg.meetings === 'object' ? speakCfg.meetings : {};
    const glossary = Array.isArray(speakCfg.public_glossary) ? speakCfg.public_glossary : [];

    const triggerMode = typeof pillCfg.trigger_mode === 'string' ? pillCfg.trigger_mode : 'fn-hold-or-double-tap';
    const pillEnabled = pillCfg.enabled !== undefined ? Boolean(pillCfg.enabled) : true;
    const pillPosition = typeof pillCfg.position === 'string' ? pillCfg.position : 'bottom-center';
    const cleanupEnabled = cleanupCfg.enabled !== undefined ? Boolean(cleanupCfg.enabled) : true;
    const cleanupModel = typeof cleanupCfg.model === 'string' ? cleanupCfg.model : 'qwen3-0.6b';
    const asrModel = typeof asrCfg.model === 'string' ? asrCfg.model : 'parakeet-tdt-0.6b-ane';
    const meetingsEnabled = meetingsCfg.enabled !== undefined ? Boolean(meetingsCfg.enabled) : true;

    const { card, body } = makeCard('OwO Speak Settings (speak.toml)', '0600 atomic', 'healthy');
    body.appendChild(
      el('p', 'owo-muted', 'Canonical v1 settings in ~/.config/owo/speak.toml. OwO Speak hot-reloads changes automatically.')
    );

    const list = el('div', 'owo-status-list');
    list.appendChild(makeSpeakSelectRow('Dictation Trigger Mode', 'pill.trigger_mode', SPEAK_TRIGGER_MODES, triggerMode));
    list.appendChild(makeSpeakToggleRow('Floating Pill Overlay', 'pill.enabled', pillEnabled));
    list.appendChild(makeSpeakSelectRow('Pill Position', 'pill.position', SPEAK_PILL_POSITIONS, pillPosition));
    list.appendChild(makeSpeakToggleRow('Dictation Cleanup', 'cleanup.enabled', cleanupEnabled));
    list.appendChild(makeSpeakSelectRow('Cleanup Model', 'cleanup.model', SPEAK_CLEANUP_MODELS, cleanupModel));
    list.appendChild(makeSpeakSelectRow('ASR Model', 'asr.model', SPEAK_ASR_MODELS, asrModel));
    list.appendChild(makeSpeakToggleRow('Meeting Mode', 'meetings.enabled', meetingsEnabled));

    const glossaryRow = el('div', 'owo-status-row');
    const glossaryInfo = el('div', 'owo-stack');
    glossaryInfo.appendChild(el('strong', '', 'Public Glossary'));
    glossaryInfo.appendChild(el('span', 'owo-muted owo-mono', 'public_glossary (comma-separated public terms)'));
    glossaryRow.appendChild(glossaryInfo);

    const glossaryRight = el('div', 'owo-row');
    const glossaryInput = el('input', 'owo-input');
    glossaryInput.type = 'text';
    glossaryInput.value = glossary.join(', ');
    glossaryInput.setAttribute('data-speak-key', 'public_glossary');
    glossaryInput.setAttribute('placeholder', 'OwO, CoreML, Rust');
    glossaryRight.appendChild(glossaryInput);

    const glossaryBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Save');
    glossaryBtn.type = 'button';
    glossaryBtn.setAttribute('data-speak-save', 'public_glossary');
    glossaryBtn.addEventListener('click', () => {
      const seen = new Set();
      const terms = [];
      for (const raw of String(glossaryInput.value || '').split(/[,\n]/)) {
        const term = raw.trim();
        if (term.length > 0 && !seen.has(term)) {
          seen.add(term);
          terms.push(term);
        }
      }
      saveSpeakSetting('public_glossary', JSON.stringify(terms), 'Public Glossary');
    });
    glossaryRight.appendChild(glossaryBtn);
    glossaryRow.appendChild(glossaryRight);
    list.appendChild(glossaryRow);

    body.appendChild(list);
    return card;
  }

  async function runSpeakAction(tool, label) {
    try {
      const res = await callSpeakRpc(tool, {});
      if (res.approvalRequired) {
        speakControl.actionApprovalRequired = true;
        speakControl.actionMessage = `${label} staged for Concept C approval (prompt-user policy).`;
        window.OwOUI.toast(speakControl.actionMessage, 'warn');
        renderSpeakActionsCard();
        return;
      }
      speakControl.actionApprovalRequired = false;
      speakControl.actionMessage = null;
      window.OwOUI.toast(`${label} succeeded`, 'ok');
      renderSpeakActionsCard();
      if (tool.startsWith('dictation.') || tool.startsWith('meeting.')) {
        pollSpeakLive();
      }
    } catch (err) {
      speakControl.actionApprovalRequired = false;
      speakControl.actionMessage = err.message || `${label} failed`;
      window.OwOUI.toast(speakControl.actionMessage, 'error');
      renderSpeakActionsCard();
    }
  }

  function renderSpeakActionsCard() {
    const host = speakControl.actionHostEl;
    if (!host || !host.isConnected) {
      return;
    }
    clear(host);
    const { card, body } = makeCard('OwO Speak Actions', 'control.sock', 'read-only');

    if (speakControl.actionMessage) {
      const notice = el('div', 'owo-status-row');
      notice.appendChild(el('span', 'owo-muted', speakControl.actionMessage));
      if (speakControl.actionApprovalRequired) {
        const approveBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Review Approval');
        approveBtn.type = 'button';
        approveBtn.addEventListener('click', openApproveSurface);
        notice.appendChild(approveBtn);
      }
      body.appendChild(notice);
    }

    const groups = [
      {
        title: 'Dictation',
        buttons: [
          { tool: 'dictation.start', label: 'Start Dictation', primary: true },
          { tool: 'dictation.stop', label: 'Stop Dictation', primary: false },
        ],
      },
      {
        title: 'Meeting Mode',
        buttons: [
          { tool: 'meeting.start', label: 'Start Meeting', primary: true },
          { tool: 'meeting.stop', label: 'Stop Meeting', primary: false },
        ],
      },
      {
        title: 'Last Transcript',
        buttons: [
          { tool: 'transcript.copy_last', label: 'Copy Last', primary: false },
          { tool: 'transcript.flag_last', label: 'Flag Last', primary: false },
        ],
      },
    ];

    const list = el('div', 'owo-status-list');
    for (const group of groups) {
      const row = el('div', 'owo-status-row');
      row.appendChild(el('strong', '', group.title));
      const btns = el('div', 'owo-row');
      for (const spec of group.buttons) {
        const btn = el('button', spec.primary ? 'owo-btn owo-btn-primary owo-btn-sm' : 'owo-btn owo-btn-sm', spec.label);
        btn.type = 'button';
        btn.setAttribute('data-speak-action', spec.tool);
        btn.addEventListener('click', () => runSpeakAction(spec.tool, spec.label));
        btns.appendChild(btn);
      }
      row.appendChild(btns);
      list.appendChild(row);
    }
    body.appendChild(list);
    host.appendChild(card);
  }

  async function fetchSpeakPermissions() {
    if (speakControl.permInFlight) {
      return;
    }
    speakControl.permInFlight = true;
    try {
      const res = await callSpeakRpc('permissions.status', {});
      speakControl.permLoaded = true;
      if (res.approvalRequired) {
        speakControl.permApprovalRequired = true;
        speakControl.permError = 'Permissions check staged for Concept C approval (prompt-user policy).';
        renderSpeakPermissionsCard();
        return;
      }
      speakControl.permApprovalRequired = false;
      speakControl.permPolicyDenied = false;
      speakControl.permError = null;
      speakControl.permissions = res.data && typeof res.data === 'object' ? res.data : null;
      renderSpeakPermissionsCard();
    } catch (err) {
      speakControl.permLoaded = true;
      if (err && err.status === 403) {
        speakControl.permPolicyDenied = true;
        speakControl.permError = err.message || 'OwO Speak service is disabled by mcp-policy.toml.';
      } else {
        speakControl.permError =
          (err && err.message) || 'OwO Speak control.sock unavailable for permissions check.';
      }
      renderSpeakPermissionsCard();
    } finally {
      speakControl.permInFlight = false;
    }
  }

  async function requestSpeakPermission(permissionId, label) {
    try {
      const res = await callSpeakRpc('permissions.request', { permission: permissionId });
      if (res.approvalRequired) {
        speakControl.permApprovalRequired = true;
        speakControl.permError = `Permission request (${label}) staged for Concept C approval.`;
        window.OwOUI.toast(speakControl.permError, 'warn');
        renderSpeakPermissionsCard();
        return;
      }
      speakControl.permApprovalRequired = false;
      speakControl.permError = null;
      if (res.data && typeof res.data.status === 'string') {
        speakControl.permissions = Object.assign({}, speakControl.permissions || {}, {
          [permissionId]: res.data.status,
        });
      }
      const actionLabel = res.data && res.data.action ? res.data.action : 'requested';
      window.OwOUI.toast(`${label}: ${actionLabel}`, 'ok');
      renderSpeakPermissionsCard();
    } catch (err) {
      speakControl.permError = err.message || `Failed to request ${label}`;
      window.OwOUI.toast(speakControl.permError, 'error');
      renderSpeakPermissionsCard();
    }
  }

  async function openSpeakPermissionSettings(permissionId, label) {
    try {
      const res = await callSpeakRpc('permissions.open_settings', { permission: permissionId });
      if (res.approvalRequired) {
        speakControl.permApprovalRequired = true;
        speakControl.permError = `Open Settings (${label}) staged for Concept C approval.`;
        window.OwOUI.toast(speakControl.permError, 'warn');
        renderSpeakPermissionsCard();
        return;
      }
      speakControl.permApprovalRequired = false;
      speakControl.permError = null;
      window.OwOUI.toast(`Opened System Settings for ${label}`, 'ok');
      renderSpeakPermissionsCard();
    } catch (err) {
      window.OwOUI.toast(err.message || `Failed to open ${label} settings`, 'error');
    }
  }

  function renderSpeakPermissionsCard() {
    const host = speakControl.permHostEl;
    if (!host || !host.isConnected) {
      return;
    }
    clear(host);
    const { card, body } = makeCard('macOS Permissions (TCC)', 'permissions', 'read-only');

    const topRow = el('div', 'owo-status-row');
    topRow.appendChild(
      el('span', 'owo-muted', 'Permissions are requested directly by OwO Speak so macOS attributes TCC prompts to the Speak binary.')
    );
    const refreshBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', 'Refresh');
    refreshBtn.type = 'button';
    refreshBtn.addEventListener('click', () => {
      speakControl.permApprovalRequired = false;
      speakControl.permPolicyDenied = false;
      fetchSpeakPermissions();
    });
    topRow.appendChild(refreshBtn);
    body.appendChild(topRow);

    if (speakControl.permError) {
      const notice = el('div', 'owo-status-row');
      notice.appendChild(el('span', 'owo-muted', speakControl.permError));
      if (speakControl.permApprovalRequired) {
        const approveBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Review Approval');
        approveBtn.type = 'button';
        approveBtn.addEventListener('click', openApproveSurface);
        notice.appendChild(approveBtn);
      } else if (speakControl.permPolicyDenied) {
        const enableBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Enable Speak (read-only)');
        enableBtn.type = 'button';
        enableBtn.addEventListener('click', () => stagePolicyEnable('speak', 'read-only'));
        notice.appendChild(enableBtn);
      }
      body.appendChild(notice);
    }

    const perms = speakControl.permissions || {};
    const list = el('div', 'owo-status-list');
    for (const item of SPEAK_PERMISSIONS) {
      const row = el('div', 'owo-status-row');
      const statusText = typeof perms[item.id] === 'string' ? perms[item.id] : 'unknown';
      const info = el('div', 'owo-row');
      info.appendChild(el('strong', '', item.label));
      info.appendChild(el('span', pillClass(speakPermissionKind(statusText)), statusText));
      row.appendChild(info);

      const btns = el('div', 'owo-row');
      const reqBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Request');
      reqBtn.type = 'button';
      reqBtn.setAttribute('data-speak-perm-request', item.id);
      reqBtn.addEventListener('click', () => requestSpeakPermission(item.id, item.label));
      btns.appendChild(reqBtn);

      const openBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', 'Open Settings');
      openBtn.type = 'button';
      openBtn.setAttribute('data-speak-perm-settings', item.id);
      openBtn.addEventListener('click', () => openSpeakPermissionSettings(item.id, item.label));
      btns.appendChild(openBtn);

      row.appendChild(btns);
      list.appendChild(row);
    }
    body.appendChild(list);
    host.appendChild(card);
  }

  function renderSpeakSurface(container) {
    const tab = speakTab();
    const wrap = el('div', 'owo-stack');
    wrap.setAttribute('data-owo-speak-tab', tab);

    const seg = el('div', 'owo-segmented');
    for (const item of SPEAK_TABS) {
      const btn = el('button', 'owo-segment', item.label);
      btn.type = 'button';
      btn.setAttribute('aria-pressed', String(item.id === tab));
      btn.addEventListener('click', () => {
        window.location.hash = item.id === 'meeting' ? '#/meeting' : '#/overview';
        renderMain();
      });
      seg.appendChild(btn);
    }
    wrap.appendChild(seg);

    if (tab !== 'meeting') {
      wrap.appendChild(renderSpeakSettingsCard());

      const actionHost = el('div', 'owo-stack');
      speakControl.actionHostEl = actionHost;
      wrap.appendChild(actionHost);

      const permHost = el('div', 'owo-stack');
      speakControl.permHostEl = permHost;
      wrap.appendChild(permHost);
    } else {
      speakControl.actionHostEl = null;
      speakControl.permHostEl = null;
    }

    const liveHost = el('div', 'owo-stack');
    speakLive.hostEl = liveHost;
    wrap.appendChild(liveHost);
    container.appendChild(wrap);

    if (tab !== 'meeting') {
      renderSpeakActionsCard();
      renderSpeakPermissionsCard();
      if (!speakControl.permLoaded && !speakControl.permInFlight && !speakControl.permApprovalRequired && !speakControl.permPolicyDenied) {
        fetchSpeakPermissions();
      }
    }

    renderSpeakLiveCard();

    if (tab !== 'meeting') {
      renderProductSurface(container, 'speak');
    }

    if (!speakLive.inFlight && speakLive.timerId === null && !speakLive.approvalRequired && !speakLive.policyDenied) {
      pollSpeakLive();
    }
  }

  function renderInstallSurface(container) {
    const { card, body } = makeCard('Modular 3-Zone Installer', 'Zone B1 -> B2 -> B3', 'working');
    body.appendChild(
      el('p', '', 'Installing or updating any OwO component stages a 1-click Concept C Micro-Approval Card (zero silent network fetches).')
    );
    const list = el('div', 'owo-status-list');
    for (const comp of COMPONENTS) {
      const row = el('div', 'owo-status-row');
      const lead = el('div', 'owo-component-lead');
      lead.appendChild(makeIcon(comp.icon, 'owo-component-icon', 24));
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', comp.title));
      info.appendChild(el('span', 'owo-muted', comp.desc));
      lead.appendChild(info);
      row.appendChild(lead);

      const btn = el('button', 'owo-btn owo-btn-primary', 'Stage Install');
      btn.type = 'button';
      btn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/approve/stage', {
            kind: 'install_component',
            component: comp.id,
          });
          window.OwOUI.toast(`Staged install card for ${comp.id}`, 'ok');
          state.surface = 'approve';
          await refreshAll();
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
      row.appendChild(btn);
      list.appendChild(row);
    }
    body.appendChild(list);
    container.appendChild(card);
  }

  function renderSetupSurface(container) {
    const setup = state.setupStatus || {};
    const ready = Boolean(setup.ready);
    const components = Array.isArray(setup.components) ? setup.components : [];
    const suites = Array.isArray(setup.suites) ? setup.suites : [];
    const tcc = Array.isArray(setup.tcc_permissions) ? setup.tcc_permissions : [];
    const agents = Array.isArray(setup.agent_registrations) ? setup.agent_registrations : [];
    const checks = Array.isArray(setup.summary_checks) ? setup.summary_checks : [];

    // Step 1 & 5: Readiness Summary + Zone B3 Verification
    const summaryCard = makeCard(
      'Step 1 & 5 — Readiness & Zone B3 Verification',
      ready ? 'READY' : 'ATTENTION',
      ready ? 'healthy' : 'pending'
    );
    const checkList = el('div', 'owo-status-list');
    for (const chk of checks) {
      const row = el('div', 'owo-status-row');
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', chk.name));
      info.appendChild(el('span', 'owo-muted', chk.detail));
      row.appendChild(info);
      row.appendChild(el('span', pillClass(chk.passed ? 'healthy' : 'pending'), chk.passed ? 'PASS' : 'CHECK'));
      checkList.appendChild(row);
    }
    summaryCard.body.appendChild(checkList);
    container.appendChild(summaryCard.card);

    // Step 2: Persona Suite selector + Install / Update / Remove toggles
    const suiteCard = makeCard(
      'Step 2 — Persona Suite & Product Lifecycle (Install / Update / Remove)',
      `suite: ${state.selectedSuite}`,
      'working'
    );
    suiteCard.body.appendChild(
      el(
        'p',
        '',
        'Pick a canonical Persona Suite (dev, maker, hardware) or toggle Install, Update, or Remove per product. Every action stages a Concept C Micro-Approval Card (zero silent network downloads or removals).'
      )
    );
    const suiteBar = el('div', 'owo-row');
    for (const s of suites) {
      const btn = el(
        'button',
        state.selectedSuite === s.id ? 'owo-btn owo-btn-primary' : 'owo-btn',
        s.label
      );
      btn.type = 'button';
      btn.addEventListener('click', () => {
        state.selectedSuite = s.id;
        renderMain();
      });
      suiteBar.appendChild(btn);
    }
    suiteCard.body.appendChild(suiteBar);

    const activeSuite = suites.find((s) => s.id === state.selectedSuite);
    if (activeSuite) {
      suiteCard.body.appendChild(
        el('p', 'owo-muted', `${activeSuite.description} — components: ${activeSuite.components.join(', ')}`)
      );
    }

    const compList = el('div', 'owo-status-list');
    for (const comp of components) {
      const inSuite = activeSuite && Array.isArray(activeSuite.components) && activeSuite.components.includes(comp.id);
      const row = el('div', 'owo-status-row');
      const info = el('div', 'owo-stack');
      const titleRow = el('div', 'owo-row');
      titleRow.appendChild(el('strong', '', comp.id));
      if (inSuite) {
        titleRow.appendChild(el('span', 'owo-pill owo-pill--thinking', state.selectedSuite));
      }
      if (comp.homebrew_managed) {
        titleRow.appendChild(el('span', 'owo-pill owo-pill--idle', 'brew'));
      }
      info.appendChild(titleRow);
      const detail = comp.installed
        ? `${comp.code_signed ? 'installed (signed)' : 'installed (unverified)'}${comp.version ? ` · v${comp.version}` : ''}`
        : 'not installed';
      info.appendChild(el('span', 'owo-muted', detail));
      row.appendChild(info);

      const actions = el('div', 'owo-row');
      const installBtn = el('button', 'owo-btn', 'Install');
      installBtn.type = 'button';
      installBtn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/approve/stage', { kind: 'install_component', component: comp.id });
          window.OwOUI.toast(`Staged install card for ${comp.id}`, 'ok');
          state.surface = 'approve';
          await refreshAll();
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
      const updateBtn = el('button', 'owo-btn', 'Update');
      updateBtn.type = 'button';
      updateBtn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/approve/stage', { kind: 'apply_update', component: comp.id });
          window.OwOUI.toast(`Staged update card for ${comp.id}`, 'ok');
          state.surface = 'approve';
          await refreshAll();
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
      const removeBtn = el('button', 'owo-btn owo-btn-danger', 'Remove');
      removeBtn.type = 'button';
      removeBtn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/approve/stage', {
            kind: 'uninstall_component',
            component: comp.id,
            purge_data: false,
          });
          window.OwOUI.toast(`Staged Tier-1 uninstall card for ${comp.id}`, 'ok');
          state.surface = 'approve';
          await refreshAll();
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
      actions.appendChild(installBtn);
      actions.appendChild(updateBtn);
      actions.appendChild(removeBtn);
      row.appendChild(actions);
      compList.appendChild(row);
    }
    suiteCard.body.appendChild(compList);
    container.appendChild(suiteCard.card);

    // Step 3: macOS TCC Permissions
    const tccCard = makeCard('Step 3 — macOS TCC Permissions', 'delegated to daemons', 'read-only');
    const tccList = el('div', 'owo-status-list');
    for (const item of tcc) {
      const row = el('div', 'owo-status-row');
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', `${item.permission} (${item.owning_component})`));
      info.appendChild(el('span', 'owo-muted', item.note));
      row.appendChild(info);
      row.appendChild(el('span', pillClass(item.component_installed ? 'working' : 'idle'), item.status));
      tccList.appendChild(row);
    }
    tccCard.body.appendChild(tccList);
    container.appendChild(tccCard.card);

    // Step 4: Coding Agent MCP Registration (ADR-0004 read-only)
    const agentCard = makeCard('Step 4 — Coding Agent MCP Registration', 'ADR-0004 read-only', 'read-only');
    agentCard.body.appendChild(
      el(
        'p',
        '',
        'OwO never silently mutates third-party coding-agent config files. Inspect detected harnesses below and run `owo mcp print --agent <name>` to copy exact snippets.'
      )
    );
    const agentList = el('div', 'owo-status-list');
    for (const a of agents) {
      const row = el('div', 'owo-status-row');
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', a.agent));
      info.appendChild(el('code', '', a.snippet_command));
      row.appendChild(info);
      const badge = !a.exists ? 'not present' : a.mentions_owo ? 'configured' : 'missing owo';
      row.appendChild(el('span', pillClass(a.mentions_owo ? 'healthy' : a.exists ? 'working' : 'idle'), badge));
      agentList.appendChild(row);
    }
    agentCard.body.appendChild(agentList);
    container.appendChild(agentCard.card);

    // Opt-in auto-updates card (shared with Config surface)
    container.appendChild(renderAutoUpdatesCard());
  }

  function renderApproveSurface(container) {
    const pending = state.approvals.filter((a) => a.status === 'pending');
    const resolved = state.approvals.filter((a) => a.status !== 'pending');

    if (pending.length === 0) {
      container.appendChild(
        el('div', 'owo-empty', 'No pending trust-boundary approvals. Privileged MCP actions (install_component, update_mcp_policy, set_mux_app, remove_mux_app) will appear here as Concept C Micro-Approval Cards.')
      );
    } else {
      // Mount one interactive Micro-Approval Card at a time so Escape never bulk-denies queued cards.
      const host = el('div', 'owo-stack');
      container.appendChild(host);
      const item = pending[0];
      if (pending.length > 1) {
        host.appendChild(
          el('p', 'owo-muted', `Reviewing 1 of ${pending.length} pending trust-boundary cards.`)
        );
      }
      window.OwOUI.confirmApproval({
        title: item.title,
        badge: item.badge,
        summary: item.summary,
        scope: item.scope,
        diffLines: item.diff_lines,
        danger: Boolean(item.danger || item.high_risk),
        approveLabel: 'Approve & Apply',
        denyLabel: 'Deny (Fail Closed)',
        container: host,
      }).then(async (approved) => {
        if (!host.isConnected) {
          return;
        }
        try {
          const decision = approved ? 'approve' : 'deny';
          await window.OwOUI.call('/api/approve/confirm', { id: item.id, decision });
          window.OwOUI.toast(
            approved ? `Approved ${item.id}` : `Denied ${item.id}`,
            approved ? 'ok' : 'warn'
          );
          await refreshAll();
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
          await refreshAll();
        }
      });
    }

    if (resolved.length > 0) {
      const { card, body } = makeCard('Recent Approval Decisions', String(resolved.length), 'read-only');
      const list = el('div', 'owo-status-list');
      for (const item of resolved) {
        const row = el('div', 'owo-status-row');
        const info = el('div', 'owo-stack');
        info.appendChild(el('strong', '', `${item.title} (${item.id})`));
        if (item.result_message) {
          info.appendChild(el('span', 'owo-muted', item.result_message));
        }
        row.appendChild(info);
        row.appendChild(el('span', pillClass(item.status), item.status));
        list.appendChild(row);
      }
      body.appendChild(list);
      container.appendChild(card);
    }
  }

  const PRINT_SPARK_CHARS = '▁▂▃▄▅▆▇█';

  const printState = {
    loaded: false,
    loading: false,
    loadSeq: 0,
    selectedPrinterId: null,
    printers: [],
    status: null,
    ams: null,
    camera: null,
    slices: [],
    preview: null,
    previewSlice: null,
    approvals: [],
    approvalsFetchedAtMs: 0,
    queue: null,
    errors: {},
    approvalRequired: false,
    policyDenied: false,
    ttlIntervalId: null,
    ttlControls: new Map(),
    approvalCameraUrls: {},
    nextJobPreviews: {},
    nextJobPreviewErrors: {},
  };

  function stopPrintTimers() {
    if (printState.ttlIntervalId !== null) {
      clearInterval(printState.ttlIntervalId);
      printState.ttlIntervalId = null;
    }
    printState.ttlControls.clear();
  }

  function printHashPrinterId() {
    const m = /^#\/([a-z0-9_-]+)$/i.exec(window.location.hash || '');
    return m ? m[1] : null;
  }

  function isSafeDataUrl(url, prefix) {
    if (typeof url !== 'string' || !url.startsWith(prefix)) {
      return false;
    }
    const payload = url.slice(prefix.length);
    return payload.length > 0 && payload.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(payload);
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
      return '—';
    }
    if (n < 1024) {
      return `${n} B`;
    }
    if (n < 1024 * 1024) {
      return `${(n / 1024).toFixed(1)} KiB`;
    }
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function formatDurationSecs(secs) {
    if (typeof secs !== 'number' || !Number.isFinite(secs) || secs < 0) {
      return '—';
    }
    const whole = Math.floor(secs);
    const hrs = Math.floor(whole / 3600);
    const mins = Math.floor((whole % 3600) / 60);
    const rem = whole % 60;
    if (hrs > 0) {
      return `${hrs}h ${mins}m`;
    }
    if (mins > 0) {
      return `${mins}m ${rem}s`;
    }
    return `${rem}s`;
  }

  function formatSparkline(samples, key) {
    if (!Array.isArray(samples) || samples.length === 0) {
      return '—';
    }
    const vals = samples
      .map((s) => (s && typeof s[key] === 'number' && Number.isFinite(s[key]) ? s[key] : null))
      .filter((v) => v !== null);
    if (vals.length === 0) {
      return '—';
    }
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const span = max - min;
    const maxIdx = PRINT_SPARK_CHARS.length - 1;
    return vals
      .map((v) => {
        if (span < 0.001) {
          return PRINT_SPARK_CHARS[Math.floor(maxIdx / 2)];
        }
        const idx = Math.max(0, Math.min(maxIdx, Math.round(((v - min) / span) * maxIdx)));
        return PRINT_SPARK_CHARS[idx];
      })
      .join('');
  }

  async function printCall(action, args) {
    const raw = await window.OwOUI.call(`/api/svc/print/${action}`, args || {});
    if (raw && raw.approval_required) {
      const err = new Error('OwO Print action staged in OwO Control Approvals (prompt-user policy).');
      err.approvalRequired = true;
      throw err;
    }
    if (raw && raw.is_error === true) {
      const msg =
        Array.isArray(raw.content) && raw.content[0] && typeof raw.content[0].text === 'string'
          ? raw.content[0].text
          : `owo_print_${action} returned an error`;
      throw new Error(msg);
    }
    return unwrapServicePayload(raw);
  }

  async function stagePrintAction(action, args, label) {
    try {
      const res = await printCall(action, args);
      const id = res && res.approval_id ? ` (${res.approval_id})` : '';
      window.OwOUI.toast(`Staged ${label}${id}`, 'ok');
      await reloadPrintAndRender();
    } catch (err) {
      window.OwOUI.toast(err.message, 'error');
    }
  }

  async function runQueueMutation(action, args, okMsg) {
    try {
      await printCall(action, args);
      window.OwOUI.toast(okMsg, 'ok');
      await reloadPrintAndRender();
    } catch (err) {
      window.OwOUI.toast(err.message, 'error');
    }
  }

  function nextQueuedJobForPrinter(printerId) {
    const jobs = printState.queue && Array.isArray(printState.queue.jobs) ? printState.queue.jobs : [];
    if (!printerId) {
      return jobs[0] || null;
    }
    return jobs.find((j) => j && j.printer_id === printerId) || null;
  }

  function resolveSelectedPrinter(printers) {
    const fromHash = printHashPrinterId();
    if (fromHash && printers.some((p) => p.id === fromHash)) {
      return fromHash;
    }
    if (printState.selectedPrinterId && printers.some((p) => p.id === printState.selectedPrinterId)) {
      return printState.selectedPrinterId;
    }
    const def = printers.find((p) => p.default === true);
    return def ? def.id : printers.length > 0 ? printers[0].id : null;
  }

  async function loadPrintData() {
    const seq = ++printState.loadSeq;
    printState.errors = {};
    printState.approvalRequired = false;
    printState.policyDenied = false;

    let printers = [];
    try {
      const fleetRes = await printCall('list_printers', {});
      if (seq !== printState.loadSeq) {
        return;
      }
      printers = fleetRes && Array.isArray(fleetRes.printers) ? fleetRes.printers : [];
      printState.printers = printers;
    } catch (err) {
      if (seq !== printState.loadSeq) {
        return;
      }
      printState.printers = [];
      printState.errors.fleet = err;
      if (err && err.approvalRequired) {
        printState.approvalRequired = true;
      } else if (err && err.status === 403) {
        printState.policyDenied = true;
      }
      printState.loaded = true;
      return;
    }

    const printerId = resolveSelectedPrinter(printers);
    printState.selectedPrinterId = printerId;

    const tasks = [
      ['slices', printCall('list_slices', {})],
      ['approvals', printCall('list_approvals', {})],
      ['queue', printCall('queue_list', {})],
    ];
    if (printerId) {
      tasks.push(['status', printCall('get_status', { printer_id: printerId })]);
      tasks.push(['ams', printCall('get_ams_vortek', { printer_id: printerId })]);
      tasks.push(['camera', printCall('get_camera_frame', { printer_id: printerId })]);
    } else {
      printState.status = null;
      printState.ams = null;
      printState.camera = null;
    }

    const results = await Promise.allSettled(tasks.map(([, p]) => p));
    if (seq !== printState.loadSeq) {
      return;
    }
    tasks.forEach(([key], idx) => {
      const res = results[idx];
      if (res.status === 'fulfilled') {
        if (key === 'slices') {
          printState.slices = res.value && Array.isArray(res.value.slices) ? res.value.slices : [];
        } else if (key === 'approvals') {
          printState.approvals = res.value && Array.isArray(res.value.approvals) ? res.value.approvals : [];
          printState.approvalsFetchedAtMs = Date.now();
        } else {
          printState[key] = res.value;
        }
      } else {
        printState.errors[key] = res.reason;
        if (key === 'status' || key === 'ams' || key === 'camera' || key === 'queue') {
          printState[key] = null;
        }
      }
    });

    printState.nextJobPreviews = {};
    printState.nextJobPreviewErrors = {};
    const previewTargets = new Map();
    for (const item of printState.approvals) {
      if (
        !item ||
        item.tool !== 'owo_print_queue_confirm_plate_cleared' ||
        item.status !== 'pending' ||
        remainingApprovalSecs(approvalDeadlineMs(item)) <= 0
      ) {
        continue;
      }
      const cardPrinterId = (item.printer && item.printer.id) || printerId;
      const nextJob = nextQueuedJobForPrinter(cardPrinterId);
      if (nextJob && nextJob.id && nextJob.file_path && !previewTargets.has(nextJob.id)) {
        previewTargets.set(nextJob.id, { job: nextJob, printerId: cardPrinterId });
      }
    }
    if (previewTargets.size > 0) {
      const entries = Array.from(previewTargets.entries());
      const pvResults = await Promise.allSettled(
        entries.map(([, target]) =>
          printCall(
            'get_plate_preview',
            target.printerId
              ? { path: target.job.file_path, printer_id: target.printerId }
              : { path: target.job.file_path }
          )
        )
      );
      if (seq !== printState.loadSeq) {
        return;
      }
      entries.forEach(([jobId], idx) => {
        const res = pvResults[idx];
        if (res.status === 'fulfilled') {
          printState.nextJobPreviews[jobId] = res.value;
        } else {
          printState.nextJobPreviewErrors[jobId] =
            res.reason && res.reason.message ? res.reason.message : 'Plate preview unavailable.';
        }
      });
    }

    printState.loaded = true;
  }

  async function reloadPrintAndRender() {
    printState.loaded = false;
    const seqBefore = printState.loadSeq;
    await loadPrintData();
    if (state.surface === 'print' && printState.loaded && printState.loadSeq > seqBefore) {
      renderMain();
    }
  }

  function approvalDeadlineMs(item) {
    if (typeof item.remaining_secs === 'number' && Number.isFinite(item.remaining_secs)) {
      return printState.approvalsFetchedAtMs + Math.max(0, item.remaining_secs) * 1000;
    }
    if (typeof item.expires_at_secs === 'number' && Number.isFinite(item.expires_at_secs)) {
      return item.expires_at_secs * 1000;
    }
    return 0;
  }

  function remainingApprovalSecs(deadlineMs) {
    return Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
  }

  function startPrintTtlTimer() {
    if (printState.ttlIntervalId !== null) {
      clearInterval(printState.ttlIntervalId);
      printState.ttlIntervalId = null;
    }
    if (printState.ttlControls.size === 0) {
      return;
    }
    printState.ttlIntervalId = setInterval(() => {
      if (state.surface !== 'print') {
        stopPrintTimers();
        return;
      }
      let anyActive = false;
      for (const entry of printState.ttlControls.values()) {
        const rem = remainingApprovalSecs(entry.deadlineMs);
        if (rem > 0) {
          anyActive = true;
          entry.badgeEl.textContent = `${rem}s left`;
          entry.badgeEl.className = pillClass('pending');
        } else {
          entry.badgeEl.textContent = 'expired';
          entry.badgeEl.className = pillClass('expired');
          entry.cardEl.classList.add('owo-print-card-expired');
          if (entry.actionBtn) {
            entry.actionBtn.disabled = true;
          }
        }
      }
      if (!anyActive && printState.ttlIntervalId !== null) {
        clearInterval(printState.ttlIntervalId);
        printState.ttlIntervalId = null;
      }
    }, 1000);
  }

  function formatTempPair(cur, target) {
    const c = typeof cur === 'number' && Number.isFinite(cur) ? `${cur.toFixed(1)}°C` : '—';
    const t = typeof target === 'number' && Number.isFinite(target) ? ` / ${target.toFixed(0)}°C` : '';
    return `${c}${t}`;
  }

  function renderPrintTelemetryCard(container, printerId) {
    const st = printState.status;
    const pill = st && typeof st.status_pill === 'string' ? st.status_pill : 'sleeping';
    const { card, body } = makeCard(`Telemetry (${printerId})`, pill, pill);

    if (printState.printers.length > 1) {
      const seg = el('div', 'owo-segmented');
      for (const p of printState.printers) {
        const btn = el('button', 'owo-segment', p.name || p.id);
        btn.type = 'button';
        btn.setAttribute('aria-pressed', String(p.id === printerId));
        btn.addEventListener('click', () => {
          if (p.id === printerId) {
            return;
          }
          printState.selectedPrinterId = p.id;
          printState.preview = null;
          printState.previewSlice = null;
          try {
            window.history.replaceState(null, '', `${window.location.pathname}#/${p.id}`);
          } catch (_err) {
            window.location.hash = `#/${p.id}`;
          }
          reloadPrintAndRender().catch((err) => window.OwOUI.toast(err.message, 'error'));
        });
        seg.appendChild(btn);
      }
      body.appendChild(seg);
    }

    if (!st) {
      const errMsg = printState.errors.status ? printState.errors.status.message : 'No telemetry yet.';
      body.appendChild(el('div', 'owo-empty', errMsg));
      container.appendChild(card);
      return;
    }

    const banners = Array.isArray(st.alert_banners) ? st.alert_banners.slice() : [];
    if (banners.length === 0) {
      if (st.spaghetti_detected) {
        banners.push({
          kind: 'spaghetti_detected',
          severity: 'critical',
          title: 'Spaghetti defect detected',
          message: 'Inspect the live bed camera and pause or stop the print.',
        });
      }
      if (st.filament_runout) {
        banners.push({
          kind: 'filament_runout',
          severity: 'warning',
          title: 'Filament runout detected',
          message: 'Load a replacement spool and resume when ready.',
        });
      }
    }
    for (const banner of banners) {
      const sev = banner.severity === 'critical' ? 'critical' : 'warning';
      const box = el('div', `owo-print-alert owo-print-alert--${sev}`);
      box.setAttribute('role', 'alert');
      const head = el('div', 'owo-row');
      head.appendChild(el('strong', '', banner.title || banner.kind || 'Printer alert'));
      head.appendChild(el('span', pillClass(sev === 'critical' ? 'alert' : 'working'), sev));
      box.appendChild(head);
      if (banner.message) {
        box.appendChild(el('p', '', banner.message));
      }
      body.appendChild(box);
    }

    const nozzles = Array.isArray(st.nozzles) ? st.nozzles : [];
    const activeNozzle =
      nozzles.find((n) => n.index === st.active_extruder) ||
      nozzles.find((n) => n.is_active) ||
      nozzles[0] ||
      null;

    const metrics = el('div', 'owo-print-metrics');
    const items = [
      ['Job', st.subtask_name || st.gcode_file || st.gcode_state || 'Idle'],
      ['Progress', typeof st.print_percent === 'number' ? `${st.print_percent}%` : '—'],
      [
        'Layers',
        typeof st.layer_num === 'number'
          ? `${st.layer_num}${typeof st.total_layer_num === 'number' ? ` / ${st.total_layer_num}` : ''}`
          : '—',
      ],
      ['ETA', typeof st.remaining_minutes === 'number' ? `${st.remaining_minutes} min` : '—'],
      ['Nozzle', activeNozzle ? formatTempPair(activeNozzle.temp_c, activeNozzle.target_temp_c) : '—'],
      ['Bed', formatTempPair(st.bed_temp_c, st.bed_target_temp_c)],
      ['Chamber', formatTempPair(st.chamber_temp_c, st.chamber_target_temp_c)],
    ];
    for (const [label, val] of items) {
      const cell = el('div', 'owo-print-metric');
      cell.appendChild(el('span', 'owo-label', label));
      cell.appendChild(el('span', 'owo-mono', val));
      metrics.appendChild(cell);
    }
    body.appendChild(metrics);

    const history = Array.isArray(st.thermal_history) ? st.thermal_history : [];
    if (history.length > 0) {
      const kv = el('div', 'owo-kv');
      const series = [
        ['Nozzle Trend', 'nozzle_c'],
        ['Bed Trend', 'bed_c'],
        ['Chamber Trend', 'chamber_c'],
      ];
      for (const [label, key] of series) {
        const spark = formatSparkline(history, key);
        if (spark !== '—') {
          kv.appendChild(el('div', 'owo-kv-key', label));
          kv.appendChild(el('span', 'owo-print-sparkline', spark));
        }
      }
      body.appendChild(kv);
    }

    container.appendChild(card);
  }

  function renderPrintJobControlsCard(container, printerId) {
    const { card, body } = makeCard('Human Job Controls', 'Micro-Approval gated', 'working');
    body.appendChild(
      el(
        'p',
        'owo-muted',
        'Pause, Resume, and Stop/Cancel stage physical-safety Micro-Approval Cards via owo-printd; never call PrinterBackend directly.'
      )
    );

    const confirmHost = el('div', 'owo-stack');
    const row = el('div', 'owo-row');

    const pauseBtn = el('button', 'owo-btn', 'Pause');
    pauseBtn.type = 'button';
    pauseBtn.setAttribute('data-print-action', 'pause');
    pauseBtn.addEventListener('click', () =>
      stagePrintAction('pause_print', { printer_id: printerId }, 'Pause card')
    );

    const resumeBtn = el('button', 'owo-btn owo-btn-primary', 'Resume');
    resumeBtn.type = 'button';
    resumeBtn.setAttribute('data-print-action', 'resume');
    resumeBtn.addEventListener('click', () =>
      stagePrintAction('resume_print', { printer_id: printerId }, 'Resume card')
    );

    const stopBtn = el('button', 'owo-btn owo-btn-danger', 'Stop / Cancel');
    stopBtn.type = 'button';
    stopBtn.setAttribute('data-print-action', 'stop');
    stopBtn.addEventListener('click', async () => {
      if (stopBtn.disabled) {
        return;
      }
      stopBtn.disabled = true;
      try {
        const confirmed = await window.OwOUI.confirmApproval({
          title: `Stop print on ${printerId}?`,
          badge: 'DANGER',
          summary: 'Aborting a print cannot be resumed. Confirm to stage a stop Micro-Approval Card in owo-printd.',
          scope: `owo_print_stop_print { printer_id: "${printerId}" }`,
          danger: true,
          approveLabel: 'Stage Stop Card',
          denyLabel: 'Cancel',
          container: confirmHost,
        });
        if (confirmed && confirmHost.isConnected) {
          await stagePrintAction('stop_print', { printer_id: printerId }, 'Stop / Cancel card');
        }
      } finally {
        stopBtn.disabled = false;
      }
    });

    row.appendChild(pauseBtn);
    row.appendChild(resumeBtn);
    row.appendChild(stopBtn);
    body.appendChild(row);
    body.appendChild(confirmHost);
    container.appendChild(card);
  }

  function renderPrintCameraAndAmsCard(container, printerId) {
    const cam = printState.camera;
    const hasCam = Boolean(cam && isSafeDataUrl(cam.data_url, 'data:image/jpeg;base64,'));
    const camCard = makeCard('Live Bed Camera', hasCam ? 'JPEG' : 'unavailable', hasCam ? 'healthy' : 'idle');
    if (hasCam) {
      const img = el('img', 'owo-print-camera');
      img.src = cam.data_url;
      img.alt = `Live bed camera for ${printerId}`;
      camCard.body.appendChild(img);
      if (cam.captured_at) {
        camCard.body.appendChild(el('span', 'owo-muted owo-mono', `Captured ${cam.captured_at}`));
      }
    } else {
      const msg = printState.errors.camera ? printState.errors.camera.message : 'No camera frame available.';
      camCard.body.appendChild(el('div', 'owo-empty', msg));
    }
    const refreshCamBtn = el('button', 'owo-btn owo-btn-sm', 'Refresh Frame');
    refreshCamBtn.type = 'button';
    refreshCamBtn.addEventListener('click', async () => {
      const seq = printState.loadSeq;
      try {
        const frame = await printCall('get_camera_frame', { printer_id: printerId });
        if (seq !== printState.loadSeq || state.surface !== 'print' || printState.selectedPrinterId !== printerId) {
          return;
        }
        printState.camera = frame;
        delete printState.errors.camera;
      } catch (err) {
        if (seq !== printState.loadSeq || state.surface !== 'print' || printState.selectedPrinterId !== printerId) {
          return;
        }
        printState.errors.camera = err;
        window.OwOUI.toast(err.message, 'error');
      }
      renderMain();
    });
    camCard.body.appendChild(refreshCamBtn);
    container.appendChild(camCard.card);

    const ams = printState.ams;
    const units = ams && Array.isArray(ams.ams_units) ? ams.ams_units : [];
    const amsCard = makeCard('AMS / Vortek Trays', `${units.length} AMS`, units.length > 0 ? 'live' : 'idle');
    if (!ams) {
      const msg = printState.errors.ams ? printState.errors.ams.message : 'No AMS/Vortek telemetry.';
      amsCard.body.appendChild(el('div', 'owo-empty', msg));
    } else {
      const grid = el('div', 'owo-print-ams-grid');
      for (const unit of units) {
        const trays = Array.isArray(unit.trays) ? unit.trays : [];
        for (const tray of trays) {
          const box = el('div', 'owo-print-ams-tray');
          const slotId = tray.id !== undefined && tray.id !== null ? tray.id : tray.slot_id;
          const slotLabel = `AMS ${unit.id} : Slot ${slotId !== undefined && slotId !== null ? slotId : '?'}`;
          box.appendChild(el('strong', '', slotLabel));
          box.appendChild(el('span', 'owo-mono', tray.material || 'Empty'));
          const rem = typeof tray.remain_percent === 'number' ? `${tray.remain_percent}% left` : '—';
          box.appendChild(el('span', 'owo-muted owo-mono', rem));
          grid.appendChild(box);
        }
      }
      if (ams.vt_tray) {
        const ext = el('div', 'owo-print-ams-tray');
        ext.appendChild(el('strong', '', 'External Spool'));
        ext.appendChild(el('span', 'owo-mono', ams.vt_tray.material || 'Empty'));
        grid.appendChild(ext);
      }
      if (grid.children.length === 0) {
        amsCard.body.appendChild(el('div', 'owo-empty', 'No loaded filament trays reported.'));
      } else {
        amsCard.body.appendChild(grid);
      }
    }
    container.appendChild(amsCard.card);
  }

  function renderPlatePreviewSummary(wrap, pv, fallbackName) {
    const thumbUrl = pv.thumbnail;
    if (isSafeDataUrl(thumbUrl, 'data:image/png;base64,')) {
      const img = el('img', 'owo-print-preview-img');
      img.src = thumbUrl;
      img.alt = `Plate preview for ${pv.file || fallbackName || 'plate'}`;
      wrap.appendChild(img);
    }
    if (pv.plate && typeof pv.plate === 'object') {
      const kv = el('div', 'owo-kv');
      const layerText =
        typeof pv.plate.layer_count === 'number' && Number.isFinite(pv.plate.layer_count)
          ? String(pv.plate.layer_count)
          : '—';
      const weightText =
        typeof pv.plate.weight_grams === 'number' && Number.isFinite(pv.plate.weight_grams)
          ? `${pv.plate.weight_grams} g`
          : '—';
      const nozzleText =
        typeof pv.plate.gcode_nozzle_temp_c === 'number' && Number.isFinite(pv.plate.gcode_nozzle_temp_c)
          ? `${pv.plate.gcode_nozzle_temp_c}°C`
          : '—';
      const bedText =
        typeof pv.plate.gcode_bed_temp_c === 'number' && Number.isFinite(pv.plate.gcode_bed_temp_c)
          ? `${pv.plate.gcode_bed_temp_c}°C`
          : '—';
      kv.appendChild(el('div', 'owo-kv-key', 'Layers / Weight'));
      kv.appendChild(
        el(
          'div',
          'owo-kv-val owo-mono',
          `${layerText} layers · ${weightText} · ${formatDurationSecs(pv.plate.prediction_secs)}`
        )
      );
      kv.appendChild(el('div', 'owo-kv-key', 'Sliced Temps'));
      kv.appendChild(el('div', 'owo-kv-val owo-mono', `Nozzle ${nozzleText} · Bed ${bedText}`));
      if (Array.isArray(pv.plate.filaments) && pv.plate.filaments.length > 0) {
        const filSummary = pv.plate.filaments
          .filter((f) => f && typeof f === 'object')
          .map((f) => {
            const mat = f.type || 'Unknown';
            const grams =
              typeof f.used_g === 'number' && Number.isFinite(f.used_g) ? ` (${f.used_g} g)` : '';
            const fid = f.id !== undefined && f.id !== null ? f.id : '?';
            return `#${fid} ${mat}${grams}`;
          })
          .join(' · ');
        if (filSummary) {
          kv.appendChild(el('div', 'owo-kv-key', 'Plate Filaments'));
          kv.appendChild(el('div', 'owo-kv-val owo-mono', filSummary));
        }
      }
      wrap.appendChild(kv);
    }
    if (Array.isArray(pv.warnings) && pv.warnings.length > 0) {
      for (const warn of pv.warnings) {
        const box = el('div', 'owo-print-alert owo-print-alert--warning');
        box.appendChild(el('span', '', String(warn)));
        wrap.appendChild(box);
      }
    }
  }

  function renderPlateClearNextJob(box, item, fallbackPrinterId) {
    const cardPrinterId = (item.printer && item.printer.id) || fallbackPrinterId;
    const nextJob = nextQueuedJobForPrinter(cardPrinterId);
    const wrap = el('div', 'owo-print-next-job');

    if (!nextJob) {
      wrap.appendChild(
        el('span', 'owo-muted', `No next job queued for ${cardPrinterId || 'this printer'}.`)
      );
      box.appendChild(wrap);
      return;
    }

    wrap.setAttribute('data-plate-clear-next-job', nextJob.id || '');
    wrap.appendChild(
      el('strong', 'owo-mono', `Next Queued Job: #${nextJob.position || '?'} ${nextJob.title || nextJob.id}`)
    );

    const pv = nextJob.id ? printState.nextJobPreviews[nextJob.id] : null;
    if (pv) {
      renderPlatePreviewSummary(wrap, pv, nextJob.title || nextJob.id);
    } else if (nextJob.id && printState.nextJobPreviewErrors[nextJob.id]) {
      wrap.appendChild(el('span', 'owo-muted', printState.nextJobPreviewErrors[nextJob.id]));
    }

    const telem =
      item.current_telemetry ||
      (cardPrinterId && cardPrinterId === printState.selectedPrinterId ? printState.status : null);
    if (telem && typeof telem === 'object') {
      const kv = el('div', 'owo-kv');
      const nozzles = Array.isArray(telem.nozzles) ? telem.nozzles : [];
      const activeNozzle =
        nozzles.find((n) => n && (n.index === telem.active_extruder || n.is_active)) || nozzles[0] || null;
      const nozPair = formatTempPair(
        activeNozzle ? activeNozzle.temp_c : null,
        activeNozzle ? activeNozzle.target_temp_c : null
      );
      const bedPair = formatTempPair(telem.bed_temp_c, telem.bed_target_temp_c);
      const chText =
        typeof telem.chamber_temp_c === 'number' && Number.isFinite(telem.chamber_temp_c)
          ? ` · Chamber ${telem.chamber_temp_c}°C`
          : '';
      kv.appendChild(el('div', 'owo-kv-key', 'Live Temps'));
      kv.appendChild(
        el('div', 'owo-kv-val owo-mono', `Nozzle ${nozPair} · Bed ${bedPair}${chText}`)
      );
      wrap.appendChild(kv);
    }

    const telemHasAms =
      telem &&
      typeof telem === 'object' &&
      ((Array.isArray(telem.ams_units) && telem.ams_units.length > 0) || Boolean(telem.vt_tray));
    const amsSrc = telemHasAms
      ? telem
      : cardPrinterId && cardPrinterId === printState.selectedPrinterId
        ? printState.ams
        : null;
    if (amsSrc && typeof amsSrc === 'object') {
      const units = Array.isArray(amsSrc.ams_units) ? amsSrc.ams_units : [];
      const trayParts = [];
      for (const unit of units) {
        if (!unit || typeof unit !== 'object') {
          continue;
        }
        const trays = Array.isArray(unit.trays) ? unit.trays : [];
        for (const tray of trays) {
          if (!tray || typeof tray !== 'object') {
            continue;
          }
          const slotId = tray.id !== undefined && tray.id !== null ? tray.id : tray.slot_id;
          const rem =
            typeof tray.remain_percent === 'number' && Number.isFinite(tray.remain_percent)
              ? ` (${tray.remain_percent}%)`
              : '';
          trayParts.push(
            `AMS ${unit.id} : Slot ${slotId !== undefined && slotId !== null ? slotId : '?'} ${tray.material || 'Empty'}${rem}`
          );
        }
      }
      if (amsSrc.vt_tray && typeof amsSrc.vt_tray === 'object') {
        trayParts.push(`External Spool ${amsSrc.vt_tray.material || 'Empty'}`);
      }
      if (trayParts.length > 0) {
        const kv = el('div', 'owo-kv');
        kv.appendChild(el('div', 'owo-kv-key', 'Vortek / AMS'));
        kv.appendChild(el('div', 'owo-kv-val owo-mono', trayParts.join(' · ')));
        wrap.appendChild(kv);
      }
    }

    box.appendChild(wrap);
  }

  function renderPrintSlicesCard(container, printerId) {
    const slices = printState.slices;
    const { card, body } = makeCard('UI-Staged Prints (slices/)', String(slices.length), 'read-only');

    if (slices.length === 0) {
      const msg = printState.errors.slices
        ? printState.errors.slices.message
        : 'No .gcode.3mf or .gcode files in slices/ yet.';
      body.appendChild(el('div', 'owo-empty', msg));
    } else {
      const list = el('div', 'owo-status-list');
      for (const slice of slices) {
        const row = el('div', 'owo-status-row');
        const info = el('div', 'owo-stack');
        info.appendChild(el('strong', 'owo-mono', slice.name));
        info.appendChild(
          el('span', 'owo-muted owo-mono', `${formatBytes(slice.size_bytes)} · ${slice.modified_at || ''}`)
        );
        row.appendChild(info);

        const actions = el('div', 'owo-row');
        const previewBtn = el('button', 'owo-btn owo-btn-sm', 'Preview');
        previewBtn.type = 'button';
        previewBtn.setAttribute('data-print-action', 'preview-slice');
        previewBtn.addEventListener('click', async () => {
          const seq = printState.loadSeq;
          try {
            const args = printerId ? { slice_name: slice.name, printer_id: printerId } : { slice_name: slice.name };
            const pv = await printCall('get_plate_preview', args);
            if (seq !== printState.loadSeq || state.surface !== 'print' || printState.selectedPrinterId !== printerId) {
              return;
            }
            printState.preview = pv;
            printState.previewSlice = slice.name;
            renderMain();
          } catch (err) {
            window.OwOUI.toast(err.message, 'error');
          }
        });

        const stageBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Stage Print');
        stageBtn.type = 'button';
        stageBtn.setAttribute('data-print-action', 'stage-slice');
        stageBtn.disabled = !printerId;
        stageBtn.addEventListener('click', () =>
          stagePrintAction(
            'upload_and_start_print',
            { printer_id: printerId, slice_name: slice.name },
            `print card for ${slice.name}`
          )
        );

        actions.appendChild(previewBtn);
        actions.appendChild(stageBtn);
        row.appendChild(actions);
        list.appendChild(row);
      }
      body.appendChild(list);
    }

    if (printState.preview) {
      const pv = printState.preview;
      const pvWrap = el('div', 'owo-stack');
      pvWrap.appendChild(el('h3', '', `Plate Preview: ${pv.file || printState.previewSlice || ''}`));
      renderPlatePreviewSummary(pvWrap, pv, printState.previewSlice);
      body.appendChild(pvWrap);
    }

    container.appendChild(card);
  }

  function renderPrintApprovalsCard(container) {
    const cards = printState.approvals;
    const pendingCount = cards.filter((c) => c.status === 'pending').length;
    const { card, body } = makeCard(
      'Print Micro-Approval Cards',
      `${pendingCount} pending`,
      pendingCount > 0 ? 'pending' : 'read-only'
    );

    if (cards.length === 0) {
      const msg = printState.errors.approvals
        ? printState.errors.approvals.message
        : 'No staged print approvals.';
      body.appendChild(el('div', 'owo-empty', msg));
      container.appendChild(card);
      return;
    }

    const list = el('div', 'owo-stack');
    for (const item of cards) {
      const id = item.approval_id || '';
      const isPending = item.status === 'pending';
      const deadlineMs = isPending ? approvalDeadlineMs(item) : 0;
      const remaining = isPending ? remainingApprovalSecs(deadlineMs) : 0;
      const isExpired = isPending && remaining <= 0;

      const box = el('article', item.danger ? 'owo-approval owo-approval--danger' : 'owo-approval');
      if (isExpired) {
        box.classList.add('owo-print-card-expired');
      }

      const hdr = el('div', 'owo-approval-header');
      const titleRow = el('div', 'owo-row');
      titleRow.appendChild(el('strong', 'owo-mono', `${item.tool || 'approval'} (${id})`));
      if (item.danger) {
        titleRow.appendChild(el('span', pillClass('alert'), 'danger'));
      }
      if (item.has_ams_mismatch) {
        titleRow.appendChild(el('span', pillClass('mismatch'), 'AMS mismatch'));
      }
      hdr.appendChild(titleRow);

      const badgeRow = el('div', 'owo-row');
      badgeRow.appendChild(el('span', pillClass(item.status), item.status || 'unknown'));
      const ttlBadge = el(
        'span',
        pillClass(isPending ? (isExpired ? 'expired' : 'pending') : 'idle'),
        isPending ? (isExpired ? 'expired' : `${remaining}s left`) : item.status || 'closed'
      );
      ttlBadge.setAttribute('data-approval-ttl', id);
      badgeRow.appendChild(ttlBadge);
      hdr.appendChild(badgeRow);
      box.appendChild(hdr);

      if (item.summary) {
        box.appendChild(el('p', '', item.summary));
      }

      if (item.requires_manual_plate_check) {
        const warn = el('div', 'owo-print-alert owo-print-alert--warning');
        warn.appendChild(el('span', '', 'Manual build-plate verification required before approving.'));
        box.appendChild(warn);
      }

      const diff = Array.isArray(item.ams_mapping_diff) ? item.ams_mapping_diff : [];
      if (diff.length > 0) {
        const diffList = el('div', 'owo-print-diff-list');
        for (const d of diff) {
          const isBad = d.status === 'mismatch' || d.status === 'missing';
          const cls = isBad
            ? 'owo-print-diff-row owo-print-diff-row--mismatch'
            : d.status === 'match'
              ? 'owo-print-diff-row owo-print-diff-row--match'
              : 'owo-print-diff-row';
          const row = el('div', cls);
          row.appendChild(el('span', 'owo-mono', d.summary || `Filament ${d.filament_index} -> ${d.target_slot || ''}`));
          row.appendChild(el('span', pillClass(d.status), d.status || 'unknown'));
          diffList.appendChild(row);
        }
        box.appendChild(diffList);
      }

      if (item.tool === 'owo_print_queue_confirm_plate_cleared' && isPending && !isExpired) {
        renderPlateClearNextJob(box, item, printState.selectedPrinterId);
      }

      const cachedSnap = printState.approvalCameraUrls[id];
      if (isSafeDataUrl(cachedSnap, 'data:image/jpeg;base64,')) {
        const snapImg = el('img', 'owo-print-camera');
        snapImg.src = cachedSnap;
        snapImg.alt = `Staged bed snapshot for ${id}`;
        box.appendChild(snapImg);
      }

      const actions = el('div', 'owo-approval-actions');
      const snapBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', 'Bed Snapshot');
      snapBtn.type = 'button';
      snapBtn.addEventListener('click', async () => {
        const seq = printState.loadSeq;
        try {
          const frame = await printCall('get_camera_frame', { approval_id: id });
          if (seq !== printState.loadSeq || state.surface !== 'print') {
            return;
          }
          if (frame && isSafeDataUrl(frame.data_url, 'data:image/jpeg;base64,')) {
            printState.approvalCameraUrls[id] = frame.data_url;
            renderMain();
          } else {
            window.OwOUI.toast('Staged bed snapshot was not a valid JPEG data URL.', 'error');
          }
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
      actions.appendChild(snapBtn);

      const copyBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Copy Approve CLI');
      copyBtn.type = 'button';
      copyBtn.setAttribute('data-approval-copy', id);
      copyBtn.disabled = !isPending || isExpired;
      copyBtn.addEventListener('click', () => {
        copyTranscriptText(`owo-print approve ${id}`, `Copied approve command for ${id}`);
      });
      actions.appendChild(copyBtn);
      box.appendChild(actions);

      if (isPending && remaining > 0) {
        printState.ttlControls.set(id, {
          deadlineMs,
          badgeEl: ttlBadge,
          cardEl: box,
          actionBtn: copyBtn,
        });
      }

      list.appendChild(box);
    }

    body.appendChild(list);
    container.appendChild(card);
    startPrintTtlTimer();
  }

  function renderPrintQueueCard(container, printerId) {
    const q = printState.queue;
    const plateObj = q && q.plates && printerId ? q.plates[printerId] : null;
    const plateState =
      plateObj && typeof plateObj === 'object'
        ? plateObj.state || plateObj.status || 'unknown'
        : typeof plateObj === 'string'
          ? plateObj
          : 'unknown';
    const allJobs = q && Array.isArray(q.jobs) ? q.jobs : [];
    const jobs = printerId ? allJobs.filter((j) => j && j.printer_id === printerId) : allJobs;
    const { card, body } = makeCard('Print Queue & Plate Gate', `plate: ${plateState}`, plateState);

    if (printerId) {
      const actions = el('div', 'owo-row');
      const startNextBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Stage Start Next');
      startNextBtn.type = 'button';
      startNextBtn.setAttribute('data-print-action', 'queue-start-next');
      startNextBtn.addEventListener('click', () =>
        stagePrintAction('queue_start_next', { printer_id: printerId }, 'next queued job')
      );

      const clearBtn = el('button', 'owo-btn owo-btn-sm', 'Confirm Plate Cleared');
      clearBtn.type = 'button';
      clearBtn.setAttribute('data-print-action', 'queue-confirm-plate-cleared');
      clearBtn.addEventListener('click', () =>
        stagePrintAction('queue_confirm_plate_cleared', { printer_id: printerId }, 'plate-clear card')
      );

      actions.appendChild(startNextBtn);
      actions.appendChild(clearBtn);
      body.appendChild(actions);

      const addRow = el('div', 'owo-row');
      const pathInput = el('input', 'owo-input');
      pathInput.type = 'text';
      pathInput.placeholder = 'Path to .gcode.3mf or .gcode';
      pathInput.setAttribute('data-print-input', 'queue-add-path');

      const titleInput = el('input', 'owo-input');
      titleInput.type = 'text';
      titleInput.placeholder = 'Optional title';
      titleInput.setAttribute('data-print-input', 'queue-add-title');

      const addBtn = el('button', 'owo-btn owo-btn-sm', 'Add to Queue');
      addBtn.type = 'button';
      addBtn.setAttribute('data-print-action', 'queue-add');
      addBtn.addEventListener('click', () => {
        const filePath = (pathInput.value || '').trim();
        if (!filePath) {
          window.OwOUI.toast('Enter a file path to add to the queue.', 'error');
          return;
        }
        const title = (titleInput.value || '').trim();
        const args = { file_path: filePath, printer_id: printerId };
        if (title) {
          args.title = title;
        }
        runQueueMutation('queue_add', args, `Queued ${title || filePath}`);
      });

      addRow.appendChild(pathInput);
      addRow.appendChild(titleInput);
      addRow.appendChild(addBtn);
      body.appendChild(addRow);
    }

    if (jobs.length === 0) {
      const msg = printState.errors.queue ? printState.errors.queue.message : 'Print queue is empty.';
      body.appendChild(el('div', 'owo-empty', msg));
    } else {
      const list = el('div', 'owo-status-list');
      jobs.forEach((job, idx) => {
        const row = el('div', 'owo-status-row');
        const info = el('div', 'owo-stack');
        info.appendChild(el('strong', 'owo-mono', `#${job.position || '?'} ${job.title || job.id}`));
        info.appendChild(el('span', 'owo-muted owo-mono', `${job.id} · ${job.printer_id || ''}`));
        row.appendChild(info);

        const jobActions = el('div', 'owo-row');
        const hasJobId = typeof job.id === 'string' && job.id.length > 0;
        const upBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', 'Up');
        upBtn.type = 'button';
        upBtn.setAttribute('data-print-action', 'queue-move-up');
        upBtn.setAttribute('data-job-id', job.id || '');
        upBtn.disabled = !hasJobId || idx === 0;
        upBtn.addEventListener('click', () => {
          const targetPos = jobs[idx - 1] && typeof jobs[idx - 1].position === 'number' ? jobs[idx - 1].position : idx;
          runQueueMutation('queue_reorder', { job_id: job.id, position: targetPos }, `Moved ${job.id} up`);
        });

        const downBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', 'Down');
        downBtn.type = 'button';
        downBtn.setAttribute('data-print-action', 'queue-move-down');
        downBtn.setAttribute('data-job-id', job.id || '');
        downBtn.disabled = !hasJobId || idx === jobs.length - 1;
        downBtn.addEventListener('click', () => {
          const targetPos =
            jobs[idx + 1] && typeof jobs[idx + 1].position === 'number' ? jobs[idx + 1].position : idx + 2;
          runQueueMutation('queue_reorder', { job_id: job.id, position: targetPos }, `Moved ${job.id} down`);
        });

        const removeBtn = el('button', 'owo-btn owo-btn-ghost owo-btn-sm', 'Remove');
        removeBtn.type = 'button';
        removeBtn.setAttribute('data-print-action', 'queue-remove');
        removeBtn.setAttribute('data-job-id', job.id || '');
        removeBtn.disabled = !hasJobId;
        removeBtn.addEventListener('click', () => {
          runQueueMutation('queue_remove', { job_id: job.id }, `Removed ${job.id}`);
        });

        jobActions.appendChild(upBtn);
        jobActions.appendChild(downBtn);
        jobActions.appendChild(removeBtn);
        row.appendChild(jobActions);
        list.appendChild(row);
      });
      body.appendChild(list);
    }
    container.appendChild(card);
  }

  function renderPrintSurface(container) {
    stopPrintTimers();
    if (!printState.loaded) {
      container.appendChild(el('div', 'owo-empty', 'Loading OwO Print fleet and telemetry...'));
      if (!printState.loading) {
        printState.loading = true;
        loadPrintData().finally(() => {
          printState.loading = false;
          if (state.surface === 'print') {
            renderMain();
          }
        });
      }
      return;
    }

    if (printState.errors.fleet) {
      const err = printState.errors.fleet;
      const down = Boolean(err && err.status === 503);
      const { card, body } = makeCard(
        down ? 'OwO Print daemon is not running' : 'OwO Print unavailable',
        printState.policyDenied ? 'denied' : printState.approvalRequired ? 'pending' : 'offline',
        printState.policyDenied ? 'denied' : printState.approvalRequired ? 'pending' : 'error'
      );
      body.appendChild(el('p', '', err.message || 'Could not reach owo-printd over control.sock.'));
      const actions = el('div', 'owo-row');
      const retryBtn = el('button', 'owo-btn owo-btn-primary owo-btn-sm', 'Retry');
      retryBtn.type = 'button';
      retryBtn.addEventListener('click', () => {
        reloadPrintAndRender().catch((e) => window.OwOUI.toast(e.message, 'error'));
      });
      actions.appendChild(retryBtn);
      if (printState.approvalRequired) {
        const approveBtn = el('button', 'owo-btn owo-btn-sm', 'Review Approval');
        approveBtn.type = 'button';
        approveBtn.addEventListener('click', () => {
          state.surface = 'approve';
          document.documentElement.dataset.owoSurface = 'approve';
          renderNav();
          refreshAll();
        });
        actions.appendChild(approveBtn);
      } else if (printState.policyDenied) {
        const enableBtn = el('button', 'owo-btn owo-btn-sm', 'Enable Print (read-only)');
        enableBtn.type = 'button';
        enableBtn.addEventListener('click', () => stagePolicyEnable('print', 'read-only'));
        actions.appendChild(enableBtn);
      }
      body.appendChild(actions);
      container.appendChild(card);
      renderProductSurface(container, 'print');
      return;
    }

    const printerId = printState.selectedPrinterId;
    if (printerId) {
      renderPrintTelemetryCard(container, printerId);
      renderPrintJobControlsCard(container, printerId);
      renderPrintCameraAndAmsCard(container, printerId);
    } else {
      container.appendChild(
        el('div', 'owo-empty', 'No printers configured in ~/.config/owo/print.toml yet.')
      );
    }
    renderPrintSlicesCard(container, printerId);
    renderPrintApprovalsCard(container);
    renderPrintQueueCard(container, printerId);
  }

  function renderMain() {
    const main = document.getElementById('owo-main');
    if (!main) {
      return;
    }
    clear(main);
    const meta = SURFACES.find((s) => s.id === state.surface) || SURFACES[0];
    const header = el('div', 'owo-stack');
    const heading = el('div', 'owo-surface-heading');
    heading.appendChild(makeIcon(meta.icon, 'owo-surface-icon', 28));
    heading.appendChild(el('h1', '', meta.label));
    header.appendChild(heading);
    header.appendChild(el('p', '', meta.subtitle));
    main.appendChild(header);

    if (state.surface !== 'speak') {
      stopSpeakPolling();
    }
    if (state.surface !== 'print') {
      stopPrintTimers();
    }
    switch (state.surface) {
      case 'config':
        renderConfigSurface(main);
        break;
      case 'mux':
        renderMuxSurface(main);
        break;
      case 'speak':
        renderSpeakSurface(main);
        break;
      case 'install':
        renderInstallSurface(main);
        break;
      case 'setup':
        renderSetupSurface(main);
        break;
      case 'approve':
        renderApproveSurface(main);
        break;
      case 'print':
        renderPrintSurface(main);
        break;
      default:
        renderProductSurface(main, state.surface);
        break;
    }
  }

  function wireTopbarActions() {
    const refreshBtn = document.getElementById('owo-refresh-btn');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', () => {
        refreshAll().catch((err) => window.OwOUI.toast(err.message, 'error'));
      });
    }
    const closeBtn = document.getElementById('owo-close-btn');
    if (closeBtn) {
      closeBtn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/bye', {});
          window.OwOUI.toast('OwO UI server stopped cleanly.', 'ok');
        } catch (err) {
          window.OwOUI.toast(err.message, 'error');
        }
      });
    }
  }

  function wireTabCloseAutoExit() {
    if (window.OwOUI.transport() !== 'loopback') {
      return;
    }
    let byeSent = false;
    window.addEventListener('pagehide', (event) => {
      if (byeSent || event.persisted) {
        return;
      }
      const token = window.OwOUI.getToken();
      if (!token) {
        return;
      }
      byeSent = true;
      fetch('/api/bye', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-OwO-Token': token,
        },
        body: '{}',
        credentials: 'same-origin',
        keepalive: true,
      }).catch(() => {});
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    hydrateFragmentToken();
    window.OwOUI.applyTheme(state.activePreset);
    wireThemeSync();
    wireTopbarActions();
    wireTabCloseAutoExit();
    window.addEventListener('hashchange', () => {
      if (state.surface === 'mux' || state.surface === 'speak') {
        renderMain();
      } else if (state.surface === 'print') {
        reloadPrintAndRender().catch((err) => window.OwOUI.toast(err.message, 'error'));
      }
    });
    refreshAll().catch((err) => {
      window.OwOUI.toast(err.message || 'Failed to reach local owo ui server', 'error');
      renderNav();
      renderMain();
    });
  });
})();
"#;

const HARDWARE_BOOTSTRAP_JS: &str = r#"(function () {
  'use strict';

  function hydrateToken() {
    if (!window.OwOUI || typeof window.OwOUI.setToken !== 'function') {
      return;
    }
    const raw = window.location.hash || '';
    const match = /^#t=([0-9a-f]{32,128})(?:\/(.*))?$/i.exec(raw);
    if (!match) {
      return;
    }
    window.OwOUI.setToken(match[1]);
    const rest = match[2] ? `#${match[2]}` : '';
    try {
      window.history.replaceState(null, '', window.location.pathname + window.location.search + rest);
    } catch (_err) {
      window.location.hash = rest;
    }
  }

  function wireTabCloseAutoExit() {
    if (!window.OwOUI || window.OwOUI.transport() !== 'loopback') {
      return;
    }
    let byeSent = false;
    window.addEventListener('pagehide', (event) => {
      if (byeSent || event.persisted) {
        return;
      }
      const token = window.OwOUI.getToken();
      if (!token) {
        return;
      }
      byeSent = true;
      fetch('/api/bye', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-OwO-Token': token,
        },
        body: '{}',
        credentials: 'same-origin',
        keepalive: true,
      }).catch(() => {});
    });
  }

  hydrateToken();
  wireTabCloseAutoExit();
})();
"#;

/// Looks up a compile-time embedded static asset by validated relative path.
#[must_use]
pub fn embedded_asset(relative_path: &str) -> Option<EmbeddedAsset> {
    match relative_path {
        "tokens/tokens.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: TOKENS_CSS.as_bytes(),
        }),
        "themes/themes.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: inflate_ui_asset(&THEMES_CSS_CACHE, THEMES_CSS_Z),
        }),
        "themes/themes.json" => Some(EmbeddedAsset {
            content_type: "application/json; charset=utf-8",
            bytes: THEMES_JSON.as_bytes(),
        }),
        "ui-kit/owo-ui.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: inflate_ui_asset(&OWO_UI_CSS_CACHE, OWO_UI_CSS_Z),
        }),
        "ui-kit/owo-ui.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: inflate_ui_asset(&OWO_UI_JS_CACHE, OWO_UI_JS_Z),
        }),
        "ui-kit/fonts/sub-SpaceGrotesk-700.woff2" => Some(EmbeddedAsset {
            content_type: "font/woff2",
            bytes: FONT_SPACE_GROTESK,
        }),
        "ui-kit/fonts/sub-JetBrainsMono-400.woff2" => Some(EmbeddedAsset {
            content_type: "font/woff2",
            bytes: FONT_JETBRAINS_MONO,
        }),
        "icons/owo-line.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_LINE,
        }),
        "icons/owo-mux.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_MUX,
        }),
        "icons/owo-control.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_CONTROL,
        }),
        "icons/owo-speak.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_SPEAK,
        }),
        "icons/owo-terminal.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_TERMINAL,
        }),
        "icons/owo-pad.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_PAD,
        }),
        "icons/owo-studio.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_STUDIO,
        }),
        "icons/owo-macros.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_MACROS,
        }),
        "icons/owo-maker.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_MAKER,
        }),
        "icons/owo-print.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_PRINT,
        }),
        "icons/owo-harness.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_HARNESS,
        }),
        "icons/owo-monitor.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml; charset=utf-8",
            bytes: ICON_OWO_MONITOR,
        }),
        "app.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: APP_CSS.as_bytes(),
        }),
        "app.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: APP_JS.as_bytes(),
        }),
        "hardware-bootstrap.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: HARDWARE_BOOTSTRAP_JS.as_bytes(),
        }),
        _ => None,
    }
}

/// Renders the strict-CSP read-only fallback shell for `hardware` when the OwO Hardware
/// bundle is missing or fails integrity verification.
#[must_use]
pub fn render_hardware_fallback_html(initial_theme: &str, fallback_kind: &str) -> String {
    let safe_kind = if fallback_kind == "invalid" {
        "invalid"
    } else {
        "missing"
    };
    render_index_html(UiSurface::Hardware, initial_theme).replacen(
        "data-owo-surface=\"hardware\"",
        &format!("data-owo-surface=\"hardware\" data-owo-bundle-fallback=\"{safe_kind}\""),
        1,
    )
}

/// Renders the strict-CSP HTML shell for `surface`.
///
/// Zero tokens are embedded in HTML; standalone loopback uses `#t=` fragment handoff.
#[must_use]
pub fn render_index_html(surface: UiSurface, initial_theme: &str) -> String {
    let safe_theme = normalize_theme_preset(initial_theme).unwrap_or("owo_brass");
    let scheme = theme_color_scheme(safe_theme);
    let surface_id = surface.as_str();
    let title = surface.label();

    format!(
        r#"<!doctype html>
<html lang="en" data-owo-theme="{safe_theme}" data-owo-surface="{surface_id}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="{scheme}">
  <title>OwO Control — {title}</title>
  <link rel="icon" type="image/svg+xml" href="/icons/owo-control.svg">
  <link rel="stylesheet" href="/tokens/tokens.css">
  <link rel="stylesheet" href="/themes/themes.css">
  <link rel="stylesheet" href="/ui-kit/owo-ui.css">
  <link rel="stylesheet" href="/app.css">
  <script src="/ui-kit/owo-ui.js" defer></script>
  <script src="/app.js" defer></script>
</head>
<body>
  <div class="owo-shell">
    <header class="owo-topbar">
      <div class="owo-topbar-title">
        <img class="owo-brand-icon" src="/icons/owo-control.svg" alt="OwO Control" width="24" height="24">
        <span class="owo-display">OwO Control</span>
        <span id="owo-transport-pill" class="owo-pill owo-pill--idle">local</span>
      </div>
      <div class="owo-topbar-actions">
        <button id="owo-refresh-btn" type="button" class="owo-btn">Refresh</button>
        <button id="owo-close-btn" type="button" class="owo-btn owo-btn-ghost">Close UI</button>
      </div>
    </header>
    <nav id="owo-nav" class="owo-sidebar" aria-label="OwO Control Surfaces"></nav>
    <main id="owo-main" class="owo-main"></main>
  </div>
</body>
</html>
"#
    )
}
