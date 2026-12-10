//! Compile-time embedded `.owo-spec/` UI assets and strict-CSP local Single Master UI Shell.
//!
//! Zero external URLs, zero runtime CDN fetches, zero inline scripts or styles.
//! Large CSS/JS assets are zlib-compressed at build time (`build.rs`) and lazily decompressed
//! once via macOS system `libz` (`OnceLock`) to stay comfortably under the 2 MiB binary budget.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use owo_config::CANONICAL_COLOR_SLOTS;

use crate::ui_guard::{DEFAULT_SURFACE, is_valid_surface_name, surface_label};

include!(concat!(env!("OUT_DIR"), "/embedded_ui_assets.rs"));

unsafe extern "C" {
    fn uncompress(
        dest: *mut u8,
        dest_len: *mut libc::c_ulong,
        source: *const u8,
        source_len: libc::c_ulong,
    ) -> libc::c_int;
}

/// Shared zlib decompression helper backed by system `libz` (`build.rs`).
pub(crate) fn decompress_zlib(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; expected_len];
    let mut dest_len = expected_len as libc::c_ulong;
    // SAFETY: `out` has `expected_len` writable bytes matching `dest_len`, and `compressed` is a
    // valid slice of length `compressed.len()`. System `libz::uncompress` writes at most
    // `dest_len` bytes and returns `0` (`Z_OK`) on success.
    let rc = unsafe {
        uncompress(
            out.as_mut_ptr(),
            &mut dest_len,
            compressed.as_ptr(),
            compressed.len() as libc::c_ulong,
        )
    };
    if rc != 0 || dest_len as usize != expected_len {
        return Err(format!(
            "failed to decompress embedded asset (zlib rc={rc}, len={dest_len}/{expected_len})"
        ));
    }
    Ok(out)
}

fn inflate_once(
    slot: &'static OnceLock<Option<Vec<u8>>>,
    spec: (usize, &'static [u8]),
) -> Option<&'static [u8]> {
    slot.get_or_init(|| match decompress_zlib(spec.1, spec.0) {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            eprintln!("owo ui: {err}");
            None
        }
    })
    .as_deref()
}

static TOKENS_CSS_CACHE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static THEMES_CSS_CACHE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static THEMES_JSON_CACHE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static OWO_UI_CSS_CACHE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static OWO_UI_JS_CACHE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static APP_CSS_CACHE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static APP_JS_CACHE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static ICON_CACHES: [OnceLock<Option<Vec<u8>>>; 15] = [const { OnceLock::new() }; 15];

/// Embedded static asset with MIME content type.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedAsset {
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

/// Canonical shared theme catalog synced from `.owo-spec/themes/themes.json` (zlib-compressed).
#[must_use]
pub fn themes_json() -> &'static str {
    inflate_once(&THEMES_JSON_CACHE, THEMES_JSON_Z)
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("{}")
}
const FONT_SPACE_GROTESK: &[u8] =
    include_bytes!("../../../.owo-spec/ui-kit/fonts/sub-SpaceGrotesk-700.woff2");
const FONT_JETBRAINS_MONO: &[u8] =
    include_bytes!("../../../.owo-spec/ui-kit/fonts/sub-JetBrainsMono-400.woff2");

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
        "tokens/tokens.css" => {
            inflate_once(&TOKENS_CSS_CACHE, TOKENS_CSS_Z).map(|bytes| EmbeddedAsset {
                content_type: "text/css; charset=utf-8",
                bytes,
            })
        }
        "themes/themes.css" => {
            inflate_once(&THEMES_CSS_CACHE, THEMES_CSS_Z).map(|bytes| EmbeddedAsset {
                content_type: "text/css; charset=utf-8",
                bytes,
            })
        }
        "themes/themes.json" => {
            inflate_once(&THEMES_JSON_CACHE, THEMES_JSON_Z).map(|bytes| EmbeddedAsset {
                content_type: "application/json; charset=utf-8",
                bytes,
            })
        }
        "ui-kit/owo-ui.css" => {
            inflate_once(&OWO_UI_CSS_CACHE, OWO_UI_CSS_Z).map(|bytes| EmbeddedAsset {
                content_type: "text/css; charset=utf-8",
                bytes,
            })
        }
        "ui-kit/owo-ui.js" => {
            inflate_once(&OWO_UI_JS_CACHE, OWO_UI_JS_Z).map(|bytes| EmbeddedAsset {
                content_type: "application/javascript; charset=utf-8",
                bytes,
            })
        }
        "ui-kit/fonts/sub-SpaceGrotesk-700.woff2" => Some(EmbeddedAsset {
            content_type: "font/woff2",
            bytes: FONT_SPACE_GROTESK,
        }),
        "ui-kit/fonts/sub-JetBrainsMono-400.woff2" => Some(EmbeddedAsset {
            content_type: "font/woff2",
            bytes: FONT_JETBRAINS_MONO,
        }),
        "app.css" => inflate_once(&APP_CSS_CACHE, APP_CSS_Z).map(|bytes| EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes,
        }),
        "app.js" => inflate_once(&APP_JS_CACHE, APP_JS_Z).map(|bytes| EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes,
        }),
        "hardware-bootstrap.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: HARDWARE_BOOTSTRAP_JS.as_bytes(),
        }),
        other => EMBEDDED_ICONS_Z
            .iter()
            .enumerate()
            .find(|(_, (p, _, _))| *p == other)
            .and_then(|(idx, (_, len, data))| {
                ICON_CACHES
                    .get(idx)
                    .and_then(|slot| inflate_once(slot, (*len, data)))
                    .map(|bytes| EmbeddedAsset {
                        content_type: "image/svg+xml; charset=utf-8",
                        bytes,
                    })
            }),
    }
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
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
    render_index_html("hardware", initial_theme).replacen(
        "data-owo-surface=\"hardware\"",
        &format!("data-owo-surface=\"hardware\" data-owo-bundle-fallback=\"{safe_kind}\""),
        1,
    )
}

/// Renders the strict-CSP Single Master UI Shell HTML focused on `surface`.
///
/// Zero tokens are embedded in HTML; standalone loopback uses `#t=` fragment handoff.
#[must_use]
pub fn render_index_html(surface: &str, initial_theme: &str) -> String {
    render_index_html_with_title(surface, surface_label(surface), initial_theme)
}

/// Maps a canonical surface or product slug to its embedded `/icons/owo-*.svg` path.
#[must_use]
pub(crate) fn canonical_product_icon(surface: &str) -> &'static str {
    match surface {
        "config" | "approve" | "control" | "console" => "/icons/owo-control.svg",
        "mux" => "/icons/owo-mux.svg",
        "speak" => "/icons/owo-speak.svg",
        "hardware" | "terminal" => "/icons/owo-terminal.svg",
        "pad" => "/icons/owo-pad.svg",
        "studio" => "/icons/owo-studio.svg",
        "macros" => "/icons/owo-macros.svg",
        "maker" => "/icons/owo-maker.svg",
        "harness" => "/icons/owo-harness.svg",
        "print" => "/icons/owo-print.svg",
        "monitor" => "/icons/owo-monitor.svg",
        "room" => "/icons/owo-room.svg",
        "engine" => "/icons/owo-engine.svg",
        "pixel" => "/icons/owo-pixel.svg",
        _ => "/icons/owo-line.svg",
    }
}

/// Renders the strict-CSP Single Master UI Shell HTML focused on `surface` with an explicit title.
#[must_use]
pub fn render_index_html_with_title(surface: &str, title: &str, initial_theme: &str) -> String {
    render_index_html_with_options(surface, title, initial_theme, false)
}

/// Renders strict-CSP `:root` CSS custom properties for validated `#RRGGBB` `theme.color_overrides`.
#[must_use]
pub fn render_color_overrides_css(overrides: &BTreeMap<String, String>) -> String {
    if overrides.is_empty() {
        return String::new();
    }
    let mut out = String::from(":root, html[data-owo-theme] {\n");
    for slot in CANONICAL_COLOR_SLOTS {
        let Some(hex) = overrides.get(slot) else {
            continue;
        };
        if !is_valid_hex_color(hex) {
            continue;
        }
        for css_var in slot_css_vars(slot) {
            out.push_str(&format!("  {css_var}: {hex};\n"));
        }
        if slot == "accent_primary"
            && let Some((r, g, b)) = parse_hex_rgb(hex)
        {
            out.push_str(&format!("  --owo-accent-primary-rgb: {r} {g} {b};\n"));
            out.push_str(&format!("  --owo-accent-text-rgb: {r} {g} {b};\n"));
        }
    }
    out.push_str("}\n");
    out
}

fn is_valid_hex_color(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(u8::is_ascii_hexdigit)
}

fn parse_hex_rgb(hex: &str) -> Option<(u8, u8, u8)> {
    let r = u8::from_str_radix(hex.get(1..3)?, 16).ok()?;
    let g = u8::from_str_radix(hex.get(3..5)?, 16).ok()?;
    let b = u8::from_str_radix(hex.get(5..7)?, 16).ok()?;
    Some((r, g, b))
}

fn slot_css_vars(slot: &str) -> &'static [&'static str] {
    match slot {
        "canvas_bg" => &["--owo-canvas-bg", "--canvas-bg"],
        "bg_window" => &["--owo-bg-window", "--bg-window"],
        "bg_panel" => &["--owo-bg-panel", "--bg-panel"],
        "bg_surface" => &["--owo-bg-surface", "--bg-surface"],
        "bg_surface_active" => &["--owo-bg-surface-active", "--bg-surface-active"],
        "bg_surface_hover" => &["--owo-bg-surface-hover", "--bg-surface-hover"],
        "border_subtle" => &["--owo-border-subtle", "--border-subtle"],
        "border_accent" => &["--owo-border-accent", "--border-accent"],
        "text_primary" => &["--owo-text-primary", "--text-primary"],
        "text_secondary" => &["--owo-text-secondary", "--text-secondary"],
        "text_muted" => &["--owo-text-muted", "--text-muted"],
        "status_running" => &["--owo-status-running", "--status-running"],
        "status_attention" => &["--owo-status-attention", "--status-attention"],
        "status_stopped" => &["--owo-status-stopped", "--status-stopped"],
        "status_error" => &["--owo-status-error", "--status-error"],
        "context_warn" => &["--owo-context-warn", "--context-warn"],
        "accent_primary" => &["--owo-accent-primary", "--accent"],
        "accent_primary_hover" => &["--owo-accent-primary-hover", "--accent-hover"],
        "accent_text" => &["--owo-accent-text"],
        "helper_accent" => &["--owo-helper-accent", "--owo-purple", "--purple"],
        "helper_text" => &["--owo-helper-text", "--owo-purple-text", "--purple-text"],
        "terminal_bg" => &["--owo-terminal-bg", "--terminal-bg"],
        "terminal_fg" => &["--owo-terminal-fg", "--terminal-fg"],
        "terminal_cursor" => &["--owo-terminal-cursor", "--terminal-cursor"],
        _ => &[],
    }
}

/// Renders the strict-CSP Single Master UI Shell HTML with explicit embedded-mode attribute.
///
/// When `embedded` is `true` (OwO Mux `WKWebView` over `owo-ui://` or `?embedded=1`), emits
/// `data-owo-embedded="true"` on `<html>` so `owo-ui.css` hides `.owo-topbar` and collapses
/// `.owo-sidebar` into the canonical `32px` inline sub-nav strip.
#[must_use]
pub fn render_index_html_with_options(
    surface: &str,
    title: &str,
    initial_theme: &str,
    embedded: bool,
) -> String {
    let safe_theme = normalize_theme_preset(initial_theme).unwrap_or("owo_brass");
    let scheme = theme_color_scheme(safe_theme);
    let safe_surface = if is_valid_surface_name(surface) {
        surface
    } else {
        DEFAULT_SURFACE
    };
    let safe_title = escape_html(title);
    let badge_icon = canonical_product_icon(safe_surface);
    let embedded_attr = if embedded {
        r#" data-owo-embedded="true""#
    } else {
        ""
    };

    format!(
        r#"<!doctype html>
<html lang="en" data-owo-theme="{safe_theme}" data-owo-surface="{safe_surface}"{embedded_attr}>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="{scheme}">
  <title>OwO Control — {safe_title}</title>
  <link rel="icon" type="image/svg+xml" href="/icons/owo-control.svg">
  <link rel="stylesheet" href="/tokens/tokens.css">
  <link rel="stylesheet" href="/themes/themes.css">
  <link id="owo-color-overrides-css" rel="stylesheet" href="/theme-overrides.css">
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
      <div id="owo-topbar-actions" class="owo-topbar-actions">
        <button id="owo-console-toggle-btn" type="button" class="owo-btn owo-btn-ghost">Console</button>
        <button id="owo-refresh-btn" type="button" class="owo-btn">Refresh</button>
        <button id="owo-close-btn" type="button" class="owo-btn owo-btn-ghost">Close UI</button>
        <div class="owo-product-badge" data-owo-state="idle">
          <img class="owo-product-badge-icon" src="{badge_icon}" alt="" decoding="async" width="24" height="24">
          <span class="owo-product-badge-title">{safe_title}</span>
          <span class="owo-product-badge-dot" aria-hidden="true"></span>
        </div>
      </div>
    </header>
    <nav id="owo-nav" class="owo-sidebar" aria-label="OwO Control Surfaces"></nav>
    <main id="owo-main" class="owo-main"></main>
    <aside id="owo-console-drawer" class="owo-console-drawer" hidden></aside>
  </div>
</body>
</html>
"#
    )
}
