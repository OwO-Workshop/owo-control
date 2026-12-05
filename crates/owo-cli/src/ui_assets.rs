//! Compile-time embedded `.owo-spec/` UI assets and strict-CSP local SPA shell.
//!
//! Zero external URLs, zero runtime CDN fetches, zero inline scripts or styles.

use crate::ui_guard::UiSurface;

/// Embedded static asset with MIME content type.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedAsset {
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

const TOKENS_CSS: &str = include_str!("../../../.owo-spec/tokens/tokens.css");
const THEMES_CSS: &str = include_str!("../../../.owo-spec/themes/themes.css");
/// Canonical shared theme catalog synced from `.owo-spec/themes/themes.json`.
pub const THEMES_JSON: &str = include_str!("../../../.owo-spec/themes/themes.json");
const OWO_UI_CSS: &str = include_str!("../../../.owo-spec/ui-kit/owo-ui.css");
const OWO_UI_JS: &str = include_str!("../../../.owo-spec/ui-kit/owo-ui.js");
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
"#;

const APP_JS: &str = r#"
(function bootOwOControlUI() {
  'use strict';

  const SURFACES = [
    { id: 'config', label: 'Config', subtitle: 'Shared hub configuration (~/.config/owo/owo.toml)' },
    { id: 'mux', label: 'OwO Mux', subtitle: 'Agent cockpit overlay, socket status & policy' },
    { id: 'speak', label: 'OwO Speak', subtitle: 'Dictation overlay, Touch ID policy & vault status' },
    { id: 'hardware', label: 'Hardware', subtitle: 'USB CDC broker, OwO Terminal & OwO Pad controls' },
    { id: 'harness', label: 'Harness', subtitle: 'Zone A workspace ($OWO_HOME) & read-only skills' },
    { id: 'install', label: 'Installer', subtitle: 'Modular 3-Zone component installation (Micro-Approval gated)' },
    { id: 'approve', label: 'Approvals', subtitle: 'Concept C Micro-Approval Cards for trust-boundary actions' },
  ];

  const COMPONENTS = [
    { id: 'owo-mux', title: 'OwO Mux', desc: 'Native Apple Silicon Agent Cockpit & WKWebView host' },
    { id: 'owo-speak', title: 'OwO Speak', desc: 'Offline local dictation & floating Fn Metal pill' },
    { id: 'owo-hardware', title: 'OwO Hardware', desc: 'OwO Helper hotkey daemon, Terminal & Pad bridge' },
    { id: 'owo-harness', title: 'OwO Harness', desc: 'Zone A agent workflow rules, skills & OwO Monitor' },
    { id: 'owo-mcp', title: 'OwO MCP', desc: 'Standalone zero-network MCP stdio router' },
  ];

  const state = {
    surface: document.documentElement.dataset.owoSurface || 'config',
    themes: [],
    activePreset: document.documentElement.dataset.owoTheme || 'owo_brass',
    status: null,
    config: null,
    muxApps: {},
    editingMuxAppId: null,
    doctor: null,
    approvals: [],
  };

  function hydrateFragmentToken() {
    const STORAGE_KEY = 'owo_ui_session_token';
    const hash = typeof window !== 'undefined' ? window.location.hash : '';
    let token = null;
    if (hash && hash.startsWith('#t=')) {
      const candidate = hash.slice(3).trim();
      if (/^[0-9a-f]{32,128}$/i.test(candidate)) {
        token = candidate;
        try {
          window.sessionStorage.setItem(STORAGE_KEY, candidate);
        } catch (_err) {
          // Ignore restricted storage contexts.
        }
        try {
          window.history.replaceState(null, '', window.location.pathname);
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
        return 'owo-pill owo-pill--happy';
      case 'read-only':
        return 'owo-pill owo-pill--thinking';
      case 'prompt-user':
      case 'pending':
        return 'owo-pill owo-pill--working';
      case 'denied':
      case 'error':
      case 'insecure':
        return 'owo-pill owo-pill--alert';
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
      btn.appendChild(el('span', '', item.label));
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

  async function refreshAll() {
    const [themeRes, statusRes, configRes, muxAppsRes, doctorRes, approveRes] = await Promise.all([
      window.OwOUI.call('/api/theme'),
      window.OwOUI.call('/api/status'),
      window.OwOUI.call('/api/config'),
      window.OwOUI.call('/api/mux/apps'),
      window.OwOUI.call('/api/mcp/doctor'),
      window.OwOUI.call('/api/approve/list'),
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
    state.doctor = doctorRes;
    state.approvals = approveRes && Array.isArray(approveRes.approvals) ? approveRes.approvals : [];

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
    container.appendChild(renderPolicyCard());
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
      'read-only'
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
        .map((line) => line.trim())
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

  function renderMuxSurface(container) {
    container.appendChild(renderMuxAppsCard());
    renderProductSurface(container, 'mux');
  }

  function renderProductSurface(container, productId) {
    const status = state.status || {};
    const discovery = status.discovery || {};
    const sockets = Array.isArray(discovery.sockets) ? discovery.sockets : [];
    const matching = sockets.filter((s) => s.service === productId);
    const allSockets = matching.length > 0 ? matching : sockets;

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

  function renderInstallSurface(container) {
    const { card, body } = makeCard('Modular 3-Zone Installer', 'Zone B1 -> B2 -> B3', 'working');
    body.appendChild(
      el('p', '', 'Installing or updating any OwO component stages a 1-click Concept C Micro-Approval Card (zero silent network fetches).')
    );
    const list = el('div', 'owo-status-list');
    for (const comp of COMPONENTS) {
      const row = el('div', 'owo-status-row');
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', comp.title));
      info.appendChild(el('span', 'owo-muted', comp.desc));
      row.appendChild(info);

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
        danger: Boolean(item.danger),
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

  function renderMain() {
    const main = document.getElementById('owo-main');
    if (!main) {
      return;
    }
    clear(main);
    const meta = SURFACES.find((s) => s.id === state.surface) || SURFACES[0];
    const header = el('div', 'owo-stack');
    header.appendChild(el('h1', '', meta.label));
    header.appendChild(el('p', '', meta.subtitle));
    main.appendChild(header);

    switch (state.surface) {
      case 'config':
        renderConfigSurface(main);
        break;
      case 'mux':
        renderMuxSurface(main);
        break;
      case 'install':
        renderInstallSurface(main);
        break;
      case 'approve':
        renderApproveSurface(main);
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
    wireTopbarActions();
    wireTabCloseAutoExit();
    refreshAll().catch((err) => {
      window.OwOUI.toast(err.message || 'Failed to reach local owo ui server', 'error');
      renderNav();
      renderMain();
    });
  });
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
            bytes: THEMES_CSS.as_bytes(),
        }),
        "themes/themes.json" => Some(EmbeddedAsset {
            content_type: "application/json; charset=utf-8",
            bytes: THEMES_JSON.as_bytes(),
        }),
        "ui-kit/owo-ui.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: OWO_UI_CSS.as_bytes(),
        }),
        "ui-kit/owo-ui.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: OWO_UI_JS.as_bytes(),
        }),
        "ui-kit/fonts/sub-SpaceGrotesk-700.woff2" => Some(EmbeddedAsset {
            content_type: "font/woff2",
            bytes: FONT_SPACE_GROTESK,
        }),
        "ui-kit/fonts/sub-JetBrainsMono-400.woff2" => Some(EmbeddedAsset {
            content_type: "font/woff2",
            bytes: FONT_JETBRAINS_MONO,
        }),
        "app.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: APP_CSS.as_bytes(),
        }),
        "app.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: APP_JS.as_bytes(),
        }),
        _ => None,
    }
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
