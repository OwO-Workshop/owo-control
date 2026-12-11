(function bootOwOControlUI() {
  'use strict';

  const CORE_SURFACES = [
    { id: 'overview', label: 'Overview', icon: '/icons/owo-line.svg', subtitle: 'Unified OwO Line ecosystem status, quick cards & mounted product surfaces' },
    { id: 'config', label: 'Config', icon: '/icons/owo-control.svg', subtitle: 'Shared hub configuration (~/.config/owo/owo.toml), 9 themes, 24 color slots & agent defaults' },
    { id: 'approve', label: 'Approvals', icon: '/icons/owo-control.svg', subtitle: 'Centralized Pillar 5 Concept C Micro-Approval Cards & MCP policy' },
    { id: 'install', label: 'Install', icon: '/icons/owo-line.svg', subtitle: 'Modular 3-Zone component installation & updates (Micro-Approval gated)' },
    { id: 'setup', label: 'Setup', icon: '/icons/owo-line.svg', subtitle: 'Guided Apple Silicon onboarding, Persona Suites & lifecycle toggles' },
    { id: 'console', label: 'Console', icon: '/icons/owo-control.svg', subtitle: 'Live redacted daemon console, MCP stream & interactive command runner' },
  ];

  const CANONICAL_COLOR_SLOTS = [
    'canvas_bg', 'bg_window', 'bg_panel', 'bg_surface', 'bg_surface_active', 'bg_surface_hover',
    'border_subtle', 'border_accent', 'text_primary', 'text_secondary', 'text_muted',
    'status_running', 'status_attention', 'status_stopped', 'status_error', 'context_warn',
    'accent_primary', 'accent_primary_hover', 'accent_text', 'helper_accent', 'helper_text',
    'terminal_bg', 'terminal_fg', 'terminal_cursor',
  ];

  const CANONICAL_AMBIENT_PRESETS = [
    { id: 'harmonic_ribbons', label: 'Harmonic Ribbons' },
    { id: 'topographic_isolines', label: 'Topographic Isolines' },
    { id: 'constellation_telemetry', label: 'Constellation Telemetry' },
    { id: 'voice_oscilloscope', label: 'Voice Oscilloscope' },
    { id: 'architectural_horizon', label: 'Architectural Horizon' },
    { id: 'watchmaker_orbital_arcs', label: 'Watchmaker Orbital Arcs' },
  ];

  const FALLBACK_PRODUCTS = [
    { service_id: 'mux', surface: 'mux', label: 'OwO Mux', icon: '/icons/owo-mux.svg', description: 'Live OwO Mux settings over its 0600 control socket', status_badge: 'stopped', panel_kind: 'builtin', tools: [], state_entries: [] },
    { service_id: 'speak', surface: 'speak', label: 'OwO Speak', icon: '/icons/owo-speak.svg', description: 'Dictation overlay, Touch ID policy & vault status', status_badge: 'stopped', panel_kind: 'builtin', tools: [], state_entries: [] },
    { service_id: 'hardware', surface: 'hardware', label: 'OwO Hardware', icon: '/icons/owo-terminal.svg', description: 'USB CDC broker, OwO Terminal & OwO Pad controls', status_badge: 'stopped', panel_kind: 'builtin', tools: [], state_entries: [] },
    { service_id: 'macros', surface: 'macros', label: 'OwO Macros', icon: '/icons/owo-macros.svg', description: 'Global hotkeys, keypad profiles, actions & permissions', status_badge: 'stopped', panel_kind: 'schema_rpc', tools: [], state_entries: [] },
    { service_id: 'maker', surface: 'maker', label: 'OwO Maker', icon: '/icons/owo-maker.svg', description: 'Local CAD, ECAD, Blender & offline DFM toolchain', status_badge: 'stopped', panel_kind: 'schema_rpc', tools: [], state_entries: [] },
    { service_id: 'harness', surface: 'harness', label: 'OwO Harness', icon: '/icons/owo-harness.svg', description: 'Zone A workspace ($OWO_HOME) & read-only skills', status_badge: 'stopped', panel_kind: 'schema_rpc', tools: [], state_entries: [] },
    { service_id: 'print', surface: 'print', label: 'OwO Print', icon: '/icons/owo-print.svg', description: 'Local LAN slicer, printer telemetry & safety-gated print jobs', status_badge: 'stopped', panel_kind: 'builtin', tools: [], state_entries: [] },
  ];

  const COMPONENTS = [
    { id: 'owo-mux', title: 'OwO Mux', icon: '/icons/owo-mux.svg', desc: 'Native Apple Silicon Agent Cockpit & WKWebView host' },
    { id: 'owo-speak', title: 'OwO Speak', icon: '/icons/owo-speak.svg', desc: 'Offline local dictation & floating Fn Metal pill' },
    { id: 'owo-hardware', title: 'OwO Hardware', icon: '/icons/owo-terminal.svg', desc: 'OwO Terminal & OwO Pad configurator and USB CDC bridge' },
    { id: 'owo-macros', title: 'OwO Macros', icon: '/icons/owo-macros.svg', desc: 'Headless global-hotkey, keypad profile & macro daemon' },
    { id: 'owo-maker', title: 'OwO Maker', icon: '/icons/owo-maker.svg', desc: 'Local-only build123d, KiCad 10, Blender & offline DFM toolchain' },
    { id: 'owo-print', title: 'OwO Print', icon: '/icons/owo-print.svg', desc: 'Local LAN 3D printing, slicing & Micro-Approval safety gates' },
    { id: 'owo-room', title: 'OwO Room', icon: '/icons/owo-room.svg', desc: 'Direct P2P voice, video & co-working rooms with Micro-Approval knocking' },
    { id: 'owo-harness', title: 'OwO Harness', icon: '/icons/owo-harness.svg', desc: 'Zone A agent workflow rules, skills & OwO Monitor' },
    { id: 'owo-mcp', title: 'OwO MCP', icon: '/icons/owo-control.svg', desc: 'Standalone zero-network MCP stdio router' },
  ];

  const state = {
    surface: document.documentElement.dataset.owoSurface || 'overview',
    shellNav: null,
    lastShellNavJson: null,
    consoleOpen: false,
    themes: [],
    activePreset: document.documentElement.dataset.owoTheme || 'owo_brass',
    colorOverrides: {},
    ambientPreset: 'harmonic_ribbons',
    colorSlotsOpen: false,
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

  let colorOverridesSeq = 0;

  function applyColorOverrides() {
    if (typeof document === 'undefined' || typeof document.getElementById !== 'function') {
      return;
    }
    const link = document.getElementById('owo-color-overrides-css');
    if (link && typeof link.setAttribute === 'function') {
      link.setAttribute('href', `/theme-overrides.css?v=${++colorOverridesSeq}`);
    }
  }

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
      } catch (err) {
        console.debug('[owo-ui] theme broadcast failed:', err);
      }
    }
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.setItem(THEME_STORAGE_KEY, preset);
      }
    } catch (err) {
      console.debug('[owo-ui] theme localStorage write failed:', err);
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
        } catch (err) {
          console.debug('[owo-ui] sessionStorage token write failed:', err);
        }
        try {
          window.history.replaceState(null, '', window.location.pathname + (parts[2] ? `#${parts[2]}` : ''));
        } catch (err) {
          console.debug('[owo-ui] history replaceState after token handoff failed:', err);
        }
      }
    }
    if (!token) {
      try {
        const stored = window.sessionStorage.getItem(STORAGE_KEY);
        if (stored && /^[0-9a-f]{32,128}$/i.test(stored)) {
          token = stored;
        }
      } catch (err) {
        console.debug('[owo-ui] sessionStorage token read failed:', err);
      }
    }
    if (token) {
      try {
        window.OwOUI.setToken(token);
      } catch (err) {
        console.debug('[owo-ui] setToken failed:', err);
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
      case 'running':
      case 'allow':
      case 'approved':
      case 'healthy':
      case 'happy':
      case 'ready':
      case 'match':
        return 'owo-pill owo-pill--happy';
      case 'read-only':
      case 'thinking':
      case 'degraded':
        return 'owo-pill owo-pill--thinking';
      case 'prompt-user':
      case 'pending':
      case 'working':
      case 'busy':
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
      case 'stopped':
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

  function makeButton(label, className, onClick) {
    const btn = el('button', className, label);
    btn.type = 'button';
    if (onClick) {
      btn.addEventListener('click', onClick);
    }
    return btn;
  }

  function coreViewsList() {
    if (state.shellNav && Array.isArray(state.shellNav.core_views) && state.shellNav.core_views.length > 0) {
      return state.shellNav.core_views;
    }
    return CORE_SURFACES;
  }

  function productsList() {
    if (state.shellNav && Array.isArray(state.shellNav.products) && state.shellNav.products.length > 0) {
      return state.shellNav.products;
    }
    return FALLBACK_PRODUCTS;
  }

  function badgeSlugFromIcon(iconPath) {
    if (typeof iconPath === 'string') {
      const m = /\/icons\/(owo-[a-z0-9-]+)\.svg$/i.exec(iconPath.trim());
      if (m) {
        return m[1].toLowerCase();
      }
    }
    return 'owo-line';
  }

  function badgeStateForSurface(surfaceId) {
    if (surfaceId === 'overview') {
      const products = productsList();
      const running = products.some((p) => p.status_badge === 'running' || p.status_badge === 'busy');
      return running ? 'happy' : 'idle';
    }
    if (surfaceId === 'approve') {
      const pending = state.shellNav && typeof state.shellNav.pending_approvals === 'number'
        ? state.shellNav.pending_approvals
        : state.approvals.filter((a) => a.status === 'pending').length;
      return pending > 0 ? 'working' : 'idle';
    }
    const prod = productsList().find((p) => p.surface === surfaceId || p.service_id === surfaceId);
    const summary = prod && typeof prod.summary_state === 'string' ? prod.summary_state.toLowerCase() : '';
    if (['idle', 'thinking', 'working', 'happy', 'alert', 'sleeping'].includes(summary)) {
      return summary;
    }
    const raw = prod && prod.status_badge ? String(prod.status_badge).toLowerCase() : 'idle';
    if (raw === 'running' || raw === 'healthy' || raw === 'live' || raw === 'ready' || raw === 'happy') {
      return 'happy';
    }
    if (raw === 'busy' || raw === 'working' || raw === 'pending' || raw === 'degraded') {
      return 'working';
    }
    if (raw === 'thinking') {
      return 'thinking';
    }
    if (raw === 'error' || raw === 'alert' || raw === 'offline') {
      return 'alert';
    }
    if (raw === 'sleeping' || raw === 'stopped') {
      return 'sleeping';
    }
    return 'idle';
  }

  function syncActiveSurfaceChrome() {
    const meta = findSurfaceMeta(state.surface);
    document.title = `OwO Control — ${meta.label}`;
    const actions =
      (typeof document.getElementById === 'function' && document.getElementById('owo-topbar-actions')) ||
      (typeof document.querySelector === 'function' ? document.querySelector('.owo-topbar-actions') : null);
    if (!actions || !window.OwOUI || typeof window.OwOUI.mountProductBadge !== 'function') {
      return;
    }
    if (typeof actions.querySelectorAll === 'function') {
      for (const existing of actions.querySelectorAll('.owo-product-badge')) {
        existing.remove();
      }
    }
    const slug = badgeSlugFromIcon(meta.icon);
    try {
      window.OwOUI.mountProductBadge({
        slug,
        name: meta.label,
        state: badgeStateForSurface(state.surface),
        iconBase: '/icons',
        container: actions,
      });
    } catch (_err) {
      // Fallback to canonical OwO Control badge if a manifest provides an unknown slug or bare "OwO" name.
      window.OwOUI.mountProductBadge({
        slug: 'owo-line',
        name: 'OwO Control',
        state: 'idle',
        iconBase: '/icons',
        container: actions,
      });
    }
  }

  function navigateToSurface(surfaceId) {
    state.surface = surfaceId;
    document.documentElement.dataset.owoSurface = surfaceId;
    try {
      window.history.replaceState(null, '', '/' + surfaceId + (window.location.hash || ''));
    } catch (err) {
      console.debug('[owo-ui] history replaceState during navigation failed:', err);
    }
    renderNav();
    renderMain();
  }

  function rerenderConsole() {
    if (state.consoleOpen) {
      renderConsoleDrawer();
    } else if (state.surface === 'console' || state.surface === 'config') {
      renderMain();
    }
  }

  function renderConsoleDrawer() {
    const drawer = document.getElementById('owo-console-drawer');
    const toggleBtn = document.getElementById('owo-console-toggle-btn');
    if (toggleBtn) {
      toggleBtn.classList.toggle('owo-btn-primary', state.consoleOpen);
      toggleBtn.setAttribute('aria-expanded', state.consoleOpen ? 'true' : 'false');
    }
    if (!drawer) {
      return;
    }
    clear(drawer);
    if (!state.consoleOpen) {
      drawer.hidden = true;
      return;
    }
    drawer.hidden = false;
    drawer.appendChild(surfacesPanel.renderControlConsoleCard());
  }

  function subnavStatusPill() {
    const nav = state.shellNav || {};
    const pendingCount = typeof nav.pending_approvals === 'number'
      ? nav.pending_approvals
      : state.approvals.filter((a) => a.status === 'pending').length;
    switch (state.surface) {
      case 'overview':
        return {
          text: nav.owod_connected ? 'owod live' : 'standalone',
          kind: nav.owod_connected ? 'running' : 'idle',
        };
      case 'config': {
        const customCount = Object.keys(state.colorOverrides || {}).length;
        return {
          text: customCount > 0 ? `themes.json · ${customCount} Custom` : 'themes.json · 100% Custom',
          kind: 'working',
        };
      }
      case 'approve':
        return {
          text: `${pendingCount} Pending`,
          kind: pendingCount > 0 ? 'pending' : 'ready',
        };
      case 'install': {
        const comps = (state.setupStatus && Array.isArray(state.setupStatus.components))
          ? state.setupStatus.components
          : [];
        const installed = comps.filter((c) => c.installed).length;
        const total = comps.length || COMPONENTS.length;
        return {
          text: `${installed} / ${total} Installed`,
          kind: installed > 0 ? 'running' : 'idle',
        };
      }
      case 'setup':
        return {
          text: state.setupStatus && state.setupStatus.ready ? 'Verified' : 'Setup Check',
          kind: state.setupStatus && state.setupStatus.ready ? 'healthy' : 'pending',
        };
      case 'console':
        return {
          text: state.consoleOwodConnected ? 'STREAMING' : 'LOCAL',
          kind: state.consoleOwodConnected ? 'running' : 'idle',
        };
      default:
        return { text: state.surface, kind: 'idle' };
    }
  }

  function renderNav() {
    const nav = document.getElementById('owo-nav');
    if (!nav) {
      return;
    }
    clear(nav);
    const pendingCount = state.shellNav && typeof state.shellNav.pending_approvals === 'number'
      ? state.shellNav.pending_approvals
      : state.approvals.filter((a) => a.status === 'pending').length;

    nav.appendChild(el('div', 'owo-nav-heading', 'Control'));
    for (const item of coreViewsList()) {
      const btn = el('button', 'owo-nav-item');
      btn.type = 'button';
      btn.dataset.owoNavSurface = item.id;
      btn.dataset.owoNavKind = 'core';
      if (state.surface === item.id) {
        btn.classList.add('is-active');
        btn.setAttribute('aria-current', 'page');
      }
      const lead = el('span', 'owo-nav-item-label');
      lead.appendChild(makeIcon(item.icon || '/icons/owo-line.svg', 'owo-nav-icon', 18));
      const shortLabel = item.id === 'install' ? 'Install' : item.id === 'setup' ? 'Setup' : item.label;
      lead.appendChild(el('span', '', shortLabel));
      btn.appendChild(lead);
      if (item.id === 'approve' && pendingCount > 0) {
        btn.appendChild(el('span', 'owo-pill owo-pill--working', String(pendingCount)));
      }
      btn.addEventListener('click', () => navigateToSurface(item.id));
      nav.appendChild(btn);
    }

    const statusMeta = subnavStatusPill();
    const statusBadge = el('span', `owo-subnav-status ${pillClass(statusMeta.kind)}`, statusMeta.text);
    nav.appendChild(statusBadge);

    const prodHeading = el('div', 'owo-nav-heading owo-nav-section-sep', 'Products');
    nav.appendChild(prodHeading);
    for (const prod of productsList()) {
      const btn = el('button', 'owo-nav-item');
      btn.type = 'button';
      btn.dataset.owoNavSurface = prod.surface;
      btn.dataset.owoNavKind = 'product';
      if (state.surface === prod.surface) {
        btn.classList.add('is-active');
        btn.setAttribute('aria-current', 'page');
      }
      const lead = el('span', 'owo-nav-item-label');
      lead.appendChild(makeIcon(prod.icon || '/icons/owo-line.svg', 'owo-nav-icon', 18));
      lead.appendChild(el('span', '', prod.label));
      btn.appendChild(lead);
      const badge = prod.status_badge || 'stopped';
      btn.appendChild(el('span', pillClass(badge), badge));
      btn.addEventListener('click', () => navigateToSurface(prod.surface));
      nav.appendChild(btn);
    }
  }

  let shellNavTimer = null;
  async function refreshShellNav() {
    try {
      const navRes = await window.OwOUI.call('/api/shell/nav');
      if (navRes && Array.isArray(navRes.products)) {
        const serialized = JSON.stringify(navRes);
        if (serialized === state.lastShellNavJson) {
          return;
        }
        const navEl = document.getElementById('owo-nav');
        const active = document.activeElement;
        const activeNavSurface =
          navEl && active && typeof navEl.contains === 'function' && navEl.contains(active) && active.dataset && active.dataset.owoNavSurface
            ? active.dataset.owoNavSurface
            : null;
        state.shellNav = navRes;
        state.lastShellNavJson = serialized;
        renderNav();
        syncActiveSurfaceChrome();
        if (activeNavSurface && navEl && typeof navEl.querySelector === 'function') {
          const escaped = typeof CSS !== 'undefined' && typeof CSS.escape === 'function'
            ? CSS.escape(activeNavSurface)
            : activeNavSurface;
          const restored = navEl.querySelector(`[data-owo-nav-surface="${escaped}"]`);
          if (restored && typeof restored.focus === 'function') {
            restored.focus();
          }
        }
        if (state.surface === 'overview') {
          renderMain();
        }
      }
    } catch (err) {
      console.debug('[owo-ui] shell nav poll failed:', err);
    }
  }

  function startShellNavPolling() {
    if (shellNavTimer !== null || typeof window.setInterval !== 'function') {
      return;
    }
    shellNavTimer = window.setInterval(() => {
      if (!document.hidden) {
        refreshShellNav();
      }
    }, 3000);
  }

  async function refreshAll() {
    const [shellNavRes, themeRes, statusRes, configRes, muxAppsRes, muxWorkspacesRes, doctorRes, approveRes, setupRes] = await Promise.all([
      window.OwOUI.call('/api/shell/nav').catch(() => null),
      window.OwOUI.call('/api/theme'),
      window.OwOUI.call('/api/status'),
      window.OwOUI.call('/api/config'),
      window.OwOUI.call('/api/mux/apps'),
      window.OwOUI.call('/api/mux/workspaces').catch((err) => ({ __error: err && err.message ? err.message : 'Failed to load workspace presets' })),
      window.OwOUI.call('/api/mcp/doctor'),
      window.OwOUI.call('/api/approve/list'),
      window.OwOUI.call('/api/setup/status'),
    ]);

    if (shellNavRes && Array.isArray(shellNavRes.products)) {
      state.shellNav = shellNavRes;
      state.lastShellNavJson = JSON.stringify(shellNavRes);
    }

    if (themeRes && Array.isArray(themeRes.presets)) {
      state.themes = themeRes.presets;
    }
    if (themeRes && typeof themeRes.active_preset === 'string') {
      state.activePreset = window.OwOUI.applyTheme(themeRes.active_preset);
    }
    state.colorOverrides = themeRes && themeRes.color_overrides && typeof themeRes.color_overrides === 'object'
      ? themeRes.color_overrides
      : {};
    state.ambientPreset = themeRes && typeof themeRes.ambient_preset === 'string'
      ? themeRes.ambient_preset
      : 'harmonic_ribbons';
    applyColorOverrides(state.colorOverrides);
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
    muxPanel.resetOnRefresh();
    printPanel.resetOnRefresh();
    speakPanel.resetOnRefresh();

    const transportEl = document.getElementById('owo-transport-pill');
    if (transportEl) {
      const mode = window.OwOUI.transport();
      transportEl.className = mode === 'owo-ui' ? 'owo-pill owo-pill--happy' : 'owo-pill owo-pill--thinking';
      transportEl.textContent = mode === 'owo-ui' ? 'AF_UNIX 0600' : '127.0.0.1 Token';
    }

    renderNav();
    renderMain();
    renderConsoleDrawer();
  }

  async function stagePolicyEnable(service, mode) {
    try {
      await window.OwOUI.call('/api/approve/stage', {
        kind: 'update_mcp_policy',
        service,
        mode,
      });
      window.OwOUI.toast(`Staged policy update: ${service} -> ${mode}`, 'ok');
      navigateToSurface('approve');
      await refreshAll();
    } catch (err) {
      window.OwOUI.toast(err.message, 'error');
    }
  }

  async function controlComponent(serviceId, action) {
    const endpoint = action === 'restart' ? '/api/component/restart' : '/api/component/start';
    try {
      await window.OwOUI.call(endpoint, { service_id: serviceId });
      window.OwOUI.toast(`${action === 'restart' ? 'Restarted' : 'Started'} ${serviceId}`, 'ok');
      await refreshAll();
    } catch (err) {
      window.OwOUI.toast(err.message || `Failed to ${action} ${serviceId}`, 'error');
    }
  }

  function renderBundleSurface(container, prod) {
    const toolbar = el('div', 'owo-row owo-bundle-toolbar');
    const badge = prod.status_badge || 'stopped';
    toolbar.appendChild(el('span', pillClass(badge), badge.toUpperCase()));
    if (prod.health_summary) {
      toolbar.appendChild(el('span', 'owo-muted', prod.health_summary));
    }
    const isRunning = badge === 'running' || badge === 'busy' || badge === 'degraded';
    toolbar.appendChild(
      makeButton(isRunning ? 'Restart' : 'Start', 'owo-btn owo-btn-sm', () =>
        controlComponent(prod.service_id, isRunning ? 'restart' : 'start')
      )
    );
    container.appendChild(toolbar);

    const token = window.OwOUI && typeof window.OwOUI.getToken === 'function' ? window.OwOUI.getToken() : null;
    const hashSuffix = token ? `#t=${encodeURIComponent(token)}` : '';
    const frame = el('iframe', 'owo-bundle-frame');
    frame.src = `/${encodeURIComponent(prod.surface)}?embedded=1${hashSuffix}`;
    frame.title = prod.label || prod.surface;
    frame.setAttribute('loading', 'eager');
    container.appendChild(frame);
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
        ? 'OwO Hardware bundle failed SemVer or SHA-256 integrity verification. Showing read-only local status card.'
        : 'OwO Hardware bundle is not installed. Showing read-only local status card. Install OwO Hardware or set OWO_HARDWARE_BUNDLE_DIR to enable Terminal and Pad controls.';
      const fbCard = makeCard('OwO Hardware Bundle (Fallback)', fbBadge, fbKind);
      fbCard.body.appendChild(el('p', 'owo-muted', fbMsg));
      container.appendChild(fbCard.card);
    }

    const { card, body } = makeCard(`Local 0600 AF_UNIX Status (${productId})`, productId, 'read-only');
    const actionRow = el('div', 'owo-row');
    actionRow.appendChild(makeButton('Start', 'owo-btn owo-btn-sm', () => controlComponent(productId, 'start')));
    actionRow.appendChild(makeButton('Restart', 'owo-btn owo-btn-sm', () => controlComponent(productId, 'restart')));
    body.appendChild(actionRow);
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
        const stateKind = sock.reachable
          ? 'live'
          : sock.exists && !sock.permissions_ok
            ? 'insecure'
            : sock.exists
              ? 'error'
              : 'stopped';
        const stateLabel = sock.reachable
          ? 'live'
          : sock.exists && !sock.permissions_ok
            ? 'insecure'
            : sock.exists
              ? 'stale socket'
              : 'stopped';
        row.appendChild(el('span', pillClass(stateKind), stateLabel));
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

  const panelCtx = {
    COMPONENTS,
    CANONICAL_COLOR_SLOTS,
    CANONICAL_AMBIENT_PRESETS,
    state,
    broadcastTheme,
    applyColorOverrides,
    el,
    clear,
    pillClass,
    makeCard,
    makeIcon,
    makeButton,
    productsList,
    navigateToSurface,
    rerenderConsole,
    renderConsoleDrawer,
    refreshAll,
    stagePolicyEnable,
    controlComponent,
    copyTranscriptText,
    unwrapServicePayload,
    renderProductSurface,
    renderMain,
  };
  const registeredPanels = (typeof window !== 'undefined' && window.__owoPanels) || {};
  const surfacesPanel = registeredPanels.surfaces(panelCtx);
  const muxPanel = registeredPanels.mux(panelCtx);
  const speakPanel = registeredPanels.speak(panelCtx);
  const printPanel = registeredPanels.print(panelCtx);

  function findSurfaceMeta(surfaceId) {
    const core = coreViewsList().find((s) => s.id === surfaceId);
    if (core) {
      return {
        id: core.id,
        label: core.label,
        icon: core.icon || '/icons/owo-line.svg',
        subtitle: core.subtitle || '',
      };
    }
    const prod = productsList().find((p) => p.surface === surfaceId || p.service_id === surfaceId);
    if (prod) {
      return {
        id: prod.surface,
        label: prod.label,
        icon: prod.icon || '/icons/owo-line.svg',
        subtitle: prod.description || 'Mounted OwO product surface',
      };
    }
    return CORE_SURFACES[0];
  }

  function renderMain() {
    const main = document.getElementById('owo-main');
    if (!main) {
      return;
    }
    clear(main);
    syncActiveSurfaceChrome();
    const meta = findSurfaceMeta(state.surface);
    const header = el('div', 'owo-surface-header');
    const heading = el('div', 'owo-surface-heading');
    heading.appendChild(makeIcon(meta.icon, 'owo-surface-icon', 28));
    heading.appendChild(el('h1', '', meta.label));
    header.appendChild(heading);
    header.appendChild(el('p', '', meta.subtitle));
    main.appendChild(header);

    if (state.surface !== 'speak') {
      speakPanel.stopSpeakPolling();
    }
    if (state.surface !== 'print') {
      printPanel.stopPrintTimers();
    }
    switch (state.surface) {
      case 'overview':
        surfacesPanel.renderOverviewSurface(main);
        break;
      case 'config':
        surfacesPanel.renderConfigSurface(main);
        break;
      case 'mux':
        muxPanel.renderMuxSurface(main);
        break;
      case 'speak':
        speakPanel.renderSpeakSurface(main);
        break;
      case 'install':
        surfacesPanel.renderInstallSurface(main);
        break;
      case 'setup':
        surfacesPanel.renderSetupSurface(main);
        break;
      case 'approve':
        surfacesPanel.renderApproveSurface(main);
        break;
      case 'console':
        surfacesPanel.renderConsoleSurface(main);
        break;
      case 'print':
        printPanel.renderPrintSurface(main);
        break;
      default: {
        const dynProd = productsList().find((p) => p.surface === state.surface || p.service_id === state.surface);
        if (dynProd && dynProd.panel_kind === 'bundle' && !document.documentElement.dataset.owoBundleFallback) {
          renderBundleSurface(main, dynProd);
        } else if (dynProd && dynProd.source === 'manifest') {
          surfacesPanel.renderDynamicManifestProductSurface(main, dynProd);
        } else {
          renderProductSurface(main, state.surface);
        }
        break;
      }
    }
  }

  function wireTopbarActions() {
    const consoleBtn = document.getElementById('owo-console-toggle-btn');
    if (consoleBtn) {
      consoleBtn.addEventListener('click', () => {
        state.consoleOpen = !state.consoleOpen;
        renderConsoleDrawer();
        if (state.surface === 'config' || state.surface === 'overview') {
          renderMain();
        }
      });
    }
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
    if (window.OwOUI && typeof window.OwOUI.syncEmbeddedMode === 'function') {
      window.OwOUI.syncEmbeddedMode();
    }
    window.OwOUI.applyTheme(state.activePreset);
    wireThemeSync();
    wireTopbarActions();
    wireTabCloseAutoExit();
    window.addEventListener('hashchange', () => {
      if (state.surface === 'mux' || state.surface === 'speak') {
        renderMain();
      } else if (state.surface === 'print') {
        printPanel.reloadPrintAndRender().catch((err) => window.OwOUI.toast(err.message, 'error'));
      }
    });
    refreshAll().catch((err) => {
      window.OwOUI.toast(err.message || 'Failed to reach local owo ui server', 'error');
      renderNav();
      renderMain();
    });
    startShellNavPolling();
  });
})();
