(function registerMuxPanel(root) {
  'use strict';
  const panels = (root.__owoPanels = root.__owoPanels || {});
  panels.mux = function createMuxPanel(ctx) {
    const {
      state,
      el,
      clear,
      pillClass,
      makeCard,
      makeButton: muxButton,
      refreshAll,
      renderProductSurface,
      renderMain,
    } = ctx;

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
    const buddyActions = el('div', 'owo-row');
    buddyActions.appendChild(muxButton(`Reset per-Session Buddy overrides (${s.session_override_count || 0})`, 'owo-btn', async () => {
      const ok = await window.OwOUI.confirmApproval({
        title: 'Reset per-Session Buddy overrides',
        summary: 'Apply the workspace Buddy to every Session and clear per-Session overrides?',
        approveLabel: 'Reset Overrides',
        denyLabel: 'Cancel',
        modal: true,
      });
      if (ok) {
        muxSet({ 'apply_to_all': true }, 'Buddy for all Sessions');
      }
    }));
    buddy.body.appendChild(buddyActions);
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


    return {
      renderMuxSurface,
      resetOnRefresh() {
        mux.loaded = false;
      },
    };
  };
})(window);
