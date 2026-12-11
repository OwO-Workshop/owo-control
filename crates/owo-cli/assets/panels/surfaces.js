(function registerCoreSurfaces(root) {
  'use strict';
  const panels = (root.__owoPanels = root.__owoPanels || {});
  panels.surfaces = function createCoreSurfaces(ctx) {
    const {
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
      renderProductSurface,
      renderMain,
    } = ctx;

  function activeThemeColors() {
    const found = state.themes.find((p) => p.id === state.activePreset);
    return (found && found.colors && typeof found.colors === 'object') ? found.colors : {};
  }

  function renderThemeCard() {
    const overrideKeys = Object.keys(state.colorOverrides || {});
    const card = el('section', 'owo-card');
    const hdr = el('div', 'owo-card-header');
    hdr.appendChild(el('h2', '', 'Canonical 9 Themes · 100% Customizable Color Slots'));
    const hdrActions = el('div', 'owo-row');
    if (overrideKeys.length > 0) {
      hdrActions.appendChild(
        makeButton(`Reset ${overrideKeys.length} Slots`, 'owo-btn owo-btn-sm', async () => {
          try {
            await window.OwOUI.call('/api/config/set', {
              file: 'owo',
              key: 'theme.color_overrides',
              value: null,
            });
            state.colorOverrides = {};
            applyColorOverrides({});
            window.OwOUI.toast('Reset all 24 color slots to theme defaults', 'ok');
            await refreshAll();
          } catch (err) {
            window.OwOUI.toast(err.message, 'error');
          }
        })
      );
    }
    const editSlotsBtn = makeButton(
      state.colorSlotsOpen ? 'Hide Slots' : 'Edit Slots',
      state.colorSlotsOpen ? 'owo-btn owo-btn-sm owo-btn-primary' : 'owo-btn owo-btn-sm',
      () => {
        state.colorSlotsOpen = !state.colorSlotsOpen;
        renderMain();
      }
    );
    editSlotsBtn.dataset.owoAction = 'toggle-color-slots';
    hdrActions.appendChild(editSlotsBtn);
    hdr.appendChild(hdrActions);
    const body = el('div', 'owo-card-body');
    card.appendChild(hdr);
    card.appendChild(body);

    const grid = el('div', 'owo-theme-grid');
    for (const preset of state.themes) {
      const btn = el('button', 'owo-theme-card');
      btn.type = 'button';
      btn.dataset.owoThemePreset = preset.id;
      const isActive = preset.id === state.activePreset;
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      if (isActive) {
        btn.classList.add('is-active');
      }
      const bar = el('div', 'owo-theme-bar');
      bar.dataset.owoTheme = preset.id;
      for (const segKind of ['window', 'panel', 'accent', 'running', 'text']) {
        bar.appendChild(el('span', `owo-theme-bar-seg owo-theme-bar-seg--${segKind}`));
      }
      btn.appendChild(bar);

      const foot = el('div', 'owo-theme-card-foot');
      foot.appendChild(el('span', '', preset.label || preset.id));
      if (isActive) {
        foot.appendChild(el('span', 'owo-theme-active-tag', 'ACTIVE'));
      } else {
        foot.appendChild(el('span', 'owo-mono owo-muted', preset.appearance || 'dark'));
      }
      btn.appendChild(foot);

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

    if (state.colorSlotsOpen) {
      const panel = el('div', 'owo-color-slots-panel');
      panel.dataset.owoPanel = 'color-slots-editor';
      panel.appendChild(
        el(
          'p',
          'owo-muted',
          'Override any of the 24 canonical color tokens (persisted under [theme.color_overrides] in ~/.config/owo/owo.toml).'
        )
      );
      const baseColors = activeThemeColors();
      const slotsGrid = el('div', 'owo-color-slots-grid');
      for (const slot of CANONICAL_COLOR_SLOTS) {
        const hasOverride = Object.prototype.hasOwnProperty.call(state.colorOverrides || {}, slot);
        const currentHex = (hasOverride ? state.colorOverrides[slot] : baseColors[slot]) || '#101113';
        const row = el('div', hasOverride ? 'owo-color-slot-row is-overridden' : 'owo-color-slot-row');
        row.dataset.owoColorSlot = slot;
        row.appendChild(el('span', 'owo-color-slot-label', slot));

        const controls = el('div', 'owo-color-slot-controls');
        const picker = el('input', 'owo-color-swatch-input');
        picker.type = 'color';
        picker.value = /^#[0-9a-f]{6}$/i.test(currentHex) ? currentHex : '#101113';
        picker.setAttribute('aria-label', `${slot} color`);

        const hexInput = el('input', 'owo-input owo-mono owo-color-hex-input');
        hexInput.type = 'text';
        hexInput.value = currentHex.toUpperCase();
        hexInput.maxLength = 7;

        const saveSlot = async (rawHex) => {
          const val = rawHex.trim().toUpperCase();
          if (!/^#[0-9A-F]{6}$/.test(val)) {
            window.OwOUI.toast(`Invalid hex for ${slot}: expected #RRGGBB`, 'error');
            return;
          }
          try {
            await window.OwOUI.call('/api/config/set', {
              file: 'owo',
              key: `theme.color_overrides.${slot}`,
              value: val,
            });
            state.colorOverrides = Object.assign({}, state.colorOverrides, { [slot]: val });
            applyColorOverrides(state.colorOverrides);
            window.OwOUI.toast(`Updated ${slot} -> ${val}`, 'ok');
            renderMain();
          } catch (err) {
            window.OwOUI.toast(err.message, 'error');
          }
        };

        picker.addEventListener('change', () => {
          hexInput.value = picker.value.toUpperCase();
          saveSlot(picker.value);
        });
        hexInput.addEventListener('change', () => {
          if (/^#[0-9a-f]{6}$/i.test(hexInput.value.trim())) {
            picker.value = hexInput.value.trim();
            saveSlot(hexInput.value);
          }
        });

        controls.appendChild(picker);
        controls.appendChild(hexInput);
        if (hasOverride) {
          controls.appendChild(
            makeButton('×', 'owo-btn owo-btn-sm owo-btn-ghost', async () => {
              try {
                await window.OwOUI.call('/api/config/set', {
                  file: 'owo',
                  key: `theme.color_overrides.${slot}`,
                  value: null,
                });
                const next = Object.assign({}, state.colorOverrides);
                delete next[slot];
                state.colorOverrides = next;
                applyColorOverrides(state.colorOverrides);
                window.OwOUI.toast(`Reset ${slot} to theme default`, 'ok');
                renderMain();
              } catch (err) {
                window.OwOUI.toast(err.message, 'error');
              }
            })
          );
        }
        row.appendChild(controls);
        slotsGrid.appendChild(row);
      }
      panel.appendChild(slotsGrid);
      body.appendChild(panel);
    }
    return card;
  }

  function renderConfigSurface(container) {
    container.appendChild(renderThemeCard());

    const eff = state.config && state.config.effective ? state.config.effective : {};
    const theme = eff.theme || {};
    const defaults = eff.defaults || (eff.owo && eff.owo.defaults) || {};
    const { card, body } = makeCard('Default Agent & Shared UI Settings', eff.active_profile || 'default', 'read-only');

    const form = el('form', 'owo-stack');
    const grid = el('div', 'owo-form-grid');

    const fields = [
      {
        key: 'defaults.default_coding_agent',
        label: 'Default Coding Agent / Cmd',
        value: defaults.default_coding_agent || '',
        placeholder: 'claude --model opus',
        type: 'text',
        optional: true,
      },
      {
        key: 'defaults.default_model',
        label: 'Default Model',
        value: defaults.default_model || '',
        placeholder: 'claude-opus-4-6',
        type: 'text',
        optional: true,
      },
      { key: 'theme.font_family_mono', label: 'Monospace Font', value: theme.font_family_mono || 'JetBrains Mono', type: 'text' },
      { key: 'theme.font_size_pt', label: 'Font Size (pt)', value: String(theme.font_size_pt || 13), type: 'number', min: '9', max: '28', step: '0.5' },
      { key: 'active_profile', label: 'Active Profile', value: eff.active_profile || 'default', type: 'text' },
    ];

    const inputs = [];
    for (const f of fields) {
      const wrap = el('label', 'owo-field');
      wrap.appendChild(el('span', 'owo-label', f.label));
      const input = el('input', 'owo-input owo-mono');
      input.type = f.type || 'text';
      if (f.placeholder) {
        input.placeholder = f.placeholder;
      }
      if (f.min !== undefined) {
        input.min = f.min;
      }
      if (f.max !== undefined) {
        input.max = f.max;
      }
      if (f.step !== undefined) {
        input.step = f.step;
      }
      input.value = f.value;
      input.dataset.key = f.key;
      if (f.optional) {
        input.dataset.optional = 'true';
      }
      wrap.appendChild(input);
      grid.appendChild(wrap);
      inputs.push(input);
    }

    const ambWrap = el('label', 'owo-field');
    ambWrap.appendChild(el('span', 'owo-label', 'Ambient Top Bar Preset'));
    const ambSel = el('select', 'owo-select');
    ambSel.dataset.key = 'theme.ambient_preset';
    const currentAmbient = theme.ambient_preset || state.ambientPreset || 'harmonic_ribbons';
    for (const ap of CANONICAL_AMBIENT_PRESETS) {
      const opt = document.createElement('option');
      opt.value = ap.id;
      opt.textContent = ap.label;
      if (ap.id === currentAmbient) {
        opt.selected = true;
      }
      ambSel.appendChild(opt);
    }
    ambWrap.appendChild(ambSel);
    grid.appendChild(ambWrap);
    inputs.push(ambSel);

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
          const val = inp.value.trim();
          if (inp.dataset.optional === 'true' && val === '') {
            await window.OwOUI.call('/api/config/set', {
              file: 'owo',
              key: inp.dataset.key,
              value: null,
            });
          } else {
            await window.OwOUI.call('/api/config/set', {
              file: 'owo',
              key: inp.dataset.key,
              value: val,
            });
          }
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
  }

  async function refreshConsoleStream() {
    try {
      const res = await window.OwOUI.call('/api/console/stream');
      state.consoleOwodConnected = Boolean(res && res.owod_connected);
      state.consoleEntries = Array.isArray(res && res.entries) ? res.entries : [];
      state.consoleAbilities = Array.isArray(res && res.abilities) ? res.abilities : [];
      state.consoleLoaded = true;
      rerenderConsole();
    } catch (err) {
      state.consoleError = err && err.message ? err.message : 'Failed to load console stream';
      state.consoleLoaded = true;
      rerenderConsole();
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
      rerenderConsole();
    });

    const sendBtn = el(
      'button',
      state.consoleMode === 'send' ? 'owo-btn owo-btn-primary' : 'owo-btn',
      'Interactive Send'
    );
    sendBtn.type = 'button';
    sendBtn.addEventListener('click', () => {
      state.consoleMode = 'send';
      rerenderConsole();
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
      const list = el('div', 'owo-console-stream-box');
      if (state.consoleEntries.length === 0) {
        list.appendChild(el('span', 'owo-muted', 'No control-plane events recorded yet.'));
      } else {
        const recent = state.consoleEntries.slice(-50).reverse();
        for (const entry of recent) {
          const row = el('div', 'owo-console-line');
          const label = [
            entry.ts_ms ? `${entry.ts_ms}ms` : '',
            entry.req_id != null ? `#${entry.req_id}` : '',
            entry.method || 'command.invoke',
            entry.command || entry.service_id || '',
          ]
            .filter(Boolean)
            .join(' ');
          row.appendChild(el('span', '', label));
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
    const specHint = el('p', 'owo-muted', '');
    specHint.id = 'owo-console-spec-hint';
    function updateConsoleSpecHint(rawCmd) {
      const matchedSpec = state.consoleAbilities.find((a) => a.command === rawCmd.trim());
      if (matchedSpec) {
        specHint.textContent = `${matchedSpec.description || matchedSpec.command} (risk: ${matchedSpec.risk_tier || 'read_only'})`;
        specHint.hidden = false;
      } else {
        specHint.textContent = '';
        specHint.hidden = true;
      }
    }
    cmdInput.addEventListener('input', () => {
      state.consoleCommand = cmdInput.value;
      updateConsoleSpecHint(cmdInput.value);
    });
    cmdWrap.appendChild(cmdInput);
    form.appendChild(cmdWrap);
    updateConsoleSpecHint(state.consoleCommand);
    form.appendChild(specHint);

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
        rerenderConsole();
        return;
      }
      if (!parsedArgs || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
        state.consoleError = 'Arguments must be a JSON object.';
        rerenderConsole();
        return;
      }
      const spec = state.consoleAbilities.find((a) => a.command === command);
      const schemaErr = validateConsoleArgsAgainstSchema(parsedArgs, spec);
      if (schemaErr) {
        state.consoleError = schemaErr;
        rerenderConsole();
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
        rerenderConsole();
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
          navigateToSurface('approve');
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
          navigateToSurface('approve');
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
          navigateToSurface('approve');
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


  function renderConsoleSurface(container) {
    container.appendChild(renderControlConsoleCard());
  }

  function renderInstallSurface(container) {
    const setupComps = (state.setupStatus && Array.isArray(state.setupStatus.components))
      ? state.setupStatus.components
      : [];
    const byId = {};
    for (const sc of setupComps) {
      byId[sc.id] = sc;
    }
    const installedCount = COMPONENTS.filter((c) => byId[c.id] && byId[c.id].installed).length;
    const { card, body } = makeCard(
      'The OwO Line Binaries',
      `${installedCount} / ${COMPONENTS.length} Installed`,
      installedCount > 0 ? 'running' : 'working'
    );
    body.appendChild(
      el('p', '', 'Installing or updating any OwO component stages a 1-click Concept C Micro-Approval Card (Zone B1 -> B2 -> B3, zero silent network fetches).')
    );
    const list = el('div', 'owo-install-grid');
    for (const comp of COMPONENTS) {
      const live = byId[comp.id];
      const row = el('div', 'owo-status-row');
      const lead = el('div', 'owo-component-lead');
      lead.appendChild(makeIcon(comp.icon, 'owo-component-icon', 22));
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', comp.title));
      info.appendChild(
        el(
          'span',
          'owo-muted owo-mono',
          live && live.installed
            ? (live.version ? `v${live.version}` : 'installed')
            : comp.id
        )
      );
      lead.appendChild(info);
      row.appendChild(lead);

      const right = el('div', 'owo-row');
      if (live && live.installed) {
        right.appendChild(el('span', pillClass('healthy'), live.version ? `v${live.version}` : 'installed'));
      }
      const btn = el('button', 'owo-btn owo-btn-sm owo-btn-primary', live && live.installed ? 'Update' : 'Stage Install');
      btn.type = 'button';
      btn.addEventListener('click', async () => {
        try {
          await window.OwOUI.call('/api/approve/stage', {
            kind: live && live.installed ? 'apply_update' : 'install_component',
            component: comp.id,
          });
          window.OwOUI.toast(`Staged ${live && live.installed ? 'update' : 'install'} card for ${comp.id}`, 'ok');
          navigateToSurface('approve');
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
          navigateToSurface('approve');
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
          navigateToSurface('approve');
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
          navigateToSurface('approve');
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

    const gateCard = makeCard(
      'Awaiting Human Approval',
      pending.length > 0 ? 'WRITE GATE' : 'CLEAR',
      pending.length > 0 ? 'working' : 'healthy'
    );
    if (pending.length === 0) {
      gateCard.body.appendChild(
        el('div', 'owo-empty', 'No pending trust-boundary approvals. Privileged MCP actions (install_component, update_mcp_policy, set_mux_app, remove_mux_app) will appear here as Concept C Micro-Approval Cards.')
      );
    } else {
      // Mount one interactive Micro-Approval Card at a time so Escape never bulk-denies queued cards.
      const host = el('div', 'owo-stack');
      gateCard.body.appendChild(host);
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
    container.appendChild(gateCard.card);

    // Centralized MCP Policy Rules (All Products) matching Figma Page 07.3
    container.appendChild(renderPolicyCard());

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


  function renderOverviewSurface(container) {
    const nav = state.shellNav || {};
    const pendingCount = typeof nav.pending_approvals === 'number'
      ? nav.pending_approvals
      : state.approvals.filter((a) => a.status === 'pending').length;
    const products = productsList();
    const runningCount = products.filter((p) => p.status_badge === 'running' || p.status_badge === 'busy').length;
    const activeThemeObj = state.themes.find((p) => p.id === state.activePreset);
    const activeThemeLabel = activeThemeObj ? activeThemeObj.label : state.activePreset;

    const metricStrip = el('div', 'owo-metric-strip');
    const m1 = el('div', 'owo-metric-tile');
    m1.appendChild(el('span', 'owo-metric-label', 'Active Services'));
    m1.appendChild(el('span', 'owo-metric-value', `${runningCount} / ${products.length} online`));
    metricStrip.appendChild(m1);

    const m2 = el('div', 'owo-metric-tile');
    m2.appendChild(el('span', 'owo-metric-label', 'Active Theme'));
    m2.appendChild(el('span', 'owo-metric-value', activeThemeLabel));
    metricStrip.appendChild(m2);

    const m3 = el('div', 'owo-metric-tile');
    m3.appendChild(el('span', 'owo-metric-label', 'Pending Approvals'));
    m3.appendChild(el('span', 'owo-metric-value', pendingCount > 0 ? `${pendingCount} waiting` : '0 pending'));
    metricStrip.appendChild(m3);
    container.appendChild(metricStrip);

    const servicesCard = makeCard(
      'Connected OwO Services',
      `${runningCount} / ${products.length} live`,
      runningCount > 0 ? 'running' : 'idle'
    );
    const svcList = el('div', 'owo-status-list');
    for (const prod of products) {
      const badge = prod.status_badge || 'stopped';
      const row = el('div', 'owo-status-row');
      const lead = el('div', 'owo-component-lead');
      lead.appendChild(makeIcon(prod.icon || '/icons/owo-line.svg', 'owo-component-icon', 20));
      const info = el('div', 'owo-stack');
      info.appendChild(el('strong', '', prod.label));
      info.appendChild(
        el(
          'span',
          'owo-muted',
          `${prod.version ? `v${prod.version} · ` : ''}${prod.health_summary || prod.description || badge}`
        )
      );
      lead.appendChild(info);
      row.appendChild(lead);

      const right = el('div', 'owo-row');
      right.appendChild(el('span', pillClass(badge), badge.toUpperCase()));
      const isRunning = badge === 'running' || badge === 'busy' || badge === 'degraded';
      right.appendChild(
        makeButton(isRunning ? 'Restart' : 'Start', 'owo-btn owo-btn-sm', () =>
          controlComponent(prod.service_id, isRunning ? 'restart' : 'start')
        )
      );
      right.appendChild(makeButton('Open', 'owo-btn owo-btn-sm', () => navigateToSurface(prod.surface)));
      row.appendChild(right);
      svcList.appendChild(row);
    }
    servicesCard.body.appendChild(svcList);
    container.appendChild(servicesCard.card);

    const quickGrid = el('div', 'owo-overview-quick-grid');
    const themeCard = makeCard('Profile & Theme', state.activePreset, 'read-only');
    themeCard.body.appendChild(
      el('p', '', 'Profile: ' + (nav.active_profile || 'default') + ' · Mode: ' + (nav.owod_connected ? 'owod hub' : 'standalone'))
    );
    themeCard.body.appendChild(makeButton('Open Config', 'owo-btn owo-btn-sm', () => navigateToSurface('config')));
    quickGrid.appendChild(themeCard.card);

    const approveCard = makeCard('Micro-Approvals', pendingCount > 0 ? pendingCount + ' pending' : 'clear', pendingCount > 0 ? 'pending' : 'ready');
    approveCard.body.appendChild(el('p', '', 'Pillar 5 Concept C trust-boundary approvals.'));
    approveCard.body.appendChild(makeButton('Review Approvals', 'owo-btn owo-btn-sm', () => navigateToSurface('approve')));
    quickGrid.appendChild(approveCard.card);

    const installCard = makeCard('Install & Updates', products.length + ' products', 'read-only');
    installCard.body.appendChild(el('p', '', runningCount + ' active · modular 3-Zone installer & drop-in manifests.'));
    installCard.body.appendChild(makeButton('Manage Components', 'owo-btn owo-btn-sm', () => navigateToSurface('install')));
    quickGrid.appendChild(installCard.card);

    const consoleCard = makeCard('Control Console', nav.owod_connected ? 'owod live' : 'standalone', nav.owod_connected ? 'running' : 'idle');
    consoleCard.body.appendChild(el('p', '', 'Redacted 256-entry control stream & interactive command send.'));
    consoleCard.body.appendChild(makeButton('Open Console', 'owo-btn owo-btn-sm', () => navigateToSurface('console')));
    quickGrid.appendChild(consoleCard.card);
    container.appendChild(quickGrid);
  }

  function renderDynamicManifestProductSurface(container, prod) {
    const badge = prod.status_badge || 'stopped';
    const statusCard = makeCard(prod.label + ' Live State', badge, badge);
    const kv = el('div', 'owo-kv');
    kv.appendChild(el('span', 'owo-kv-key', 'Service ID'));
    kv.appendChild(el('span', 'owo-kv-val owo-mono', prod.service_id));
    kv.appendChild(el('span', 'owo-kv-key', 'Source'));
    kv.appendChild(el('span', 'owo-kv-val', prod.source || 'manifest'));
    kv.appendChild(el('span', 'owo-kv-key', 'Panel Kind'));
    kv.appendChild(el('span', 'owo-kv-val owo-mono', prod.panel_kind || 'schema_rpc'));
    if (prod.version) {
      kv.appendChild(el('span', 'owo-kv-key', 'Version'));
      kv.appendChild(el('span', 'owo-kv-val owo-mono', prod.version));
    }
    if (prod.config_file) {
      kv.appendChild(el('span', 'owo-kv-key', 'Config File'));
      kv.appendChild(el('span', 'owo-kv-val owo-mono', prod.config_file));
    }
    if (prod.bundle_dir) {
      kv.appendChild(el('span', 'owo-kv-key', 'Bundle Dir'));
      kv.appendChild(el('span', 'owo-kv-val owo-mono', prod.bundle_dir));
    }
    kv.appendChild(el('span', 'owo-kv-key', 'Health'));
    kv.appendChild(el('span', 'owo-kv-val', prod.health_summary || badge));
    statusCard.body.appendChild(kv);

    const lifecycleRow = el('div', 'owo-row');
    lifecycleRow.appendChild(makeButton('Start', 'owo-btn owo-btn-sm', () => controlComponent(prod.service_id, 'start')));
    lifecycleRow.appendChild(makeButton('Restart', 'owo-btn owo-btn-sm', () => controlComponent(prod.service_id, 'restart')));
    statusCard.body.appendChild(lifecycleRow);

    if (Array.isArray(prod.state_entries) && prod.state_entries.length > 0) {
      const list = el('div', 'owo-status-list');
      for (const entry of prod.state_entries) {
        const row = el('div', 'owo-status-row');
        row.appendChild(el('span', 'owo-mono', entry.key));
        row.appendChild(el('span', 'owo-muted', JSON.stringify(entry.payload || {})));
        list.appendChild(row);
      }
      statusCard.body.appendChild(list);
    }
    container.appendChild(statusCard.card);

    if (Array.isArray(prod.tools) && prod.tools.length > 0) {
      const toolsCard = makeCard('Service RPC Tools', prod.tools.length + ' tools', 'read-only');
      const list = el('div', 'owo-status-list');
      for (const t of prod.tools) {
        const row = el('div', 'owo-status-row');
        row.appendChild(el('span', 'owo-mono', t.name));
        row.appendChild(el('span', 'owo-muted', t.description || ''));
        list.appendChild(row);
      }
      toolsCard.body.appendChild(list);
      container.appendChild(toolsCard.card);
    }

    renderProductSurface(container, prod.service_id);
  }

    return {
      renderConfigSurface,
      renderControlConsoleCard,
      renderConsoleSurface,
      renderInstallSurface,
      renderSetupSurface,
      renderApproveSurface,
      renderOverviewSurface,
      renderDynamicManifestProductSurface,
    };
  };
})(window);
