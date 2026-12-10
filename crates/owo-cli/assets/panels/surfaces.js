(function registerCoreSurfaces(root) {
  'use strict';
  const panels = (root.__owoPanels = root.__owoPanels || {});
  panels.surfaces = function createCoreSurfaces(ctx) {
    const {
      COMPONENTS,
      state,
      broadcastTheme,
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
      renderProductSurface,
      renderMain,
    } = ctx;

  function renderThemeCard() {
    const { card, body } = makeCard('Shared Theme Preset', state.activePreset, 'read-only');
    body.appendChild(
      el('p', '', 'Applies instantly across OwO Control WebViews, OwO Mux, and OwO Speak via ~/.config/owo/owo.toml.')
    );
    const grid = el('div', 'owo-swatch-grid');
    for (const preset of state.themes) {
      const btn = el('button', 'owo-swatch-btn');
      btn.type = 'button';
      const isActive = preset.id === state.activePreset;
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      if (isActive) {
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
            renderMain();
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
      { key: 'theme.accent_hex', label: 'Accent Hex', value: theme.accent_hex || '#C8A86B', type: 'text' },
      { key: 'theme.font_family_mono', label: 'Monospace Font', value: theme.font_family_mono || 'JetBrains Mono', type: 'text' },
      { key: 'theme.font_size_pt', label: 'Font Size (pt)', value: String(theme.font_size_pt || 13), type: 'number', min: '9', max: '28', step: '0.5' },
      { key: 'active_profile', label: 'Active Profile', value: eff.active_profile || 'default', type: 'text' },
    ];

    const inputs = [];
    for (const f of fields) {
      const wrap = el('label', 'owo-field');
      wrap.appendChild(el('span', 'owo-label', f.label));
      const input = el('input', 'owo-input');
      input.type = f.type || 'text';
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
    if (state.consoleOpen) {
      const note = makeCard('Control Console / Mini-Terminal', 'drawer open', 'live');
      note.body.appendChild(
        el('p', 'owo-muted', 'Control Console is currently open in the docked bottom drawer.')
      );
      const row = el('div', 'owo-row');
      const closeDrawerBtn = el('button', 'owo-btn owo-btn-sm', 'Dock Inline');
      closeDrawerBtn.type = 'button';
      closeDrawerBtn.addEventListener('click', () => {
        state.consoleOpen = false;
        renderConsoleDrawer();
        renderMain();
      });
      row.appendChild(closeDrawerBtn);
      note.body.appendChild(row);
      container.appendChild(note.card);
    } else {
      container.appendChild(renderControlConsoleCard());
    }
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
          navigateToSurface('approve');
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


  function renderOverviewSurface(container) {
    const quickGrid = el('div', 'owo-overview-quick-grid');
    const nav = state.shellNav || {};
    const pendingCount = typeof nav.pending_approvals === 'number'
      ? nav.pending_approvals
      : state.approvals.filter((a) => a.status === 'pending').length;
    const products = productsList();
    const runningCount = products.filter((p) => p.status_badge === 'running' || p.status_badge === 'busy').length;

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
    consoleCard.body.appendChild(
      makeButton(state.consoleOpen ? 'Hide Console' : 'Open Console', 'owo-btn owo-btn-sm', () => {
        state.consoleOpen = !state.consoleOpen;
        renderConsoleDrawer();
        renderMain();
      })
    );
    quickGrid.appendChild(consoleCard.card);

    container.appendChild(quickGrid);

    const gridSection = makeCard('Ecosystem Status', runningCount + ' / ' + products.length + ' live', runningCount > 0 ? 'running' : 'idle');
    const grid = el('div', 'owo-overview-grid');
    for (const prod of products) {
      const badge = prod.status_badge || 'stopped';
      const pCard = makeCard(prod.label, badge, badge);
      const metaRow = el('div', 'owo-product-meta-row');
      metaRow.appendChild(el('span', '', prod.version ? 'v' + prod.version : prod.source || 'bundled'));
      metaRow.appendChild(el('span', '', prod.health_summary || badge));
      pCard.body.appendChild(metaRow);
      pCard.body.appendChild(el('p', '', prod.description || 'Mounted product surface'));
      pCard.body.appendChild(makeButton('Open ' + prod.label, 'owo-btn owo-btn-sm', () => navigateToSurface(prod.surface)));
      grid.appendChild(pCard.card);
    }
    gridSection.body.appendChild(grid);
    container.appendChild(gridSection.card);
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
      renderInstallSurface,
      renderSetupSurface,
      renderApproveSurface,
      renderOverviewSurface,
      renderDynamicManifestProductSurface,
    };
  };
})(window);
