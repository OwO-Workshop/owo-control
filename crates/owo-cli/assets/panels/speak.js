(function registerSpeakPanel(root) {
  'use strict';
  const panels = (root.__owoPanels = root.__owoPanels || {});
  panels.speak = function createSpeakPanel(ctx) {
    const {
      state,
      el,
      clear,
      pillClass,
      makeCard,
      navigateToSurface,
      refreshAll,
      stagePolicyEnable,
      copyTranscriptText,
      unwrapServicePayload,
      renderProductSurface,
      renderMain,
    } = ctx;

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
          navigateToSurface('approve');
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
    navigateToSurface('approve');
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


    return {
      renderSpeakSurface,
      stopSpeakPolling,
      resetOnRefresh() {
        speakLive.approvalRequired = false;
        speakLive.policyDenied = false;
        speakControl.permLoaded = false;
        speakControl.permApprovalRequired = false;
        speakControl.permPolicyDenied = false;
        speakControl.permError = null;
        speakControl.actionApprovalRequired = false;
        speakControl.actionMessage = null;
      },
    };
  };
})(window);
