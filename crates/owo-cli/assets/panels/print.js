(function registerPrintPanel(root) {
  'use strict';
  const panels = (root.__owoPanels = root.__owoPanels || {});
  panels.print = function createPrintPanel(ctx) {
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
          navigateToSurface('approve');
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


    return {
      renderPrintSurface,
      stopPrintTimers,
      reloadPrintAndRender,
      resetOnRefresh() {
        printState.loaded = false;
      },
    };
  };
})(window);
