//! Reactor execution paths for fleet lifecycle RPCs (`component.{start,stop,restart}`,
//! `ui.close`) and live peer `update.apply` orchestration.

use std::collections::HashSet;
use std::fs;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use owo_config::{ColdStartKind, DiscoveredManifest};
use owo_ctl::{
    ComponentActionResult, ComponentState, CtlError, Envelope, ErrorCode, ErrorObject,
    HubDrainingReason, LifecycleCloseWindowsResult, UiCloseResult, UpdateApplyOutcome,
    UpdateApplyResult, UpdateApplyServiceResult, UpdatePrepareResult,
};
use serde_json::{Map, Value};

use crate::lifecycle::{
    DEFAULT_UI_CLOSE_TIMEOUT_MS, DEFAULT_UPDATE_HEALTH_WAIT_MS, DEFAULT_UPDATE_PEER_TIMEOUT_MS,
    LiveUpdatePhase, LiveUpdateTarget, PendingComponentOp, PendingUiClose, PendingUpdateApply,
    UiClosePeerMethod, UiCloseTarget, launch_component, prepare_refusal_reason,
    send_process_signal,
};
use crate::reactor::{OwodReactor, apply_kevents};
use crate::state::ConnId;
use crate::ui::{DEFAULT_LOOPBACK_IDLE_TIMEOUT, LazyLoopbackSession};

/// In-flight `command.invoke` waiting briefly for an on-demand cold-started component to register.
pub(crate) struct PendingColdStartInvoke {
    pub(crate) conn_id: ConnId,
    pub(crate) req_id: u64,
    pub(crate) service_id: String,
    pub(crate) params_val: Value,
    pub(crate) deadline: Instant,
}

impl OwodReactor {
    pub(crate) fn exec_cold_start_and_retry_invoke(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        service_id: String,
        params_val: Value,
        manifest: DiscoveredManifest,
        now: Instant,
    ) {
        let already_starting = self
            .pending_cold_start_invokes
            .iter()
            .any(|p| p.service_id == service_id);
        self.pending_cold_start_invokes
            .push(PendingColdStartInvoke {
                conn_id,
                req_id,
                service_id,
                params_val,
                deadline: now + Duration::from_secs(2),
            });
        if !already_starting {
            let config_dir = self.router.config_dir.clone();
            self.workers.spawn(move || {
                let _ = launch_component(&manifest, &config_dir);
            });
        }
    }

    pub(crate) fn retry_cold_start_invokes_for(&mut self, service_id: &str, now: Instant) {
        let pending = std::mem::take(&mut self.pending_cold_start_invokes);
        let mut remaining = Vec::with_capacity(pending.len());
        let mut ready = Vec::new();
        for item in pending {
            if item.service_id == service_id {
                ready.push(item);
            } else {
                remaining.push(item);
            }
        }
        self.pending_cold_start_invokes = remaining;
        if ready.is_empty() {
            return;
        }
        let all_conns: Vec<ConnId> = self.peers.keys().copied().collect();
        for item in ready {
            let Value::Object(params) = item.params_val else {
                continue;
            };
            let Some(conn) = self.peers.get_mut(&item.conn_id) else {
                continue;
            };
            let actions = self.router.route_request(
                item.conn_id,
                item.req_id,
                "command.invoke",
                params,
                &conn.peer,
                conn.handshaken,
                conn.role,
                &conn.origin,
                conn.instance_id.as_deref(),
                &mut conn.rate_limiter,
                &all_conns,
                now,
            );
            self.execute_actions(actions, now);
        }
    }

    pub(crate) fn expire_cold_start_invokes(&mut self, now: Instant) {
        let mut still_waiting = Vec::with_capacity(self.pending_cold_start_invokes.len());
        let pending_cs = std::mem::take(&mut self.pending_cold_start_invokes);
        for item in pending_cs {
            if now >= item.deadline {
                if let Some(caller) = self.peers.get_mut(&item.conn_id) {
                    caller.inflight_from_peer = caller.inflight_from_peer.saturating_sub(1);
                }
                self.send_control_envelope(
                    item.conn_id,
                    &Envelope::ResErr {
                        id: item.req_id,
                        error: ErrorObject::new(
                            ErrorCode::Unavailable,
                            format!("Target service '{}' is not connected.", item.service_id),
                        )
                        .with_retryable(true),
                    },
                    false,
                    now,
                );
            } else {
                still_waiting.push(item);
            }
        }
        self.pending_cold_start_invokes = still_waiting;
    }

    pub(crate) fn accept_loopback_peers(&mut self, now: Instant) {
        let Some(ref mut lb) = self.loopback else {
            return;
        };
        while let Ok(Some(job)) = lb.try_accept_job(now) {
            let active = std::sync::Arc::clone(&self.active_ui_sessions);
            let close_req = std::sync::Arc::clone(&self.loopback_close_requested);
            let kq = std::sync::Arc::clone(&self.kq);
            active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.workers.spawn(move || {
                if job() {
                    close_req.store(true, std::sync::atomic::Ordering::Release);
                }
                active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                crate::reactor::trigger_wake(kq.as_raw_fd());
            });
        }
    }

    /// Starts (or reuses) the lazy ephemeral `127.0.0.1:0` loopback UI session and returns its URL.
    pub fn open_loopback_session(
        &mut self,
        surface: &str,
        path: Option<&str>,
    ) -> Result<String, String> {
        if self.loopback.is_none() {
            let lb = LazyLoopbackSession::start(
                (*self.ui_ctx.state).clone(),
                DEFAULT_LOOPBACK_IDLE_TIMEOUT,
                Instant::now(),
            )?;
            let ev = libc::kevent {
                ident: lb.raw_fd() as usize,
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD | libc::EV_ENABLE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            apply_kevents(self.kq.as_raw_fd(), &[ev]).map_err(|e| e.to_string())?;
            self.loopback_close_requested
                .store(false, std::sync::atomic::Ordering::Release);
            self.loopback = Some(lb);
        }
        let Some(ref lb) = self.loopback else {
            return Err("loopback session unavailable".into());
        };
        Ok(lb.url_for_target(surface, path))
    }

    /// Returns `true` when the ephemeral `127.0.0.1:0` loopback session is currently active.
    #[must_use]
    pub fn has_loopback_session(&self) -> bool {
        self.loopback.is_some()
    }

    pub(crate) fn watch_pid_exit(&self, pid: i32) -> Result<bool, CtlError> {
        let ev = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        match apply_kevents(self.kq.as_raw_fd(), &[ev]) {
            Ok(()) => Ok(true),
            Err(CtlError::Io { ref source, .. }) if source.raw_os_error() == Some(libc::ESRCH) => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }
    pub(crate) fn exec_component_start(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        service_id: String,
        manifest: DiscoveredManifest,
        now: Instant,
    ) {
        match launch_component(&manifest, &self.router.config_dir) {
            Ok(pid) => {
                let res = ComponentActionResult {
                    service_id,
                    state: ComponentState::Starting,
                    pid,
                    previous_state: Some(ComponentState::Stopped),
                };
                self.reply_json_ok(conn_id, req_id, &res, now);
            }
            Err(err) => {
                self.reply_err_now(
                    conn_id,
                    req_id,
                    ErrorObject::new(ErrorCode::Unavailable, err),
                    now,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_component_stop_or_restart(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        service_id: String,
        target_conn_id: ConnId,
        target_pid: i32,
        has_lifecycle_cap: bool,
        manifest: Option<DiscoveredManifest>,
        restart: bool,
        timeout_ms: u64,
        force: bool,
        now: Instant,
    ) {
        // Arm EVFILT_PROC NOTE_EXIT on target_pid (0 new unsafe tokens).
        match self.watch_pid_exit(target_pid) {
            Ok(false) => {
                // Process already exited (ESRCH).
                self.finish_component_stop_or_restart(
                    conn_id,
                    req_id,
                    &service_id,
                    manifest.as_ref(),
                    restart,
                    now,
                );
                return;
            }
            Ok(true) => {}
            Err(err) => {
                self.reply_err_now(
                    conn_id,
                    req_id,
                    ErrorObject::new(
                        ErrorCode::InternalError,
                        format!("EVFILT_PROC watch: {err}"),
                    ),
                    now,
                );
                return;
            }
        }

        // LaunchAgent restart fast-path when peer does not advertise `"lifecycle"`:
        // `launchctl kickstart -k` preserves KeepAlive=false socket activation.
        if restart
            && !has_lifecycle_cap
            && let Some(ref m) = manifest
            && m.manifest
                .cold_start
                .as_ref()
                .is_some_and(|cs| cs.kind == ColdStartKind::Launchd)
        {
            match launch_component(m, &self.router.config_dir) {
                Ok(pid) => {
                    let res = ComponentActionResult {
                        service_id,
                        state: ComponentState::Starting,
                        pid,
                        previous_state: Some(ComponentState::Running),
                    };
                    self.reply_json_ok(conn_id, req_id, &res, now);
                }
                Err(err) => {
                    self.reply_err_now(
                        conn_id,
                        req_id,
                        ErrorObject::new(ErrorCode::Unavailable, err),
                        now,
                    );
                }
            }
            return;
        }

        let final_deadline = now + Duration::from_millis(timeout_ms);
        let grace_ms = (timeout_ms / 2).clamp(250, 2_000).min(timeout_ms);
        let mut quit_req_id = None;
        let mut sigterm_sent = false;

        if has_lifecycle_cap && let Some(daemon_req_id) = self.alloc_peer_req_id(target_conn_id) {
            let mut params = Map::new();
            params.insert(
                "reason".into(),
                Value::String(if restart {
                    "component.restart".into()
                } else {
                    "component.stop".into()
                }),
            );
            params.insert(
                "deadline_ms".into(),
                Value::from(timeout_ms.clamp(500, 60_000)),
            );
            self.send_control_envelope(
                target_conn_id,
                &Envelope::Req {
                    id: daemon_req_id,
                    method: "lifecycle.quit".into(),
                    params,
                },
                false,
                now,
            );
            quit_req_id = Some(daemon_req_id);
        } else {
            let _ = send_process_signal(target_pid, "TERM");
            sigterm_sent = true;
        }

        self.pending_component_ops.push(PendingComponentOp {
            caller_conn_id: conn_id,
            caller_req_id: req_id,
            service_id,
            target_conn_id,
            target_pid,
            manifest,
            restart,
            force,
            quit_req_id,
            sigterm_sent,
            sigterm_deadline: now + Duration::from_millis(grace_ms),
            final_deadline,
        });
    }

    pub(crate) fn exec_ui_close(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        surface: Option<String>,
        all: Option<bool>,
        targets: Vec<UiCloseTarget>,
        now: Instant,
    ) {
        let mut closed_count = 0u64;
        if self.loopback.is_some() {
            self.close_loopback();
            closed_count += 1;
        }

        let mut pending_reqs = HashSet::new();
        for target in targets {
            let Some(daemon_req_id) = self.alloc_peer_req_id(target.conn_id) else {
                continue;
            };
            let (method, params) = match target.method {
                UiClosePeerMethod::LifecycleCloseWindows => {
                    let mut p = Map::new();
                    if let Some(ref s) = surface {
                        p.insert("surface".into(), Value::String(s.clone()));
                    }
                    if let Some(a) = all {
                        p.insert("all".into(), Value::Bool(a));
                    }
                    ("lifecycle.close_windows".to_owned(), p)
                }
                UiClosePeerMethod::MuxCloseUiSurface => {
                    let mut args = Map::new();
                    if let Some(ref s) = surface {
                        args.insert("surface".into(), Value::String(s.clone()));
                    }
                    if let Some(a) = all {
                        args.insert("all".into(), Value::Bool(a));
                    }
                    let mut p = Map::new();
                    p.insert(
                        "command".into(),
                        Value::String("mux.close_ui_surface".into()),
                    );
                    p.insert("arguments".into(), Value::Object(args));
                    p.insert(
                        "timeout_ms".into(),
                        Value::from(DEFAULT_UI_CLOSE_TIMEOUT_MS),
                    );
                    ("command.invoke".to_owned(), p)
                }
            };
            pending_reqs.insert((target.conn_id, daemon_req_id));
            self.send_control_envelope(
                target.conn_id,
                &Envelope::Req {
                    id: daemon_req_id,
                    method,
                    params,
                },
                false,
                now,
            );
        }

        if pending_reqs.is_empty() {
            self.reply_json_ok(conn_id, req_id, &UiCloseResult { closed_count }, now);
            return;
        }

        self.pending_ui_closes.push(PendingUiClose {
            caller_conn_id: conn_id,
            caller_req_id: req_id,
            closed_count,
            pending_reqs,
            deadline: now + Duration::from_millis(DEFAULT_UI_CLOSE_TIMEOUT_MS),
        });
    }

    pub(crate) fn exec_live_update_apply(&mut self, pending: PendingUpdateApply, now: Instant) {
        self.pending_updates.push(pending);
        self.drive_pending_updates(now);
    }

    pub(crate) fn on_lifecycle_peer_reply(
        &mut self,
        peer_conn_id: ConnId,
        daemon_req_id: u64,
        outcome: &Result<Map<String, Value>, ErrorObject>,
        now: Instant,
    ) -> bool {
        // 1. Check pending `ui.close` fan-out.
        for idx in 0..self.pending_ui_closes.len() {
            if self.pending_ui_closes[idx]
                .pending_reqs
                .remove(&(peer_conn_id, daemon_req_id))
            {
                self.decrement_inflight_to_peer(peer_conn_id);
                if let Ok(map) = outcome {
                    if let Ok(parsed) = serde_json::from_value::<LifecycleCloseWindowsResult>(
                        Value::Object(map.clone()),
                    ) {
                        self.pending_ui_closes[idx].closed_count += parsed.closed_count;
                    } else if let Some(n) =
                        map.get("closed_count").and_then(Value::as_u64).or_else(|| {
                            map.get("output")
                                .and_then(|o| o.get("closed_count"))
                                .and_then(Value::as_u64)
                        })
                    {
                        self.pending_ui_closes[idx].closed_count += n;
                    }
                }
                if self.pending_ui_closes[idx].pending_reqs.is_empty() {
                    let done = self.pending_ui_closes.remove(idx);
                    self.reply_json_ok(
                        done.caller_conn_id,
                        done.caller_req_id,
                        &UiCloseResult {
                            closed_count: done.closed_count,
                        },
                        now,
                    );
                }
                return true;
            }
        }

        // 2. Check pending `component.{stop,restart}` `lifecycle.quit` ACK.
        for op in &mut self.pending_component_ops {
            if op.target_conn_id == peer_conn_id && op.quit_req_id == Some(daemon_req_id) {
                op.quit_req_id = None;
                let target_pid = op.target_pid;
                let should_sigterm = outcome.is_err() && !op.sigterm_sent;
                if should_sigterm {
                    op.sigterm_sent = true;
                }
                self.decrement_inflight_to_peer(peer_conn_id);
                if should_sigterm {
                    let _ = send_process_signal(target_pid, "TERM");
                }
                return true;
            }
        }

        // 3. Check pending live `update.apply` (`update.prepare` / `update.drain`).
        let mut matched_update = false;
        for idx in 0..self.pending_updates.len() {
            let Some((target, phase)) = self.pending_updates[idx].current.take() else {
                continue;
            };
            match phase {
                LiveUpdatePhase::Preparing {
                    target_conn_id,
                    req_id,
                    ..
                } if target_conn_id == peer_conn_id && req_id == daemon_req_id => {
                    matched_update = true;
                    match outcome {
                        Ok(map) => {
                            let prep = serde_json::from_value::<UpdatePrepareResult>(
                                Value::Object(map.clone()),
                            )
                            .unwrap_or(UpdatePrepareResult {
                                ready: true,
                                busy_reason: None,
                                retry_after_ms: None,
                            });
                            if let Some(reason) =
                                prepare_refusal_reason(&prep, self.pending_updates[idx].force)
                            {
                                self.pending_updates[idx]
                                    .results
                                    .push(UpdateApplyServiceResult {
                                        service_id: target.service_id,
                                        from_version: target.from_version,
                                        to_version: target.to_version,
                                        outcome: UpdateApplyOutcome::RefusedBusy,
                                        rolled_back: Some(false),
                                        verified_sha256: None,
                                        reason: Some(reason),
                                    });
                            } else if target.from_version == target.to_version
                                && target.staged_artifact.is_none()
                            {
                                self.pending_updates[idx]
                                    .results
                                    .push(UpdateApplyServiceResult {
                                        service_id: target.service_id,
                                        from_version: target.from_version,
                                        to_version: target.to_version,
                                        outcome: UpdateApplyOutcome::Skipped,
                                        rolled_back: Some(false),
                                        verified_sha256: None,
                                        reason: None,
                                    });
                            } else {
                                self.pending_updates[idx].current = Some((
                                    target,
                                    LiveUpdatePhase::Draining {
                                        target_conn_id,
                                        target_pid: 0,
                                        drain_req_id: None,
                                        sigterm_sent: false,
                                        sigterm_deadline: now,
                                        final_deadline: now,
                                    },
                                ));
                            }
                        }
                        Err(err) => {
                            self.pending_updates[idx]
                                .results
                                .push(UpdateApplyServiceResult {
                                    service_id: target.service_id,
                                    from_version: target.from_version,
                                    to_version: target.to_version,
                                    outcome: UpdateApplyOutcome::Failed,
                                    rolled_back: Some(false),
                                    verified_sha256: None,
                                    reason: Some(err.message.clone()),
                                });
                        }
                    }
                    break;
                }
                LiveUpdatePhase::Draining {
                    target_conn_id,
                    target_pid,
                    drain_req_id,
                    sigterm_sent,
                    sigterm_deadline,
                    final_deadline,
                } if target_conn_id == peer_conn_id && drain_req_id == Some(daemon_req_id) => {
                    matched_update = true;
                    if target_pid <= 0 || target_pid == std::process::id() as i32 {
                        let res = self.perform_swap_and_relaunch(&target);
                        self.pending_updates[idx].results.push(res);
                    } else {
                        self.pending_updates[idx].current = Some((
                            target,
                            LiveUpdatePhase::Draining {
                                target_conn_id,
                                target_pid,
                                drain_req_id: None,
                                sigterm_sent,
                                sigterm_deadline,
                                final_deadline,
                            },
                        ));
                    }
                    break;
                }
                other => {
                    self.pending_updates[idx].current = Some((target, other));
                }
            }
        }
        if matched_update {
            self.decrement_inflight_to_peer(peer_conn_id);
            self.drive_pending_updates(now);
            return true;
        }
        false
    }

    pub(crate) fn on_lifecycle_proc_exit(&mut self, pid: i32, now: Instant) {
        let mut completed = Vec::new();
        let mut i = 0;
        while i < self.pending_component_ops.len() {
            if self.pending_component_ops[i].target_pid == pid {
                completed.push(self.pending_component_ops.remove(i));
            } else {
                i += 1;
            }
        }
        for op in completed {
            self.finish_component_stop_or_restart(
                op.caller_conn_id,
                op.caller_req_id,
                &op.service_id,
                op.manifest.as_ref(),
                op.restart,
                now,
            );
        }

        let mut drove_update = false;
        let config_dir = self.router.config_dir.clone();
        for upd in &mut self.pending_updates {
            if let Some((target, LiveUpdatePhase::Draining { target_pid, .. })) = upd.current.take()
            {
                if target_pid == pid {
                    Self::start_swap_relaunch_or_verify(&config_dir, upd, target, now);
                    drove_update = true;
                } else {
                    upd.current = Some((
                        target,
                        LiveUpdatePhase::Draining {
                            target_conn_id: 0,
                            target_pid,
                            drain_req_id: None,
                            sigterm_sent: true,
                            sigterm_deadline: now,
                            final_deadline: now
                                + Duration::from_millis(DEFAULT_UPDATE_PEER_TIMEOUT_MS),
                        },
                    ));
                }
            }
        }
        if drove_update {
            self.drive_pending_updates(now);
        }
    }

    pub(crate) fn on_lifecycle_peer_disconnect(&mut self, disconnected: ConnId, now: Instant) {
        // Complete any pending `ui.close` waiting on the disconnected peer.
        let mut i = 0;
        while i < self.pending_ui_closes.len() {
            self.pending_ui_closes[i]
                .pending_reqs
                .retain(|&(cid, _)| cid != disconnected);
            if self.pending_ui_closes[i].pending_reqs.is_empty() {
                let done = self.pending_ui_closes.remove(i);
                self.reply_json_ok(
                    done.caller_conn_id,
                    done.caller_req_id,
                    &UiCloseResult {
                        closed_count: done.closed_count,
                    },
                    now,
                );
            } else {
                i += 1;
            }
        }

        // Advance any live update whose draining peer disconnected.
        let mut drove = false;
        for idx in 0..self.pending_updates.len() {
            let Some((target, phase)) = self.pending_updates[idx].current.take() else {
                continue;
            };
            match phase {
                LiveUpdatePhase::Preparing { target_conn_id, .. }
                    if target_conn_id == disconnected =>
                {
                    self.pending_updates[idx]
                        .results
                        .push(UpdateApplyServiceResult {
                            service_id: target.service_id,
                            from_version: target.from_version,
                            to_version: target.to_version,
                            outcome: UpdateApplyOutcome::Failed,
                            rolled_back: Some(false),
                            verified_sha256: None,
                            reason: Some("peer disconnected during update.prepare".into()),
                        });
                    drove = true;
                }
                LiveUpdatePhase::Draining {
                    target_conn_id,
                    target_pid,
                    ..
                } if target_conn_id == disconnected => {
                    if target_pid <= 0 || target_pid == std::process::id() as i32 {
                        let res = self.perform_swap_and_relaunch(&target);
                        self.pending_updates[idx].results.push(res);
                        drove = true;
                    } else {
                        self.pending_updates[idx].current = Some((
                            target,
                            LiveUpdatePhase::Draining {
                                target_conn_id,
                                target_pid,
                                drain_req_id: None,
                                sigterm_sent: true,
                                sigterm_deadline: now,
                                final_deadline: now + Duration::from_millis(2_000),
                            },
                        ));
                    }
                }
                other => {
                    self.pending_updates[idx].current = Some((target, other));
                }
            }
        }
        if drove {
            self.drive_pending_updates(now);
        }
    }

    pub(crate) fn tick_lifecycle_ops(&mut self, now: Instant) {
        // 1. Timeout/SIGTERM fallback for pending `component.{stop,restart}`.
        let mut i = 0;
        while i < self.pending_component_ops.len() {
            if !self.pending_component_ops[i].sigterm_sent
                && now >= self.pending_component_ops[i].sigterm_deadline
            {
                self.pending_component_ops[i].sigterm_sent = true;
                let _ = send_process_signal(self.pending_component_ops[i].target_pid, "TERM");
            }
            if now >= self.pending_component_ops[i].final_deadline {
                let op = self.pending_component_ops.remove(i);
                if op.force {
                    let _ = send_process_signal(op.target_pid, "KILL");
                }
                self.reply_err_now(
                    op.caller_conn_id,
                    op.caller_req_id,
                    ErrorObject::new(
                        ErrorCode::Timeout,
                        format!(
                            "Timed out waiting for '{}' (pid {}) to exit.",
                            op.service_id, op.target_pid
                        ),
                    )
                    .with_retryable(true),
                    now,
                );
            } else {
                i += 1;
            }
        }

        // 2. Timeout pending `ui.close` fan-out.
        let mut j = 0;
        while j < self.pending_ui_closes.len() {
            if now >= self.pending_ui_closes[j].deadline {
                let done = self.pending_ui_closes.remove(j);
                self.reply_json_ok(
                    done.caller_conn_id,
                    done.caller_req_id,
                    &UiCloseResult {
                        closed_count: done.closed_count,
                    },
                    now,
                );
            } else {
                j += 1;
            }
        }

        // 3. Advance live `update.apply` timeouts & health-verify checks.
        if !self.pending_updates.is_empty() {
            self.drive_pending_updates(now);
        }
    }

    fn finish_component_stop_or_restart(
        &mut self,
        caller_conn_id: ConnId,
        caller_req_id: u64,
        service_id: &str,
        manifest: Option<&DiscoveredManifest>,
        restart: bool,
        now: Instant,
    ) {
        if !restart {
            let res = ComponentActionResult {
                service_id: service_id.to_owned(),
                state: ComponentState::Stopped,
                pid: None,
                previous_state: Some(ComponentState::Running),
            };
            self.reply_json_ok(caller_conn_id, caller_req_id, &res, now);
            return;
        }
        let Some(m) = manifest else {
            self.reply_err_now(
                caller_conn_id,
                caller_req_id,
                ErrorObject::new(
                    ErrorCode::Unavailable,
                    format!("Component '{service_id}' stopped but has no cold_start manifest to relaunch."),
                ),
                now,
            );
            return;
        };
        match launch_component(m, &self.router.config_dir) {
            Ok(pid) => {
                let res = ComponentActionResult {
                    service_id: service_id.to_owned(),
                    state: ComponentState::Starting,
                    pid,
                    previous_state: Some(ComponentState::Running),
                };
                self.reply_json_ok(caller_conn_id, caller_req_id, &res, now);
            }
            Err(err) => {
                self.reply_err_now(
                    caller_conn_id,
                    caller_req_id,
                    ErrorObject::new(ErrorCode::Unavailable, err),
                    now,
                );
            }
        }
    }

    fn drive_pending_updates(&mut self, now: Instant) {
        let mut idx = 0;
        while idx < self.pending_updates.len() {
            loop {
                // Check if current phase needs dispatch or has completed/timed out.
                if let Some((target, phase)) = self.pending_updates[idx].current.take() {
                    match phase {
                        LiveUpdatePhase::Preparing {
                            target_conn_id,
                            req_id,
                            deadline,
                        } => {
                            if now >= deadline {
                                self.pending_updates[idx]
                                    .results
                                    .push(UpdateApplyServiceResult {
                                        service_id: target.service_id,
                                        from_version: target.from_version,
                                        to_version: target.to_version,
                                        outcome: UpdateApplyOutcome::Failed,
                                        rolled_back: Some(false),
                                        verified_sha256: None,
                                        reason: Some("update.prepare timed out".into()),
                                    });
                                continue;
                            }
                            self.pending_updates[idx].current = Some((
                                target,
                                LiveUpdatePhase::Preparing {
                                    target_conn_id,
                                    req_id,
                                    deadline,
                                },
                            ));
                            break;
                        }
                        LiveUpdatePhase::Draining {
                            target_conn_id,
                            target_pid: 0,
                            drain_req_id: None,
                            ..
                        } => {
                            // Freshly transitioned from Preparing -> send `update.drain` now.
                            let live_pid = self
                                .router
                                .registry
                                .get(&target.service_id)
                                .map(|p| p.peer.pid)
                                .unwrap_or(0);
                            if live_pid > 0 && live_pid != std::process::id() as i32 {
                                let _ = self.watch_pid_exit(live_pid);
                            }
                            if let Some(drain_req_id) = self.alloc_peer_req_id(target_conn_id) {
                                let mut params = Map::new();
                                params.insert(
                                    "target_version".into(),
                                    Value::String(target.to_version.clone()),
                                );
                                params.insert(
                                    "deadline_ms".into(),
                                    Value::from(DEFAULT_UPDATE_PEER_TIMEOUT_MS),
                                );
                                self.send_control_envelope(
                                    target_conn_id,
                                    &Envelope::Req {
                                        id: drain_req_id,
                                        method: "update.drain".into(),
                                        params,
                                    },
                                    false,
                                    now,
                                );
                                self.pending_updates[idx].current = Some((
                                    target,
                                    LiveUpdatePhase::Draining {
                                        target_conn_id,
                                        target_pid: live_pid,
                                        drain_req_id: Some(drain_req_id),
                                        sigterm_sent: false,
                                        sigterm_deadline: now + Duration::from_millis(2_000),
                                        final_deadline: now
                                            + Duration::from_millis(DEFAULT_UPDATE_PEER_TIMEOUT_MS),
                                    },
                                ));
                                break;
                            }
                            let res = self.perform_swap_and_relaunch(&target);
                            self.pending_updates[idx].results.push(res);
                            continue;
                        }
                        LiveUpdatePhase::Draining {
                            target_conn_id,
                            target_pid,
                            drain_req_id,
                            mut sigterm_sent,
                            sigterm_deadline,
                            final_deadline,
                        } => {
                            if !sigterm_sent && now >= sigterm_deadline && target_pid > 1 {
                                sigterm_sent = true;
                                let _ = send_process_signal(target_pid, "TERM");
                            }
                            if now >= final_deadline {
                                self.pending_updates[idx]
                                    .results
                                    .push(UpdateApplyServiceResult {
                                        service_id: target.service_id,
                                        from_version: target.from_version,
                                        to_version: target.to_version,
                                        outcome: UpdateApplyOutcome::Failed,
                                        rolled_back: Some(false),
                                        verified_sha256: None,
                                        reason: Some("update.drain timed out".into()),
                                    });
                                continue;
                            }
                            self.pending_updates[idx].current = Some((
                                target,
                                LiveUpdatePhase::Draining {
                                    target_conn_id,
                                    target_pid,
                                    drain_req_id,
                                    sigterm_sent,
                                    sigterm_deadline,
                                    final_deadline,
                                },
                            ));
                            break;
                        }
                        LiveUpdatePhase::HealthVerify {
                            backup_path,
                            target_path,
                            deadline,
                        } => {
                            let healthy = self.is_service_healthy_now(&target.service_id);
                            if healthy {
                                if let Some(ref b) = backup_path {
                                    let _ = fs::remove_file(b);
                                }
                                self.router
                                    .updates
                                    .upsert_registered(&target.service_id, &target.to_version);
                                self.pending_updates[idx]
                                    .results
                                    .push(UpdateApplyServiceResult {
                                        service_id: target.service_id,
                                        from_version: target.from_version,
                                        to_version: target.to_version,
                                        outcome: UpdateApplyOutcome::Updated,
                                        rolled_back: Some(false),
                                        verified_sha256: None,
                                        reason: None,
                                    });
                                continue;
                            }
                            if now >= deadline {
                                if let (Some(b), Some(t)) = (&backup_path, &target_path) {
                                    let _ = fs::rename(b, t);
                                }
                                if let Some(ref m) = target.manifest {
                                    let _ = launch_component(m, &self.router.config_dir);
                                }
                                self.pending_updates[idx]
                                    .results
                                    .push(UpdateApplyServiceResult {
                                    service_id: target.service_id,
                                    from_version: target.from_version,
                                    to_version: target.to_version,
                                    outcome: UpdateApplyOutcome::RolledBack,
                                    rolled_back: Some(true),
                                    verified_sha256: None,
                                    reason: Some(
                                        "post-relaunch health.get verification failed; rolled back"
                                            .into(),
                                    ),
                                });
                                continue;
                            }
                            self.pending_updates[idx].current = Some((
                                target,
                                LiveUpdatePhase::HealthVerify {
                                    backup_path,
                                    target_path,
                                    deadline,
                                },
                            ));
                            break;
                        }
                    }
                }

                // Pop next service from queue.
                let Some(next) = self.pending_updates[idx].queue.pop_front() else {
                    break;
                };
                if next.service_id == "owod" {
                    self.pending_updates[idx].self_drain = true;
                    let outcome = if next.from_version == next.to_version {
                        UpdateApplyOutcome::Skipped
                    } else {
                        UpdateApplyOutcome::Updated
                    };
                    self.pending_updates[idx]
                        .results
                        .push(UpdateApplyServiceResult {
                            service_id: next.service_id,
                            from_version: next.from_version,
                            to_version: next.to_version,
                            outcome,
                            rolled_back: Some(false),
                            verified_sha256: None,
                            reason: None,
                        });
                    continue;
                }

                if let Some(prod) = self.router.registry.get(&next.service_id) {
                    let target_conn_id = prod.conn_id;
                    if let Some(req_id) = self.alloc_peer_req_id(target_conn_id) {
                        let mut params = Map::new();
                        params.insert(
                            "target_version".into(),
                            Value::String(next.to_version.clone()),
                        );
                        params.insert("force".into(), Value::Bool(self.pending_updates[idx].force));
                        self.send_control_envelope(
                            target_conn_id,
                            &Envelope::Req {
                                id: req_id,
                                method: "update.prepare".into(),
                                params,
                            },
                            false,
                            now,
                        );
                        self.pending_updates[idx].current = Some((
                            next,
                            LiveUpdatePhase::Preparing {
                                target_conn_id,
                                req_id,
                                deadline: now
                                    + Duration::from_millis(DEFAULT_UPDATE_PEER_TIMEOUT_MS),
                            },
                        ));
                        break;
                    }
                }

                let res = self.perform_swap_and_relaunch(&next);
                self.pending_updates[idx].results.push(res);
            }

            if self.pending_updates[idx].current.is_none()
                && self.pending_updates[idx].queue.is_empty()
            {
                let done = self.pending_updates.remove(idx);
                let reply = UpdateApplyResult {
                    plan_id: done.plan_id,
                    dry_run: false,
                    order: done.order,
                    results: done.results,
                };
                self.reply_json_ok(done.caller_conn_id, done.caller_req_id, &reply, now);
                if done.self_drain {
                    let ver = self.router.server_config.daemon_version.clone();
                    self.begin_drain(ver, HubDrainingReason::SelfUpdate, 2_000, now);
                }
            } else {
                idx += 1;
            }
        }
    }

    fn start_swap_relaunch_or_verify(
        config_dir: &std::path::Path,
        upd: &mut PendingUpdateApply,
        target: LiveUpdateTarget,
        now: Instant,
    ) {
        let mut backup_path = None;
        if let (Some(staged), Some(dest)) = (&target.staged_artifact, &target.target_path) {
            let mut os = dest.as_os_str().to_os_string();
            os.push(".owo-prev-backup");
            let backup = PathBuf::from(os);
            if dest.exists() && fs::rename(dest, &backup).is_ok() {
                backup_path = Some(backup.clone());
            }
            if let Err(err) = fs::rename(staged, dest) {
                if let Some(ref b) = backup_path {
                    let _ = fs::rename(b, dest);
                }
                upd.results.push(UpdateApplyServiceResult {
                    service_id: target.service_id,
                    from_version: target.from_version,
                    to_version: target.to_version,
                    outcome: UpdateApplyOutcome::Failed,
                    rolled_back: Some(false),
                    verified_sha256: None,
                    reason: Some(format!("atomic swap failed: {err}")),
                });
                return;
            }
        }

        if let Some(ref manifest) = target.manifest
            && manifest.manifest.cold_start.is_some()
        {
            if let Err(err) = launch_component(manifest, config_dir) {
                if let (Some(b), Some(dest)) = (&backup_path, &target.target_path) {
                    let _ = fs::rename(b, dest);
                }
                upd.results.push(UpdateApplyServiceResult {
                    service_id: target.service_id,
                    from_version: target.from_version,
                    to_version: target.to_version,
                    outcome: UpdateApplyOutcome::RolledBack,
                    rolled_back: Some(true),
                    verified_sha256: None,
                    reason: Some(format!("relaunch failed; rolled back: {err}")),
                });
                return;
            }
            let target_path = target.target_path.clone();
            upd.current = Some((
                target,
                LiveUpdatePhase::HealthVerify {
                    backup_path,
                    target_path,
                    deadline: now + Duration::from_millis(DEFAULT_UPDATE_HEALTH_WAIT_MS),
                },
            ));
            return;
        }

        if let Some(ref b) = backup_path {
            let _ = fs::remove_file(b);
        }
        upd.results.push(UpdateApplyServiceResult {
            service_id: target.service_id,
            from_version: target.from_version,
            to_version: target.to_version,
            outcome: UpdateApplyOutcome::Updated,
            rolled_back: Some(false),
            verified_sha256: None,
            reason: None,
        });
    }

    fn perform_swap_and_relaunch(&mut self, target: &LiveUpdateTarget) -> UpdateApplyServiceResult {
        if let (Some(staged), Some(dest)) = (&target.staged_artifact, &target.target_path) {
            let config_dir = self.router.config_dir.clone();
            let manifest = target.manifest.clone();
            let swap = crate::updater::atomic_swap_with_rollback(dest, staged, |_| {
                if let Some(ref m) = manifest
                    && m.manifest.cold_start.is_some()
                {
                    launch_component(m, &config_dir).is_ok()
                } else {
                    true
                }
            });
            return match swap {
                Ok(outcome) => {
                    if outcome.outcome == UpdateApplyOutcome::Updated {
                        self.router
                            .updates
                            .upsert_registered(&target.service_id, &target.to_version);
                    }
                    UpdateApplyServiceResult {
                        service_id: target.service_id.clone(),
                        from_version: target.from_version.clone(),
                        to_version: target.to_version.clone(),
                        outcome: outcome.outcome,
                        rolled_back: Some(outcome.rolled_back),
                        verified_sha256: None,
                        reason: outcome.reason,
                    }
                }
                Err(reason) => UpdateApplyServiceResult {
                    service_id: target.service_id.clone(),
                    from_version: target.from_version.clone(),
                    to_version: target.to_version.clone(),
                    outcome: UpdateApplyOutcome::Failed,
                    rolled_back: Some(false),
                    verified_sha256: None,
                    reason: Some(reason),
                },
            };
        }
        if let Some(ref m) = target.manifest
            && m.manifest.cold_start.is_some()
            && let Err(err) = launch_component(m, &self.router.config_dir)
        {
            return UpdateApplyServiceResult {
                service_id: target.service_id.clone(),
                from_version: target.from_version.clone(),
                to_version: target.to_version.clone(),
                outcome: UpdateApplyOutcome::Failed,
                rolled_back: Some(false),
                verified_sha256: None,
                reason: Some(err),
            };
        }
        let outcome = if target.from_version == target.to_version {
            UpdateApplyOutcome::Skipped
        } else {
            self.router
                .updates
                .upsert_registered(&target.service_id, &target.to_version);
            UpdateApplyOutcome::Updated
        };
        UpdateApplyServiceResult {
            service_id: target.service_id.clone(),
            from_version: target.from_version.clone(),
            to_version: target.to_version.clone(),
            outcome,
            rolled_back: Some(false),
            verified_sha256: None,
            reason: None,
        }
    }

    fn is_service_healthy_now(&self, service_id: &str) -> bool {
        if self.router.registry.get(service_id).is_none() {
            return false;
        }
        let snap = self.router.health.snapshot(
            &self.router.registry,
            &[],
            &self.router.discovered_manifests,
            (owo_ctl::PROTOCOL_VERSION, owo_ctl::MIN_PROTOCOL_VERSION),
            Some(service_id),
            Instant::now(),
        );
        snap.into_iter().any(|e| {
            e.service_id == service_id
                && matches!(
                    e.status,
                    owo_ctl::FleetHealthStatus::Healthy | owo_ctl::FleetHealthStatus::Starting
                )
        })
    }

    fn alloc_peer_req_id(&mut self, conn_id: ConnId) -> Option<u64> {
        let peer = self.peers.get_mut(&conn_id)?;
        peer.inflight_to_peer += 1;
        Some(peer.alloc_daemon_req_id())
    }

    fn decrement_inflight_to_peer(&mut self, conn_id: ConnId) {
        if let Some(peer) = self.peers.get_mut(&conn_id) {
            peer.inflight_to_peer = peer.inflight_to_peer.saturating_sub(1);
        }
    }

    fn reply_json_ok<T: serde::Serialize>(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        val: &T,
        now: Instant,
    ) {
        if let Some(conn) = self.peers.get_mut(&conn_id) {
            conn.inflight_from_peer = conn.inflight_from_peer.saturating_sub(1);
        }
        let result = match serde_json::to_value(val) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        self.send_control_envelope(conn_id, &Envelope::ResOk { id: req_id, result }, false, now);
    }

    fn reply_err_now(&mut self, conn_id: ConnId, req_id: u64, error: ErrorObject, now: Instant) {
        if let Some(conn) = self.peers.get_mut(&conn_id) {
            conn.inflight_from_peer = conn.inflight_from_peer.saturating_sub(1);
        }
        self.send_control_envelope(conn_id, &Envelope::ResErr { id: req_id, error }, false, now);
    }
}
