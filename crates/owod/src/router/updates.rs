//! Update status, check, prepare, drain, and apply handlers for `HubRouter`.

use std::time::Instant;

use owo_ctl::{
    CallerOrigin, CommandSpec, ErrorCode, ErrorObject, HubDrainingReason, RiskTier,
    UpdateApplyParams, UpdateCheckParams, UpdateDrainParams, UpdateDrainResult,
    UpdatePrepareParams, UpdatePrepareResult, UpdateStatusParams, VerifiedPeer,
};
use serde_json::{Map, Value, json};

use crate::approvals::ApprovalEngine;
use crate::lifecycle::{LiveUpdateTarget, resolve_manifest_binary_path};
use crate::limits::{EventCoalesceKey, PeerRateLimiter};
use crate::state::ConnId;

use super::policy::{PolicyDecision, evaluate_mcp_policy};
use super::{HubRouter, RouteAction};

impl HubRouter {
    pub(super) fn handle_update_status(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
    ) -> Vec<RouteAction> {
        let params: UpdateStatusParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid update.status params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }
        let reply = self
            .updater
            .handle_status(&self.updates, params.service_id.as_deref());
        let result_map = match serde_json::to_value(&reply) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    pub(super) fn handle_update_check(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
    ) -> Vec<RouteAction> {
        let params: UpdateCheckParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid update.check params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }
        let reply = self.updater.handle_check(&mut self.updates, &params, None);
        let result_map = match serde_json::to_value(&reply) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    pub(super) fn handle_update_prepare(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
    ) -> Vec<RouteAction> {
        let params: UpdatePrepareParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid update.prepare params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }
        let force = params.force.unwrap_or(false);
        let busy = self
            .updates
            .list(None)
            .into_iter()
            .find(|c| c.readiness == owo_ctl::ReadinessState::Busy);
        let reply = if let Some(b) = busy
            && !force
        {
            UpdatePrepareResult {
                ready: false,
                busy_reason: b.busy_reason.or_else(|| Some("service_busy".into())),
                retry_after_ms: Some(5_000),
            }
        } else {
            UpdatePrepareResult {
                ready: true,
                busy_reason: None,
                retry_after_ms: None,
            }
        };
        let result_map = match serde_json::to_value(&reply) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    pub(super) fn handle_update_drain(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
    ) -> Vec<RouteAction> {
        let params: UpdateDrainParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid update.drain params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }
        let deadline_ms = params.effective_deadline_ms().unwrap_or(2_000);
        let reply = UpdateDrainResult {
            ready: true,
            flushed: Some(false),
            exiting: Some(true),
            busy_reason: None,
        };
        let result_map = match serde_json::to_value(&reply) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        vec![
            RouteAction::ReplyOk {
                conn_id,
                req_id,
                result: result_map,
            },
            RouteAction::BeginDrain {
                target_version: params.target_version,
                reason: HubDrainingReason::DaemonDrain,
                deadline_ms,
            },
        ]
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_update_apply(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
        rate_limiter: &mut PeerRateLimiter,
        all_conns: &[ConnId],
        now: Instant,
    ) -> Vec<RouteAction> {
        let params: UpdateApplyParams = match serde_json::from_value(params_val.clone()) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid update.apply params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }

        let binding_args = json!({
            "components": params.components,
            "channel": params.channel,
            "force": params.force,
        });
        let dry_run = params.dry_run.unwrap_or(false);
        let mut approval_satisfied = false;
        if !dry_run {
            let update_apply_spec = CommandSpec {
                name: "control.update_apply".into(),
                description: "Apply verified OwO component updates".into(),
                input_schema: Map::new(),
                output_schema: Map::new(),
                risk_tier: RiskTier::Privileged,
                requires_approval: false,
                async_job: false,
                idempotent: false,
                deprecated: false,
                since_version: None,
            };
            match evaluate_mcp_policy(&self.config_dir, "control", &update_apply_spec, origin) {
                PolicyDecision::Deny(msg) => {
                    return vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: ErrorObject::new(ErrorCode::PolicyDenied, msg),
                        close_after: false,
                    }];
                }
                PolicyDecision::Allow => {
                    approval_satisfied = true;
                }
                PolicyDecision::PromptUser { .. } => {}
            }
        }
        if let Some(ref token) = params.approval_token {
            match self.approvals.verify_and_consume_token(
                token,
                "control.update_apply",
                &binding_args,
                &peer.audit_token,
                now,
            ) {
                Ok(()) => approval_satisfied = true,
                Err(err) => {
                    return vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: err,
                        close_after: false,
                    }];
                }
            }
        }

        let deny_pty = super::policy::load_mcp_policy(&self.config_dir)
            .map_or(true, |p| p.denies_pty_descendants("control"));
        match self.updater.plan_and_evaluate_apply(
            &self.updates,
            &params,
            origin,
            approval_satisfied,
            deny_pty,
        ) {
            Ok((reply, should_self_drain)) => {
                if !dry_run {
                    let staging_dir = self.runtime_dir.join("staging").join("updates");
                    let mut live_targets = Vec::with_capacity(reply.order.len());
                    let mut has_live_work = false;
                    for svc in &reply.order {
                        let rec = self.updates.get(svc);
                        let from_version = rec
                            .map(|r| r.installed_version.clone())
                            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
                        let to_version = rec
                            .and_then(|r| r.available_version.clone())
                            .unwrap_or_else(|| from_version.clone());
                        let manifest = self.discovered_manifests.get(svc).cloned();
                        let staged_candidate = staging_dir.join(svc);
                        let staged_artifact = staged_candidate.exists().then_some(staged_candidate);
                        let target_path = manifest.as_ref().map(resolve_manifest_binary_path);
                        if svc != "owod"
                            && (self.registry.get(svc).is_some() || staged_artifact.is_some())
                        {
                            has_live_work = true;
                        }
                        live_targets.push(LiveUpdateTarget {
                            service_id: svc.clone(),
                            from_version,
                            to_version,
                            staged_artifact,
                            target_path,
                            manifest,
                        });
                    }
                    if has_live_work {
                        return vec![RouteAction::ExecuteLiveUpdateApply {
                            conn_id,
                            req_id,
                            plan_id: reply.plan_id,
                            order: reply.order,
                            force: params.force.unwrap_or(false),
                            targets: live_targets,
                        }];
                    }
                }
                let result_map = match serde_json::to_value(&reply) {
                    Ok(Value::Object(m)) => m,
                    _ => Map::new(),
                };
                let mut actions = vec![RouteAction::ReplyOk {
                    conn_id,
                    req_id,
                    result: result_map,
                }];
                if should_self_drain {
                    actions.push(RouteAction::BeginDrain {
                        target_version: self.server_config.daemon_version.clone(),
                        reason: HubDrainingReason::SelfUpdate,
                        deadline_ms: 2_000,
                    });
                }
                actions
            }
            Err(err) if err.code == ErrorCode::ApprovalRequired => {
                if !rate_limiter.allow_approval_stage(now) {
                    return vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: ErrorObject::new(
                            ErrorCode::RateLimited,
                            "Per-PID approval card staging limit (5/min) exceeded.",
                        ),
                        close_after: false,
                    }];
                }
                match self.approvals.stage_card(
                    "control.update_apply",
                    &binding_args,
                    &peer.audit_token,
                    true,
                    now,
                ) {
                    Ok(card) => {
                        let mut actions = vec![RouteAction::ReplyErr {
                            conn_id,
                            req_id,
                            error: ApprovalEngine::approval_required_error(&card),
                            close_after: false,
                        }];
                        let staged_targets: Vec<ConnId> = self
                            .events
                            .matching_subscribers("control.approval.staged")
                            .into_iter()
                            .filter(|c| all_conns.contains(c))
                            .collect();
                        if !staged_targets.is_empty()
                            && let Value::Object(ev_map) = json!({
                                "topic": "control.approval.staged",
                                "source_service": "control",
                                "payload": {
                                    "approval_id": card.approval_id,
                                    "command": "control.update_apply",
                                    "high_risk": true,
                                }
                            })
                        {
                            actions.push(RouteAction::BroadcastNotify {
                                targets: staged_targets,
                                method: "event.emit".into(),
                                params: ev_map,
                                coalesce: EventCoalesceKey::None,
                            });
                        }
                        actions
                    }
                    Err(stage_err) => vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: stage_err,
                        close_after: false,
                    }],
                }
            }
            Err(err) => vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err,
                close_after: false,
            }],
        }
    }
}
