//! `component.{list,start,stop,restart}` and `ui.close` handlers for `HubRouter`.

use std::collections::BTreeMap;
use std::time::Instant;

use owo_ctl::{
    CAPABILITY_LIFECYCLE, CallerOrigin, CommandSpec, ComponentActionParams, ComponentActionResult,
    ComponentInfo, ComponentListParams, ComponentListResult, ComponentState, ErrorCode,
    ErrorObject, RiskTier, UiCloseParams, VerifiedPeer,
};
use serde_json::{Map, Value, json};

use crate::lifecycle::{DEFAULT_COMPONENT_TIMEOUT_MS, UiClosePeerMethod, UiCloseTarget};
use crate::limits::{EventCoalesceKey, PeerRateLimiter};
use crate::state::ConnId;

use super::policy::{PolicyDecision, evaluate_mcp_policy, is_service_visible, load_mcp_policy};
use super::{HubRouter, RouteAction};

impl HubRouter {
    pub(super) fn handle_component_list(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: ComponentListParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid component.list params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };

        let policy = load_mcp_policy(&self.config_dir).ok();
        let mut by_service: BTreeMap<String, ComponentInfo> = BTreeMap::new();

        for (service_id, prod) in self.registry.iter() {
            if !is_service_visible(policy.as_ref(), service_id, origin) {
                continue;
            }
            let manifest = self.discovered_manifests.get(service_id);
            let display_name = manifest
                .map(|m| m.manifest.display_name.clone())
                .unwrap_or_else(|| service_id.clone());
            let pid = u32::try_from(prod.peer.pid).ok().filter(|&p| p > 0);
            by_service.insert(
                service_id.clone(),
                ComponentInfo {
                    service_id: service_id.clone(),
                    display_name,
                    state: ComponentState::Running,
                    version: Some(prod.version.clone()),
                    pid,
                    cold_start_supported: manifest.is_some_and(|m| m.manifest.cold_start.is_some()),
                    manifest_path: manifest.map(|m| m.manifest_path.to_string_lossy().into_owned()),
                },
            );
        }

        if params.include_stopped {
            for (service_id, discovered) in &self.discovered_manifests {
                if by_service.contains_key(service_id)
                    || !is_service_visible(policy.as_ref(), service_id, origin)
                {
                    continue;
                }
                by_service.insert(
                    service_id.clone(),
                    ComponentInfo {
                        service_id: service_id.clone(),
                        display_name: discovered.manifest.display_name.clone(),
                        state: ComponentState::Stopped,
                        version: None,
                        pid: None,
                        cold_start_supported: discovered.manifest.cold_start.is_some(),
                        manifest_path: Some(
                            discovered.manifest_path.to_string_lossy().into_owned(),
                        ),
                    },
                );
            }
        }

        let components: Vec<ComponentInfo> = by_service.into_values().take(64).collect();
        let result = ComponentListResult { components };
        let result_map = match serde_json::to_value(&result) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_component_action(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        method: &str,
        params_val: Value,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
        rate_limiter: &mut PeerRateLimiter,
        all_conns: &[ConnId],
        now: Instant,
    ) -> Vec<RouteAction> {
        let params: ComponentActionParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid {method} params: {e}"),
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

        let spec = CommandSpec {
            name: format!("control.{}", method.replace('.', "_")),
            description: format!("Component lifecycle action {method}"),
            input_schema: Map::new(),
            output_schema: Map::new(),
            risk_tier: RiskTier::Privileged,
            requires_approval: false,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        };
        let binding_args = json!({
            "service_id": params.service_id,
            "force": params.force,
        });
        let mut approval_satisfied = false;
        match evaluate_mcp_policy(&self.config_dir, &params.service_id, &spec, origin) {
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
        if let Some(ref token) = params.approval_token {
            match self.approvals.verify_and_consume_token(
                token,
                &spec.name,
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
        if !approval_satisfied {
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
            return match self.approvals.stage_card(
                &spec.name,
                &binding_args,
                &peer.audit_token,
                false,
                now,
            ) {
                Ok(card) => {
                    let mut notify_params = Map::new();
                    notify_params.insert(
                        "approval_id".into(),
                        Value::String(card.approval_id.clone()),
                    );
                    notify_params.insert("command".into(), Value::String(spec.name));
                    let mut err_data = Map::new();
                    err_data.insert("approval_id".into(), Value::String(card.approval_id));
                    vec![
                        RouteAction::BroadcastNotify {
                            targets: all_conns.to_vec(),
                            method: "approval.required".into(),
                            params: notify_params,
                            coalesce: EventCoalesceKey::None,
                        },
                        RouteAction::ReplyErr {
                            conn_id,
                            req_id,
                            error: ErrorObject::new(
                                ErrorCode::ApprovalRequired,
                                format!("{method} requires human approval in `owo ui approve`."),
                            )
                            .with_data(err_data),
                            close_after: false,
                        },
                    ]
                }
                Err(err) => vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: err,
                    close_after: false,
                }],
            };
        }

        let live = self.registry.get(&params.service_id).cloned();
        let manifest = self.discovered_manifests.get(&params.service_id).cloned();
        if live.is_none() && manifest.is_none() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::Unavailable,
                    format!("Unknown component '{}'.", params.service_id),
                ),
                close_after: false,
            }];
        }

        let timeout_ms = params.timeout_ms.unwrap_or(DEFAULT_COMPONENT_TIMEOUT_MS);
        match method {
            "component.start" => {
                if let Some(prod) = live {
                    let res = ComponentActionResult {
                        service_id: params.service_id,
                        state: ComponentState::Running,
                        pid: u32::try_from(prod.peer.pid).ok().filter(|&p| p > 0),
                        previous_state: Some(ComponentState::Running),
                    };
                    let result = match serde_json::to_value(&res) {
                        Ok(Value::Object(m)) => m,
                        _ => Map::new(),
                    };
                    vec![RouteAction::ReplyOk {
                        conn_id,
                        req_id,
                        result,
                    }]
                } else if let Some(m) = manifest
                    && m.manifest.cold_start.is_some()
                {
                    vec![RouteAction::ComponentStart {
                        conn_id,
                        req_id,
                        service_id: params.service_id,
                        manifest: m,
                    }]
                } else {
                    vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: ErrorObject::new(
                            ErrorCode::Unavailable,
                            format!(
                                "Component '{}' does not declare cold_start metadata.",
                                params.service_id
                            ),
                        ),
                        close_after: false,
                    }]
                }
            }
            "component.stop" => {
                if let Some(prod) = live {
                    let has_lifecycle_cap =
                        prod.capabilities.iter().any(|c| c == CAPABILITY_LIFECYCLE);
                    vec![RouteAction::ComponentStopOrRestart {
                        conn_id,
                        req_id,
                        service_id: params.service_id,
                        target_conn_id: prod.conn_id,
                        target_pid: prod.peer.pid,
                        has_lifecycle_cap,
                        manifest,
                        restart: false,
                        timeout_ms,
                        force: params.force,
                    }]
                } else {
                    let res = ComponentActionResult {
                        service_id: params.service_id,
                        state: ComponentState::Stopped,
                        pid: None,
                        previous_state: Some(ComponentState::Stopped),
                    };
                    let result = match serde_json::to_value(&res) {
                        Ok(Value::Object(m)) => m,
                        _ => Map::new(),
                    };
                    vec![RouteAction::ReplyOk {
                        conn_id,
                        req_id,
                        result,
                    }]
                }
            }
            "component.restart" => {
                if let Some(prod) = live {
                    let has_lifecycle_cap =
                        prod.capabilities.iter().any(|c| c == CAPABILITY_LIFECYCLE);
                    vec![RouteAction::ComponentStopOrRestart {
                        conn_id,
                        req_id,
                        service_id: params.service_id,
                        target_conn_id: prod.conn_id,
                        target_pid: prod.peer.pid,
                        has_lifecycle_cap,
                        manifest,
                        restart: true,
                        timeout_ms,
                        force: params.force,
                    }]
                } else if let Some(m) = manifest
                    && m.manifest.cold_start.is_some()
                {
                    vec![RouteAction::ComponentStart {
                        conn_id,
                        req_id,
                        service_id: params.service_id,
                        manifest: m,
                    }]
                } else {
                    vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: ErrorObject::new(
                            ErrorCode::Unavailable,
                            format!(
                                "Component '{}' is stopped and does not declare cold_start metadata.",
                                params.service_id
                            ),
                        ),
                        close_after: false,
                    }]
                }
            }
            _ => vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(ErrorCode::MethodNotFound, method),
                close_after: false,
            }],
        }
    }

    pub(super) fn handle_ui_close(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: UiCloseParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid ui.close params: {e}"),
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

        let spec = CommandSpec {
            name: "control.ui_close".into(),
            description: "Close OwO UI surfaces".into(),
            input_schema: Map::new(),
            output_schema: Map::new(),
            risk_tier: RiskTier::Write,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        };
        if let PolicyDecision::Deny(msg) =
            evaluate_mcp_policy(&self.config_dir, "control", &spec, origin)
        {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(ErrorCode::PolicyDenied, msg),
                close_after: false,
            }];
        }

        let mut targets = Vec::new();
        for (service_id, prod) in self.registry.iter() {
            if prod.capabilities.iter().any(|c| c == CAPABILITY_LIFECYCLE) {
                targets.push(UiCloseTarget {
                    conn_id: prod.conn_id,
                    method: UiClosePeerMethod::LifecycleCloseWindows,
                });
            } else if service_id == "mux"
                && prod
                    .abilities
                    .commands
                    .iter()
                    .any(|c| c.name == "mux.close_ui_surface")
            {
                targets.push(UiCloseTarget {
                    conn_id: prod.conn_id,
                    method: UiClosePeerMethod::MuxCloseUiSurface,
                });
            }
        }

        vec![RouteAction::UiClose {
            conn_id,
            req_id,
            surface: params.surface,
            all: params.all,
            targets,
        }]
    }
}
