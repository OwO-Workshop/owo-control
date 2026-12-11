//! Core `owo-ctl/v1` peer lifecycle, discovery, theme, event, and command-invocation handlers.

use std::time::Instant;

use owo_config::{ConfigFile as OwoConfigFile, set_config_key};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, CallerOrigin, CommandInvokeParams, CtlError, ErrorCode,
    ErrorObject, EventSubscribeParams, EventSubscribeResult, HealthGetParams, HealthGetResult,
    HelloParams, HelloResult, HelloSnapshot, LEGACY_V1_VERSION_STR, MAX_FRAME_BYTES,
    MAX_JSON_DEPTH, ProductAbilitiesRecord, ProtocolCompat, ProtocolTransport, ProtocolVersion,
    RegisterParams, RegisterResult, ServiceHealthStatus, ThemeSetParams, ThemeSetResult,
    UnsupportedVersionData, VerifiedPeer, check_json_depth, classify_compat, is_valid_service_id,
    negotiate_hello,
};
use serde_json::{Map, Value, json};

use crate::approvals::{ApprovalEngine, csprng_hex_16};
use crate::audit::{ApprovalState, AuditLog};
use crate::auth::{classify_caller_origin, is_pty_descendant_blocked};
use crate::limits::{EventCoalesceKey, PeerRateLimiter};
use crate::state::{ConnId, PeerProtocolMeta, now_unix_ms};

use super::policy::{
    PolicyDecision, evaluate_mcp_policy, is_peer_visible_for_service, is_service_visible,
    load_mcp_policy, topic_owning_service, validate_against_input_schema,
};
use super::{HubRouter, RouteAction};

impl HubRouter {
    pub(super) fn handle_hello(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        peer: &VerifiedPeer,
    ) -> Vec<RouteAction> {
        let claimed_service_id = params_val
            .get("client")
            .and_then(|c| c.get("service_id"))
            .and_then(Value::as_str)
            .filter(|s| is_valid_service_id(s))
            .map(str::to_owned);

        // Fail closed on legacy integer v1 or malformed SemVer protocol_version strings with
        // structured UNSUPPORTED_VERSION + audit entry.
        if let Some(raw_pv) = params_val.get("protocol_version") {
            match raw_pv {
                Value::Number(num) => {
                    let client_ver = if num.as_u64() == Some(1) {
                        LEGACY_V1_VERSION_STR.to_owned()
                    } else {
                        num.to_string()
                    };
                    let data = UnsupportedVersionData::new(
                        self.server_config.protocol_version.to_string(),
                        self.server_config.min_protocol_version.to_string(),
                        client_ver,
                    );
                    return self.reject_unsupported_version(
                        conn_id,
                        req_id,
                        peer,
                        claimed_service_id.as_deref(),
                        data,
                    );
                }
                Value::String(s) if ProtocolVersion::parse(s).is_err() => {
                    let truncated: String = s.chars().take(64).collect();
                    let data = UnsupportedVersionData::new(
                        self.server_config.protocol_version.to_string(),
                        self.server_config.min_protocol_version.to_string(),
                        truncated,
                    );
                    return self.reject_unsupported_version(
                        conn_id,
                        req_id,
                        peer,
                        claimed_service_id.as_deref(),
                        data,
                    );
                }
                _ => {}
            }
        }
        if let Some(Value::String(s)) = params_val.get("min_protocol_version")
            && ProtocolVersion::parse(s).is_err()
        {
            let truncated: String = s.chars().take(64).collect();
            let data = UnsupportedVersionData::new(
                self.server_config.protocol_version.to_string(),
                self.server_config.min_protocol_version.to_string(),
                truncated,
            );
            return self.reject_unsupported_version(
                conn_id,
                req_id,
                peer,
                claimed_service_id.as_deref(),
                data,
            );
        }

        let hello: HelloParams = match serde_json::from_value(params_val) {
            Ok(h) => h,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid hello params: {e}"),
                    ),
                    close_after: true,
                }];
            }
        };

        let session_id = format!("ses_{}", csprng_hex_16());
        let snapshot = HelloSnapshot {
            theme_preset: self.config_gen.theme_preset,
            config_rev: self.config_gen.config_rev,
        };
        let res: HelloResult =
            match negotiate_hello(&self.server_config, &hello, session_id, snapshot) {
                Ok(r) => r,
                Err(CtlError::UnsupportedVersion(data)) => {
                    return self.reject_unsupported_version(
                        conn_id,
                        req_id,
                        peer,
                        hello.client.service_id.as_deref(),
                        data,
                    );
                }
                Err(err) => {
                    return vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: err.to_error_object(),
                        close_after: true,
                    }];
                }
            };

        let mux_pids = self.registry.registered_mux_pids();
        let origin = classify_caller_origin(
            peer,
            hello.role,
            hello.client.service_id.as_deref(),
            &hello.capabilities,
            &mux_pids,
        );
        let compat = res.protocol_compat.unwrap_or(ProtocolCompat::Current);
        if matches!(
            compat,
            ProtocolCompat::MinorBehind | ProtocolCompat::MinorAhead | ProtocolCompat::LegacyV1
        ) {
            self.record_protocol_audit(
                req_id,
                peer,
                &origin,
                false,
                hello.client.service_id.as_deref(),
            );
        }

        let peer_protocol_version = hello.protocol_version.to_string();
        let negotiated_protocol_version = res.negotiated_protocol_version.to_string();
        self.peer_protocols.insert(
            conn_id,
            PeerProtocolMeta {
                peer_protocol_version: Some(peer_protocol_version.clone()),
                negotiated_protocol_version: Some(negotiated_protocol_version.clone()),
                protocol_compat: compat,
            },
        );

        let max_frame = (res.max_frame_bytes as usize).min(MAX_FRAME_BYTES);
        let result_map = match serde_json::to_value(&res) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };

        vec![
            RouteAction::HandshakeCompleted {
                conn_id,
                role: hello.role,
                origin,
                max_frame_bytes: max_frame,
                instance_id: Some(hello.client.instance_id),
                peer_protocol_version,
                negotiated_protocol_version,
                protocol_compat: compat,
            },
            RouteAction::ReplyOk {
                conn_id,
                req_id,
                result: result_map,
            },
        ]
    }

    pub(super) fn handle_register(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        peer: &VerifiedPeer,
        instance_id: Option<&str>,
        now: Instant,
    ) -> Vec<RouteAction> {
        let reg: RegisterParams = match serde_json::from_value(params_val) {
            Ok(r) => r,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid register params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = reg.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }

        // Bind identity strictly to kernel-verified peer PID (never trust client-claimed pid).
        let mut bound_peer = peer.clone();
        bound_peer.origin = CallerOrigin::Product(reg.service_id.clone());

        let protocol = self
            .peer_protocols
            .get(&conn_id)
            .cloned()
            .unwrap_or_default();
        let prod = match self.registry.register(
            conn_id,
            bound_peer,
            reg,
            instance_id.map(str::to_owned),
            protocol,
            now,
        ) {
            Ok(p) => p,
            Err(msg) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(ErrorCode::Conflict, msg),
                    close_after: false,
                }];
            }
        };

        self.updates
            .upsert_registered(&prod.service_id, &prod.version);
        if let Err(err) = self.ability_cache.write_product(&prod) {
            eprintln!(
                "owod: ability cache write failed for {}: {err}",
                prod.service_id
            );
        }

        let reply = RegisterResult {
            registered: true,
            service_id: prod.service_id.clone(),
            registry_rev: self.config_gen.config_rev,
        };
        let result_map = match serde_json::to_value(&reply) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };

        vec![
            RouteAction::WatchPid {
                conn_id,
                pid: peer.pid,
            },
            RouteAction::ReplyOk {
                conn_id,
                req_id,
                result: result_map,
            },
        ]
    }

    pub(super) fn handle_abilities_get(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
    ) -> Vec<RouteAction> {
        let params: AbilitiesGetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid abilities.get params: {e}"),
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

        let mut products = Vec::new();
        let mut live_ids = std::collections::HashSet::new();
        for (svc_id, prod) in self.registry.iter() {
            if let Some(ref filter) = params.service_id
                && filter != svc_id
            {
                continue;
            }
            live_ids.insert(svc_id.clone());
            products.push(ProductAbilitiesRecord {
                service_id: prod.service_id.clone(),
                online: true,
                version: prod.version.clone(),
                pid: Some(prod.peer.pid.max(1) as u32),
                protocol_version: prod.protocol_version.clone(),
                negotiated_protocol_version: prod.negotiated_protocol_version.clone(),
                transport: Some(ProtocolTransport::Owod),
                protocol_compat: Some(prod.protocol_compat),
                capabilities: prod.capabilities.clone(),
                abilities: prod.abilities.clone(),
            });
        }

        if params.include_offline {
            for mut cached in self.ability_cache.read_all() {
                if live_ids.contains(&cached.service_id) {
                    continue;
                }
                if let Some(ref filter) = params.service_id
                    && filter != &cached.service_id
                {
                    continue;
                }
                if cached.protocol_version.is_none()
                    && let Some(disc) = self.discovered_manifests.get(&cached.service_id)
                {
                    cached.protocol_version = disc.manifest.protocol_version.clone();
                }
                cached.transport = Some(ProtocolTransport::Offline);
                cached.protocol_compat = Some(classify_compat(
                    cached.protocol_version.as_deref(),
                    self.server_config.protocol_version,
                    self.server_config.min_protocol_version,
                ));
                products.push(cached);
            }
        }

        let reply = AbilitiesGetResult { products };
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

    pub(super) fn handle_health_get(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        now: Instant,
    ) -> Vec<RouteAction> {
        let params: HealthGetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid health.get params: {e}"),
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

        let offline = self.ability_cache.read_all();
        let services = self.health.snapshot(
            &self.registry,
            &offline,
            &self.discovered_manifests,
            (
                self.server_config.protocol_version,
                self.server_config.min_protocol_version,
            ),
            params.service_id.as_deref(),
            now,
        );

        let reply = HealthGetResult {
            daemon_status: if self.draining {
                ServiceHealthStatus::Stopping
            } else {
                ServiceHealthStatus::Healthy
            },
            daemon_uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            daemon_version: Some(self.server_config.daemon_version.clone()),
            daemon_protocol_version: Some(self.server_config.protocol_version),
            daemon_min_protocol_version: Some(self.server_config.min_protocol_version),
            services,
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

    pub(super) fn handle_theme_set(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        all_conns: &[ConnId],
    ) -> Vec<RouteAction> {
        let params: ThemeSetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid theme.set params: {e}"),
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

        // Persist atomically to `~/.config/owo/owo.toml` when config_dir exists/is writable.
        let preset_str = serde_json::to_value(params.preset)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "owo_brass".into());
        if let Err(err) = set_config_key(
            &self.config_dir,
            &OwoConfigFile::owo(),
            "theme.preset",
            &preset_str,
        ) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::InternalError,
                    format!("failed to persist theme.preset: {err}"),
                ),
                close_after: false,
            }];
        }
        self.reload_config_store("theme.set");
        self.config_gen.prime_dir(&self.config_dir);

        let generation = self.config_gen.apply_theme(
            params.preset,
            params.follow_system,
            params.accent_hex.clone(),
        );

        let notified_services: Vec<String> = self
            .registry
            .iter()
            .filter(|(_, p)| p.conn_id != conn_id)
            .map(|(id, _)| id.clone())
            .collect();
        let reply = ThemeSetResult {
            preset: params.preset,
            generation,
            blake3: params.blake3.clone(),
            notified_services,
        };
        let result_map = match serde_json::to_value(&reply) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };

        let mut broadcast_params = Map::new();
        if let Ok(preset_val) = serde_json::to_value(params.preset) {
            broadcast_params.insert("preset".into(), preset_val);
        }
        if let Some(follow) = params.follow_system {
            broadcast_params.insert("follow_system".into(), Value::Bool(follow));
        }
        if let Some(accent) = params.accent_hex {
            broadcast_params.insert("accent_hex".into(), Value::String(accent));
        }
        broadcast_params.insert("generation".into(), Value::from(generation));

        let targets: Vec<ConnId> = all_conns
            .iter()
            .copied()
            .filter(|&c| c != conn_id)
            .collect();

        let mut actions = vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }];
        if !targets.is_empty() {
            actions.push(RouteAction::BroadcastNotify {
                targets,
                method: "theme.set".into(),
                params: broadcast_params.clone(),
                coalesce: EventCoalesceKey::ThemeSet,
            });
        }
        let policy = load_mcp_policy(&self.config_dir).ok();
        let mux_pids = self.registry.registered_mux_pids();
        let theme_ev_targets: Vec<ConnId> = self
            .events
            .matching_subscribers_filtered("theme.changed", |orig, pid| {
                is_peer_visible_for_service(policy.as_ref(), "config", orig, pid, &mux_pids)
            })
            .into_iter()
            .filter(|c| all_conns.contains(c))
            .collect();
        if !theme_ev_targets.is_empty()
            && let Value::Object(ev_map) = json!({
                "topic": "theme.changed",
                "source_service": "control",
                "payload": broadcast_params,
            })
        {
            actions.push(RouteAction::BroadcastNotify {
                targets: theme_ev_targets,
                method: "event.emit".into(),
                params: ev_map,
                coalesce: EventCoalesceKey::None,
            });
        }
        actions
    }

    pub(super) fn handle_event_subscribe(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
        subscribe: bool,
    ) -> Vec<RouteAction> {
        let params: EventSubscribeParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid event subscribe params: {e}"),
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

        if subscribe && matches!(origin, CallerOrigin::AgentMcp | CallerOrigin::PtyDescendant) {
            let policy = load_mcp_policy(&self.config_dir).ok();
            for topic in &params.topics {
                let owning_svc = topic_owning_service(topic);
                if !is_service_visible(policy.as_ref(), owning_svc, origin) {
                    return vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: ErrorObject::new(
                            ErrorCode::PolicyDenied,
                            format!("Topic '{topic}' is denied by mcp-policy.toml."),
                        ),
                        close_after: false,
                    }];
                }
            }
        }

        let active = if subscribe {
            self.events
                .subscribe(conn_id, origin.clone(), peer.pid, &params.topics)
        } else {
            self.events.unsubscribe(conn_id, &params.topics)
        };
        let reply = EventSubscribeResult { subscribed: active };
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_command_invoke(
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
        let params: CommandInvokeParams = match serde_json::from_value(params_val.clone()) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid command.invoke params: {e}"),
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

        let Some((service_id, _action)) = params.command.split_once('.') else {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "command must be formatted as '<service_id>.<action>'.",
                ),
                close_after: false,
            }];
        };

        // Step 3: Peer origin & PTY-ancestry gate (honors opt-in `deny_pty_descendants`).
        let policy = load_mcp_policy(&self.config_dir).ok();
        if is_pty_descendant_blocked(origin, "command.invoke", Some(service_id), policy.as_ref()) {
            self.record_invoke_denial(
                req_id,
                service_id,
                &params.command,
                peer,
                origin,
                "pty_ancestry_denied",
                ErrorCode::PtyAncestryDenied,
            );
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::PtyAncestryDenied,
                    "PTY descendant is blocked from Mux/Control orchestration.",
                ),
                close_after: false,
            }];
        }

        // Step 1: Resolve target product and CommandSpec (with on-demand cold-start if declared).
        let Some(target_prod) = self.registry.get(service_id) else {
            if let Some(manifest) = self.discovered_manifests.get(service_id).cloned()
                && manifest.manifest.cold_start.is_some()
            {
                return vec![RouteAction::ColdStartAndRetryInvoke {
                    conn_id,
                    req_id,
                    service_id: service_id.to_owned(),
                    params_val,
                    manifest,
                }];
            }
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::Unavailable,
                    format!("Target service '{service_id}' is not connected."),
                )
                .with_retryable(true),
                close_after: false,
            }];
        };
        let target_conn_id = target_prod.conn_id;
        let Some(spec) = target_prod
            .abilities
            .commands
            .iter()
            .find(|c| c.name == params.command)
            .cloned()
        else {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::MethodNotFound,
                    format!(
                        "Command '{}' is not registered by '{service_id}'.",
                        params.command
                    ),
                ),
                close_after: false,
            }];
        };

        let args_val = Value::Object(params.arguments.clone());
        let schema_val = Value::Object(spec.input_schema.clone());
        // Validate arguments depth + CommandSpec.input_schema.
        if let Ok(encoded_args) = serde_json::to_vec(&args_val)
            && check_json_depth(&encoded_args, MAX_JSON_DEPTH).is_err()
        {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::JsonDepthExceeded,
                    "Command arguments exceed maximum JSON depth (64).",
                ),
                close_after: false,
            }];
        }
        if let Err(msg) = validate_against_input_schema(&args_val, &schema_val) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(ErrorCode::InvalidParams, msg),
                close_after: false,
            }];
        }

        // Step 4: Fail-closed `mcp-policy.toml` evaluation.
        let policy_decision = evaluate_mcp_policy(&self.config_dir, service_id, &spec, origin);
        match policy_decision {
            PolicyDecision::Deny(reason) => {
                self.record_invoke_denial(
                    req_id,
                    service_id,
                    &params.command,
                    peer,
                    origin,
                    "policy_denied",
                    ErrorCode::PolicyDenied,
                );
                vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(ErrorCode::PolicyDenied, reason),
                    close_after: false,
                }]
            }
            PolicyDecision::PromptUser { high_risk } => {
                if let Some(ref token) = params.approval_token {
                    if let Err(err) = self.approvals.verify_and_consume_token(
                        token,
                        &params.command,
                        &args_val,
                        &peer.audit_token,
                        now,
                    ) {
                        self.record_invoke_denial(
                            req_id,
                            service_id,
                            &params.command,
                            peer,
                            origin,
                            "approval_invalid",
                            err.code,
                        );
                        return vec![RouteAction::ReplyErr {
                            conn_id,
                            req_id,
                            error: err,
                            close_after: false,
                        }];
                    }
                    return vec![RouteAction::ForwardInvoke {
                        caller_conn_id: conn_id,
                        caller_req_id: req_id,
                        caller_peer: peer.clone(),
                        caller_origin: origin.clone(),
                        target_conn_id,
                        target_service_id: service_id.to_owned(),
                        command: params.command,
                        arguments: args_val,
                        timeout_ms: params.timeout_ms.unwrap_or(2_500).clamp(100, 30_000),
                        approval_state: ApprovalState::Approved,
                    }];
                }

                // Stage a Pillar 5 Micro-Approval Card (rate-limited 5/min per PID, 64 global).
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
                let card = match self.approvals.stage_card(
                    &params.command,
                    &args_val,
                    &peer.audit_token,
                    high_risk,
                    now,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        return vec![RouteAction::ReplyErr {
                            conn_id,
                            req_id,
                            error: err,
                            close_after: false,
                        }];
                    }
                };

                self.audit.record(AuditLog::build_entry(
                    now_unix_ms(),
                    Some(req_id),
                    "command.invoke",
                    Some(service_id.to_owned()),
                    Some(params.command.clone()),
                    peer.pid,
                    peer.pidversion,
                    peer.code_signing
                        .as_ref()
                        .and_then(|c| c.signing_identifier.clone()),
                    origin,
                    "prompt_user",
                    ApprovalState::Staged,
                    0,
                    false,
                    Some(ErrorCode::ApprovalRequired),
                    0,
                    Some(&args_val),
                ));

                let err_obj = ApprovalEngine::approval_required_error(&card);
                let mut actions = vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: err_obj,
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
                            "command": card.command,
                            "high_risk": card.high_risk,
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
            PolicyDecision::Allow => vec![RouteAction::ForwardInvoke {
                caller_conn_id: conn_id,
                caller_req_id: req_id,
                caller_peer: peer.clone(),
                caller_origin: origin.clone(),
                target_conn_id,
                target_service_id: service_id.to_owned(),
                command: params.command,
                arguments: args_val,
                timeout_ms: params.timeout_ms.unwrap_or(2_500).clamp(100, 30_000),
                approval_state: ApprovalState::Direct,
            }],
        }
    }
}
