//! Unified `owo-ctl/v1` method router, `CommandSpec.input_schema` validator, and fail-closed
//! `mcp-policy.toml` evaluator (`OWOD.md` §3.3).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use owo_config::{
    ActionDecision, ConfigError, ConfigFile as OwoConfigFile, DiscoveredManifest, LkgConfigStore,
    McpPolicyConfig, PolicyTier, default_component_share_dirs, default_manifest_app_dirs,
    discover_component_manifests_in_dirs, has_schema_for, parse_and_validate_toml,
    read_secure_string, set_config_key, sync_manifest_schemas, toml_doc_to_json,
};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, CallerOrigin, CommandInvokeParams, CommandSpec,
    ConfigGetParams, ConfigGetResult, CtlError, ErrorCode, ErrorObject, EventEmitParams,
    EventSubscribeParams, EventSubscribeResult, HealthGetParams, HealthGetResult,
    HealthReportParams, HelloParams, HelloResult, HelloSnapshot, HubDrainingReason,
    LEGACY_V1_VERSION_STR, MAX_EVENT_PAYLOAD_BYTES, MAX_FRAME_BYTES, MAX_JSON_DEPTH, PeerRole,
    ProductAbilitiesRecord, ProtocolCompat, ProtocolTransport, ProtocolVersion, RegisterParams,
    RegisterResult, RiskTier, ServerConfig, ServiceHealthStatus, StateDeltaParams, StateGetParams,
    StateGetResult, StatePublishParams, StateWatchParams, StateWatchResult, ThemeSetParams,
    ThemeSetResult, UnsupportedVersionData, UpdateApplyParams, UpdateCheckParams,
    UpdateDrainParams, UpdateDrainResult, UpdatePrepareParams, UpdatePrepareResult,
    UpdateReadinessParams, UpdateStatusParams, VerifiedPeer, check_json_depth, classify_compat,
    is_valid_service_id, is_valid_state_key, negotiate_hello,
};
use serde_json::{Map, Value, json};

use crate::approvals::{ApprovalEngine, csprng_hex_16};
use crate::audit::{ApprovalState, AuditLog, enforce_no_secrets};
use crate::auth::{classify_caller_origin, is_pty_descendant_blocked};
use crate::limits::{EventCoalesceKey, PeerRateLimiter};
use crate::state::{
    AbilityCache, ConfigGeneration, ConnId, EventBus, HealthTable, PeerProtocolMeta, Registry,
    StateTable, StateWatchFilter, UpdateInventory, now_unix_ms,
};
use crate::updater::UpdateOrchestrator;

/// Outcome of routing one inbound `Envelope` from a connected peer.
#[derive(Debug)]
pub enum RouteAction {
    /// Reply immediately to the sender (`ResOk` or `ResErr`).
    ReplyOk {
        conn_id: ConnId,
        req_id: u64,
        result: Map<String, Value>,
    },
    /// Reply with a fail-closed `ResErr`.
    ReplyErr {
        conn_id: ConnId,
        req_id: u64,
        error: ErrorObject,
        close_after: bool,
    },
    /// Forward a `command.invoke` request to a registered target product using an even daemon ID.
    ForwardInvoke {
        caller_conn_id: ConnId,
        caller_req_id: u64,
        caller_peer: VerifiedPeer,
        caller_origin: CallerOrigin,
        target_conn_id: ConnId,
        target_service_id: String,
        command: String,
        arguments: Value,
        timeout_ms: u64,
        approval_state: ApprovalState,
    },
    /// Broadcast a notification to a set of connections.
    BroadcastNotify {
        targets: Vec<ConnId>,
        method: String,
        params: Map<String, Value>,
        coalesce: EventCoalesceKey,
    },
    /// Trigger graceful hub drain (`update.drain` / self-update).
    BeginDrain {
        target_version: String,
        reason: HubDrainingReason,
        deadline_ms: u64,
    },
    /// Update connection handshake state after `hello` succeeded.
    HandshakeCompleted {
        conn_id: ConnId,
        role: PeerRole,
        origin: CallerOrigin,
        max_frame_bytes: usize,
        instance_id: Option<String>,
        peer_protocol_version: String,
        negotiated_protocol_version: String,
        protocol_compat: ProtocolCompat,
    },
    /// Register PID for `EVFILT_PROC` `NOTE_EXIT` dead-peer reaping.
    WatchPid { conn_id: ConnId, pid: i32 },
}

/// Core hub state owned by the single-threaded `kqueue` reactor.
pub struct HubRouter {
    pub config_dir: std::path::PathBuf,
    pub runtime_dir: std::path::PathBuf,
    pub server_config: ServerConfig,
    pub registry: Registry,
    pub health: HealthTable,
    pub config_gen: ConfigGeneration,
    pub updates: UpdateInventory,
    pub events: EventBus,
    pub state_table: StateTable,
    pub ability_cache: AbilityCache,
    pub approvals: ApprovalEngine,
    pub audit: AuditLog,
    pub updater: UpdateOrchestrator,
    pub config_store: LkgConfigStore,
    pub discovered_manifests: BTreeMap<String, DiscoveredManifest>,
    pub peer_protocols: HashMap<ConnId, PeerProtocolMeta>,
    pub manifest_share_dirs: Vec<PathBuf>,
    pub manifest_app_dirs: Vec<PathBuf>,
    pub require_signed_manifests: bool,
    pub started_at: Instant,
    pub draining: bool,
    pub owns_socket_file: bool,
}

impl HubRouter {
    /// Initializes all 6 in-memory tables, loads fail-closed `LkgConfigStore`, and primes
    /// initial config fingerprints and drop-in component manifests.
    pub fn new(
        config_dir: std::path::PathBuf,
        runtime_dir: std::path::PathBuf,
        daemon_version: String,
        owns_socket_file: bool,
    ) -> Self {
        Self::new_with_manifests(
            config_dir,
            runtime_dir,
            daemon_version,
            owns_socket_file,
            default_component_share_dirs(),
            default_manifest_app_dirs(),
            true,
        )
    }

    /// Initializes the hub router with explicit manifest search directories and signature policy.
    pub fn new_with_manifests(
        config_dir: std::path::PathBuf,
        runtime_dir: std::path::PathBuf,
        daemon_version: String,
        owns_socket_file: bool,
        manifest_share_dirs: Vec<PathBuf>,
        manifest_app_dirs: Vec<PathBuf>,
        require_signed_manifests: bool,
    ) -> Self {
        let initial_manifests = discover_component_manifests_in_dirs(
            &manifest_share_dirs,
            &manifest_app_dirs,
            require_signed_manifests,
        );
        sync_manifest_schemas(&initial_manifests);
        let discovered_manifests: BTreeMap<String, DiscoveredManifest> = initial_manifests
            .into_iter()
            .map(|m| (m.manifest.service_id.clone(), m))
            .collect();

        let config_store = LkgConfigStore::new(&config_dir, None);
        let mut config_gen = ConfigGeneration::default();
        config_gen.prime_dir(&config_dir);

        let mut server_config = ServerConfig {
            daemon_version,
            ..ServerConfig::default()
        };
        server_config.capabilities = vec![
            "registry".into(),
            "abilities".into(),
            "command.invoke".into(),
            "theme.fanout".into(),
            "config.fanout".into(),
            "config.get".into(),
            "state".into(),
            "updates".into(),
            "events".into(),
        ];

        Self {
            ability_cache: AbilityCache::new(&runtime_dir),
            approvals: ApprovalEngine::new(&runtime_dir),
            audit: AuditLog::new(&runtime_dir),
            config_dir,
            runtime_dir,
            server_config,
            registry: Registry::default(),
            health: HealthTable::default(),
            config_gen,
            updates: UpdateInventory::default(),
            events: EventBus::default(),
            state_table: StateTable::default(),
            updater: UpdateOrchestrator::default(),
            config_store,
            discovered_manifests,
            peer_protocols: HashMap::new(),
            manifest_share_dirs,
            manifest_app_dirs,
            require_signed_manifests,
            started_at: Instant::now(),
            draining: false,
            owns_socket_file,
        }
    }

    /// Rescans drop-in component manifest directories on `EVFILT_VNODE`, updates the dynamic
    /// schema registry, and emits `registry.changed` notifications for added/updated/removed
    /// manifests to all handshaken peers (forwarded by `owo mcp` as `notifications/tools/list_changed`).
    pub fn handle_manifest_dirs_changed(
        &mut self,
        handshaken_peers: &[(ConnId, CallerOrigin, i32)],
    ) -> Vec<RouteAction> {
        let scanned = discover_component_manifests_in_dirs(
            &self.manifest_share_dirs,
            &self.manifest_app_dirs,
            self.require_signed_manifests,
        );
        let next: BTreeMap<String, DiscoveredManifest> = scanned
            .iter()
            .cloned()
            .map(|m| (m.manifest.service_id.clone(), m))
            .collect();

        let mut added: Vec<String> = Vec::new();
        let mut updated: Vec<String> = Vec::new();
        let mut removed: Vec<String> = Vec::new();

        for (id, manifest) in &next {
            match self.discovered_manifests.get(id) {
                None => added.push(id.clone()),
                Some(prev) if prev != manifest => updated.push(id.clone()),
                Some(_) => {}
            }
        }
        for id in self.discovered_manifests.keys() {
            if !next.contains_key(id) {
                removed.push(id.clone());
            }
        }

        if added.is_empty() && updated.is_empty() && removed.is_empty() {
            return Vec::new();
        }

        sync_manifest_schemas(&scanned);
        self.discovered_manifests = next;
        let _ = self.config_store.reload();

        let targets: Vec<ConnId> = handshaken_peers.iter().map(|(id, _, _)| *id).collect();
        if targets.is_empty() {
            return Vec::new();
        }

        let services: Vec<String> = self.discovered_manifests.keys().cloned().collect();
        let params = json!({
            "added": added,
            "updated": updated,
            "removed": removed,
            "services": services,
            "ts_ms": now_unix_ms(),
        });
        if let Value::Object(map) = params {
            vec![RouteAction::BroadcastNotify {
                targets,
                method: "registry.changed".into(),
                params: map,
                coalesce: EventCoalesceKey::None,
            }]
        } else {
            Vec::new()
        }
    }

    /// Reloads `~/.config/owo/` on `EVFILT_VNODE` and returns policy-filtered `config.changed`,
    /// targeted `config.<svc>.changed`, and `theme.changed` broadcast actions.
    pub fn handle_config_dir_changed(
        &mut self,
        handshaken_peers: &[(ConnId, CallerOrigin, i32)],
    ) -> Vec<RouteAction> {
        let _ = self.config_store.reload();
        let changes = self.config_gen.scan_dir_changes(&self.config_dir);
        if changes.is_empty() {
            return Vec::new();
        }
        let policy = load_mcp_policy(&self.config_dir).ok();
        let mux_pids = self.registry.registered_mux_pids();
        let handshaken_ids: std::collections::HashSet<ConnId> =
            handshaken_peers.iter().map(|(id, _, _)| *id).collect();
        let mut actions = Vec::new();

        for change in changes {
            let owning_svc = config_file_owning_service(&change.file);
            let params = json!({
                "file": change.file,
                "generation": change.generation,
                "blake3": change.blake3,
                "changed_keys": change.changed_keys,
            });
            let allowed_conns: Vec<ConnId> = handshaken_peers
                .iter()
                .filter(|(_, orig, pid)| {
                    is_peer_visible_for_service(policy.as_ref(), owning_svc, orig, *pid, &mux_pids)
                })
                .map(|(id, _, _)| *id)
                .collect();
            if !allowed_conns.is_empty()
                && let Value::Object(map) = params.clone()
            {
                actions.push(RouteAction::BroadcastNotify {
                    targets: allowed_conns,
                    method: "config.changed".into(),
                    params: map,
                    coalesce: EventCoalesceKey::ConfigChanged(change.file.clone()),
                });
            }

            let svc_slug = change.file.strip_suffix(".toml").unwrap_or(&change.file);
            let topic = format!("config.{svc_slug}.changed");
            let targets: Vec<ConnId> = self
                .events
                .matching_subscribers_filtered(&topic, |orig, pid| {
                    is_peer_visible_for_service(policy.as_ref(), owning_svc, orig, pid, &mux_pids)
                })
                .into_iter()
                .filter(|c| handshaken_ids.contains(c))
                .collect();
            if !targets.is_empty()
                && let Value::Object(ev_map) = json!({
                    "topic": topic,
                    "source_service": "control",
                    "payload": params.clone(),
                })
            {
                actions.push(RouteAction::BroadcastNotify {
                    targets,
                    method: "event.emit".into(),
                    params: ev_map,
                    coalesce: EventCoalesceKey::None,
                });
            }

            if change.file == "owo.toml" && change.changed_keys.iter().any(|k| k == "theme") {
                let theme_targets: Vec<ConnId> = self
                    .events
                    .matching_subscribers_filtered("theme.changed", |orig, pid| {
                        is_peer_visible_for_service(policy.as_ref(), "config", orig, pid, &mux_pids)
                    })
                    .into_iter()
                    .filter(|c| handshaken_ids.contains(c))
                    .collect();
                if !theme_targets.is_empty()
                    && let Value::Object(ev_map) = json!({
                        "topic": "theme.changed",
                        "source_service": "control",
                        "payload": params,
                    })
                {
                    actions.push(RouteAction::BroadcastNotify {
                        targets: theme_targets,
                        method: "event.emit".into(),
                        params: ev_map,
                        coalesce: EventCoalesceKey::None,
                    });
                }
            }
        }
        actions
    }

    /// Cleans up all state owned by `conn_id` on disconnect or `EVFILT_PROC` `NOTE_EXIT`,
    /// returning `state.delta` (`removed: true`) notifications for any cleared `StateTable` keys.
    pub fn on_disconnect(&mut self, conn_id: ConnId) -> Vec<RouteAction> {
        self.events.remove_conn(conn_id);
        self.state_table.remove_conn(conn_id);
        self.peer_protocols.remove(&conn_id);
        let mut actions = Vec::new();
        if let Some(svc) = self.registry.unregister_conn(conn_id) {
            self.health.remove(&svc);
            let deltas = self.state_table.clear_service(&svc, now_unix_ms());
            for delta in deltas {
                if let Some(action) = self.build_state_delta_broadcast(&delta) {
                    actions.push(action);
                }
            }
        }
        actions
    }

    /// Routes an inbound `req` frame from `conn_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn route_request(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        method: &str,
        params: Map<String, Value>,
        peer: &VerifiedPeer,
        handshaken: bool,
        role: Option<PeerRole>,
        origin: &CallerOrigin,
        instance_id: Option<&str>,
        rate_limiter: &mut PeerRateLimiter,
        all_conns: &[ConnId],
        now: Instant,
    ) -> Vec<RouteAction> {
        let params_val = Value::Object(params.clone());

        // Enforce mandatory frame #1 `hello` before any other method.
        if !handshaken {
            if method != "hello" {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::HandshakeRequired,
                        "First frame must be 'hello'.",
                    ),
                    close_after: true,
                }];
            }
            return self.handle_hello(conn_id, req_id, params_val, peer);
        }

        // Re-check live PTY ancestry against currently registered Mux PIDs so a PTY child that
        // connected before `mux` registered cannot bypass `PTY_ANCESTRY_DENIED`.
        let mux_pids = self.registry.registered_mux_pids();
        let effective_origin = if *origin == CallerOrigin::PtyDescendant
            || mux_pids.iter().any(|&mux_pid| {
                peer.pid != mux_pid
                    && owo_ctl::is_pid_descendant_of(peer.pid, mux_pid).unwrap_or(true)
            }) {
            CallerOrigin::PtyDescendant
        } else {
            origin.clone()
        };
        let origin = &effective_origin;

        // Per-peer rate limit (60 req/s, burst 120).
        if !rate_limiter.allow_request(now) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::RateLimited,
                    "Per-peer RPC rate limit exceeded.",
                ),
                close_after: false,
            }];
        }

        // While draining, only health.get / update.status are served (`OWOD.md` §2.6).
        if self.draining && !matches!(method, "health.get" | "update.status") {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::Unavailable,
                    "owod is draining; retry after reconnect.",
                )
                .with_retryable(true),
                close_after: false,
            }];
        }

        // RULE-036 secret scan on every inbound control payload.
        if let Err(err) = enforce_no_secrets(method, &params_val) {
            self.audit.record(AuditLog::build_entry(
                now_unix_ms(),
                Some(req_id),
                method,
                None,
                None,
                peer.pid,
                peer.pidversion,
                peer.code_signing
                    .as_ref()
                    .and_then(|c| c.signing_identifier.clone()),
                origin,
                "secret_rejected",
                ApprovalState::Denied,
                0,
                false,
                Some(ErrorCode::SecretRejected),
                0,
                None,
            ));
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err,
                close_after: false,
            }];
        }

        // PTY-ancestry check for hub mutations.
        if is_pty_descendant_blocked(origin, method, None) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::PtyAncestryDenied,
                    "PTY descendant is blocked from privileged hub mutations.",
                ),
                close_after: false,
            }];
        }

        match method {
            "hello" => vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(ErrorCode::Conflict, "hello already completed."),
                close_after: false,
            }],
            "register" => {
                if role != Some(PeerRole::Product) {
                    return vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: ErrorObject::new(
                            ErrorCode::Unauthorized,
                            "Only peers with hello role='product' may register a service.",
                        ),
                        close_after: false,
                    }];
                }
                self.handle_register(conn_id, req_id, params_val, peer, instance_id, now)
            }
            "abilities.get" => self.handle_abilities_get(conn_id, req_id, params_val),
            "health.get" => self.handle_health_get(conn_id, req_id, params_val, now),
            "theme.set" => self.handle_theme_set(conn_id, req_id, params_val, all_conns),
            "config.get" => self.handle_config_get(conn_id, req_id, params_val, origin),
            "state.publish" => self.handle_state_publish_req(conn_id, req_id, params_val, role),
            "state.get" => self.handle_state_get(conn_id, req_id, params_val, origin),
            "state.watch" => self.handle_state_watch(conn_id, req_id, params_val, peer, origin),
            "event.subscribe" => {
                self.handle_event_subscribe(conn_id, req_id, params_val, peer, origin, true)
            }
            "event.unsubscribe" => {
                self.handle_event_subscribe(conn_id, req_id, params_val, peer, origin, false)
            }
            "command.invoke" => self.handle_command_invoke(
                conn_id,
                req_id,
                params_val,
                peer,
                origin,
                rate_limiter,
                all_conns,
                now,
            ),
            "update.status" => self.handle_update_status(conn_id, req_id, params_val),
            "update.check" => self.handle_update_check(conn_id, req_id, params_val),
            "update.prepare" => self.handle_update_prepare(conn_id, req_id, params_val),
            "update.drain" => self.handle_update_drain(conn_id, req_id, params_val),
            "update.apply" => self.handle_update_apply(
                conn_id,
                req_id,
                params_val,
                peer,
                origin,
                rate_limiter,
                all_conns,
                now,
            ),
            _ => vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::MethodNotFound,
                    format!("Unknown owo-ctl/v1 method '{method}'."),
                ),
                close_after: false,
            }],
        }
    }

    /// Routes an inbound `notify` frame (`health.report`, `state.publish`, `event.emit`,
    /// `update.readiness`), enforcing draining, rate limiting, live PTY ancestry, and `RULE-036`.
    #[allow(clippy::too_many_arguments)]
    pub fn route_notify(
        &mut self,
        conn_id: ConnId,
        method: &str,
        params: Map<String, Value>,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
        rate_limiter: &mut PeerRateLimiter,
        now: Instant,
    ) -> Vec<RouteAction> {
        if self.draining || !rate_limiter.allow_request(now) {
            return Vec::new();
        }
        let mux_pids = self.registry.registered_mux_pids();
        let is_pty =
            *origin == CallerOrigin::PtyDescendant || is_pid_descendant_of_any(peer.pid, &mux_pids);
        if is_pty {
            return Vec::new();
        }
        let params_val = Value::Object(params.clone());
        if enforce_no_secrets(method, &params_val).is_err() {
            return Vec::new();
        }
        match method {
            "health.report" => {
                if let Ok(rep) = serde_json::from_value::<HealthReportParams>(params_val)
                    && rep.validate().is_ok()
                    && self.registry.service_for_conn(conn_id) == Some(rep.service_id.as_str())
                {
                    self.updates
                        .upsert_registered(&rep.service_id, &rep.version);
                    self.health.update(rep, now);
                }
                Vec::new()
            }
            "update.readiness" => {
                if let Ok(rd) = serde_json::from_value::<UpdateReadinessParams>(params_val)
                    && rd.validate().is_ok()
                    && self.registry.service_for_conn(conn_id) == Some(rd.service_id.as_str())
                {
                    self.updates
                        .set_readiness(&rd.service_id, rd.readiness, rd.busy_reason);
                }
                Vec::new()
            }
            "state.publish" => self.handle_state_publish_notify(conn_id, params_val),
            "event.emit" => {
                let raw_bytes = serde_json::to_vec(&params_val).unwrap_or_default();
                if raw_bytes.len() > MAX_EVENT_PAYLOAD_BYTES {
                    return Vec::new();
                }
                if let Ok(ev) = serde_json::from_value::<EventEmitParams>(params_val)
                    && ev.validate().is_ok()
                    && self.registry.service_for_conn(conn_id) == Some(ev.source_service.as_str())
                {
                    // Enforce strict topic namespace ownership & hub-reserved prefixes (`SPEC.md` §6.7).
                    let owned_prefix = format!("{}.", ev.source_service);
                    if !ev.topic.starts_with(&owned_prefix)
                        || ev.topic.starts_with("ctl.")
                        || ev.topic.starts_with("registry.")
                        || ev.topic.starts_with("config.")
                    {
                        return Vec::new();
                    }
                    let policy = load_mcp_policy(&self.config_dir).ok();
                    let targets: Vec<ConnId> = self
                        .events
                        .matching_subscribers_filtered(&ev.topic, |orig, pid| {
                            is_peer_visible_for_service(
                                policy.as_ref(),
                                &ev.source_service,
                                orig,
                                pid,
                                &mux_pids,
                            )
                        })
                        .into_iter()
                        .filter(|&id| id != conn_id)
                        .collect();
                    if !targets.is_empty() {
                        return vec![RouteAction::BroadcastNotify {
                            targets,
                            method: "event.emit".into(),
                            params,
                            coalesce: EventCoalesceKey::None,
                        }];
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn record_protocol_audit(
        &mut self,
        req_id: u64,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
        incompatible: bool,
        service_id: Option<&str>,
    ) {
        let (decision, approval_state, error_code) = if incompatible {
            (
                "protocol_incompatible",
                ApprovalState::Denied,
                Some(ErrorCode::UnsupportedVersion),
            )
        } else {
            ("protocol_outdated", ApprovalState::Direct, None)
        };
        self.audit.record(AuditLog::build_entry(
            now_unix_ms(),
            Some(req_id),
            "hello",
            service_id.map(str::to_owned),
            None,
            peer.pid,
            peer.pidversion,
            peer.code_signing
                .as_ref()
                .and_then(|c| c.signing_identifier.clone()),
            origin,
            decision,
            approval_state,
            0,
            false,
            error_code,
            0,
            None,
        ));
    }

    fn build_unsupported_version_error(&self, data: &UnsupportedVersionData) -> ErrorObject {
        let mut err_obj = CtlError::UnsupportedVersion(data.clone()).to_error_object();
        let hint = format!(
            "Run `{}` to align owo-ctl protocol version (client {} vs server {}..={}).",
            data.upgrade_cmd, data.client_version, data.server_min_version, data.server_version
        );
        let mut map = err_obj.data.unwrap_or_default();
        map.insert("upgrade_hint".into(), Value::String(hint));
        err_obj.data = Some(map);
        err_obj
    }

    fn reject_unsupported_version(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        peer: &VerifiedPeer,
        service_id: Option<&str>,
        data: UnsupportedVersionData,
    ) -> Vec<RouteAction> {
        let safe_service_id = service_id.filter(|s| is_valid_service_id(s));
        self.record_protocol_audit(req_id, peer, &peer.origin, true, safe_service_id);
        vec![RouteAction::ReplyErr {
            conn_id,
            req_id,
            error: self.build_unsupported_version_error(&data),
            close_after: true,
        }]
    }

    fn handle_hello(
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

    fn handle_register(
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
        let _ = self.ability_cache.write_product(&prod);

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

    fn handle_abilities_get(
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

    fn handle_health_get(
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

    fn handle_theme_set(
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
        let _ = self.config_store.reload();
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

    fn handle_event_subscribe(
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

        if subscribe && *origin == CallerOrigin::AgentMcp {
            let policy = load_mcp_policy(&self.config_dir).ok();
            for topic in &params.topics {
                let owning_svc = topic_owning_service(topic);
                if !is_service_visible(policy.as_ref(), owning_svc, origin) {
                    return vec![RouteAction::ReplyErr {
                        conn_id,
                        req_id,
                        error: ErrorObject::new(
                            ErrorCode::PolicyDenied,
                            format!("Topic '{topic}' is denied by mcp-policy.toml for AgentMcp."),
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

    fn build_state_delta_broadcast(&self, delta: &StateDeltaParams) -> Option<RouteAction> {
        let policy = load_mcp_policy(&self.config_dir).ok();
        let mux_pids = self.registry.registered_mux_pids();
        let targets =
            self.state_table
                .matching_watchers(&delta.service_id, &delta.key, |orig, pid, svc| {
                    is_peer_visible_for_service(policy.as_ref(), svc, orig, pid, &mux_pids)
                });
        if targets.is_empty() {
            return None;
        }
        let Value::Object(map) = serde_json::to_value(delta).ok()? else {
            return None;
        };
        Some(RouteAction::BroadcastNotify {
            targets,
            method: "state.delta".into(),
            params: map,
            coalesce: EventCoalesceKey::StateDelta {
                service_id: delta.service_id.clone(),
                key: delta.key.clone(),
            },
        })
    }

    fn apply_state_publish(
        &mut self,
        conn_id: ConnId,
        params_val: Value,
    ) -> Result<(u64, bool, u64, Option<StateDeltaParams>), ErrorObject> {
        let Some(registered_svc) = self.registry.service_for_conn(conn_id).map(str::to_owned)
        else {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "Only a registered product connection may publish to StateTable.",
            ));
        };

        let is_tombstone = params_val.get("payload") == Some(&Value::Null)
            || params_val.get("removed") == Some(&Value::Bool(true));

        let ts_ms = now_unix_ms();
        if is_tombstone {
            let service_id = params_val
                .get("service_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErrorObject::new(ErrorCode::InvalidParams, "missing service_id for tombstone")
                })?;
            let key = params_val
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErrorObject::new(ErrorCode::InvalidParams, "missing key for tombstone")
                })?;
            if !is_valid_service_id(service_id) || !is_valid_state_key(key) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "invalid service_id or state key for tombstone",
                ));
            }
            if service_id != registered_svc {
                return Err(ErrorObject::new(
                    ErrorCode::Unauthorized,
                    "state.publish service_id must match the caller's registered service_id.",
                ));
            }
            if let Some((rev, delta)) = self.state_table.remove_key(service_id, key, ts_ms) {
                return Ok((rev, true, ts_ms, Some(delta)));
            }
            return Ok((self.state_table.rev(), false, ts_ms, None));
        }

        let params: StatePublishParams = serde_json::from_value(params_val).map_err(|e| {
            ErrorObject::new(
                ErrorCode::InvalidParams,
                format!("invalid state.publish params: {e}"),
            )
        })?;
        params.validate().map_err(|e| e.to_error_object())?;
        if params.service_id != registered_svc {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "state.publish service_id must match the caller's registered service_id.",
            ));
        }

        let (rev, delta) = self.state_table.publish(
            params.service_id,
            params.key,
            params.summary_state,
            params.payload,
            ts_ms,
        )?;
        Ok((rev, false, ts_ms, Some(delta)))
    }

    fn handle_state_publish_req(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        role: Option<PeerRole>,
    ) -> Vec<RouteAction> {
        if role != Some(PeerRole::Product) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::Unauthorized,
                    "Only authenticated product peers may call state.publish.",
                ),
                close_after: false,
            }];
        }
        match self.apply_state_publish(conn_id, params_val) {
            Ok((rev, removed, updated_at_unix_ms, maybe_delta)) => {
                let mut result = Map::new();
                result.insert("published".into(), Value::Bool(true));
                result.insert("rev".into(), Value::from(rev));
                result.insert("removed".into(), Value::Bool(removed));
                result.insert("updated_at_unix_ms".into(), Value::from(updated_at_unix_ms));
                let mut actions = vec![RouteAction::ReplyOk {
                    conn_id,
                    req_id,
                    result,
                }];
                if let Some(delta) = maybe_delta
                    && let Some(bcast) = self.build_state_delta_broadcast(&delta)
                {
                    actions.push(bcast);
                }
                actions
            }
            Err(error) => vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error,
                close_after: false,
            }],
        }
    }

    fn handle_state_publish_notify(
        &mut self,
        conn_id: ConnId,
        params_val: Value,
    ) -> Vec<RouteAction> {
        if let Ok((_, _, _, Some(delta))) = self.apply_state_publish(conn_id, params_val)
            && let Some(bcast) = self.build_state_delta_broadcast(&delta)
        {
            return vec![bcast];
        }
        Vec::new()
    }

    fn handle_state_get(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: StateGetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid state.get params: {e}"),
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

        let policy = if *origin == CallerOrigin::AgentMcp {
            load_mcp_policy(&self.config_dir).ok()
        } else {
            None
        };
        let entries =
            self.state_table
                .snapshot(params.service_id.as_deref(), params.key.as_deref(), |svc| {
                    is_service_visible(policy.as_ref(), svc, origin)
                });
        let reply = StateGetResult { entries };
        let val = serde_json::to_value(&reply).unwrap_or(Value::Null);
        if let Err(secret_err) = enforce_no_secrets("state.get", &val) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: secret_err,
                close_after: false,
            }];
        }
        let result_map = match val {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    fn handle_state_watch(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: StateWatchParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid state.watch params: {e}"),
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

        let policy = if *origin == CallerOrigin::AgentMcp {
            load_mcp_policy(&self.config_dir).ok()
        } else {
            None
        };
        let snapshot =
            self.state_table
                .snapshot(params.service_id.as_deref(), params.key.as_deref(), |svc| {
                    is_service_visible(policy.as_ref(), svc, origin)
                });
        let reply = StateWatchResult {
            subscribed: true,
            snapshot,
        };
        let val = serde_json::to_value(&reply).unwrap_or(Value::Null);
        if let Err(secret_err) = enforce_no_secrets("state.watch", &val) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: secret_err,
                close_after: false,
            }];
        }
        if let Err(err) = self.state_table.add_watch(
            conn_id,
            origin.clone(),
            peer.pid,
            StateWatchFilter {
                service_id: params.service_id,
                key: params.key,
            },
        ) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err,
                close_after: false,
            }];
        }
        let result_map = match val {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    fn handle_config_get(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: ConfigGetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid config.get params: {e}"),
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

        let owning_svc = config_file_owning_service(&params.file);
        if *origin == CallerOrigin::AgentMcp {
            let policy = load_mcp_policy(&self.config_dir).ok();
            if !is_service_visible(policy.as_ref(), "config", origin)
                || !is_service_visible(policy.as_ref(), owning_svc, origin)
            {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "Access to '{}' is denied by mcp-policy.toml for AgentMcp.",
                            params.file
                        ),
                    ),
                    close_after: false,
                }];
            }
        }

        let effective = match self.config_store.current() {
            Ok(eff) => eff,
            Err(err) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InternalError,
                        format!("failed to read LKG config snapshot: {err}"),
                    ),
                    close_after: false,
                }];
            }
        };
        let config_val: Value = match params.file.as_str() {
            "owo.toml" => json!({
                "active_profile": effective.active_profile,
                "resolved_mcp_profile": effective.resolved_mcp_profile,
                "theme": effective.theme,
                "hotkeys": effective.hotkeys,
                "owo": effective.owo,
            }),
            "mcp-policy.toml" => {
                serde_json::to_value(&effective.mcp_policy).unwrap_or_else(|_| json!({}))
            }
            other => {
                if let Some(cfg_file) = OwoConfigFile::from_name(other)
                    && let Some(slug) = cfg_file.component_id()
                    && has_schema_for(&cfg_file)
                {
                    effective
                        .components
                        .get(slug)
                        .cloned()
                        .unwrap_or_else(|| json!({}))
                } else {
                    let path = self.config_dir.join(other);
                    match std::fs::symlink_metadata(&path) {
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => json!({}),
                        Err(err) => {
                            return vec![RouteAction::ReplyErr {
                                conn_id,
                                req_id,
                                error: ErrorObject::new(
                                    ErrorCode::PolicyDenied,
                                    format!("refused to inspect '{other}': {err}"),
                                ),
                                close_after: false,
                            }];
                        }
                        Ok(_) => match read_secure_string(&path) {
                            Ok((raw, _)) => match raw.parse::<toml_edit::DocumentMut>() {
                                Ok(doc) => match toml_doc_to_json(&doc, other) {
                                    Ok(val) => val,
                                    Err(err) => {
                                        return vec![RouteAction::ReplyErr {
                                            conn_id,
                                            req_id,
                                            error: ErrorObject::new(
                                                ErrorCode::InvalidParams,
                                                format!("failed to convert '{other}': {err}"),
                                            ),
                                            close_after: false,
                                        }];
                                    }
                                },
                                Err(err) => {
                                    return vec![RouteAction::ReplyErr {
                                        conn_id,
                                        req_id,
                                        error: ErrorObject::new(
                                            ErrorCode::InvalidParams,
                                            format!("malformed TOML in '{other}': {err}"),
                                        ),
                                        close_after: false,
                                    }];
                                }
                            },
                            Err(err) => {
                                return vec![RouteAction::ReplyErr {
                                    conn_id,
                                    req_id,
                                    error: ErrorObject::new(
                                        ErrorCode::PolicyDenied,
                                        format!("refused insecure or symlinked '{other}': {err}"),
                                    ),
                                    close_after: false,
                                }];
                            }
                        },
                    }
                }
            }
        };

        if let Err(secret_err) = enforce_no_secrets("config.get", &config_val) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: secret_err,
                close_after: false,
            }];
        }

        let config_map = match config_val {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        let (generation, blake3) =
            if let Some((gen_num, hash)) = self.config_gen.file_meta(&params.file) {
                (gen_num, hash.to_owned())
            } else {
                let bytes = serde_json::to_vec(&config_map).unwrap_or_default();
                (
                    self.config_gen.config_rev,
                    blake3::hash(&bytes).to_hex().to_string(),
                )
            };

        let reply = ConfigGetResult {
            file: params.file,
            generation,
            blake3,
            config: config_map,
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

    #[allow(clippy::too_many_arguments)]
    fn handle_command_invoke(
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
        let params: CommandInvokeParams = match serde_json::from_value(params_val) {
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

        // Step 3: Peer origin & PTY-ancestry gate.
        if is_pty_descendant_blocked(origin, "command.invoke", Some(service_id)) {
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

        // Step 1: Resolve target product and CommandSpec.
        let Some(target_prod) = self.registry.get(service_id) else {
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

    fn handle_update_status(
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

    fn handle_update_check(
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

    fn handle_update_prepare(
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

    fn handle_update_drain(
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
    fn handle_update_apply(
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

        match self.updater.plan_and_evaluate_apply(
            &self.updates,
            &params,
            origin,
            approval_satisfied,
        ) {
            Ok((reply, should_self_drain)) => {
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

    #[allow(clippy::too_many_arguments)]
    fn record_invoke_denial(
        &mut self,
        req_id: u64,
        service_id: &str,
        command: &str,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
        decision: &str,
        code: ErrorCode,
    ) {
        self.audit.record(AuditLog::build_entry(
            now_unix_ms(),
            Some(req_id),
            "command.invoke",
            Some(service_id.to_owned()),
            Some(command.to_owned()),
            peer.pid,
            peer.pidversion,
            peer.code_signing
                .as_ref()
                .and_then(|c| c.signing_identifier.clone()),
            origin,
            decision,
            ApprovalState::Denied,
            0,
            false,
            Some(code),
            0,
            None,
        ));
    }
}

/// Fail-closed policy decision for a `command.invoke` request (`OWOD.md` §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    PromptUser { high_risk: bool },
    Deny(String),
}

fn is_pid_descendant_of_any(pid: i32, mux_pids: &[i32]) -> bool {
    mux_pids.iter().any(|&mux_pid| {
        pid != mux_pid && owo_ctl::is_pid_descendant_of(pid, mux_pid).unwrap_or(true)
    })
}

/// Loads and schema-validates `~/.config/owo/mcp-policy.toml` (`0600`, no symlinks).
///
/// Missing `mcp-policy.toml` (`NotFound`) resolves to default-open [`McpPolicyConfig::default_open_allow_all`].
/// Existing malformed, symlinked, or insecurely permissioned (`!= 0600`) files fail closed (`Err`).
pub fn load_mcp_policy(config_dir: &Path) -> Result<McpPolicyConfig, &'static str> {
    let policy_file = OwoConfigFile::mcp_policy();
    let policy_path = config_dir.join(policy_file.filename());
    let (raw, _) = match read_secure_string(&policy_path) {
        Ok(v) => v,
        Err(ConfigError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(McpPolicyConfig::default_open_allow_all());
        }
        Err(_) => {
            return Err(
                "mcp-policy.toml is symlinked or insecurely permissioned (fail-closed to deny).",
            );
        }
    };
    parse_and_validate_toml(&policy_file, &raw)
        .ok()
        .and_then(|(_, val)| serde_json::from_value(val).ok())
        .ok_or("mcp-policy.toml failed schema validation (fail-closed to deny).")
}

/// Pure policy visibility check using a pre-loaded `mcp-policy.toml` snapshot.
#[must_use]
pub fn is_service_visible(
    policy: Option<&McpPolicyConfig>,
    service_id: &str,
    origin: &CallerOrigin,
) -> bool {
    match origin {
        CallerOrigin::PtyDescendant => false,
        CallerOrigin::AgentMcp => {
            policy.is_some_and(|pol| pol.effective_tier(service_id, None) != PolicyTier::Off)
        }
        _ => true,
    }
}

/// Checks both pre-loaded `mcp-policy.toml` visibility and live PTY-ancestry against `mux_pids`.
#[must_use]
fn is_peer_visible_for_service(
    policy: Option<&McpPolicyConfig>,
    service_id: &str,
    origin: &CallerOrigin,
    pid: i32,
    mux_pids: &[i32],
) -> bool {
    if is_pid_descendant_of_any(pid, mux_pids) {
        return false;
    }
    is_service_visible(policy, service_id, origin)
}

/// Maps an event topic pattern or concrete topic to its policy-owning `service_id`.
#[must_use]
pub fn topic_owning_service(topic: &str) -> &str {
    if topic == "theme.changed" || topic == "config.owo.changed" {
        return "config";
    }
    if topic == "config.mcp-policy.changed" {
        return "control";
    }
    if let Some(rest) = topic.strip_prefix("config.") {
        let svc = rest.split('.').next().unwrap_or("config");
        return if svc == "*" || svc.is_empty() {
            "config"
        } else {
            svc
        };
    }
    if topic.starts_with("ctl.") || topic.starts_with("registry.") {
        return "control";
    }
    topic.split('.').next().unwrap_or("control")
}

/// Maps a `<name>.toml` config filename to its policy-owning `service_id`.
#[must_use]
pub fn config_file_owning_service(file: &str) -> &str {
    match file {
        "owo.toml" => "config",
        "mcp-policy.toml" => "control",
        other => other.strip_suffix(".toml").unwrap_or("config"),
    }
}

/// Evaluates `~/.config/owo/mcp-policy.toml` against `service_id` and `CommandSpec`.
///
/// Absent `mcp-policy.toml` resolves to `PolicyTier::Allow`. Existing malformed, symlinked, or
/// group/world-accessible `mcp-policy.toml` fails closed to `PolicyDecision::Deny`.
#[must_use]
pub fn evaluate_mcp_policy(
    config_dir: &Path,
    service_id: &str,
    spec: &CommandSpec,
    _origin: &CallerOrigin,
) -> PolicyDecision {
    let parsed = match load_mcp_policy(config_dir) {
        Ok(p) => p,
        Err(msg) => return PolicyDecision::Deny(msg.into()),
    };

    let high_risk = matches!(spec.risk_tier, RiskTier::Privileged | RiskTier::Physical);
    let action = spec
        .name
        .split_once('.')
        .map_or(spec.name.as_str(), |(_, a)| a);

    // Per-action overrides take precedence over service tier (`mcp-policy.schema.json`).
    if let Some(decision) = parsed.effective_action_override(service_id, action, None) {
        return match decision {
            ActionDecision::Deny => PolicyDecision::Deny(format!(
                "Command '{}' is denied by per-action rule in mcp-policy.toml.",
                spec.name
            )),
            ActionDecision::PromptUser => PolicyDecision::PromptUser { high_risk },
            ActionDecision::Allow => PolicyDecision::Allow,
        };
    }

    let tier = parsed.effective_tier(service_id, None);
    let safety_kill_switch = !spec.requires_approval
        && owo_cli::discovery::is_allowed_safety_kill_switch(service_id, action, false, high_risk);

    // `PolicyTier::Off` (`deny`) blocks ALL actions, including safety kill-switches.
    if tier == PolicyTier::Off {
        return PolicyDecision::Deny(format!(
            "Service '{service_id}' is disabled ('deny') in mcp-policy.toml."
        ));
    }
    if safety_kill_switch {
        return PolicyDecision::Allow;
    }
    match tier {
        PolicyTier::Off => unreachable!(),
        PolicyTier::ReadOnly => {
            if spec.risk_tier != RiskTier::ReadOnly {
                PolicyDecision::Deny(format!(
                    "Command '{}' requires write/privileged access, denied under 'read-only' policy.",
                    spec.name
                ))
            } else {
                PolicyDecision::Allow
            }
        }
        PolicyTier::PromptUser => PolicyDecision::PromptUser { high_risk },
        PolicyTier::Allow => {
            let is_write = spec.risk_tier != RiskTier::ReadOnly;
            let is_physical = spec.risk_tier == RiskTier::Physical;
            if parsed.requires_opt_in_approval(service_id, is_write, is_physical) {
                PolicyDecision::PromptUser { high_risk }
            } else {
                PolicyDecision::Allow
            }
        }
    }
}

/// Validates `arguments` against `CommandSpec.input_schema` (Draft 2020-12 subset: `type`,
/// `required`, `properties`, `additionalProperties`, `enum`).
pub fn validate_against_input_schema(arguments: &Value, schema: &Value) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };
    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str)
        && !json_matches_type(arguments, expected_type)
    {
        return Err(format!(
            "arguments failed input_schema: expected type '{expected_type}'"
        ));
    }
    if let Some(allowed_enum) = schema_obj.get("enum").and_then(Value::as_array)
        && !allowed_enum.contains(arguments)
    {
        return Err("arguments failed input_schema: value not in enum".into());
    }
    if let Some(args_obj) = arguments.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(key) = req.as_str()
                    && !args_obj.contains_key(key)
                {
                    return Err(format!(
                        "arguments failed input_schema: missing required field '{key}'"
                    ));
                }
            }
        }
        let props = schema_obj.get("properties").and_then(Value::as_object);
        let disallow_additional = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);
        for (k, v) in args_obj {
            if let Some(prop_map) = props {
                if let Some(prop_schema) = prop_map.get(k) {
                    validate_against_input_schema(v, prop_schema)?;
                } else if disallow_additional {
                    return Err(format!(
                        "arguments failed input_schema: unknown field '{k}'"
                    ));
                }
            } else if disallow_additional {
                return Err(format!(
                    "arguments failed input_schema: unknown field '{k}'"
                ));
            }
        }
    }
    Ok(())
}

fn json_matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    }
}

/// Tracks an in-flight forwarded `command.invoke` request waiting for a product's `ResOk`/`ResErr`.
#[derive(Debug, Clone)]
pub struct PendingForward {
    pub caller_conn_id: ConnId,
    pub caller_req_id: u64,
    pub caller_peer: VerifiedPeer,
    pub caller_origin: CallerOrigin,
    pub target_conn_id: ConnId,
    pub target_service_id: String,
    pub command: String,
    pub approval_state: ApprovalState,
    pub started_at: Instant,
    pub deadline: Instant,
}

/// Tracks in-flight daemon-to-product forwarded RPCs keyed by `(target_conn_id, daemon_req_id)`.
#[derive(Debug, Default)]
pub struct PendingForwards {
    entries: HashMap<(ConnId, u64), PendingForward>,
}

impl PendingForwards {
    /// Inserts a newly forwarded request.
    pub fn insert(&mut self, daemon_req_id: u64, fwd: PendingForward) {
        self.entries
            .insert((fwd.target_conn_id, daemon_req_id), fwd);
    }

    /// Removes and returns the pending entry matching `(target_conn_id, daemon_req_id)`.
    pub fn take(&mut self, target_conn_id: ConnId, daemon_req_id: u64) -> Option<PendingForward> {
        self.entries.remove(&(target_conn_id, daemon_req_id))
    }

    /// Removes all pending forwards targeting `target_conn_id` (when that product disconnects).
    pub fn drain_for_target(&mut self, target_conn_id: ConnId) -> Vec<PendingForward> {
        let keys: Vec<(ConnId, u64)> = self
            .entries
            .keys()
            .copied()
            .filter(|&(c, _)| c == target_conn_id)
            .collect();
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(v) = self.entries.remove(&k) {
                out.push(v);
            }
        }
        out
    }

    /// Drains all timed-out forwards as of `now`.
    pub fn drain_expired(&mut self, now: Instant) -> Vec<PendingForward> {
        let keys: Vec<(ConnId, u64)> = self
            .entries
            .iter()
            .filter_map(|(&k, v)| if now >= v.deadline { Some(k) } else { None })
            .collect();
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(v) = self.entries.remove(&k) {
                out.push(v);
            }
        }
        out
    }

    /// Returns count of currently in-flight forwards.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no forwards are in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Helper to compute deadline from `timeout_ms`.
    #[must_use]
    pub fn deadline(now: Instant, timeout_ms: u64) -> Instant {
        now + Duration::from_millis(timeout_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn sample_spec(name: &str, risk_tier: RiskTier, requires_approval: bool) -> CommandSpec {
        let input_schema = match json!({
            "type": "object",
            "required": ["id"],
            "properties": { "id": { "type": "string" } },
            "additionalProperties": false
        }) {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        let output_schema = match json!({ "type": "object" }) {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        CommandSpec {
            name: name.into(),
            description: "test command".into(),
            input_schema,
            output_schema,
            risk_tier,
            requires_approval,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        }
    }

    #[test]
    fn input_schema_validator_checks_required_types_and_additional_properties() {
        let spec = sample_spec("mux.focus", RiskTier::Write, false);
        let schema = Value::Object(spec.input_schema.clone());
        assert!(validate_against_input_schema(&json!({ "id": "s1" }), &schema).is_ok());
        assert!(validate_against_input_schema(&json!({}), &schema).is_err());
        assert!(validate_against_input_schema(&json!({ "id": 123 }), &schema).is_err());
        assert!(
            validate_against_input_schema(&json!({ "id": "s1", "extra": true }), &schema).is_err()
        );
    }

    #[test]
    fn mcp_policy_default_open_on_missing_and_fail_closed_on_malformed_or_0644_file() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(format!("owo-pol-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = owo_config::ensure_secure_dir(&dir);
        let spec = sample_spec("speak.health", RiskTier::ReadOnly, false);

        // Missing file -> default-open Allow (including privileged actions).
        assert_eq!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );
        let priv_spec = sample_spec("control.wipe", RiskTier::Privileged, true);
        assert_eq!(
            evaluate_mcp_policy(&dir, "control", &priv_spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );

        // 0644 world-readable policy file -> fail-closed Deny.
        let pol_path = dir.join("mcp-policy.toml");
        let _ = fs::write(&pol_path, owo_config::DEFAULT_MCP_POLICY_TOML);
        let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o644));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));

        // Corrupt TOML -> fail-closed Deny.
        let _ = fs::write(
            &pol_path,
            "schema_version = 1\ndefault_action = \"bogus\"\n",
        );
        let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o600));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));

        // Symlinked mcp-policy.toml -> fail-closed Deny.
        let target_path = dir.join("real-policy.toml");
        let _ = fs::write(&target_path, owo_config::DEFAULT_MCP_POLICY_TOML);
        let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_file(&pol_path);
        let _ = std::os::unix::fs::symlink(&target_path, &pol_path);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        let _ = fs::remove_file(&pol_path);

        // Proper 0600 opt-in policy: speak=deny -> Deny; config=read-only -> Allow read / Deny write;
        // control=prompt-user -> PromptUser; per-action override wins over service tier.
        let opt_in = r#"schema_version = 1
default_action = "allow"

[services.speak]
mode = "deny"

[services.config]
mode = "read-only"

[services.control]
mode = "prompt-user"

[actions]
owo_control_ping = "allow"
"#;
        let _ = fs::write(&pol_path, opt_in);
        let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o600));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        let cfg_ro = sample_spec("config.get", RiskTier::ReadOnly, false);
        assert_eq!(
            evaluate_mcp_policy(&dir, "config", &cfg_ro, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );
        let cfg_write = sample_spec("config.set", RiskTier::Write, false);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "config", &cfg_write, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "control", &priv_spec, &CallerOrigin::AgentMcp),
            PolicyDecision::PromptUser { high_risk: true }
        ));
        let ctrl_ping = sample_spec("control.ping", RiskTier::ReadOnly, false);
        assert_eq!(
            evaluate_mcp_policy(&dir, "control", &ctrl_ping, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_policy_allows_room_safety_kill_switches_under_read_only_and_prompt_user_but_not_deny() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(format!("owo-pol-safety-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = owo_config::ensure_secure_dir(&dir);
        let pol_path = dir.join("mcp-policy.toml");

        let write_policy = |mode: &str| {
            let body = format!(
                "schema_version = 1\ndefault_action = \"deny\"\n[services.room]\nmode = \"{mode}\"\n[services.config]\nmode = \"read-only\"\n[services.harness]\nmode = \"read-only\"\n[services.speak]\nmode = \"read-only\"\n"
            );
            let _ = fs::write(&pol_path, body);
            let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o600));
        };

        let kill_switches = [
            "room.stop_room",
            "room.stop",
            "room.kick_peer",
            "room.reject_knock",
            "room.revoke_terminal_share",
            "room.mute_local",
        ];
        let gated_writes = ["room.start_room", "room.admit_peer", "room.share_terminal"];

        // 1. Under read-only: kill-switches execute immediately; non-kill-switch writes denied.
        write_policy("read-only");
        for cmd in kill_switches {
            let spec = sample_spec(cmd, RiskTier::Write, false);
            assert_eq!(
                evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                PolicyDecision::Allow,
                "{cmd} should bypass read-only as AllowSafety"
            );
        }
        for cmd in gated_writes {
            let spec = sample_spec(cmd, RiskTier::Write, true);
            assert!(
                matches!(
                    evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                    PolicyDecision::Deny(_)
                ),
                "{cmd} must remain denied under read-only"
            );
        }
        // Even a kill-switch name marked requires_approval=true or Privileged MUST NOT bypass.
        let priv_ks = sample_spec("room.stop_room", RiskTier::Privileged, false);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "room", &priv_ks, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        let appr_ks = sample_spec("room.stop_room", RiskTier::Write, true);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "room", &appr_ks, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));

        // 2. Under prompt-user: kill-switches execute immediately; gated writes require approval.
        write_policy("prompt-user");
        for cmd in kill_switches {
            let spec = sample_spec(cmd, RiskTier::Write, false);
            assert_eq!(
                evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                PolicyDecision::Allow,
                "{cmd} should bypass prompt-user as AllowSafety"
            );
        }
        for cmd in gated_writes {
            let spec = sample_spec(cmd, RiskTier::Write, true);
            assert_eq!(
                evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                PolicyDecision::PromptUser { high_risk: false },
                "{cmd} must stay gated behind Pillar 5 approval under prompt-user"
            );
        }

        // 3. Under deny: ALL actions denied, including safety kill-switches.
        write_policy("deny");
        for cmd in kill_switches {
            let spec = sample_spec(cmd, RiskTier::Write, false);
            assert!(
                matches!(
                    evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                    PolicyDecision::Deny(_)
                ),
                "{cmd} must be denied when services.room.mode = deny"
            );
        }

        // 4. config / harness / speak never receive safety bypass.
        for svc in ["config", "harness", "speak"] {
            let spec = sample_spec(&format!("{svc}.stop_room"), RiskTier::Write, false);
            assert!(
                matches!(
                    evaluate_mcp_policy(&dir, svc, &spec, &CallerOrigin::AgentMcp),
                    PolicyDecision::Deny(_)
                ),
                "{svc} must never get safety kill-switch bypass"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
