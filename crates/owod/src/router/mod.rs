//! Unified `owo-ctl/v1` method router, `CommandSpec.input_schema` validator, and fail-closed
//! `mcp-policy.toml` evaluator (`OWOD.md` §3.3).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use owo_config::{
    DiscoveredManifest, LkgConfigStore, default_component_share_dirs, default_manifest_app_dirs,
    discover_component_manifests_in_dirs, sync_manifest_schemas,
};
use owo_ctl::{
    CallerOrigin, CtlError, ErrorCode, ErrorObject, EventEmitParams, HealthReportParams,
    HubDrainingReason, MAX_EVENT_PAYLOAD_BYTES, OwoLogger, PeerRole, ProtocolCompat, ServerConfig,
    UnsupportedVersionData, UpdateReadinessParams, VerifiedPeer, is_valid_service_id,
};
use serde_json::{Map, Value, json};

use crate::approvals::ApprovalEngine;
use crate::audit::{ApprovalState, AuditLog, enforce_no_secrets};
use crate::auth::is_pty_descendant_blocked;
use crate::lifecycle::{LiveUpdateTarget, UiCloseTarget};
use crate::limits::{EventCoalesceKey, PeerRateLimiter};
use crate::state::{
    AbilityCache, ConfigGeneration, ConnId, EventBus, HealthTable, PeerProtocolMeta, Registry,
    StateTable, UpdateInventory, now_unix_ms,
};
use crate::updater::UpdateOrchestrator;

mod handlers;
mod lifecycle;
mod pending;
mod policy;
mod state_config;
mod updates;

pub use pending::{PendingForward, PendingForwards};
pub(crate) use policy::is_peer_visible_for_service;
use policy::is_pid_descendant_of_any;
pub use policy::{
    PolicyDecision, config_file_owning_service, evaluate_mcp_policy, is_service_visible,
    load_mcp_policy, topic_owning_service, validate_against_input_schema,
};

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
    /// Cold-start an installed-but-stopped component and retry `command.invoke` once it registers.
    ColdStartAndRetryInvoke {
        conn_id: ConnId,
        req_id: u64,
        service_id: String,
        params_val: Value,
        manifest: DiscoveredManifest,
    },
    /// Cold-start a stopped component via its verified manifest `cold_start` metadata.
    ComponentStart {
        conn_id: ConnId,
        req_id: u64,
        service_id: String,
        manifest: DiscoveredManifest,
    },
    /// Stop or restart a running component (`lifecycle.quit` -> `SIGTERM` -> `NOTE_EXIT` -> optional relaunch).
    ComponentStopOrRestart {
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
    },
    /// Close UI surfaces across loopback session + connected peers (`lifecycle.close_windows` / `mux.close_ui_surface`).
    UiClose {
        conn_id: ConnId,
        req_id: u64,
        surface: Option<String>,
        all: Option<bool>,
        targets: Vec<UiCloseTarget>,
    },
    /// Execute live peer `update.apply` orchestration (`update.prepare -> update.drain -> swap -> relaunch -> health.get`).
    ExecuteLiveUpdateApply {
        conn_id: ConnId,
        req_id: u64,
        plan_id: String,
        order: Vec<String>,
        force: bool,
        targets: Vec<LiveUpdateTarget>,
    },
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
    pub logger: Option<Arc<OwoLogger>>,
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

        let mut state_table = StateTable::default();
        crate::logging::publish_initial_logging_state(&mut state_table, &config_store);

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
            state_table,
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
            logger: None,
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
        self.reload_config_store("router");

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
        self.reload_config_store("router");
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

            if change.file == "owo.toml" {
                self.handle_owo_toml_changed(
                    &change,
                    &params,
                    policy.as_ref(),
                    &mux_pids,
                    &handshaken_ids,
                    &mut actions,
                );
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

        // PTY-ancestry check for hub mutations (honors opt-in `deny_pty_descendants`).
        let policy = load_mcp_policy(&self.config_dir).ok();
        if is_pty_descendant_blocked(origin, method, None, policy.as_ref()) {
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
            "component.list" => self.handle_component_list(conn_id, req_id, params_val, origin),
            "component.start" | "component.stop" | "component.restart" => self
                .handle_component_action(
                    conn_id,
                    req_id,
                    method,
                    params_val,
                    peer,
                    origin,
                    rate_limiter,
                    all_conns,
                    now,
                ),
            "ui.close" => self.handle_ui_close(conn_id, req_id, params_val, origin),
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
            let deny_pty = load_mcp_policy(&self.config_dir)
                .map_or(true, |p| p.denies_pty_descendants("control"));
            if deny_pty {
                return Vec::new();
            }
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

    pub(super) fn record_protocol_audit(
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

    pub(super) fn reject_unsupported_version(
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

    pub(super) fn reload_config_store(&self, context: &str) {
        if let Err(err) = self.config_store.reload() {
            eprintln!("owod: config store reload failed ({context}): {err}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_invoke_denial(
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
