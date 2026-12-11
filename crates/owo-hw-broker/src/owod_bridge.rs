//! `owod` (`owo-ctl/v1`) bridge for `owo-hw-broker`:
//! - Registers `hardware`'s [`AbilityManifest`] on `owod.sock` (`hello` -> `register`)
//! - Publishes live USB CDC + Vial HID presence to `owod`'s `StateTable` (`state.publish`)
//! - Subscribes to `state.watch` and mirrors product-agnostic 6-state `SummaryState` onto the
//!   OwO Terminal AMOLED Buddy avatar (`idle | thinking | working | happy | alert | sleeping`)
//! - Handles forwarded `command.invoke` requests from `owod`

use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_ctl::{
    AbilityManifest, BackoffConfig, CAPABILITY_LIFECYCLE, ClientIdentity, CommandInvokeParams,
    CommandSpec, CtlClient, CtlError, Envelope, ErrorCode, ErrorObject, HelloParams,
    LifecycleCloseWindowsParams, LifecycleCloseWindowsResult, LifecycleQuitParams,
    LifecycleQuitResult, LogLevel, MAX_FRAME_BYTES, MAX_SUN_PATH_BYTES, MIN_PROTOCOL_VERSION,
    OwoLogger, PROTOCOL_NAME, PROTOCOL_VERSION, PeerAuthPolicy, PeerRole, PollInterest,
    ReconnectMachine, RegisterParams, RiskTier, StateDeltaParams, StateEntry, StatePublishParams,
    StateWatchParams, StateWatchResult, SummaryState, SurfaceSpec, UpdateDrainParams,
    UpdateDrainResult, UpdatePrepareParams, UpdatePrepareResult, read_frame, wait_ready,
    write_frame,
};
use serde_json::{Map, Value};

use crate::broker::{
    HARDWARE_SERVICE_NAME, HardwareBroker, HardwarePresence, is_approval_gated_hardware_action,
    safe_hardware_tools,
};
use crate::error::BrokerError;
use crate::serial::HardwareTransport;
use crate::vial::VialHidTransport;
use crate::viewer::{VIEWER_STATE_TABLE_KEY, ViewerStateV1};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const POLL_SLICE: Duration = Duration::from_millis(50);
const DEFAULT_PRESENCE_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Configuration for `owo-hw-broker`'s `owod.sock` (`owo-ctl/v1`) client bridge.
#[derive(Debug, Clone)]
pub struct OwodBridgeConfig {
    pub owod_socket_path: PathBuf,
    pub direct_socket_path: Option<PathBuf>,
    pub peer_policy: PeerAuthPolicy,
    pub presence_poll_interval: Duration,
}

impl OwodBridgeConfig {
    /// Creates a bridge config with production fail-closed peer authentication.
    #[must_use]
    pub fn new(owod_socket_path: PathBuf, direct_socket_path: Option<PathBuf>) -> Self {
        Self {
            owod_socket_path,
            direct_socket_path,
            peer_policy: PeerAuthPolicy::default(),
            presence_poll_interval: DEFAULT_PRESENCE_POLL_INTERVAL,
        }
    }
}

/// Applies an `owod` `("control", "logging")` `StateTable` payload to `logger` (or
/// [`OwoLogger::global()`]) using `services.hardware` -> `level` -> `info` precedence.
pub fn apply_logging_state_payload(
    payload: &Map<String, Value>,
    logger: Option<&OwoLogger>,
) -> Option<LogLevel> {
    let raw = payload
        .get("services")
        .and_then(Value::as_object)
        .and_then(|svcs| svcs.get(HARDWARE_SERVICE_NAME))
        .and_then(Value::as_str)
        .or_else(|| payload.get("level").and_then(Value::as_str))?;
    let parsed = raw.parse::<LogLevel>().ok()?;
    if let Some(target) = logger {
        target.set_level(parsed);
    } else if let Some(global) = OwoLogger::global() {
        global.set_level(parsed);
    }
    Some(parsed)
}

/// Maps a canonical `owo-ctl/v1` 6-state [`SummaryState`] to the OwO Terminal avatar state name.
#[must_use]
pub const fn summary_state_as_avatar(state: SummaryState) -> &'static str {
    match state {
        SummaryState::Idle => "idle",
        SummaryState::Thinking => "thinking",
        SummaryState::Working => "working",
        SummaryState::Happy => "happy",
        SummaryState::Alert => "alert",
        SummaryState::Sleeping => "sleeping",
        _ => "idle",
    }
}

const fn summary_state_priority(state: SummaryState) -> u8 {
    match state {
        SummaryState::Sleeping => 0,
        SummaryState::Idle => 1,
        SummaryState::Happy => 2,
        SummaryState::Thinking => 3,
        SummaryState::Working => 4,
        SummaryState::Alert => 5,
        _ => 1,
    }
}

/// Product-agnostic 6-state Buddy mirroring aggregator over `owod`'s `state.watch` stream.
///
/// Tracks `(service_id, key) -> SummaryState` for all non-`hardware` services and computes the
/// highest-priority active state (`Alert > Working > Thinking > Happy > Idle > Sleeping`).
#[derive(Debug, Default, Clone)]
pub struct BuddyMirrorState {
    entries: BTreeMap<(String, String), SummaryState>,
    last_mirrored: Option<SummaryState>,
}

impl BuddyMirrorState {
    /// Creates an empty Buddy mirror state tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes the current effective 6-state Buddy state across all watched products.
    #[must_use]
    pub fn effective_state(&self) -> SummaryState {
        self.entries
            .values()
            .copied()
            .max_by_key(|&s| summary_state_priority(s))
            .unwrap_or(SummaryState::Idle)
    }

    /// Replaces tracked entries from an initial `state.watch` snapshot and returns the new
    /// effective state if it changed (or on first non-empty snapshot).
    pub fn apply_snapshot(&mut self, snapshot: &[StateEntry]) -> Option<SummaryState> {
        self.entries.clear();
        for entry in snapshot {
            if entry.service_id == HARDWARE_SERVICE_NAME {
                continue;
            }
            if let Some(state) = entry.summary_state {
                self.entries
                    .insert((entry.service_id.clone(), entry.key.clone()), state);
            }
        }
        if self.entries.is_empty() && self.last_mirrored.is_none() {
            return None;
        }
        self.next_if_changed()
    }

    /// Applies one live `state.delta` notification and returns the new effective state if changed.
    pub fn apply_delta(&mut self, delta: &StateDeltaParams) -> Option<SummaryState> {
        if delta.service_id == HARDWARE_SERVICE_NAME {
            return None;
        }
        let map_key = (delta.service_id.clone(), delta.key.clone());
        if delta.removed {
            self.entries.remove(&map_key);
        } else if let Some(state) = delta.summary_state {
            self.entries.insert(map_key, state);
        } else {
            self.entries.remove(&map_key);
        }
        self.next_if_changed()
    }

    fn next_if_changed(&mut self) -> Option<SummaryState> {
        let next = self.effective_state();
        if self.last_mirrored == Some(next) {
            None
        } else {
            self.last_mirrored = Some(next);
            Some(next)
        }
    }
}

/// Builds the canonical `AbilityManifest` advertised by `owo-hw-broker` when registering on `owod`.
#[must_use]
pub fn hardware_ability_manifest() -> AbilityManifest {
    let mut output_schema = Map::new();
    output_schema.insert("type".into(), Value::String("object".into()));

    let commands = safe_hardware_tools()
        .into_iter()
        .map(|tool| {
            let action = tool
                .name
                .strip_prefix("owo_hardware_")
                .unwrap_or(&tool.name);
            let name = format!("{HARDWARE_SERVICE_NAME}.{action}");
            let input_schema = match tool.input_schema {
                Value::Object(map) => map,
                _ => Map::new(),
            };
            let requires_approval = is_approval_gated_hardware_action(&tool.name);
            let risk_tier = if tool.read_only {
                RiskTier::ReadOnly
            } else if tool.destructive {
                RiskTier::Physical
            } else {
                RiskTier::Write
            };
            CommandSpec {
                name,
                description: tool.description,
                input_schema,
                output_schema: output_schema.clone(),
                risk_tier,
                requires_approval,
                async_job: false,
                idempotent: false,
                deprecated: false,
                since_version: None,
            }
        })
        .collect();

    let surfaces = vec![
        SurfaceSpec {
            surface: HARDWARE_SERVICE_NAME.into(),
            path: Some("terminal".into()),
            title: "OwO Terminal".into(),
            description: "OwO Terminal AMOLED, Ambient RGB, Foley audio, and system controls"
                .into(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: HARDWARE_SERVICE_NAME.into(),
            path: Some("pad".into()),
            title: "OwO Pad".into(),
            description:
                "OwO Pad 4-layer Vial HID keymap, macro, VialRGB, and switch matrix configurator"
                    .into(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: HARDWARE_SERVICE_NAME.into(),
            path: Some("viewer".into()),
            title: "OwO Hardware Viewer".into(),
            description:
                "Interactive 3D CAD/component-granular blowout viewer and KiCad 10 schematic inspector"
                    .into(),
            route_params: Vec::new(),
        },
    ];

    AbilityManifest {
        commands,
        events: Vec::new(),
        surfaces,
    }
}

/// Builds the `state.publish` params advertising declarative `ViewerStateV1` to `owod`'s
/// `StateTable` under `service_id: "hardware"`, `key: "viewer_state"`.
pub fn build_viewer_state_publish_params(
    state: &ViewerStateV1,
) -> Result<StatePublishParams, CtlError> {
    let payload = serialize_params(state)?;
    Ok(StatePublishParams {
        service_id: HARDWARE_SERVICE_NAME.into(),
        key: VIEWER_STATE_TABLE_KEY.into(),
        summary_state: None,
        payload,
    })
}

/// Builds the `state.publish` params advertising live USB CDC + Vial HID presence to `owod`.
#[must_use]
pub fn build_presence_publish_params(presence: &HardwarePresence) -> StatePublishParams {
    let mut payload = Map::new();
    payload.insert(
        "terminal_connected".into(),
        Value::Bool(presence.terminal_connected),
    );
    if let Some(ref port) = presence.terminal_port {
        payload.insert("terminal_port".into(), Value::String(port.clone()));
    }
    payload.insert(
        "vial_connected".into(),
        Value::Bool(presence.vial_connected),
    );
    if let Some(ref device) = presence.vial_device
        && let Ok(val) = serde_json::to_value(device)
    {
        payload.insert("vial_device".into(), val);
    }

    let summary_state = if presence.any_connected() {
        Some(SummaryState::Idle)
    } else {
        Some(SummaryState::Sleeping)
    };

    StatePublishParams {
        service_id: HARDWARE_SERVICE_NAME.into(),
        key: "presence".into(),
        summary_state,
        payload,
    }
}

fn serialize_params<T: serde::Serialize>(value: &T) -> Result<Map<String, Value>, CtlError> {
    match serde_json::to_value(value) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(CtlError::InvalidFrame(
            "serialized params were not a JSON object".into(),
        )),
        Err(err) => Err(CtlError::InvalidFrame(format!("serialize params: {err}"))),
    }
}

fn broker_error_to_ctl(err: BrokerError) -> ErrorObject {
    match err {
        BrokerError::InvalidArg(msg) => ErrorObject::new(ErrorCode::InvalidParams, msg),
        BrokerError::ForbiddenAction(msg) => {
            ErrorObject::new(ErrorCode::PolicyDenied, format!("forbidden: {msg}"))
        }
        BrokerError::ApprovalRequired(action) => ErrorObject::new(
            ErrorCode::ApprovalRequired,
            format!("approval required for privileged hardware action '{action}'"),
        ),
        BrokerError::UnknownTool(name) => {
            ErrorObject::new(ErrorCode::MethodNotFound, format!("unknown tool '{name}'"))
        }
        BrokerError::Timeout(ms) => ErrorObject::new(
            ErrorCode::Timeout,
            format!("hardware command timed out after {ms} ms"),
        )
        .with_retryable(true),
        BrokerError::Disconnected(msg) | BrokerError::VialDisconnected(msg) => {
            ErrorObject::new(ErrorCode::Unavailable, msg).with_retryable(true)
        }
        other => ErrorObject::new(ErrorCode::InternalError, other.to_string()),
    }
}

fn sleep_interruptible(duration: Duration, shutdown: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(25));
        thread::sleep(step);
    }
}

fn run_single_session<T: HardwareTransport, H: VialHidTransport>(
    config: &OwodBridgeConfig,
    broker: &HardwareBroker<T, H>,
    shutdown: &AtomicBool,
    reconnect: &mut ReconnectMachine,
) -> Result<(), CtlError> {
    reconnect.on_connect_start();
    let (stream, peer) = owo_ipc::connect_verified_ctl_with_policy(
        &config.owod_socket_path,
        CONNECT_TIMEOUT,
        &config.peer_policy,
    )?;
    let mut client = CtlClient::from_stream(stream, peer);
    reconnect.on_transport_connected();

    let hello = HelloParams {
        protocol: PROTOCOL_NAME.into(),
        protocol_version: PROTOCOL_VERSION,
        min_protocol_version: MIN_PROTOCOL_VERSION,
        spec_version: None,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Product,
        client: ClientIdentity {
            service_id: Some(HARDWARE_SERVICE_NAME.into()),
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            instance_id: format!("hw-broker-{}", std::process::id()),
        },
        capabilities: vec![
            "command.invoke".into(),
            "state.publish".into(),
            "state.watch".into(),
            CAPABILITY_LIFECYCLE.into(),
        ],
    };
    client.handshake(&hello)?;
    reconnect.on_handshake_complete();

    let direct_socket = config.direct_socket_path.as_ref().and_then(|p| {
        let s = p.to_string_lossy().into_owned();
        (!s.is_empty() && s.len() <= MAX_SUN_PATH_BYTES).then_some(s)
    });

    let register = RegisterParams {
        service_id: HARDWARE_SERVICE_NAME.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        pid: std::process::id(),
        direct_socket_path: direct_socket,
        capabilities: vec![
            "command.invoke".into(),
            "state.publish".into(),
            "state.watch".into(),
            CAPABILITY_LIFECYCLE.into(),
        ],
        abilities: hardware_ability_manifest(),
    };
    register.validate()?;
    client.call("register", serialize_params(&register)?)?;

    // Publish initial USB/HID hardware presence to owod's StateTable.
    let mut last_presence = broker.presence_snapshot().ok();
    if let Some(ref presence) = last_presence {
        let publish = build_presence_publish_params(presence);
        publish.validate()?;
        client.call("state.publish", serialize_params(&publish)?)?;
    }

    // Publish initial declarative ViewerStateV1 to owod's StateTable (`key: "viewer_state"`).
    let mut last_viewer_state = broker.viewer_state_snapshot().ok();
    if let Some(ref vstate) = last_viewer_state {
        let publish = build_viewer_state_publish_params(vstate)?;
        publish.validate()?;
        client.call("state.publish", serialize_params(&publish)?)?;
    }

    // Subscribe to product-agnostic state.watch for OwO Terminal 6-state Buddy mirroring.
    let watch_params = StateWatchParams::default();
    let watch_map = client.call("state.watch", serialize_params(&watch_params)?)?;
    let watch_res: StateWatchResult = serde_json::from_value(Value::Object(watch_map))
        .map_err(|e| CtlError::InvalidFrame(format!("invalid state.watch result: {e}")))?;

    for entry in &watch_res.snapshot {
        if entry.service_id == "control" && entry.key == "logging" {
            let _ = apply_logging_state_payload(&entry.payload, None);
        }
    }

    let mut buddy = BuddyMirrorState::new();
    if let Some(initial_state) = buddy.apply_snapshot(&watch_res.snapshot) {
        let _ = broker.mirror_buddy_state(initial_state, None);
    }

    let max_frame_bytes = client.max_frame_bytes();
    let mut stream: UnixStream = client.into_inner();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut last_presence_check = Instant::now();

    while !shutdown.load(Ordering::Acquire) {
        if last_presence_check.elapsed() >= config.presence_poll_interval {
            last_presence_check = Instant::now();
            if let Ok(current) = broker.presence_snapshot()
                && last_presence.as_ref() != Some(&current)
            {
                let publish = build_presence_publish_params(&current);
                let notify = Envelope::Notify {
                    method: "state.publish".into(),
                    seq: None,
                    ts_ms: None,
                    params: serialize_params(&publish)?,
                };
                write_frame(&mut stream, &notify, max_frame_bytes)?;
                last_presence = Some(current);
            }
            if let Ok(current_viewer) = broker.viewer_state_snapshot()
                && last_viewer_state.as_ref() != Some(&current_viewer)
            {
                let publish = build_viewer_state_publish_params(&current_viewer)?;
                let notify = Envelope::Notify {
                    method: "state.publish".into(),
                    seq: None,
                    ts_ms: None,
                    params: serialize_params(&publish)?,
                };
                write_frame(&mut stream, &notify, max_frame_bytes)?;
                last_viewer_state = Some(current_viewer);
            }
        }

        let ready = wait_ready(stream.as_raw_fd(), PollInterest::Readable, POLL_SLICE)?;
        if ready.hangup && !ready.readable {
            break;
        }
        if !ready.readable {
            continue;
        }

        let env = read_frame(&mut stream, max_frame_bytes)?;
        match env {
            Envelope::Ping { ts_ms } => {
                write_frame(&mut stream, &Envelope::Pong { ts_ms }, max_frame_bytes)?;
            }
            Envelope::Notify { method, params, .. } => {
                if method == "state.delta" {
                    if let Ok(delta) =
                        serde_json::from_value::<StateDeltaParams>(Value::Object(params))
                    {
                        if delta.service_id == "control"
                            && delta.key == "logging"
                            && !delta.removed
                            && let Some(ref payload) = delta.payload
                        {
                            let _ = apply_logging_state_payload(payload, None);
                        }
                        if let Some(next_state) = buddy.apply_delta(&delta) {
                            let _ = broker.mirror_buddy_state(next_state, Some(&delta.service_id));
                        }
                    }
                } else if method == "hub.draining" {
                    break;
                }
            }
            Envelope::Req { id, method, params } => match method.as_str() {
                "command.invoke" => {
                    let reply = handle_forwarded_invoke(broker, id, params);
                    write_frame(&mut stream, &reply, max_frame_bytes)?;
                    if let Ok(current_viewer) = broker.viewer_state_snapshot()
                        && last_viewer_state.as_ref() != Some(&current_viewer)
                    {
                        let publish = build_viewer_state_publish_params(&current_viewer)?;
                        let notify = Envelope::Notify {
                            method: "state.publish".into(),
                            seq: None,
                            ts_ms: None,
                            params: serialize_params(&publish)?,
                        };
                        write_frame(&mut stream, &notify, max_frame_bytes)?;
                        last_viewer_state = Some(current_viewer);
                    }
                }
                "update.prepare" => {
                    let reply = handle_update_prepare(id, params);
                    write_frame(&mut stream, &reply, max_frame_bytes)?;
                }
                "update.drain" => {
                    let (reply, should_exit) = handle_update_drain(id, params);
                    write_frame(&mut stream, &reply, max_frame_bytes)?;
                    let _ = stream.flush();
                    if should_exit {
                        shutdown.store(true, Ordering::Release);
                        teardown_broker_transports(broker);
                        break;
                    }
                }
                "lifecycle.quit" => {
                    let (reply, should_exit) = handle_lifecycle_quit(id, params);
                    write_frame(&mut stream, &reply, max_frame_bytes)?;
                    let _ = stream.flush();
                    if should_exit {
                        shutdown.store(true, Ordering::Release);
                        teardown_broker_transports(broker);
                        break;
                    }
                }
                "lifecycle.close_windows" => {
                    let reply = handle_lifecycle_close_windows(id, params);
                    write_frame(&mut stream, &reply, max_frame_bytes)?;
                }
                _ => {
                    let reply = Envelope::ResErr {
                        id,
                        error: ErrorObject::new(
                            ErrorCode::MethodNotFound,
                            format!("unsupported method '{method}'"),
                        ),
                    };
                    write_frame(&mut stream, &reply, max_frame_bytes)?;
                }
            },
            _ => {}
        }
    }

    Ok(())
}

fn teardown_broker_transports<T: HardwareTransport, H: VialHidTransport>(
    broker: &HardwareBroker<T, H>,
) {
    if let Ok(mut guard) = broker.transport.lock() {
        guard.disconnect();
    }
    if let Ok(mut guard) = broker.vial.lock() {
        guard.disconnect();
    }
}

fn handle_update_prepare(req_id: u64, params: Map<String, Value>) -> Envelope {
    let parsed: UpdatePrepareParams = match serde_json::from_value(Value::Object(params)) {
        Ok(p) => p,
        Err(err) => {
            return Envelope::ResErr {
                id: req_id,
                error: ErrorObject::new(
                    ErrorCode::InvalidParams,
                    format!("invalid update.prepare params: {err}"),
                ),
            };
        }
    };
    if let Err(err) = parsed.validate() {
        return Envelope::ResErr {
            id: req_id,
            error: err.to_error_object(),
        };
    }
    let res = UpdatePrepareResult {
        ready: true,
        busy_reason: None,
        retry_after_ms: None,
    };
    match serialize_params(&res) {
        Ok(result) => Envelope::ResOk { id: req_id, result },
        Err(err) => Envelope::ResErr {
            id: req_id,
            error: err.to_error_object(),
        },
    }
}

fn handle_update_drain(req_id: u64, params: Map<String, Value>) -> (Envelope, bool) {
    let parsed: UpdateDrainParams = match serde_json::from_value(Value::Object(params)) {
        Ok(p) => p,
        Err(err) => {
            return (
                Envelope::ResErr {
                    id: req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid update.drain params: {err}"),
                    ),
                },
                false,
            );
        }
    };
    if let Err(err) = parsed.validate() {
        return (
            Envelope::ResErr {
                id: req_id,
                error: err.to_error_object(),
            },
            false,
        );
    }
    let res = UpdateDrainResult {
        ready: true,
        flushed: Some(true),
        exiting: Some(true),
        busy_reason: None,
    };
    match serialize_params(&res) {
        Ok(result) => (Envelope::ResOk { id: req_id, result }, true),
        Err(err) => (
            Envelope::ResErr {
                id: req_id,
                error: err.to_error_object(),
            },
            false,
        ),
    }
}

fn handle_lifecycle_quit(req_id: u64, params: Map<String, Value>) -> (Envelope, bool) {
    let parsed: LifecycleQuitParams = match serde_json::from_value(Value::Object(params)) {
        Ok(p) => p,
        Err(err) => {
            return (
                Envelope::ResErr {
                    id: req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid lifecycle.quit params: {err}"),
                    ),
                },
                false,
            );
        }
    };
    if let Err(err) = parsed.validate() {
        return (
            Envelope::ResErr {
                id: req_id,
                error: err.to_error_object(),
            },
            false,
        );
    }
    let res = LifecycleQuitResult {
        accepted: true,
        exiting: true,
    };
    match serialize_params(&res) {
        Ok(result) => (Envelope::ResOk { id: req_id, result }, true),
        Err(err) => (
            Envelope::ResErr {
                id: req_id,
                error: err.to_error_object(),
            },
            false,
        ),
    }
}

fn handle_lifecycle_close_windows(req_id: u64, params: Map<String, Value>) -> Envelope {
    let parsed: LifecycleCloseWindowsParams = match serde_json::from_value(Value::Object(params)) {
        Ok(p) => p,
        Err(err) => {
            return Envelope::ResErr {
                id: req_id,
                error: ErrorObject::new(
                    ErrorCode::InvalidParams,
                    format!("invalid lifecycle.close_windows params: {err}"),
                ),
            };
        }
    };
    if let Err(err) = parsed.validate() {
        return Envelope::ResErr {
            id: req_id,
            error: err.to_error_object(),
        };
    }
    let res = LifecycleCloseWindowsResult {
        closed_count: 0,
        hidden: Some(false),
    };
    match serialize_params(&res) {
        Ok(result) => Envelope::ResOk { id: req_id, result },
        Err(err) => Envelope::ResErr {
            id: req_id,
            error: err.to_error_object(),
        },
    }
}

fn handle_forwarded_invoke<T: HardwareTransport, H: VialHidTransport>(
    broker: &HardwareBroker<T, H>,
    req_id: u64,
    params: Map<String, Value>,
) -> Envelope {
    let invoke: CommandInvokeParams = match serde_json::from_value(Value::Object(params)) {
        Ok(p) => p,
        Err(err) => {
            return Envelope::ResErr {
                id: req_id,
                error: ErrorObject::new(
                    ErrorCode::InvalidParams,
                    format!("invalid command.invoke params: {err}"),
                ),
            };
        }
    };
    match broker.invoke_ctl_command(&invoke.command, Value::Object(invoke.arguments)) {
        Ok(val) => {
            let output = match val {
                Value::Object(map) => map,
                other => {
                    let mut m = Map::new();
                    m.insert("value".into(), other);
                    m
                }
            };
            Envelope::ResOk {
                id: req_id,
                result: output,
            }
        }
        Err(err) => Envelope::ResErr {
            id: req_id,
            error: broker_error_to_ctl(err),
        },
    }
}

/// Runs the `owod` bridge loop until `shutdown` is set, reconnecting with jittered exponential
/// backoff if `owod.sock` is absent or restarts (Pillar 1 standalone-first safe).
pub fn run_owod_bridge_until<
    T: HardwareTransport + Send + 'static,
    H: VialHidTransport + Send + 'static,
>(
    config: OwodBridgeConfig,
    broker: Arc<HardwareBroker<T, H>>,
    shutdown: Arc<AtomicBool>,
) {
    let mut reconnect =
        ReconnectMachine::new(BackoffConfig::default(), u64::from(std::process::id()));
    while !shutdown.load(Ordering::Acquire) {
        let _ = run_single_session(&config, broker.as_ref(), shutdown.as_ref(), &mut reconnect);
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let delay = reconnect.on_failure();
        sleep_interruptible(delay, shutdown.as_ref());
    }
}
