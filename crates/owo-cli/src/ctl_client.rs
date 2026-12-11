//! `owod.sock` (`owo-ctl/v1`) client with version-mismatch self-heal, strict dual-stack
//! fallback (`OWOD.md` §4.3), `0600` offline ability cache, and Pillar 1 standalone
//! `control.sock` fallback (`owo-ipc` Service RPC v1).

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use owo_config::{ConfigStore, PolicyTier, read_secure_string, scan_json_for_secrets};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, AbilityManifest, ClientIdentity, CommandInvokeParams,
    CommandInvokeResult, CommandSpec, CtlClient, CtlError, DEFAULT_UPGRADE_CMD, ErrorCode,
    EventSpec, HealthGetParams, HelloParams, MAX_FRAME_BYTES, MIN_PROTOCOL_VERSION, PROTOCOL_NAME,
    PROTOCOL_VERSION, PROTOCOL_VERSION_STR, PeerAuthPolicy, PeerRole, ProductAbilitiesRecord,
    ProtocolCompat, ProtocolTransport, ProtocolVersion, RiskTier, StateGetParams, StateGetResult,
    StateWatchParams, StateWatchResult, SurfaceSpec, UnsupportedVersionData, classify_compat,
    darwin_user_temp_dir, is_valid_service_id, resolve_socket_path, resolve_socket_path_with,
};
use owo_ipc::{HealthStatus, RpcClient, ServiceDescribeResult, ServiceToolDef};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::discovery::{
    DiscoverySnapshot, SOCKET_PROBE_TIMEOUT, collect_service_sockets, discover_app_bundles,
    probe_socket,
};
use crate::ui_approvals::{ApprovalKind, ApprovalStatus, ApprovalStore, summarize_service_args};

/// Default connect timeout for `owod.sock` (`OWOD.md` §4.3).
pub const OWOD_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);

/// Default drain deadline sent during version-mismatch self-heal (`OWOD.md` §4.3).
pub const VERSION_HEAL_DRAIN_DEADLINE_MS: u64 = 2_000;

/// Default pause between `update.drain` and single reconnect retry during version-mismatch self-heal.
pub const VERSION_HEAL_RETRY_DELAY: Duration = Duration::from_millis(150);

/// Configuration for connecting to `owod.sock`.
#[derive(Debug, Clone)]
pub struct OwodClientConfig {
    pub socket_path: PathBuf,
    pub expected_version: String,
    pub connect_timeout: Duration,
    pub version_heal_retry_delay: Duration,
    pub auth_policy: PeerAuthPolicy,
}

impl OwodClientConfig {
    /// Builds an `owod.sock` client config for an explicit socket path.
    #[must_use]
    pub fn for_socket(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            expected_version: env!("CARGO_PKG_VERSION").to_string(),
            connect_timeout: OWOD_CONNECT_TIMEOUT,
            version_heal_retry_delay: VERSION_HEAL_RETRY_DELAY,
            auth_policy: PeerAuthPolicy::default(),
        }
    }

    /// Builds the default `owod.sock` client config using `SPEC.md` §2.1 path resolution.
    pub fn from_defaults() -> Result<Self, String> {
        let socket_path = resolve_socket_path().map_err(|e| e.to_string())?;
        Ok(Self::for_socket(socket_path))
    }
}

/// Result of attempting an operation against `owod.sock`.
#[derive(Debug)]
pub enum OwodOutcome<T> {
    /// `owod` served the request.
    Ok(T),
    /// `owod` is absent, refusing connections, or draining (`ENOENT`, `ECONNREFUSED`, `UNAVAILABLE`).
    /// Caller may fall back to Pillar 1 standalone `control.sock` / offline cache.
    Fallback(String),
    /// Fail-closed security, policy, approval, or protocol error. MUST NEVER fall back.
    FailClosed(CtlError),
}

/// Returns `true` ONLY for errors allowed to trigger Pillar 1 standalone fallback (`OWOD.md` §4.3):
/// `ENOENT`, `ECONNREFUSED`, or `UNAVAILABLE` (hub draining).
///
/// Security and policy errors (`UNAUTHORIZED`, `PTY_ANCESTRY_DENIED`, `POLICY_DENIED`,
/// `APPROVAL_REQUIRED`, `SECRET_REJECTED`, `PeerUidMismatch`, `SymlinkRefused`,
/// `InsecurePermissions`, `PeerAuth`) ALWAYS return `false` (fail closed).
#[must_use]
pub fn is_fallback_eligible(err: &CtlError) -> bool {
    match err {
        CtlError::Io { source, .. } => matches!(
            source.kind(),
            ErrorKind::NotFound | ErrorKind::ConnectionRefused
        ),
        CtlError::Remote(obj) => obj.code == ErrorCode::Unavailable,
        _ => false,
    }
}

/// Resolves the `owod.sock` path for `runtime_dir` per `SPEC.md` §2.1 (`SUN_LEN <= 103`).
pub(crate) fn resolve_owod_socket_path(runtime_dir: &Path) -> Result<PathBuf, CtlError> {
    let env_sock = std::env::var_os("OWO_CTL_SOCK").map(PathBuf::from);
    let darwin_tmp = darwin_user_temp_dir();
    resolve_socket_path_with(
        env_sock.as_deref(),
        Some(runtime_dir),
        None,
        darwin_tmp.as_deref(),
    )
}

/// Returns the synced `.owo-spec/SPEC_VERSION` commit/tag identifier.
#[must_use]
pub fn spec_version() -> &'static str {
    include_str!("../../../.owo-spec/SPEC_VERSION").trim()
}

/// Maps `owo-ctl`'s [`ProtocolCompat`] and [`ProtocolTransport`] into the canonical CLI/MCP
/// fleet status label (`"in-date" | "outdated" | "incompatible" | "unknown"`).
#[must_use]
pub const fn protocol_status_label(
    compat: ProtocolCompat,
    transport: Option<ProtocolTransport>,
) -> &'static str {
    match compat {
        ProtocolCompat::Current => "in-date",
        ProtocolCompat::MinorBehind | ProtocolCompat::MinorAhead | ProtocolCompat::LegacyV1 => {
            "outdated"
        }
        ProtocolCompat::Incompatible => "incompatible",
        ProtocolCompat::Unknown => match transport {
            Some(ProtocolTransport::LegacyControlSock) => "outdated",
            _ => "unknown",
        },
        _ => "unknown",
    }
}

/// Returns an actionable upgrade hint when a component is `outdated` or `incompatible`.
#[must_use]
pub fn protocol_upgrade_hint(
    service_id: &str,
    compat: ProtocolCompat,
    transport: Option<ProtocolTransport>,
) -> Option<String> {
    match compat {
        ProtocolCompat::Current => None,
        ProtocolCompat::MinorBehind | ProtocolCompat::MinorAhead => Some(format!(
            "Run `{DEFAULT_UPGRADE_CMD}` to align '{service_id}' with owo-ctl {PROTOCOL_VERSION_STR}."
        )),
        ProtocolCompat::LegacyV1 => Some(format!(
            "Run `{DEFAULT_UPGRADE_CMD}` to upgrade '{service_id}' from legacy v1 to owo-ctl {PROTOCOL_VERSION_STR}."
        )),
        ProtocolCompat::Incompatible => Some(format!(
            "Run `{DEFAULT_UPGRADE_CMD}` to upgrade '{service_id}' to a compatible owo-ctl {PROTOCOL_VERSION_STR} release."
        )),
        ProtocolCompat::Unknown => match transport {
            Some(ProtocolTransport::LegacyControlSock) => Some(format!(
                "Run `{DEFAULT_UPGRADE_CMD}` to upgrade '{service_id}' from legacy owo-ipc to owo-ctl {PROTOCOL_VERSION_STR}."
            )),
            _ => None,
        },
        _ => None,
    }
}

/// Canonical wire label for [`ProtocolTransport`].
#[must_use]
pub const fn protocol_transport_label(transport: ProtocolTransport) -> &'static str {
    match transport {
        ProtocolTransport::Owod => "owod",
        ProtocolTransport::LegacyControlSock => "legacy_control_sock",
        ProtocolTransport::Offline => "offline",
        _ => "offline",
    }
}

/// Per-component protocol compatibility record shared by `status`, `doctor`, `daemon`, and `mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentProtocolStatus {
    pub service_id: String,
    pub online: bool,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_protocol_version: Option<String>,
    pub protocol_compat: ProtocolCompat,
    pub protocol_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_hint: Option<String>,
}

/// Fleet-wide `owo-ctl` protocol version & compatibility report (`owo status`, `owo doctor`, `owo mcp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetProtocolReport {
    pub owod_running: bool,
    pub protocol_version: String,
    pub min_protocol_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    pub components: Vec<ComponentProtocolStatus>,
}

/// Merges live `owod` probe results (when running) with offline manifests, `.app` `Info.plist`
/// metadata, and live legacy `owo-ipc` control sockets into one deterministic fleet report.
#[must_use]
pub fn build_fleet_protocol_report(
    probe: Option<&OwodStatusProbe>,
    discovery: &DiscoverySnapshot,
) -> FleetProtocolReport {
    let (owod_running, server_ver, server_min_ver, capabilities) = match probe {
        Some(p) => (
            true,
            ProtocolVersion::parse(&p.protocol_version).unwrap_or(PROTOCOL_VERSION),
            ProtocolVersion::parse(&p.min_protocol_version).unwrap_or(MIN_PROTOCOL_VERSION),
            p.capabilities.clone(),
        ),
        None => (false, PROTOCOL_VERSION, MIN_PROTOCOL_VERSION, Vec::new()),
    };

    let mut by_service: BTreeMap<String, ComponentProtocolStatus> = BTreeMap::new();
    if let Some(p) = probe {
        for comp in &p.components_protocol {
            by_service.insert(comp.service_id.clone(), comp.clone());
        }
    }

    for disc in &discovery.manifests {
        let svc = &disc.manifest.service_id;
        let manifest_pv = disc.manifest.protocol_version.as_deref();
        if let Some(existing) = by_service.get_mut(svc) {
            if existing.protocol_version.is_none()
                && let Some(pv) = manifest_pv
            {
                let compat = classify_compat(Some(pv), server_ver, server_min_ver);
                let transport = if existing.online {
                    Some(ProtocolTransport::Owod)
                } else {
                    Some(ProtocolTransport::Offline)
                };
                existing.protocol_version = Some(pv.to_owned());
                existing.protocol_compat = compat;
                existing.protocol_status = protocol_status_label(compat, transport).to_owned();
                existing.upgrade_hint = protocol_upgrade_hint(svc, compat, transport);
            }
            continue;
        }
        let compat = classify_compat(manifest_pv, server_ver, server_min_ver);
        let transport = Some(ProtocolTransport::Offline);
        by_service.insert(
            svc.clone(),
            ComponentProtocolStatus {
                service_id: svc.clone(),
                online: false,
                transport: protocol_transport_label(ProtocolTransport::Offline).to_owned(),
                protocol_version: manifest_pv.map(str::to_owned),
                negotiated_protocol_version: None,
                protocol_compat: compat,
                protocol_status: protocol_status_label(compat, transport).to_owned(),
                upgrade_hint: protocol_upgrade_hint(svc, compat, transport),
            },
        );
    }

    for app in &discovery.apps {
        let Some(ref svc) = app.product_id else {
            continue;
        };
        let app_pv = app.protocol_version.as_deref();
        if let Some(existing) = by_service.get_mut(svc) {
            if existing.protocol_version.is_none()
                && let Some(pv) = app_pv
            {
                let compat = classify_compat(Some(pv), server_ver, server_min_ver);
                let transport = Some(ProtocolTransport::Offline);
                existing.protocol_version = Some(pv.to_owned());
                existing.protocol_compat = compat;
                existing.protocol_status = protocol_status_label(compat, transport).to_owned();
                existing.upgrade_hint = protocol_upgrade_hint(svc, compat, transport);
            }
            continue;
        }
        let compat = classify_compat(app_pv, server_ver, server_min_ver);
        let transport = Some(ProtocolTransport::Offline);
        by_service.insert(
            svc.clone(),
            ComponentProtocolStatus {
                service_id: svc.clone(),
                online: false,
                transport: protocol_transport_label(ProtocolTransport::Offline).to_owned(),
                protocol_version: app_pv.map(str::to_owned),
                negotiated_protocol_version: None,
                protocol_compat: compat,
                protocol_status: protocol_status_label(compat, transport).to_owned(),
                upgrade_hint: protocol_upgrade_hint(svc, compat, transport),
            },
        );
    }

    for sock in &discovery.sockets {
        if !sock.reachable || sock.service == "owod" {
            continue;
        }
        if by_service
            .get(&sock.service)
            .is_some_and(|existing| existing.online && existing.transport == "owod")
        {
            continue;
        }
        let transport = Some(ProtocolTransport::LegacyControlSock);
        let compat = ProtocolCompat::Unknown;
        by_service.insert(
            sock.service.clone(),
            ComponentProtocolStatus {
                service_id: sock.service.clone(),
                online: true,
                transport: protocol_transport_label(ProtocolTransport::LegacyControlSock)
                    .to_owned(),
                protocol_version: None,
                negotiated_protocol_version: None,
                protocol_compat: compat,
                protocol_status: protocol_status_label(compat, transport).to_owned(),
                upgrade_hint: protocol_upgrade_hint(&sock.service, compat, transport),
            },
        );
    }

    FleetProtocolReport {
        owod_running,
        protocol_version: server_ver.to_string(),
        min_protocol_version: server_min_ver.to_string(),
        capabilities,
        components: by_service.into_values().collect(),
    }
}

/// Connects to `owod.sock` and completes the mandatory `hello` handshake with `origin_cap`.
pub(crate) fn connect_owod_client(
    runtime_dir: &Path,
    client_name: &str,
    origin_cap: &str,
    timeout: Duration,
) -> Result<CtlClient<UnixStream>, CtlError> {
    let sock_path = resolve_owod_socket_path(runtime_dir)?;
    let (stream, peer) =
        owo_ipc::connect_verified_ctl_with_policy(&sock_path, timeout, &PeerAuthPolicy::default())?;
    let mut client = CtlClient::from_stream(stream, peer);
    let hello = HelloParams {
        protocol: PROTOCOL_NAME.to_owned(),
        protocol_version: PROTOCOL_VERSION,
        min_protocol_version: MIN_PROTOCOL_VERSION,
        spec_version: Some(spec_version().to_owned()),
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Client,
        client: ClientIdentity {
            service_id: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
            instance_id: format!("{client_name}-{}", std::process::id()),
        },
        capabilities: if origin_cap.is_empty() {
            Vec::new()
        } else {
            vec![origin_cap.to_owned()]
        },
    };
    let hello_res = client.handshake(&hello)?;
    if hello_res.protocol_compat == Some(ProtocolCompat::Incompatible) {
        return Err(CtlError::UnsupportedVersion(UnsupportedVersionData::new(
            hello_res.server_protocol_version.to_string(),
            hello_res.server_min_protocol_version.to_string(),
            hello.protocol_version.to_string(),
        )));
    }
    Ok(client)
}

/// Performs a typed `owo-ctl/v1` RPC call over an already-handshaken [`CtlClient`].
pub(crate) fn owod_call_typed<P: Serialize, R: DeserializeOwned>(
    client: &mut CtlClient<UnixStream>,
    method: &str,
    params: &P,
) -> Result<R, CtlError> {
    let params_val = serde_json::to_value(params)
        .map_err(|e| CtlError::InvalidFrame(format!("serialize {method}: {e}")))?;
    let Value::Object(params_map) = params_val else {
        return Err(CtlError::InvalidFrame(format!(
            "{method} params did not serialize to JSON object"
        )));
    };
    let res_map = client.call(method, params_map)?;
    serde_json::from_value(Value::Object(res_map))
        .map_err(|e| CtlError::InvalidFrame(format!("decode {method} result: {e}")))
}

/// Formats a [`CtlError`] into plain-English CLI guidance (including `APPROVAL_REQUIRED` recovery).
#[must_use]
pub fn format_ctl_error(err: &CtlError) -> String {
    if let CtlError::Remote(obj) = err {
        match obj.code {
            ErrorCode::ApprovalRequired => {
                let id_line = match obj.approval_id.as_deref() {
                    Some(id) => format!(
                        "Approval required (approval_id: {id}).\n\
                         Review and approve in `owo ui approve`, then re-run with `--approval-token {id}`."
                    ),
                    None => "Approval required.\n\
                         Review and approve in `owo ui approve`, then re-run with `--approval-token <apr_...>`."
                        .to_string(),
                };
                return format!("APPROVAL_REQUIRED: {}\n{id_line}", obj.message);
            }
            ErrorCode::PolicyDenied => {
                return format!(
                    "POLICY_DENIED: {}\nCheck ~/.config/owo/mcp-policy.toml (edit manually or via `owo ui config`).",
                    obj.message
                );
            }
            ErrorCode::PtyAncestryDenied => {
                return format!(
                    "PTY_ANCESTRY_DENIED: {}\nThis action cannot be invoked from inside an OwO Mux PTY session.",
                    obj.message
                );
            }
            ErrorCode::SecretRejected => {
                return format!(
                    "SECRET_REJECTED: {}\nRemove credentials or secret tokens from arguments before retrying.",
                    obj.message
                );
            }
            _ => {}
        }
    }
    err.to_string()
}

fn build_hello_params(expected_version: &str) -> HelloParams {
    let pid = std::process::id();
    HelloParams {
        protocol: PROTOCOL_NAME.to_string(),
        protocol_version: PROTOCOL_VERSION,
        min_protocol_version: MIN_PROTOCOL_VERSION,
        spec_version: Some(spec_version().to_owned()),
        max_frame_bytes: owo_ctl::MAX_FRAME_BYTES as u32,
        role: PeerRole::Client,
        client: ClientIdentity {
            service_id: None,
            version: expected_version.to_string(),
            pid,
            instance_id: format!("owo-cli-{pid}"),
        },
        capabilities: vec!["local_cli".into()],
    }
}

/// Connects to `owod.sock`, runs the mandatory `hello` handshake, and performs version-mismatch
/// self-heal (`update.drain` + single retry) if `hello.daemon_version != expected_version`.
pub fn connect_owod(cfg: &OwodClientConfig) -> OwodOutcome<CtlClient<UnixStream>> {
    let (mut client, hello_res) = match connect_once(cfg) {
        Ok(pair) => pair,
        Err(err) => return classify_ctl_error(err),
    };

    if hello_res.daemon_version != cfg.expected_version {
        // Version mismatch self-heal (`OWOD.md` §4.3 rule 5): send `update.drain` and retry once.
        let mut params = Map::new();
        params.insert(
            "target_version".into(),
            Value::String(cfg.expected_version.clone()),
        );
        params.insert(
            "deadline_ms".into(),
            Value::from(VERSION_HEAL_DRAIN_DEADLINE_MS),
        );
        let _ = client.call("update.drain", params);
        drop(client);
        if !cfg.version_heal_retry_delay.is_zero() {
            thread::sleep(cfg.version_heal_retry_delay);
        }
        return match connect_once(cfg) {
            Ok((retried_client, _)) => OwodOutcome::Ok(retried_client),
            Err(err) => classify_ctl_error(err),
        };
    }

    OwodOutcome::Ok(client)
}

fn connect_once(
    cfg: &OwodClientConfig,
) -> Result<(CtlClient<UnixStream>, owo_ctl::HelloResult), CtlError> {
    let (stream, peer) = owo_ipc::connect_verified_ctl_with_policy(
        &cfg.socket_path,
        cfg.connect_timeout,
        &cfg.auth_policy,
    )?;
    let mut client = CtlClient::from_stream(stream, peer);
    let hello = build_hello_params(&cfg.expected_version);
    let hello_res = client.handshake(&hello)?;
    if hello_res.protocol_compat == Some(ProtocolCompat::Incompatible) {
        return Err(CtlError::UnsupportedVersion(UnsupportedVersionData::new(
            hello_res.server_protocol_version.to_string(),
            hello_res.server_min_protocol_version.to_string(),
            hello.protocol_version.to_string(),
        )));
    }
    Ok((client, hello_res))
}

fn classify_ctl_error<T>(err: CtlError) -> OwodOutcome<T> {
    if is_fallback_eligible(&err) {
        OwodOutcome::Fallback(err.to_string())
    } else {
        OwodOutcome::FailClosed(err)
    }
}

/// Calls `abilities.get` on `owod.sock`.
pub fn owod_abilities_get(
    cfg: &OwodClientConfig,
    params: &AbilitiesGetParams,
) -> OwodOutcome<AbilitiesGetResult> {
    let mut client = match connect_owod(cfg) {
        OwodOutcome::Ok(c) => c,
        OwodOutcome::Fallback(r) => return OwodOutcome::Fallback(r),
        OwodOutcome::FailClosed(e) => return OwodOutcome::FailClosed(e),
    };
    let mut map = Map::new();
    if let Some(ref sid) = params.service_id {
        map.insert("service_id".into(), Value::String(sid.clone()));
    }
    if params.include_offline {
        map.insert("include_offline".into(), Value::Bool(true));
    }
    match client.call("abilities.get", map) {
        Ok(res_map) => match parse_abilities_result(&Value::Object(res_map)) {
            Some(parsed) => OwodOutcome::Ok(parsed),
            None => OwodOutcome::FailClosed(CtlError::InvalidFrame(
                "invalid abilities.get result".into(),
            )),
        },
        Err(err) => classify_ctl_error(err),
    }
}

/// Calls an arbitrary `owo-ctl/v1` method on `owod.sock` (with version-mismatch self-heal).
pub fn owod_call(
    cfg: &OwodClientConfig,
    method: &str,
    params: Map<String, Value>,
) -> OwodOutcome<Map<String, Value>> {
    let mut client = match connect_owod(cfg) {
        OwodOutcome::Ok(c) => c,
        OwodOutcome::Fallback(r) => return OwodOutcome::Fallback(r),
        OwodOutcome::FailClosed(e) => return OwodOutcome::FailClosed(e),
    };
    match client.call(method, params) {
        Ok(res_map) => OwodOutcome::Ok(res_map),
        Err(err) => classify_ctl_error(err),
    }
}

/// Calls `health.get` on `owod.sock`, returning the wire JSON object directly.
pub fn owod_health_get(
    cfg: &OwodClientConfig,
    params: &HealthGetParams,
) -> OwodOutcome<Map<String, Value>> {
    let mut map = Map::new();
    if let Some(ref sid) = params.service_id {
        map.insert("service_id".into(), Value::String(sid.clone()));
    }
    if params.probe_live {
        map.insert("probe_live".into(), Value::Bool(true));
    }
    owod_call(cfg, "health.get", map)
}

fn state_filter_params(service_id: Option<&str>, key: Option<&str>) -> Map<String, Value> {
    let mut map = Map::new();
    if let Some(sid) = service_id {
        map.insert("service_id".into(), Value::String(sid.to_string()));
    }
    if let Some(k) = key {
        map.insert("key".into(), Value::String(k.to_string()));
    }
    map
}

/// Calls `state.get` on `owod.sock`, returning a typed [`StateGetResult`].
pub fn owod_state_get(
    cfg: &OwodClientConfig,
    params: &StateGetParams,
) -> OwodOutcome<StateGetResult> {
    let map = state_filter_params(params.service_id.as_deref(), params.key.as_deref());
    match owod_call(cfg, "state.get", map) {
        OwodOutcome::Ok(res_map) => match serde_json::from_value(Value::Object(res_map)) {
            Ok(parsed) => OwodOutcome::Ok(parsed),
            Err(err) => OwodOutcome::FailClosed(CtlError::InvalidFrame(format!(
                "invalid state.get result: {err}"
            ))),
        },
        OwodOutcome::Fallback(r) => OwodOutcome::Fallback(r),
        OwodOutcome::FailClosed(e) => OwodOutcome::FailClosed(e),
    }
}

/// Connects to `owod.sock`, subscribes via `state.watch`, and returns the live client
/// alongside the initial [`StateWatchResult`] snapshot.
pub fn owod_state_watch(
    cfg: &OwodClientConfig,
    params: &StateWatchParams,
) -> OwodOutcome<(CtlClient<UnixStream>, StateWatchResult)> {
    let mut client = match connect_owod(cfg) {
        OwodOutcome::Ok(c) => c,
        OwodOutcome::Fallback(r) => return OwodOutcome::Fallback(r),
        OwodOutcome::FailClosed(e) => return OwodOutcome::FailClosed(e),
    };
    let map = state_filter_params(params.service_id.as_deref(), params.key.as_deref());
    match client.call("state.watch", map) {
        Ok(res_map) => match serde_json::from_value::<StateWatchResult>(Value::Object(res_map)) {
            Ok(parsed) => OwodOutcome::Ok((client, parsed)),
            Err(err) => OwodOutcome::FailClosed(CtlError::InvalidFrame(format!(
                "invalid state.watch result: {err}"
            ))),
        },
        Err(err) => classify_ctl_error(err),
    }
}

/// Read-only status probe snapshot from `owod.sock` (`hello` + `health.get`),
/// without triggering version-mismatch drain.
#[derive(Debug, Clone)]
pub struct OwodStatusProbe {
    pub daemon_version: String,
    pub daemon_pid: Option<u32>,
    pub daemon_status: String,
    pub daemon_uptime_secs: u64,
    pub protocol_version: String,
    pub min_protocol_version: String,
    pub capabilities: Vec<String>,
    pub connected_services: Vec<String>,
    pub components_protocol: Vec<ComponentProtocolStatus>,
}

/// Probes `owod.sock` read-only via `hello` + `health.get` (no version-mismatch self-heal).
pub fn owod_probe_status(cfg: &OwodClientConfig) -> OwodOutcome<OwodStatusProbe> {
    let (mut client, hello_res) = match connect_once(cfg) {
        Ok(pair) => pair,
        Err(err) => return classify_ctl_error(err),
    };
    let daemon_pid = u32::try_from(client.peer().pid).ok();
    match client.call("health.get", Map::new()) {
        Ok(res_map) => {
            let daemon_status = res_map
                .get("daemon_status")
                .and_then(Value::as_str)
                .unwrap_or("healthy")
                .to_string();
            let daemon_uptime_secs = res_map
                .get("daemon_uptime_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let server_ver = res_map
                .get("daemon_protocol_version")
                .and_then(Value::as_str)
                .and_then(|s| ProtocolVersion::parse(s).ok())
                .unwrap_or(hello_res.server_protocol_version);
            let server_min_ver = res_map
                .get("daemon_min_protocol_version")
                .and_then(Value::as_str)
                .and_then(|s| ProtocolVersion::parse(s).ok())
                .unwrap_or(hello_res.server_min_protocol_version);

            let mut connected_services = Vec::new();
            let mut components_protocol = Vec::new();
            if let Some(arr) = res_map.get("services").and_then(Value::as_array) {
                for entry in arr {
                    let Some(service_id) = entry.get("service_id").and_then(Value::as_str) else {
                        continue;
                    };
                    let status = entry
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("healthy");
                    let online = !matches!(status, "offline" | "stopped");
                    if online {
                        connected_services.push(service_id.to_owned());
                    }
                    let protocol_version = entry
                        .get("protocol_version")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let negotiated_protocol_version = entry
                        .get("negotiated_protocol_version")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let transport = entry
                        .get("transport")
                        .and_then(|v| serde_json::from_value::<ProtocolTransport>(v.clone()).ok())
                        .unwrap_or(if online {
                            ProtocolTransport::Owod
                        } else {
                            ProtocolTransport::Offline
                        });
                    let compat = entry
                        .get("protocol_compat")
                        .and_then(|v| serde_json::from_value::<ProtocolCompat>(v.clone()).ok())
                        .unwrap_or_else(|| {
                            classify_compat(protocol_version.as_deref(), server_ver, server_min_ver)
                        });
                    components_protocol.push(ComponentProtocolStatus {
                        service_id: service_id.to_owned(),
                        online,
                        transport: protocol_transport_label(transport).to_owned(),
                        protocol_version,
                        negotiated_protocol_version,
                        protocol_compat: compat,
                        protocol_status: protocol_status_label(compat, Some(transport)).to_owned(),
                        upgrade_hint: protocol_upgrade_hint(service_id, compat, Some(transport)),
                    });
                }
            }
            OwodOutcome::Ok(OwodStatusProbe {
                daemon_version: hello_res.daemon_version,
                daemon_pid,
                daemon_status,
                daemon_uptime_secs,
                protocol_version: server_ver.to_string(),
                min_protocol_version: server_min_ver.to_string(),
                capabilities: hello_res.capabilities,
                connected_services,
                components_protocol,
            })
        }
        Err(err) => classify_ctl_error(err),
    }
}

/// Sends `update.drain` to `owod.sock` without triggering version-mismatch self-heal.
pub fn owod_update_drain(
    cfg: &OwodClientConfig,
    target_version: &str,
    deadline_ms: u64,
) -> OwodOutcome<Map<String, Value>> {
    let (mut client, _hello) = match connect_once(cfg) {
        Ok(pair) => pair,
        Err(err) => return classify_ctl_error(err),
    };
    let mut map = Map::new();
    map.insert(
        "target_version".into(),
        Value::String(target_version.to_string()),
    );
    map.insert("deadline_ms".into(), Value::from(deadline_ms));
    match client.call("update.drain", map) {
        Ok(res_map) => OwodOutcome::Ok(res_map),
        Err(err) => classify_ctl_error(err),
    }
}

/// Calls `command.invoke` on `owod.sock`.
pub fn owod_command_invoke(
    cfg: &OwodClientConfig,
    params: &CommandInvokeParams,
) -> OwodOutcome<CommandInvokeResult> {
    if let Err(err) = params.validate() {
        return OwodOutcome::FailClosed(err);
    }
    let mut client = match connect_owod(cfg) {
        OwodOutcome::Ok(c) => c,
        OwodOutcome::Fallback(r) => return OwodOutcome::Fallback(r),
        OwodOutcome::FailClosed(e) => return OwodOutcome::FailClosed(e),
    };
    let mut map = Map::new();
    map.insert("command".into(), Value::String(params.command.clone()));
    map.insert("arguments".into(), Value::Object(params.arguments.clone()));
    if let Some(ms) = params.timeout_ms {
        map.insert("timeout_ms".into(), Value::from(ms));
    }
    if let Some(ref tok) = params.approval_token {
        map.insert("approval_token".into(), Value::String(tok.clone()));
    }
    match client.call("command.invoke", map) {
        Ok(mut res_map) => {
            let command = res_map
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or(&params.command)
                .to_string();
            let service_id = res_map
                .get("service_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let duration_ms = res_map.get("duration_ms").and_then(Value::as_u64);
            let output = match res_map.remove("output") {
                Some(Value::Object(obj)) => obj,
                _ => Map::new(),
            };
            OwodOutcome::Ok(CommandInvokeResult {
                command,
                service_id,
                duration_ms,
                output,
            })
        }
        Err(err) => classify_ctl_error(err),
    }
}

/// Reads one validated `0600` non-symlink cached manifest from
/// `<runtime_dir>/cache/abilities/<service_id>.json`.
#[must_use]
pub fn read_cached_ability(runtime_dir: &Path, service_id: &str) -> Option<ProductAbilitiesRecord> {
    if !is_valid_service_id(service_id) {
        return None;
    }
    let path = runtime_dir
        .join("cache")
        .join("abilities")
        .join(format!("{service_id}.json"));
    let (raw, _fp) = read_secure_string(&path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let mut record = parse_product_record(&val)?;
    if record.service_id != service_id {
        return None;
    }
    record.online = false;
    record.pid = None;
    record.validate().ok()?;
    Some(record)
}

/// Reads all validated `0600` non-symlink cached manifests from `<runtime_dir>/cache/abilities/`.
#[must_use]
pub fn read_all_cached_abilities(runtime_dir: &Path) -> Vec<ProductAbilitiesRecord> {
    let dir = runtime_dir.join("cache").join("abilities");
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok((raw, _fp)) = read_secure_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(mut record) = parse_product_record(&val) else {
            continue;
        };
        record.online = false;
        record.pid = None;
        if record.validate().is_ok() {
            out.push(record);
        }
    }
    out.sort_unstable_by(|a, b| a.service_id.cmp(&b.service_id));
    out
}

/// Converts [`AbilitiesGetResult`] into a `serde_json::Value` without monomorphizing full
/// `owo-ctl` serde serializers inside the `< 2 MiB` `owo` CLI binary.
#[must_use]
pub fn abilities_result_to_value(res: &AbilitiesGetResult) -> Value {
    let products: Vec<Value> = res
        .products
        .iter()
        .map(|p| {
            let commands: Vec<Value> = p
                .abilities
                .commands
                .iter()
                .map(|c| {
                    let tier = match c.risk_tier {
                        RiskTier::ReadOnly => "read_only",
                        RiskTier::Write => "write",
                        RiskTier::Privileged => "privileged",
                        RiskTier::Physical => "physical",
                        _ => "write",
                    };
                    let mut cmd_obj = json!({
                        "name": c.name,
                        "description": c.description,
                        "input_schema": c.input_schema,
                        "output_schema": c.output_schema,
                        "risk_tier": tier,
                        "requires_approval": c.requires_approval,
                        "async_job": c.async_job,
                        "idempotent": c.idempotent,
                        "deprecated": c.deprecated,
                    });
                    if let (Some(m), Some(sv)) = (cmd_obj.as_object_mut(), c.since_version.as_ref())
                    {
                        m.insert("since_version".into(), Value::String(sv.clone()));
                    }
                    cmd_obj
                })
                .collect();
            let events: Vec<Value> = p
                .abilities
                .events
                .iter()
                .map(|e| {
                    let mut ev = json!({
                        "topic": e.topic,
                        "description": e.description,
                    });
                    if let (Some(m), Some(ps)) = (ev.as_object_mut(), e.payload_schema.as_ref()) {
                        m.insert("payload_schema".into(), Value::Object(ps.clone()));
                    }
                    ev
                })
                .collect();
            let surfaces: Vec<Value> = p
                .abilities
                .surfaces
                .iter()
                .map(|s| {
                    let mut sf = json!({
                        "surface": s.surface,
                        "title": s.title,
                        "description": s.description,
                    });
                    if let Some(m) = sf.as_object_mut() {
                        if let Some(ref path) = s.path {
                            m.insert("path".into(), Value::String(path.clone()));
                        }
                        if !s.route_params.is_empty() {
                            m.insert("route_params".into(), json!(s.route_params));
                        }
                    }
                    sf
                })
                .collect();
            let compat = p.protocol_compat.unwrap_or_else(|| {
                classify_compat(
                    p.protocol_version.as_deref(),
                    PROTOCOL_VERSION,
                    MIN_PROTOCOL_VERSION,
                )
            });
            let status_label = protocol_status_label(compat, p.transport);
            let upgrade_hint = protocol_upgrade_hint(&p.service_id, compat, p.transport);
            let mut obj = json!({
                "service_id": p.service_id,
                "version": p.version,
                "online": p.online,
                "protocol_compat": compat.as_str(),
                "protocol_status": status_label,
                "capabilities": p.capabilities,
                "abilities": {
                    "commands": commands,
                    "events": events,
                    "surfaces": surfaces,
                }
            });
            if let Some(m) = obj.as_object_mut() {
                if let Some(pid) = p.pid {
                    m.insert("pid".into(), Value::from(pid));
                }
                if let Some(ref pv) = p.protocol_version {
                    m.insert("protocol_version".into(), Value::String(pv.clone()));
                }
                if let Some(ref npv) = p.negotiated_protocol_version {
                    m.insert(
                        "negotiated_protocol_version".into(),
                        Value::String(npv.clone()),
                    );
                }
                if let Some(tr) = p.transport {
                    m.insert(
                        "transport".into(),
                        Value::String(protocol_transport_label(tr).to_owned()),
                    );
                }
                if let Some(hint) = upgrade_hint {
                    m.insert("upgrade_hint".into(), Value::String(hint));
                }
            }
            obj
        })
        .collect();
    json!({ "products": products })
}

/// Parses a JSON value produced by `abilities_result_to_value` back into [`AbilitiesGetResult`].
pub fn parse_abilities_result(val: &Value) -> Option<AbilitiesGetResult> {
    let arr = val.get("products")?.as_array()?;
    let mut products = Vec::with_capacity(arr.len());
    for item in arr {
        products.push(parse_product_record(item)?);
    }
    Some(AbilitiesGetResult { products })
}

fn parse_product_record(val: &Value) -> Option<ProductAbilitiesRecord> {
    let obj = val.as_object()?;
    let service_id = obj.get("service_id")?.as_str()?.to_string();
    let version = obj.get("version")?.as_str()?.to_string();
    let online = obj.get("online")?.as_bool()?;
    let pid = obj
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let protocol_version = obj
        .get("protocol_version")
        .and_then(Value::as_str)
        .map(String::from);
    let negotiated_protocol_version = obj
        .get("negotiated_protocol_version")
        .and_then(Value::as_str)
        .map(String::from);
    let transport = obj
        .get("transport")
        .and_then(|v| serde_json::from_value::<ProtocolTransport>(v.clone()).ok());
    let protocol_compat = obj
        .get("protocol_compat")
        .and_then(|v| serde_json::from_value::<ProtocolCompat>(v.clone()).ok());
    let capabilities = obj
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let abilities_obj = obj.get("abilities")?.as_object()?;
    let commands = abilities_obj
        .get("commands")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(parse_command_spec)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let events = abilities_obj
        .get("events")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(parse_event_spec).collect::<Vec<_>>())
        .unwrap_or_default();
    let surfaces = abilities_obj
        .get("surfaces")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(parse_surface_spec)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Some(ProductAbilitiesRecord {
        service_id,
        version,
        online,
        pid,
        protocol_version,
        negotiated_protocol_version,
        transport,
        protocol_compat,
        capabilities,
        abilities: AbilityManifest {
            commands,
            events,
            surfaces,
        },
    })
}

fn parse_event_spec(val: &Value) -> Option<EventSpec> {
    let obj = val.as_object()?;
    Some(EventSpec {
        topic: obj.get("topic")?.as_str()?.to_string(),
        description: obj.get("description")?.as_str()?.to_string(),
        payload_schema: obj
            .get("payload_schema")
            .and_then(Value::as_object)
            .cloned(),
    })
}

fn parse_surface_spec(val: &Value) -> Option<SurfaceSpec> {
    let obj = val.as_object()?;
    let route_params = obj
        .get("route_params")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    Some(SurfaceSpec {
        surface: obj.get("surface")?.as_str()?.to_string(),
        path: obj.get("path").and_then(Value::as_str).map(String::from),
        title: obj.get("title")?.as_str()?.to_string(),
        description: obj.get("description")?.as_str()?.to_string(),
        route_params,
    })
}

fn parse_command_spec(val: &Value) -> Option<CommandSpec> {
    let obj = val.as_object()?;
    let name = obj.get("name")?.as_str()?.to_string();
    let description = obj.get("description")?.as_str()?.to_string();
    let input_schema = obj.get("input_schema")?.as_object()?.clone();
    let output_schema = obj
        .get("output_schema")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let risk_tier = match obj.get("risk_tier").and_then(Value::as_str) {
        Some("read_only") => RiskTier::ReadOnly,
        Some("write") => RiskTier::Write,
        Some("privileged") => RiskTier::Privileged,
        Some("physical") => RiskTier::Physical,
        _ => return None,
    };
    let requires_approval = obj
        .get("requires_approval")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some(CommandSpec {
        name,
        description,
        input_schema,
        output_schema,
        risk_tier,
        requires_approval,
        async_job: obj
            .get("async_job")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        idempotent: obj
            .get("idempotent")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        deprecated: obj
            .get("deprecated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        since_version: obj
            .get("since_version")
            .and_then(Value::as_str)
            .map(String::from),
    })
}

/// Converts a legacy Service RPC v1 `ServiceDescribeResult` into a [`ProductAbilitiesRecord`].
#[must_use]
pub fn describe_to_abilities_record(
    service_id: &str,
    desc: &ServiceDescribeResult,
    pid: Option<u32>,
) -> ProductAbilitiesRecord {
    let commands = desc
        .tools
        .iter()
        .map(|tool| tool_def_to_command_spec(service_id, tool))
        .collect();
    ProductAbilitiesRecord {
        service_id: service_id.to_string(),
        version: desc.version.clone(),
        online: true,
        pid,
        protocol_version: None,
        negotiated_protocol_version: None,
        transport: Some(ProtocolTransport::LegacyControlSock),
        protocol_compat: Some(ProtocolCompat::Unknown),
        capabilities: vec!["service_rpc_v1".into()],
        abilities: AbilityManifest {
            commands,
            events: Vec::new(),
            surfaces: Vec::new(),
        },
    }
}

fn tool_def_to_command_spec(service_id: &str, tool: &ServiceToolDef) -> CommandSpec {
    let wire_prefix = format!("owo_{service_id}_");
    let dot_prefix = format!("{service_id}.");
    let action = tool
        .name
        .strip_prefix(&wire_prefix)
        .or_else(|| tool.name.strip_prefix(&dot_prefix))
        .unwrap_or(&tool.name);
    let full_name = format!("{service_id}.{action}");
    let input_schema = tool.input_schema.as_object().cloned().unwrap_or_else(|| {
        let mut m = Map::new();
        m.insert("type".into(), Value::String("object".into()));
        m
    });
    let mut output_schema = Map::new();
    output_schema.insert("type".into(), Value::String("object".into()));
    let risk_tier = if tool.destructive {
        RiskTier::Privileged
    } else if tool.read_only {
        RiskTier::ReadOnly
    } else {
        RiskTier::Write
    };
    CommandSpec {
        name: full_name,
        description: if tool.description.is_empty() {
            format!("Invoke {action} on {service_id}")
        } else {
            tool.description.clone()
        },
        input_schema,
        output_schema,
        risk_tier,
        requires_approval: tool.destructive,
        async_job: false,
        idempotent: false,
        deprecated: false,
        since_version: None,
    }
}

/// Pillar 1 standalone fallback for `owo abilities`: probes direct `0600` `control.sock`
/// sockets via `service/describe` and optionally merges `0600` offline cached manifests.
#[must_use]
pub fn fallback_abilities(
    config_dir: &Path,
    runtime_dir: &Path,
    app_dirs: &[PathBuf],
    service_filter: Option<&str>,
    include_offline: bool,
) -> AbilitiesGetResult {
    let apps = discover_app_bundles(app_dirs);
    let sockets = collect_service_sockets(config_dir, runtime_dir, &apps);

    let mut by_service: BTreeMap<String, ProductAbilitiesRecord> = BTreeMap::new();

    for (svc, (sock_path, _source)) in sockets {
        if let Some(filter) = service_filter
            && filter != svc
        {
            continue;
        }
        if let Ok(mut client) = RpcClient::connect(&sock_path, SOCKET_PROBE_TIMEOUT)
            && let Ok(desc) = client.describe()
        {
            let pid = client.peer().pid.and_then(|p| u32::try_from(p).ok());
            by_service.insert(svc.clone(), describe_to_abilities_record(&svc, &desc, pid));
        }
    }

    if include_offline {
        for cached in read_all_cached_abilities(runtime_dir) {
            if let Some(filter) = service_filter
                && filter != cached.service_id
            {
                continue;
            }
            by_service
                .entry(cached.service_id.clone())
                .or_insert(cached);
        }
    }

    AbilitiesGetResult {
        products: by_service.into_values().collect(),
    }
}

/// Pillar 1 standalone fallback for `owo health`: probes direct `0600` `control.sock`
/// sockets via `ping` + `health` (`250 ms` timeout).
#[must_use]
pub fn fallback_health(
    config_dir: &Path,
    runtime_dir: &Path,
    app_dirs: &[PathBuf],
    service_filter: Option<&str>,
) -> Map<String, Value> {
    let apps = discover_app_bundles(app_dirs);
    let sockets = collect_service_sockets(config_dir, runtime_dir, &apps);
    let cached_ids: std::collections::BTreeSet<String> = read_all_cached_abilities(runtime_dir)
        .into_iter()
        .map(|r| r.service_id)
        .collect();

    let mut services = Vec::new();
    for (svc, (sock_path, source)) in sockets {
        if let Some(filter) = service_filter
            && filter != svc
        {
            continue;
        }
        let probe = probe_socket(&svc, &sock_path, &source);
        if !probe.exists && !cached_ids.contains(&svc) && service_filter.is_none() {
            continue;
        }
        let (status, version, uptime_secs) = if let Some(h) = probe.health {
            let st = match h.status {
                HealthStatus::Ok => "healthy",
                HealthStatus::Degraded => "degraded",
                HealthStatus::Error => "error",
            };
            (st, h.version, h.uptime_secs)
        } else if let Some(p) = probe.ping {
            ("healthy", p.version, 0)
        } else {
            ("offline", "unknown".to_string(), 0)
        };
        services.push(json!({
            "service_id": svc,
            "status": status,
            "version": version,
            "uptime_secs": uptime_secs,
            "subsystems": [],
        }));
    }

    let mut out = Map::new();
    out.insert("daemon_status".into(), Value::String("stopping".into()));
    out.insert("daemon_uptime_secs".into(), Value::from(0u64));
    out.insert("services".into(), Value::Array(services));
    out
}

/// Pillar 1 standalone fallback for `command.invoke` over direct `0600` `control.sock`,
/// enforcing local fail-closed `mcp-policy.toml`, `RULE-036` secret scanning, and on-disk
/// `approvals/apr_*.json`.
#[allow(clippy::too_many_arguments)]
pub fn fallback_invoke(
    config_dir: &Path,
    runtime_dir: &Path,
    app_dirs: &[PathBuf],
    service_id: &str,
    action: &str,
    arguments: &Map<String, Value>,
    approval_token: Option<&str>,
    timeout: Duration,
) -> Result<CommandInvokeResult, String> {
    let args_val = Value::Object(arguments.clone());
    if scan_json_for_secrets("command.invoke.arguments", &args_val).is_err() {
        return Err(
            "SECRET_REJECTED: arguments contain a disallowed secret or credential pattern.\nRemove credentials or secret tokens from arguments before retrying."
                .into(),
        );
    }

    let apps = discover_app_bundles(app_dirs);
    let sockets = collect_service_sockets(config_dir, runtime_dir, &apps);
    let Some((sock_path, _source)) = sockets.get(service_id) else {
        return Err(format!(
            "service '{service_id}' is not registered and no direct control.sock was found"
        ));
    };

    let mut client = RpcClient::connect(sock_path, timeout).map_err(|e| {
        format!(
            "failed to connect to standalone '{service_id}' socket ({}): {e}",
            sock_path.display()
        )
    })?;

    // Inspect service/describe to check tool metadata (read_only / destructive / wire name).
    let desc = client.describe().ok();
    let matched_tool = desc.as_ref().and_then(|d| {
        let wire_name = format!("owo_{service_id}_{action}");
        let dot_name = format!("{service_id}.{action}");
        d.tools
            .iter()
            .find(|t| t.name == action || t.name == wire_name || t.name == dot_name)
    });

    let read_only = matched_tool.is_some_and(|t| t.read_only);
    let destructive = matched_tool.is_some_and(|t| t.destructive);
    let explicit_kill_switch = matched_tool.is_some_and(|t| t.safety_kill_switch);
    let call_name = matched_tool.map(|t| t.name.as_str()).unwrap_or(action);

    // Local mcp-policy.toml evaluation (default-open on absent file, fail-closed on corrupt/insecure).
    let (policy, _policy_valid, _diag) = ConfigStore::new(config_dir).load_mcp_policy_fail_closed();
    let tier = policy.effective_tier(service_id, None);
    let action_override = policy.effective_action_override(service_id, action, None);
    let mux_allow_orch = policy
        .services
        .mux
        .as_ref()
        .is_none_or(|m| m.allow_orchestrate);
    let safety_kill_switch = !crate::discovery::is_hard_denied_with_safety(
        service_id,
        action,
        read_only,
        destructive,
        explicit_kill_switch,
        tier,
        mux_allow_orch,
    ) && crate::discovery::is_allowed_safety_kill_switch(
        service_id,
        action,
        explicit_kill_switch,
        destructive,
    );

    let needs_approval = match action_override {
        Some(owo_config::ActionDecision::Deny) => {
            return Err(format!(
                "POLICY_DENIED: '{service_id}.{action}' is denied by ~/.config/owo/mcp-policy.toml."
            ));
        }
        Some(owo_config::ActionDecision::PromptUser) => true,
        Some(owo_config::ActionDecision::Allow) => false,
        None => match tier {
            PolicyTier::Off => {
                return Err(format!(
                    "POLICY_DENIED: service '{service_id}' is set to 'deny' in ~/.config/owo/mcp-policy.toml."
                ));
            }
            PolicyTier::ReadOnly => {
                if safety_kill_switch {
                    false
                } else if !read_only || destructive {
                    return Err(format!(
                        "POLICY_DENIED: '{service_id}.{action}' is not read-only under policy tier 'read-only'."
                    ));
                } else {
                    false
                }
            }
            PolicyTier::PromptUser => !safety_kill_switch,
            PolicyTier::Allow => {
                policy.requires_opt_in_approval(service_id, !read_only, destructive)
            }
        },
    };

    if needs_approval {
        let approvals_dir = runtime_dir.join("approvals");
        let approval_store =
            ApprovalStore::new(approvals_dir).with_config_dir(config_dir.to_path_buf());
        if let Some(token) = approval_token {
            let card = approval_store
                .get(token)
                .map_err(|e| format!("UNAUTHORIZED: invalid approval token '{token}': {e}"))?;
            if card.status != ApprovalStatus::Approved {
                return Err(format!(
                    "UNAUTHORIZED: approval card '{token}' is {:?} (must be approved in `owo ui approve`).",
                    card.status
                ));
            }
            let matches_action = match &card.action {
                ApprovalKind::ServiceCall {
                    service,
                    tool,
                    arguments: card_args,
                    ..
                } => {
                    service == service_id
                        && (tool == action || tool == call_name)
                        && card_args == &args_val
                }
                _ => false,
            };
            if !matches_action {
                return Err(format!(
                    "UNAUTHORIZED: approval token '{token}' does not match '{service_id}.{action}'."
                ));
            }
        } else {
            let card = approval_store
                .stage(ApprovalKind::ServiceCall {
                    service: service_id.to_string(),
                    tool: action.to_string(),
                    args_summary: summarize_service_args(&args_val),
                    arguments: args_val.clone(),
                })
                .map_err(|e| format!("failed to stage Micro-Approval Card: {e}"))?;
            return Err(format!(
                "APPROVAL_REQUIRED: '{service_id}.{action}' requires human confirmation (approval_id: {}).\n\
                 Review and approve in `owo ui approve`, then re-run with `--approval-token {}`.",
                card.id, card.id
            ));
        }
    }

    let start = Instant::now();
    let res = client
        .call_tool(call_name, args_val)
        .map_err(|e| format!("service '{service_id}' RPC error: {e}"))?;
    let duration_ms = start.elapsed().as_millis() as u64;

    if res.is_error {
        let msg = res
            .content
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        return Err(if msg.is_empty() {
            format!("'{service_id}.{action}' returned an error")
        } else {
            msg
        });
    }

    let mut output = Map::new();
    if res.content.len() == 1
        && let Ok(Value::Object(parsed)) = serde_json::from_str::<Value>(&res.content[0].text)
    {
        output = parsed;
    } else {
        let texts: Vec<Value> = res
            .content
            .into_iter()
            .map(|c| Value::String(c.text))
            .collect();
        output.insert("content".into(), Value::Array(texts));
    }

    // RULE-036: scan response before returning (never echo matched text).
    if scan_json_for_secrets("command.invoke.output", &Value::Object(output.clone())).is_err() {
        return Err(
            "SECRET_REJECTED: service response contained a disallowed secret or credential pattern."
                .into(),
        );
    }

    Ok(CommandInvokeResult {
        command: format!("{service_id}.{action}"),
        service_id: service_id.to_string(),
        duration_ms: Some(duration_ms),
        output,
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use owo_ctl::ErrorObject;

    use super::*;

    #[test]
    fn fallback_eligibility_matches_owod_section_4_3() {
        // Eligible: ENOENT, ECONNREFUSED, UNAVAILABLE.
        assert!(is_fallback_eligible(&CtlError::io(
            "connect",
            io::Error::new(ErrorKind::NotFound, "missing")
        )));
        assert!(is_fallback_eligible(&CtlError::io(
            "connect",
            io::Error::new(ErrorKind::ConnectionRefused, "refused")
        )));
        assert!(is_fallback_eligible(&CtlError::Remote(ErrorObject::new(
            ErrorCode::Unavailable,
            "draining"
        ))));

        // Fail closed (NEVER fall back): all security/policy/approval/auth errors.
        for code in [
            ErrorCode::Unauthorized,
            ErrorCode::PtyAncestryDenied,
            ErrorCode::PolicyDenied,
            ErrorCode::ApprovalRequired,
            ErrorCode::SecretRejected,
            ErrorCode::InvalidParams,
            ErrorCode::MethodNotFound,
        ] {
            assert!(
                !is_fallback_eligible(&CtlError::Remote(ErrorObject::new(code, "denied"))),
                "code {code} must fail closed"
            );
        }
        assert!(!is_fallback_eligible(&CtlError::PeerUidMismatch {
            peer_uid: 999,
            expected_uid: 501,
        }));
        assert!(!is_fallback_eligible(&CtlError::SymlinkRefused(
            PathBuf::from("/tmp/evil")
        )));
        assert!(!is_fallback_eligible(&CtlError::InsecurePermissions {
            path: PathBuf::from("/tmp/evil"),
            mode: 0o666,
            uid: 501,
            expected_uid: 501,
            reason: "world-writable".into(),
        }));
        assert!(!is_fallback_eligible(&CtlError::PtyAncestryDenied(
            "descendant".into()
        )));
    }

    #[test]
    fn formats_approval_required_with_recovery_guidance() {
        let err = CtlError::Remote(
            ErrorObject::new(ErrorCode::ApprovalRequired, "needs approval")
                .with_approval_id("apr_0123456789abcdef"),
        );
        let msg = format_ctl_error(&err);
        assert!(msg.contains("APPROVAL_REQUIRED"));
        assert!(msg.contains("apr_0123456789abcdef"));
        assert!(msg.contains("owo ui approve"));
        assert!(msg.contains("--approval-token apr_0123456789abcdef"));
    }

    #[test]
    fn effective_tier_honors_services_extra_and_default_action() {
        let mut policy = owo_config::McpPolicyConfig::default_open_allow_all();
        policy.default_action = PolicyTier::ReadOnly;
        policy.services.extra.insert(
            "room".into(),
            owo_config::McpGenericServicePolicy {
                mode: PolicyTier::Allow,
                require_approval_for_writes: true,
                ..Default::default()
            },
        );
        assert_eq!(policy.effective_tier("room", None), PolicyTier::Allow);
        assert_eq!(policy.effective_tier("speak", None), PolicyTier::ReadOnly);
        assert_eq!(policy.effective_tier("unknown", None), PolicyTier::ReadOnly);
    }
}
