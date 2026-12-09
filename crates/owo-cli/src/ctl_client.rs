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

use owo_config::{
    ConfigStore, McpPolicyConfig, PolicyTier, read_secure_string, scan_json_for_secrets,
};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, AbilityManifest, ClientIdentity, CommandInvokeParams,
    CommandInvokeResult, CommandSpec, CtlClient, CtlError, ErrorCode, FleetHealthEntry,
    FleetHealthStatus, HealthGetParams, HealthGetResult, HelloParams, PROTOCOL_NAME,
    PROTOCOL_VERSION, PeerAuthPolicy, PeerRole, ProductAbilitiesRecord, RiskTier,
    ServiceHealthStatus, UpdateDrainParams, is_valid_service_id, resolve_socket_path,
};
use owo_ipc::{HealthStatus, RpcClient, ServiceDescribeResult, ServiceToolDef};
use serde_json::{Map, Value, json};

use crate::discovery::{
    SOCKET_PROBE_TIMEOUT, collect_service_sockets, discover_app_bundles, probe_socket,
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
    /// Builds the default `owod.sock` client config using `SPEC.md` §2.1 path resolution.
    pub fn from_defaults() -> Result<Self, String> {
        let socket_path = resolve_socket_path().map_err(|e| e.to_string())?;
        Ok(Self {
            socket_path,
            expected_version: env!("CARGO_PKG_VERSION").to_string(),
            connect_timeout: OWOD_CONNECT_TIMEOUT,
            version_heal_retry_delay: VERSION_HEAL_RETRY_DELAY,
            auth_policy: PeerAuthPolicy::default(),
        })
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
        min_version: PROTOCOL_VERSION,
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
        let drain = UpdateDrainParams {
            target_version: cfg.expected_version.clone(),
            deadline_ms: Some(VERSION_HEAL_DRAIN_DEADLINE_MS),
            timeout_ms: None,
            force: None,
        };
        if let Ok(Value::Object(params)) = serde_json::to_value(&drain) {
            let _ = client.call("update.drain", params);
        }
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
    let mut client =
        CtlClient::connect_with_policy(&cfg.socket_path, cfg.connect_timeout, &cfg.auth_policy)?;
    let hello = build_hello_params(&cfg.expected_version);
    let hello_res = client.handshake(&hello)?;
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
    let Value::Object(map) = (match serde_json::to_value(params) {
        Ok(v) => v,
        Err(e) => return OwodOutcome::FailClosed(CtlError::InvalidParams(e.to_string())),
    }) else {
        return OwodOutcome::FailClosed(CtlError::InvalidParams(
            "abilities.get params did not serialize to object".into(),
        ));
    };
    match client.call("abilities.get", map) {
        Ok(res_map) => match serde_json::from_value::<AbilitiesGetResult>(Value::Object(res_map)) {
            Ok(parsed) => OwodOutcome::Ok(parsed),
            Err(e) => OwodOutcome::FailClosed(CtlError::InvalidFrame(format!(
                "invalid abilities.get result: {e}"
            ))),
        },
        Err(err) => classify_ctl_error(err),
    }
}

/// Calls `health.get` on `owod.sock`.
pub fn owod_health_get(
    cfg: &OwodClientConfig,
    params: &HealthGetParams,
) -> OwodOutcome<HealthGetResult> {
    let mut client = match connect_owod(cfg) {
        OwodOutcome::Ok(c) => c,
        OwodOutcome::Fallback(r) => return OwodOutcome::Fallback(r),
        OwodOutcome::FailClosed(e) => return OwodOutcome::FailClosed(e),
    };
    let Value::Object(map) = (match serde_json::to_value(params) {
        Ok(v) => v,
        Err(e) => return OwodOutcome::FailClosed(CtlError::InvalidParams(e.to_string())),
    }) else {
        return OwodOutcome::FailClosed(CtlError::InvalidParams(
            "health.get params did not serialize to object".into(),
        ));
    };
    match client.call("health.get", map) {
        Ok(res_map) => match serde_json::from_value::<HealthGetResult>(Value::Object(res_map)) {
            Ok(parsed) => OwodOutcome::Ok(parsed),
            Err(e) => OwodOutcome::FailClosed(CtlError::InvalidFrame(format!(
                "invalid health.get result: {e}"
            ))),
        },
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
    let Value::Object(map) = (match serde_json::to_value(params) {
        Ok(v) => v,
        Err(e) => return OwodOutcome::FailClosed(CtlError::InvalidParams(e.to_string())),
    }) else {
        return OwodOutcome::FailClosed(CtlError::InvalidParams(
            "command.invoke params did not serialize to object".into(),
        ));
    };
    match client.call("command.invoke", map) {
        Ok(res_map) => {
            match serde_json::from_value::<CommandInvokeResult>(Value::Object(res_map)) {
                Ok(parsed) => OwodOutcome::Ok(parsed),
                Err(e) => OwodOutcome::FailClosed(CtlError::InvalidFrame(format!(
                    "invalid command.invoke result: {e}"
                ))),
            }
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
    let mut record: ProductAbilitiesRecord = serde_json::from_str(&raw).ok()?;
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
        let Ok(mut record) = serde_json::from_str::<ProductAbilitiesRecord>(&raw) else {
            continue;
        };
        record.online = false;
        record.pid = None;
        if record.validate().is_ok() {
            out.push(record);
        }
    }
    out.sort_by(|a, b| a.service_id.cmp(&b.service_id));
    out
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
) -> HealthGetResult {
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
                HealthStatus::Ok => FleetHealthStatus::Healthy,
                HealthStatus::Degraded => FleetHealthStatus::Degraded,
                HealthStatus::Error => FleetHealthStatus::Error,
            };
            (st, h.version, h.uptime_secs)
        } else if let Some(p) = probe.ping {
            (FleetHealthStatus::Healthy, p.version, 0)
        } else {
            (FleetHealthStatus::Offline, "unknown".to_string(), 0)
        };
        services.push(FleetHealthEntry {
            service_id: svc,
            status,
            version,
            uptime_secs,
            heartbeat_age_ms: None,
            ui_hang_count: None,
            subsystems: Vec::new(),
            last_error: None,
        });
    }

    HealthGetResult {
        daemon_status: ServiceHealthStatus::Stopping,
        daemon_uptime_secs: 0,
        services,
    }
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
    if let Err(secret_err) = scan_json_for_secrets("command.invoke.arguments", &args_val) {
        return Err(format!(
            "SECRET_REJECTED: {secret_err}\nRemove credentials or secret tokens from arguments before retrying."
        ));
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
    let call_name = matched_tool.map(|t| t.name.as_str()).unwrap_or(action);

    // Fail-closed local mcp-policy.toml evaluation.
    let (policy, _degraded, _diag) = ConfigStore::new(config_dir).load_mcp_policy_fail_closed();
    let tier = standalone_service_tier(&policy, service_id);
    let privileged_hw =
        service_id == "hardware" && crate::mcp::is_privileged_hardware_action(action, destructive);

    let needs_approval = match tier {
        PolicyTier::Off => {
            return Err(format!(
                "POLICY_DENIED: service '{service_id}' is set to 'off' in ~/.config/owo/mcp-policy.toml."
            ));
        }
        PolicyTier::ReadOnly => {
            if !read_only || destructive || privileged_hw {
                return Err(format!(
                    "POLICY_DENIED: '{service_id}.{action}' is not read-only under policy tier 'read-only'."
                ));
            }
            false
        }
        PolicyTier::PromptUser => true,
        PolicyTier::Allow => destructive || privileged_hw,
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
                ApprovalKind::ServiceCall { service, tool, .. } => {
                    service == service_id && (tool == action || tool == call_name)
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

    // RULE-036: scan response before returning.
    if let Err(secret_err) =
        scan_json_for_secrets("command.invoke.output", &Value::Object(output.clone()))
    {
        return Err(format!(
            "SECRET_REJECTED: response contained secret ({secret_err})"
        ));
    }

    Ok(CommandInvokeResult {
        command: format!("{service_id}.{action}"),
        service_id: service_id.to_string(),
        duration_ms: Some(duration_ms),
        output,
    })
}

fn standalone_service_tier(policy: &McpPolicyConfig, service_id: &str) -> PolicyTier {
    match service_id {
        "control" => policy
            .services
            .control
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "mux" => policy
            .services
            .mux
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "speak" => policy
            .services
            .speak
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "hardware" => policy
            .services
            .hardware
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "macros" => policy
            .services
            .macros
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "print" => policy
            .services
            .print
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "maker" => policy
            .services
            .maker
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "config" => policy
            .services
            .config
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        "harness" => policy
            .services
            .harness
            .as_ref()
            .map_or(policy.default_action, |s| s.mode),
        _ => policy.default_action,
    }
}

/// Helper to build a JSON representation of an [`OwodOutcome`] error for `--json` mode.
#[must_use]
pub fn json_error_payload(code: &str, message: &str, approval_id: Option<&str>) -> Value {
    let mut obj = json!({
        "ok": false,
        "code": code,
        "message": message,
    });
    if let Some(id) = approval_id
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("approval_id".into(), Value::String(id.to_string()));
    }
    obj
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
}
