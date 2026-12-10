//! Control Console streaming, command invocation, approvals, redaction, and IPC error mapping.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use owo_config::{
    PolicyTier, detect_secret_in_str, ensure_secure_dir, open_secure_read, scan_json_for_secrets,
};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, CommandInvokeParams, CommandInvokeResult, CtlError,
    ErrorCode, is_valid_command_name,
};
use owo_ipc::IpcError;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::ctl_client::{connect_owod_client, is_fallback_eligible, owod_call_typed};
use crate::discovery::SOCKET_PROBE_TIMEOUT;
use crate::ui_approvals::{
    ApprovalDecision, ApprovalKind, PRESENCE_CHECK_FAILED_PREFIX, summarize_service_args,
};

use super::{ApiReply, UiAppState};

/// Maximum number of redacted entries returned by `GET /api/console/stream` (`OWOD.md` §4.2).
const CONSOLE_STREAM_LIMIT: usize = 256;

/// Hard byte cap on redacted metadata previews in Control Console rows (`OWOD.md` §4.2).
const CONSOLE_PREVIEW_MAX_BYTES: usize = 512;

const CONSOLE_SENSITIVE_KEY_FRAGMENTS: [&str; 6] = [
    "token",
    "secret",
    "password",
    "api_key",
    "access_code",
    "authorization",
];

#[derive(Debug, Deserialize)]
struct ApproveConfirmBody {
    id: String,
    decision: ApprovalDecision,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleInvokeBody {
    command: String,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    approval_token: Option<String>,
}

impl UiAppState {
    /// `GET /api/console/stream`: returns the redacted 256-entry control-plane stream and
    /// live `abilities.get` catalog for the Control Console / Mini-Terminal panel (`OWOD.md` §4.2).
    pub(crate) fn handle_console_stream(&self) -> ApiReply {
        let entries = read_redacted_console_entries(&self.runtime_dir);
        let (owod_connected, abilities) = match connect_owod_client(
            &self.runtime_dir,
            "owo-ui",
            "origin:ui",
            SOCKET_PROBE_TIMEOUT,
        )
        .and_then(|mut client| {
            owod_call_typed::<_, AbilitiesGetResult>(
                &mut client,
                "abilities.get",
                &AbilitiesGetParams {
                    service_id: None,
                    include_offline: false,
                },
            )
        }) {
            Ok(res) => {
                let mut catalog = Vec::new();
                for prod in res.products {
                    if !prod.online {
                        continue;
                    }
                    for cmd in prod.abilities.commands {
                        catalog.push(json!({
                            "command": cmd.name,
                            "service_id": prod.service_id,
                            "description": cmd.description,
                            "risk_tier": cmd.risk_tier,
                            "requires_approval": cmd.requires_approval,
                            "input_schema": cmd.input_schema,
                        }));
                    }
                }
                (true, catalog)
            }
            Err(_) => (false, Vec::new()),
        };

        ApiReply::ok(json!({
            "owod_connected": owod_connected,
            "entries": entries,
            "abilities": abilities,
        }))
    }

    /// `POST /api/console/invoke`: typed `command.invoke` dispatcher (`CallerOrigin::HumanUi`),
    /// enforcing `RULE-036` secret scanning, `mcp-policy.toml`, and Pillar 5 `APPROVAL_REQUIRED`
    /// staging with zero shell execution (`OWOD.md` §4.2).
    pub(super) fn handle_console_invoke(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ConsoleInvokeBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid console invoke body: {err}")),
        };
        let command = req.command.trim();
        if !is_valid_command_name(command) {
            return ApiReply::err(
                400,
                format!("invalid command '{command}' (expected '<service_id>.<action>')"),
            );
        }
        let args_val = if req.arguments.is_null() {
            json!({})
        } else if req.arguments.is_object() {
            req.arguments
        } else {
            return ApiReply::err(400, "console invoke 'arguments' must be a JSON object");
        };

        // Fail-closed RULE-036 secret scan before any socket I/O or logging.
        if scan_json_for_secrets("console.invoke", &args_val).is_err() {
            return ApiReply {
                status: 400,
                body: json!({
                    "ok": false,
                    "code": "SECRET_REJECTED",
                    "error": "Payload rejected by RULE-036 secret scanner.",
                }),
                should_shutdown: false,
            };
        }

        let args_map = args_val.as_object().cloned().unwrap_or_default();
        let owod_res = connect_owod_client(
            &self.runtime_dir,
            "owo-ui",
            "origin:ui",
            self.svc_rpc_timeout,
        )
        .and_then(|mut client| {
            let params = CommandInvokeParams {
                command: command.to_owned(),
                arguments: args_map,
                timeout_ms: Some(self.svc_rpc_timeout.as_millis() as u64),
                approval_token: req.approval_token.clone(),
            };
            owod_call_typed::<_, CommandInvokeResult>(&mut client, "command.invoke", &params)
        });

        match owod_res {
            Ok(res) => ApiReply::ok(json!({
                "ok": true,
                "command": res.command,
                "service_id": res.service_id,
                "duration_ms": res.duration_ms,
                "output": redact_console_value(&Value::Object(res.output)),
            })),
            Err(CtlError::Remote(err)) if err.code == ErrorCode::ApprovalRequired => ApiReply {
                status: 202,
                body: json!({
                    "ok": false,
                    "code": "APPROVAL_REQUIRED",
                    "approval_id": err.approval_id,
                    "ui_surface": "approve",
                    "error": err.message,
                    "data": err.data,
                }),
                should_shutdown: false,
            },
            Err(err) if is_fallback_eligible(&err) => {
                self.console_invoke_standalone(command, &args_val)
            }
            Err(CtlError::Remote(err)) => {
                let status = match err.code {
                    ErrorCode::PolicyDenied
                    | ErrorCode::PtyAncestryDenied
                    | ErrorCode::Unauthorized => 403,
                    ErrorCode::MethodNotFound => 404,
                    ErrorCode::RateLimited => 429,
                    ErrorCode::SecretRejected
                    | ErrorCode::InvalidParams
                    | ErrorCode::JsonDepthExceeded
                    | ErrorCode::FrameTooLarge => 400,
                    _ => 502,
                };
                ApiReply {
                    status,
                    body: json!({
                        "ok": false,
                        "code": err.code.as_str(),
                        "error": err.message,
                    }),
                    should_shutdown: false,
                }
            }
            Err(err) => ApiReply {
                status: 403,
                body: json!({
                    "ok": false,
                    "code": "UNAUTHORIZED",
                    "error": err.to_string(),
                }),
                should_shutdown: false,
            },
        }
    }

    /// Standalone fallback for `POST /api/console/invoke` when `owod` is absent.
    /// Enforces `mcp-policy.toml`, Pillar 5 `APPROVAL_REQUIRED` staging (including destructive
    /// hardware tools), and `RULE-036` redaction.
    fn console_invoke_standalone(&self, command: &str, args_val: &Value) -> ApiReply {
        let Some((service, action)) = command.split_once('.') else {
            return ApiReply::err(400, format!("invalid command '{command}'"));
        };

        let (socket_path, tier, effective) = match self.resolve_service_policy_and_socket(service) {
            Ok(v) => v,
            Err(mut reply) => {
                if reply.status == 403
                    && let Value::Object(ref mut map) = reply.body
                {
                    map.insert("ok".to_owned(), Value::Bool(false));
                    map.insert("code".to_owned(), Value::String("POLICY_DENIED".to_owned()));
                }
                return reply;
            }
        };

        let action_override = effective
            .mcp_policy
            .effective_action_override(service, action, None);
        match action_override {
            Some(owo_config::ActionDecision::Deny) => {
                return ApiReply {
                    status: 403,
                    body: json!({
                        "ok": false,
                        "code": "POLICY_DENIED",
                        "error": format!("command '{command}' is denied by mcp-policy.toml"),
                    }),
                    should_shutdown: false,
                };
            }
            Some(owo_config::ActionDecision::PromptUser) => {
                return self.stage_console_approval(service, command, action, args_val);
            }
            Some(owo_config::ActionDecision::Allow) => {}
            None => {
                if tier == PolicyTier::PromptUser {
                    return self.stage_console_approval(service, command, action, args_val);
                }
            }
        }

        let (mut client, raw_tool) =
            match self.connect_and_find_tool(service, action, &socket_path, tier, &effective) {
                Ok(v) => v,
                Err(reply) => return reply,
            };

        if action_override.is_none()
            && effective.mcp_policy.requires_opt_in_approval(
                service,
                !raw_tool.read_only,
                raw_tool.destructive,
            )
        {
            return self.stage_console_approval(service, command, action, args_val);
        }

        match self.invoke_checked_tool(
            service,
            action,
            &socket_path,
            &mut client,
            &raw_tool.name,
            args_val.clone(),
        ) {
            Ok(output) => {
                let redacted = redact_console_value(&output);
                append_redacted_console_entry(
                    &self.runtime_dir,
                    service,
                    command,
                    "allow",
                    "direct",
                    true,
                    None,
                    args_val,
                );
                ApiReply::ok(json!({
                    "ok": true,
                    "command": command,
                    "service_id": service,
                    "duration_ms": 0,
                    "output": redacted,
                }))
            }
            Err(reply) => reply,
        }
    }

    fn stage_console_approval(
        &self,
        service: &str,
        command: &str,
        action: &str,
        args_val: &Value,
    ) -> ApiReply {
        match self.approvals.stage(ApprovalKind::ServiceCall {
            service: service.to_owned(),
            tool: action.to_owned(),
            args_summary: summarize_service_args(args_val),
            arguments: args_val.clone(),
        }) {
            Ok(card) => {
                append_redacted_console_entry(
                    &self.runtime_dir,
                    service,
                    command,
                    "prompt_user",
                    "staged",
                    false,
                    Some("APPROVAL_REQUIRED"),
                    args_val,
                );
                ApiReply {
                    status: 202,
                    body: json!({
                        "ok": false,
                        "code": "APPROVAL_REQUIRED",
                        "approval_id": card.id,
                        "ui_surface": "approve",
                        "error": format!("Action '{command}' requires approval in owo ui approve."),
                    }),
                    should_shutdown: false,
                }
            }
            Err(err) => ApiReply::err(400, err),
        }
    }

    pub(super) fn handle_approve_stage(&self, body_bytes: &[u8]) -> ApiReply {
        let kind: ApprovalKind = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return ApiReply::err(400, format!("invalid approval stage payload: {err}"));
            }
        };
        match self.approvals.stage(kind) {
            Ok(card) => ApiReply::ok(json!({ "approval": card })),
            Err(err) => ApiReply::err(400, err),
        }
    }

    pub(super) fn handle_approve_confirm(&self, body_bytes: &[u8]) -> ApiReply {
        let req: ApproveConfirmBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return ApiReply::err(400, format!("invalid approval confirm payload: {err}"));
            }
        };
        let mut svc_err_reply: Option<ApiReply> = None;
        match self.approvals.resolve_with_service_caller(
            &req.id,
            req.decision,
            &self.config_dir,
            |service, tool, arguments| match self
                .forward_approved_service_call(service, tool, arguments)
            {
                Ok(val) => Ok(val),
                Err(reply) => {
                    let msg = reply
                        .body
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("service call failed")
                        .to_string();
                    svc_err_reply = Some(reply);
                    Err(msg)
                }
            },
        ) {
            Ok(resolution) => match resolution.service_result {
                Some(result) => ApiReply::ok(json!({
                    "approval": resolution.card,
                    "result": result,
                })),
                None => ApiReply::ok(json!({ "approval": resolution.card })),
            },
            Err(err) => {
                if let Some(reply) = svc_err_reply {
                    reply
                } else if err.starts_with(PRESENCE_CHECK_FAILED_PREFIX) {
                    ApiReply::forbidden(err)
                } else {
                    ApiReply::err(400, err)
                }
            }
        }
    }
}

/// Scrubs any secret-matching scalar string before exposing it in UI JSON (`RULE-036`).
#[must_use]
pub(super) fn redact_scalar_str(raw: &str) -> String {
    if detect_secret_in_str(raw).is_some() {
        "[REDACTED]".to_string()
    } else {
        raw.to_string()
    }
}

/// Recursively redacts sensitive keys and secret-matching strings to `"[REDACTED]"` (`RULE-036`).
#[must_use]
pub(super) fn redact_console_value(value: &Value) -> Value {
    match value {
        Value::String(s) => {
            if detect_secret_in_str(s).is_some() {
                Value::String("[REDACTED]".to_owned())
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_console_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if CONSOLE_SENSITIVE_KEY_FRAGMENTS
                    .iter()
                    .any(|frag| lower.contains(frag))
                    || detect_secret_in_str(k).is_some()
                {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k.clone(), redact_console_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    }
}

fn truncate_console_preview(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &raw[..end])
}

/// Streams the last `CONSOLE_STREAM_LIMIT` (`256`) redacted entries from
/// `<runtime_dir>/mcp/audit.jsonl` (constant memory, handles files > 1 MiB, enforces
/// `O_NOFOLLOW`, `0600`, and same-UID via `open_secure_read`).
fn read_redacted_console_entries(runtime_dir: &Path) -> Vec<Value> {
    let audit_path = runtime_dir.join("mcp").join("audit.jsonl");
    let Ok((file, _)) = open_secure_read(&audit_path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut ring: VecDeque<Value> = VecDeque::with_capacity(CONSOLE_STREAM_LIMIT);
    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let mut redacted = redact_console_value(&parsed);
        if let Value::Object(ref mut obj) = redacted
            && let Some(Value::String(prev)) = obj.get("preview")
        {
            let bounded = truncate_console_preview(prev, CONSOLE_PREVIEW_MAX_BYTES);
            obj.insert("preview".to_owned(), Value::String(bounded));
        }
        if ring.len() >= CONSOLE_STREAM_LIMIT {
            let _ = ring.pop_front();
        }
        ring.push_back(redacted);
    }
    ring.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn append_redacted_console_entry(
    runtime_dir: &Path,
    service_id: &str,
    command: &str,
    decision: &str,
    approval_state: &str,
    ok: bool,
    error_code: Option<&str>,
    args_val: &Value,
) {
    let path = runtime_dir.join("mcp").join("audit.jsonl");
    let Some(parent) = path.parent() else {
        return;
    };
    if ensure_secure_dir(parent).is_err() {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return;
    }
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let preview_str =
        serde_json::to_string(&redact_console_value(args_val)).unwrap_or_else(|_| "{}".to_owned());
    let entry = json!({
        "ts_ms": ts_ms,
        "method": "command.invoke",
        "service_id": service_id,
        "command": command,
        "pid": std::process::id(),
        "caller_origin": "HumanUi",
        "decision": decision,
        "approval_state": approval_state,
        "duration_ms": 0,
        "ok": ok,
        "error_code": error_code,
        "preview": truncate_console_preview(&preview_str, CONSOLE_PREVIEW_MAX_BYTES),
    });
    let Ok(mut line) = serde_json::to_vec(&entry) else {
        return;
    };
    line.push(b'\n');
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        if let Err(err) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            eprintln!(
                "owo-ui: console audit chmod 0600 failed for {}: {err}",
                path.display()
            );
        }
        if let Err(err) = f.write_all(&line) {
            eprintln!(
                "owo-ui: console audit write failed for {}: {err}",
                path.display()
            );
        }
    }
}

pub(super) fn parse_json_object_body(context: &str, body_bytes: &[u8]) -> Result<Value, ApiReply> {
    if body_bytes.trim_ascii().is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(body_bytes) {
        Ok(obj @ Value::Object(_)) => Ok(obj),
        Ok(_) => Err(ApiReply::err(
            400,
            format!("{context}: arguments must be a JSON object"),
        )),
        Err(err) => Err(ApiReply::err(
            400,
            format!("{context}: invalid JSON body: {err}"),
        )),
    }
}

pub(super) fn mux_not_running(err: &IpcError) -> bool {
    matches!(err, IpcError::Io { source, .. }
        if matches!(source.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused))
}

fn ipc_is_timeout(err: &IpcError) -> bool {
    match err {
        IpcError::StreamIo(source) | IpcError::Io { source, .. } => {
            matches!(source.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
        }
        _ => false,
    }
}

pub(super) fn map_svc_ipc_error(
    service: &str,
    tool: &str,
    socket_path: &Path,
    err: &IpcError,
) -> ApiReply {
    if ipc_is_timeout(err) {
        return ApiReply::err(
            504,
            format!("{service}/{tool}: service RPC timed out: {err}"),
        );
    }
    if mux_not_running(err) {
        return ApiReply::err(
            503,
            format!(
                "OwO service '{service}' is not running ({}): {err}",
                socket_path.display()
            ),
        );
    }
    match err {
        IpcError::FrameTooLarge { max_bytes } => ApiReply::err(
            502,
            format!("{service}/{tool}: service RPC response exceeded {max_bytes}-byte limit"),
        ),
        IpcError::Rpc { code, message } => ApiReply::err(
            502,
            format!("{service}/{tool}: RPC error ({code}): {message}"),
        ),
        other => ApiReply::err(
            502,
            format!(
                "{service}/{tool}: service socket {}: {other}",
                socket_path.display()
            ),
        ),
    }
}

/// True for Mux calls Mux gates as orchestrate tier: hosts, add-ons, and agent permission bypass.
#[must_use]
pub fn mux_call_is_orchestrate(tool: &str, body: &[u8]) -> bool {
    matches!(
        tool,
        "add_remote_host" | "remove_remote_host" | "manage_addon"
    ) || (tool == "update_settings"
        && serde_json::from_slice::<Value>(body)
            .map_or(true, |v| v.get("dangerously_skip_permissions").is_some()))
}
