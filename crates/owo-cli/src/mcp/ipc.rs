use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, CtlError, Envelope, EventSubscribeParams, PollInterest,
    is_valid_service_id, wait_ready,
};
use owo_ipc::{ToolCallResult, ToolContent, write_frame};
use serde::Serialize;
use serde_json::{Value, json};

use crate::ctl_client::{connect_owod_client, owod_call_typed};
use crate::discovery::SOCKET_PROBE_TIMEOUT;
use crate::ui_api::ApiReply;

pub(super) fn query_owod_abilities(runtime_dir: &Path) -> Result<AbilitiesGetResult, CtlError> {
    let mut client =
        connect_owod_client(runtime_dir, "owo-mcp", "origin:mcp", SOCKET_PROBE_TIMEOUT)?;
    let params = AbilitiesGetParams {
        service_id: None,
        include_offline: false,
    };
    owod_call_typed(&mut client, "abilities.get", &params)
}

pub(super) fn spawn_owod_event_listener<W: Write + Send + 'static>(
    runtime_dir: PathBuf,
    writer: Arc<Mutex<W>>,
    stop: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    use std::os::fd::AsRawFd;

    let Ok(mut client) = connect_owod_client(
        &runtime_dir,
        "owo-mcp-events",
        "origin:mcp",
        SOCKET_PROBE_TIMEOUT,
    ) else {
        return None;
    };
    let sub = EventSubscribeParams {
        topics: vec!["registry.*".to_owned()],
    };
    if owod_call_typed::<_, owo_ctl::EventSubscribeResult>(&mut client, "event.subscribe", &sub)
        .is_err()
    {
        return None;
    }
    let max_frame_bytes = client.max_frame_bytes();
    let mut stream = client.into_inner();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

    Some(thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let ready = match wait_ready(
                stream.as_raw_fd(),
                PollInterest::Readable,
                Duration::from_millis(50),
            ) {
                Ok(r) => r,
                Err(_) => break,
            };
            if ready.hangup && !ready.readable {
                break;
            }
            if !ready.readable {
                continue;
            }
            match owo_ctl::read_frame(&mut stream, max_frame_bytes) {
                Ok(Envelope::Notify { method, params, .. }) => {
                    let is_registry_change =
                        matches!(method.as_str(), "registry.changed" | "config.changed")
                            || (method == "event.emit"
                                && params
                                    .get("topic")
                                    .and_then(Value::as_str)
                                    .is_some_and(|t| t.starts_with("registry.")));
                    if is_registry_change {
                        let note = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed"
                        });
                        if let Ok(mut guard) = writer.lock() {
                            let _ = write_frame(&mut *guard, &note);
                        }
                    }
                }
                Ok(Envelope::Ping { ts_ms }) => {
                    let _ = owo_ctl::write_frame(
                        &mut stream,
                        &Envelope::Pong { ts_ms },
                        max_frame_bytes,
                    );
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }))
}

pub(super) fn send_json<W: Write>(writer: &Arc<Mutex<W>>, val: &Value) -> Result<(), String> {
    let mut guard = writer
        .lock()
        .map_err(|_| "MCP stdout writer lock poisoned".to_string())?;
    write_frame(&mut *guard, val).map_err(|e| e.to_string())
}

pub(super) fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

pub(super) fn passes_profile_lists(
    wire_name: &str,
    profile: Option<&owo_config::McpProfilePolicy>,
) -> bool {
    let Some(prof) = profile else {
        return true;
    };
    // Denylist always wins over allowlist.
    if prof.tool_denylist.iter().any(|d| d == wire_name) {
        return false;
    }
    if let Some(ref allow) = prof.tool_allowlist {
        return allow.iter().any(|a| a == wire_name);
    }
    true
}

#[inline(never)]
pub(super) fn ok_val(val: &Value) -> Result<ToolCallResult, String> {
    let text = serde_json::to_string_pretty(val).map_err(|e| e.to_string())?;
    Ok(ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: false,
    })
}

pub(super) fn ok_json<T: Serialize>(val: &T) -> Result<ToolCallResult, String> {
    let text = serde_json::to_string_pretty(val).map_err(|e| e.to_string())?;
    Ok(ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: false,
    })
}

pub(super) fn api_reply_err_msg(reply: &ApiReply) -> String {
    reply
        .body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("request failed")
        .to_string()
}

pub(super) fn api_reply_to_tool_result(reply: ApiReply) -> Result<ToolCallResult, String> {
    if reply.status < 400 {
        ok_json(&reply.body)
    } else {
        Err(api_reply_err_msg(&reply))
    }
}

pub(super) fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing required string argument '{key}'"))
}

pub(super) fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

pub(super) fn opt_bool(args: &Value, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub(super) fn opt_valid_service_id(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if !is_valid_service_id(trimmed) {
                return Err(format!("invalid {key} '{trimmed}'"));
            }
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}
