use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::IpcError;
use crate::framing::{read_frame, write_frame};
use crate::peer::PeerCredentials;
use crate::transport::connect_verified;

/// OwO Service RPC protocol version.
pub const SERVICE_RPC_VERSION: u32 = 1;

/// JSON-RPC 2.0 request envelope used over `owo-ipc` sockets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl RpcRequest {
    /// Creates a new JSON-RPC 2.0 request.
    #[must_use]
    pub fn new(id: u64, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: Value::from(id),
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 error payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcErrorObj {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorObj>,
}

impl RpcResponse {
    /// Builds a success response.
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error response.
    #[must_use]
    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(RpcErrorObj {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// Result for Service RPC v1 `ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingResult {
    pub ok: bool,
    pub service: String,
    pub version: String,
    pub pid: u32,
}

/// Service health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealthStatus {
    Ok,
    Degraded,
    Error,
}

/// Result for Service RPC v1 `health`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthResult {
    pub status: HealthStatus,
    pub service: String,
    pub version: String,
    pub uptime_secs: u64,
    #[serde(default)]
    pub details: Value,
}

/// Tool definition advertised by a local OwO service over `service/describe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceToolDef {
    /// Action name (e.g. `list_sessions`) or fully qualified wire name (`owo_<svc>_<action>`).
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub destructive: bool,
    /// Opt-in emergency safety kill-switch (`AllowSafety`): when `true` and non-destructive,
    /// executes immediately without Pillar 5 approval cards under `read-only` or `prompt-user`
    /// policy tiers (still denied under `off` and never bypasses hard-denied services/actions).
    #[serde(default)]
    pub safety_kill_switch: bool,
}

/// Result for Service RPC v1 `service/describe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceDescribeResult {
    pub service: String,
    pub version: String,
    pub protocol_version: u32,
    pub tools: Vec<ServiceToolDef>,
}

/// Parameters for Service RPC v1 `tools/call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

/// Text/structured content item returned by `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolContent {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

impl ToolContent {
    /// Convenience constructor for a plain text MCP content block.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".to_string(),
            text: text.into(),
        }
    }
}

/// Result for Service RPC v1 `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallResult {
    pub content: Vec<ToolContent>,
    #[serde(default, rename = "isError")]
    pub is_error: bool,
}

/// Synchronous Service RPC v1 client over a peer-verified `0600` `AF_UNIX` socket.
pub struct RpcClient {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    peer: PeerCredentials,
    next_id: AtomicU64,
}

impl RpcClient {
    /// Connects to `socket_path` with `0600` & `getpeereid()` verification.
    pub fn connect(socket_path: &Path, timeout: Duration) -> Result<Self, IpcError> {
        let (stream, peer) = connect_verified(socket_path, timeout)?;
        let writer = stream.try_clone()?;
        let reader = BufReader::new(stream);
        Ok(Self {
            reader,
            writer,
            peer,
            next_id: AtomicU64::new(1),
        })
    }

    /// Returns verified server peer credentials.
    #[must_use]
    pub fn peer(&self) -> &PeerCredentials {
        &self.peer
    }

    /// Sends one RPC request and waits for the matching bounded response frame.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, IpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = RpcRequest::new(id, method, params);
        write_frame(&mut self.writer, &req)?;

        let resp: RpcResponse = read_frame(&mut self.reader)?
            .ok_or_else(|| IpcError::Protocol("server closed connection before replying".into()))?;
        if resp.id != id {
            return Err(IpcError::Protocol(format!(
                "mismatched response id: expected {id}, got {}",
                resp.id
            )));
        }
        if let Some(err) = resp.error {
            return Err(IpcError::Rpc {
                code: err.code,
                message: err.message,
            });
        }
        resp.result
            .ok_or_else(|| IpcError::Protocol("response missing both result and error".into()))
    }

    /// Calls `ping`.
    pub fn ping(&mut self) -> Result<PingResult, IpcError> {
        let val = self.call("ping", Value::Object(serde_json::Map::new()))?;
        Ok(serde_json::from_value(val)?)
    }

    /// Calls `health`.
    pub fn health(&mut self) -> Result<HealthResult, IpcError> {
        let val = self.call("health", Value::Object(serde_json::Map::new()))?;
        Ok(serde_json::from_value(val)?)
    }

    /// Calls `service/describe`.
    pub fn describe(&mut self) -> Result<ServiceDescribeResult, IpcError> {
        let val = self.call("service/describe", Value::Object(serde_json::Map::new()))?;
        Ok(serde_json::from_value(val)?)
    }

    /// Calls `tools/call`.
    pub fn call_tool(&mut self, name: &str, arguments: Value) -> Result<ToolCallResult, IpcError> {
        let params = serde_json::to_value(ToolCallParams {
            name: name.to_string(),
            arguments,
        })?;
        let val = self.call("tools/call", params)?;
        Ok(serde_json::from_value(val)?)
    }
}

/// Server-side handler trait for Service RPC v1.
pub trait ServiceHandler {
    fn ping(&self, peer: &PeerCredentials) -> Result<PingResult, IpcError>;
    fn health(&self, peer: &PeerCredentials) -> Result<HealthResult, IpcError>;
    fn describe(&self, peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError>;
    fn call_tool(
        &self,
        peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError>;
}

/// Serves bounded Service RPC v1 frames on an already-verified peer `UnixStream` until EOF.
pub fn serve_rpc_connection<H: ServiceHandler>(
    stream: UnixStream,
    peer: &PeerCredentials,
    handler: &H,
) -> Result<(), IpcError> {
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    while let Some(req) = read_frame::<_, RpcRequest>(&mut reader)? {
        let resp = match req.method.as_str() {
            "ping" => match handler.ping(peer) {
                Ok(res) => match serde_json::to_value(res) {
                    Ok(v) => RpcResponse::ok(req.id, v),
                    Err(e) => RpcResponse::err(req.id, -32603, e.to_string()),
                },
                Err(e) => RpcResponse::err(req.id, -32000, e.to_string()),
            },
            "health" => match handler.health(peer) {
                Ok(res) => match serde_json::to_value(res) {
                    Ok(v) => RpcResponse::ok(req.id, v),
                    Err(e) => RpcResponse::err(req.id, -32603, e.to_string()),
                },
                Err(e) => RpcResponse::err(req.id, -32000, e.to_string()),
            },
            "service/describe" => match handler.describe(peer) {
                Ok(res) => match serde_json::to_value(res) {
                    Ok(v) => RpcResponse::ok(req.id, v),
                    Err(e) => RpcResponse::err(req.id, -32603, e.to_string()),
                },
                Err(e) => RpcResponse::err(req.id, -32000, e.to_string()),
            },
            "tools/call" => match serde_json::from_value::<ToolCallParams>(req.params) {
                Ok(params) => match handler.call_tool(peer, params) {
                    Ok(res) => match serde_json::to_value(res) {
                        Ok(v) => RpcResponse::ok(req.id, v),
                        Err(e) => RpcResponse::err(req.id, -32603, e.to_string()),
                    },
                    Err(e) => RpcResponse::err(req.id, -32000, e.to_string()),
                },
                Err(e) => RpcResponse::err(req.id, -32602, format!("invalid params: {e}")),
            },
            other => RpcResponse::err(req.id, -32601, format!("method not found: {other}")),
        };
        write_frame(&mut writer, &resp)?;
    }
    Ok(())
}
