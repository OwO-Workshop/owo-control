//! Synchronous bidirectional `owo-ctl/v1` server session primitives and `hello` negotiation.

use std::io::{Read, Write};

use serde_json::{Map, Value};

use crate::codec::{read_frame, write_frame};
use crate::error::{CtlError, ErrorObject};
use crate::model::{Envelope, HelloParams, HelloResult, HelloSnapshot};
use crate::peer::VerifiedPeer;
use crate::{
    LIVENESS_TIMEOUT_MS, MAX_FRAME_BYTES, PING_INTERVAL_MS, PROTOCOL_NAME, PROTOCOL_VERSION,
};

/// Server-side `hello` handshake configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub daemon_version: String,
    pub protocol_version: u32,
    pub min_version: u32,
    pub max_frame_bytes: u32,
    pub ping_interval_ms: u64,
    pub idle_timeout_ms: u64,
    pub capabilities: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: PROTOCOL_VERSION,
            min_version: PROTOCOL_VERSION,
            max_frame_bytes: MAX_FRAME_BYTES as u32,
            ping_interval_ms: PING_INTERVAL_MS,
            idle_timeout_ms: LIVENESS_TIMEOUT_MS,
            capabilities: vec![
                "registry".into(),
                "theme.fanout".into(),
                "config.fanout".into(),
                "updates".into(),
                "events".into(),
            ],
        }
    }
}

/// Pure `hello` version and frame-size negotiation (`SPEC.md` §6.1).
///
/// Computes `v = min(client.protocol_version, server.protocol_version)` and fails closed with
/// [`CtlError::UnsupportedVersion`] when `v < max(client.min_version, server.min_version)`.
pub fn negotiate_hello(
    config: &ServerConfig,
    hello: &HelloParams,
    session_id: String,
    snapshot: HelloSnapshot,
) -> Result<HelloResult, CtlError> {
    hello.validate()?;
    let negotiated = hello.protocol_version.min(config.protocol_version);
    let floor = hello.min_version.max(config.min_version);
    if negotiated < floor {
        return Err(CtlError::UnsupportedVersion {
            client_version: hello.protocol_version,
            client_min: hello.min_version,
            server_version: config.protocol_version,
            server_min: config.min_version,
        });
    }
    let negotiated_max = hello
        .max_frame_bytes
        .min(config.max_frame_bytes)
        .min(MAX_FRAME_BYTES as u32);
    let res = HelloResult {
        protocol: PROTOCOL_NAME.to_owned(),
        negotiated_version: negotiated,
        daemon_version: config.daemon_version.clone(),
        session_id,
        max_frame_bytes: negotiated_max,
        ping_interval_ms: config.ping_interval_ms,
        idle_timeout_ms: config.idle_timeout_ms,
        capabilities: config.capabilities.clone(),
        snapshot,
    };
    res.validate()?;
    Ok(res)
}

/// Bidirectional `owo-ctl/v1` server-side session using even request IDs (`2, 4, 6, ...`).
pub struct CtlServerSession<S> {
    stream: S,
    peer: VerifiedPeer,
    next_id: u64,
    max_frame_bytes: usize,
    handshaken: bool,
}

impl<S: Read + Write> CtlServerSession<S> {
    /// Wraps an accepted and kernel-verified transport stream.
    #[must_use]
    pub fn new(stream: S, peer: VerifiedPeer) -> Self {
        Self {
            stream,
            peer,
            next_id: 2,
            max_frame_bytes: MAX_FRAME_BYTES,
            handshaken: false,
        }
    }

    /// Returns the kernel-verified peer credentials bound to this session.
    #[must_use]
    pub fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }

    /// Returns the negotiated maximum frame size in bytes.
    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Returns whether the mandatory `hello` handshake has completed.
    #[must_use]
    pub const fn is_handshaken(&self) -> bool {
        self.handshaken
    }

    /// Consumes the session and returns the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Allocates the next even daemon-initiated request ID (`2, 4, 6, ...`).
    pub fn next_request_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(2);
        id
    }

    /// Enforces mandatory frame #1 `hello` handshake, replying with `ResOk` or fail-closed `ResErr`.
    pub fn accept_hello(
        &mut self,
        config: &ServerConfig,
        session_id: String,
        snapshot: HelloSnapshot,
    ) -> Result<HelloParams, CtlError> {
        let first = read_frame(&mut self.stream, self.max_frame_bytes)?;
        let (req_id, params) = match first {
            Envelope::Req { id, method, params } if method == "hello" => (id, params),
            Envelope::Req { id, .. } => {
                let err = CtlError::HandshakeRequired;
                let _ = self.send_response_err(id, err.to_error_object());
                return Err(err);
            }
            _ => {
                return Err(CtlError::HandshakeRequired);
            }
        };

        let hello: HelloParams = match serde_json::from_value(Value::Object(params)) {
            Ok(parsed) => parsed,
            Err(parse_err) => {
                let err = CtlError::InvalidParams(format!("invalid hello params: {parse_err}"));
                let _ = self.send_response_err(req_id, err.to_error_object());
                return Err(err);
            }
        };

        let result = match negotiate_hello(config, &hello, session_id, snapshot) {
            Ok(res) => res,
            Err(err) => {
                let _ = self.send_response_err(req_id, err.to_error_object());
                return Err(err);
            }
        };

        let res_val = serde_json::to_value(&result)
            .map_err(|err| CtlError::InvalidFrame(format!("serialize hello result: {err}")))?;
        let Value::Object(res_map) = res_val else {
            return Err(CtlError::InvalidFrame(
                "hello result did not serialize to object".into(),
            ));
        };

        self.send_response_ok(req_id, res_map)?;
        self.max_frame_bytes = (result.max_frame_bytes as usize).min(MAX_FRAME_BYTES);
        self.handshaken = true;
        Ok(hello)
    }

    /// Reads the next envelope (rejecting calls before `accept_hello` succeeds).
    pub fn recv_envelope(&mut self) -> Result<Envelope, CtlError> {
        if !self.handshaken {
            return Err(CtlError::HandshakeRequired);
        }
        read_frame(&mut self.stream, self.max_frame_bytes)
    }

    /// Sends a daemon-initiated request using the next even `id`.
    pub fn send_request(
        &mut self,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<u64, CtlError> {
        let id = self.next_request_id();
        let env = Envelope::Req {
            id,
            method: method.to_owned(),
            params,
        };
        write_frame(&mut self.stream, &env, self.max_frame_bytes)?;
        Ok(id)
    }

    /// Sends a successful response (`"ok": true`) correlated by `id`.
    pub fn send_response_ok(
        &mut self,
        id: u64,
        result: Map<String, Value>,
    ) -> Result<(), CtlError> {
        write_frame(
            &mut self.stream,
            &Envelope::ResOk { id, result },
            self.max_frame_bytes,
        )
    }

    /// Sends a failed response (`"ok": false`) correlated by `id`.
    pub fn send_response_err(&mut self, id: u64, error: ErrorObject) -> Result<(), CtlError> {
        write_frame(
            &mut self.stream,
            &Envelope::ResErr { id, error },
            self.max_frame_bytes,
        )
    }

    /// Sends a one-way `notify` push frame.
    pub fn send_notify(
        &mut self,
        method: &str,
        seq: Option<u64>,
        ts_ms: Option<u64>,
        params: Map<String, Value>,
    ) -> Result<(), CtlError> {
        write_frame(
            &mut self.stream,
            &Envelope::Notify {
                method: method.to_owned(),
                seq,
                ts_ms,
                params,
            },
            self.max_frame_bytes,
        )
    }

    /// Sends a `ping` frame.
    pub fn send_ping(&mut self, ts_ms: u64) -> Result<(), CtlError> {
        write_frame(
            &mut self.stream,
            &Envelope::Ping { ts_ms },
            self.max_frame_bytes,
        )
    }

    /// Sends a `pong` frame.
    pub fn send_pong(&mut self, ts_ms: u64) -> Result<(), CtlError> {
        write_frame(
            &mut self.stream,
            &Envelope::Pong { ts_ms },
            self.max_frame_bytes,
        )
    }
}
