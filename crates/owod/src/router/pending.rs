//! In-flight `command.invoke` forwarding table with per-request deadlines.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use owo_ctl::{CallerOrigin, VerifiedPeer};

use crate::audit::ApprovalState;
use crate::state::ConnId;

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
