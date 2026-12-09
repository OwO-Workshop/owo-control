//! Per-peer rate limits and bounded control/event outbound lanes (`SPEC.md` §8).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Sustained per-peer RPC rate limit (`60 req/s`, `SPEC.md` §8).
pub const RATE_LIMIT_REQ_PER_SEC: f64 = 60.0;

/// Per-peer RPC burst capacity (`120` requests, `SPEC.md` §8).
pub const RATE_LIMIT_BURST: f64 = 120.0;

/// Maximum Micro-Approval Cards staged per PID per minute (`SPEC.md` §8).
pub const APPROVAL_STAGING_PER_MIN: usize = 5;

/// Global cap on concurrent pending Micro-Approval Cards (`SPEC.md` §8).
pub const MAX_GLOBAL_PENDING_APPROVALS: usize = 64;

/// Bounded control outbound lane capacity (`req`/`res`/`ping`/`pong`, `SPEC.md` §8).
pub const CONTROL_LANE_CAPACITY: usize = 32;

/// Bounded event outbound lane capacity (`notify`, `SPEC.md` §8).
pub const EVENT_LANE_CAPACITY: usize = 64;

/// Token-bucket RPC limiter + sliding-window approval staging limiter for one peer.
#[derive(Debug, Clone)]
pub struct PeerRateLimiter {
    tokens: f64,
    last_refill: Instant,
    approval_timestamps: VecDeque<Instant>,
}

impl PeerRateLimiter {
    /// Creates a limiter starting with a full burst bucket.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            tokens: RATE_LIMIT_BURST,
            last_refill: now,
            approval_timestamps: VecDeque::new(),
        }
    }

    /// Consumes 1 RPC token; returns `false` when rate-limited (`60 req/s`, burst `120`).
    pub fn allow_request(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * RATE_LIMIT_REQ_PER_SEC).min(RATE_LIMIT_BURST);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Checks and records an approval-card staging attempt (`5 cards/min`).
    pub fn allow_approval_stage(&mut self, now: Instant) -> bool {
        let window = Duration::from_secs(60);
        while let Some(&front) = self.approval_timestamps.front() {
            if now.saturating_duration_since(front) >= window {
                let _ = self.approval_timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.approval_timestamps.len() >= APPROVAL_STAGING_PER_MIN {
            return false;
        }
        self.approval_timestamps.push_back(now);
        true
    }
}

/// Coalescing key for latest-wins event notifications (`SPEC.md` §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventCoalesceKey {
    None,
    ThemeSet,
    ConfigChanged(String),
    StateDelta { service_id: String, key: String },
}

/// Outcome of enqueueing a frame onto a peer's outbound lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued,
    Coalesced,
    EvictSlowConsumer,
}

#[derive(Debug, Clone)]
struct QueuedEvent {
    coalesce: EventCoalesceKey,
    bytes: Vec<u8>,
}

/// Two-lane bounded outbound queue (`control`: 32 frames, `event`: 64 frames).
#[derive(Debug, Default)]
pub struct OutboundLanes {
    control: VecDeque<Vec<u8>>,
    events: VecDeque<QueuedEvent>,
    current: Vec<u8>,
    current_offset: usize,
    dropped_events: u64,
    first_blocked_write: Option<Instant>,
}

impl OutboundLanes {
    /// Creates empty outbound lanes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if there are any bytes waiting to flush.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.current_offset < self.current.len()
            || !self.control.is_empty()
            || !self.events.is_empty()
    }

    /// Enqueues a control frame (`req`, `res`, `ping`, `pong`).
    pub fn push_control(&mut self, frame: Vec<u8>) -> EnqueueOutcome {
        if self.control.len() >= CONTROL_LANE_CAPACITY {
            return EnqueueOutcome::EvictSlowConsumer;
        }
        self.control.push_back(frame);
        EnqueueOutcome::Queued
    }

    /// Enqueues a `notify` frame on the bounded event lane with latest-wins coalescing for
    /// `theme.set`, `config.changed`, and `state.delta` per `(service_id, key)`.
    pub fn push_event(&mut self, frame: Vec<u8>, coalesce: EventCoalesceKey) -> EnqueueOutcome {
        if coalesce != EventCoalesceKey::None
            && let Some(existing) = self.events.iter_mut().find(|e| e.coalesce == coalesce)
        {
            existing.bytes = frame;
            self.dropped_events = self.dropped_events.saturating_add(1);
            return EnqueueOutcome::Coalesced;
        }
        if self.events.len() >= EVENT_LANE_CAPACITY {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return EnqueueOutcome::EvictSlowConsumer;
        }
        self.events.push_back(QueuedEvent {
            coalesce,
            bytes: frame,
        });
        EnqueueOutcome::Queued
    }

    /// Returns the number of dropped/coalesced events since last query.
    #[must_use]
    pub const fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    /// Returns the next slice of bytes to write to the socket (prioritizing control over events).
    pub fn next_write_slice(&mut self) -> &[u8] {
        if self.current_offset >= self.current.len() {
            self.current.clear();
            self.current_offset = 0;
            if let Some(next) = self.control.pop_front() {
                self.current = next;
            } else if let Some(ev) = self.events.pop_front() {
                self.current = ev.bytes;
            }
        }
        &self.current[self.current_offset..]
    }

    /// Marks `n` bytes as written and clears blocked-write tracking once drained.
    pub fn advance_written(&mut self, n: usize) {
        self.current_offset = self
            .current_offset
            .saturating_add(n)
            .min(self.current.len());
        if self.current_offset >= self.current.len() {
            self.current.clear();
            self.current_offset = 0;
        }
        if !self.has_pending() {
            self.first_blocked_write = None;
        }
    }

    /// Records a `WouldBlock` write and returns `true` if `write_timeout` has been exceeded.
    pub fn note_would_block(&mut self, now: Instant, write_timeout: Duration) -> bool {
        let start = *self.first_blocked_write.get_or_insert(now);
        now.saturating_duration_since(start) >= write_timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_burst_and_approval_per_min() {
        let t0 = Instant::now();
        let mut lim = PeerRateLimiter::new(t0);
        for _ in 0..120 {
            assert!(lim.allow_request(t0));
        }
        assert!(!lim.allow_request(t0));
        assert!(lim.allow_request(t0 + Duration::from_millis(50)));

        for _ in 0..5 {
            assert!(lim.allow_approval_stage(t0));
        }
        assert!(!lim.allow_approval_stage(t0));
        assert!(lim.allow_approval_stage(t0 + Duration::from_secs(61)));
    }

    #[test]
    fn event_lane_coalesces_theme_and_evicts_on_non_coalescable_overflow() {
        let mut lanes = OutboundLanes::new();
        assert_eq!(
            lanes.push_event(b"t1".to_vec(), EventCoalesceKey::ThemeSet),
            EnqueueOutcome::Queued
        );
        assert_eq!(
            lanes.push_event(b"t2".to_vec(), EventCoalesceKey::ThemeSet),
            EnqueueOutcome::Coalesced
        );
        assert_eq!(lanes.next_write_slice(), b"t2");
        lanes.advance_written(2);

        for i in 0..EVENT_LANE_CAPACITY {
            assert_eq!(
                lanes.push_event(vec![i as u8], EventCoalesceKey::None),
                EnqueueOutcome::Queued
            );
        }
        assert_eq!(
            lanes.push_event(vec![99], EventCoalesceKey::None),
            EnqueueOutcome::EvictSlowConsumer
        );
    }

    #[test]
    fn event_lane_coalesces_state_delta_per_service_and_key() {
        let mut lanes = OutboundLanes::new();
        let k1 = EventCoalesceKey::StateDelta {
            service_id: "speak".into(),
            key: "summary".into(),
        };
        let k2 = EventCoalesceKey::StateDelta {
            service_id: "speak".into(),
            key: "detail".into(),
        };
        assert_eq!(
            lanes.push_event(b"s1".to_vec(), k1.clone()),
            EnqueueOutcome::Queued
        );
        assert_eq!(
            lanes.push_event(b"s2".to_vec(), k1),
            EnqueueOutcome::Coalesced
        );
        assert_eq!(lanes.push_event(b"d1".to_vec(), k2), EnqueueOutcome::Queued);
        assert_eq!(lanes.next_write_slice(), b"s2");
        lanes.advance_written(2);
        assert_eq!(lanes.next_write_slice(), b"d1");
    }
}
