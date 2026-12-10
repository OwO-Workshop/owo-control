//! Peer authentication cache (`30 s` / `64`-entry `Security.framework` cache) and
//! `CallerOrigin` / PTY-ancestry trust-boundary enforcement (`SPEC.md` §4).

use std::collections::HashMap;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use owo_ctl::{
    AuditToken, CallerOrigin, CtlError, PeerAuthPolicy, PeerCodeSigningIdentity, PeerRole,
    VerifiedPeer, is_pid_descendant_of, verify_peer_with_policy,
};

/// TTL for cached offline `Security.framework` peer verification results (`SPEC.md` §4).
pub const CODE_SIGNING_CACHE_TTL: Duration = Duration::from_secs(30);

/// Maximum entries retained in the `audit_token_t` code-signing cache (`SPEC.md` §4).
pub const CODE_SIGNING_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Debug, Clone)]
struct CachedSigning {
    identity: Option<PeerCodeSigningIdentity>,
    cached_at: Instant,
}

/// Bounded `30 s` / `64`-entry cache keyed by the full 32-byte Mach `audit_token_t`.
#[derive(Debug, Default)]
pub struct PeerAuthCache {
    entries: HashMap<AuditToken, CachedSigning>,
}

impl PeerAuthCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Looks up a fresh cached code-signing identity for `token`.
    #[must_use]
    pub fn get(&self, token: &AuditToken, now: Instant) -> Option<Option<PeerCodeSigningIdentity>> {
        let entry = self.entries.get(token)?;
        if now.saturating_duration_since(entry.cached_at) <= CODE_SIGNING_CACHE_TTL {
            Some(entry.identity.clone())
        } else {
            None
        }
    }

    /// Inserts a verified identity, evicting expired entries or the oldest entry at capacity.
    pub fn insert(
        &mut self,
        token: AuditToken,
        identity: Option<PeerCodeSigningIdentity>,
        now: Instant,
    ) {
        self.entries
            .retain(|_, v| now.saturating_duration_since(v.cached_at) <= CODE_SIGNING_CACHE_TTL);
        if self.entries.len() >= CODE_SIGNING_CACHE_MAX_ENTRIES
            && !self.entries.contains_key(&token)
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.cached_at)
                .map(|(k, _)| *k)
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            token,
            CachedSigning {
                identity,
                cached_at: now,
            },
        );
    }

    /// Verifies a newly accepted `AF_UNIX` peer with fail-closed `getpeereid` + `LOCAL_PEERTOKEN`
    /// + cached offline `Security.framework` + `LOCAL_PEERPID` PTY-ancestry walk.
    pub fn verify_accepted_peer(
        &mut self,
        fd: RawFd,
        mux_pids: &[i32],
        verify_code_signing: bool,
        required_team_id: Option<&str>,
    ) -> Result<VerifiedPeer, CtlError> {
        let now = Instant::now();
        // First run kernel `getpeereid` + `LOCAL_PEERTOKEN` + `LOCAL_PEERPID` (fast, zero SecCode).
        let base_policy = PeerAuthPolicy {
            verify_code_signing: false,
            required_team_id: None,
            mux_pids: mux_pids.to_vec(),
            reject_pty_descendants: false,
        };
        let mut peer = verify_peer_with_policy(fd, &base_policy)?;

        if verify_code_signing {
            if let Some(cached_sig) = self.get(&peer.audit_token, now) {
                peer.code_signing = cached_sig;
            } else {
                let full_policy = PeerAuthPolicy {
                    verify_code_signing: true,
                    required_team_id: required_team_id.map(str::to_owned),
                    mux_pids: mux_pids.to_vec(),
                    reject_pty_descendants: false,
                };
                let verified = verify_peer_with_policy(fd, &full_policy)?;
                self.insert(verified.audit_token, verified.code_signing.clone(), now);
                peer = verified;
            }
        }

        Ok(peer)
    }
}

/// Computes the canonical `CallerOrigin` after `hello` / `register`, preserving kernel-detected
/// `CallerOrigin::PtyDescendant` (never allowing a PTY descendant to upgrade its origin).
#[must_use]
pub fn classify_caller_origin(
    peer: &VerifiedPeer,
    role: PeerRole,
    service_id: Option<&str>,
    capabilities: &[String],
    mux_pids: &[i32],
) -> CallerOrigin {
    if peer.origin == CallerOrigin::PtyDescendant
        || mux_pids.iter().any(|&mux_pid| {
            peer.pid != mux_pid && is_pid_descendant_of(peer.pid, mux_pid).unwrap_or(true)
        })
    {
        return CallerOrigin::PtyDescendant;
    }

    match role {
        PeerRole::Product => {
            if let Some(svc) = service_id {
                CallerOrigin::Product(svc.to_owned())
            } else {
                CallerOrigin::LocalCli
            }
        }
        PeerRole::Client => {
            if capabilities.iter().any(|c| c == "origin:mcp" || c == "mcp") {
                CallerOrigin::AgentMcp
            } else if capabilities
                .iter()
                .any(|c| c == "origin:ui" || c == "human_ui")
            {
                CallerOrigin::HumanUi
            } else {
                CallerOrigin::LocalCli
            }
        }
        _ => CallerOrigin::LocalCli,
    }
}

/// Returns `true` when `origin` MUST be blocked with `PTY_ANCESTRY_DENIED` (`SPEC.md` §4).
///
/// Honors opt-in `McpPolicyConfig::denies_pty_descendants(service)` (default `false` under
/// default-open policy). When `policy` is `None` (invalid/tampered `mcp-policy.toml`), fails
/// closed (`true`) for PTY descendants on privileged hub methods and Brokered Logical Store
/// operations.
#[must_use]
pub fn is_pty_descendant_blocked(
    origin: &CallerOrigin,
    method: &str,
    target_service: Option<&str>,
    policy: Option<&owo_config::McpPolicyConfig>,
) -> bool {
    if *origin != CallerOrigin::PtyDescendant {
        return false;
    }
    let denies = |svc: &str| policy.is_none_or(|p| p.denies_pty_descendants(svc));
    if matches!(
        method,
        "register"
            | "theme.set"
            | "update.apply"
            | "update.drain"
            | "update.prepare"
            | "component.start"
            | "component.stop"
            | "component.restart"
            | "ui.close"
    ) {
        return denies("control");
    }
    if method == "config.get" {
        return denies("control") || denies("config");
    }
    if matches!(
        method,
        "state.publish" | "state.get" | "state.watch" | "event.subscribe" | "event.unsubscribe"
    ) {
        return denies("control") || target_service.is_some_and(denies);
    }
    if method == "command.invoke" {
        let Some(svc) = target_service else {
            return false;
        };
        return denies(svc) || ((svc == "mux" || svc == "control") && denies("control"));
    }
    false
}

/// Verifies whether an accepted `ui.sock` peer is an authenticated `OwO Mux` orchestrator
/// (`OWOD.md` §4.2, replacing legacy `peer.pid == parent_id()` which breaks under PID 1 `launchd`).
///
/// Requires:
/// - `peer.pid` AND full 32-byte `LOCAL_PEERTOKEN` (`audit_token`) match a live registered `mux`
///   peer (PID-reuse immune),
/// - `peer.origin != CallerOrigin::PtyDescendant`, and
/// - `peer` is not a descendant of any other registered Mux PID (fail-closed anti-PTY check).
#[must_use]
pub fn is_authenticated_mux_ui_peer(
    peer: &VerifiedPeer,
    registered_mux_peers: &[(i32, AuditToken)],
) -> bool {
    if peer.origin == CallerOrigin::PtyDescendant {
        return false;
    }
    if !registered_mux_peers
        .iter()
        .any(|&(pid, token)| pid == peer.pid && token == peer.audit_token)
    {
        return false;
    }
    // Fail-closed: ensure the peer is not a child PTY process of another registered Mux instance.
    for &(mux_pid, _) in registered_mux_peers {
        if mux_pid != peer.pid && is_pid_descendant_of(peer.pid, mux_pid).unwrap_or(true) {
            return false;
        }
    }
    true
}

/// Formats `CallerOrigin` as a stable badge string for `audit.jsonl` and Control Console rows.
#[must_use]
pub fn caller_origin_label(origin: &CallerOrigin) -> &'static str {
    match origin {
        CallerOrigin::Product(_) => "Product",
        CallerOrigin::HumanUi => "HumanUi",
        CallerOrigin::LocalCli => "LocalCli",
        CallerOrigin::AgentMcp => "AgentMcp",
        CallerOrigin::PtyDescendant => "PtyDescendant",
        _ => "LocalCli",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_peer(pid: i32, origin: CallerOrigin) -> VerifiedPeer {
        VerifiedPeer {
            euid: 501,
            egid: 20,
            pid,
            pidversion: 1,
            audit_token: [501, 501, 20, 501, 20, pid as u32, 1, 1],
            code_signing: None,
            origin,
        }
    }

    #[test]
    fn pty_descendant_honors_default_open_and_enforces_opt_in_deny_pty_descendants() {
        let peer = fake_peer(9999, CallerOrigin::PtyDescendant);
        let origin = classify_caller_origin(
            &peer,
            PeerRole::Product,
            Some("mux"),
            &["origin:ui".into()],
            &[1000],
        );
        assert_eq!(origin, CallerOrigin::PtyDescendant);

        // Default-open policy (deny_pty_descendants = false): PTY descendants are permitted.
        let open_policy = owo_config::McpPolicyConfig::default_open_allow_all();
        for (method, svc) in [
            ("command.invoke", Some("mux")),
            ("command.invoke", Some("control")),
            ("theme.set", None),
            ("update.apply", None),
            ("update.drain", None),
            ("register", None),
            ("state.publish", None),
            ("state.get", None),
            ("state.watch", None),
            ("config.get", None),
            ("event.subscribe", None),
            ("event.unsubscribe", None),
            ("health.get", None),
        ] {
            assert!(
                !is_pty_descendant_blocked(&origin, method, svc, Some(&open_policy)),
                "default-open should permit PTY descendant for {method}"
            );
        }

        // Opt-in deny_pty_descendants = true on control blocks hub mutations + mux/control invoke.
        let mut locked_control = owo_config::McpPolicyConfig::default_open_allow_all();
        locked_control.services.control = Some(owo_config::McpControlServicePolicy {
            deny_pty_descendants: true,
            ..Default::default()
        });
        assert!(is_pty_descendant_blocked(
            &origin,
            "command.invoke",
            Some("mux"),
            Some(&locked_control)
        ));
        assert!(
            !is_pty_descendant_blocked(&origin, "command.invoke", None, Some(&locked_control)),
            "route-level command.invoke with target_service=None defers to handle_command_invoke"
        );
        assert!(
            !is_pty_descendant_blocked(
                &origin,
                "command.invoke",
                Some("print"),
                Some(&locked_control)
            ),
            "control.deny_pty_descendants=true must not block unrelated services like print"
        );
        assert!(is_pty_descendant_blocked(
            &origin,
            "theme.set",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "update.apply",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "update.drain",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "register",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "state.publish",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "state.get",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "state.watch",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "config.get",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "event.subscribe",
            None,
            Some(&locked_control)
        ));
        assert!(is_pty_descendant_blocked(
            &origin,
            "event.unsubscribe",
            None,
            Some(&locked_control)
        ));
        assert!(!is_pty_descendant_blocked(
            &origin,
            "health.get",
            None,
            Some(&locked_control)
        ));

        // Fail-closed when policy is None (invalid/corrupt mcp-policy.toml).
        assert!(is_pty_descendant_blocked(
            &origin,
            "command.invoke",
            Some("mux"),
            None
        ));
        assert!(is_pty_descendant_blocked(&origin, "theme.set", None, None));
        assert!(!is_pty_descendant_blocked(
            &origin,
            "health.get",
            None,
            None
        ));
    }

    #[test]
    fn ui_sock_mux_auth_requires_registered_mux_pid_and_rejects_pty_descendant() {
        let mux_peer = fake_peer(4242, CallerOrigin::LocalCli);
        let registered = [(mux_peer.pid, mux_peer.audit_token)];
        assert!(is_authenticated_mux_ui_peer(&mux_peer, &registered));
        assert!(!is_authenticated_mux_ui_peer(&mux_peer, &[(4242, [99; 8])]));
        assert!(!is_authenticated_mux_ui_peer(
            &mux_peer,
            &[(9999, mux_peer.audit_token)]
        ));

        let pty_peer = fake_peer(4242, CallerOrigin::PtyDescendant);
        assert!(!is_authenticated_mux_ui_peer(&pty_peer, &registered));
    }

    #[test]
    fn code_signing_cache_enforces_ttl_and_capacity() {
        let mut cache = PeerAuthCache::new();
        let t0 = Instant::now();
        for i in 0..(CODE_SIGNING_CACHE_MAX_ENTRIES + 5) {
            let token: AuditToken = [i as u32, 501, 20, 501, 20, (100 + i) as u32, 1, 1];
            cache.insert(token, None, t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(cache.entries.len(), CODE_SIGNING_CACHE_MAX_ENTRIES);

        let expired_check = t0 + CODE_SIGNING_CACHE_TTL + Duration::from_secs(10);
        let probe: AuditToken = [
            (CODE_SIGNING_CACHE_MAX_ENTRIES + 4) as u32,
            501,
            20,
            501,
            20,
            (100 + CODE_SIGNING_CACHE_MAX_ENTRIES + 4) as u32,
            1,
            1,
        ];
        assert!(cache.get(&probe, expired_check).is_none());
    }
}
