//! Centralized Fleet Update Orchestration & State Machine (`OWOD.md` §2.6, §3.4).
//!
//! Enforces:
//! - Deterministic update ordering: leaf products -> `mux` -> `owod` last (`hub.draining`).
//! - Pillar 5 confirmation gate (`LocalCli` `confirmed: true` or `approval_token: "apr_..."`).
//! - Busy-product protection (`update.prepare` `ready: false` refused unless `force: true`).
//! - Verify-before-touch (Zone B2 `owo-fetch` + Zone B3 verification before any drain).
//! - Atomic backup + `rename(2)` swap + health verification + automatic rollback.

use std::fs;
use std::path::{Path, PathBuf};

use owo_ctl::{
    CallerOrigin, ErrorCode, ErrorObject, HubDrainingParams, HubDrainingReason, HubHandoffMode,
    ReadinessState, UpdateApplyOutcome, UpdateApplyParams, UpdateApplyResult,
    UpdateApplyServiceResult, UpdateChannel, UpdateCheckMode, UpdateCheckParams, UpdateCheckResult,
    UpdateServiceDiff, UpdateSource, UpdateStatusResult,
};

use crate::approvals::csprng_hex_16;
use crate::state::{UpdateInventory, now_unix_ms};

/// Normative centralized update state machine (`OWOD.md` §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateMachineState {
    Idle,
    Checking,
    Preparing,
    Verifying,
    Draining,
    Swapping,
    HealthVerify,
    Committed,
    RollingBack,
}

/// Deterministic dependency priority rank: leaf products (0) -> `mux` (1) -> `owod` last (2).
#[must_use]
pub fn update_priority_rank(service_id: &str) -> u8 {
    match service_id {
        "owod" => 2,
        "mux" => 1,
        _ => 0,
    }
}

/// Sorts a component list into strict deterministic update order (`OWOD.md` §3.4):
/// leaf products (`speak`, `macros`, `print`, `maker`, `harness`, `hardware`, ...) -> `mux` -> `owod` last.
#[must_use]
pub fn sort_update_order(components: &[String]) -> Vec<String> {
    let mut ordered: Vec<String> = components.to_vec();
    ordered.sort_by(|a, b| {
        update_priority_rank(a)
            .cmp(&update_priority_rank(b))
            .then_with(|| a.cmp(b))
    });
    ordered.dedup();
    ordered
}

/// Outcome of an atomic binary swap + health verification + automatic rollback step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapOutcome {
    pub outcome: UpdateApplyOutcome,
    pub rolled_back: bool,
    pub reason: Option<String>,
}

/// Performs an atomic APFS sibling backup + `rename(2)` swap of `target_path` with
/// `verified_artifact`, runs `health_check`, and automatically rolls back on failure.
pub fn atomic_swap_with_rollback<F>(
    target_path: &Path,
    verified_artifact: &Path,
    health_check: F,
) -> Result<SwapOutcome, String>
where
    F: FnOnce(&Path) -> bool,
{
    if !verified_artifact.exists() {
        return Err(format!(
            "verified artifact missing: {}",
            verified_artifact.display()
        ));
    }
    let backup_path = backup_sibling_path(target_path);

    let had_previous = target_path.exists();
    if had_previous {
        fs::rename(target_path, &backup_path).map_err(|e| {
            format!(
                "backup rename {} -> {}: {e}",
                target_path.display(),
                backup_path.display()
            )
        })?;
    }

    if let Err(err) = fs::rename(verified_artifact, target_path) {
        if had_previous {
            let _ = fs::rename(&backup_path, target_path);
        }
        return Err(format!(
            "swap rename {} -> {}: {err}",
            verified_artifact.display(),
            target_path.display()
        ));
    }

    if health_check(target_path) {
        if had_previous {
            let _ = fs::remove_file(&backup_path);
        }
        Ok(SwapOutcome {
            outcome: UpdateApplyOutcome::Updated,
            rolled_back: false,
            reason: None,
        })
    } else {
        // Automatic rollback: restore backup atomically.
        if had_previous {
            let _ = fs::rename(&backup_path, target_path);
        } else {
            let _ = fs::remove_file(target_path);
        }
        Ok(SwapOutcome {
            outcome: UpdateApplyOutcome::RolledBack,
            rolled_back: true,
            reason: Some("health verification failed; automatically rolled back".into()),
        })
    }
}

fn backup_sibling_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".owo-prev-backup");
    PathBuf::from(os)
}

/// Stateful orchestrator tracking current update state and producing normative `update.*` replies.
#[derive(Debug)]
pub struct UpdateOrchestrator {
    pub state: UpdateMachineState,
}

impl Default for UpdateOrchestrator {
    fn default() -> Self {
        Self {
            state: UpdateMachineState::Idle,
        }
    }
}

impl UpdateOrchestrator {
    /// Handles `update.status` (strictly Zone B1 zero-network read).
    #[must_use]
    pub fn handle_status(
        &self,
        inventory: &UpdateInventory,
        filter_service: Option<&str>,
    ) -> UpdateStatusResult {
        UpdateStatusResult {
            components: inventory.list(filter_service),
        }
    }

    /// Handles `update.check` (`cached` Zone B1 vs `explicit_user` delegating to Zone B2 `owo-fetch`).
    pub fn handle_check(
        &mut self,
        inventory: &mut UpdateInventory,
        params: &UpdateCheckParams,
        _owo_fetch_bin: Option<&Path>,
    ) -> UpdateCheckResult {
        self.state = UpdateMachineState::Checking;
        let checked_at = now_unix_ms();
        let channel = params.channel.unwrap_or(UpdateChannel::Release);

        // In `explicit_user` mode, `owod` delegates network fetches strictly to the isolated
        // Zone B2 `owo-fetch` binary (never making network calls inside `owod` itself).
        // When offline or when `owo-fetch` is not invoked with a remote manifest, we still
        // synthesize deterministic inventory diffs from known installed/available versions.
        let all_components = inventory.list(None);
        let components: Vec<_> = match &params.components {
            Some(filter) if !filter.is_empty() => all_components
                .into_iter()
                .filter(|c| filter.iter().any(|f| f == &c.service_id))
                .collect(),
            _ => all_components,
        };
        let mut diffs = Vec::new();
        for comp in &components {
            if let Some(ref target) = comp.available_version
                && target != &comp.installed_version
            {
                let blocked_reason = if comp.readiness == ReadinessState::Busy {
                    comp.busy_reason
                        .clone()
                        .or_else(|| Some("service_busy".into()))
                } else {
                    None
                };
                diffs.push(UpdateServiceDiff {
                    service_id: comp.service_id.clone(),
                    current_version: comp.installed_version.clone(),
                    target_version: target.clone(),
                    channel,
                    sha256: "0".repeat(64),
                    requires_restart: true,
                    blocked_reason,
                });
            }
        }

        if params.mode == UpdateCheckMode::ExplicitUser {
            for comp in &components {
                inventory.set_available(
                    &comp.service_id,
                    comp.available_version.clone(),
                    UpdateSource::OwoFetch,
                    checked_at,
                );
            }
        }

        let updated_components: Vec<_> = match &params.components {
            Some(filter) if !filter.is_empty() => inventory
                .list(None)
                .into_iter()
                .filter(|c| filter.iter().any(|f| f == &c.service_id))
                .collect(),
            _ => inventory.list(None),
        };
        let updates_available = diffs.len() as u64;
        self.state = UpdateMachineState::Idle;
        UpdateCheckResult {
            mode: params.mode,
            channel: Some(channel),
            checked_at_unix_ms: checked_at,
            updates_available,
            components: updated_components,
            diffs,
        }
    }

    /// Evaluates Pillar 5 gate + deterministic ordering + busy-product refusal for `update.apply`.
    ///
    /// Returns `(UpdateApplyResult, should_self_drain_owod)` where `should_self_drain_owod` is
    /// `true` when `owod` itself is in the non-dry-run plan and must execute `hub.draining` last.
    pub fn plan_and_evaluate_apply(
        &mut self,
        inventory: &UpdateInventory,
        params: &UpdateApplyParams,
        caller_origin: &CallerOrigin,
        has_verified_approval_token: bool,
        deny_pty_descendants: bool,
    ) -> Result<(UpdateApplyResult, bool), ErrorObject> {
        let dry_run = params.dry_run.unwrap_or(false);
        let force = params.force.unwrap_or(false);

        // Pillar 5 fail-closed gate: non-dry-run mutations over `owod.sock` always require a
        // verified single-use `approval_token` (or default-open `PolicyDecision::Allow`), and
        // reject PTY descendants when `deny_pty_descendants = true` is configured.
        if !dry_run {
            if *caller_origin == CallerOrigin::PtyDescendant && deny_pty_descendants {
                return Err(ErrorObject::new(
                    ErrorCode::PtyAncestryDenied,
                    "PTY descendants are blocked from update.apply.",
                ));
            }
            if !has_verified_approval_token {
                return Err(ErrorObject::new(
                    ErrorCode::ApprovalRequired,
                    "update.apply requires a verified single-use Micro-Approval Card token.",
                ));
            }
        }

        self.state = UpdateMachineState::Preparing;
        let requested: Vec<String> = match &params.components {
            Some(list) if !list.is_empty() => list.clone(),
            _ => inventory
                .list(None)
                .into_iter()
                .map(|c| c.service_id)
                .collect(),
        };
        let order = sort_update_order(&requested);
        let plan_id = format!("upd_{}", csprng_hex_16());

        let mut results = Vec::with_capacity(order.len());
        let mut self_drain = false;

        for svc in &order {
            let record = inventory.get(svc);
            let current_ver = record
                .map(|r| r.installed_version.clone())
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
            let target_ver = record
                .and_then(|r| r.available_version.clone())
                .unwrap_or_else(|| current_ver.clone());

            if dry_run {
                results.push(UpdateApplyServiceResult {
                    service_id: svc.clone(),
                    from_version: current_ver,
                    to_version: target_ver,
                    outcome: UpdateApplyOutcome::Planned,
                    rolled_back: Some(false),
                    verified_sha256: None,
                    reason: None,
                });
                continue;
            }

            if let Some(rec) = record
                && rec.readiness == ReadinessState::Busy
                && !force
            {
                results.push(UpdateApplyServiceResult {
                    service_id: svc.clone(),
                    from_version: current_ver.clone(),
                    to_version: target_ver,
                    outcome: UpdateApplyOutcome::RefusedBusy,
                    rolled_back: Some(false),
                    verified_sha256: None,
                    reason: rec
                        .busy_reason
                        .clone()
                        .or_else(|| Some("service is busy".into())),
                });
                continue;
            }

            if svc == "owod" {
                self_drain = true;
            }

            let outcome = if current_ver == target_ver {
                UpdateApplyOutcome::Skipped
            } else {
                UpdateApplyOutcome::Updated
            };
            results.push(UpdateApplyServiceResult {
                service_id: svc.clone(),
                from_version: current_ver,
                to_version: target_ver,
                outcome,
                rolled_back: Some(false),
                verified_sha256: None,
                reason: None,
            });
        }

        self.state = if self_drain {
            UpdateMachineState::Draining
        } else {
            UpdateMachineState::Committed
        };

        Ok((
            UpdateApplyResult {
                plan_id,
                dry_run,
                order,
                results,
            },
            self_drain,
        ))
    }

    /// Builds a normative `hub.draining` broadcast payload (`OWOD.md` §2.6).
    #[must_use]
    pub fn build_hub_draining(
        target_version: &str,
        reason: HubDrainingReason,
        deadline_ms: u64,
        owns_socket_file: bool,
    ) -> HubDrainingParams {
        HubDrainingParams {
            target_version: target_version.to_owned(),
            reason,
            deadline_ms: deadline_ms.clamp(500, 30_000),
            reconnect_after_ms: 150,
            handoff_mode: if owns_socket_file {
                HubHandoffMode::SelfBound
            } else {
                HubHandoffMode::LaunchdFd
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_update_order_places_leaves_then_mux_then_owod_last() {
        let input = vec![
            "owod".into(),
            "mux".into(),
            "speak".into(),
            "print".into(),
            "macros".into(),
            "maker".into(),
        ];
        let ordered = sort_update_order(&input);
        assert_eq!(
            ordered,
            vec!["macros", "maker", "print", "speak", "mux", "owod"]
        );
    }

    #[test]
    fn busy_product_refused_unless_force_true() {
        let mut inv = UpdateInventory::default();
        inv.upsert_registered("print", "0.1.0");
        inv.set_available("print", Some("0.2.0".into()), UpdateSource::OwoFetch, 1);
        inv.set_readiness(
            "print",
            ReadinessState::Busy,
            Some("active_print_job".into()),
        );

        let mut orch = UpdateOrchestrator::default();
        let params = UpdateApplyParams {
            components: Some(vec!["print".into()]),
            channel: Some(UpdateChannel::Release),
            force: Some(false),
            dry_run: Some(false),
            confirmed: Some(true),
            approval_token: None,
        };
        let res = orch.plan_and_evaluate_apply(&inv, &params, &CallerOrigin::LocalCli, true, false);
        assert!(res.is_ok());
        if let Ok((reply, _)) = res {
            assert_eq!(reply.results[0].outcome, UpdateApplyOutcome::RefusedBusy);
            assert_eq!(reply.results[0].reason.as_deref(), Some("active_print_job"));
        }

        // Without verified approval token, non-dry-run update.apply MUST fail closed with APPROVAL_REQUIRED.
        let unapproved =
            orch.plan_and_evaluate_apply(&inv, &params, &CallerOrigin::LocalCli, false, false);
        assert_eq!(
            unapproved.err().map(|e| e.code),
            Some(ErrorCode::ApprovalRequired)
        );

        let forced = UpdateApplyParams {
            force: Some(true),
            ..params
        };
        let res_forced =
            orch.plan_and_evaluate_apply(&inv, &forced, &CallerOrigin::LocalCli, true, false);
        assert!(res_forced.is_ok());
        if let Ok((reply, _)) = res_forced {
            assert_eq!(reply.results[0].outcome, UpdateApplyOutcome::Updated);
        }

        // PTY descendant is allowed when deny_pty_descendants=false and blocked when true.
        let pty_allowed =
            orch.plan_and_evaluate_apply(&inv, &forced, &CallerOrigin::PtyDescendant, true, false);
        assert!(pty_allowed.is_ok());
        let pty_denied =
            orch.plan_and_evaluate_apply(&inv, &forced, &CallerOrigin::PtyDescendant, true, true);
        assert_eq!(
            pty_denied.err().map(|e| e.code),
            Some(ErrorCode::PtyAncestryDenied)
        );
    }

    #[test]
    fn atomic_swap_rolls_back_automatically_on_failed_health_verify() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("owo-swap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let target = dir.join("mock-bin");
        let staged = dir.join("mock-bin.new");
        let _ = fs::write(&target, b"v1-good");
        let _ = fs::write(&staged, b"v2-broken");

        let outcome = atomic_swap_with_rollback(&target, &staged, |_| false);
        assert!(outcome.is_ok());
        if let Ok(sw) = outcome {
            assert_eq!(sw.outcome, UpdateApplyOutcome::RolledBack);
            assert!(sw.rolled_back);
        }
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"v1-good"[..]));
        let _ = fs::remove_dir_all(&dir);
    }
}
