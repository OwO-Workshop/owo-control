//! Interactive `owo setup` onboarding wizard and explicit user-invoked `owo update` command.
//!
//! Strictly preserves Zone B1 zero-network and `ADR-0004` invariants:
//! - Zero background network polling; `owo update` runs only when explicitly invoked by the user,
//!   delegating any HTTPS release check or artifact download exclusively to Zone B2 `owo-fetch`
//!   (or offline `--from-file` Zone B3 verification, or Homebrew when Homebrew-managed).
//! - Auto-updates (`updates.auto_check`, `updates.auto_apply`) default strictly to `false`.
//! - Never silently mutates third-party coding-agent config files (`ADR-0004`); only inspects
//!   them read-only and prints `owo mcp print` snippets.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use owo_config::{LkgConfigStore, validate_no_traversal};
use serde::Serialize;

use crate::doctor::run_system_doctor;
use crate::install::{
    ComponentSpec, InstallOptions, InstallPaths, RealSystemOps, SystemOps, UninstallOptions,
    is_homebrew_managed, known_component_specs, lookup_component, run_install, run_uninstall,
};
use crate::mcp_print::render_mcp_print;
use crate::ui_approvals::allowed_components;

/// Canonical Persona Suite definition for `owo setup` and `owo ui setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonaSuite {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub components: &'static [&'static str],
}

/// The 3 canonical Persona Suites (`dev`, `maker`, `hardware`).
pub const PERSONA_SUITES: [PersonaSuite; 3] = [
    PersonaSuite {
        id: "dev",
        label: "Dev Suite",
        description: "Agent cockpit, local dictation, global macros, harness & MCP gateway",
        components: &[
            "owo-control",
            "owo-mux",
            "owo-speak",
            "owo-macros",
            "owo-harness",
            "owo-mcp",
        ],
    },
    PersonaSuite {
        id: "maker",
        label: "Maker Suite",
        description: "Local CAD/ECAD/Blender toolchain, LAN 3D printing & MCP gateway",
        components: &["owo-control", "owo-maker", "owo-print", "owo-mcp"],
    },
    PersonaSuite {
        id: "hardware",
        label: "Hardware Suite",
        description: "USB CDC hardware broker, OwO Terminal, OwO Pad & MCP gateway",
        components: &["owo-control", "owo-hardware", "owo-mcp"],
    },
];

/// Looks up one canonical Persona Suite by ID (`dev`, `maker`, `hardware`).
#[must_use]
pub fn lookup_persona_suite(id: &str) -> Option<&'static PersonaSuite> {
    let lower = id.trim().to_ascii_lowercase();
    PERSONA_SUITES.iter().find(|s| s.id == lower)
}

/// Serializable Persona Suite summary.
#[derive(Debug, Clone, Serialize)]
pub struct PersonaSuiteInfo {
    pub id: String,
    pub label: String,
    pub description: String,
    pub components: Vec<String>,
}

/// Per-component detection and Zone B3 verification status.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentSetupStatus {
    pub id: String,
    pub installed: bool,
    pub install_path: Option<PathBuf>,
    pub version: Option<String>,
    pub code_signed: bool,
    pub homebrew_managed: bool,
    pub socket_reachable: bool,
    pub default_action: String,
}

/// Read-only macOS TCC delegation checklist entry (Zone B1 `owo` never requests TCC itself).
#[derive(Debug, Clone, Serialize)]
pub struct TccCheckItem {
    pub permission: String,
    pub owning_component: String,
    pub bundle_id: String,
    pub component_installed: bool,
    pub status: String,
    pub note: String,
}

/// Read-only third-party coding-agent MCP registration check (`ADR-0004` compliant).
#[derive(Debug, Clone, Serialize)]
pub struct AgentSetupItem {
    pub agent: String,
    pub path: PathBuf,
    pub exists: bool,
    pub mentions_owo: bool,
    pub snippet_command: String,
}

/// Opt-in auto-update policy snapshot (strictly OFF by default).
#[derive(Debug, Clone, Serialize)]
pub struct UpdatesPolicyStatus {
    pub auto_check: bool,
    pub auto_apply: bool,
    pub zone_enforcement: String,
}

/// One planned component lifecycle action (`install`, `update`, `remove`).
#[derive(Debug, Clone, Serialize)]
pub struct PlannedComponentAction {
    pub component: String,
    pub action: String,
    pub purge_data: bool,
    pub command: String,
    pub applied: bool,
}

/// Single pass/fail readiness item in Step 5.
#[derive(Debug, Clone, Serialize)]
pub struct ReadinessCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Complete 5-step `owo setup` readiness and planning report.
#[derive(Debug, Clone, Serialize)]
pub struct SetupStatusReport {
    pub ready: bool,
    pub doctor_healthy: bool,
    pub dry_run: bool,
    pub selected_suite: Option<String>,
    pub components: Vec<ComponentSetupStatus>,
    pub suites: Vec<PersonaSuiteInfo>,
    pub tcc_permissions: Vec<TccCheckItem>,
    pub agent_registrations: Vec<AgentSetupItem>,
    pub updates_policy: UpdatesPolicyStatus,
    pub planned_actions: Vec<PlannedComponentAction>,
    pub summary_checks: Vec<ReadinessCheck>,
    pub recommendations: Vec<String>,
}

/// Options for `owo setup`.
#[derive(Debug, Default, Clone)]
pub struct SetupOptions {
    pub suite: Option<String>,
    pub install_components: Vec<String>,
    pub update_components: Vec<String>,
    pub remove_components: Vec<String>,
    pub purge_data: bool,
    pub dry_run: bool,
    pub assume_yes: bool,
    pub as_json: bool,
    pub open_ui: bool,
    pub print_agent_snippets: bool,
}

/// Builds a read-only 5-step setup status snapshot (used by `owo setup`, `owo ui setup`, and
/// MCP `owo_control_setup_status`).
#[must_use]
pub fn build_setup_status(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    paths: &InstallPaths,
    selected_suite: Option<&str>,
) -> SetupStatusReport {
    let doctor = run_system_doctor(config_dir, runtime_dir, app_search_dirs);
    let lkg = LkgConfigStore::new(config_dir, None);
    let updates_cfg = lkg
        .current()
        .map(|eff| eff.owo.updates.clone())
        .unwrap_or_default();

    let specs = known_component_specs();
    let mut components = Vec::with_capacity(specs.len());
    for spec in &specs {
        components.push(detect_component_status(spec, paths, &doctor.discovery));
    }

    let suites: Vec<PersonaSuiteInfo> = PERSONA_SUITES
        .iter()
        .map(|s| PersonaSuiteInfo {
            id: s.id.to_string(),
            label: s.label.to_string(),
            description: s.description.to_string(),
            components: s.components.iter().map(|c| (*c).to_string()).collect(),
        })
        .collect();

    let is_installed = |id: &str| {
        components
            .iter()
            .find(|c| c.id == id)
            .is_some_and(|c| c.installed)
    };

    let tcc_permissions = vec![
        TccCheckItem {
            permission: "Accessibility".into(),
            owning_component: "owo-macros".into(),
            bundle_id: "dev.constdecimalserrno.owo-macros".into(),
            component_installed: is_installed("owo-macros"),
            status: if is_installed("owo-macros") {
                "delegated_to_daemon".into()
            } else {
                "not_installed".into()
            },
            note: "Global hotkeys & keypad macros: granted to OwO Macros.app when launched (Zone B1 owo never requests TCC)."
                .into(),
        },
        TccCheckItem {
            permission: "Microphone".into(),
            owning_component: "owo-speak".into(),
            bundle_id: "dev.constdecimalserrno.owo-speak".into(),
            component_installed: is_installed("owo-speak"),
            status: if is_installed("owo-speak") {
                "delegated_to_daemon".into()
            } else {
                "not_installed".into()
            },
            note: "Local dictation audio capture: granted directly to OwO Speak.app on first dictation (zero cloud audio)."
                .into(),
        },
        TccCheckItem {
            permission: "Automation".into(),
            owning_component: "owo-mux".into(),
            bundle_id: "dev.constdecimalserrno.owo-mux".into(),
            component_installed: is_installed("owo-mux"),
            status: if is_installed("owo-mux") {
                "delegated_to_daemon".into()
            } else {
                "not_installed".into()
            },
            note: "Optional terminal/window focus handoff: granted directly to OwO Mux.app if enabled."
                .into(),
        },
    ];

    let agent_registrations: Vec<AgentSetupItem> = doctor
        .mcp
        .agent_configs
        .iter()
        .map(|a| AgentSetupItem {
            agent: a.agent.clone(),
            path: a.path.clone(),
            exists: a.exists,
            mentions_owo: a.mentions_owo,
            snippet_command: format!("owo mcp print --agent {}", a.agent),
        })
        .collect();

    let installed_count = components.iter().filter(|c| c.installed).count();
    let unsigned_installed: Vec<String> = components
        .iter()
        .filter(|c| c.installed && !c.code_signed)
        .map(|c| c.id.clone())
        .collect();
    let detected_agents_missing_owo: Vec<String> = agent_registrations
        .iter()
        .filter(|a| a.exists && !a.mentions_owo)
        .map(|a| a.agent.clone())
        .collect();

    let mut recommendations = doctor.recommendations.clone();
    if !unsigned_installed.is_empty() {
        recommendations.push(format!(
            "Unsigned or unverified installed component(s): {} (verify with Zone B3 `owo-fetch --verify-codesign`)",
            unsigned_installed.join(", ")
        ));
    }
    for agent in &detected_agents_missing_owo {
        recommendations.push(format!(
            "Detected coding agent '{agent}' without OwO MCP entry; run `owo mcp print --agent {agent}` (ADR-0004: never silently edited)"
        ));
    }

    let summary_checks = vec![
        ReadinessCheck {
            name: "Zone 1 Config & Permissions (0700/0600)".into(),
            passed: doctor.config.ok,
            detail: if doctor.config.ok {
                format!("{} valid", doctor.config.config_dir.display())
            } else {
                "check `owo doctor` recommendations".into()
            },
        },
        ReadinessCheck {
            name: "Zone B3 Component Signatures".into(),
            passed: unsigned_installed.is_empty(),
            detail: if unsigned_installed.is_empty() {
                format!("{installed_count} installed component(s) verified")
            } else {
                format!("unverified: {}", unsigned_installed.join(", "))
            },
        },
        ReadinessCheck {
            name: "MCP Fail-Closed Policy (0600)".into(),
            passed: doctor.mcp.policy_valid,
            detail: if doctor.mcp.policy_valid {
                "mcp-policy.toml valid".into()
            } else {
                "invalid or insecure -> failing closed to deny".into()
            },
        },
        ReadinessCheck {
            name: "Auto-Update Policy (Opt-In Default OFF)".into(),
            passed: true,
            detail: format!(
                "auto_check={}, auto_apply={} (Zone B2 owo-fetch only)",
                updates_cfg.auto_check, updates_cfg.auto_apply
            ),
        },
    ];

    let ready = doctor.healthy && unsigned_installed.is_empty();

    SetupStatusReport {
        ready,
        doctor_healthy: doctor.healthy,
        dry_run: true,
        selected_suite: selected_suite.map(String::from),
        components,
        suites,
        tcc_permissions,
        agent_registrations,
        updates_policy: UpdatesPolicyStatus {
            auto_check: updates_cfg.auto_check,
            auto_apply: updates_cfg.auto_apply,
            zone_enforcement: "zone-b2-owo-fetch-only".into(),
        },
        planned_actions: Vec::new(),
        summary_checks,
        recommendations,
    }
}

/// Runs `owo setup` with injectable `SystemOps` (testable offline and deterministic).
pub fn run_setup(
    opts: &SetupOptions,
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    paths: &InstallPaths,
    ops: &dyn SystemOps,
) -> Result<SetupStatusReport, String> {
    let suite_spec = match &opts.suite {
        Some(raw) => {
            let found = lookup_persona_suite(raw).ok_or_else(|| {
                format!("unknown Persona Suite '{raw}' (expected one of: dev, maker, hardware)")
            })?;
            Some(found)
        }
        None => None,
    };

    for comp in opts
        .install_components
        .iter()
        .chain(opts.update_components.iter())
        .chain(opts.remove_components.iter())
    {
        if lookup_component(comp).is_none() {
            return Err(format!(
                "unknown or disallowed component '{comp}'; allowed: {}",
                allowed_components().join(", ")
            ));
        }
    }

    let mut report = build_setup_status(
        config_dir,
        runtime_dir,
        app_search_dirs,
        paths,
        suite_spec.map(|s| s.id),
    );
    report.dry_run = opts.dry_run;

    let mut planned = Vec::new();
    if let Some(suite) = suite_spec {
        for &comp_id in suite.components {
            let installed = report
                .components
                .iter()
                .find(|c| c.id == comp_id)
                .is_some_and(|c| c.installed);
            if !installed {
                planned.push(PlannedComponentAction {
                    component: comp_id.to_string(),
                    action: "install".into(),
                    purge_data: false,
                    command: format!(
                        "owo install {comp_id} --from-file {comp_id}.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign"
                    ),
                    applied: false,
                });
            }
        }
    }

    for comp in &opts.install_components {
        planned.push(PlannedComponentAction {
            component: comp.clone(),
            action: "install".into(),
            purge_data: false,
            command: format!(
                "owo install {comp} --from-file {comp}.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign"
            ),
            applied: false,
        });
    }

    for comp in &opts.update_components {
        planned.push(PlannedComponentAction {
            component: comp.clone(),
            action: "update".into(),
            purge_data: false,
            command: format!("owo update {comp}"),
            applied: false,
        });
    }

    for comp in &opts.remove_components {
        let mut applied = false;
        let cmd = if opts.purge_data {
            format!("owo uninstall {comp} --purge-data")
        } else {
            format!("owo uninstall {comp}")
        };
        if !opts.dry_run && opts.assume_yes {
            let u_opts = UninstallOptions {
                component: comp.clone(),
                purge_data: opts.purge_data,
                dry_run: false,
                assume_yes: true,
                as_json: false,
            };
            let _ = run_uninstall(&u_opts, paths, ops)?;
            applied = true;
        }
        planned.push(PlannedComponentAction {
            component: comp.clone(),
            action: "remove".into(),
            purge_data: opts.purge_data,
            command: cmd,
            applied,
        });
    }

    report.planned_actions = planned;
    Ok(report)
}

/// Renders human-readable output for `owo setup`.
#[must_use]
pub fn render_setup_text(report: &SetupStatusReport, include_snippets: bool) -> String {
    let mut out = String::new();
    out.push_str("OwO Setup Wizard (Zone B1 local-only; ADR-0004 compliant)\n");
    out.push_str(&format!(
        "  Readiness    : {}\n",
        if report.ready {
            "PASS (READY)"
        } else {
            "ATTENTION REQUIRED"
        }
    ));
    use std::fmt::Write as _;
    if let Some(ref suite) = report.selected_suite {
        let _ = writeln!(out, "  Suite        : {suite}");
    }

    out.push_str("\nStep 1 — Installed Components & Zone B3 Verification:\n");
    for comp in &report.components {
        let state = if comp.installed {
            if comp.code_signed {
                "installed (signed)"
            } else {
                "installed (unverified)"
            }
        } else {
            "not installed"
        };
        let brew = if comp.homebrew_managed { " [brew]" } else { "" };
        let _ = writeln!(out, "  - {:<14} : {state}{brew}", comp.id);
    }

    out.push_str("\nStep 2 — Persona Suites (dev | maker | hardware) & Lifecycle Plan:\n");
    for suite in &report.suites {
        let _ = writeln!(
            out,
            "  - {:<10} : {} ({})",
            suite.id,
            suite.label,
            suite.components.join(", ")
        );
    }
    if !report.planned_actions.is_empty() {
        out.push_str("  Planned actions:\n");
        for act in &report.planned_actions {
            let tag = if act.applied { "applied" } else { "planned" };
            let _ = writeln!(
                out,
                "    * [{tag}] {} {} -> {}",
                act.action, act.component, act.command
            );
        }
    }

    out.push_str("\nStep 3 — macOS TCC Permissions (delegated to owning daemons):\n");
    for tcc in &report.tcc_permissions {
        let _ = writeln!(
            out,
            "  - {:<14} ({}) : {}",
            tcc.permission, tcc.owning_component, tcc.status
        );
    }

    out.push_str("\nStep 4 — Coding Agent MCP Registration (read-only; ADR-0004):\n");
    for a in &report.agent_registrations {
        let status = if !a.exists {
            "not present"
        } else if a.mentions_owo {
            "configured"
        } else {
            "detected (no owo entry)"
        };
        let _ = writeln!(
            out,
            "  - {:<10} : {:<24} ({})",
            a.agent, status, a.snippet_command
        );
        if include_snippets
            && a.exists
            && !a.mentions_owo
            && let Ok(snippet) = render_mcp_print(&a.agent, &[], None)
        {
            out.push_str(&snippet);
            out.push('\n');
        }
    }

    let _ = writeln!(
        out,
        "\nStep 5 — Readiness Summary & Auto-Update Policy:\n  Auto-updates : auto_check={}, auto_apply={} (opt-in OFF by default; Zone B2 owo-fetch only)",
        report.updates_policy.auto_check, report.updates_policy.auto_apply
    );
    for chk in &report.summary_checks {
        let mark = if chk.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(out, "  [{mark}] {} — {}", chk.name, chk.detail);
    }
    if !report.recommendations.is_empty() {
        out.push_str("\nNext steps:\n");
        for rec in &report.recommendations {
            let _ = writeln!(out, "  * {rec}");
        }
    }
    out
}

/// CLI entrypoint for `owo setup`.
/// Returns `Ok(None)` if `--ui` was requested so `main.rs` can launch `owo ui setup`.
pub fn parse_setup_options(args: &[String]) -> Result<Option<SetupOptions>, String> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        return Ok(None);
    }
    let mut opts = SetupOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--suite" => opts.suite = Some(next_flag_val(args, &mut i, arg)?.into()),
            "--install" => opts
                .install_components
                .push(next_flag_val(args, &mut i, arg)?.into()),
            "--update" => opts
                .update_components
                .push(next_flag_val(args, &mut i, arg)?.into()),
            "--remove" => opts
                .remove_components
                .push(next_flag_val(args, &mut i, arg)?.into()),
            "--purge-data" => opts.purge_data = true,
            "--dry-run" => opts.dry_run = true,
            "--yes" | "-y" => opts.assume_yes = true,
            "--json" => opts.as_json = true,
            "--ui" => opts.open_ui = true,
            "--print-snippets" => opts.print_agent_snippets = true,
            other => {
                return Err(format!("unknown setup flag '{other}'\n\n{}", setup_usage()));
            }
        }
        i += 1;
    }
    Ok(Some(opts))
}

/// Usage text for `owo setup`.
#[must_use]
pub fn setup_usage() -> &'static str {
    "Usage:\n  owo setup [--suite <dev|maker|hardware>] [--install <comp>] [--update <comp>] [--remove <comp> [--purge-data]] [--print-snippets] [--ui] [--dry-run] [--yes|-y] [--json]\n"
}

/// Options for explicit user-invoked `owo update`.
#[derive(Debug, Default, Clone)]
pub struct UpdateOptions {
    pub component: Option<String>,
    pub components: Vec<String>,
    pub all: bool,
    pub check_only: bool,
    pub dry_run: bool,
    pub channel: Option<String>,
    pub yes: bool,
    pub force: bool,
    pub approval_token: Option<String>,
    pub from_file: Option<PathBuf>,
    pub url: Option<String>,
    pub sha256: Option<String>,
    pub sha256sums: Option<PathBuf>,
    pub output_path: Option<PathBuf>,
    pub stage_dir: Option<PathBuf>,
    pub verify_codesign: bool,
    pub team_id: Option<String>,
    pub verify_stapler: bool,
    pub slsa_bundle: Option<PathBuf>,
    pub slsa_repo: Option<String>,
    pub entitlements_policy: Option<String>,
    pub as_json: bool,
}

/// Per-component update check or apply result.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateItemReport {
    pub component: String,
    pub installed: bool,
    pub current_version: Option<String>,
    pub latest_tag: Option<String>,
    pub zone_mode: String,
    pub homebrew_managed: bool,
    pub status: String,
    pub detail: String,
    pub next_command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_restart: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolled_back: Option<bool>,
}

impl UpdateItemReport {
    fn base(component: String, zone_mode: &str, status: String, detail: String) -> Self {
        Self {
            component,
            installed: true,
            current_version: None,
            latest_tag: None,
            zone_mode: zone_mode.into(),
            homebrew_managed: false,
            status,
            detail,
            next_command: None,
            channel: None,
            sha256: None,
            requires_restart: None,
            blocked_reason: None,
            rolled_back: None,
        }
    }
}

/// Serializable report emitted by `owo update`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateReport {
    pub check_only: bool,
    pub dry_run: bool,
    pub orchestrated_via: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<String>,
    pub items: Vec<UpdateItemReport>,
}

fn validate_update_channel(channel: Option<&str>) -> Result<(), String> {
    if let Some(ch) = channel
        && !matches!(ch, "release" | "homebrew" | "dev")
    {
        return Err(format!(
            "invalid --channel '{ch}'; expected 'release', 'homebrew', or 'dev'"
        ));
    }
    Ok(())
}

fn collect_requested_components(opts: &UpdateOptions) -> Vec<String> {
    let mut list = Vec::new();
    if let Some(ref c) = opts.component {
        list.push(c.clone());
    }
    for c in &opts.components {
        if !list.contains(c) {
            list.push(c.clone());
        }
    }
    list
}

fn stdin_is_tty() -> bool {
    // SAFETY: `isatty(STDIN_FILENO)` is thread-safe and infallible.
    unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
}

fn confirm_update_tty(order: &[String]) -> Result<(), String> {
    use std::io::Write;
    let list = if order.is_empty() {
        "installed OwO components".to_string()
    } else {
        order.join(" -> ")
    };
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "Apply update ({list}) via owod? [y/N] ");
    let _ = stderr.flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading confirmation: {e}"))?;
    let ans = line.trim().to_ascii_lowercase();
    if ans == "y" || ans == "yes" {
        Ok(())
    } else {
        Err("update cancelled by user".into())
    }
}

/// Executes explicit user-invoked `owo update` using injectable `SystemOps` (zero background polling).
/// Routes through `owod` (`update.check` / `update.apply`) when `owod.sock` is reachable,
/// falling back cleanly to Pillar 1 standalone Zone B2 `owo-fetch` / Homebrew when unavailable.
pub fn run_update(
    opts: &UpdateOptions,
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    paths: &InstallPaths,
    ops: &dyn SystemOps,
) -> Result<UpdateReport, String> {
    let sock_candidate = runtime_dir.join("owod.sock");
    let ctl_cfg = owo_ctl::validate_socket_path(&sock_candidate)
        .ok()
        .map(|()| crate::ctl_client::OwodClientConfig::for_socket(sock_candidate));
    run_update_with_owod(
        opts,
        config_dir,
        runtime_dir,
        app_search_dirs,
        paths,
        ops,
        ctl_cfg.as_ref(),
        stdin_is_tty(),
    )
}

/// Executes `owo update` with an explicit `owod` client config and TTY flag (for integration tests).
#[allow(clippy::too_many_arguments)]
pub fn run_update_with_owod(
    opts: &UpdateOptions,
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    paths: &InstallPaths,
    ops: &dyn SystemOps,
    ctl_cfg: Option<&crate::ctl_client::OwodClientConfig>,
    is_tty: bool,
) -> Result<UpdateReport, String> {
    validate_update_channel(opts.channel.as_deref())?;

    // Direct air-gap (--from-file) or explicit HTTPS (--url) verified artifact update.
    if opts.from_file.is_some() || opts.url.is_some() {
        let requested = collect_requested_components(opts);
        if requested.len() > 1 {
            return Err(
                "updating from --from-file or --url accepts only a single <component>".to_string(),
            );
        }
        let component = requested.into_iter().next().ok_or_else(|| {
            "updating from --from-file or --url requires an explicit <component>".to_string()
        })?;
        if let Some(ref f) = opts.from_file {
            validate_no_traversal(f).map_err(|e| e.to_string())?;
        }
        let install_opts = InstallOptions {
            component,
            from_file: opts.from_file.clone(),
            url: opts.url.clone(),
            sha256: opts.sha256.clone(),
            sha256sums: opts.sha256sums.clone(),
            output_path: opts.output_path.clone(),
            stage_dir: opts.stage_dir.clone(),
            verify_codesign: opts.verify_codesign,
            team_id: opts.team_id.clone(),
            verify_stapler: opts.verify_stapler,
            slsa_bundle: opts.slsa_bundle.clone(),
            slsa_repo: opts.slsa_repo.clone(),
            entitlements_policy: opts.entitlements_policy.clone(),
            dry_run: opts.dry_run || opts.check_only,
            as_json: opts.as_json,
        };
        let inst = run_install(&install_opts, paths, ops)?;
        return Ok(UpdateReport {
            check_only: opts.check_only,
            dry_run: opts.dry_run,
            orchestrated_via: "standalone".into(),
            plan_id: None,
            order: Vec::new(),
            items: vec![UpdateItemReport {
                component: inst.component,
                installed: true,
                current_version: None,
                latest_tag: None,
                zone_mode: inst.zone_mode,
                homebrew_managed: false,
                status: if inst.dry_run {
                    "dry_run_planned".into()
                } else {
                    "updated_verified".into()
                },
                detail: format!("{} -> {}", inst.fetch_output, inst.output_path.display()),
                next_command: None,
                channel: opts.channel.clone(),
                sha256: opts.sha256.clone(),
                requires_restart: None,
                blocked_reason: None,
                rolled_back: None,
            }],
        });
    }

    // Try centralized `owod` update orchestration first (`OWOD.md` §3.4 & §4.3).
    if let Some(cfg) = ctl_cfg {
        match try_owod_update(opts, cfg, is_tty) {
            Ok(Some(report)) => return Ok(report),
            Ok(None) => {
                // Pillar 1 standalone fallback (`ENOENT` / `ECONNREFUSED` / `UNAVAILABLE`).
            }
            Err(err) => return Err(err),
        }
    }

    run_update_standalone(opts, config_dir, runtime_dir, app_search_dirs, paths, ops)
}

fn try_owod_update(
    opts: &UpdateOptions,
    ctl_cfg: &crate::ctl_client::OwodClientConfig,
    is_tty: bool,
) -> Result<Option<UpdateReport>, String> {
    use serde_json::{Map, Value};

    let requested = collect_requested_components(opts);
    let mut check_params = Map::new();
    let mode = if opts.check_only && opts.dry_run {
        "cached"
    } else {
        "explicit_user"
    };
    check_params.insert("mode".into(), Value::String(mode.into()));
    if let Some(ref ch) = opts.channel {
        check_params.insert("channel".into(), Value::String(ch.clone()));
    }
    if !requested.is_empty() && !opts.all {
        check_params.insert(
            "components".into(),
            Value::Array(requested.iter().cloned().map(Value::String).collect()),
        );
    }

    let check_map = match crate::ctl_client::owod_call(ctl_cfg, "update.check", check_params) {
        crate::ctl_client::OwodOutcome::Ok(m) => m,
        crate::ctl_client::OwodOutcome::Fallback(_) => return Ok(None),
        crate::ctl_client::OwodOutcome::FailClosed(err) => {
            return Err(crate::ctl_client::format_ctl_error(&err));
        }
    };

    if opts.check_only {
        let items = parse_owod_check_items(&check_map, opts.channel.as_deref());
        return Ok(Some(UpdateReport {
            check_only: true,
            dry_run: opts.dry_run,
            orchestrated_via: "owod".into(),
            plan_id: None,
            order: Vec::new(),
            items,
        }));
    }

    if !opts.dry_run && !opts.yes {
        if !is_tty {
            return Err(
                "owo update requires interactive TTY confirmation or explicit --yes (-y) to apply updates"
                    .into(),
            );
        }
        confirm_update_tty(if opts.all { &[] } else { requested.as_slice() })?;
    }

    let mut apply_params = Map::new();
    if !requested.is_empty() && !opts.all {
        apply_params.insert(
            "components".into(),
            Value::Array(requested.iter().cloned().map(Value::String).collect()),
        );
    }
    if let Some(ref ch) = opts.channel {
        apply_params.insert("channel".into(), Value::String(ch.clone()));
    }
    apply_params.insert("dry_run".into(), Value::Bool(opts.dry_run));
    apply_params.insert("force".into(), Value::Bool(opts.force));
    apply_params.insert("confirmed".into(), Value::Bool(!opts.dry_run));
    if let Some(ref tok) = opts.approval_token {
        apply_params.insert("approval_token".into(), Value::String(tok.clone()));
    }

    let apply_map = match crate::ctl_client::owod_call(ctl_cfg, "update.apply", apply_params) {
        crate::ctl_client::OwodOutcome::Ok(m) => m,
        crate::ctl_client::OwodOutcome::Fallback(_) => return Ok(None),
        crate::ctl_client::OwodOutcome::FailClosed(err) => {
            return Err(crate::ctl_client::format_ctl_error(&err));
        }
    };

    let plan_id = apply_map
        .get("plan_id")
        .and_then(Value::as_str)
        .map(String::from);
    let order: Vec<String> = apply_map
        .get("order")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let items = parse_owod_apply_items(&apply_map, opts.channel.as_deref());

    Ok(Some(UpdateReport {
        check_only: false,
        dry_run: opts.dry_run,
        orchestrated_via: "owod".into(),
        plan_id,
        order,
        items,
    }))
}

fn str_field(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(serde_json::Value::as_str)
        .map(String::from)
}

fn parse_owod_check_items(
    check_map: &serde_json::Map<String, serde_json::Value>,
    fallback_channel: Option<&str>,
) -> Vec<UpdateItemReport> {
    use serde_json::Value;

    let mut items = Vec::new();
    let default_ch = check_map
        .get("channel")
        .and_then(Value::as_str)
        .or(fallback_channel)
        .map(String::from);

    if let Some(diffs) = check_map.get("diffs").and_then(Value::as_array)
        && !diffs.is_empty()
    {
        for diff in diffs {
            let service_id = str_field(diff, "service_id").unwrap_or_else(|| "unknown".into());
            let current_version = str_field(diff, "current_version");
            let target_version = str_field(diff, "target_version");
            let channel = str_field(diff, "channel").or_else(|| default_ch.clone());
            let blocked_reason = str_field(diff, "blocked_reason");
            let status = if blocked_reason.is_some() {
                "blocked_busy"
            } else {
                "update_available"
            };
            let detail = match (&current_version, &target_version, &blocked_reason) {
                (Some(cur), Some(tgt), Some(r)) => format!("{cur} -> {tgt} (blocked: {r})"),
                (Some(cur), Some(tgt), None) => format!("{cur} -> {tgt}"),
                _ => "update available via owod".into(),
            };
            let mut item =
                UpdateItemReport::base(service_id.clone(), "owod", status.into(), detail);
            item.current_version = current_version;
            item.latest_tag = target_version;
            item.homebrew_managed = channel.as_deref() == Some("homebrew");
            item.next_command = Some(format!("owo update {service_id} --yes"));
            item.channel = channel;
            item.sha256 = str_field(diff, "sha256");
            item.requires_restart = diff.get("requires_restart").and_then(Value::as_bool);
            item.blocked_reason = blocked_reason;
            items.push(item);
        }
        return items;
    }

    if let Some(comps) = check_map.get("components").and_then(Value::as_array) {
        for comp in comps {
            let service_id = str_field(comp, "service_id").unwrap_or_else(|| "unknown".into());
            let installed_ver = str_field(comp, "installed_version");
            let available_ver = str_field(comp, "available_version");
            let mut item = UpdateItemReport::base(
                service_id,
                "owod",
                "up_to_date".into(),
                "up to date (checked via owod)".into(),
            );
            item.current_version = installed_ver.clone();
            item.latest_tag = available_ver.or(installed_ver);
            item.homebrew_managed = default_ch.as_deref() == Some("homebrew");
            item.channel = default_ch.clone();
            item.requires_restart = Some(false);
            items.push(item);
        }
    }
    items
}

fn parse_owod_apply_items(
    apply_map: &serde_json::Map<String, serde_json::Value>,
    channel: Option<&str>,
) -> Vec<UpdateItemReport> {
    use serde_json::Value;

    let mut items = Vec::new();
    let Some(results) = apply_map.get("results").and_then(Value::as_array) else {
        return items;
    };
    for res in results {
        let service_id = str_field(res, "service_id").unwrap_or_else(|| "unknown".into());
        let from_ver = str_field(res, "from_version");
        let to_ver = str_field(res, "to_version");
        let outcome = str_field(res, "outcome").unwrap_or_else(|| "unknown".into());
        let rolled_back = res.get("rolled_back").and_then(Value::as_bool);
        let reason = str_field(res, "reason");
        let mut detail = match (&from_ver, &to_ver) {
            (Some(f), Some(t)) => format!("{f} -> {t}"),
            _ => outcome.clone(),
        };
        if rolled_back == Some(true) {
            detail.push_str(" (rolled back");
            if let Some(ref r) = reason {
                detail.push_str(": ");
                detail.push_str(r);
            }
            detail.push(')');
        } else if let Some(ref r) = reason {
            detail.push_str(" (");
            detail.push_str(r);
            detail.push(')');
        }
        let blocked_reason =
            (outcome == "refused_busy").then(|| reason.unwrap_or_else(|| "service is busy".into()));
        let mut item = UpdateItemReport::base(service_id, "owod", outcome, detail);
        item.current_version = from_ver;
        item.latest_tag = to_ver;
        item.homebrew_managed = channel == Some("homebrew");
        item.channel = channel.map(String::from);
        item.sha256 = str_field(res, "verified_sha256");
        item.blocked_reason = blocked_reason;
        item.rolled_back = rolled_back;
        items.push(item);
    }
    items
}

fn run_update_standalone(
    opts: &UpdateOptions,
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    paths: &InstallPaths,
    ops: &dyn SystemOps,
) -> Result<UpdateReport, String> {
    let status = build_setup_status(config_dir, runtime_dir, app_search_dirs, paths, None);
    let requested = collect_requested_components(opts);
    let targets: Vec<&ComponentSetupStatus> = if !requested.is_empty() {
        for comp in &requested {
            if lookup_component(comp).is_none() {
                return Err(format!(
                    "unknown or disallowed component '{comp}'; allowed: {}",
                    allowed_components().join(", ")
                ));
            }
        }
        status
            .components
            .iter()
            .filter(|c| requested.iter().any(|r| r == &c.id))
            .collect()
    } else if opts.all {
        status.components.iter().collect()
    } else {
        let installed: Vec<&ComponentSetupStatus> =
            status.components.iter().filter(|c| c.installed).collect();
        if installed.is_empty() {
            status
                .components
                .iter()
                .filter(|c| c.id == "owo-control")
                .collect()
        } else {
            installed
        }
    };

    let mut items = Vec::with_capacity(targets.len());
    for comp in targets {
        if comp.homebrew_managed {
            let brew_cmd = format!("brew upgrade OwO-Workshop/tap/{}", comp.id);
            let status = if opts.dry_run || opts.check_only {
                "homebrew_upgrade_available"
            } else {
                "homebrew_delegated"
            };
            let mut item = UpdateItemReport::base(
                comp.id.clone(),
                "homebrew-delegated",
                status.into(),
                format!("Homebrew-managed installation; delegate via `{brew_cmd}`"),
            );
            item.installed = comp.installed;
            item.current_version = comp.version.clone();
            item.homebrew_managed = true;
            item.next_command = Some(brew_cmd);
            item.channel = Some("homebrew".into());
            items.push(item);
            continue;
        }

        if opts.dry_run {
            let mut item = UpdateItemReport::base(
                comp.id.clone(),
                "zone-b2-owo-fetch",
                "dry_run_planned".into(),
                format!(
                    "dry-run: would invoke `owo-fetch check-release {} --json` (zero network performed)",
                    comp.id
                ),
            );
            item.installed = comp.installed;
            item.current_version = comp.version.clone();
            item.next_command = Some(format!("owo update {} --check", comp.id));
            item.channel = opts.channel.clone();
            items.push(item);
            continue;
        }

        let args = vec![
            "check-release".to_string(),
            comp.id.clone(),
            "--json".to_string(),
        ];
        match ops.run_owo_fetch(&args) {
            Ok(raw_json) => {
                let parsed: serde_json::Value =
                    serde_json::from_str(&raw_json).unwrap_or_else(|_| serde_json::json!({}));
                let latest_tag = str_field(&parsed, "latest_tag");
                let up_to_date = match (&comp.version, &latest_tag) {
                    (Some(cur), Some(tag)) => {
                        cur.trim_start_matches('v') == tag.trim_start_matches('v')
                    }
                    _ => false,
                };
                let (state_str, detail, next_cmd) = match &latest_tag {
                    Some(tag) if up_to_date => (
                        "up_to_date".to_string(),
                        format!("installed version matches latest tagged release {tag}"),
                        None,
                    ),
                    Some(tag) => (
                        "update_available".to_string(),
                        format!(
                            "latest tagged release {tag} found via Zone B2 owo-fetch; verify & apply with pinned digest"
                        ),
                        Some(format!(
                            "owo update {} --url https://github.com/OwO-Workshop/{}/releases/download/{tag}/{}-{tag}-aarch64-apple-darwin.tar.gz --sha256sums SHA256SUMS.txt --verify-codesign",
                            comp.id, comp.id, comp.id
                        )),
                    ),
                    None => (
                        "no_tagged_release".to_string(),
                        "no tagged GitHub Release published yet".to_string(),
                        None,
                    ),
                };
                let mut item =
                    UpdateItemReport::base(comp.id.clone(), "zone-b2-owo-fetch", state_str, detail);
                item.installed = comp.installed;
                item.current_version = comp.version.clone();
                item.latest_tag = latest_tag;
                item.next_command = next_cmd;
                item.channel = opts.channel.clone();
                items.push(item);
            }
            Err(err) => {
                let mut item = UpdateItemReport::base(
                    comp.id.clone(),
                    "zone-b2-owo-fetch",
                    "check_failed".into(),
                    err,
                );
                item.installed = comp.installed;
                item.current_version = comp.version.clone();
                item.next_command = Some(format!(
                    "owo update {} --from-file <bundle>.owo-pkg --sha256sums SHA256SUMS.txt",
                    comp.id
                ));
                item.channel = opts.channel.clone();
                items.push(item);
            }
        }
    }

    Ok(UpdateReport {
        check_only: opts.check_only,
        dry_run: opts.dry_run,
        orchestrated_via: "standalone".into(),
        plan_id: None,
        order: Vec::new(),
        items,
    })
}

/// Renders human-readable output for `owo update`.
#[must_use]
pub fn render_update_text(report: &UpdateReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mode = if report.dry_run {
        "dry-run"
    } else if report.check_only {
        "check"
    } else {
        "apply"
    };
    let _ = writeln!(
        out,
        "OwO Update ({mode}; via {}; explicit user-invoked, zero background polling)",
        report.orchestrated_via
    );
    if let Some(ref pid) = report.plan_id {
        let _ = writeln!(out, "  Plan         : {pid}");
    }
    if !report.order.is_empty() {
        let _ = writeln!(out, "  Order        : {}", report.order.join(" -> "));
    }
    for item in &report.items {
        let tag = item.latest_tag.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "  - {:<14} [{}] ({}, latest={}) — {}",
            item.component, item.status, item.zone_mode, tag, item.detail
        );
        if let Some(ref ch) = item.channel {
            let _ = writeln!(out, "      channel: {ch}");
        }
        if let Some(ref sha) = item.sha256 {
            let _ = writeln!(out, "      sha256 : {sha}");
        }
        if let Some(ref reason) = item.blocked_reason {
            let _ = writeln!(out, "      blocked: {reason}");
        }
        if item.rolled_back == Some(true) {
            out.push_str("      rollback: restored previous version\n");
        }
        if let Some(ref cmd) = item.next_command {
            let _ = writeln!(out, "      next: {cmd}");
        }
    }
    out
}

fn next_flag_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires a value"))
}

/// CLI entrypoint for `owo update`.
pub fn run_update_command(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    args: &[String],
) -> Result<String, String> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        return Ok(update_usage().to_string());
    }

    let mut opts = UpdateOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--all" => opts.all = true,
            "--check" => opts.check_only = true,
            "--dry-run" => opts.dry_run = true,
            "--yes" | "-y" => opts.yes = true,
            "--force" => opts.force = true,
            "--verify-codesign" => opts.verify_codesign = true,
            "--verify-stapler" => opts.verify_stapler = true,
            "--json" => opts.as_json = true,
            "--channel" => opts.channel = Some(next_flag_val(args, &mut i, arg)?.into()),
            "--approval-token" => {
                opts.approval_token = Some(next_flag_val(args, &mut i, arg)?.into());
            }
            "--from-file" => {
                opts.from_file = Some(PathBuf::from(next_flag_val(args, &mut i, arg)?))
            }
            "--url" => opts.url = Some(next_flag_val(args, &mut i, arg)?.into()),
            "--sha256" => opts.sha256 = Some(next_flag_val(args, &mut i, arg)?.into()),
            "--sha256sums" => {
                opts.sha256sums = Some(PathBuf::from(next_flag_val(args, &mut i, arg)?));
            }
            "--out" => opts.output_path = Some(PathBuf::from(next_flag_val(args, &mut i, arg)?)),
            "--stage-dir" => {
                opts.stage_dir = Some(PathBuf::from(next_flag_val(args, &mut i, arg)?));
            }
            "--team-id" => {
                opts.team_id = Some(next_flag_val(args, &mut i, arg)?.into());
                opts.verify_codesign = true;
            }
            "--slsa-bundle" => {
                opts.slsa_bundle = Some(PathBuf::from(next_flag_val(args, &mut i, arg)?));
            }
            "--slsa-repo" => opts.slsa_repo = Some(next_flag_val(args, &mut i, arg)?.into()),
            "--entitlements-policy" => {
                opts.entitlements_policy = Some(next_flag_val(args, &mut i, arg)?.into());
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown update flag '{flag}'\n\n{}",
                    update_usage()
                ));
            }
            pos => {
                if opts.component.is_none() {
                    opts.component = Some(pos.to_string());
                } else {
                    opts.components.push(pos.to_string());
                }
            }
        }
        i += 1;
    }

    let paths = InstallPaths::from_defaults(config_dir.to_path_buf(), runtime_dir.to_path_buf())?;
    let ctl_cfg = crate::ctl_client::OwodClientConfig::from_defaults().ok();
    let report = run_update_with_owod(
        &opts,
        config_dir,
        runtime_dir,
        app_search_dirs,
        &paths,
        &RealSystemOps,
        ctl_cfg.as_ref(),
        stdin_is_tty(),
    )?;
    if opts.as_json {
        serde_json::to_string_pretty(&report)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else {
        Ok(render_update_text(&report))
    }
}

/// Usage text for `owo update`.
#[must_use]
pub fn update_usage() -> &'static str {
    "Usage:\n  owo update [<service>...] [--all] [--check] [--channel <release|homebrew|dev>] [--dry-run] [--yes|-y] [--force] [--approval-token <apr_...>] [--from-file <bundle>.owo-pkg | --url <https-url>] [--sha256 <hex> | --sha256sums <file>] [--out <path>] [--stage-dir <dir>] [--verify-codesign] [--team-id <id>] [--verify-stapler] [--slsa-bundle <path>] [--slsa-repo <repo>] [--entitlements-policy <zone-b1|zone-b1-p2p|zone-b2>] [--json]\n"
}

fn detect_component_status(
    spec: &ComponentSpec,
    paths: &InstallPaths,
    discovery: &crate::discovery::DiscoverySnapshot,
) -> ComponentSetupStatus {
    let homebrew_managed = is_homebrew_managed(spec);
    let socket_reachable = discovery
        .sockets
        .iter()
        .any(|s| s.service == spec.runtime_subdir && s.reachable);

    if let Some(ref app_name) = spec.app_bundle_name
        && let Some(app) = discovery.apps.iter().find(|a| a.name == *app_name)
    {
        return ComponentSetupStatus {
            id: spec.id.to_string(),
            installed: true,
            install_path: Some(app.path.clone()),
            version: app.version.clone(),
            code_signed: app.code_signed,
            homebrew_managed,
            socket_reachable,
            default_action: "update".into(),
        };
    }

    let mut search_bins = paths.bin_dirs.clone();
    search_bins.push(PathBuf::from("/opt/homebrew/bin"));
    for dir in &search_bins {
        for bin in &spec.binary_names {
            let candidate = dir.join(bin);
            if fs::symlink_metadata(&candidate).is_ok() {
                let code_signed = verify_binary_codesign(&candidate);
                let version = if bin == "owo" {
                    Some(env!("CARGO_PKG_VERSION").to_string())
                } else {
                    None
                };
                return ComponentSetupStatus {
                    id: spec.id.to_string(),
                    installed: true,
                    install_path: Some(candidate),
                    version,
                    code_signed,
                    homebrew_managed,
                    socket_reachable,
                    default_action: "update".into(),
                };
            }
        }
    }

    ComponentSetupStatus {
        id: spec.id.to_string(),
        installed: false,
        install_path: None,
        version: None,
        code_signed: false,
        homebrew_managed,
        socket_reachable,
        default_action: "install".into(),
    }
}

fn verify_binary_codesign(path: &Path) -> bool {
    Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--"])
        .arg(path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
