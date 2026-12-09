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
                "missing or invalid -> failing closed to off".into()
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
    if let Some(ref suite) = report.selected_suite {
        out.push_str(&format!("  Suite        : {suite}\n"));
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
        out.push_str(&format!("  - {:<14} : {state}{brew}\n", comp.id));
    }

    out.push_str("\nStep 2 — Persona Suites (dev | maker | hardware) & Lifecycle Plan:\n");
    for suite in &report.suites {
        out.push_str(&format!(
            "  - {:<10} : {} ({})\n",
            suite.id,
            suite.label,
            suite.components.join(", ")
        ));
    }
    if !report.planned_actions.is_empty() {
        out.push_str("  Planned actions:\n");
        for act in &report.planned_actions {
            let tag = if act.applied { "applied" } else { "planned" };
            out.push_str(&format!(
                "    * [{}] {} {} -> {}\n",
                tag, act.action, act.component, act.command
            ));
        }
    }

    out.push_str("\nStep 3 — macOS TCC Permissions (delegated to owning daemons):\n");
    for tcc in &report.tcc_permissions {
        out.push_str(&format!(
            "  - {:<14} ({}) : {}\n",
            tcc.permission, tcc.owning_component, tcc.status
        ));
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
        out.push_str(&format!(
            "  - {:<10} : {:<24} ({})\n",
            a.agent, status, a.snippet_command
        ));
        if include_snippets
            && a.exists
            && !a.mentions_owo
            && let Ok(snippet) = render_mcp_print(&a.agent, &[], None)
        {
            out.push_str(&snippet);
            out.push('\n');
        }
    }

    out.push_str("\nStep 5 — Readiness Summary & Auto-Update Policy:\n");
    out.push_str(&format!(
        "  Auto-updates : auto_check={}, auto_apply={} (opt-in OFF by default; Zone B2 owo-fetch only)\n",
        report.updates_policy.auto_check, report.updates_policy.auto_apply
    ));
    for chk in &report.summary_checks {
        let mark = if chk.passed { "PASS" } else { "FAIL" };
        out.push_str(&format!("  [{mark}] {} — {}\n", chk.name, chk.detail));
    }
    if !report.recommendations.is_empty() {
        out.push_str("\nNext steps:\n");
        for rec in &report.recommendations {
            out.push_str(&format!("  * {rec}\n"));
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
        match args[i].as_str() {
            "--suite" => {
                i += 1;
                opts.suite = Some(
                    args.get(i)
                        .ok_or("--suite requires one of: dev, maker, hardware")?
                        .clone(),
                );
            }
            "--install" => {
                i += 1;
                opts.install_components.push(
                    args.get(i)
                        .ok_or("--install requires a component name")?
                        .clone(),
                );
            }
            "--update" => {
                i += 1;
                opts.update_components.push(
                    args.get(i)
                        .ok_or("--update requires a component name")?
                        .clone(),
                );
            }
            "--remove" => {
                i += 1;
                opts.remove_components.push(
                    args.get(i)
                        .ok_or("--remove requires a component name")?
                        .clone(),
                );
            }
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
    pub all: bool,
    pub check_only: bool,
    pub dry_run: bool,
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
}

/// Serializable report emitted by `owo update`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateReport {
    pub check_only: bool,
    pub dry_run: bool,
    pub items: Vec<UpdateItemReport>,
}

/// Executes explicit user-invoked `owo update` using injectable `SystemOps` (zero background polling).
pub fn run_update(
    opts: &UpdateOptions,
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
    paths: &InstallPaths,
    ops: &dyn SystemOps,
) -> Result<UpdateReport, String> {
    // Direct air-gap (--from-file) or explicit HTTPS (--url) verified artifact update.
    if opts.from_file.is_some() || opts.url.is_some() {
        let component = opts.component.clone().ok_or_else(|| {
            "updating from --from-file or --url requires an explicit <component>".to_string()
        })?;
        if let Some(ref f) = opts.from_file {
            validate_no_traversal(f).map_err(|e| e.to_string())?;
        }
        let install_opts = InstallOptions {
            component: component.clone(),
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
            }],
        });
    }

    let status = build_setup_status(config_dir, runtime_dir, app_search_dirs, paths, None);
    let targets: Vec<&ComponentSetupStatus> = if let Some(ref comp) = opts.component {
        if lookup_component(comp).is_none() {
            return Err(format!(
                "unknown or disallowed component '{comp}'; allowed: {}",
                allowed_components().join(", ")
            ));
        }
        status.components.iter().filter(|c| c.id == *comp).collect()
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
            items.push(UpdateItemReport {
                component: comp.id.clone(),
                installed: comp.installed,
                current_version: comp.version.clone(),
                latest_tag: None,
                zone_mode: "homebrew-delegated".into(),
                homebrew_managed: true,
                status: if opts.dry_run || opts.check_only {
                    "homebrew_upgrade_available".into()
                } else {
                    "homebrew_delegated".into()
                },
                detail: format!("Homebrew-managed installation; delegate via `{brew_cmd}`"),
                next_command: Some(brew_cmd),
            });
            continue;
        }

        if opts.dry_run {
            items.push(UpdateItemReport {
                component: comp.id.clone(),
                installed: comp.installed,
                current_version: comp.version.clone(),
                latest_tag: None,
                zone_mode: "zone-b2-owo-fetch".into(),
                homebrew_managed: false,
                status: "dry_run_planned".into(),
                detail: format!(
                    "dry-run: would invoke `owo-fetch check-release {} --json` (zero network performed)",
                    comp.id
                ),
                next_command: Some(format!("owo update {} --check", comp.id)),
            });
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
                let latest_tag = parsed
                    .get("latest_tag")
                    .and_then(serde_json::Value::as_str)
                    .map(String::from);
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
                items.push(UpdateItemReport {
                    component: comp.id.clone(),
                    installed: comp.installed,
                    current_version: comp.version.clone(),
                    latest_tag,
                    zone_mode: "zone-b2-owo-fetch".into(),
                    homebrew_managed: false,
                    status: state_str,
                    detail,
                    next_command: next_cmd,
                });
            }
            Err(err) => {
                items.push(UpdateItemReport {
                    component: comp.id.clone(),
                    installed: comp.installed,
                    current_version: comp.version.clone(),
                    latest_tag: None,
                    zone_mode: "zone-b2-owo-fetch".into(),
                    homebrew_managed: false,
                    status: "check_failed".into(),
                    detail: err,
                    next_command: Some(format!(
                        "owo update {} --from-file <bundle>.owo-pkg --sha256sums SHA256SUMS.txt",
                        comp.id
                    )),
                });
            }
        }
    }

    Ok(UpdateReport {
        check_only: opts.check_only,
        dry_run: opts.dry_run,
        items,
    })
}

/// Renders human-readable output for `owo update`.
#[must_use]
pub fn render_update_text(report: &UpdateReport) -> String {
    let mut out = String::new();
    let mode = if report.dry_run {
        "dry-run"
    } else if report.check_only {
        "check"
    } else {
        "apply"
    };
    out.push_str(&format!(
        "OwO Update ({mode}; explicit user-invoked, zero background polling)\n"
    ));
    for item in &report.items {
        let tag = item.latest_tag.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "  - {:<14} [{}] ({}, latest={}) — {}\n",
            item.component, item.status, item.zone_mode, tag, item.detail
        ));
        if let Some(ref cmd) = item.next_command {
            out.push_str(&format!("      next: {cmd}\n"));
        }
    }
    out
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
        match args[i].as_str() {
            "--all" => opts.all = true,
            "--check" => opts.check_only = true,
            "--dry-run" => opts.dry_run = true,
            "--from-file" => {
                i += 1;
                opts.from_file = Some(PathBuf::from(
                    args.get(i).ok_or("--from-file requires a path")?,
                ));
            }
            "--url" => {
                i += 1;
                opts.url = Some(args.get(i).ok_or("--url requires an https:// URL")?.clone());
            }
            "--sha256" => {
                i += 1;
                opts.sha256 = Some(
                    args.get(i)
                        .ok_or("--sha256 requires a 64-hex digest")?
                        .clone(),
                );
            }
            "--sha256sums" => {
                i += 1;
                opts.sha256sums = Some(PathBuf::from(
                    args.get(i).ok_or("--sha256sums requires a file path")?,
                ));
            }
            "--out" => {
                i += 1;
                opts.output_path = Some(PathBuf::from(args.get(i).ok_or("--out requires a path")?));
            }
            "--stage-dir" => {
                i += 1;
                opts.stage_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--stage-dir requires a directory path")?,
                ));
            }
            "--verify-codesign" => opts.verify_codesign = true,
            "--team-id" => {
                i += 1;
                opts.team_id = Some(
                    args.get(i)
                        .ok_or("--team-id requires a 10-char Apple Developer ID Team ID")?
                        .clone(),
                );
                opts.verify_codesign = true;
            }
            "--verify-stapler" => opts.verify_stapler = true,
            "--slsa-bundle" => {
                i += 1;
                opts.slsa_bundle = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--slsa-bundle requires a .sigstore.json path")?,
                ));
            }
            "--slsa-repo" => {
                i += 1;
                opts.slsa_repo = Some(
                    args.get(i)
                        .ok_or("--slsa-repo requires a repo name")?
                        .clone(),
                );
            }
            "--entitlements-policy" => {
                i += 1;
                opts.entitlements_policy = Some(
                    args.get(i)
                        .ok_or("--entitlements-policy requires 'zone-b1' or 'zone-b2'")?
                        .clone(),
                );
            }
            "--json" => opts.as_json = true,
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
                    return Err(format!("unexpected argument '{pos}'"));
                }
            }
        }
        i += 1;
    }

    let paths = InstallPaths::from_defaults(config_dir.to_path_buf(), runtime_dir.to_path_buf())?;
    let report = run_update(
        &opts,
        config_dir,
        runtime_dir,
        app_search_dirs,
        &paths,
        &RealSystemOps,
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
    "Usage:\n  owo update [<component> | --all] [--check] [--dry-run] [--from-file <bundle>.owo-pkg | --url <https-url>] [--sha256 <hex> | --sha256sums <file>] [--out <path>] [--stage-dir <dir>] [--verify-codesign] [--team-id <id>] [--verify-stapler] [--slsa-bundle <path>] [--slsa-repo <repo>] [--entitlements-policy <zone-b1|zone-b2>] [--json]\n"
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
