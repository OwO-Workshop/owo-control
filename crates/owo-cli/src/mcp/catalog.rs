use owo_config::PolicyTier;
use owo_ipc::ToolCallResult;
use serde_json::{Map, Value, json};

use crate::install::known_component_specs;
use crate::ui_approvals::{ALLOWED_POLICY_MODES, ApprovalCard};
use crate::ui_assets::CANONICAL_THEME_PRESETS;
use crate::ui_guard::{BUNDLED_PRODUCT_SURFACES, CORE_SURFACES, is_valid_surface_name};

use super::ipc::ok_json;
use super::{McpToolDescriptor, ResolvedTool, ToolBackend};

const EMPTY_SCHEMA: &str = r#"{"type":"object","properties":{},"additionalProperties":false}"#;
const OPT_SVC_SCHEMA: &str = r#"{"type":"object","properties":{"service_id":{"type":["string","null"]}},"additionalProperties":false}"#;
const SLUG_SCHEMA: &str = r#"{"type":"object","properties":{"slug":{"type":"string"}},"required":["slug"],"additionalProperties":false}"#;

fn parse_schema(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::Object(Map::new()))
}

fn schema_with_enum(raw: &str, prop_key: &str, values: &[String]) -> Value {
    let mut v = parse_schema(raw);
    if let Some(prop) = v
        .get_mut("properties")
        .and_then(|p| p.get_mut(prop_key))
        .and_then(Value::as_object_mut)
    {
        prop.insert(
            "enum".into(),
            Value::Array(values.iter().cloned().map(Value::String).collect()),
        );
    }
    v
}

fn ctrl_tool(action: &'static str, tier: PolicyTier, desc: &str, schema: Value) -> ResolvedTool {
    let name = format!("owo_control_{action}");
    ResolvedTool {
        wire_name: name.clone(),
        service: "control".into(),
        descriptor: McpToolDescriptor {
            name,
            description: desc.into(),
            input_schema: schema,
        },
        backend: ToolBackend::BuiltinControl { action, tier },
    }
}

fn cfg_tool(action: &'static str, tier: PolicyTier, desc: &str, schema: Value) -> ResolvedTool {
    let name = format!("owo_config_{action}");
    ResolvedTool {
        wire_name: name.clone(),
        service: "config".into(),
        descriptor: McpToolDescriptor {
            name,
            description: desc.into(),
            input_schema: schema,
        },
        backend: ToolBackend::BuiltinConfig { action, tier },
    }
}

fn harness_tool(action: &'static str, desc: &str, schema: Value) -> ResolvedTool {
    let name = format!("owo_harness_{action}");
    ResolvedTool {
        wire_name: name.clone(),
        service: "harness".into(),
        descriptor: McpToolDescriptor {
            name,
            description: desc.into(),
            input_schema: schema,
        },
        backend: ToolBackend::BuiltinHarness(action),
    }
}

pub(super) fn staged_approval_reply(card: &ApprovalCard) -> Result<ToolCallResult, String> {
    ok_json(&json!({
        "status": "prompt_user_required",
        "approval_id": card.id,
        "ui_surface": "approve",
        "ui_command": "owo ui approve",
        "card": card,
    }))
}

const STATIC_CONTROL_READ_TOOLS: &[(&str, &str, &str)] = &[
    (
        "list_services",
        "List OwO Line services, effective MCP policy tiers, and local 0600 AF_UNIX socket coordinates (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "get_status",
        "Return full OwO Control status snapshot across config, apps, and live 0600 sockets (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "state_get",
        "Read retained live StateTable entries for a service (and optional key) from owod (read-only).",
        r#"{"type":"object","properties":{"service_id":{"type":"string"},"key":{"type":["string","null"]}},"required":["service_id"],"additionalProperties":false}"#,
    ),
    (
        "state_list",
        "List retained live StateTable entries across visible OwO services from owod (read-only).",
        OPT_SVC_SCHEMA,
    ),
    (
        "state_query",
        "Run a read-only SQL SELECT query over an ephemeral :memory: SQLite snapshot of visible StateTable entries.",
        r#"{"type":"object","properties":{"sql":{"type":"string"}},"required":["sql"],"additionalProperties":false}"#,
    ),
    (
        "read_spec",
        "List or read compile-time embedded .owo-spec ecosystem docs (read-only).",
        r#"{"type":"object","properties":{"doc":{"type":["string","null"]}},"additionalProperties":false}"#,
    ),
    (
        "get_config",
        "Read effective non-secret OwO configuration or a dotted key path (read-only).",
        r#"{"type":"object","properties":{"key":{"type":"string"}},"additionalProperties":false}"#,
    ),
    (
        "list_themes",
        "List canonical OwO theme presets and the active theme preset (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "list_approvals",
        "List Concept C Micro-Approval Cards with optional status filter (read-only; agents never self-approve).",
        r#"{"type":"object","properties":{"status":{"type":"string","enum":["pending","approved","denied","expired"]}},"additionalProperties":false}"#,
    ),
    (
        "confirm_approval",
        "Check status of a staged Concept C Micro-Approval Card (read-only from MCP; human approval occurs in `owo ui approve`).",
        r#"{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}"#,
    ),
    (
        "daemon_status",
        "Inspect owod LaunchAgent plist, launchctl state, socket permissions, and live daemon health (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "doctor",
        "Run aggregated OwO system doctor across config, owod, LaunchAgent, libexec helpers, and MCP (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "mcp_doctor",
        "Run ADR-0004 read-only MCP doctor checking policy validity and coding-agent client configs.",
        EMPTY_SCHEMA,
    ),
    (
        "health",
        "Query owod health.get across OwO services with optional live probe (read-only).",
        r#"{"type":"object","properties":{"service_id":{"type":["string","null"]},"probe_live":{"type":"boolean"}},"additionalProperties":false}"#,
    ),
    (
        "abilities",
        "Query owod abilities.get (including optional offline cached abilities and full CommandSpec/events/surfaces metadata, read-only).",
        r#"{"type":"object","properties":{"service_id":{"type":["string","null"]},"offline":{"type":"boolean"}},"additionalProperties":false}"#,
    ),
    (
        "list_workspaces",
        "List saved OwO Mux workspace presets from ~/.config/owo/workspaces/*.toml (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "shell_nav",
        "Return Master UI Shell navigation metadata, discovered component manifests, and 6-state badges (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "console_stream",
        "Return redacted Control Console stream entries and live owod command catalog (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "list_mux_apps",
        "List configured declarative [mux.apps.*] external app presets from ~/.config/owo/mux.toml (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "setup_status",
        "Inspect OwO setup readiness, installed components, Zone B3 signatures, Persona Suites, and MCP status (read-only).",
        r#"{"type":"object","properties":{"suite":{"type":"string","enum":["dev","maker","hardware"]}},"additionalProperties":false}"#,
    ),
    (
        "update_status",
        "Query owod fleet update.status across connected components (read-only).",
        OPT_SVC_SCHEMA,
    ),
    (
        "update_prepare",
        "Query owod fleet update.prepare readiness check across connected components (read-only).",
        r#"{"type":"object","properties":{"target_version":{"type":["string","null"]},"force":{"type":"boolean"}},"additionalProperties":false}"#,
    ),
];

const STATIC_CONTROL_WRITE_TOOLS: &[(&str, &str, &str)] = &[
    (
        "daemon_action",
        "Manage the local owod LaunchAgent (install|uninstall|restart|drain; executes under 'allow', stages card under 'prompt-user').",
        r#"{"type":"object","properties":{"action":{"type":"string","enum":["install","uninstall","restart","drain"]}},"required":["action"],"additionalProperties":false}"#,
    ),
    (
        "save_workspace",
        "Save current OwO Mux workspace layout as a named preset (executes under 'allow', stages card under 'prompt-user').",
        r#"{"type":"object","properties":{"slug":{"type":"string"},"label":{"type":"string"}},"required":["slug"],"additionalProperties":false}"#,
    ),
    (
        "launch_workspace",
        "Launch a saved OwO Mux workspace preset by slug (executes under 'allow', stages card under 'prompt-user').",
        SLUG_SCHEMA,
    ),
    (
        "delete_workspace",
        "Delete a saved OwO Mux workspace preset from ~/.config/owo/workspaces/<slug>.toml (executes under 'allow', stages card under 'prompt-user').",
        SLUG_SCHEMA,
    ),
    (
        "set_mux_app",
        "Add or update a declarative [mux.apps.<id>] external app preset in ~/.config/owo/mux.toml.",
        r#"{"type":"object","properties":{"id":{"type":"string"},"title":{"type":"string"},"command":{"type":"string"},"args":{"type":"array","items":{"type":"string"}},"bundle_id":{"type":"string"},"app_name":{"type":"string"},"folder":{"type":"string"},"dock":{"type":"boolean"}},"required":["id","title","command"],"additionalProperties":false}"#,
    ),
    (
        "remove_mux_app",
        "Remove a declarative [mux.apps.<id>] preset from ~/.config/owo/mux.toml.",
        r#"{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}"#,
    ),
    (
        "close_windows",
        "Close a specific OwO UI surface or all open UI windows via owod ui.close.",
        r#"{"type":"object","properties":{"surface":{"type":["string","null"]},"all":{"type":"boolean"}},"additionalProperties":false}"#,
    ),
    (
        "stop_service",
        "Stop a running OwO service gracefully via owod component.stop.",
        r#"{"type":"object","properties":{"service_id":{"type":"string"},"timeout_ms":{"type":"integer","minimum":500,"maximum":60000},"force":{"type":"boolean"}},"required":["service_id"],"additionalProperties":false}"#,
    ),
    (
        "restart_service",
        "Restart an OwO service via owod component.restart.",
        r#"{"type":"object","properties":{"service_id":{"type":"string"},"timeout_ms":{"type":"integer","minimum":500,"maximum":60000},"force":{"type":"boolean"}},"required":["service_id"],"additionalProperties":false}"#,
    ),
];

pub(super) fn builtin_control_tools(tier: PolicyTier) -> Vec<ResolvedTool> {
    let specs = known_component_specs();
    let mut surfaces: Vec<String> = CORE_SURFACES
        .iter()
        .chain(BUNDLED_PRODUCT_SURFACES.iter())
        .map(|s| (*s).to_string())
        .collect();
    for spec in &specs {
        let svc = spec.id.strip_prefix("owo-").unwrap_or(spec.id.as_str());
        if is_valid_surface_name(svc) && svc != "mcp" && !surfaces.iter().any(|s| s == svc) {
            surfaces.push(svc.to_string());
        }
    }
    let comp_enum: Vec<String> = specs.iter().map(|s| s.id.clone()).collect();
    let mut uninstall_enum = comp_enum.clone();
    uninstall_enum.push("all".to_string());
    let mut policy_svc_set: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from(["config".to_string()]);
    for spec in &specs {
        let svc = spec.id.strip_prefix("owo-").unwrap_or(spec.id.as_str());
        if crate::discovery::is_valid_service_name(svc) && svc != "mcp" {
            policy_svc_set.insert(svc.to_string());
        }
    }
    let policy_svc_enum: Vec<String> = policy_svc_set.into_iter().collect();

    let mut tools: Vec<ResolvedTool> = STATIC_CONTROL_READ_TOOLS
        .iter()
        .map(|&(action, desc, schema)| ctrl_tool(action, tier, desc, parse_schema(schema)))
        .collect();

    tools.push(ctrl_tool(
        "open_ui",
        tier,
        "Open a strict enum owo ui local WebView surface (overview|config|approve|install|setup|console|mux|speak|hardware|macros|maker|harness|print) with optional subpath deep-link inside OwO Mux or return the standalone CLI command.",
        schema_with_enum(
            r#"{"type":"object","properties":{"surface":{"type":"string"},"path":{"type":["string","null"]},"dry_run":{"type":"boolean"}},"additionalProperties":false}"#,
            "surface",
            &surfaces,
        ),
    ));
    tools.push(ctrl_tool(
        "open_suite",
        tier,
        "Launch a built-in (game|hardware|print) or user-defined [suites.<slug>] multi-tool workspace suite in OwO Mux via owod mux.open_suite (or return standalone CLI fallback metadata).",
        parse_schema(
            r#"{"type":"object","properties":{"suite":{"type":"string"},"workspace":{"type":["string","null"]},"dry_run":{"type":"boolean"}},"required":["suite"],"additionalProperties":false}"#,
        ),
    ));
    tools.push(ctrl_tool(
        "check_updates",
        tier,
        "Check available updates for OwO components (read-only; offline dry-run unless online=true).",
        schema_with_enum(
            r#"{"type":"object","properties":{"component":{"type":"string"},"online":{"type":"boolean"},"channel":{"type":"string","enum":["release","homebrew","dev"]},"all":{"type":"boolean"},"force":{"type":"boolean"},"sha256sums":{"type":"string"}},"additionalProperties":false}"#,
            "component",
            &comp_enum,
        ),
    ));

    if matches!(tier, PolicyTier::PromptUser | PolicyTier::Allow) {
        tools.extend(
            STATIC_CONTROL_WRITE_TOOLS
                .iter()
                .map(|&(action, desc, schema)| ctrl_tool(action, tier, desc, parse_schema(schema))),
        );
        let theme_enum: Vec<String> = CANONICAL_THEME_PRESETS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let mode_enum: Vec<String> = ALLOWED_POLICY_MODES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        tools.push(ctrl_tool(
            "set_theme",
            tier,
            "Set canonical shared theme preset in owo.toml and fan out via owod theme.set (executes under 'allow', stages card under 'prompt-user').",
            schema_with_enum(
                r#"{"type":"object","properties":{"preset":{"type":"string"}},"required":["preset"],"additionalProperties":false}"#,
                "preset",
                &theme_enum,
            ),
        ));
        tools.push(ctrl_tool(
            "install_component",
            tier,
            "Install or stage a Concept C Micro-Approval Card to install an OwO component (Zone B2/B3 verified).",
            schema_with_enum(
                r#"{"type":"object","properties":{"component":{"type":"string"},"from_file":{"type":"string"},"url":{"type":"string"},"sha256":{"type":"string"},"sha256sums":{"type":"string"},"verify_codesign":{"type":"boolean"},"slsa_bundle":{"type":"string"}},"required":["component"],"additionalProperties":false}"#,
                "component",
                &comp_enum,
            ),
        ));
        tools.push(ctrl_tool(
            "apply_update",
            tier,
            "Apply or stage a Concept C Micro-Approval Card for a verified Zone B2/B3 OwO component update.",
            schema_with_enum(
                r#"{"type":"object","properties":{"component":{"type":"string"},"version":{"type":"string"},"from_file":{"type":"string"},"url":{"type":"string"},"sha256":{"type":"string"},"sha256sums":{"type":"string"},"channel":{"type":"string","enum":["release","homebrew","dev"]},"all":{"type":"boolean"},"force":{"type":"boolean"}},"additionalProperties":false}"#,
                "component",
                &comp_enum,
            ),
        ));
        tools.push(ctrl_tool(
            "uninstall_component",
            tier,
            "Uninstall or stage a Concept C Micro-Approval Card for Tier-1 or Tier-2 (--purge-data) removal of an OwO component.",
            schema_with_enum(
                r#"{"type":"object","properties":{"component":{"type":"string"},"purge_data":{"type":"boolean"}},"required":["component"],"additionalProperties":false}"#,
                "component",
                &uninstall_enum,
            ),
        ));
        let mut policy_schema = schema_with_enum(
            r#"{"type":"object","properties":{"service":{"type":"string"},"mode":{"type":"string"}},"required":["service","mode"],"additionalProperties":false}"#,
            "service",
            &policy_svc_enum,
        );
        if let Some(prop) = policy_schema
            .get_mut("properties")
            .and_then(|p| p.get_mut("mode"))
            .and_then(Value::as_object_mut)
        {
            prop.insert(
                "enum".into(),
                Value::Array(mode_enum.into_iter().map(Value::String).collect()),
            );
        }
        tools.push(ctrl_tool(
            "update_mcp_policy",
            tier,
            "Update or stage a Concept C Micro-Approval Card for a service tier in ~/.config/owo/mcp-policy.toml.",
            policy_schema,
        ));
    }

    tools
}

const STATIC_CONFIG_READ_TOOLS: &[(&str, &str, &str)] = &[
    (
        "get",
        "Read a non-secret OwO configuration value by dotted key, with optional file and profile (read-only).",
        r#"{"type":"object","properties":{"key":{"type":"string"},"file":{"type":"string"},"profile":{"type":"string"}},"required":["key"],"additionalProperties":false}"#,
    ),
    (
        "list_profiles",
        "List active and named configuration profiles in owo.toml (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "show_profile",
        "Show effective configuration resolved for the active or named profile (read-only).",
        r#"{"type":"object","properties":{"name":{"type":"string"}},"additionalProperties":false}"#,
    ),
    (
        "validate",
        "Validate Zone 1 ~/.config/owo/*.toml files (or a single file) against schemas/v1/*.schema.json plus effective load_strict check (read-only).",
        r#"{"type":"object","properties":{"file":{"type":"string"}},"additionalProperties":false}"#,
    ),
    (
        "status",
        "Inspect loaded config files, active profile, and MCP policy validity (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "export_env",
        "Export non-secret OWO_* environment variables in 'env' or 'sh' format for the active or named profile (read-only).",
        r#"{"type":"object","properties":{"format":{"type":"string","enum":["env","sh"]},"profile":{"type":"string"}},"additionalProperties":false}"#,
    ),
];

const STATIC_CONFIG_WRITE_TOOLS: &[(&str, &str, &str)] = &[
    (
        "set",
        "Set a non-secret configuration key in ~/.config/owo/<file>.toml (executes under 'allow', stages ApprovalKind::ConfigSet under 'prompt-user').",
        r#"{"type":"object","properties":{"file":{"type":"string"},"key":{"type":"string"},"value":{"type":["string","number","boolean"]}},"required":["key","value"],"additionalProperties":false}"#,
    ),
    (
        "use_profile",
        "Switch active_profile in ~/.config/owo/owo.toml (executes under 'allow', stages ApprovalKind::ConfigSet under 'prompt-user').",
        r#"{"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":false}"#,
    ),
];

pub(super) fn builtin_config_tools(tier: PolicyTier) -> Vec<ResolvedTool> {
    let mut tools: Vec<ResolvedTool> = STATIC_CONFIG_READ_TOOLS
        .iter()
        .map(|&(action, desc, schema)| cfg_tool(action, tier, desc, parse_schema(schema)))
        .collect();

    if matches!(tier, PolicyTier::PromptUser | PolicyTier::Allow) {
        tools.extend(
            STATIC_CONFIG_WRITE_TOOLS
                .iter()
                .map(|&(action, desc, schema)| cfg_tool(action, tier, desc, parse_schema(schema))),
        );
    }

    tools
}

const STATIC_HARNESS_TOOLS: &[(&str, &str, &str)] = &[
    (
        "info",
        "Inspect resolved $OWO_HOME Trust Zone A directory coordinates (read-only).",
        EMPTY_SCHEMA,
    ),
    (
        "list_skills",
        "List available read-only skill entries under $OWO_HOME (zero execution).",
        EMPTY_SCHEMA,
    ),
    (
        "read_doc",
        "Read a relative documentation file inside $OWO_HOME (strict path containment, read-only).",
        r#"{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}"#,
    ),
];

pub(super) fn builtin_harness_tools() -> Vec<ResolvedTool> {
    STATIC_HARNESS_TOOLS
        .iter()
        .map(|&(action, desc, schema)| harness_tool(action, desc, parse_schema(schema)))
        .collect()
}
