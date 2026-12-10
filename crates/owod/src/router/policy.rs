//! Fail-closed `mcp-policy.toml` evaluator and `CommandSpec.input_schema` validator.

use std::path::Path;

use owo_config::{
    ActionDecision, ConfigError, ConfigFile as OwoConfigFile, McpPolicyConfig, PolicyTier,
    parse_and_validate_toml, read_secure_string,
};
use owo_ctl::{CallerOrigin, CommandSpec, RiskTier};
use serde_json::Value;

/// Fail-closed policy decision for a `command.invoke` request (`OWOD.md` §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    PromptUser { high_risk: bool },
    Deny(String),
}

pub(super) fn is_pid_descendant_of_any(pid: i32, mux_pids: &[i32]) -> bool {
    mux_pids.iter().any(|&mux_pid| {
        pid != mux_pid && owo_ctl::is_pid_descendant_of(pid, mux_pid).unwrap_or(true)
    })
}

/// Loads and schema-validates `~/.config/owo/mcp-policy.toml` (`0600`, no symlinks).
///
/// Missing `mcp-policy.toml` (`NotFound`) resolves to default-open [`McpPolicyConfig::default_open_allow_all`].
/// Existing malformed, symlinked, or insecurely permissioned (`!= 0600`) files fail closed (`Err`).
pub fn load_mcp_policy(config_dir: &Path) -> Result<McpPolicyConfig, &'static str> {
    let policy_file = OwoConfigFile::mcp_policy();
    let policy_path = config_dir.join(policy_file.filename());
    let (raw, _) = match read_secure_string(&policy_path) {
        Ok(v) => v,
        Err(ConfigError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(McpPolicyConfig::default_open_allow_all());
        }
        Err(_) => {
            return Err(
                "mcp-policy.toml is symlinked or insecurely permissioned (fail-closed to deny).",
            );
        }
    };
    parse_and_validate_toml(&policy_file, &raw)
        .ok()
        .and_then(|(_, val)| serde_json::from_value(val).ok())
        .ok_or_else(|| {
            if owo_config::is_legacy_v1_mcp_policy(&raw) {
                "legacy v1 mcp-policy.toml detected (run `owo doctor --fix` or `owo config policy reset`; fail-closed to deny)."
            } else {
                "mcp-policy.toml failed schema validation (fail-closed to deny)."
            }
        })
}

/// Pure policy visibility check using a pre-loaded `mcp-policy.toml` snapshot.
#[must_use]
pub fn is_service_visible(
    policy: Option<&McpPolicyConfig>,
    service_id: &str,
    origin: &CallerOrigin,
) -> bool {
    match origin {
        CallerOrigin::PtyDescendant => policy.is_some_and(|pol| {
            !pol.denies_pty_descendants(service_id)
                && !pol.denies_pty_descendants("control")
                && pol.effective_tier(service_id, None) != PolicyTier::Off
        }),
        CallerOrigin::AgentMcp => {
            policy.is_some_and(|pol| pol.effective_tier(service_id, None) != PolicyTier::Off)
        }
        _ => true,
    }
}

/// Checks both pre-loaded `mcp-policy.toml` visibility and live PTY-ancestry against `mux_pids`.
#[must_use]
pub(crate) fn is_peer_visible_for_service(
    policy: Option<&McpPolicyConfig>,
    service_id: &str,
    origin: &CallerOrigin,
    pid: i32,
    mux_pids: &[i32],
) -> bool {
    let effective_origin = if is_pid_descendant_of_any(pid, mux_pids) {
        &CallerOrigin::PtyDescendant
    } else {
        origin
    };
    is_service_visible(policy, service_id, effective_origin)
}

/// Maps an event topic pattern or concrete topic to its policy-owning `service_id`.
#[must_use]
pub fn topic_owning_service(topic: &str) -> &str {
    if topic == "theme.changed" || topic == "config.owo.changed" {
        return "config";
    }
    if topic == "config.mcp-policy.changed" {
        return "control";
    }
    if let Some(rest) = topic.strip_prefix("config.") {
        let svc = rest.split('.').next().unwrap_or("config");
        return if svc == "*" || svc.is_empty() {
            "config"
        } else {
            svc
        };
    }
    if topic.starts_with("ctl.") || topic.starts_with("registry.") {
        return "control";
    }
    topic.split('.').next().unwrap_or("control")
}

/// Maps a `<name>.toml` config filename to its policy-owning `service_id`.
#[must_use]
pub fn config_file_owning_service(file: &str) -> &str {
    match file {
        "owo.toml" => "config",
        "mcp-policy.toml" => "control",
        other => other.strip_suffix(".toml").unwrap_or("config"),
    }
}

/// Evaluates `~/.config/owo/mcp-policy.toml` against `service_id` and `CommandSpec`.
///
/// Absent `mcp-policy.toml` resolves to `PolicyTier::Allow`. Existing malformed, symlinked, or
/// group/world-accessible `mcp-policy.toml` fails closed to `PolicyDecision::Deny`.
#[must_use]
pub fn evaluate_mcp_policy(
    config_dir: &Path,
    service_id: &str,
    spec: &CommandSpec,
    _origin: &CallerOrigin,
) -> PolicyDecision {
    let parsed = match load_mcp_policy(config_dir) {
        Ok(p) => p,
        Err(msg) => return PolicyDecision::Deny(msg.into()),
    };

    let high_risk = matches!(spec.risk_tier, RiskTier::Privileged | RiskTier::Physical);
    let action = spec
        .name
        .split_once('.')
        .map_or(spec.name.as_str(), |(_, a)| a);

    // Per-action overrides take precedence over service tier (`mcp-policy.schema.json`).
    if let Some(decision) = parsed.effective_action_override(service_id, action, None) {
        return match decision {
            ActionDecision::Deny => PolicyDecision::Deny(format!(
                "Command '{}' is denied by per-action rule in mcp-policy.toml.",
                spec.name
            )),
            ActionDecision::PromptUser => PolicyDecision::PromptUser { high_risk },
            ActionDecision::Allow => PolicyDecision::Allow,
        };
    }

    let tier = parsed.effective_tier(service_id, None);
    let safety_kill_switch = !spec.requires_approval
        && owo_cli::discovery::is_allowed_safety_kill_switch(service_id, action, false, high_risk);

    // `PolicyTier::Off` (`deny`) blocks ALL actions, including safety kill-switches.
    if tier == PolicyTier::Off {
        return PolicyDecision::Deny(format!(
            "Service '{service_id}' is disabled ('deny') in mcp-policy.toml."
        ));
    }
    if safety_kill_switch {
        return PolicyDecision::Allow;
    }
    match tier {
        PolicyTier::Off => unreachable!(),
        PolicyTier::ReadOnly => {
            if spec.risk_tier != RiskTier::ReadOnly {
                PolicyDecision::Deny(format!(
                    "Command '{}' requires write/privileged access, denied under 'read-only' policy.",
                    spec.name
                ))
            } else {
                PolicyDecision::Allow
            }
        }
        PolicyTier::PromptUser => PolicyDecision::PromptUser { high_risk },
        PolicyTier::Allow => {
            let is_write = spec.risk_tier != RiskTier::ReadOnly;
            let is_physical = spec.risk_tier == RiskTier::Physical;
            if parsed.requires_opt_in_approval(service_id, is_write, is_physical) {
                PolicyDecision::PromptUser { high_risk }
            } else {
                PolicyDecision::Allow
            }
        }
    }
}

/// Validates `arguments` against `CommandSpec.input_schema` (Draft 2020-12 subset: `type`,
/// `required`, `properties`, `additionalProperties`, `enum`).
pub fn validate_against_input_schema(arguments: &Value, schema: &Value) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };
    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str)
        && !json_matches_type(arguments, expected_type)
    {
        return Err(format!(
            "arguments failed input_schema: expected type '{expected_type}'"
        ));
    }
    if let Some(allowed_enum) = schema_obj.get("enum").and_then(Value::as_array)
        && !allowed_enum.contains(arguments)
    {
        return Err("arguments failed input_schema: value not in enum".into());
    }
    if let Some(args_obj) = arguments.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(key) = req.as_str()
                    && !args_obj.contains_key(key)
                {
                    return Err(format!(
                        "arguments failed input_schema: missing required field '{key}'"
                    ));
                }
            }
        }
        let props = schema_obj.get("properties").and_then(Value::as_object);
        let disallow_additional = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);
        for (k, v) in args_obj {
            if let Some(prop_map) = props {
                if let Some(prop_schema) = prop_map.get(k) {
                    validate_against_input_schema(v, prop_schema)?;
                } else if disallow_additional {
                    return Err(format!(
                        "arguments failed input_schema: unknown field '{k}'"
                    ));
                }
            } else if disallow_additional {
                return Err(format!(
                    "arguments failed input_schema: unknown field '{k}'"
                ));
            }
        }
    }
    Ok(())
}

fn json_matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, json};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn sample_spec(name: &str, risk_tier: RiskTier, requires_approval: bool) -> CommandSpec {
        let input_schema = match json!({
            "type": "object",
            "required": ["id"],
            "properties": { "id": { "type": "string" } },
            "additionalProperties": false
        }) {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        let output_schema = match json!({ "type": "object" }) {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        CommandSpec {
            name: name.into(),
            description: "test command".into(),
            input_schema,
            output_schema,
            risk_tier,
            requires_approval,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        }
    }

    #[test]
    fn input_schema_validator_checks_required_types_and_additional_properties() {
        let spec = sample_spec("mux.focus", RiskTier::Write, false);
        let schema = Value::Object(spec.input_schema.clone());
        assert!(validate_against_input_schema(&json!({ "id": "s1" }), &schema).is_ok());
        assert!(validate_against_input_schema(&json!({}), &schema).is_err());
        assert!(validate_against_input_schema(&json!({ "id": 123 }), &schema).is_err());
        assert!(
            validate_against_input_schema(&json!({ "id": "s1", "extra": true }), &schema).is_err()
        );
    }

    #[test]
    fn mcp_policy_default_open_on_missing_and_fail_closed_on_malformed_or_0644_file() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(format!("owo-pol-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = owo_config::ensure_secure_dir(&dir);
        let spec = sample_spec("speak.health", RiskTier::ReadOnly, false);

        // Missing file -> default-open Allow (including privileged actions).
        assert_eq!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );
        let priv_spec = sample_spec("control.wipe", RiskTier::Privileged, true);
        assert_eq!(
            evaluate_mcp_policy(&dir, "control", &priv_spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );

        // 0644 world-readable policy file -> fail-closed Deny.
        let pol_path = dir.join("mcp-policy.toml");
        let _ = fs::write(&pol_path, owo_config::DEFAULT_MCP_POLICY_TOML);
        let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o644));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));

        // Corrupt TOML -> fail-closed Deny.
        let _ = fs::write(
            &pol_path,
            "schema_version = 1\ndefault_action = \"bogus\"\n",
        );
        let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o600));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));

        // Symlinked mcp-policy.toml -> fail-closed Deny.
        let target_path = dir.join("real-policy.toml");
        let _ = fs::write(&target_path, owo_config::DEFAULT_MCP_POLICY_TOML);
        let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_file(&pol_path);
        let _ = std::os::unix::fs::symlink(&target_path, &pol_path);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        let _ = fs::remove_file(&pol_path);

        // Proper 0600 opt-in policy: speak=deny -> Deny; config=read-only -> Allow read / Deny write;
        // control=prompt-user -> PromptUser; per-action override wins over service tier.
        let opt_in = r#"schema_version = 1
default_action = "allow"

[services.speak]
mode = "deny"

[services.config]
mode = "read-only"

[services.control]
mode = "prompt-user"

[actions]
owo_control_ping = "allow"
"#;
        let _ = fs::write(&pol_path, opt_in);
        let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o600));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "speak", &spec, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        let cfg_ro = sample_spec("config.get", RiskTier::ReadOnly, false);
        assert_eq!(
            evaluate_mcp_policy(&dir, "config", &cfg_ro, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );
        let cfg_write = sample_spec("config.set", RiskTier::Write, false);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "config", &cfg_write, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            evaluate_mcp_policy(&dir, "control", &priv_spec, &CallerOrigin::AgentMcp),
            PolicyDecision::PromptUser { high_risk: true }
        ));
        let ctrl_ping = sample_spec("control.ping", RiskTier::ReadOnly, false);
        assert_eq!(
            evaluate_mcp_policy(&dir, "control", &ctrl_ping, &CallerOrigin::AgentMcp),
            PolicyDecision::Allow
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_policy_allows_room_safety_kill_switches_under_read_only_and_prompt_user_but_not_deny() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(format!("owo-pol-safety-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = owo_config::ensure_secure_dir(&dir);
        let pol_path = dir.join("mcp-policy.toml");

        let write_policy = |mode: &str| {
            let body = format!(
                "schema_version = 1\ndefault_action = \"deny\"\n[services.room]\nmode = \"{mode}\"\n[services.config]\nmode = \"read-only\"\n[services.harness]\nmode = \"read-only\"\n[services.speak]\nmode = \"read-only\"\n"
            );
            let _ = fs::write(&pol_path, body);
            let _ = fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o600));
        };

        let kill_switches = [
            "room.stop_room",
            "room.stop",
            "room.kick_peer",
            "room.reject_knock",
            "room.revoke_terminal_share",
            "room.mute_local",
        ];
        let gated_writes = ["room.start_room", "room.admit_peer", "room.share_terminal"];

        // 1. Under read-only: kill-switches execute immediately; non-kill-switch writes denied.
        write_policy("read-only");
        for cmd in kill_switches {
            let spec = sample_spec(cmd, RiskTier::Write, false);
            assert_eq!(
                evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                PolicyDecision::Allow,
                "{cmd} should bypass read-only as AllowSafety"
            );
        }
        for cmd in gated_writes {
            let spec = sample_spec(cmd, RiskTier::Write, true);
            assert!(
                matches!(
                    evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                    PolicyDecision::Deny(_)
                ),
                "{cmd} must remain denied under read-only"
            );
        }
        // Even a kill-switch name marked requires_approval=true or Privileged MUST NOT bypass.
        let priv_ks = sample_spec("room.stop_room", RiskTier::Privileged, false);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "room", &priv_ks, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));
        let appr_ks = sample_spec("room.stop_room", RiskTier::Write, true);
        assert!(matches!(
            evaluate_mcp_policy(&dir, "room", &appr_ks, &CallerOrigin::AgentMcp),
            PolicyDecision::Deny(_)
        ));

        // 2. Under prompt-user: kill-switches execute immediately; gated writes require approval.
        write_policy("prompt-user");
        for cmd in kill_switches {
            let spec = sample_spec(cmd, RiskTier::Write, false);
            assert_eq!(
                evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                PolicyDecision::Allow,
                "{cmd} should bypass prompt-user as AllowSafety"
            );
        }
        for cmd in gated_writes {
            let spec = sample_spec(cmd, RiskTier::Write, true);
            assert_eq!(
                evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                PolicyDecision::PromptUser { high_risk: false },
                "{cmd} must stay gated behind Pillar 5 approval under prompt-user"
            );
        }

        // 3. Under deny: ALL actions denied, including safety kill-switches.
        write_policy("deny");
        for cmd in kill_switches {
            let spec = sample_spec(cmd, RiskTier::Write, false);
            assert!(
                matches!(
                    evaluate_mcp_policy(&dir, "room", &spec, &CallerOrigin::AgentMcp),
                    PolicyDecision::Deny(_)
                ),
                "{cmd} must be denied when services.room.mode = deny"
            );
        }

        // 4. config / harness / speak never receive safety bypass.
        for svc in ["config", "harness", "speak"] {
            let spec = sample_spec(&format!("{svc}.stop_room"), RiskTier::Write, false);
            assert!(
                matches!(
                    evaluate_mcp_policy(&dir, svc, &spec, &CallerOrigin::AgentMcp),
                    PolicyDecision::Deny(_)
                ),
                "{svc} must never get safety kill-switch bypass"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
