use serde_json::json;

/// Supported coding-agent harnesses for `owo mcp print` (ADR-0004: read-only snippets only).
pub const ALL_AGENTS: [&str; 6] = ["claude", "codex", "agy", "opencode", "goose", "cursor"];

/// Builds the exact argv vector for `owo mcp` given optional `--service` and `--profile` flags.
#[must_use]
pub fn build_mcp_args(services: &[String], profile: Option<&str>) -> Vec<String> {
    let mut args = vec!["mcp".to_string()];
    for svc in services {
        args.push("--service".to_string());
        args.push(svc.clone());
    }
    if let Some(prof) = profile {
        args.push("--profile".to_string());
        args.push(prof.to_string());
    }
    args
}

/// Renders copy-paste MCP configuration snippets without touching any user config files (`ADR-0004`).
pub fn render_mcp_print(
    agent: &str,
    services: &[String],
    profile: Option<&str>,
) -> Result<String, String> {
    let args = build_mcp_args(services, profile);
    if agent == "all" {
        let mut out = String::new();
        out.push_str("# OwO MCP Registration Snippets (ADR-0004: read-only; no agent configs were modified)\n\n");
        for name in ALL_AGENTS {
            out.push_str(&render_single_agent(name, &args)?);
            out.push('\n');
        }
        return Ok(out);
    }
    render_single_agent(agent, &args)
}

fn render_single_agent(agent: &str, args: &[String]) -> Result<String, String> {
    let cli_line = format!("owo {}", args.join(" "));
    let text = match agent {
        "claude" => {
            let json_cfg = json!({
                "mcpServers": {
                    "owo": {
                        "command": "owo",
                        "args": args
                    }
                }
            });
            let pretty = serde_json::to_string_pretty(&json_cfg).map_err(|e| e.to_string())?;
            format!(
                "## Claude Code (~/.claude.json or `claude mcp add`)\n# One-line CLI:\nclaude mcp add owo -- {cli_line}\n\n# Or add to ~/.claude.json:\n{pretty}\n"
            )
        }
        "codex" => {
            let toml_args = args
                .iter()
                .map(|a| format!("\"{a}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "## OpenAI Codex CLI (~/.codex/config.toml)\n[mcp_servers.owo]\ncommand = \"owo\"\nargs = [{toml_args}]\n"
            )
        }
        "agy" => {
            let json_cfg = json!({
                "mcpServers": {
                    "owo": {
                        "command": "owo",
                        "args": args
                    }
                }
            });
            let pretty = serde_json::to_string_pretty(&json_cfg).map_err(|e| e.to_string())?;
            format!("## Antigravity (mcp_config.json)\n{pretty}\n")
        }
        "opencode" => {
            let mut cmd_vec = vec!["owo".to_string()];
            cmd_vec.extend_from_slice(args);
            let json_cfg = json!({
                "mcp": {
                    "owo": {
                        "type": "local",
                        "command": cmd_vec,
                        "enabled": true
                    }
                }
            });
            let pretty = serde_json::to_string_pretty(&json_cfg).map_err(|e| e.to_string())?;
            format!("## OpenCode (opencode.json)\n{pretty}\n")
        }
        "goose" => {
            let yaml_args = args
                .iter()
                .map(|a| format!("      - \"{a}\""))
                .collect::<Vec<_>>()
                .join("\n");
            format!(
                "## Goose (~/.config/goose/config.yaml)\nextensions:\n  owo:\n    name: OwO\n    type: stdio\n    cmd: owo\n    args:\n{yaml_args}\n    enabled: true\n"
            )
        }
        "cursor" => {
            let json_cfg = json!({
                "mcpServers": {
                    "owo": {
                        "command": "owo",
                        "args": args
                    }
                }
            });
            let pretty = serde_json::to_string_pretty(&json_cfg).map_err(|e| e.to_string())?;
            format!("## Cursor (~/.cursor/mcp.json)\n{pretty}\n")
        }
        other => {
            return Err(format!(
                "unknown agent '{other}' (expected one of: {}, all)",
                ALL_AGENTS.join(", ")
            ));
        }
    };
    Ok(text)
}
