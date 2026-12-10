use std::path::Path;

use owo_config::{
    ConfigFile, ConfigStore, ExportFormat, build_env_map, discover_config_files_in_dir,
    format_env_exports, get_effective_key, get_file_key, has_schema_for, reset_mcp_policy,
    set_config_key,
};
use serde_json::json;

use crate::discovery::ensure_manifest_schemas_registered;
use crate::ui_assets::normalize_theme_preset;

/// Executes `owo config <subcommand>` and returns stdout text.
pub fn run_config_command(config_dir: &Path, args: &[String]) -> Result<String, String> {
    ensure_manifest_schemas_registered(config_dir);
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(config_usage().to_string());
    };
    let rest = &args[1..];

    match sub {
        "get" => cmd_get(config_dir, rest),
        "set" => cmd_set(config_dir, rest),
        "profile" => cmd_profile(config_dir, rest),
        "policy" => cmd_policy(config_dir, rest),
        "validate" => cmd_validate(config_dir, rest),
        "export-env" => cmd_export_env(config_dir, rest),
        "-h" | "--help" | "help" => Ok(config_usage().to_string()),
        other => Err(format!(
            "unknown config subcommand '{other}'\n\n{}",
            config_usage()
        )),
    }
}

fn config_usage() -> &'static str {
    "Usage:\n  owo config get <key> [--file <name>] [--profile <name>] [--json]\n  owo config set <key> <value> [--file <name>]\n  owo config profile [list | show [name] | use <name>] [--json]\n  owo config policy reset [--json]\n  owo config validate [--file <name>] [--json]\n  owo config export-env [--format sh|env] [--profile <name>]\n"
}

fn cmd_policy(config_dir: &Path, args: &[String]) -> Result<String, String> {
    let mut as_json = false;
    let mut sub: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            "-h" | "--help" | "help" => {
                return Ok("Usage:\n  owo config policy reset [--json]\n".to_string());
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            pos => {
                if sub.is_none() {
                    sub = Some(pos);
                } else {
                    return Err(format!("unexpected argument '{pos}'"));
                }
            }
        }
    }

    match sub {
        Some("reset") => {
            let report = reset_mcp_policy(config_dir).map_err(|e| e.to_string())?;
            if as_json {
                serde_json::to_string_pretty(&report)
                    .map(|s| format!("{s}\n"))
                    .map_err(|e| e.to_string())
            } else if let Some(backup) = report.backup_path {
                Ok(format!(
                    "{} (backup: {})\n",
                    report.reason,
                    backup.display()
                ))
            } else {
                Ok(format!("{}\n", report.reason))
            }
        }
        Some(other) => Err(format!(
            "unknown policy subcommand '{other}' (expected 'reset')"
        )),
        None => Err("usage: owo config policy reset [--json]".into()),
    }
}

pub(crate) fn split_optional_file_prefix(raw_key: &str) -> (Option<ConfigFile>, &str) {
    if let Some((prefix, rest)) = raw_key.split_once('.')
        && let Some(file) = ConfigFile::from_name(prefix)
        && has_schema_for(&file)
    {
        return (Some(file), rest);
    }
    (None, raw_key)
}

fn cmd_get(config_dir: &Path, args: &[String]) -> Result<String, String> {
    let mut key: Option<String> = None;
    let mut file_opt: Option<ConfigFile> = None;
    let mut profile: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => {
                i += 1;
                let name = args.get(i).ok_or("--file requires a value")?;
                file_opt = Some(
                    ConfigFile::from_name(name)
                        .ok_or_else(|| format!("unknown config file '{name}'"))?,
                );
            }
            "--profile" => {
                i += 1;
                profile = Some(args.get(i).ok_or("--profile requires a value")?.clone());
            }
            "--json" => as_json = true,
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            pos => {
                if key.is_none() {
                    key = Some(pos.to_string());
                } else {
                    return Err(format!("unexpected argument '{pos}'"));
                }
            }
        }
        i += 1;
    }

    let raw_key = key.ok_or("owo config get requires a dotted <key>")?;
    let (prefix_file, stripped_key) = split_optional_file_prefix(&raw_key);

    let val = if let Some(file) = file_opt {
        get_file_key(config_dir, &file, &raw_key).map_err(|e| e.to_string())?
    } else if let Some(file) = prefix_file.as_ref()
        && !file.is_owo()
    {
        get_file_key(config_dir, file, stripped_key).map_err(|e| e.to_string())?
    } else {
        let store = ConfigStore::new(config_dir);
        let (eff, _) = store
            .load_strict(profile.as_deref())
            .map_err(|e| e.to_string())?;
        let lookup_key = if prefix_file.as_ref().is_some_and(ConfigFile::is_owo) {
            stripped_key
        } else {
            raw_key.as_str()
        };
        get_effective_key(&eff, lookup_key)
            .or_else(|_| get_file_key(config_dir, &ConfigFile::owo(), lookup_key))
            .map_err(|e| e.to_string())?
    };

    if as_json {
        serde_json::to_string_pretty(&val)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else if let Some(s) = val.as_str() {
        Ok(format!("{s}\n"))
    } else {
        Ok(format!("{val}\n"))
    }
}

fn cmd_set(config_dir: &Path, args: &[String]) -> Result<String, String> {
    let mut file_opt: Option<ConfigFile> = None;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => {
                i += 1;
                let name = args.get(i).ok_or("--file requires a value")?;
                file_opt = Some(
                    ConfigFile::from_name(name)
                        .ok_or_else(|| format!("unknown config file '{name}'"))?,
                );
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            pos => positionals.push(pos.to_string()),
        }
        i += 1;
    }

    if positionals.len() != 2 {
        return Err("usage: owo config set <key> <value> [--file <name>]".into());
    }

    let raw_key = &positionals[0];
    let raw_val = &positionals[1];
    let (file, key_path) = if let Some(f) = file_opt {
        (f, raw_key.as_str())
    } else {
        let (pref, stripped) = split_optional_file_prefix(raw_key);
        match pref {
            Some(f) => (f, stripped),
            None => (ConfigFile::owo(), raw_key.as_str()),
        }
    };

    let value_to_set = if file.is_owo() && key_path == "theme.preset" {
        normalize_theme_preset(raw_val).unwrap_or(raw_val.as_str())
    } else {
        raw_val.as_str()
    };

    set_config_key(config_dir, &file, key_path, value_to_set).map_err(|e| e.to_string())?;
    Ok(format!(
        "updated {}: {} = {}\n",
        file.filename(),
        key_path,
        value_to_set
    ))
}

fn cmd_profile(config_dir: &Path, args: &[String]) -> Result<String, String> {
    let as_json = args.iter().any(|a| a == "--json");
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();

    let sub = pos.first().copied().unwrap_or("list");
    let store = ConfigStore::new(config_dir);

    match sub {
        "list" => {
            let (eff, _) = store.load_strict(None).map_err(|e| e.to_string())?;
            let names: Vec<&String> = eff.owo.profiles.keys().collect();
            if as_json {
                let payload = json!({
                    "active_profile": eff.active_profile,
                    "profiles": names,
                });
                serde_json::to_string_pretty(&payload)
                    .map(|s| format!("{s}\n"))
                    .map_err(|e| e.to_string())
            } else {
                let mut out = format!("active: {}\n", eff.active_profile);
                if names.is_empty() {
                    out.push_str("  (no named profiles defined in owo.toml)\n");
                } else {
                    for name in names {
                        let marker = if name == &eff.active_profile {
                            "*"
                        } else {
                            " "
                        };
                        out.push_str(&format!("{marker} {name}\n"));
                    }
                }
                Ok(out)
            }
        }
        "show" => {
            let target = pos.get(1).copied();
            let (eff, _) = store.load_strict(target).map_err(|e| e.to_string())?;
            if as_json {
                serde_json::to_string_pretty(&eff)
                    .map(|s| format!("{s}\n"))
                    .map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "profile: {}\ntheme.preset: {}\ntheme.accent_hex: {}\ntheme.font_size_pt: {}\nmcp_profile: {}\n",
                    eff.active_profile,
                    eff.theme.preset,
                    eff.theme.accent_hex,
                    eff.theme.font_size_pt,
                    eff.resolved_mcp_profile.as_deref().unwrap_or("(default)"),
                ))
            }
        }
        "use" => {
            let name = pos
                .get(1)
                .copied()
                .ok_or("usage: owo config profile use <name>")?;
            set_config_key(config_dir, &ConfigFile::owo(), "active_profile", name)
                .map_err(|e| e.to_string())?;
            Ok(format!("active_profile set to '{name}'\n"))
        }
        other => Err(format!("unknown profile subcommand '{other}'")),
    }
}

fn cmd_validate(config_dir: &Path, args: &[String]) -> Result<String, String> {
    let mut file_opt: Option<ConfigFile> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => {
                i += 1;
                let name = args.get(i).ok_or("--file requires a value")?;
                file_opt = Some(
                    ConfigFile::from_name(name)
                        .ok_or_else(|| format!("unknown config file '{name}'"))?,
                );
            }
            "--json" => as_json = true,
            flag => return Err(format!("unknown argument '{flag}'")),
        }
        i += 1;
    }

    let store = ConfigStore::new(config_dir);
    let mut validated: Vec<String> = Vec::new();
    let mut errors: Vec<(String, String)> = Vec::new();

    if config_dir.exists()
        && let Err(e) = owo_config::verify_dir_permissions(config_dir)
    {
        errors.push((config_dir.display().to_string(), e.to_string()));
    }

    let files_to_check: Vec<ConfigFile> = match &file_opt {
        Some(f) => vec![f.clone()],
        None => discover_config_files_in_dir(config_dir),
    };

    if errors.is_empty() {
        for f in files_to_check {
            match store.load_file_json(&f) {
                Ok(Some(_)) => validated.push(f.filename()),
                Ok(None) => {}
                Err(e) => errors.push((f.filename(), e.to_string())),
            }
        }
        if file_opt.is_none()
            && errors.is_empty()
            && let Err(e) = store.load_strict(None)
        {
            errors.push(("effective".into(), e.to_string()));
        }
    }

    let ok = errors.is_empty();
    if as_json {
        let payload = json!({
            "ok": ok,
            "config_dir": config_dir,
            "validated": validated,
            "errors": errors.iter().map(|(f, m)| json!({"file": f, "error": m})).collect::<Vec<_>>(),
        });
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        if ok {
            Ok(format!("{text}\n"))
        } else {
            Err(text)
        }
    } else if ok {
        if validated.is_empty() {
            Ok(format!(
                "OK: no config files present in {} (defaults valid)\n",
                config_dir.display()
            ))
        } else {
            Ok(format!("OK: validated {}\n", validated.join(", ")))
        }
    } else {
        let mut msg = String::from("Validation failed:\n");
        for (f, e) in errors {
            msg.push_str(&format!("  - {f}: {e}\n"));
        }
        Err(msg)
    }
}

fn cmd_export_env(config_dir: &Path, args: &[String]) -> Result<String, String> {
    let mut format = ExportFormat::Env;
    let mut profile: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let val = args.get(i).ok_or("--format requires sh or env")?;
                format = match val.as_str() {
                    "sh" | "bash" | "zsh" => ExportFormat::Sh,
                    "env" | "dotenv" | "plain" => ExportFormat::Env,
                    other => {
                        return Err(format!(
                            "unsupported export-env format '{other}' (expected sh or env)"
                        ));
                    }
                };
            }
            "--profile" => {
                i += 1;
                profile = Some(args.get(i).ok_or("--profile requires a value")?.clone());
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let store = ConfigStore::new(config_dir);
    let (eff, _) = store
        .load_strict(profile.as_deref())
        .map_err(|e| e.to_string())?;
    let vars = build_env_map(&eff);
    format_env_exports(&vars, format).map_err(|e| e.to_string())
}
