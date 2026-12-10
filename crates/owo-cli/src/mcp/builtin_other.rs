use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use owo_config::{
    ConfigFile, ConfigStore, EffectiveConfig, ExportFormat, HELPER_ACTIONS_FILENAME,
    HELPER_HOTKEYS_FILENAME, PolicyTier, build_env_map, discover_config_files_in_dir,
    ensure_secure_dir, expand_config_path, format_env_exports, get_effective_key, get_file_key,
    read_helper_actions, read_helper_hotkeys, resolve_owo_home_env, validate_no_traversal,
    verify_dir_permissions,
};
use owo_ctl::{CommandInvokeParams, CommandInvokeResult, CtlError, ErrorCode};
use owo_ipc::{RpcClient, ToolCallResult, ToolContent};
use serde_json::{Map, Value, json};

use crate::config_cmd::split_optional_file_prefix;
use crate::ctl_client::{connect_owod_client, is_fallback_eligible, owod_call_typed};
use crate::ui_approvals::{ApprovalKind, ApprovalStore, summarize_service_args};
use crate::ui_assets::normalize_theme_preset;

use super::catalog::staged_approval_reply;
use super::ipc::{ok_json, opt_str, req_str};
use super::{EXTERNAL_CALL_TIMEOUT, MAX_HARNESS_DOC_BYTES, McpGateway};

impl McpGateway {
    pub(super) fn exec_builtin_config(
        &self,
        action: &str,
        tier: PolicyTier,
        effective: &EffectiveConfig,
        args: &Value,
    ) -> Result<ToolCallResult, String> {
        let approvals = ApprovalStore::new(self.opts.runtime_dir.join("approvals"))
            .with_config_dir(self.opts.config_dir.clone());
        match action {
            "get" => {
                let raw_key = req_str(args, "key")?;
                let file_opt = match opt_str(args, "file") {
                    Some(name) => Some(
                        ConfigFile::from_name(name)
                            .ok_or_else(|| format!("unknown config file '{name}'"))?,
                    ),
                    None => None,
                };
                let profile = opt_str(args, "profile");
                let (prefix_file, stripped_key) = split_optional_file_prefix(raw_key);
                let val = if let Some(file) = file_opt {
                    get_file_key(&self.opts.config_dir, &file, raw_key)
                        .map_err(|e| e.to_string())?
                } else if let Some(file) = prefix_file.as_ref()
                    && !file.is_owo()
                {
                    get_file_key(&self.opts.config_dir, file, stripped_key)
                        .map_err(|e| e.to_string())?
                } else {
                    let lookup_key = if prefix_file.as_ref().is_some_and(ConfigFile::is_owo) {
                        stripped_key
                    } else {
                        raw_key
                    };
                    if let Some(prof) = profile {
                        let (eff, _) = ConfigStore::new(&self.opts.config_dir)
                            .load_strict(Some(prof))
                            .map_err(|e| e.to_string())?;
                        get_effective_key(&eff, lookup_key)
                            .or_else(|_| {
                                get_file_key(&self.opts.config_dir, &ConfigFile::owo(), lookup_key)
                            })
                            .map_err(|e| e.to_string())?
                    } else {
                        get_effective_key(effective, lookup_key)
                            .or_else(|_| {
                                get_file_key(&self.opts.config_dir, &ConfigFile::owo(), lookup_key)
                            })
                            .map_err(|e| e.to_string())?
                    }
                };
                ok_json(&val)
            }
            "set" => {
                let raw_key = req_str(args, "key")?;
                let raw_val = match args.get("value") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Bool(b)) => b.to_string(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(_) => {
                        return Err("argument 'value' must be a string, number, or boolean".into());
                    }
                    None => return Err("missing required argument 'value'".into()),
                };
                let (file, key_path) = if let Some(name) = opt_str(args, "file") {
                    let f = ConfigFile::from_name(name)
                        .ok_or_else(|| format!("unknown config file '{name}'"))?;
                    (f, raw_key)
                } else {
                    let (pref, stripped) = split_optional_file_prefix(raw_key);
                    match pref {
                        Some(f) => (f, stripped),
                        None => (ConfigFile::owo(), raw_key),
                    }
                };
                if file.is_owo()
                    && (key_path == "theme.color_overrides"
                        || key_path.starts_with("theme.color_overrides.")
                        || matches!(key_path, "theme.accent_hex" | "theme.ambient_preset"))
                {
                    return Err(format!(
                        "MCP servers cannot override visual color slots or embedded chrome layout ('{key_path}' is human-only in OwO Control -> Config)"
                    ));
                }
                let value_to_set = if file.is_owo() && key_path == "theme.preset" {
                    normalize_theme_preset(&raw_val)
                        .unwrap_or(raw_val.as_str())
                        .to_string()
                } else {
                    raw_val
                };
                let res = self.exec_or_stage_mutation(
                    "config",
                    "set",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::ConfigSet {
                        file: file.filename().trim_end_matches(".toml").to_string(),
                        key: key_path.to_string(),
                        value: value_to_set,
                    },
                    false,
                )?;
                self.reload_lkg("config_mutation");
                Ok(res)
            }
            "list_profiles" => ok_json(&json!({
                "active_profile": effective.active_profile,
                "profiles": effective.owo.profiles.keys().collect::<Vec<_>>(),
            })),
            "show_profile" => {
                let target = opt_str(args, "name");
                let (eff, _) = ConfigStore::new(&self.opts.config_dir)
                    .load_strict(target)
                    .map_err(|e| e.to_string())?;
                ok_json(&eff)
            }
            "use_profile" => {
                let name = req_str(args, "name")?.trim();
                if name.is_empty() {
                    return Err("profile name must not be empty".into());
                }
                let res = self.exec_or_stage_mutation(
                    "config",
                    "use_profile",
                    tier,
                    effective,
                    &approvals,
                    ApprovalKind::ConfigSet {
                        file: "owo".into(),
                        key: "active_profile".into(),
                        value: name.to_string(),
                    },
                    false,
                )?;
                self.reload_lkg("config_mutation");
                Ok(res)
            }
            "validate" => {
                let file_opt = match opt_str(args, "file") {
                    Some(name) => Some(
                        ConfigFile::from_name(name)
                            .ok_or_else(|| format!("unknown config file '{name}'"))?,
                    ),
                    None => None,
                };
                let store = ConfigStore::new(&self.opts.config_dir);
                let mut valid_files = Vec::new();
                let mut errors = Vec::new();
                if self.opts.config_dir.exists()
                    && let Err(e) = verify_dir_permissions(&self.opts.config_dir)
                {
                    errors.push(json!({
                        "file": self.opts.config_dir.display().to_string(),
                        "error": e.to_string(),
                    }));
                }
                let files_to_check = match &file_opt {
                    Some(f) => vec![f.clone()],
                    None => discover_config_files_in_dir(&self.opts.config_dir),
                };
                if errors.is_empty() {
                    for f in files_to_check {
                        match store.load_file_json(&f) {
                            Ok(Some(_)) => valid_files.push(f.filename()),
                            Ok(None) => {}
                            Err(e) => {
                                errors.push(json!({"file": f.filename(), "error": e.to_string()}))
                            }
                        }
                    }
                    if file_opt.is_none() {
                        match read_helper_hotkeys(&self.opts.config_dir) {
                            Ok(Some(_)) => valid_files.push(HELPER_HOTKEYS_FILENAME.to_string()),
                            Ok(None) => {}
                            Err(e) => errors.push(
                                json!({"file": HELPER_HOTKEYS_FILENAME, "error": e.to_string()}),
                            ),
                        }
                        match read_helper_actions(&self.opts.config_dir) {
                            Ok(Some(_)) => valid_files.push(HELPER_ACTIONS_FILENAME.to_string()),
                            Ok(None) => {}
                            Err(e) => errors.push(
                                json!({"file": HELPER_ACTIONS_FILENAME, "error": e.to_string()}),
                            ),
                        }
                        if errors.is_empty()
                            && let Err(e) = store.load_strict(None)
                        {
                            errors.push(json!({"file": "effective", "error": e.to_string()}));
                        }
                    }
                }
                ok_json(&json!({
                    "ok": errors.is_empty(),
                    "validated": valid_files,
                    "errors": errors,
                }))
            }
            "status" => ok_json(&json!({
                "active_profile": effective.active_profile,
                "loaded_files": effective.loaded_files,
                "mcp_policy_valid": effective.mcp_policy_valid,
                "theme_preset": effective.theme.preset,
            })),
            "export_env" => {
                let fmt_str = opt_str(args, "format").unwrap_or("env");
                let format = match fmt_str {
                    "sh" | "bash" | "zsh" => ExportFormat::Sh,
                    "env" | "dotenv" | "plain" => ExportFormat::Env,
                    other => {
                        return Err(format!(
                            "unsupported export-env format '{other}' (expected sh or env)"
                        ));
                    }
                };
                let profile = opt_str(args, "profile");
                let (eff, _) = ConfigStore::new(&self.opts.config_dir)
                    .load_strict(profile)
                    .map_err(|e| e.to_string())?;
                let vars = build_env_map(&eff);
                let rendered = format_env_exports(&vars, format).map_err(|e| e.to_string())?;
                ok_json(&json!({
                    "format": fmt_str,
                    "profile": eff.active_profile,
                    "vars": vars,
                    "rendered": rendered,
                }))
            }
            other => Err(format!("unknown config action '{other}'")),
        }
    }

    pub(super) fn exec_builtin_harness(
        &self,
        action: &str,
        args: &Value,
    ) -> Result<ToolCallResult, String> {
        let owo_home = resolve_owo_home_env()
            .ok_or_else(|| "cannot resolve $OWO_HOME (HOME and OWO_HOME unset)".to_string())?;

        match action {
            "info" => {
                let payload = json!({
                    "owo_home": owo_home,
                    "exists": owo_home.is_dir(),
                    "has_harness": owo_home.join("harness").is_dir(),
                    "has_extensions": owo_home.join("extensions").is_dir(),
                    "has_audits": owo_home.join("audits").is_dir(),
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "list_skills" => {
                let mut skills = Vec::new();
                for rel in ["harness/skills", "extensions/skills"] {
                    let dir = owo_home.join(rel);
                    if let Ok(entries) = fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            if let Some(name) = entry.file_name().to_str() {
                                skills.push(format!("{rel}/{name}"));
                            }
                        }
                    }
                }
                skills.sort();
                let text = serde_json::to_string_pretty(&json!({ "skills": skills }))
                    .map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            "read_doc" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing required string argument 'path'".to_string())?;
                if rel.starts_with('/') || rel.starts_with('~') {
                    return Err("path must be relative to $OWO_HOME".into());
                }
                let rel_path = Path::new(rel);
                validate_no_traversal(rel_path).map_err(|e| e.to_string())?;

                let canonical_root = fs::canonicalize(&owo_home)
                    .map_err(|e| format!("$OWO_HOME unavailable: {e}"))?;
                let candidate = canonical_root.join(rel_path);
                let meta = fs::symlink_metadata(&candidate).map_err(|e| e.to_string())?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err("refusing symlink or non-regular file inside $OWO_HOME".into());
                }
                let canonical_file = fs::canonicalize(&candidate).map_err(|e| e.to_string())?;
                if !canonical_file.starts_with(&canonical_root) {
                    return Err("path escapes $OWO_HOME root".into());
                }
                if meta.len() > MAX_HARNESS_DOC_BYTES as u64 {
                    return Err(format!(
                        "document exceeds {MAX_HARNESS_DOC_BYTES}-byte read cap"
                    ));
                }
                let body = fs::read_to_string(&canonical_file).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(body)],
                    is_error: false,
                })
            }
            other => Err(format!("unknown read-only harness action '{other}'")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn exec_owod_command(
        &self,
        service: &str,
        command: &str,
        action: &str,
        arguments: Map<String, Value>,
        approval_token: Option<String>,
        max_window_bytes: Option<usize>,
        stage_approval: bool,
        legacy_fallback: Option<&(PathBuf, String)>,
        audit_decision: &mut &'static str,
    ) -> Result<ToolCallResult, String> {
        let invoke_res = connect_owod_client(
            &self.opts.runtime_dir,
            "owo-mcp",
            "origin:mcp",
            EXTERNAL_CALL_TIMEOUT,
        )
        .and_then(|mut client| {
            let params = CommandInvokeParams {
                command: command.to_owned(),
                arguments: arguments.clone(),
                timeout_ms: Some(EXTERNAL_CALL_TIMEOUT.as_millis() as u64),
                approval_token,
            };
            owod_call_typed::<_, CommandInvokeResult>(&mut client, "command.invoke", &params)
        });

        match invoke_res {
            Ok(res) => {
                let mut text =
                    serde_json::to_string_pretty(&res.output).map_err(|e| e.to_string())?;
                if let Some(cap) = max_window_bytes
                    && text.len() > cap
                {
                    let mut end = cap;
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.truncate(end);
                }
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            Err(CtlError::Remote(err)) if err.code == ErrorCode::ApprovalRequired => {
                *audit_decision = "prompt_user";
                let payload = json!({
                    "status": "approval_required",
                    "code": "APPROVAL_REQUIRED",
                    "approval_id": err.approval_id,
                    "ui_surface": "approve",
                    "ui_command": "owo ui approve",
                    "message": err.message,
                    "data": err.data,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                Ok(ToolCallResult {
                    content: vec![ToolContent::text(text)],
                    is_error: false,
                })
            }
            Err(err) if is_fallback_eligible(&err) => {
                if stage_approval {
                    *audit_decision = "prompt_user";
                    let args_val = Value::Object(arguments);
                    let approvals = ApprovalStore::new(self.opts.runtime_dir.join("approvals"))
                        .with_config_dir(self.opts.config_dir.clone());
                    return approvals
                        .stage(ApprovalKind::ServiceCall {
                            service: service.to_owned(),
                            tool: action.to_owned(),
                            args_summary: summarize_service_args(&args_val),
                            arguments: args_val,
                        })
                        .and_then(|card| staged_approval_reply(&card));
                }
                if let Some((sock, remote_action)) = legacy_fallback {
                    self.exec_external_unix(
                        sock,
                        remote_action,
                        &Value::Object(arguments),
                        max_window_bytes,
                    )
                } else {
                    Err(format!("UNAVAILABLE: {err}"))
                }
            }
            Err(CtlError::Remote(err)) => {
                // Fail closed: NEVER fall back to legacy sockets on security/policy/schema denials.
                *audit_decision = "denied";
                Err(format!("{}: {}", err.code.as_str(), err.message))
            }
            Err(err) => {
                // Fail closed on peer/permission/protocol errors.
                *audit_decision = "denied";
                Err(err.to_string())
            }
        }
    }

    pub(super) fn exec_external_unix(
        &self,
        socket_path: &Path,
        remote_action: &str,
        arguments: &Value,
        max_window_bytes: Option<usize>,
    ) -> Result<ToolCallResult, String> {
        let mut client =
            RpcClient::connect(socket_path, EXTERNAL_CALL_TIMEOUT).map_err(|e| e.to_string())?;
        let mut res = client
            .call_tool(remote_action, arguments.clone())
            .map_err(|e| e.to_string())?;

        if let Some(cap) = max_window_bytes {
            let mut remaining = cap;
            for item in &mut res.content {
                if item.text.len() > remaining {
                    let mut end = remaining;
                    while end > 0 && !item.text.is_char_boundary(end) {
                        end -= 1;
                    }
                    item.text.truncate(end);
                    remaining = 0;
                } else {
                    remaining -= item.text.len();
                }
            }
        }
        Ok(res)
    }

    pub(super) fn write_audit(
        &self,
        effective: &EffectiveConfig,
        tool: &str,
        service: &str,
        decision: &str,
        arg_bytes: usize,
    ) {
        if !effective.mcp_policy.audit.enabled {
            return;
        }
        let Ok(path) = expand_config_path(&effective.mcp_policy.audit.log_path) else {
            return;
        };
        if let Some(parent) = path.parent()
            && ensure_secure_dir(parent).is_err()
        {
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return;
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = json!({
            "ts": ts,
            "pid": std::process::id(),
            "service": service,
            "tool": tool,
            "decision": decision,
            "arg_bytes": arg_bytes,
            "redacted": effective.mcp_policy.audit.redact_arguments,
        });
        let Ok(mut line) = serde_json::to_vec(&entry) else {
            return;
        };
        line.push(b'\n');

        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            if let Err(err) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
                eprintln!(
                    "owo-mcp: audit chmod 0600 failed for {}: {err}",
                    path.display()
                );
            }
            if let Err(err) = f.write_all(&line) {
                eprintln!("owo-mcp: audit write failed for {}: {err}", path.display());
            }
        }
    }
}
