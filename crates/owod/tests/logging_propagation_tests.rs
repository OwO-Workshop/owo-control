use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use owo_cli::config_cmd::run_config_command;
use owo_cli::logs::run_logs_command;
use owo_ctl::{CallerOrigin, LogLevel, LoggerConfig, OwoLogger, REDACTED};
use owod::router::{HubRouter, RouteAction};
use owod::state::StateWatchFilter;
use serde_json::{Map, Value};

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let uniq = format!(
        "owod-log-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let dir = base.join(uniq);
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

#[test]
fn end_to_end_config_set_owod_reload_jsonl_redaction_and_owo_logs()
-> Result<(), Box<dyn std::error::Error>> {
    let root = temp_dir("e2e")?;
    let config_dir = root.join("config");
    let runtime_dir = root.join("runtime");
    let log_dir = root.join("logs");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&runtime_dir)?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;

    let logger = Arc::new(OwoLogger::new(LoggerConfig {
        service: "control".into(),
        level: LogLevel::Info,
        log_dir: Some(log_dir.clone()),
        max_file_bytes: 1024 * 1024,
        max_rotated_files: 3,
        env_override: None,
    })?);

    let mut router = HubRouter::new_with_manifests(
        config_dir.clone(),
        runtime_dir,
        "0.3.0".into(),
        false,
        Vec::new(),
        Vec::new(),
        false,
    )
    .with_logger(Arc::clone(&logger));

    // Boot state publishes ("control", "logging") at default info level.
    let initial = router
        .state_table
        .snapshot(Some("control"), Some("logging"), |_| true)
        .into_iter()
        .next()
        .ok_or("missing initial (control, logging) state entry")?;
    assert_eq!(initial.payload["level"], "info");
    assert_eq!(logger.effective_level(), LogLevel::Info);

    // Register a state.watch peer and a logging.changed event subscriber.
    let conn_id = 42u64;
    let pid = std::process::id() as i32;
    let _ = router.state_table.add_watch(
        conn_id,
        CallerOrigin::LocalCli,
        pid,
        StateWatchFilter {
            service_id: Some("control".into()),
            key: Some("logging".into()),
        },
    );
    router.events.subscribe(
        conn_id,
        CallerOrigin::LocalCli,
        pid,
        &["logging.changed".to_string()],
    );

    // Debug record is suppressed before reload.
    logger.log(
        LogLevel::Debug,
        "owod::test",
        "pre_reload.suppressed",
        Map::new(),
    )?;
    assert!(!logger.log_path().exists());

    // Run `owo config set logging.level debug` via CLI handler.
    let set_out = run_config_command(
        &config_dir,
        &["set".into(), "logging.level".into(), "debug".into()],
    )?;
    assert!(set_out.contains("logging.level = debug"));

    // Verify owo.toml permissions are 0600.
    let owo_mode = fs::metadata(config_dir.join("owo.toml"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(owo_mode, 0o600);

    // Simulate EVFILT_VNODE config dir reload in owod.
    let actions = router.handle_config_dir_changed(&[(conn_id, CallerOrigin::LocalCli, pid)]);

    // Verify live level update + StateTable broadcast + logging.changed event.
    assert_eq!(logger.effective_level(), LogLevel::Debug);
    let updated = router
        .state_table
        .snapshot(Some("control"), Some("logging"), |_| true)
        .into_iter()
        .next()
        .ok_or("missing updated (control, logging) state entry")?;
    assert_eq!(updated.payload["level"], "debug");

    let saw_state_delta = actions.iter().any(|a| {
        matches!(
            a,
            RouteAction::BroadcastNotify { method, params, .. }
                if method == "state.delta"
                    && params.get("service_id").and_then(Value::as_str) == Some("control")
                    && params.get("key").and_then(Value::as_str) == Some("logging")
        )
    });
    assert!(
        saw_state_delta,
        "expected state.delta for (control, logging)"
    );

    let saw_logging_changed = actions.iter().any(|a| {
        matches!(
            a,
            RouteAction::BroadcastNotify { method, params, .. }
                if method == "event.emit"
                    && params.get("topic").and_then(Value::as_str) == Some("logging.changed")
                    && params.get("payload").and_then(|p| p.get("level")).and_then(Value::as_str) == Some("debug")
        )
    });
    assert!(saw_logging_changed, "expected logging.changed event.emit");

    // Emit a debug record containing ADR-0002 sensitive fields to prove redaction at debug level.
    let mut sensitive_fields = Map::new();
    sensitive_fields.insert("focused_pane".into(), Value::String("pane_7".into()));
    sensitive_fields.insert("api_key".into(), Value::String("super-secret-value".into()));
    let fake_token = ["ghp", "_12345678901234567890abcd"].concat();
    sensitive_fields.insert("note".into(), Value::String(fake_token.clone()));
    logger.log(
        LogLevel::Debug,
        "owod::router",
        "debug.redaction_check",
        sensitive_fields,
    )?;

    // Verify 0700 log dir and 0600 JSONL file.
    let dir_mode = fs::metadata(&log_dir)?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let file_mode = fs::metadata(logger.log_path())?.permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);

    // Read back via `owo logs --service control --level debug --json`.
    let mut out_buf = Vec::new();
    run_logs_command(
        &log_dir,
        &[
            "--service".into(),
            "control".into(),
            "--level".into(),
            "debug".into(),
            "--json".into(),
        ],
        &mut out_buf,
    )?;
    let out_str = String::from_utf8(out_buf)?;
    let lines: Vec<Value> = out_str
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        lines.iter().any(|v| v["event"] == "logging.reloaded"),
        "expected logging.reloaded debug entry in owo logs output"
    );
    let redaction_entry = lines
        .iter()
        .find(|v| v["event"] == "debug.redaction_check")
        .ok_or("missing debug.redaction_check entry")?;
    assert_eq!(redaction_entry["service"], "control");
    assert_eq!(redaction_entry["level"], "debug");
    assert_eq!(redaction_entry["fields"]["focused_pane"], "pane_7");
    assert_eq!(redaction_entry["fields"]["api_key"], REDACTED);
    assert_eq!(redaction_entry["fields"]["note"], REDACTED);
    assert!(!out_str.contains("super-secret-value"));
    assert!(!out_str.contains(&fake_token));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn env_override_takes_precedence_over_config_reload() -> Result<(), Box<dyn std::error::Error>> {
    let root = temp_dir("env-prec")?;
    let config_dir = root.join("config");
    let runtime_dir = root.join("runtime");
    let log_dir = root.join("logs");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&runtime_dir)?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;

    let logger = Arc::new(OwoLogger::new(LoggerConfig {
        service: "control".into(),
        level: LogLevel::Info,
        log_dir: Some(log_dir),
        max_file_bytes: 1024 * 1024,
        max_rotated_files: 2,
        env_override: Some(LogLevel::Error),
    })?);

    let mut router = HubRouter::new_with_manifests(
        config_dir.clone(),
        runtime_dir,
        "0.3.0".into(),
        false,
        Vec::new(),
        Vec::new(),
        false,
    )
    .with_logger(Arc::clone(&logger));

    let _ = run_config_command(
        &config_dir,
        &["set".into(), "logging.level".into(), "trace".into()],
    )?;
    let _ = router.handle_config_dir_changed(&[]);

    // Configured level updated to trace, but OWO_LOG env_override keeps effective_level at error.
    assert_eq!(logger.level(), LogLevel::Trace);
    assert_eq!(logger.effective_level(), LogLevel::Error);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
