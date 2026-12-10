use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_cli::config_cmd::run_config_command;
use owo_cli::logs::{LogQuery, follow_logs_until, parse_since_cutoff, run_logs_command};
use owo_cli::ui_api::UiAppState;
use owo_cli::ui_guard::{ApiEndpoint, Denial, Method, Request, Route, TransportMode, route};
use owo_ctl::{LogLevel, LoggerConfig, OwoLogger, REDACTED};
use serde_json::{Map, Value, json};

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let uniq = format!(
        "owo-cli-log-{tag}-{}-{}",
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
fn owo_config_set_and_get_logging_keys() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("cfg-cmd")?;

    let out1 = run_config_command(
        &dir,
        &["set".into(), "logging.level".into(), "debug".into()],
    )?;
    assert!(out1.contains("owo.toml: logging.level = debug"));

    let out2 = run_config_command(
        &dir,
        &["set".into(), "logging.services.mux".into(), "trace".into()],
    )?;
    assert!(out2.contains("owo.toml: logging.services.mux = trace"));

    let get_out = run_config_command(&dir, &["get".into(), "logging".into(), "--json".into()])?;
    let parsed: Value = serde_json::from_str(&get_out)?;
    assert_eq!(parsed["level"], "debug");
    assert_eq!(parsed["services"]["mux"], "trace");
    assert_eq!(parsed["max_file_mb"], 10);
    assert_eq!(parsed["max_rotated_files"], 5);

    let mode = fs::metadata(dir.join("owo.toml"))?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn owo_logs_filters_by_service_level_since_and_rejects_unsafe_dir()
-> Result<(), Box<dyn std::error::Error>> {
    let root = temp_dir("cli-filter")?;
    let log_dir = root.join("logs");

    let ctrl_logger = OwoLogger::new(LoggerConfig {
        service: "control".into(),
        level: LogLevel::Trace,
        log_dir: Some(log_dir.clone()),
        max_file_bytes: 1024 * 1024,
        max_rotated_files: 2,
        env_override: None,
    })?;
    let mux_logger = OwoLogger::new(LoggerConfig {
        service: "mux".into(),
        level: LogLevel::Trace,
        log_dir: Some(log_dir.clone()),
        max_file_bytes: 1024 * 1024,
        max_rotated_files: 2,
        env_override: None,
    })?;

    ctrl_logger.log(LogLevel::Debug, "owod::router", "ctrl.dbg", Map::new())?;
    ctrl_logger.log(LogLevel::Warn, "owod::router", "ctrl.warn", Map::new())?;
    mux_logger.log(LogLevel::Error, "mux::input", "mux.err", Map::new())?;

    // Filter by service=control & level=warn
    let mut buf = Vec::new();
    run_logs_command(
        &log_dir,
        &[
            "--service".into(),
            "control".into(),
            "--level".into(),
            "warn".into(),
            "--json".into(),
        ],
        &mut buf,
    )?;
    let text = String::from_utf8(buf)?;
    let lines: Vec<Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["event"], "ctrl.warn");

    // Verify parse_since_cutoff duration parsing
    let cutoff = parse_since_cutoff("5m", UNIX_EPOCH + Duration::from_secs(1_796_922_300))?;
    assert_eq!(cutoff, "2026-12-10T17:00:00.000Z");

    // Verify human-readable text output
    let mut text_buf = Vec::new();
    run_logs_command(&log_dir, &["--service".into(), "mux".into()], &mut text_buf)?;
    let human = String::from_utf8(text_buf)?;
    assert!(human.contains("ERROR"));
    assert!(human.contains("[mux]"));
    assert!(human.contains("mux.err"));

    // Symlinked log_dir must fail closed
    let sym_dir = root.join("sym_logs");
    symlink(&log_dir, &sym_dir)?;
    let mut err_buf = Vec::new();
    assert!(run_logs_command(&sym_dir, &[], &mut err_buf).is_err());

    // Group-writable log_dir must fail closed
    fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o770))?;
    assert!(run_logs_command(&log_dir, &[], &mut err_buf).is_err());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn owo_logs_follow_streams_appended_records() -> Result<(), Box<dyn std::error::Error>> {
    let root = temp_dir("follow")?;
    let log_dir = root.join("logs");

    let logger = OwoLogger::new(LoggerConfig {
        service: "control".into(),
        level: LogLevel::Debug,
        log_dir: Some(log_dir.clone()),
        max_file_bytes: 1024 * 1024,
        max_rotated_files: 2,
        env_override: None,
    })?;
    logger.log(LogLevel::Info, "owod::main", "initial.event", Map::new())?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = Arc::clone(&stop);
    let writer_dir = log_dir.clone();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        if let Ok(bg_logger) = OwoLogger::new(LoggerConfig {
            service: "control".into(),
            level: LogLevel::Debug,
            log_dir: Some(writer_dir),
            max_file_bytes: 1024 * 1024,
            max_rotated_files: 2,
            env_override: None,
        }) {
            let _ = bg_logger.log(LogLevel::Debug, "owod::main", "streamed.event", Map::new());
        }
        thread::sleep(Duration::from_millis(180));
        stop_writer.store(true, Ordering::Release);
    });

    let mut out = Vec::new();
    let query = LogQuery {
        services: vec!["control".into()],
        min_level: Some(LogLevel::Debug),
        ..LogQuery::default()
    };
    follow_logs_until(&log_dir, &query, true, &stop, &mut out)?;
    let _ = handle.join();

    let text = String::from_utf8(out)?;
    assert!(text.contains("initial.event"));
    assert!(text.contains("streamed.event"));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn ui_guard_and_api_logs_ingest_and_query_with_redaction() -> Result<(), Box<dyn std::error::Error>>
{
    let root = temp_dir("ui-api")?;
    let config_dir = root.join("config");
    let runtime_dir = root.join("runtime");
    let log_dir = root.join("logs");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&runtime_dir)?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;

    // Guard route checks (loopback requires X-OwO-Token)
    let mode = TransportMode::Loopback {
        port: 4444,
        token: "0123456789abcdef0123456789abcdef",
    };
    let get_ok = route(
        &Request {
            method: Method::Get,
            target: "/api/logs?service=control&level=debug&limit=10",
            host_header: Some("127.0.0.1:4444"),
            origin_header: None,
            token_header: Some("0123456789abcdef0123456789abcdef"),
            content_length_header: None,
            has_transfer_encoding: false,
        },
        mode,
    );
    assert_eq!(
        get_ok,
        Ok(Route::Api {
            endpoint: ApiEndpoint::LogsQuery {
                query: Some("service=control&level=debug&limit=10".into()),
            },
            body_length: 0,
        })
    );

    let post_unauth = route(
        &Request {
            method: Method::Post,
            target: "/api/logs/ingest",
            host_header: Some("127.0.0.1:4444"),
            origin_header: Some("http://127.0.0.1:4444"),
            token_header: None,
            content_length_header: Some("2"),
            has_transfer_encoding: false,
        },
        mode,
    );
    assert_eq!(post_unauth, Err(Denial::Forbidden));

    // Set logging.level = debug so debug ingest is written
    let _ = run_config_command(
        &config_dir,
        &["set".into(), "logging.level".into(), "debug".into()],
    )?;

    let state = UiAppState::new(config_dir, runtime_dir, Vec::new()).with_log_dir(log_dir.clone());
    let fake_tok = ["ghp", "_12345678901234567890abcd"].concat();
    let payload = json!({
        "service": "control",
        "level": "debug",
        "target": "ui::config",
        "event": "ui.setting_saved",
        "request_id": "req_42",
        "fields": {
            "section": "logging",
            "api_key": "raw-secret",
            "clipboard": "user-copied-text",
            "note": fake_tok,
        }
    });
    let body = serde_json::to_vec(&payload)?;
    let ingest_reply = state.dispatch_api(ApiEndpoint::LogsIngest, &body);
    assert_eq!(ingest_reply.status, 200);
    assert_eq!(ingest_reply.body["accepted"], true);
    assert_eq!(ingest_reply.body["written"], true);

    let file_mode = fs::metadata(log_dir.join("control.jsonl"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600);

    let query_reply = state.dispatch_api(
        ApiEndpoint::LogsQuery {
            query: Some("service=control&level=debug".into()),
        },
        &[],
    );
    assert_eq!(query_reply.status, 200);
    assert_eq!(query_reply.body["count"], 1);
    let entry = &query_reply.body["entries"][0];
    assert_eq!(entry["event"], "ui.setting_saved");
    assert_eq!(entry["request_id"], "req_42");
    assert_eq!(entry["fields"]["section"], "logging");
    assert_eq!(entry["fields"]["api_key"], REDACTED);
    assert_eq!(entry["fields"]["clipboard"], REDACTED);
    assert_eq!(entry["fields"]["note"], REDACTED);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
