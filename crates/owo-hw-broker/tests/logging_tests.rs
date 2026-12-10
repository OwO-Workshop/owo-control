use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use owo_ctl::{LogLevel, LoggerConfig, OwoLogger, REDACTED};
use owo_hw_broker::{ESP32_FIRMWARE_LOG_TARGET, apply_logging_state_payload, log_esp32_diagnostic};
use serde_json::{Map, Value, json};

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let uniq = format!(
        "owo-hw-log-{tag}-{}-{}",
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
fn esp32_diagnostic_tags_hardware_and_firmware_esp32_with_redaction()
-> Result<(), Box<dyn std::error::Error>> {
    let root = temp_dir("esp32")?;
    let log_dir = root.join("logs");

    let logger = OwoLogger::new(LoggerConfig {
        service: "hardware".into(),
        level: LogLevel::Info,
        log_dir: Some(log_dir.clone()),
        max_file_bytes: 1024 * 1024,
        max_rotated_files: 2,
        env_override: None,
    })?;

    // Apply live ("control", "logging") StateTable update raising hardware to debug.
    let state_payload = match json!({
        "level": "warn",
        "services": { "hardware": "debug" },
        "max_file_mb": 10,
        "max_rotated_files": 5
    }) {
        Value::Object(map) => map,
        _ => return Err("expected object".into()),
    };
    let applied = apply_logging_state_payload(&state_payload, Some(&logger));
    assert_eq!(applied, Some(LogLevel::Debug));
    assert_eq!(logger.effective_level(), LogLevel::Debug);

    let mut fields = Map::new();
    fields.insert("port".into(), Value::String("/dev/cu.usbmodem2101".into()));
    fields.insert("access_code".into(), Value::String("12345678".into()));
    log_esp32_diagnostic(&logger, LogLevel::Debug, "esp32.frame_rx", fields)?;

    let file_mode = fs::metadata(logger.log_path())?.permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);

    let raw = fs::read_to_string(logger.log_path())?;
    let parsed: Value = serde_json::from_str(raw.trim())?;
    assert_eq!(parsed["service"], "hardware");
    assert_eq!(parsed["target"], ESP32_FIRMWARE_LOG_TARGET);
    assert_eq!(parsed["level"], "debug");
    assert_eq!(parsed["event"], "esp32.frame_rx");
    assert_eq!(parsed["fields"]["port"], "/dev/cu.usbmodem2101");
    assert_eq!(parsed["fields"]["access_code"], REDACTED);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
