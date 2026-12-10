use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use owo_config::{
    ConfigFile, ConfigStore, LkgConfigStore, LoggingConfig, get_effective_key,
    parse_and_validate_toml, set_config_key,
};

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let uniq = format!(
        "owo-cfg-log-{tag}-{}-{}",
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
fn logging_config_defaults_and_reserved_name() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = LoggingConfig::default();
    assert_eq!(cfg.level, "info");
    assert_eq!(cfg.max_file_mb, 10);
    assert_eq!(cfg.max_rotated_files, 5);
    assert!(cfg.services.is_empty());
    assert_eq!(cfg.effective_level_for("mux"), "info");
    assert!(
        ConfigFile::component("logging").is_none(),
        "logging must be reserved as a core owo.toml section"
    );
    Ok(())
}

#[test]
fn logging_schema_validation_accepts_valid_and_rejects_invalid() {
    let valid = r#"
schema_version = 1

[logging]
level = "debug"
max_file_mb = 32
max_rotated_files = 8

[logging.services]
mux = "trace"
control = "info"
hardware = "warn"
"#;
    assert!(parse_and_validate_toml(&ConfigFile::owo(), valid).is_ok());

    let bad_level = r#"
schema_version = 1
[logging]
level = "verbose"
"#;
    assert!(parse_and_validate_toml(&ConfigFile::owo(), bad_level).is_err());

    let bad_max_mb = r#"
schema_version = 1
[logging]
max_file_mb = 512
"#;
    assert!(parse_and_validate_toml(&ConfigFile::owo(), bad_max_mb).is_err());

    let bad_rotated = r#"
schema_version = 1
[logging]
max_rotated_files = 0
"#;
    assert!(parse_and_validate_toml(&ConfigFile::owo(), bad_rotated).is_err());

    let bad_svc_key = r#"
schema_version = 1
[logging.services]
InvalidUpper = "debug"
"#;
    assert!(parse_and_validate_toml(&ConfigFile::owo(), bad_svc_key).is_err());
}

#[test]
fn set_logging_keys_atomically_with_0600_and_lkg_reload() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = temp_dir("atomic")?;
    set_config_key(&dir, &ConfigFile::owo(), "logging.level", "debug")?;
    set_config_key(&dir, &ConfigFile::owo(), "logging.services.mux", "trace")?;
    set_config_key(&dir, &ConfigFile::owo(), "logging.max_file_mb", "20")?;

    let owo_path = dir.join("owo.toml");
    let mode = fs::metadata(&owo_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "owo.toml must be written with 0600 mode");

    let store = ConfigStore::new(&dir);
    let (eff, _) = store.load_strict(None)?;
    assert_eq!(eff.logging.level, "debug");
    assert_eq!(eff.logging.effective_level_for("mux"), "trace");
    assert_eq!(eff.logging.effective_level_for("speak"), "debug");
    assert_eq!(eff.logging.max_file_mb, 20);
    assert_eq!(eff.logging.max_rotated_files, 5);

    let level_val = get_effective_key(&eff, "logging.level")?;
    assert_eq!(level_val, serde_json::json!("debug"));

    let lkg = LkgConfigStore::new(&dir, None);
    assert_eq!(lkg.current()?.logging.level, "debug");

    set_config_key(&dir, &ConfigFile::owo(), "logging.level", "warn")?;
    assert!(lkg.reload()?);
    assert_eq!(lkg.current()?.logging.level, "warn");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
