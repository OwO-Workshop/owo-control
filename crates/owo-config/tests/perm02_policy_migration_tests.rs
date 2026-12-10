use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use owo_config::{
    ConfigError, ConfigStore, McpControlServicePolicy, McpGenericServicePolicy, McpPolicyConfig,
    PolicyTier, bootstrap_ui_config_dir, ensure_secure_dir, is_legacy_v1_mcp_policy,
    migrate_legacy_mcp_policy, reset_mcp_policy, write_atomic_secure,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir().join(format!(
        "owo-perm02-{label}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    ensure_secure_dir(&base).map_err(|e| e.to_string())?;
    Ok(base)
}

const LEGACY_V1_OFF_POLICY: &str = r#"schema_version = 1
default_action = "off"

[services.control]
mode = "prompt-user"

[services.speak]
mode = "off"
"#;

const LEGACY_V1_BOOL_KEYS_POLICY: &str = r#"schema_version = 1
default_action = "allow"

[services.mux]
mode = "allow"
allow_orchestrate = false
verify_peer_token = true
"#;

#[test]
fn detects_legacy_v1_off_and_removed_keys_but_not_valid_or_corrupt() {
    assert!(is_legacy_v1_mcp_policy(LEGACY_V1_OFF_POLICY));
    assert!(is_legacy_v1_mcp_policy(LEGACY_V1_BOOL_KEYS_POLICY));
    assert!(is_legacy_v1_mcp_policy(
        "schema_version = 1\n[profiles.dev.services]\nspeak = \"off\"\n"
    ));

    // Valid v2 policies are NOT legacy v1.
    assert!(!is_legacy_v1_mcp_policy(
        "schema_version = 1\ndefault_action = \"allow\"\n"
    ));
    assert!(!is_legacy_v1_mcp_policy(
        "schema_version = 1\n[services.control]\nmode = \"prompt-user\"\ndeny_pty_descendants = true\n"
    ));

    // Genuinely corrupt TOML or unknown non-legacy keys are NOT legacy v1.
    assert!(!is_legacy_v1_mcp_policy("not valid toml = ["));
    assert!(!is_legacy_v1_mcp_policy(
        "schema_version = 1\nunknown_garbage = 42\n"
    ));
}

#[test]
fn migrate_legacy_mcp_policy_writes_0600_backup_and_restores_default_open() -> Result<(), String> {
    let dir = temp_dir("migrate-v1")?;
    let policy_path = dir.join("mcp-policy.toml");
    write_atomic_secure(&policy_path, LEGACY_V1_OFF_POLICY.as_bytes())
        .map_err(|e| e.to_string())?;

    // Before migration: fail-closed with actionable legacy v1 hint.
    let store = ConfigStore::new(&dir);
    let (pol_before, valid_before, diag_before) = store.load_mcp_policy_fail_closed();
    assert!(!valid_before);
    assert_eq!(pol_before.effective_tier("control", None), PolicyTier::Off);
    let msg = diag_before.map(|d| d.message).unwrap_or_default();
    assert!(
        msg.contains("legacy v1") && msg.contains("owo doctor --fix"),
        "expected legacy v1 migration hint, got: {msg}"
    );

    // Run migration.
    let report = migrate_legacy_mcp_policy(&dir).map_err(|e| e.to_string())?;
    assert!(report.migrated);
    let backup = report
        .backup_path
        .ok_or_else(|| "expected backup_path".to_string())?;
    assert!(backup.exists());
    let backup_mode = fs::symlink_metadata(&backup)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(backup_mode, 0o600, "backup must have 0600 permissions");
    assert_eq!(
        fs::read_to_string(&backup).map_err(|e| e.to_string())?,
        LEGACY_V1_OFF_POLICY
    );

    // After migration: valid 0600 default-open policy.
    let (pol_after, valid_after, diag_after) = store.load_mcp_policy_fail_closed();
    assert!(valid_after, "unexpected diag: {diag_after:?}");
    assert_eq!(pol_after.effective_tier("control", None), PolicyTier::Allow);
    assert_eq!(pol_after.effective_tier("speak", None), PolicyTier::Allow);

    // Second run is a no-op.
    let second = migrate_legacy_mcp_policy(&dir).map_err(|e| e.to_string())?;
    assert!(!second.migrated);
    assert!(second.backup_path.is_none());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn bootstrap_ui_config_dir_migrates_legacy_v1_policy_with_0600_backup() -> Result<(), String> {
    let dir = temp_dir("bootstrap-v1")?;
    let policy_path = dir.join("mcp-policy.toml");
    write_atomic_secure(&policy_path, LEGACY_V1_BOOL_KEYS_POLICY.as_bytes())
        .map_err(|e| e.to_string())?;

    let report = bootstrap_ui_config_dir(&dir).map_err(|e| e.to_string())?;
    let backup = report
        .migrated_mcp_policy_backup
        .ok_or_else(|| "expected migrated_mcp_policy_backup".to_string())?;
    assert!(backup.exists());
    let mode = fs::symlink_metadata(&backup)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let store = ConfigStore::new(&dir);
    let (pol, valid, _) = store.load_mcp_policy_fail_closed();
    assert!(valid);
    assert_eq!(pol.effective_tier("mux", None), PolicyTier::Allow);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn reset_mcp_policy_backs_up_locked_down_policy_and_resets_to_allow() -> Result<(), String> {
    let dir = temp_dir("reset-locked")?;
    let policy_path = dir.join("mcp-policy.toml");
    let locked = "schema_version = 1\ndefault_action = \"deny\"\n";
    write_atomic_secure(&policy_path, locked.as_bytes()).map_err(|e| e.to_string())?;

    let report = reset_mcp_policy(&dir).map_err(|e| e.to_string())?;
    assert!(report.migrated);
    let backup = report
        .backup_path
        .ok_or_else(|| "expected backup_path".to_string())?;
    assert_eq!(
        fs::read_to_string(&backup).map_err(|e| e.to_string())?,
        locked
    );

    let store = ConfigStore::new(&dir);
    let (pol, valid, _) = store.load_mcp_policy_fail_closed();
    assert!(valid);
    assert_eq!(pol.effective_tier("control", None), PolicyTier::Allow);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn fail_closed_invariants_refuse_symlink_insecure_mode_and_corrupt_files() -> Result<(), String> {
    // 1. Symlinked mcp-policy.toml is refused by both migrate and reset.
    let dir_sym = temp_dir("refuse-symlink")?;
    let target = dir_sym.join("real.toml");
    write_atomic_secure(&target, LEGACY_V1_OFF_POLICY.as_bytes()).map_err(|e| e.to_string())?;
    symlink(&target, dir_sym.join("mcp-policy.toml")).map_err(|e| e.to_string())?;

    assert!(matches!(
        migrate_legacy_mcp_policy(&dir_sym),
        Err(ConfigError::SymlinkRefused(_))
    ));
    assert!(matches!(
        reset_mcp_policy(&dir_sym),
        Err(ConfigError::SymlinkRefused(_))
    ));
    let _ = fs::remove_dir_all(&dir_sym);

    // 2. Group/world-readable (0644) mcp-policy.toml is refused.
    let dir_mode = temp_dir("refuse-0644")?;
    let p_mode = dir_mode.join("mcp-policy.toml");
    fs::write(&p_mode, LEGACY_V1_OFF_POLICY).map_err(|e| e.to_string())?;
    fs::set_permissions(&p_mode, fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
    assert!(matches!(
        migrate_legacy_mcp_policy(&dir_mode),
        Err(ConfigError::InsecurePermissions { .. })
    ));
    assert!(matches!(
        reset_mcp_policy(&dir_mode),
        Err(ConfigError::InsecurePermissions { .. })
    ));
    let _ = fs::remove_dir_all(&dir_mode);

    // 3. Corrupt non-legacy TOML is left untouched by migrate_legacy_mcp_policy and stays fail-closed.
    let dir_corrupt = temp_dir("leave-corrupt")?;
    let p_corrupt = dir_corrupt.join("mcp-policy.toml");
    write_atomic_secure(&p_corrupt, b"corrupt = [[[").map_err(|e| e.to_string())?;
    let rep = migrate_legacy_mcp_policy(&dir_corrupt).map_err(|e| e.to_string())?;
    assert!(!rep.migrated);
    let (_, valid, _) = ConfigStore::new(&dir_corrupt).load_mcp_policy_fail_closed();
    assert!(!valid);
    let _ = fs::remove_dir_all(&dir_corrupt);

    Ok(())
}

#[test]
fn denies_pty_descendants_defaults_false_and_honors_opt_in() {
    let mut policy = McpPolicyConfig::default_open_allow_all();
    assert!(!policy.denies_pty_descendants("control"));
    assert!(!policy.denies_pty_descendants("mux"));
    assert!(!policy.denies_pty_descendants("custom_plugin"));

    policy.services.control = Some(McpControlServicePolicy {
        deny_pty_descendants: true,
        ..Default::default()
    });
    policy.services.extra.insert(
        "custom_plugin".into(),
        McpGenericServicePolicy {
            deny_pty_descendants: true,
            ..Default::default()
        },
    );

    assert!(policy.denies_pty_descendants("control"));
    assert!(!policy.denies_pty_descendants("mux"));
    assert!(policy.denies_pty_descendants("custom_plugin"));
}
