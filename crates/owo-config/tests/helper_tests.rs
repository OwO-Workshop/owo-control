use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use owo_config::{
    ALLOWED_HELPER_BUILTINS, ConfigError, ConfigStore, HELPER_ACTIONS_FILENAME,
    HELPER_HOTKEYS_FILENAME, HelperActionEntry, HelperActionsWriteOutcome, HelperHotkeysConfig,
    LkgConfigStore, MAX_HELPER_ACTIONS_ENTRIES, MAX_HELPER_HOTKEYS_BYTES,
    actions_requiring_approval, ensure_secure_dir, parse_and_validate_helper_actions,
    parse_and_validate_helper_hotkeys, read_helper_actions, read_helper_hotkeys,
    try_write_helper_actions_if_ungated, validate_helper_actions, validate_helper_hotkeys,
    write_atomic_secure, write_helper_actions, write_helper_hotkeys,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("oh-{tag}-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        ensure_secure_dir(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn hotkeys_round_trip_real_helper_sample_and_0600_mode() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("hk-rt")?;
    let sample = r#"{"hop": "f15", "macros": [" f16 ", "F19", "F20"]}"#;
    let parsed = parse_and_validate_helper_hotkeys(sample)?;
    assert_eq!(parsed.hop, "F15");
    assert_eq!(parsed.macros, ["F16", "F19", "F20"]);

    write_helper_hotkeys(&tmp.path, &parsed)?;
    let path = tmp.path.join(HELPER_HOTKEYS_FILENAME);
    let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let (loaded, _fp) = read_helper_hotkeys(&tmp.path)?.ok_or("expected hotkeys.json")?;
    assert_eq!(loaded, parsed);
    assert_eq!(HelperHotkeysConfig::default().hop, "F13");
    assert_eq!(HelperHotkeysConfig::default().macros, ["F16", "F17", "F18"]);
    Ok(())
}

#[test]
fn hotkeys_rejects_invalid_keys_duplicates_unknown_fields_and_size() -> Result<(), Box<dyn Error>> {
    // Out-of-range key
    assert!(
        parse_and_validate_helper_hotkeys(r#"{"hop":"F21","macros":["F16","F17","F18"]}"#).is_err()
    );
    assert!(
        parse_and_validate_helper_hotkeys(r#"{"hop":"F0","macros":["F16","F17","F18"]}"#).is_err()
    );
    assert!(
        parse_and_validate_helper_hotkeys(r#"{"hop":"F01","macros":["F16","F17","F18"]}"#).is_err()
    );
    // Duplicate across hop and macros
    assert!(
        parse_and_validate_helper_hotkeys(r#"{"hop":"F16","macros":["F16","F17","F18"]}"#).is_err()
    );
    // Duplicate inside macros
    assert!(
        parse_and_validate_helper_hotkeys(r#"{"hop":"F13","macros":["F16","F16","F18"]}"#).is_err()
    );
    // Wrong macro count
    assert!(parse_and_validate_helper_hotkeys(r#"{"hop":"F13","macros":["F16","F17"]}"#).is_err());
    // Unknown extra field
    assert!(
        parse_and_validate_helper_hotkeys(
            r#"{"hop":"F13","macros":["F16","F17","F18"],"extra":1}"#
        )
        .is_err()
    );
    // Non-object root
    assert!(parse_and_validate_helper_hotkeys(r#"["F13"]"#).is_err());
    // Oversized payload
    let oversized = format!(
        r#"{{"hop":"F13","macros":["F16","F17","F18"]}}{}"#,
        " ".repeat(MAX_HELPER_HOTKEYS_BYTES + 1)
    );
    assert!(parse_and_validate_helper_hotkeys(&oversized).is_err());
    // In-memory validation
    let bad = HelperHotkeysConfig {
        hop: "F13".into(),
        macros: ["F13".into(), "F17".into(), "F18".into()],
    };
    assert!(validate_helper_hotkeys(&bad).is_err());
    Ok(())
}

#[test]
fn actions_round_trip_real_helper_sample_and_validation() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("act-rt")?;
    assert_eq!(ALLOWED_HELPER_BUILTINS, ["mux.focus_next_attention"]);
    let sample = r#"[
        {"script": "examples/new-agent-session.sh"},
        {"type": "yes"},
        {"type": ""},
        {"run": "echo hello"},
        {"action": "mux.focus_next_attention"}
    ]"#;
    let parsed = parse_and_validate_helper_actions(sample)?;
    assert_eq!(parsed.len(), 5);
    assert_eq!(parsed[2], HelperActionEntry::Type(String::new()));
    assert!(parsed[0].requires_approval());
    assert_eq!(
        parsed[0].gated_command(),
        Some(("script", "examples/new-agent-session.sh"))
    );
    assert!(!parsed[1].requires_approval());
    assert_eq!(parsed[1].gated_command(), None);
    assert!(parsed[3].requires_approval());
    assert_eq!(parsed[3].gated_command(), Some(("run", "echo hello")));
    assert!(!parsed[4].requires_approval());

    write_helper_actions(&tmp.path, &parsed)?;
    let path = tmp.path.join(HELPER_ACTIONS_FILENAME);
    let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let (loaded, _fp) = read_helper_actions(&tmp.path)?.ok_or("expected actions.json")?;
    assert_eq!(loaded, parsed);
    Ok(())
}

#[test]
fn actions_rejects_traversal_secrets_unknown_builtins_and_malformed() -> Result<(), Box<dyn Error>>
{
    // Non-array root
    assert!(parse_and_validate_helper_actions(r#"{"type":"yes"}"#).is_err());
    // Multi-key entry
    assert!(parse_and_validate_helper_actions(r#"[{"type":"yes","run":"ls"}]"#).is_err());
    // Unknown key
    assert!(parse_and_validate_helper_actions(r#"[{"exec":"ls"}]"#).is_err());
    // Unknown builtin action
    assert!(parse_and_validate_helper_actions(r#"[{"action":"mux.quit"}]"#).is_err());
    // Traversal in script path
    let trav = parse_and_validate_helper_actions(r#"[{"script":"../../etc/passwd"}]"#);
    assert!(matches!(trav, Err(ConfigError::InvalidPath { .. })));
    // DEL (0x7F) and leading/trailing whitespace rejected in script path
    assert!(
        validate_helper_actions(&[HelperActionEntry::Script("examples/a\x7f.sh".into())]).is_err()
    );
    assert!(
        validate_helper_actions(&[HelperActionEntry::Script(" examples/a.sh".into())]).is_err()
    );
    assert!(
        validate_helper_actions(&[HelperActionEntry::Script("examples/a.sh ".into())]).is_err()
    );
    // Secret detected in type or run (constructed via concat! to satisfy ADR-0002 privacy gate)
    let fake_ant = concat!("sk-", "ant-", "1234567890abcdef");
    let secret_payload = format!(r#"[{{"run":"export KEY={fake_ant}"}}]"#);
    let secret_act = parse_and_validate_helper_actions(&secret_payload);
    assert!(matches!(
        secret_act,
        Err(ConfigError::SecretDetected { .. })
    ));
    let fake_ghp = concat!("gh", "p_", "1234567890abcdef1234567890");
    let secret_in_mem = validate_helper_actions(&[HelperActionEntry::Type(fake_ghp.into())]);
    assert!(matches!(
        secret_in_mem,
        Err(ConfigError::SecretDetected { .. })
    ));
    // Entry cap exceeded
    let too_many: Vec<HelperActionEntry> = (0..=MAX_HELPER_ACTIONS_ENTRIES)
        .map(|_| HelperActionEntry::Type("ok".into()))
        .collect();
    assert!(validate_helper_actions(&too_many).is_err());
    Ok(())
}

#[test]
fn symlink_refused_for_helper_files() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("sym")?;
    let decoy = tmp.path.join("decoy.json");
    write_atomic_secure(&decoy, br#"{"hop":"F13","macros":["F16","F17","F18"]}"#)?;
    symlink(&decoy, tmp.path.join(HELPER_HOTKEYS_FILENAME))?;
    assert!(matches!(
        read_helper_hotkeys(&tmp.path),
        Err(ConfigError::SymlinkRefused(_))
    ));
    assert!(matches!(
        write_helper_hotkeys(&tmp.path, &HelperHotkeysConfig::default()),
        Err(ConfigError::SymlinkRefused(_))
    ));

    let decoy_act = tmp.path.join("decoy-act.json");
    write_atomic_secure(&decoy_act, br#"[{"type":"yes"}]"#)?;
    symlink(&decoy_act, tmp.path.join(HELPER_ACTIONS_FILENAME))?;
    assert!(matches!(
        read_helper_actions(&tmp.path),
        Err(ConfigError::SymlinkRefused(_))
    ));
    Ok(())
}

#[test]
fn actions_requiring_approval_is_fail_closed_and_index_aware() -> Result<(), Box<dyn Error>> {
    let proposed = vec![
        HelperActionEntry::Run("echo one".into()),
        HelperActionEntry::Type("yes".into()),
        HelperActionEntry::Script("examples/a.sh".into()),
    ];
    // Existing absent -> every run/script requires approval.
    let gated_none = actions_requiring_approval(None, &proposed);
    assert_eq!(gated_none.len(), 2);
    assert_eq!(gated_none[0].0, 0);
    assert_eq!(gated_none[1].0, 2);

    // Unchanged run/script does not require re-approval; changed one does.
    let existing = vec![
        HelperActionEntry::Run("echo one".into()),
        HelperActionEntry::Type("no".into()),
        HelperActionEntry::Script("examples/old.sh".into()),
    ];
    let gated_diff = actions_requiring_approval(Some(&existing), &proposed);
    assert_eq!(gated_diff.len(), 1);
    assert_eq!(gated_diff[0].0, 2);
    Ok(())
}

#[test]
fn effective_config_and_lkg_reload_handle_helper_files_and_corrupt_lkg()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("lkg")?;
    let store = ConfigStore::new(&tmp.path);
    let (empty_eff, _) = store.load_strict(None)?;
    assert!(empty_eff.helper_hotkeys.is_none());
    assert!(empty_eff.helper_actions.is_none());

    let hk = HelperHotkeysConfig {
        hop: "F15".into(),
        macros: ["F16".into(), "F19".into(), "F20".into()],
    };
    let acts = vec![
        HelperActionEntry::Type("yes".into()),
        HelperActionEntry::Action("mux.focus_next_attention".into()),
    ];
    write_helper_hotkeys(&tmp.path, &hk)?;
    write_helper_actions(&tmp.path, &acts)?;

    let (eff, _) = store.load_strict(None)?;
    assert_eq!(eff.helper_hotkeys, Some(hk.clone()));
    assert_eq!(eff.helper_actions, Some(acts.clone()));
    assert!(
        eff.loaded_files
            .contains(&HELPER_HOTKEYS_FILENAME.to_string())
    );
    assert!(
        eff.loaded_files
            .contains(&HELPER_ACTIONS_FILENAME.to_string())
    );

    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap = lkg.current()?;
    assert_eq!(snap.helper_hotkeys, Some(hk.clone()));
    assert_eq!(snap.helper_actions, Some(acts.clone()));
    // Second reload with no disk change is echo-suppressed.
    assert!(!lkg.reload()?);

    // Corrupt actions.json -> retains LKG, emits diagnostic, and does NOT spuriously report changed.
    write_atomic_secure(&tmp.path.join(HELPER_ACTIONS_FILENAME), b"{corrupt")?;
    assert!(!lkg.reload()?);
    let after = lkg.current()?;
    assert_eq!(after.helper_actions, Some(acts));
    let diags = lkg.diagnostics()?;
    assert!(diags.iter().any(|d| d.file == HELPER_ACTIONS_FILENAME));

    // Lock-serialized try_write_helper_actions_if_ungated gates new run/script and applies safe edits.
    let tmp2 = TempDir::new("ungated")?;
    let gated = vec![HelperActionEntry::Run("echo gated".into())];
    assert!(matches!(
        try_write_helper_actions_if_ungated(&tmp2.path, &gated)?,
        HelperActionsWriteOutcome::ApprovalRequired(_)
    ));
    assert!(!tmp2.path.join(HELPER_ACTIONS_FILENAME).exists());
    let safe = vec![HelperActionEntry::Type(String::new())];
    assert!(matches!(
        try_write_helper_actions_if_ungated(&tmp2.path, &safe)?,
        HelperActionsWriteOutcome::Applied(_)
    ));
    assert!(tmp2.path.join(HELPER_ACTIONS_FILENAME).exists());
    Ok(())
}
