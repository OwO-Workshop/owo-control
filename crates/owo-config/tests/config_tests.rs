use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use owo_config::{
    ConfigError, ConfigFile, ConfigStore, ConfigWatcher, ExportFormat, LkgConfigStore,
    MuxAppPreset, PolicyTier, build_env_map, ensure_secure_dir, format_env_exports,
    get_effective_key, parse_and_validate_toml, remove_mux_app, resolve_owo_home, set_config_key,
    shell_single_quote, upsert_mux_app, validate_mux_app_preset, write_atomic_secure,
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
        let dir = base.join(format!("ocfg-{tag}-{}-{id}", std::process::id()));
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
fn modular_single_product_has_zero_dead_sections() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("mod")?;
    let owo_toml = r##"
schema_version = 1
active_profile = "focus"

[theme]
preset = "owo_brass"
font_size_pt = 14

[profiles.base]
description = "Base focus"
[profiles.base.theme]
accent_hex = "#112233"

[profiles.focus]
extends = "base"
mcp_profile = "coding"
[profiles.focus.theme]
preset = "midnight"
"##;
    write_atomic_secure(&ConfigFile::owo().path_in(&tmp.path), owo_toml.as_bytes())?;

    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    assert_eq!(eff.active_profile, "focus");
    assert_eq!(eff.theme.preset, "midnight");
    assert_eq!(eff.theme.accent_hex, "#112233");
    assert_eq!(eff.theme.font_size_pt, 14.0);
    assert_eq!(eff.resolved_mcp_profile.as_deref(), Some("coding"));
    // Single-product install: absent overlays stay None (zero dead sections).
    assert!(eff.mux().is_none());
    assert!(eff.speak().is_none());
    assert!(eff.hardware().is_none());
    assert!(eff.harness().is_none());
    // Missing mcp-policy.toml resolves to default-open Allow (mcp_policy_valid = true).
    assert!(eff.mcp_policy_valid);
    assert_eq!(
        eff.mcp_policy.effective_tier("mux", None),
        PolicyTier::Allow
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("speak", None),
        PolicyTier::Allow
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("config", None),
        PolicyTier::Allow
    );
    Ok(())
}

#[test]
fn validates_all_six_schemas_and_rejects_violations() -> Result<(), Box<dyn Error>> {
    // Valid overlays
    parse_and_validate_toml(
        &ConfigFile::Component("mux".into()),
        "schema_version = 1\n[local]\nscrollback_lines = 5000\n",
    )?;
    parse_and_validate_toml(
        &ConfigFile::Component("speak".into()),
        "schema_version = 1\n[cleanup]\nanti_chatbot_guard = true\n",
    )?;
    parse_and_validate_toml(
        &ConfigFile::Component("hardware".into()),
        "schema_version = 1\n[terminal]\nusb_vid = \"0x303A\"\n[pad]\nrgb_brightness_cap = 85\n",
    )?;
    parse_and_validate_toml(
        &ConfigFile::Component("harness".into()),
        "schema_version = 1\n[workspace]\nbranch_handle = \"owo\"\nauto_execute_in_zone_b = false\n",
    )?;
    parse_and_validate_toml(
        &ConfigFile::mcp_policy(),
        "schema_version = 1\ndefault_action = \"deny\"\n[services.config]\nmode = \"read-only\"\n",
    )?;

    // Reject /tmp in ssh_control_dir (not constraint)
    let bad_ssh = parse_and_validate_toml(
        &ConfigFile::owo(),
        "schema_version = 1\n[security]\nssh_control_dir = \"/tmp/owo-ssh\"\n",
    );
    assert!(matches!(bad_ssh, Err(ConfigError::SchemaViolation { .. })));

    // Reject unknown property (additionalProperties: false)
    let bad_prop = parse_and_validate_toml(
        &ConfigFile::owo(),
        "schema_version = 1\nunknown_field = true\n",
    );
    assert!(matches!(bad_prop, Err(ConfigError::SchemaViolation { .. })));

    // Reject hardware.toml pad brightness exceeding power budget cap (maximum: 85)
    let bad_pad_cap = parse_and_validate_toml(
        &ConfigFile::Component("hardware".into()),
        "schema_version = 1\n[pad]\nrgb_brightness_cap = 120\n",
    );
    assert!(matches!(
        bad_pad_cap,
        Err(ConfigError::SchemaViolation { .. })
    ));

    // Reject removed [helper] table in hardware.toml (moved to macros.schema.json)
    let bad_helper = parse_and_validate_toml(
        &ConfigFile::Component("hardware".into()),
        "schema_version = 1\n[helper.macros.f16]\nlabel = \"Ping\"\ntype = \"hello\"\n",
    );
    assert!(matches!(
        bad_helper,
        Err(ConfigError::SchemaViolation { .. })
    ));

    // Reject unknown property on mcp-policy servicePolicy (additionalProperties: false)
    let bad_mcp = parse_and_validate_toml(
        &ConfigFile::mcp_policy(),
        "schema_version = 1\ndefault_action = \"deny\"\n[services.config]\nmode = \"read-only\"\nallow_writes = true\n",
    );
    assert!(matches!(bad_mcp, Err(ConfigError::SchemaViolation { .. })));

    // Valid mcp-policy with services.control
    parse_and_validate_toml(
        &ConfigFile::mcp_policy(),
        "schema_version = 1\ndefault_action = \"allow\"\n[services.control]\nmode = \"prompt-user\"\nrequire_touch_id = true\n",
    )?;

    Ok(())
}

#[test]
fn rejects_secret_patterns_in_values_and_comments() -> Result<(), Box<dyn Error>> {
    let ant_secret = concat!("sk-", "ant-", "api03-1234567890abcdef");
    let gh_secret = concat!("gh", "p_", "1234567890abcdef1234567890");
    let pem_secret = concat!("-----BEGIN ", "RSA ", "PRIVATE", " KEY-----");

    let t1 = format!(
        "schema_version = 1\n[agents.claude]\nbinary = \"claude\"\nlabel = \"{ant_secret}\"\n"
    );
    let err1 = parse_and_validate_toml(&ConfigFile::owo(), &t1);
    assert!(matches!(err1, Err(ConfigError::SecretDetected { .. })));
    // Error message must NOT leak the secret value itself.
    if let Err(e) = err1 {
        assert!(!e.to_string().contains(ant_secret));
    }

    let t2 = format!("schema_version = 1\n# accidental token: {gh_secret}\n");
    assert!(matches!(
        parse_and_validate_toml(&ConfigFile::owo(), &t2),
        Err(ConfigError::SecretDetected { .. })
    ));

    let t3 = format!("schema_version = 1\npublic_glossary = [\"{pem_secret}\"]\n");
    assert!(matches!(
        parse_and_validate_toml(&ConfigFile::Component("speak".into()), &t3),
        Err(ConfigError::SecretDetected { .. })
    ));

    Ok(())
}

#[test]
fn enforces_0700_0600_and_rejects_symlinks() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("perm")?;
    let owo_path = ConfigFile::owo().path_in(&tmp.path);
    write_atomic_secure(&owo_path, b"schema_version = 1\n")?;

    // Group/world-readable file (0644) must be rejected.
    fs::set_permissions(&owo_path, fs::Permissions::from_mode(0o644))?;
    let store = ConfigStore::new(&tmp.path);
    let res = store.load_strict(None);
    assert!(matches!(res, Err(ConfigError::InsecurePermissions { .. })));

    // Fix file permissions, then break directory permissions (0755).
    fs::set_permissions(&owo_path, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&tmp.path, fs::Permissions::from_mode(0o755))?;
    let res_dir = store.load_strict(None);
    assert!(matches!(
        res_dir,
        Err(ConfigError::InsecurePermissions { .. })
    ));
    fs::set_permissions(&tmp.path, fs::Permissions::from_mode(0o700))?;

    // Symlink config file must be refused via O_NOFOLLOW.
    let target_file = tmp.path.join("real.toml");
    write_atomic_secure(&target_file, b"schema_version = 1\n")?;
    let mux_path = ConfigFile::Component("mux".into()).path_in(&tmp.path);
    symlink(&target_file, &mux_path)?;
    let res_sym = store.load_strict(None);
    assert!(matches!(res_sym, Err(ConfigError::SymlinkRefused(_))));

    Ok(())
}

#[test]
fn atomic_flock_write_preserves_comments_and_formatting() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("edit")?;
    let initial = "# Top header comment\nschema_version = 1\n\n[theme]\n# Keep this comment!\npreset = \"owo_brass\"\nfont_size_pt = 13\n";
    let owo_path = ConfigFile::owo().path_in(&tmp.path);
    write_atomic_secure(&owo_path, initial.as_bytes())?;

    set_config_key(&tmp.path, &ConfigFile::owo(), "theme.preset", "midnight")?;
    set_config_key(&tmp.path, &ConfigFile::owo(), "theme.font_size_pt", "16")?;

    let updated = fs::read_to_string(&owo_path)?;
    assert!(updated.contains("# Top header comment"));
    assert!(updated.contains("# Keep this comment!"));
    assert!(updated.contains("preset = \"midnight\""));
    assert!(updated.contains("font_size_pt = 16"));

    // Verify 0600 permissions on rewritten file.
    let mode = fs::symlink_metadata(&owo_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Invalid schema edit must fail BEFORE touching disk.
    let bad = set_config_key(
        &tmp.path,
        &ConfigFile::owo(),
        "theme.preset",
        "not-a-preset",
    );
    assert!(matches!(bad, Err(ConfigError::SchemaViolation { .. })));
    let after_bad = fs::read_to_string(&owo_path)?;
    assert_eq!(after_bad, updated);

    Ok(())
}

#[test]
fn lkg_retains_good_config_on_corrupt_toml_and_fails_closed_on_policy_tamper()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("lkg")?;
    let owo_path = ConfigFile::owo().path_in(&tmp.path);
    let policy_path = ConfigFile::mcp_policy().path_in(&tmp.path);

    write_atomic_secure(
        &owo_path,
        b"schema_version = 1\n[theme]\npreset = \"midnight\"\n",
    )?;
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"deny\"\n[services.config]\nmode = \"read-only\"\n",
    )?;

    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap1 = lkg.current()?;
    assert_eq!(snap1.theme.preset, "midnight");
    assert!(snap1.mcp_policy_valid);
    assert_eq!(
        snap1.mcp_policy.effective_tier("config", None),
        PolicyTier::ReadOnly
    );

    // Corrupt owo.toml -> LKG must be retained + diagnostic recorded.
    write_atomic_secure(&owo_path, b"schema_version = [[[broken")?;
    lkg.reload()?;
    let snap2 = lkg.current()?;
    assert_eq!(snap2.theme.preset, "midnight");
    assert!(!lkg.diagnostics()?.is_empty());

    // Tamper mcp-policy.toml permissions to 0644 -> MUST immediately fail closed to off!
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644))?;
    lkg.reload()?;
    let snap3 = lkg.current()?;
    assert!(!snap3.mcp_policy_valid);
    assert_eq!(
        snap3.mcp_policy.effective_tier("config", None),
        PolicyTier::Off
    );

    Ok(())
}

#[test]
fn kqueue_watcher_reloads_live_on_atomic_update() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("kq")?;
    let owo_path = ConfigFile::owo().path_in(&tmp.path);
    write_atomic_secure(
        &owo_path,
        b"schema_version = 1\n[theme]\npreset = \"owo_brass\"\n",
    )?;

    let lkg = LkgConfigStore::new(&tmp.path, None);
    assert_eq!(lkg.current()?.theme.preset, "owo_brass");

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = Arc::clone(&hits);
    let _watcher = ConfigWatcher::start(lkg.clone(), move || {
        hits_cb.fetch_add(1, Ordering::SeqCst);
    })?;

    // Trigger an atomic config change.
    set_config_key(&tmp.path, &ConfigFile::owo(), "theme.preset", "tokyo_night")?;

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if hits.load(Ordering::SeqCst) > 0 && lkg.current()?.theme.preset == "tokyo_night" {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert!(
        hits.load(Ordering::SeqCst) >= 1,
        "expected kqueue reload callback"
    );
    assert_eq!(lkg.current()?.theme.preset, "tokyo_night");
    Ok(())
}

#[test]
fn profile_cycle_detection_fails_closed() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("cyc")?;
    let cyclic = r#"
schema_version = 1
active_profile = "a"
[profiles.a]
extends = "b"
[profiles.b]
extends = "a"
"#;
    write_atomic_secure(&ConfigFile::owo().path_in(&tmp.path), cyclic.as_bytes())?;
    let store = ConfigStore::new(&tmp.path);
    let err = store.load_strict(None);
    assert!(matches!(err, Err(ConfigError::ProfileCycle(_))));
    Ok(())
}

#[test]
fn export_env_is_shell_safe_and_rejects_control_chars() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        shell_single_quote("hello 'world' $(rm -rf /)"),
        "'hello '\\''world'\\'' $(rm -rf /)'"
    );

    let mut map = BTreeMap::new();
    map.insert("OWO_TEST_VAL".into(), "a'b$(whoami)`id`".into());
    let sh = format_env_exports(&map, ExportFormat::Sh)?;
    assert_eq!(sh, "export OWO_TEST_VAL='a'\\''b$(whoami)`id`'\n");

    let env_plain = format_env_exports(&map, ExportFormat::Env)?;
    assert_eq!(env_plain, "OWO_TEST_VAL=a'b$(whoami)`id`\n");

    let mut bad_map = BTreeMap::new();
    bad_map.insert("OWO_BAD".into(), "line1\nexport PWN=1".into());
    assert!(format_env_exports(&bad_map, ExportFormat::Sh).is_err());
    assert!(format_env_exports(&bad_map, ExportFormat::Env).is_err());

    let eff = owo_config::EffectiveConfig::default();
    let built = build_env_map(&eff);
    assert_eq!(
        built.get("OWO_THEME_PRESET").map(String::as_str),
        Some("owo_brass")
    );
    assert_eq!(
        get_effective_key(&eff, "theme.preset")?,
        serde_json::json!("owo_brass")
    );
    Ok(())
}

#[test]
fn resolve_owo_home_follows_four_step_contract() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("home")?;
    let explicit = tmp.path.join("custom");
    // Step 1: explicit OWO_HOME wins
    assert_eq!(
        resolve_owo_home(Some(explicit.as_os_str()), Some(tmp.path.as_os_str())),
        Some(explicit)
    );
    // Step 4: neither ~/.owo nor ~/context exists -> falls back to ~/.owo
    assert_eq!(
        resolve_owo_home(None, Some(tmp.path.as_os_str())),
        Some(tmp.path.join(".owo"))
    );
    // Step 3: ~/context exists, ~/.owo does not -> ~/context
    fs::create_dir(tmp.path.join("context"))?;
    assert_eq!(
        resolve_owo_home(None, Some(tmp.path.as_os_str())),
        Some(tmp.path.join("context"))
    );
    // Step 2: ~/.owo exists -> wins over ~/context
    fs::create_dir(tmp.path.join(".owo"))?;
    assert_eq!(
        resolve_owo_home(None, Some(tmp.path.as_os_str())),
        Some(tmp.path.join(".owo"))
    );
    // Neither set -> None
    assert_eq!(resolve_owo_home(Some(OsStr::new("")), None), None);
    Ok(())
}

#[test]
fn parses_print_service_mcp_policy_and_enforces_const_invariants() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("print-pol")?;
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.print]
mode = "prompt-user"
require_touch_id = true

[profiles.slicer.services]
print = "read-only"
"#;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&tmp.path),
        policy_toml.as_bytes(),
    )?;

    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    assert!(eff.mcp_policy_valid);
    assert_eq!(
        eff.mcp_policy.effective_tier("print", None),
        PolicyTier::PromptUser
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("print", Some("slicer")),
        PolicyTier::ReadOnly
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("print", Some("unknown")),
        PolicyTier::Off
    );

    // Omitted [services.print] falls back to default_action.
    let fallback_policy = owo_config::McpPolicyConfig::fail_closed_all_off();
    assert_eq!(
        fallback_policy.effective_tier("print", None),
        PolicyTier::Off
    );

    // Unknown properties or invalid tiers on servicePolicy must be rejected by schema validation.
    for bad_line in ["mode = \"off\"", "unknown_flag = true"] {
        let toml = format!(
            "schema_version = 1\ndefault_action = \"deny\"\n[services.print]\n{bad_line}\n"
        );
        let res = parse_and_validate_toml(&ConfigFile::mcp_policy(), &toml);
        assert!(
            matches!(res, Err(ConfigError::SchemaViolation { .. })),
            "expected SchemaViolation for {bad_line}"
        );
    }

    Ok(())
}

#[test]
fn mux_apps_round_trip_through_schema_store_and_lkg() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("muxapps")?;
    let mux_toml = r#"
schema_version = 1

[local]
scrollback_lines = 5000

[mux.apps.editor]
title = "Code Editor"
command = "/Applications/Example Editor.app"
args = ["--new-window", "--profile=work"]
bundle_id = "com.example.editor"
app_name = "Example Editor"
folder = "Tools"
dock = true

[mux.apps.viewer]
title = "Log Viewer"
command = "~/bin/log-viewer"
dock = false
"#;
    parse_and_validate_toml(&ConfigFile::Component("mux".into()), mux_toml)?;
    write_atomic_secure(
        &ConfigFile::Component("mux".into()).path_in(&tmp.path),
        mux_toml.as_bytes(),
    )?;

    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    let mux = eff.mux().ok_or("expected mux config")?;
    assert_eq!(mux.apps().len(), 2);

    let editor = mux.apps().get("editor").ok_or("missing editor preset")?;
    assert_eq!(editor.title, "Code Editor");
    assert_eq!(editor.command, "/Applications/Example Editor.app");
    assert_eq!(editor.args, vec!["--new-window", "--profile=work"]);
    assert_eq!(editor.bundle_id.as_deref(), Some("com.example.editor"));
    assert_eq!(editor.app_name.as_deref(), Some("Example Editor"));
    assert_eq!(editor.folder.as_deref(), Some("Tools"));
    assert!(editor.dock);

    let viewer = mux.apps().get("viewer").ok_or("missing viewer preset")?;
    assert_eq!(viewer.title, "Log Viewer");
    assert_eq!(viewer.command, "~/bin/log-viewer");
    assert!(viewer.args.is_empty());
    assert!(!viewer.dock);

    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap = lkg.current()?;
    assert_eq!(snap.mux().as_ref().map(|m| m.apps().len()), Some(2));
    Ok(())
}

#[test]
fn mux_apps_rejects_shell_invocations_metacharacters_traversal_and_invalid_ids() {
    // 1. Direct & env-wrapped shell -c / --command invocations
    for (cmd, args) in [
        ("/bin/sh", vec!["-c", "echo pwn"]),
        ("/bin/bash", vec!["-lc", "id"]),
        ("/bin/zsh", vec!["--command", "whoami"]),
        ("/usr/bin/env", vec!["sh", "-c", "echo pwn"]),
        ("/usr/bin/env", vec!["-i", "FOO=1", "bash", "-c", "id"]),
        ("/usr/bin/env", vec!["env", "zsh", "-c", "id"]),
        ("/usr/bin/env", vec!["-S", "sh -c id"]),
        ("/usr/bin/env", vec!["-P", "/bin", "sh", "-c", "id"]),
        ("/usr/bin/env", vec!["-iu", "FOO", "/bin/sh", "-c", "id"]),
    ] {
        let preset = MuxAppPreset {
            title: "Shell Attempt".into(),
            command: cmd.into(),
            args: args.into_iter().map(String::from).collect(),
            bundle_id: None,
            app_name: None,
            folder: None,
            dock: true,
        };
        assert!(
            validate_mux_app_preset("shell-bad", &preset).is_err(),
            "expected shell invocation rejection for {cmd}"
        );
    }

    // 2. Shell metacharacters, spaces in non-.app binaries, and .. traversal in command
    for bad_cmd in [
        "relative/bin",
        "/usr/bin/tool;id",
        "/usr/bin/tool|cat",
        "/usr/bin/tool&",
        "/usr/bin/$(whoami)",
        "/usr/bin/`id`",
        "/usr/bin/tool --flag",
        "/usr/bin/../bin/tool",
        "/Applications//Example.app",
        "/Applications/.app",
        "/Applications/Bad -Flag.app",
    ] {
        let toml = format!(
            "schema_version = 1\n[mux.apps.bad]\ntitle = \"Bad\"\ncommand = \"{bad_cmd}\"\n"
        );
        assert!(
            parse_and_validate_toml(&ConfigFile::Component("mux".into()), &toml).is_err(),
            "expected command rejection for {bad_cmd}"
        );
    }

    // 3. Args are argv-only (never shell-interpreted): schema-legal args must load.
    for ok_arg in [
        "foo;bar",
        "--url=https://example.invalid/?a=1&b=2",
        "out>file",
        "../relative",
        "a\\tb",
    ] {
        let toml = format!(
            "schema_version = 1\n[mux.apps.ok]\ntitle = \"Ok\"\ncommand = \"/usr/local/bin/tool\"\nargs = [\"{ok_arg}\"]\n"
        );
        assert!(
            parse_and_validate_toml(&ConfigFile::Component("mux".into()), &toml).is_ok(),
            "expected argv arg acceptance for {ok_arg}"
        );
    }

    // 3b. Multibyte command paths are validated without panicking.
    for cmd in ["/€ab", "/€€", "/ab€€"] {
        let preset = MuxAppPreset {
            title: "Unicode".into(),
            command: cmd.into(),
            args: Vec::new(),
            bundle_id: None,
            app_name: None,
            folder: None,
            dock: true,
        };
        assert!(
            validate_mux_app_preset("unicode", &preset).is_ok(),
            "expected multibyte command acceptance for {cmd}"
        );
    }

    // 4. Invalid preset IDs and unknown fields
    for bad_id in [
        "BadUpper",
        ".hidden",
        "..",
        "-leading",
        "has.dot",
        "has space",
    ] {
        let preset = MuxAppPreset {
            title: "Valid".into(),
            command: "/usr/local/bin/tool".into(),
            args: Vec::new(),
            bundle_id: None,
            app_name: None,
            folder: None,
            dock: true,
        };
        assert!(
            validate_mux_app_preset(bad_id, &preset).is_err(),
            "expected invalid id rejection for {bad_id}"
        );
    }

    let unknown_field = "schema_version = 1\n[mux.apps.ok]\ntitle = \"Ok\"\ncommand = \"/usr/local/bin/tool\"\nextra = true\n";
    assert!(matches!(
        parse_and_validate_toml(&ConfigFile::Component("mux".into()), unknown_field),
        Err(ConfigError::SchemaViolation { .. })
    ));
}

#[test]
fn mux_apps_atomic_upsert_and_remove_preserves_comments_and_siblings() -> Result<(), Box<dyn Error>>
{
    let tmp = TempDir::new("muxedit")?;
    let mux_path = ConfigFile::Component("mux".into()).path_in(&tmp.path);
    let initial = "# Mux config header\nschema_version = 1\n\n[local]\n# Keep local comment\nscrollback_lines = 8000\n";
    write_atomic_secure(&mux_path, initial.as_bytes())?;

    let preset = MuxAppPreset {
        title: "Inspector".into(),
        command: "/Applications/Example Inspector.app".into(),
        args: vec!["--readonly".into()],
        bundle_id: Some("com.example.inspector".into()),
        app_name: Some("Example Inspector".into()),
        folder: Some("Utilities".into()),
        dock: true,
    };
    upsert_mux_app(&tmp.path, "inspector", &preset)?;

    let after_upsert = fs::read_to_string(&mux_path)?;
    assert!(after_upsert.contains("# Mux config header"));
    assert!(after_upsert.contains("# Keep local comment"));
    assert!(after_upsert.contains("scrollback_lines = 8000"));
    assert!(after_upsert.contains("[mux.apps.inspector]"));

    let mode = fs::symlink_metadata(&mux_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Invalid preset fails BEFORE touching disk
    let bad = MuxAppPreset {
        title: "Broken".into(),
        command: "/bin/sh".into(),
        args: vec!["-c".into(), "id".into()],
        bundle_id: None,
        app_name: None,
        folder: None,
        dock: true,
    };
    assert!(upsert_mux_app(&tmp.path, "broken", &bad).is_err());
    assert_eq!(fs::read_to_string(&mux_path)?, after_upsert);

    // Update existing preset (clear optional fields and toggle dock)
    let updated = MuxAppPreset {
        title: "Inspector Updated".into(),
        command: "/usr/local/bin/inspector".into(),
        args: Vec::new(),
        bundle_id: None,
        app_name: None,
        folder: None,
        dock: false,
    };
    upsert_mux_app(&tmp.path, "inspector", &updated)?;
    let (eff, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    let loaded = eff
        .mux()
        .ok_or("expected mux config")?
        .apps()
        .get("inspector")
        .cloned()
        .ok_or("expected updated inspector preset")?;
    assert_eq!(loaded, updated);

    // Remove preset and confirm siblings + comments survive
    remove_mux_app(&tmp.path, "inspector")?;
    let after_remove = fs::read_to_string(&mux_path)?;
    assert!(after_remove.contains("# Mux config header"));
    assert!(after_remove.contains("# Keep local comment"));
    assert!(after_remove.contains("scrollback_lines = 8000"));
    assert!(!after_remove.contains("inspector"));
    assert_eq!(
        fs::symlink_metadata(&mux_path)?.permissions().mode() & 0o777,
        0o600
    );

    // Removing a missing preset fails closed
    assert!(matches!(
        remove_mux_app(&tmp.path, "inspector"),
        Err(ConfigError::InvalidKey(_))
    ));
    Ok(())
}

#[test]
fn concurrent_mux_writes_preserve_all_presets_and_keys() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("muxrace")?;
    let mux_path = ConfigFile::Component("mux".into()).path_in(&tmp.path);
    write_atomic_secure(&mux_path, b"schema_version = 1\n")?;

    let preset_count = 12usize;
    let total_workers = preset_count + 2;
    let barrier = Arc::new(Barrier::new(total_workers));
    let mut handles = Vec::with_capacity(total_workers);

    for i in 0..preset_count {
        let dir = tmp.path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<(), ConfigError> {
            let preset = MuxAppPreset {
                title: format!("App {i}"),
                command: format!("/usr/local/bin/tool-{i}"),
                args: vec![format!("--id={i}")],
                bundle_id: None,
                app_name: None,
                folder: Some("Concurrent".into()),
                dock: true,
            };
            barrier.wait();
            upsert_mux_app(&dir, &format!("app-{i}"), &preset)?;
            Ok(())
        }));
    }

    {
        let dir = tmp.path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<(), ConfigError> {
            barrier.wait();
            set_config_key(
                &dir,
                &ConfigFile::Component("mux".into()),
                "local.scrollback_lines",
                "12000",
            )?;
            Ok(())
        }));
    }
    {
        let dir = tmp.path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<(), ConfigError> {
            barrier.wait();
            set_config_key(
                &dir,
                &ConfigFile::Component("mux".into()),
                "ui.sidebar_width_px",
                "300",
            )?;
            Ok(())
        }));
    }

    for handle in handles {
        let res = handle
            .join()
            .map_err(|_| "concurrent mux write worker panicked")?;
        res?;
    }

    let (eff, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    let mux = eff.mux().ok_or("expected mux config")?;
    for i in 0..preset_count {
        let id = format!("app-{i}");
        assert!(
            mux.apps().contains_key(&id),
            "lost preset '{id}' during concurrent writes (present: {:?})",
            mux.apps().keys().collect::<Vec<_>>()
        );
    }
    assert_eq!(
        get_effective_key(&eff, "mux.local.scrollback_lines")?,
        serde_json::json!(12_000)
    );
    assert_eq!(
        get_effective_key(&eff, "mux.ui.sidebar_width_px")?,
        serde_json::json!(300)
    );

    // Concurrent remove_mux_app + upsert_mux_app must neither resurrect removed presets nor drop new ones.
    let remove_count = 6usize;
    let add_count = 6usize;
    let barrier2 = Arc::new(Barrier::new(remove_count + add_count));
    let mut handles2 = Vec::with_capacity(remove_count + add_count);

    for i in 0..remove_count {
        let dir = tmp.path.clone();
        let barrier = Arc::clone(&barrier2);
        handles2.push(thread::spawn(move || -> Result<(), ConfigError> {
            barrier.wait();
            remove_mux_app(&dir, &format!("app-{i}"))?;
            Ok(())
        }));
    }
    for i in 0..add_count {
        let dir = tmp.path.clone();
        let barrier = Arc::clone(&barrier2);
        handles2.push(thread::spawn(move || -> Result<(), ConfigError> {
            let preset = MuxAppPreset {
                title: format!("Keep {i}"),
                command: format!("/usr/local/bin/keep-{i}"),
                args: Vec::new(),
                bundle_id: None,
                app_name: None,
                folder: None,
                dock: false,
            };
            barrier.wait();
            upsert_mux_app(&dir, &format!("keep-{i}"), &preset)?;
            Ok(())
        }));
    }

    for handle in handles2 {
        let res = handle
            .join()
            .map_err(|_| "concurrent remove/upsert worker panicked")?;
        res?;
    }

    let (eff2, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    let mux2 = eff2.mux().ok_or("expected mux config after wave 2")?;
    for i in 0..remove_count {
        assert!(!mux2.apps().contains_key(&format!("app-{i}")));
    }
    for i in remove_count..preset_count {
        assert!(mux2.apps().contains_key(&format!("app-{i}")));
    }
    for i in 0..add_count {
        assert!(mux2.apps().contains_key(&format!("keep-{i}")));
    }
    Ok(())
}

#[test]
fn mux_toml_64kib_cap_enforced_on_all_write_paths() -> Result<(), Box<dyn Error>> {
    const MAX_MUX_BYTES: usize = 64 * 1024;
    let tmp = TempDir::new("muxcap")?;
    let mux_path = ConfigFile::Component("mux".into()).path_in(&tmp.path);

    let base = "schema_version = 1\n[local]\nscrollback_lines = 8000\n[mux.apps.seed]\ntitle = \"Seed\"\ncommand = \"/usr/local/bin/seed\"\ndock = true\n";
    let pad_len = MAX_MUX_BYTES - base.len() - 16;
    let near_limit = format!("# {}\n{base}", "a".repeat(pad_len));
    assert!(near_limit.len() < MAX_MUX_BYTES);
    write_atomic_secure(&mux_path, near_limit.as_bytes())?;

    // set_config_key on ConfigFile::Component("mux".into()) must enforce the 64 KiB cap before touching disk.
    let set_err = set_config_key(
        &tmp.path,
        &ConfigFile::Component("mux".into()),
        "local.default_cwd",
        "/opt/example/this/path/pushes/mux/toml/past/64kib",
    );
    assert!(
        matches!(
            set_err,
            Err(ConfigError::FileTooLarge {
                max_bytes: MAX_MUX_BYTES,
                ..
            })
        ),
        "expected FileTooLarge on set_config_key(Mux), got: {set_err:?}"
    );
    assert_eq!(fs::read_to_string(&mux_path)?, near_limit);

    // upsert_mux_app must also enforce the 64 KiB cap.
    let overflow_preset = MuxAppPreset {
        title: "Overflow".into(),
        command: "/usr/local/bin/overflow".into(),
        args: Vec::new(),
        bundle_id: None,
        app_name: None,
        folder: None,
        dock: true,
    };
    let upsert_err = upsert_mux_app(&tmp.path, "overflow", &overflow_preset);
    assert!(
        matches!(
            upsert_err,
            Err(ConfigError::FileTooLarge {
                max_bytes: MAX_MUX_BYTES,
                ..
            })
        ),
        "expected FileTooLarge on upsert_mux_app, got: {upsert_err:?}"
    );
    assert_eq!(fs::read_to_string(&mux_path)?, near_limit);

    // remove_mux_app must refuse to write a > 64 KiB mux.toml if the post-removal file still exceeds 64 KiB.
    let oversized = format!(
        "# {}\n{base}[mux.apps.tiny]\ntitle = \"T\"\ncommand = \"/usr/local/bin/t\"\ndock = true\n",
        "b".repeat(MAX_MUX_BYTES + 256)
    );
    write_atomic_secure(&mux_path, oversized.as_bytes())?;
    let remove_err = remove_mux_app(&tmp.path, "tiny");
    assert!(
        matches!(
            remove_err,
            Err(ConfigError::FileTooLarge {
                max_bytes: MAX_MUX_BYTES,
                ..
            })
        ),
        "expected FileTooLarge on remove_mux_app, got: {remove_err:?}"
    );
    assert_eq!(fs::read_to_string(&mux_path)?, oversized);

    // Non-mux config files (e.g. owo.toml) remain governed by MAX_CONFIG_FILE_BYTES (1 MiB), not 64 KiB.
    let owo_path = ConfigFile::owo().path_in(&tmp.path);
    let large_owo = format!(
        "# {}\nschema_version = 1\n",
        "c".repeat(MAX_MUX_BYTES + 1024)
    );
    write_atomic_secure(&owo_path, large_owo.as_bytes())?;
    set_config_key(&tmp.path, &ConfigFile::owo(), "theme.preset", "midnight")?;
    Ok(())
}

#[test]
fn mux_apps_rejects_python_and_osascript_inline_exec_but_allows_scripts() {
    // Direct, flag-clustered, attached, and env-wrapped inline code execution must be rejected.
    for (cmd, args) in [
        ("/usr/bin/python3", vec!["-c", "import os; os.system('id')"]),
        ("/opt/homebrew/bin/python", vec!["-c", "print(1)"]),
        ("/opt/homebrew/bin/python3.12", vec!["-uc", "print(1)"]),
        ("/opt/homebrew/bin/python3.13t", vec!["-cprint(1)"]),
        ("/usr/bin/python2.7", vec!["-Bc", "print 1"]),
        ("/usr/bin/pythonw3", vec!["-c", "print(1)"]),
        ("/usr/bin/env", vec!["-Spython3 -c id"]),
        (
            "/usr/bin/osascript",
            vec!["-e", "do shell script \"whoami\""],
        ),
        (
            "/usr/bin/osascript",
            vec!["-l", "JavaScript", "-e", "ObjC.import('stdlib')"],
        ),
        ("/usr/bin/osascript", vec!["-se", "beep"]),
        ("/usr/bin/osascript", vec!["-ebeep"]),
        ("/usr/bin/env", vec!["python3", "-c", "print(1)"]),
        (
            "/usr/bin/env",
            vec!["-i", "FOO=1", "python3.12", "-uc", "print(1)"],
        ),
        (
            "/usr/bin/env",
            vec!["osascript", "-e", "do shell script \"id\""],
        ),
        ("/usr/bin/env", vec!["/usr/bin/osascript", "-se", "beep"]),
    ] {
        let preset = MuxAppPreset {
            title: "Inline Script Attempt".into(),
            command: cmd.into(),
            args: args.into_iter().map(String::from).collect(),
            bundle_id: None,
            app_name: None,
            folder: None,
            dock: true,
        };
        assert!(
            validate_mux_app_preset("inline-bad", &preset).is_err(),
            "expected inline interpreter rejection for {cmd} {:?}",
            preset.args
        );
    }

    // Legitimate script-file and module invocations must remain accepted.
    for (cmd, args) in [
        ("/usr/bin/python3", vec!["/usr/local/share/app/main.py"]),
        (
            "/opt/homebrew/bin/python3.12",
            vec!["-u", "/usr/local/share/app/main.py", "--config", "app.toml"],
        ),
        ("/opt/homebrew/bin/python3", vec!["-m", "my_gui_app"]),
        (
            "/usr/bin/osascript",
            vec!["/usr/local/share/app/launch.scpt"],
        ),
        (
            "/usr/bin/osascript",
            vec!["-s", "e", "/usr/local/share/app/launch.scpt"],
        ),
        (
            "/usr/bin/env",
            vec!["python3", "/usr/local/share/app/main.py"],
        ),
    ] {
        let preset = MuxAppPreset {
            title: "Legitimate Script".into(),
            command: cmd.into(),
            args: args.into_iter().map(String::from).collect(),
            bundle_id: None,
            app_name: None,
            folder: None,
            dock: true,
        };
        assert!(
            validate_mux_app_preset("script-ok", &preset).is_ok(),
            "expected script invocation acceptance for {cmd} {:?}",
            preset.args
        );
    }
}

#[test]
fn validates_maker_toml_schema_and_loads_effective_and_lkg() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("maker-cfg")?;

    // ConfigFile::from_name and metadata recognize maker.toml.
    assert_eq!(
        ConfigFile::from_name("maker"),
        Some(ConfigFile::Component("maker".into()))
    );
    assert_eq!(
        ConfigFile::from_name("maker.toml"),
        Some(ConfigFile::Component("maker".into()))
    );
    assert_eq!(
        ConfigFile::Component("maker".into()).filename(),
        "maker.toml"
    );
    assert_eq!(ConfigFile::Component("maker".into()).short_name(), "maker");
    assert!(owo_config::has_schema_for(&ConfigFile::Component(
        "maker".into()
    )));

    // Absent maker.toml leaves EffectiveConfig.maker = None.
    let store = ConfigStore::new(&tmp.path);
    let (eff_absent, _) = store.load_strict(None)?;
    assert!(eff_absent.maker().is_none());

    // Minimal valid maker.toml populates ADR-0014 defaults.
    let minimal_toml = "schema_version = 1\n";
    let maker_path = ConfigFile::Component("maker".into()).path_in(&tmp.path);
    write_atomic_secure(&maker_path, minimal_toml.as_bytes())?;
    let (eff_min, _) = store.load_strict(None)?;
    let maker_min = eff_min.maker().ok_or("expected maker config loaded")?;
    assert_eq!(maker_min.schema_version, 1);
    assert!(maker_min.local_only);
    assert_eq!(
        maker_min.control_socket_path,
        "~/Library/Application Support/owo/maker/control.sock"
    );
    assert!(maker_min.mcad.enabled);
    assert_eq!(maker_min.mcad.engine, "build123d");
    assert!(maker_min.ecad.enabled);
    assert_eq!(maker_min.ecad.engine, "kicad");
    assert!(maker_min.blender.enabled);
    assert!(maker_min.blender.metal_gpu);
    assert!(maker_min.dfm.enabled);
    assert!(!maker_min.dfm.allow_cloud_upload);
    assert!(eff_min.loaded_files.iter().any(|f| f == "maker.toml"));

    // Full valid maker.toml round-trips through LkgConfigStore.
    let full_toml = r#"
schema_version = 1
local_only = true
control_socket_path = "/tmp/owo-maker-test/control.sock"

[mcad]
enabled = true
engine = "build123d"

[ecad]
enabled = false
engine = "kicad"

[blender]
enabled = true
metal_gpu = false

[dfm]
enabled = true
allow_cloud_upload = false
"#;
    write_atomic_secure(&maker_path, full_toml.as_bytes())?;
    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap = lkg.current()?;
    let maker_full = snap.maker().ok_or("expected LKG maker config")?;
    assert_eq!(
        maker_full.control_socket_path,
        "/tmp/owo-maker-test/control.sock"
    );
    assert!(!maker_full.ecad.enabled);
    assert!(!maker_full.blender.metal_gpu);

    // Invalid edit retains LKG maker config and emits a diagnostic.
    write_atomic_secure(&maker_path, b"schema_version = 1\nlocal_only = false\n")?;
    let _ = lkg.reload()?;
    let after_bad = lkg.current()?;
    assert_eq!(after_bad.maker(), Some(maker_full));
    assert!(lkg.diagnostics()?.iter().any(|d| d.file == "maker.toml"));

    // Reject schema violations: ADR-0014 consts, path traversal/double-slash/trailing-slash,
    // unknown engines, and unknown fields.
    for (label, bad_toml) in [
        (
            "local_only=false",
            "schema_version = 1\nlocal_only = false\n",
        ),
        (
            "dfm.allow_cloud_upload=true",
            "schema_version = 1\n[dfm]\nallow_cloud_upload = true\n",
        ),
        (
            "socket traversal ..",
            "schema_version = 1\ncontrol_socket_path = \"~/Library/../evil.sock\"\n",
        ),
        (
            "socket double slash //",
            "schema_version = 1\ncontrol_socket_path = \"/var//owo/control.sock\"\n",
        ),
        (
            "socket trailing slash",
            "schema_version = 1\ncontrol_socket_path = \"/var/owo/maker/\"\n",
        ),
        (
            "socket relative path",
            "schema_version = 1\ncontrol_socket_path = \"relative/control.sock\"\n",
        ),
        (
            "invalid mcad engine",
            "schema_version = 1\n[mcad]\nengine = \"fusion360\"\n",
        ),
        (
            "invalid ecad engine",
            "schema_version = 1\n[ecad]\nengine = \"altium\"\n",
        ),
        (
            "unknown field",
            "schema_version = 1\ncloud_endpoint = \"https://example.invalid\"\n",
        ),
    ] {
        let res = parse_and_validate_toml(&ConfigFile::Component("maker".into()), bad_toml);
        assert!(
            matches!(res, Err(ConfigError::SchemaViolation { .. })),
            "expected SchemaViolation for {label}, got {res:?}"
        );
    }

    Ok(())
}

#[test]
fn parses_maker_service_mcp_policy_and_enforces_const_invariants() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("maker-pol")?;
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.maker]
mode = "read-only"

[profiles.maker.services]
maker = "prompt-user"
print = "read-only"
"#;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&tmp.path),
        policy_toml.as_bytes(),
    )?;

    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    assert!(eff.mcp_policy_valid);
    assert_eq!(
        eff.mcp_policy.effective_tier("maker", None),
        PolicyTier::ReadOnly
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("maker", Some("maker")),
        PolicyTier::PromptUser
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("maker", Some("unknown")),
        PolicyTier::Off
    );

    // Omitted [services.maker] falls back to default_action.
    let fallback_policy = owo_config::McpPolicyConfig::fail_closed_all_off();
    assert_eq!(
        fallback_policy.effective_tier("maker", None),
        PolicyTier::Off
    );

    // Disallowed extra properties on maker servicePolicy must be rejected by schema validation.
    for bad_line in [
        "allow_cloud_upload = true",
        "allow_unapproved_writes = true",
    ] {
        let toml = format!(
            "schema_version = 1\ndefault_action = \"deny\"\n[services.maker]\nmode = \"read-only\"\n{bad_line}\n"
        );
        let res = parse_and_validate_toml(&ConfigFile::mcp_policy(), &toml);
        assert!(
            matches!(res, Err(ConfigError::SchemaViolation { .. })),
            "expected SchemaViolation for {bad_line}"
        );
    }

    Ok(())
}

#[test]
fn validates_macros_toml_schema_and_loads_effective_and_lkg() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("macros-cfg")?;

    // ConfigFile::from_name and metadata recognize macros.toml.
    assert_eq!(
        ConfigFile::from_name("macros"),
        Some(ConfigFile::Component("macros".into()))
    );
    assert_eq!(
        ConfigFile::from_name("macros.toml"),
        Some(ConfigFile::Component("macros".into()))
    );
    assert_eq!(
        ConfigFile::Component("macros".into()).filename(),
        "macros.toml"
    );
    assert_eq!(
        ConfigFile::Component("macros".into()).short_name(),
        "macros"
    );
    assert!(owo_config::has_schema_for(&ConfigFile::Component(
        "macros".into()
    )));

    // Absent macros.toml leaves EffectiveConfig.macros = None.
    let store = ConfigStore::new(&tmp.path);
    let (eff_absent, _) = store.load_strict(None)?;
    assert!(eff_absent.macros().is_none());

    // Minimal valid macros.toml populates schema defaults.
    let minimal_toml = "schema_version = 1\n";
    let macros_path = ConfigFile::Component("macros".into()).path_in(&tmp.path);
    write_atomic_secure(&macros_path, minimal_toml.as_bytes())?;
    let (eff_min, _) = store.load_strict(None)?;
    let macros_min = eff_min.macros().ok_or("expected macros config loaded")?;
    assert_eq!(macros_min.schema_version, 1);
    assert!(macros_min.macros.enabled);
    assert_eq!(macros_min.macros.keypad_profile, "owo-pad");
    assert_eq!(macros_min.macros.hop_hotkey, "F13");
    assert_eq!(macros_min.macros.mux_probe_timeout_ms, 500);
    assert_eq!(
        macros_min.macros.fallback_terminals,
        vec!["ghostty".to_string(), "iterm2".to_string()]
    );
    assert!(macros_min.macros.actions.is_empty());
    assert!(eff_min.loaded_files.iter().any(|f| f == "macros.toml"));

    // Full valid macros.toml with type, run, and script actions round-trips through LkgConfigStore.
    let full_toml = r#"
schema_version = 1

[macros]
enabled = true
keypad_profile = "wooting-uwu"
hop_hotkey = "F14"
mux_probe_timeout_ms = 250
fallback_terminals = ["iterm2", "terminal"]

[macros.actions.f16]
label = "Greet"
type = "hello world"

[macros.actions.f17]
label = "Status"
run = ["/usr/bin/env", "owo", "status"]

[macros.actions.macro_1]
label = "Custom script"
script = "~/bin/my-macro.sh"
"#;
    write_atomic_secure(&macros_path, full_toml.as_bytes())?;
    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap = lkg.current()?;
    let macros_full = snap.macros().ok_or("expected LKG macros config")?;
    assert_eq!(macros_full.macros.keypad_profile, "wooting-uwu");
    assert_eq!(macros_full.macros.hop_hotkey, "F14");
    assert_eq!(macros_full.macros.mux_probe_timeout_ms, 250);
    assert_eq!(
        macros_full.macros.actions.get("f16"),
        Some(&owo_config::MacroAction::Type {
            label: Some("Greet".into()),
            text: "hello world".into(),
        })
    );
    assert_eq!(
        macros_full.macros.actions.get("f17"),
        Some(&owo_config::MacroAction::Run {
            label: Some("Status".into()),
            run: vec!["/usr/bin/env".into(), "owo".into(), "status".into()],
        })
    );
    assert_eq!(
        macros_full.macros.actions.get("macro_1"),
        Some(&owo_config::MacroAction::Script {
            label: Some("Custom script".into()),
            script: "~/bin/my-macro.sh".into(),
        })
    );

    // Invalid edit retains LKG macros config and emits a diagnostic.
    write_atomic_secure(
        &macros_path,
        b"schema_version = 1\n[macros]\nkeypad_profile = \"invalid-pad\"\n",
    )?;
    let _ = lkg.reload()?;
    let after_bad = lkg.current()?;
    assert_eq!(after_bad.macros(), Some(macros_full));
    assert!(lkg.diagnostics()?.iter().any(|d| d.file == "macros.toml"));

    // Reject schema violations: invalid keypad_profile, out-of-range timeout, duplicate fallback,
    // invalid action key, multi-action oneOf violation, empty run array, unknown field.
    for (label, bad_toml) in [
        (
            "invalid keypad_profile",
            "schema_version = 1\n[macros]\nkeypad_profile = \"streamdeck\"\n",
        ),
        (
            "mux_probe_timeout_ms too low",
            "schema_version = 1\n[macros]\nmux_probe_timeout_ms = 10\n",
        ),
        (
            "duplicate fallback_terminals",
            "schema_version = 1\n[macros]\nfallback_terminals = [\"ghostty\", \"ghostty\"]\n",
        ),
        (
            "invalid action key",
            "schema_version = 1\n[macros.actions.f19]\ntype = \"nope\"\n",
        ),
        (
            "oneOf multiple action keys",
            "schema_version = 1\n[macros.actions.f16]\ntype = \"hi\"\nscript = \"~/a.sh\"\n",
        ),
        (
            "empty run array",
            "schema_version = 1\n[macros.actions.macro_2]\nrun = []\n",
        ),
        (
            "unknown field",
            "schema_version = 1\n[macros]\nextra_flag = true\n",
        ),
    ] {
        let res = parse_and_validate_toml(&ConfigFile::Component("macros".into()), bad_toml);
        assert!(
            matches!(res, Err(ConfigError::SchemaViolation { .. })),
            "expected SchemaViolation for {label}, got {res:?}"
        );
    }

    Ok(())
}

#[test]
fn validates_print_toml_schema_and_loads_effective_and_lkg() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("print-cfg")?;

    // ConfigFile::from_name and metadata recognize print.toml.
    assert_eq!(
        ConfigFile::from_name("print"),
        Some(ConfigFile::Component("print".into()))
    );
    assert_eq!(
        ConfigFile::from_name("print.toml"),
        Some(ConfigFile::Component("print".into()))
    );
    assert_eq!(
        ConfigFile::Component("print".into()).filename(),
        "print.toml"
    );
    assert_eq!(ConfigFile::Component("print".into()).short_name(), "print");
    assert!(owo_config::has_schema_for(&ConfigFile::Component(
        "print".into()
    )));

    // Absent print.toml leaves EffectiveConfig.print = None.
    let store = ConfigStore::new(&tmp.path);
    let (eff_absent, _) = store.load_strict(None)?;
    assert!(eff_absent.print().is_none());

    // Minimal valid print.toml populates schema defaults.
    let minimal_toml = "schema_version = 1\n";
    let print_path = ConfigFile::Component("print".into()).path_in(&tmp.path);
    write_atomic_secure(&print_path, minimal_toml.as_bytes())?;
    let (eff_min, _) = store.load_strict(None)?;
    let print_min = eff_min.print().ok_or("expected print config loaded")?;
    assert_eq!(print_min.schema_version, 1);
    assert!(print_min.safety.lan_only);
    assert!(!print_min.safety.allow_public_ips);
    assert!(print_min.safety.require_approval_for_physical_actions);
    assert_eq!(print_min.safety.approval_ttl_secs, 180);
    assert!(print_min.safety.require_live_bed_frame);
    assert_eq!(
        print_min.daemon.socket_path,
        "~/Library/Application Support/owo/print/control.sock"
    );
    assert_eq!(print_min.daemon.idle_timeout_secs, 600);
    assert_eq!(print_min.slicer.backend, "orca-slicer");
    assert!(!print_min.mux_bridge.enabled);
    assert_eq!(print_min.mux_bridge.mode, "per_printer");
    assert_eq!(print_min.mux_bridge.folder, "3D Print");
    assert!(print_min.printers.is_empty());
    assert!(eff_min.loaded_files.iter().any(|f| f == "print.toml"));

    // Full valid print.toml with LAN printer profile round-trips through LkgConfigStore.
    let full_toml = r#"
schema_version = 1
default_printer = "h2c_desk"

[safety]
lan_only = true
allow_public_ips = false
approval_ttl_secs = 120
require_live_bed_frame = true

[daemon]
idle_timeout_secs = 300
connect_timeout_ms = 2500

[slicer]
backend = "orca-slicer"
timeout_secs = 180

[mux_bridge]
enabled = true
mode = "fleet"
folder = "Printers"
debounce_ms = 500
reconnect_initial_ms = 500
reconnect_max_ms = 15000
socket_path = "~/Library/Application Support/owo/mux/control.sock"

[printers.h2c_desk]
label = "Bambu H2C"
lan_ip = "192.168.1.42"
serial = "01P00A123456789"
model = "bambu-h2c"
backend = "bambu-lan"
developer_mode = true
mqtt_port = 8883
ftps_port = 990
vortek_hotends = 6
ams_units = 2
keychain_account = "h2c_desk"
"#;
    write_atomic_secure(&print_path, full_toml.as_bytes())?;
    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap = lkg.current()?;
    let print_full = snap.print().ok_or("expected LKG print config")?;
    assert_eq!(print_full.default_printer.as_deref(), Some("h2c_desk"));
    assert!(print_full.mux_bridge.enabled);
    assert_eq!(print_full.mux_bridge.mode, "fleet");
    let h2c = print_full
        .printers
        .get("h2c_desk")
        .ok_or("expected h2c_desk printer profile")?;
    assert_eq!(h2c.lan_ip, "192.168.1.42");
    assert_eq!(h2c.model, "bambu-h2c");
    assert_eq!(h2c.vortek_hotends, Some(6));
    assert_eq!(h2c.ams_units, 2);

    // Invalid edit retains LKG print config and emits a diagnostic.
    write_atomic_secure(
        &print_path,
        b"schema_version = 1\n[safety]\nlan_only = false\n",
    )?;
    let _ = lkg.reload()?;
    let after_bad = lkg.current()?;
    assert_eq!(after_bad.print(), Some(print_full));
    assert!(lkg.diagnostics()?.iter().any(|d| d.file == "print.toml"));

    // Reject schema violations: LAN/approval const invariants, public IP, cloud metadata IP,
    // mux_bridge socket traversal, blank folder, unknown fields.
    for (label, bad_toml) in [
        (
            "safety.lan_only=false",
            "schema_version = 1\n[safety]\nlan_only = false\n",
        ),
        (
            "safety.allow_public_ips=true",
            "schema_version = 1\n[safety]\nallow_public_ips = true\n",
        ),
        (
            "safety.require_approval_for_physical_actions=false",
            "schema_version = 1\n[safety]\nrequire_approval_for_physical_actions = false\n",
        ),
        (
            "public lan_ip rejected",
            "schema_version = 1\n[printers.bad]\nlan_ip = \"8.8.8.8\"\nserial = \"ABCD1234\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\n",
        ),
        (
            "IMDS 169.254.169.254 rejected",
            "schema_version = 1\n[printers.imds]\nlan_ip = \"169.254.169.254\"\nserial = \"ABCD1234\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\n",
        ),
        (
            "mux_bridge socket traversal ..",
            "schema_version = 1\n[mux_bridge]\nsocket_path = \"~/Library/../evil.sock\"\n",
        ),
        (
            "mux_bridge blank folder",
            "schema_version = 1\n[mux_bridge]\nfolder = \"   \"\n",
        ),
        (
            "unknown field in printer profile",
            "schema_version = 1\n[printers.p1]\nlan_ip = \"10.0.0.5\"\nserial = \"ABCD1234\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\naccess_code = \"12345678\"\n",
        ),
    ] {
        let res = parse_and_validate_toml(&ConfigFile::Component("print".into()), bad_toml);
        assert!(
            matches!(res, Err(ConfigError::SchemaViolation { .. })),
            "expected SchemaViolation for {label}, got {res:?}"
        );
    }

    Ok(())
}

#[test]
fn parses_macros_service_mcp_policy_and_enforces_const_invariants() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("macros-pol")?;
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.macros]
mode = "read-only"

[profiles.dev.services]
macros = "prompt-user"
"#;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&tmp.path),
        policy_toml.as_bytes(),
    )?;

    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    assert!(eff.mcp_policy_valid);
    assert_eq!(
        eff.mcp_policy.effective_tier("macros", None),
        PolicyTier::ReadOnly
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("macros", Some("dev")),
        PolicyTier::PromptUser
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("macros", Some("unknown")),
        PolicyTier::Off
    );

    // Omitted [services.macros] falls back to default_action.
    let fallback_policy = owo_config::McpPolicyConfig::fail_closed_all_off();
    assert_eq!(
        fallback_policy.effective_tier("macros", None),
        PolicyTier::Off
    );

    // Disallowed extra properties on macros servicePolicy must be rejected by schema validation.
    for bad_line in [
        "allow_unapproved_writes = true",
        "allow_unapproved_exec = true",
    ] {
        let toml = format!(
            "schema_version = 1\ndefault_action = \"deny\"\n[services.macros]\nmode = \"read-only\"\n{bad_line}\n"
        );
        let res = parse_and_validate_toml(&ConfigFile::mcp_policy(), &toml);
        assert!(
            matches!(res, Err(ConfigError::SchemaViolation { .. })),
            "expected SchemaViolation for {bad_line}"
        );
    }

    Ok(())
}

#[test]
fn canonical_persona_suite_profiles_intersect_policy_and_fail_closed_on_unknown()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("persona-prof")?;
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"

[services.config]
mode = "read-only"

[services.harness]
mode = "read-only"

[services.mux]
mode = "read-only"

[services.macros]
mode = "read-only"

[services.maker]
mode = "read-only"

[services.print]
mode = "prompt-user"

[services.hardware]
mode = "allow"
"#;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&tmp.path),
        policy_toml.as_bytes(),
    )?;

    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    assert!(eff.mcp_policy_valid);

    // Built-in `dev`: control, config, harness, mux, speak, macros (strictly intersecting policy).
    assert_eq!(
        eff.mcp_policy.effective_tier("control", Some("dev")),
        PolicyTier::PromptUser
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("config", Some("dev")),
        PolicyTier::ReadOnly
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("harness", Some("dev")),
        PolicyTier::ReadOnly
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("mux", Some("dev")),
        PolicyTier::ReadOnly
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("macros", Some("dev")),
        PolicyTier::ReadOnly
    );
    // `speak` is omitted in policy (defaults to off) — `dev` must NEVER widen it.
    assert_eq!(
        eff.mcp_policy.effective_tier("speak", Some("dev")),
        PolicyTier::Off
    );
    // Services outside `dev` are masked to `off`.
    assert_eq!(
        eff.mcp_policy.effective_tier("maker", Some("dev")),
        PolicyTier::Off
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("print", Some("dev")),
        PolicyTier::Off
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("hardware", Some("dev")),
        PolicyTier::Off
    );

    // Built-in `maker`: maker, print only.
    assert_eq!(
        eff.mcp_policy.effective_tier("maker", Some("maker")),
        PolicyTier::ReadOnly
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("print", Some("maker")),
        PolicyTier::PromptUser
    );
    for svc in [
        "control", "config", "harness", "mux", "speak", "macros", "hardware",
    ] {
        assert_eq!(
            eff.mcp_policy.effective_tier(svc, Some("maker")),
            PolicyTier::Off,
            "maker profile must exclude {svc}"
        );
    }

    // Built-in `hardware`: hardware only.
    assert_eq!(
        eff.mcp_policy.effective_tier("hardware", Some("hardware")),
        PolicyTier::Allow
    );
    for svc in [
        "control", "config", "harness", "mux", "speak", "macros", "maker", "print",
    ] {
        assert_eq!(
            eff.mcp_policy.effective_tier(svc, Some("hardware")),
            PolicyTier::Off,
            "hardware profile must exclude {svc}"
        );
    }

    // Unknown profile fails closed to `off` for every service.
    for svc in [
        "control", "config", "harness", "mux", "speak", "macros", "maker", "print", "hardware",
    ] {
        assert_eq!(
            eff.mcp_policy.effective_tier(svc, Some("unknown")),
            PolicyTier::Off,
            "unknown profile must fail closed for {svc}"
        );
    }

    // Explicit `[profiles.dev]` narrows/overrides without leaking non-dev services.
    let override_toml = r#"
schema_version = 1
default_action = "deny"

[services.control]
mode = "prompt-user"

[services.config]
mode = "read-only"

[services.macros]
mode = "read-only"

[services.hardware]
mode = "allow"

[profiles.dev]
tool_denylist = ["owo_control_get_status"]

[profiles.dev.services]
control = "deny"
config = "allow"
"#;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&tmp.path),
        override_toml.as_bytes(),
    )?;
    let (eff2, _) = store.load_strict(None)?;
    assert_eq!(
        eff2.mcp_policy.effective_tier("control", Some("dev")),
        PolicyTier::Off
    );
    // `config` honors explicit profile override (`allow`) without hardcoded read-only cap.
    assert_eq!(
        eff2.mcp_policy.effective_tier("config", Some("dev")),
        PolicyTier::Allow
    );
    assert_eq!(
        eff2.mcp_policy.effective_tier("macros", Some("dev")),
        PolicyTier::ReadOnly
    );
    // `hardware` is not in canonical `dev` and not explicitly overridden -> remains `off`.
    assert_eq!(
        eff2.mcp_policy.effective_tier("hardware", Some("dev")),
        PolicyTier::Off
    );

    Ok(())
}

#[test]
fn owo_toml_updates_defaults_off_and_validates_strictly() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("updates-cfg")?;
    let store = ConfigStore::new(&tmp.path);

    // Defaults strictly to auto_check = false, auto_apply = false (Pillar 2 zero-background-network).
    let (eff_default, _) = store.load_strict(None)?;
    assert!(!eff_default.owo.updates.auto_check);
    assert!(!eff_default.owo.updates.auto_apply);

    // Explicit opt-in via set_config_key round-trips cleanly.
    set_config_key(&tmp.path, &ConfigFile::owo(), "updates.auto_check", "true")?;
    let (eff_opt_in, _) = store.load_strict(None)?;
    assert!(eff_opt_in.owo.updates.auto_check);
    assert!(!eff_opt_in.owo.updates.auto_apply);

    // Unknown key or non-boolean value in [updates] fails closed.
    assert!(matches!(
        parse_and_validate_toml(
            &ConfigFile::owo(),
            "schema_version = 1\n[updates]\nauto_check = \"yes\"\n"
        ),
        Err(ConfigError::SchemaViolation { .. })
    ));
    assert!(matches!(
        parse_and_validate_toml(
            &ConfigFile::owo(),
            "schema_version = 1\n[updates]\nchannel = \"nightly\"\n"
        ),
        Err(ConfigError::SchemaViolation { .. })
    ));

    Ok(())
}

#[test]
fn mux_dispatch_and_speak_legacy_socket_toggle_validate_and_load() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("dispatch-speak")?;
    let mux_toml = r#"
schema_version = 1

[dispatch]
default_host = "local"
default_agent = "claude"
helper_agent = "claude"
helper_model = "sonnet"
"#;
    let speak_toml = r#"
schema_version = 1
mux_control_socket_enabled = true

[meetings]
control_socket_enabled = true
"#;
    write_atomic_secure(
        &ConfigFile::Component("mux".into()).path_in(&tmp.path),
        mux_toml.as_bytes(),
    )?;
    write_atomic_secure(
        &ConfigFile::Component("speak".into()).path_in(&tmp.path),
        speak_toml.as_bytes(),
    )?;

    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    let mux = eff.mux().ok_or("expected mux config")?;
    assert_eq!(mux.dispatch["default_host"], "local");
    assert_eq!(mux.dispatch["default_agent"], "claude");
    assert_eq!(mux.dispatch["helper_agent"], "claude");
    assert_eq!(mux.dispatch["helper_model"], "sonnet");

    let speak = eff.speak().ok_or("expected speak config")?;
    assert_eq!(speak.mux_control_socket_enabled, Some(true));

    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap = lkg.current()?;
    assert!(lkg.diagnostics()?.is_empty());
    assert!(snap.mux().is_some());
    assert!(snap.speak().is_some());
    Ok(())
}

#[test]
fn bootstrap_ui_config_dir_bootstraps_policy_tightens_0644_migrates_schema_and_refuses_symlinks()
-> Result<(), Box<dyn Error>> {
    use owo_config::bootstrap_ui_config_dir;

    // 1. Fresh directory auto-bootstraps 0600 mcp-policy.toml with safe Pillar 2 + Pillar 6 defaults.
    let fresh = TempDir::new("ui-boot-fresh")?;
    let report = bootstrap_ui_config_dir(&fresh.path)?;
    assert!(report.created_mcp_policy);
    let policy_path = ConfigFile::mcp_policy().path_in(&fresh.path);
    let mode = fs::symlink_metadata(&policy_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let store = ConfigStore::new(&fresh.path);
    let (eff, _) = store.load_strict(None)?;
    assert!(eff.mcp_policy_valid);
    assert_eq!(eff.mcp_policy.default_action, PolicyTier::Allow);
    assert_eq!(
        eff.mcp_policy.effective_tier("control", None),
        PolicyTier::Allow
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("speak", None),
        PolicyTier::Allow
    );
    assert_eq!(
        eff.mcp_policy.effective_tier("print", None),
        PolicyTier::Allow
    );

    // Second run is a clean no-op.
    let report2 = bootstrap_ui_config_dir(&fresh.path)?;
    assert!(!report2.created_mcp_policy);
    assert!(!report2.tightened_dir);
    assert!(report2.tightened_files.is_empty());
    assert!(report2.migrated_schema_files.is_empty());

    // 2. Legacy 0755 dir + 0644 owo.toml missing schema_version + symlinked speak.toml.
    let legacy = TempDir::new("ui-boot-legacy")?;
    fs::set_permissions(&legacy.path, fs::Permissions::from_mode(0o755))?;
    let owo_path = ConfigFile::owo().path_in(&legacy.path);
    fs::write(&owo_path, "# user comment\n[theme]\npreset = \"nord\"\n")?;
    fs::set_permissions(&owo_path, fs::Permissions::from_mode(0o644))?;

    let outside = legacy.path.join("outside.toml");
    fs::write(&outside, "schema_version = 1\n")?;
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o644))?;
    let speak_link = ConfigFile::Component("speak".into()).path_in(&legacy.path);
    std::os::unix::fs::symlink(&outside, &speak_link)?;

    let leg_report = bootstrap_ui_config_dir(&legacy.path)?;
    assert!(leg_report.tightened_dir);
    assert!(leg_report.created_mcp_policy);
    assert!(leg_report.tightened_files.iter().any(|f| f == "owo.toml"));
    assert!(
        leg_report
            .migrated_schema_files
            .iter()
            .any(|f| f == "owo.toml")
    );
    assert_eq!(
        fs::symlink_metadata(&legacy.path)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&owo_path)?.permissions().mode() & 0o777,
        0o600
    );
    let migrated_owo = fs::read_to_string(&owo_path)?;
    assert!(migrated_owo.starts_with("schema_version = 1\n"));
    assert!(migrated_owo.contains("# user comment"));
    assert!(migrated_owo.contains("preset = \"nord\""));

    // Symlink target must NOT have been touched or chmod'd.
    assert_eq!(
        fs::symlink_metadata(&outside)?.permissions().mode() & 0o777,
        0o644
    );

    Ok(())
}

#[test]
fn policy_tier_default_open_and_deny_alias_serde() -> Result<(), Box<dyn Error>> {
    use owo_config::{ActionDecision, McpPolicyConfig};

    assert_eq!(PolicyTier::default(), PolicyTier::Allow);
    assert_eq!(PolicyTier::Off.as_str(), "deny");
    assert_eq!(PolicyTier::Allow.as_str(), "allow");

    // Both "deny" and legacy "off" deserialize to PolicyTier::Off; serializes canonically as "deny".
    assert_eq!(
        serde_json::from_str::<PolicyTier>("\"deny\"")?,
        PolicyTier::Off
    );
    assert_eq!(
        serde_json::from_str::<PolicyTier>("\"off\"")?,
        PolicyTier::Off
    );
    assert_eq!(serde_json::to_string(&PolicyTier::Off)?, "\"deny\"");

    // Minimal policy `{ schema_version = 1 }` defaults to Allow for every service including speak/config/harness.
    let minimal: McpPolicyConfig = serde_json::from_value(serde_json::json!({
        "schema_version": 1
    }))?;
    assert_eq!(minimal.default_action, PolicyTier::Allow);
    assert!(!minimal.immutable_via_mcp);
    for svc in [
        "control", "config", "harness", "mux", "speak", "hardware", "print", "custom",
    ] {
        assert_eq!(minimal.effective_tier(svc, None), PolicyTier::Allow);
    }

    // Per-action override precedence: deny > prompt-user > allow.
    let tmp = TempDir::new("action-prec")?;
    let policy_toml = r#"
schema_version = 1
default_action = "allow"

[actions]
owo_control_apply_update = "prompt-user"

[services.control]
mode = "allow"

[services.control.actions]
apply_update = "deny"
install_component = "prompt-user"

[profiles.dev.actions]
owo_control_install_component = "allow"
"#;
    write_atomic_secure(
        &ConfigFile::mcp_policy().path_in(&tmp.path),
        policy_toml.as_bytes(),
    )?;
    let store = ConfigStore::new(&tmp.path);
    let (eff, _) = store.load_strict(None)?;
    assert!(eff.mcp_policy_valid);
    // Stricter wins between top-level prompt-user and service-level deny -> Deny.
    assert_eq!(
        eff.mcp_policy
            .effective_action_override("control", "apply_update", None),
        Some(ActionDecision::Deny)
    );
    assert_eq!(
        eff.mcp_policy
            .effective_action_override("control", "install_component", None),
        Some(ActionDecision::PromptUser)
    );
    // Profile action overrides service/top-level action.
    assert_eq!(
        eff.mcp_policy
            .effective_action_override("control", "install_component", Some("dev")),
        Some(ActionDecision::Allow)
    );
    Ok(())
}

#[test]
fn lkg_hot_reload_transitions_absent_prompt_deny_corrupt_restored_allow()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("lkg-policy-sim")?;
    let policy_path = ConfigFile::mcp_policy().path_in(&tmp.path);
    let lkg = LkgConfigStore::new(&tmp.path, None);

    // 1. Absent -> default-open Allow, mcp_policy_valid = true.
    let s1 = lkg.current()?;
    assert!(s1.mcp_policy_valid);
    assert_eq!(
        s1.mcp_policy.effective_tier("control", None),
        PolicyTier::Allow
    );
    assert_eq!(
        s1.mcp_policy.effective_tier("hardware", None),
        PolicyTier::Allow
    );

    // 2. Opt-in prompt-user.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\n[services.control]\nmode = \"prompt-user\"\n",
    )?;
    lkg.reload()?;
    let s2 = lkg.current()?;
    assert!(s2.mcp_policy_valid);
    assert_eq!(
        s2.mcp_policy.effective_tier("control", None),
        PolicyTier::PromptUser
    );
    assert_eq!(
        s2.mcp_policy.effective_tier("hardware", None),
        PolicyTier::Allow
    );

    // 3. Opt-in deny.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"deny\"\n",
    )?;
    lkg.reload()?;
    let s3 = lkg.current()?;
    assert!(s3.mcp_policy_valid);
    assert_eq!(
        s3.mcp_policy.effective_tier("control", None),
        PolicyTier::Off
    );

    // 4. Corrupt TOML -> fail-closed all-off + mcp_policy_valid = false.
    write_atomic_secure(&policy_path, b"schema_version = [[[corrupt")?;
    lkg.reload()?;
    let s4 = lkg.current()?;
    assert!(!s4.mcp_policy_valid);
    assert_eq!(
        s4.mcp_policy.effective_tier("control", None),
        PolicyTier::Off
    );
    assert!(!lkg.diagnostics()?.is_empty());

    // 5. Restored allow -> Allow + mcp_policy_valid = true.
    write_atomic_secure(
        &policy_path,
        b"schema_version = 1\ndefault_action = \"allow\"\n",
    )?;
    lkg.reload()?;
    let s5 = lkg.current()?;
    assert!(s5.mcp_policy_valid);
    assert_eq!(
        s5.mcp_policy.effective_tier("control", None),
        PolicyTier::Allow
    );
    assert!(lkg.diagnostics()?.is_empty());

    Ok(())
}

#[test]
fn owo_config_validates_all_24_color_slots_ambient_presets_and_defaults()
-> Result<(), Box<dyn Error>> {
    use owo_config::{CANONICAL_AMBIENT_PRESETS, CANONICAL_COLOR_SLOTS, unset_config_key};

    let tmp = TempDir::new("ui_overhaul_slots")?;
    let owo_file = ConfigFile::owo();

    // 1. All 24 canonical color slots persist and validate cleanly.
    assert_eq!(CANONICAL_COLOR_SLOTS.len(), 24);
    for (idx, slot) in CANONICAL_COLOR_SLOTS.iter().enumerate() {
        let hex = format!("#{:02X}{:02X}{:02X}", (idx * 9) % 256, 0xA8, 0x6B);
        set_config_key(
            &tmp.path,
            &owo_file,
            &format!("theme.color_overrides.{slot}"),
            &hex,
        )?;
    }

    // 2. Unknown color slot and malformed hex fail closed against owo.schema.json.
    assert!(
        set_config_key(
            &tmp.path,
            &owo_file,
            "theme.color_overrides.unknown_slot",
            "#112233",
        )
        .is_err()
    );
    assert!(
        set_config_key(
            &tmp.path,
            &owo_file,
            "theme.color_overrides.canvas_bg",
            "not-a-hex",
        )
        .is_err()
    );

    // 3. All 6 canonical ambient presets validate; unknown preset fails closed.
    assert_eq!(CANONICAL_AMBIENT_PRESETS.len(), 6);
    for preset in CANONICAL_AMBIENT_PRESETS {
        set_config_key(&tmp.path, &owo_file, "theme.ambient_preset", preset)?;
    }
    assert!(set_config_key(&tmp.path, &owo_file, "theme.ambient_preset", "disco_ball").is_err());

    // 4. Canonical defaults.{default_coding_agent,default_model} persist and resolve.
    set_config_key(
        &tmp.path,
        &owo_file,
        "defaults.default_coding_agent",
        "claude --model opus",
    )?;
    set_config_key(
        &tmp.path,
        &owo_file,
        "defaults.default_model",
        "claude-opus-4-6",
    )?;

    let (eff, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    assert_eq!(eff.theme.color_overrides.len(), 24);
    assert_eq!(eff.theme.ambient_preset, "watchmaker_orbital_arcs");
    assert_eq!(
        eff.defaults.default_coding_agent.as_deref(),
        Some("claude --model opus")
    );
    assert_eq!(
        eff.defaults.default_model.as_deref(),
        Some("claude-opus-4-6")
    );
    assert_eq!(
        get_effective_key(&eff, "defaults.default_model")?,
        serde_json::json!("claude-opus-4-6")
    );

    // 5. unset_config_key removes one slot or clears the entire color_overrides table.
    unset_config_key(&tmp.path, &owo_file, "theme.color_overrides.canvas_bg")?;
    let (eff2, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    assert_eq!(eff2.theme.color_overrides.len(), 23);
    assert!(!eff2.theme.color_overrides.contains_key("canvas_bg"));

    unset_config_key(&tmp.path, &owo_file, "theme.color_overrides")?;
    let (eff3, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    assert!(eff3.theme.color_overrides.is_empty());

    Ok(())
}

#[test]
fn profile_overlay_merges_color_overrides_ambient_and_defaults() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("profile_ui_overhaul")?;
    let owo_path = ConfigFile::owo().path_in(&tmp.path);
    let raw = r##"schema_version = 1
active_profile = "studio"

[theme]
preset = "owo_brass"
ambient_preset = "harmonic_ribbons"

[theme.color_overrides]
canvas_bg = "#090A0D"
accent_primary = "#C8A86B"

[defaults]
default_coding_agent = "claude"
default_model = "claude-sonnet-4-5"

[profiles.studio.theme]
ambient_preset = "watchmaker_orbital_arcs"

[profiles.studio.theme.color_overrides]
accent_primary = "#88C0D0"

[profiles.studio.defaults]
default_model = "claude-opus-4-6"
"##;
    write_atomic_secure(&owo_path, raw.as_bytes())?;

    let (eff, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    assert_eq!(eff.active_profile, "studio");
    assert_eq!(eff.theme.ambient_preset, "watchmaker_orbital_arcs");
    assert_eq!(
        eff.theme
            .color_overrides
            .get("canvas_bg")
            .map(String::as_str),
        Some("#090A0D")
    );
    assert_eq!(
        eff.theme
            .color_overrides
            .get("accent_primary")
            .map(String::as_str),
        Some("#88C0D0")
    );
    assert_eq!(eff.defaults.default_coding_agent.as_deref(), Some("claude"));
    assert_eq!(
        eff.defaults.default_model.as_deref(),
        Some("claude-opus-4-6")
    );
    assert!(eff.defaults.lazy_start_coupled_driver);
    Ok(())
}

#[test]
fn defaults_lazy_start_coupled_driver_default_override_and_invalid() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("lazy_coupled_driver")?;
    let owo_path = ConfigFile::owo().path_in(&tmp.path);

    // 1. Missing field defaults to true.
    write_atomic_secure(&owo_path, b"schema_version = 1\n")?;
    let (eff, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    assert!(eff.defaults.lazy_start_coupled_driver);

    // 2. Explicit false is preserved across profile overlay that only overrides default_model.
    let raw = r#"schema_version = 1
active_profile = "dev"

[defaults]
default_coding_agent = "claude"
lazy_start_coupled_driver = false

[profiles.dev.defaults]
default_model = "claude-opus-4-6"
"#;
    write_atomic_secure(&owo_path, raw.as_bytes())?;
    let (eff_false, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    assert!(!eff_false.defaults.lazy_start_coupled_driver);
    assert_eq!(
        eff_false.defaults.default_model.as_deref(),
        Some("claude-opus-4-6")
    );

    // 3. Profile overlay can explicitly flip lazy_start_coupled_driver back to true.
    let raw_override = r#"schema_version = 1
active_profile = "dev"

[defaults]
lazy_start_coupled_driver = false

[profiles.dev.defaults]
lazy_start_coupled_driver = true
"#;
    write_atomic_secure(&owo_path, raw_override.as_bytes())?;
    let (eff_true, _) = ConfigStore::new(&tmp.path).load_strict(None)?;
    assert!(eff_true.defaults.lazy_start_coupled_driver);

    // 4. Non-boolean value fails schema validation.
    let invalid = "schema_version = 1\n\n[defaults]\nlazy_start_coupled_driver = \"yes\"\n";
    assert!(parse_and_validate_toml(&ConfigFile::owo(), invalid).is_err());

    Ok(())
}

#[test]
fn suites_config_parses_resolves_builtins_and_rejects_invalid() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("suites_cfg")?;
    let owo_path = ConfigFile::owo().path_in(&tmp.path);

    // 1. Valid custom suite + built-in override.
    let raw = r#"schema_version = 1

[suites.studio]
label = "Studio Bench"
sessions = ["terminal", "maker", "print"]
folder_name = "Studio"
workspace = "projects/studio"

[suites.game]
label = "Custom Game"
sessions = ["terminal", "engine"]
"#;
    write_atomic_secure(&owo_path, raw.as_bytes())?;
    let (eff, _) = ConfigStore::new(&tmp.path).load_strict(None)?;

    let studio = eff
        .resolve_suite("studio")
        .ok_or("expected custom suite 'studio'")?;
    assert_eq!(studio.label.as_deref(), Some("Studio Bench"));
    assert_eq!(studio.sessions, vec!["terminal", "maker", "print"]);
    assert_eq!(studio.folder_name.as_deref(), Some("Studio"));
    assert_eq!(studio.workspace.as_deref(), Some("projects/studio"));

    // Built-in override wins over default 'game' suite.
    let game = eff
        .resolve_suite("game")
        .ok_or("expected overridden suite 'game'")?;
    assert_eq!(game.label.as_deref(), Some("Custom Game"));
    assert_eq!(game.sessions, vec!["terminal", "engine"]);

    // Unconfigured built-ins still resolve.
    let hw = eff
        .resolve_suite("hardware")
        .ok_or("expected built-in suite 'hardware'")?;
    assert_eq!(hw.sessions, vec!["terminal", "hardware", "maker", "print"]);
    let print = eff
        .resolve_suite("print")
        .ok_or("expected built-in suite 'print'")?;
    assert_eq!(print.sessions, vec!["terminal", "print"]);
    assert!(eff.resolve_suite("unknown_suite").is_none());

    // 2. Invalid suite configs must fail schema validation.
    let invalid_cases = [
        // Missing required `sessions`.
        "schema_version = 1\n\n[suites.bad]\nlabel = \"No Sessions\"\n",
        // Empty `sessions`.
        "schema_version = 1\n\n[suites.bad]\nsessions = []\n",
        // Unknown session slug.
        "schema_version = 1\n\n[suites.bad]\nsessions = [\"terminal\", \"bogus\"]\n",
        // Invalid uppercase suite slug.
        "schema_version = 1\n\n[suites.BadSuite]\nsessions = [\"terminal\"]\n",
        // Workspace path traversal.
        "schema_version = 1\n\n[suites.bad]\nsessions = [\"terminal\"]\nworkspace = \"../secret\"\n",
        // Unknown field.
        "schema_version = 1\n\n[suites.bad]\nsessions = [\"terminal\"]\nextra = true\n",
    ];
    for case in invalid_cases {
        assert!(
            parse_and_validate_toml(&ConfigFile::owo(), case).is_err(),
            "expected schema validation error for:\n{case}"
        );
    }

    Ok(())
}
