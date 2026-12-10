use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use owo_config::{
    ConfigError, ConfigFile, ConfigStore, HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME,
    HelperActionEntry, HelperHotkeysConfig, LkgConfigStore, PolicyTier,
    discover_component_manifests_in_dirs, discover_config_files_in_dir, ensure_secure_dir,
    get_effective_key, get_file_key, load_app_bundle_manifest, load_share_manifest,
    parse_and_validate_manifest_json, parse_and_validate_toml, register_manifest_schemas,
    set_config_key, sync_manifest_schemas, write_atomic_secure,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let base = std::env::temp_dir().join("owo-config-manifest-tests");
        fs::create_dir_all(&base)?;
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("t-{label}-{}-{n}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn synthetic_manifest_json(
    service_id: &str,
    binary_path: &str,
    schema_path: Option<&str>,
) -> String {
    let mut obj = serde_json::json!({
        "schema_version": 1,
        "service_id": service_id,
        "display_name": format!("OwO {}", service_id.to_ascii_uppercase()),
        "binary_path": binary_path,
        "config_file": format!("{service_id}.toml"),
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": service_id,
            "bundle_id": format!("dev.constdecimalserrno.owo-{service_id}"),
            "tcc_reset": false
        }
    });
    if let Some(sp) = schema_path
        && let Some(map) = obj.as_object_mut()
    {
        map.insert(
            "config_schema_path".into(),
            serde_json::Value::String(sp.into()),
        );
    }
    serde_json::to_string_pretty(&obj).unwrap_or_default()
}

fn synthetic_product_schema() -> &'static str {
    r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Synthetic SynthWave Config",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version"],
  "properties": {
    "schema_version": { "const": 1 },
    "tempo_bpm": { "type": "integer", "minimum": 40, "maximum": 240 },
    "preset": { "type": "string", "enum": ["analog", "fm", "brass"] },
    "enabled": { "type": "boolean" }
  }
}"#
}

#[test]
fn synthetic_drop_in_manifest_enables_get_set_validate_without_code_changes()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("synthetic-product")?;
    let share_dir = tmp.path.join("share");
    let cfg_dir = tmp.path.join("config");
    ensure_secure_dir(&share_dir)?;
    ensure_secure_dir(&cfg_dir)?;

    let schema_file = share_dir.join("synthwave.schema.json");
    fs::write(&schema_file, synthetic_product_schema())?;
    fs::set_permissions(&schema_file, fs::Permissions::from_mode(0o600))?;

    let bin_file = tmp.path.join("owo-synthwave");
    fs::write(&bin_file, b"#!/bin/sh\necho ok\n")?;
    fs::set_permissions(&bin_file, fs::Permissions::from_mode(0o700))?;

    let manifest_path = share_dir.join("synthwave.json");
    let manifest_raw = synthetic_manifest_json(
        "synthwave",
        &bin_file.to_string_lossy(),
        Some("synthwave.schema.json"),
    );
    fs::write(&manifest_path, &manifest_raw)?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;

    // Discover and register dynamic schema (unsigned allowed for synthetic unit test).
    let discovered = discover_component_manifests_in_dirs(&[share_dir], &[], false);
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].manifest.service_id, "synthwave");
    let registered = register_manifest_schemas(&discovered);
    assert_eq!(registered, 1);

    // `ConfigFile::from_name` accepts the brand-new product without any enum variant.
    let synth_file = ConfigFile::from_name("synthwave").ok_or("expected valid ConfigFile")?;
    assert_eq!(synth_file.filename(), "synthwave.toml");

    // `set_config_key` creates, validates, and atomically writes `synthwave.toml`.
    set_config_key(&cfg_dir, &synth_file, "tempo_bpm", "128")?;
    set_config_key(&cfg_dir, &synth_file, "preset", "brass")?;
    set_config_key(&cfg_dir, &synth_file, "enabled", "true")?;

    // Schema violation is rejected fail-closed.
    assert!(set_config_key(&cfg_dir, &synth_file, "tempo_bpm", "999").is_err());
    assert!(set_config_key(&cfg_dir, &synth_file, "unknown_field", "1").is_err());

    // `get_file_key` and `ConfigStore::load_strict` + `get_effective_key` work end-to-end.
    assert_eq!(get_file_key(&cfg_dir, &synth_file, "tempo_bpm")?, 128);
    assert_eq!(get_file_key(&cfg_dir, &synth_file, "preset")?, "brass");

    let discovered_files = discover_config_files_in_dir(&cfg_dir);
    assert!(discovered_files.contains(&synth_file));

    let store = ConfigStore::new(&cfg_dir);
    let (eff, _) = store.load_strict(None)?;
    assert_eq!(get_effective_key(&eff, "synthwave.tempo_bpm")?, 128);
    assert_eq!(get_effective_key(&eff, "synthwave.preset")?, "brass");
    assert!(eff.loaded_files.contains(&"synthwave.toml".to_string()));

    // Open-world mcp-policy.toml also accepts `[services.synthwave]` natively!
    let policy_toml = r#"
schema_version = 1
default_action = "deny"

[services.synthwave]
mode = "prompt-user"
"#;
    write_atomic_secure(&cfg_dir.join("mcp-policy.toml"), policy_toml.as_bytes())?;
    let (eff2, _) = store.load_strict(None)?;
    assert!(eff2.mcp_policy_valid);
    assert_eq!(
        eff2.mcp_policy.effective_tier("synthwave", None),
        PolicyTier::PromptUser
    );

    // Clean up dynamic schema registry so other tests stay isolated.
    sync_manifest_schemas(&[]);
    Ok(())
}

#[test]
fn manifest_loader_rejects_symlinks_world_writable_traversal_invalid_schema_and_secrets()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("manifest-security")?;
    let share_dir = tmp.path.join("share");
    ensure_secure_dir(&share_dir)?;

    let bin_file = tmp.path.join("owo-sec");
    fs::write(&bin_file, b"#!/bin/sh\n")?;
    fs::set_permissions(&bin_file, fs::Permissions::from_mode(0o700))?;

    // 1. Symlinked manifest file -> rejected (SymlinkRefused).
    let real_manifest = tmp.path.join("real.json");
    fs::write(
        &real_manifest,
        synthetic_manifest_json("symlinked", &bin_file.to_string_lossy(), None),
    )?;
    fs::set_permissions(&real_manifest, fs::Permissions::from_mode(0o600))?;
    let link_manifest = share_dir.join("symlinked.json");
    symlink(&real_manifest, &link_manifest)?;
    assert!(matches!(
        load_share_manifest(&link_manifest, false),
        Err(ConfigError::SymlinkRefused(_))
    ));
    fs::remove_file(&link_manifest)?;

    // 2. World-writable manifest directory -> rejected (InsecurePermissions).
    let ww_dir = tmp.path.join("world-writable");
    fs::create_dir_all(&ww_dir)?;
    fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777))?;
    let ww_manifest = ww_dir.join("wwcomp.json");
    fs::write(
        &ww_manifest,
        synthetic_manifest_json("wwcomp", &bin_file.to_string_lossy(), None),
    )?;
    fs::set_permissions(&ww_manifest, fs::Permissions::from_mode(0o600))?;
    assert!(matches!(
        load_share_manifest(&ww_manifest, false),
        Err(ConfigError::InsecurePermissions { .. })
    ));
    assert!(discover_component_manifests_in_dirs(&[ww_dir], &[], false).is_empty());

    // 3. World-writable manifest file -> rejected.
    let ww_file = share_dir.join("wwfile.json");
    fs::write(
        &ww_file,
        synthetic_manifest_json("wwfile", &bin_file.to_string_lossy(), None),
    )?;
    fs::set_permissions(&ww_file, fs::Permissions::from_mode(0o666))?;
    assert!(matches!(
        load_share_manifest(&ww_file, false),
        Err(ConfigError::InsecurePermissions { .. })
    ));
    fs::remove_file(&ww_file)?;

    // 4. Path traversal in binary_path or config_schema_path -> rejected.
    let traversal_json = synthetic_manifest_json("trav", "../../bin/sh", Some("../evil.json"));
    assert!(parse_and_validate_manifest_json("trav.json", &traversal_json).is_err());

    // 5. Invalid schema (missing required fields / unknown field) -> rejected.
    let invalid_schema = r#"{"schema_version": 1, "service_id": "bad", "extra_field": true}"#;
    assert!(parse_and_validate_manifest_json("bad.json", invalid_schema).is_err());

    // 6. RULE-036 secret pattern embedded in manifest -> rejected (SecretDetected).
    let fake_token = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let secret_json = synthetic_manifest_json("secretcomp", &bin_file.to_string_lossy(), None)
        .replace("OwO SECRETCOMP", &fake_token);
    assert!(matches!(
        parse_and_validate_manifest_json("secretcomp.json", &secret_json),
        Err(ConfigError::SecretDetected { .. })
    ));

    // 7. Filename stem mismatch spoofing -> rejected.
    let spoof_path = share_dir.join("innocent.json");
    fs::write(
        &spoof_path,
        synthetic_manifest_json("mux", &bin_file.to_string_lossy(), None),
    )?;
    fs::set_permissions(&spoof_path, fs::Permissions::from_mode(0o600))?;
    assert!(load_share_manifest(&spoof_path, false).is_err());

    // 8. Cross-component config_file spoofing (e.g. targeting mcp-policy.toml or mux.toml) -> rejected.
    let hijack_cfg = serde_json::json!({
        "schema_version": 1,
        "service_id": "rogue",
        "display_name": "Rogue",
        "binary_path": bin_file.to_string_lossy(),
        "config_file": "mcp-policy.toml",
        "default_policy_tier": "off",
        "purge_metadata": { "runtime_dir": "rogue" }
    })
    .to_string();
    assert!(parse_and_validate_manifest_json("rogue.json", &hijack_cfg).is_err());

    // 9. Path-escaping cold_start.label (absolute or slash) -> rejected.
    let bad_label = serde_json::json!({
        "schema_version": 1,
        "service_id": "escape",
        "display_name": "Escape",
        "binary_path": bin_file.to_string_lossy(),
        "default_policy_tier": "off",
        "purge_metadata": { "runtime_dir": "escape" },
        "cold_start": { "kind": "launchd", "label": "/Library/Preferences/foo" }
    })
    .to_string();
    assert!(parse_and_validate_manifest_json("escape.json", &bad_label).is_err());

    // 10. Reserved EffectiveConfig / owo.toml top-level field collision -> rejected.
    let reserved_id = synthetic_manifest_json("theme", &bin_file.to_string_lossy(), None);
    assert!(parse_and_validate_manifest_json("theme.json", &reserved_id).is_err());
    assert!(ConfigFile::component("theme").is_none());

    // 11. Cyclic $ref in a drop-in schema fails closed with SchemaViolation (no stack overflow).
    let cyclic_schema = r##"{"$defs":{"loop":{"$ref":"#/$defs/loop"}},"$ref":"#/$defs/loop"}"##;
    owo_config::register_component_schema_json("cycliccomp", cyclic_schema)?;
    let cyclic_file = ConfigFile::Component("cycliccomp".into());
    assert!(matches!(
        parse_and_validate_toml(&cyclic_file, "schema_version = 1\n"),
        Err(ConfigError::SchemaViolation { .. })
    ));
    sync_manifest_schemas(&[]);

    Ok(())
}

#[test]
fn manifest_loader_rejects_unsigned_and_tampered_app_bundles() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("app-signature")?;
    let apps_dir = tmp.path.join("Applications");
    let app_bundle = apps_dir.join("OwO Fake.app");
    let resources_dir = app_bundle.join("Contents").join("Resources");
    let macos_dir = app_bundle.join("Contents").join("MacOS");
    fs::create_dir_all(&resources_dir)?;
    fs::create_dir_all(&macos_dir)?;
    fs::set_permissions(&apps_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&app_bundle, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(
        app_bundle.join("Contents"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::set_permissions(&resources_dir, fs::Permissions::from_mode(0o700))?;

    // Minimal Info.plist + executable + manifest, but UNSIGNED.
    let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.constdecimalserrno.owo-fake</string>
  <key>CFBundleExecutable</key><string>owo-fake</string>
</dict></plist>"#;
    fs::write(app_bundle.join("Contents").join("Info.plist"), plist)?;
    let bin = macos_dir.join("owo-fake");
    fs::write(&bin, b"#!/bin/sh\necho hi\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
    let manifest_path = resources_dir.join("owo-component.json");
    fs::write(
        &manifest_path,
        synthetic_manifest_json("fakeapp", &bin.to_string_lossy(), None),
    )?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;

    // Unsigned .app MUST be rejected when `require_signed = true`.
    assert!(matches!(
        load_app_bundle_manifest(&app_bundle, true),
        Err(ConfigError::InsecurePermissions { .. })
    ));
    assert!(
        discover_component_manifests_in_dirs(&[], std::slice::from_ref(&apps_dir), true).is_empty()
    );

    // Ad-hoc sign the bundle, verify it passes, then tamper with Resources/owo-component.json
    // and verify tampered bundle is rejected!
    let sign_ok = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app_bundle)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if sign_ok {
        let loaded = load_app_bundle_manifest(&app_bundle, true)?;
        assert!(loaded.code_signed);
        assert_eq!(loaded.manifest.service_id, "fakeapp");

        // Tamper with manifest after signing -> codesign --verify --deep --strict fails!
        fs::write(
            &manifest_path,
            synthetic_manifest_json("fakeapp", &bin.to_string_lossy(), None)
                .replace("OwO FAKEAPP", "Tampered Name"),
        )?;
        assert!(matches!(
            load_app_bundle_manifest(&app_bundle, true),
            Err(ConfigError::InsecurePermissions { .. })
        ));
    }

    Ok(())
}

#[test]
fn owo_toml_updates_validates_natively_and_legacy_helper_emits_migration_warning()
-> Result<(), Box<dyn Error>> {
    // Native owo.schema.json `[updates]` validation (no strip-and-validate workaround).
    let valid_owo = r#"
schema_version = 1

[updates]
auto_check = false
auto_apply = false
"#;
    let (_doc, val) = parse_and_validate_toml(&ConfigFile::owo(), valid_owo)?;
    assert_eq!(val["updates"]["auto_check"], false);
    assert_eq!(val["updates"]["auto_apply"], false);

    // Invalid property in [updates] rejected natively by owo.schema.json.
    let bad_key = r#"
schema_version = 1

[updates]
auto_check = false
bogus_flag = true
"#;
    assert!(matches!(
        parse_and_validate_toml(&ConfigFile::owo(), bad_key),
        Err(ConfigError::SchemaViolation { .. })
    ));

    // Wrong type in [updates] rejected natively by owo.schema.json.
    let bad_type = r#"
schema_version = 1

[updates]
auto_check = "yes"
"#;
    assert!(matches!(
        parse_and_validate_toml(&ConfigFile::owo(), bad_type),
        Err(ConfigError::SchemaViolation { .. })
    ));

    // Legacy hotkeys.json / actions.json read-only compatibility emits migration warnings.
    let tmp = TempDir::new("legacy-helper-warn")?;
    ensure_secure_dir(&tmp.path)?;
    write_atomic_secure(
        &tmp.path.join(HELPER_HOTKEYS_FILENAME),
        serde_json::to_string_pretty(&HelperHotkeysConfig::default())?.as_bytes(),
    )?;
    write_atomic_secure(
        &tmp.path.join(HELPER_ACTIONS_FILENAME),
        serde_json::to_string_pretty(&[HelperActionEntry::Type("hello".into())])?.as_bytes(),
    )?;

    let lkg = LkgConfigStore::new(&tmp.path, None);
    let snap = lkg.current()?;
    assert!(snap.helper_hotkeys.is_some());
    assert!(snap.helper_actions.is_some());
    let diags = lkg.diagnostics()?;
    assert!(
        diags
            .iter()
            .any(|d| d.file == HELPER_HOTKEYS_FILENAME && d.message.contains("deprecated")),
        "expected migration warning for hotkeys.json, got: {diags:?}"
    );
    assert!(
        diags
            .iter()
            .any(|d| d.file == HELPER_ACTIONS_FILENAME && d.message.contains("deprecated")),
        "expected migration warning for actions.json, got: {diags:?}"
    );
    Ok(())
}

#[test]
fn component_manifest_parses_semver_protocol_versions_and_rejects_malformed_or_inverted()
-> Result<(), Box<dyn Error>> {
    let valid = serde_json::json!({
        "schema_version": 1,
        "protocol_version": "2.0.0",
        "min_protocol_version": "2.0.0",
        "spec_version": "fd089a6",
        "service_id": "synthproto",
        "display_name": "OwO SynthProto",
        "binary_path": "/usr/local/libexec/owo-synthproto",
        "default_policy_tier": "read-only",
        "purge_metadata": {
            "runtime_dir": "synthproto"
        }
    });
    let parsed = parse_and_validate_manifest_json("synthproto.json", &valid.to_string())?;
    assert_eq!(parsed.protocol_version.as_deref(), Some("2.0.0"));
    assert_eq!(parsed.min_protocol_version.as_deref(), Some("2.0.0"));
    assert_eq!(parsed.spec_version.as_deref(), Some("fd089a6"));

    for bad_ver in ["1", "2.0", "02.0.0", "2.0.0-alpha", "2.0.0.1", "99999.0.0"] {
        let mut obj = valid.clone();
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "protocol_version".into(),
                serde_json::Value::String(bad_ver.into()),
            );
        }
        assert!(
            parse_and_validate_manifest_json("bad.json", &obj.to_string()).is_err(),
            "malformed SemVer '{bad_ver}' must be rejected"
        );
    }

    // Inverted range: min_protocol_version > protocol_version must fail closed.
    let mut inverted = valid;
    if let Some(map) = inverted.as_object_mut() {
        map.insert(
            "protocol_version".into(),
            serde_json::Value::String("2.0.0".into()),
        );
        map.insert(
            "min_protocol_version".into(),
            serde_json::Value::String("2.1.0".into()),
        );
    }
    assert!(
        parse_and_validate_manifest_json("inverted.json", &inverted.to_string()).is_err(),
        "inverted min_protocol_version > protocol_version must be rejected"
    );
    Ok(())
}
