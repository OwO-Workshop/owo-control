use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use owo_cli::doctor::{render_system_doctor_text, run_system_doctor};
use owo_cli::install::{
    InstallOptions, InstallPaths, SystemOps, UninstallOptions, lookup_component, run_install,
    run_uninstall, run_uninstall_with_manifests,
};
use owo_cli::ui_approvals::allowed_components;

fn make_temp_root(tag: &str) -> PathBuf {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("target").join("test-tmp"))
        .unwrap_or_else(|| PathBuf::from("target/test-tmp"));
    let unique = format!(
        "owo-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let dir = base.join(unique);
    let _ = fs::create_dir_all(&dir);
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    dir
}

fn setup_paths(root: &Path) -> InstallPaths {
    let home = root.join("home");
    let config_dir = home.join(".config").join("owo");
    let runtime_dir = home.join("Library").join("Application Support").join("owo");
    for d in [
        home.clone(),
        config_dir.clone(),
        runtime_dir.clone(),
        home.join("Applications"),
        home.join(".local").join("bin"),
        home.join(".cargo").join("bin"),
        home.join("Library").join("LaunchAgents"),
    ] {
        let _ = fs::create_dir_all(&d);
        let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
    }
    InstallPaths {
        home_dir: home.clone(),
        config_dir,
        runtime_dir,
        app_dirs: vec![home.join("Applications")],
        bin_dirs: vec![
            home.join(".local").join("bin"),
            home.join(".cargo").join("bin"),
        ],
        launch_agents_dir: home.join("Library").join("LaunchAgents"),
    }
}

#[derive(Debug, Clone)]
struct RecordingOps {
    events: Arc<Mutex<Vec<String>>>,
    fail_keychain_service: Option<String>,
    simulate_fetch_bytes: Option<Vec<u8>>,
    execute_fs: bool,
}

impl RecordingOps {
    fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
            fail_keychain_service: None,
            simulate_fetch_bytes: None,
            execute_fs: true,
        }
    }

    fn record(&self, event: String) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl SystemOps for RecordingOps {
    fn run_owo_fetch(&self, args: &[String]) -> Result<String, String> {
        self.record(format!("owo-fetch:{}", args.join(" ")));
        if let Some(bytes) = &self.simulate_fetch_bytes {
            // Write simulated verified artifact to the `--out` path passed to owo-fetch.
            if let Some(pos) = args.iter().position(|a| a == "--out")
                && let Some(out_path) = args.get(pos + 1)
            {
                fs::write(out_path, bytes).map_err(|e| format!("mock fetch write failed: {e}"))?;
            }
        }
        Ok("verified [air-gap-file]".to_string())
    }

    fn delete_keychain_service(&self, service: &str) -> Result<usize, String> {
        self.record(format!("keychain_delete:{service}"));
        if self.fail_keychain_service.as_deref() == Some(service) {
            return Err(format!("simulated keychain failure for {service}"));
        }
        Ok(1)
    }

    fn bootout_launch_agent(&self, uid: u32, label: &str) -> Result<(), String> {
        self.record(format!("launchctl_bootout:gui/{uid}/{label}"));
        Ok(())
    }

    fn reset_tcc(&self, bundle_id: &str) -> Result<(), String> {
        self.record(format!("tccutil_reset:{bundle_id}"));
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        self.record(format!("remove_file:{}", path.display()));
        if self.execute_fs && fs::symlink_metadata(path).is_ok() {
            fs::remove_file(path).map_err(|e| format!("remove_file failed: {e}"))?;
        }
        Ok(())
    }

    fn remove_dir_all(&self, path: &Path) -> Result<(), String> {
        self.record(format!("remove_dir_all:{}", path.display()));
        if self.execute_fs && fs::symlink_metadata(path).is_ok() {
            fs::remove_dir_all(path).map_err(|e| format!("remove_dir_all failed: {e}"))?;
        }
        Ok(())
    }

    fn rename_atomic(&self, from: &Path, to: &Path) -> Result<(), String> {
        self.record(format!(
            "rename_atomic:{}->{}",
            from.display(),
            to.display()
        ));
        if self.execute_fs {
            fs::rename(from, to).map_err(|e| format!("rename failed: {e}"))?;
        }
        Ok(())
    }

    fn current_uid(&self) -> u32 {
        501
    }
}

#[test]
fn component_catalog_covers_all_allowed_components_and_rejects_unknown() {
    for name in allowed_components() {
        assert!(
            lookup_component(&name).is_some(),
            "missing component spec for {name}"
        );
    }
    assert!(lookup_component("unknown-pkg").is_none());
    assert!(lookup_component("../owo-mux").is_none());
    assert!(lookup_component("").is_none());
}

#[test]
fn install_rejects_unknown_component_fail_closed() {
    let root = make_temp_root("install-unknown");
    let paths = setup_paths(&root);
    let ops = RecordingOps::new();

    let res = run_install(
        &InstallOptions {
            component: "not-an-owo-component".into(),
            from_file: Some(root.join("pkg.owo-pkg")),
            sha256: Some("a".repeat(64)),
            ..InstallOptions::default()
        },
        &paths,
        &ops,
    );
    assert!(res.is_err());
    assert!(
        ops.events().is_empty(),
        "must not invoke owo-fetch on invalid component"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn install_from_file_delegates_to_owo_fetch_and_commits_atomically() {
    let root = make_temp_root("install-airgap");
    let paths = setup_paths(&root);
    let pkg = root.join("owo-print.owo-pkg");
    let payload = b"verified-binary-payload";
    assert!(fs::write(&pkg, payload).is_ok());

    let mut ops = RecordingOps::new();
    ops.simulate_fetch_bytes = Some(payload.to_vec());

    let out_bin = paths.home_dir.join(".local").join("bin").join("owo-print");
    let res = run_install(
        &InstallOptions {
            component: "owo-print".into(),
            from_file: Some(pkg.clone()),
            sha256: Some("0".repeat(64)),
            output_path: Some(out_bin.clone()),
            ..InstallOptions::default()
        },
        &paths,
        &ops,
    );
    assert!(res.is_ok(), "expected install to succeed, got: {res:?}");
    let Ok(report) = res else {
        return;
    };
    assert_eq!(report.component, "owo-print");
    assert_eq!(report.zone_mode, "zone-b3-air-gap");
    assert_eq!(report.output_path, out_bin);
    assert_eq!(fs::read(&out_bin).ok().as_deref(), Some(payload.as_slice()));

    let events = ops.events();
    assert_eq!(events.len(), 2);
    assert!(events[0].starts_with("owo-fetch:"));
    assert!(events[0].contains("--from-file"));
    assert!(events[0].contains("--sha256"));
    assert!(events[1].starts_with("rename_atomic:"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn owo_room_offline_catalog_fallback_and_zone_b1_p2p_policy_passthrough() {
    let allowed = allowed_components();
    assert!(
        allowed.iter().any(|c| c == "owo-room"),
        "expected owo-room in allowed_components(): {allowed:?}"
    );

    let spec = lookup_component("owo-room");
    assert!(
        spec.is_some(),
        "expected offline fallback ComponentSpec for owo-room"
    );
    if let Some(spec) = spec {
        assert_eq!(spec.id, "owo-room");
        assert_eq!(spec.app_bundle_name, None);
        assert_eq!(spec.binary_names, vec!["owo-roomd".to_string()]);
        assert_eq!(spec.bundle_id, "dev.constdecimalserrno.owo-room");
        assert_eq!(
            spec.launchd_label.as_deref(),
            Some("dev.constdecimalserrno.owo-room")
        );
        assert_eq!(spec.overlay_toml.as_deref(), Some("room.toml"));
        assert_eq!(spec.runtime_subdir, "room");
        assert_eq!(spec.runtime_sockets, vec!["control.sock".to_string()]);
        assert!(
            spec.keychain_services
                .iter()
                .any(|k| k == "dev.constdecimalserrno.owo-room")
        );
        assert!(spec.keychain_services.iter().any(|k| k == "owo-room"));
    }

    let root = make_temp_root("install-owo-room");
    let paths = setup_paths(&root);
    let pkg = root.join("owo-roomd.owo-pkg");
    let payload = b"verified-owo-roomd-payload";
    assert!(fs::write(&pkg, payload).is_ok());

    let mut ops = RecordingOps::new();
    ops.simulate_fetch_bytes = Some(payload.to_vec());

    let res = run_install(
        &InstallOptions {
            component: "owo-room".into(),
            from_file: Some(pkg),
            sha256: Some("b".repeat(64)),
            entitlements_policy: Some("zone-b1-p2p".into()),
            ..InstallOptions::default()
        },
        &paths,
        &ops,
    );
    assert!(
        res.is_ok(),
        "expected owo-room install to succeed, got: {res:?}"
    );
    if let Ok(report) = res {
        assert_eq!(report.component, "owo-room");
        assert_eq!(report.zone_mode, "zone-b3-air-gap");
        assert_eq!(
            report.output_path,
            paths.home_dir.join(".local").join("bin").join("owo-roomd")
        );
        assert_eq!(
            fs::read(&report.output_path).ok().as_deref(),
            Some(payload.as_slice())
        );
    }

    let events = ops.events();
    assert_eq!(events.len(), 2);
    assert!(
        events[0].contains("--entitlements-policy zone-b1-p2p"),
        "expected --entitlements-policy zone-b1-p2p in fetch args: {}",
        events[0]
    );
    assert!(events[1].starts_with("rename_atomic:"));

    // Verify Install & Updates UI catalog lists owo-room.
    let app_js_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("app.js");
    let app_js = fs::read_to_string(&app_js_path).unwrap_or_default();
    assert!(
        app_js.contains("id: 'owo-room'"),
        "expected owo-room entry in crates/owo-cli/assets/app.js COMPONENTS"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn install_rejects_tmp_and_symlink_destinations() {
    let root = make_temp_root("install-unsafe");
    let paths = setup_paths(&root);
    let ops = RecordingOps::new();

    let tmp_res = run_install(
        &InstallOptions {
            component: "owo-print".into(),
            from_file: Some(root.join("pkg.owo-pkg")),
            sha256: Some("0".repeat(64)),
            output_path: Some(PathBuf::from("/tmp/owo-print")),
            ..InstallOptions::default()
        },
        &paths,
        &ops,
    );
    assert!(tmp_res.is_err());

    let real_target = root.join("real");
    let _ = fs::write(&real_target, b"x");
    let link_target = paths.home_dir.join(".local").join("bin").join("owo-print");
    let _ = symlink(&real_target, &link_target);

    let sym_res = run_install(
        &InstallOptions {
            component: "owo-print".into(),
            from_file: Some(root.join("pkg.owo-pkg")),
            sha256: Some("0".repeat(64)),
            output_path: Some(link_target),
            ..InstallOptions::default()
        },
        &paths,
        &ops,
    );
    assert!(sym_res.is_err());
    assert!(ops.events().is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uninstall_tier1_removes_app_and_plist_while_preserving_config_and_vaults() {
    let root = make_temp_root("uninstall-tier1");
    let paths = setup_paths(&root);
    let ops = RecordingOps::new();

    // Populate Tier-1 artifacts: .app bundle, LaunchAgent plist, runtime socket.
    let app_path = paths.home_dir.join("Applications").join("OwO Speak.app");
    assert!(fs::create_dir_all(app_path.join("Contents")).is_ok());
    let plist_path = paths
        .launch_agents_dir
        .join("dev.constdecimalserrno.owo-speak.plist");
    assert!(fs::write(&plist_path, b"<plist/>").is_ok());

    let speak_runtime = paths.runtime_dir.join("speak");
    assert!(fs::create_dir_all(&speak_runtime).is_ok());
    let sock_path = speak_runtime.join("control.sock");
    assert!(fs::write(&sock_path, b"").is_ok());

    // Populate preserved data: ~/.config/owo/speak.toml, owo.toml, and encrypted .owoe vault.
    let vault_path = speak_runtime.join("transcripts.owoe");
    assert!(fs::write(&vault_path, b"encrypted-aead-vault").is_ok());
    let speak_toml = paths.config_dir.join("speak.toml");
    assert!(fs::write(&speak_toml, b"[pill]\nenabled = true\n").is_ok());
    let owo_toml = paths.config_dir.join("owo.toml");
    assert!(fs::write(&owo_toml, b"[theme]\npreset = \"owo_brass\"\n").is_ok());

    let res = run_uninstall(
        &UninstallOptions {
            component: "owo-speak".into(),
            purge_data: false,
            dry_run: false,
            assume_yes: true,
            as_json: false,
        },
        &paths,
        &ops,
    );
    assert!(res.is_ok(), "tier-1 uninstall failed: {res:?}");
    let Ok(report) = res else {
        return;
    };
    assert_eq!(report.tier, 1);
    assert!(!app_path.exists(), ".app bundle should be removed");
    assert!(!plist_path.exists(), "LaunchAgent plist should be removed");
    assert!(!sock_path.exists(), "runtime socket should be removed");

    // Critical Tier-1 invariants: config and .owoe vaults MUST be preserved.
    assert!(
        vault_path.exists(),
        ".owoe vault MUST be preserved in Tier 1"
    );
    assert!(
        speak_toml.exists(),
        "speak.toml MUST be preserved in Tier 1"
    );
    assert!(owo_toml.exists(), "owo.toml MUST be preserved in Tier 1");

    let events = ops.events();
    assert!(
        !events.iter().any(|e| e.starts_with("keychain_delete:")),
        "Tier 1 must not delete Keychain keys"
    );
    assert!(
        !events.iter().any(|e| e.starts_with("tccutil_reset:")),
        "Tier 1 must not reset TCC"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uninstall_tier2_deletes_keychain_strictly_before_unlinking_files_then_resets_tcc() {
    let root = make_temp_root("uninstall-tier2-order");
    let paths = setup_paths(&root);
    let ops = RecordingOps::new();

    let app_path = paths.home_dir.join("Applications").join("OwO Speak.app");
    assert!(fs::create_dir_all(app_path.join("Contents")).is_ok());
    let plist_path = paths
        .launch_agents_dir
        .join("dev.constdecimalserrno.owo-speak.plist");
    assert!(fs::write(&plist_path, b"<plist/>").is_ok());

    let speak_runtime = paths.runtime_dir.join("speak");
    assert!(fs::create_dir_all(&speak_runtime).is_ok());
    let vault_path = speak_runtime.join("transcripts.owoe");
    assert!(fs::write(&vault_path, b"encrypted-aead-vault").is_ok());
    let speak_toml = paths.config_dir.join("speak.toml");
    assert!(fs::write(&speak_toml, b"[pill]\nenabled = true\n").is_ok());
    // Shared owo.toml belongs to owo-control, NOT owo-speak, so it stays intact.
    let owo_toml = paths.config_dir.join("owo.toml");
    assert!(fs::write(&owo_toml, b"[theme]\npreset = \"owo_brass\"\n").is_ok());

    let res = run_uninstall(
        &UninstallOptions {
            component: "owo-speak".into(),
            purge_data: true,
            dry_run: false,
            assume_yes: true,
            as_json: false,
        },
        &paths,
        &ops,
    );
    assert!(res.is_ok(), "tier-2 uninstall failed: {res:?}");
    let Ok(report) = res else {
        return;
    };
    assert_eq!(report.tier, 2);
    assert!(!app_path.exists());
    assert!(!plist_path.exists());
    assert!(
        !speak_runtime.exists(),
        "runtime dir and .owoe vault must be purged"
    );
    assert!(
        !speak_toml.exists(),
        "per-product overlay speak.toml must be purged"
    );
    assert!(
        owo_toml.exists(),
        "shared owo.toml must NOT be deleted when purging owo-speak"
    );

    let events = ops.events();
    let last_keychain_idx = events
        .iter()
        .rposition(|e| e.starts_with("keychain_delete:"))
        .unwrap_or(usize::MAX);
    let first_unlink_idx = events
        .iter()
        .position(|e| e.starts_with("remove_file:") || e.starts_with("remove_dir_all:"))
        .unwrap_or(0);
    let tcc_idx = events
        .iter()
        .position(|e| e == "tccutil_reset:dev.constdecimalserrno.owo-speak")
        .unwrap_or(0);

    assert!(
        last_keychain_idx < first_unlink_idx,
        "ALL Keychain crypto-shred calls must complete BEFORE any file/dir unlink! events={events:?}"
    );
    assert!(
        tcc_idx > first_unlink_idx,
        "TCC reset must happen after file removal! events={events:?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uninstall_tier2_aborts_before_disk_deletion_if_keychain_delete_fails() {
    let root = make_temp_root("uninstall-tier2-fail-closed");
    let paths = setup_paths(&root);
    let mut ops = RecordingOps::new();
    ops.fail_keychain_service = Some("dev.constdecimalserrno.owo-speak".into());

    let speak_runtime = paths.runtime_dir.join("speak");
    assert!(fs::create_dir_all(&speak_runtime).is_ok());
    let vault_path = speak_runtime.join("transcripts.owoe");
    assert!(fs::write(&vault_path, b"encrypted-aead-vault").is_ok());

    let res = run_uninstall(
        &UninstallOptions {
            component: "owo-speak".into(),
            purge_data: true,
            dry_run: false,
            assume_yes: true,
            as_json: false,
        },
        &paths,
        &ops,
    );
    assert!(
        res.is_err(),
        "must fail closed when Keychain crypto-shred fails"
    );
    assert!(
        vault_path.exists(),
        "disk data MUST NOT be touched if Keychain delete failed"
    );

    let events = ops.events();
    assert!(
        !events
            .iter()
            .any(|e| e.starts_with("remove_file:") || e.starts_with("remove_dir_all:")),
        "no unlink calls allowed after Keychain failure; events={events:?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uninstall_rejects_unknown_component_and_symlinks() {
    let root = make_temp_root("uninstall-invalid");
    let paths = setup_paths(&root);
    let ops = RecordingOps::new();

    let unknown = run_uninstall(
        &UninstallOptions {
            component: "bogus".into(),
            purge_data: false,
            dry_run: false,
            assume_yes: true,
            as_json: false,
        },
        &paths,
        &ops,
    );
    assert!(unknown.is_err());

    // Symlink at target binary must abort preflight before any deletion.
    let decoy = root.join("decoy");
    let _ = fs::write(&decoy, b"keep");
    let bin_link = paths.home_dir.join(".local").join("bin").join("owo-print");
    let _ = symlink(&decoy, &bin_link);

    let sym_res = run_uninstall_with_manifests(
        &UninstallOptions {
            component: "owo-print".into(),
            purge_data: true,
            dry_run: false,
            assume_yes: true,
            as_json: false,
        },
        &paths,
        &[],
        true,
        &ops,
    );
    assert!(sym_res.is_err());
    assert!(decoy.exists());
    assert!(
        ops.events().is_empty(),
        "preflight symlink rejection must happen before keychain/unlink"
    );

    // Symlink at intermediate `runtime_dir/<component>` must also abort Tier-1 preflight.
    let _ = fs::remove_file(&bin_link);
    let runtime_link = paths.runtime_dir.join("print");
    let _ = symlink(&decoy, &runtime_link);
    let tier1_sym = run_uninstall_with_manifests(
        &UninstallOptions {
            component: "owo-print".into(),
            purge_data: false,
            dry_run: false,
            assume_yes: true,
            as_json: false,
        },
        &paths,
        &[],
        true,
        &ops,
    );
    assert!(tier1_sym.is_err());
    assert!(ops.events().is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn top_level_doctor_aggregates_config_sockets_and_mcp_readonly() {
    let root = make_temp_root("doctor");
    let paths = setup_paths(&root);

    // Write valid 0600 owo.toml and mcp-policy.toml.
    let owo_toml = paths.config_dir.join("owo.toml");
    assert!(
        fs::write(
            &owo_toml,
            "schema_version = 1\n[theme]\npreset = \"owo_brass\"\n"
        )
        .is_ok()
    );
    let _ = fs::set_permissions(&owo_toml, fs::Permissions::from_mode(0o600));

    let policy_toml = paths.config_dir.join("mcp-policy.toml");
    assert!(
        fs::write(
            &policy_toml,
            "schema_version = 1\ndefault_action = \"deny\"\n"
        )
        .is_ok()
    );
    let _ = fs::set_permissions(&policy_toml, fs::Permissions::from_mode(0o600));

    let report = run_system_doctor(&paths.config_dir, &paths.runtime_dir, &paths.app_dirs);
    assert!(
        report.config.ok,
        "config errors: {:?}",
        report.config.errors
    );
    assert!(report.runtime_dir_ok);
    assert!(report.mcp.policy_valid);
    assert!(report.healthy);

    let text = render_system_doctor_text(&report);
    assert!(text.contains("OwO Doctor"));
    assert!(text.contains("HEALTHY"));
    assert!(text.contains("Config"));
    assert!(text.contains("MCP"));

    // Corrupting mcp-policy.toml causes top-level doctor to report unhealthy fail-closed.
    assert!(fs::write(&policy_toml, "not valid toml = [").is_ok());
    let bad = run_system_doctor(&paths.config_dir, &paths.runtime_dir, &paths.app_dirs);
    assert!(!bad.config.ok);
    assert!(!bad.mcp.policy_valid);
    assert!(!bad.healthy);
    assert!(!bad.recommendations.is_empty());

    // Dangling symlink at runtime_dir must be reported unhealthy (not treated as absent).
    let dangling_runtime = root.join("dangling-runtime");
    let _ = symlink(root.join("nonexistent-target"), &dangling_runtime);
    let dangling_report = run_system_doctor(&paths.config_dir, &dangling_runtime, &paths.app_dirs);
    assert!(!dangling_report.runtime_dir_ok);
    assert!(!dangling_report.healthy);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_binary_dispatches_install_uninstall_and_doctor() {
    let bin = env!("CARGO_BIN_EXE_owo");

    // `owo doctor --json` succeeds and outputs valid JSON.
    let doc = Command::new(bin).args(["doctor", "--json"]).output().ok();
    assert!(doc.is_some());
    if let Some(out) = doc {
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&out.stdout);
        assert!(parsed.is_ok(), "doctor --json must emit valid JSON");
    }

    // `owo install bogus` fails closed with non-zero exit.
    let bad_install = Command::new(bin).args(["install", "bogus"]).output().ok();
    assert!(bad_install.is_some_and(|o| !o.status.success()));

    // `owo uninstall bogus --yes` fails closed with non-zero exit.
    let bad_uninstall = Command::new(bin)
        .args(["uninstall", "bogus", "--yes"])
        .output()
        .ok();
    assert!(bad_uninstall.is_some_and(|o| !o.status.success()));

    // `owo uninstall owo-print --dry-run --json` succeeds and reports Tier 1 preserving vaults.
    let dry_uninstall = Command::new(bin)
        .args(["uninstall", "owo-print", "--dry-run", "--json"])
        .output()
        .ok();
    assert!(dry_uninstall.is_some());
    if let Some(out) = dry_uninstall {
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&out.stdout);
        assert!(parsed.is_ok());
        if let Ok(val) = parsed {
            assert_eq!(val["tier"], 1);
            assert_eq!(val["preserved_config_and_vaults"], true);
        }
    }

    // Real Zone B1 -> Zone B3 end-to-end air-gap install when sibling `owo-fetch` is built.
    let sibling_fetch = PathBuf::from(bin)
        .parent()
        .map(|p| p.join("owo-fetch"))
        .unwrap_or_default();
    if sibling_fetch.is_file() {
        let root = make_temp_root("e2e-airgap");
        let payload_dir = root.join("payload");
        assert!(fs::create_dir_all(&payload_dir).is_ok());
        assert!(fs::write(payload_dir.join("owo-print"), b"hello-owo-print").is_ok());
        let pkg = root.join("hello.owo-pkg");
        let tar_ok = Command::new("/usr/bin/tar")
            .args([
                "-cf",
                &pkg.display().to_string(),
                "-C",
                &payload_dir.display().to_string(),
                "owo-print",
            ])
            .status()
            .is_ok_and(|s| s.success());
        assert!(tar_ok, "failed to create test .owo-pkg tar archive");

        let sha_out = Command::new("/usr/bin/shasum")
            .args(["-a", "256", &pkg.display().to_string()])
            .output()
            .ok();
        let sha = sha_out
            .as_ref()
            .and_then(|o| std::str::from_utf8(&o.stdout).ok())
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("")
            .to_string();
        assert_eq!(sha.len(), 64, "expected 64-hex sha256");

        // Install into a standard 0755 directory (like ~/.local/bin) to verify `owo-fetch`'s
        // 0700 staging directory is decoupled from the final destination directory mode.
        let dest_dir_0755 = root.join("bin-0755");
        assert!(fs::create_dir_all(&dest_dir_0755).is_ok());
        assert!(fs::set_permissions(&dest_dir_0755, fs::Permissions::from_mode(0o755)).is_ok());
        let out_dest = dest_dir_0755.join("owo-print-installed.owo-pkg");
        let stage = root.join("stage");
        let install_out = Command::new(bin)
            .env("OWO_FETCH_BIN", &sibling_fetch)
            .args([
                "install",
                "owo-print",
                "--from-file",
                &pkg.display().to_string(),
                "--sha256",
                &sha,
                "--stage-dir",
                &stage.display().to_string(),
                "--out",
                &out_dest.display().to_string(),
                "--json",
            ])
            .output()
            .ok();
        assert!(install_out.is_some());
        if let Some(out) = install_out {
            assert!(
                out.status.success(),
                "e2e airgap install failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(fs::read(&out_dest).ok(), fs::read(&pkg).ok());
        }
        let _ = fs::remove_dir_all(&root);
    }
}
