use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_hw_broker::{
    BrokerError, BrokerExitReason, BrokerServerConfig, HardwareBroker, LAUNCH_AGENT_LABEL,
    LaunchAgentPaths, LaunchctlRunner, MockHardwareTransport, MockVialHidTransport,
    OWO_PAD_DEFAULT_PID, OWO_PAD_DEFAULT_VID, VIAL_HID_REPORT_LEN, VIAL_MAX_BUFFER_BYTES,
    VIAL_USAGE, VIAL_USAGE_PAGE, VialDeviceFilter, VialDeviceInfo, install_launch_agent,
    render_launch_agent_plist, serve_broker_until, transact_vial_report, uninstall_launch_agent,
    vial_get_keycode, vial_get_macro_buffer, vial_set_macro_buffer,
};
use owo_ipc::RpcClient;
use serde_json::{Value, json};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn short_test_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("OWO_TEST_SOCK_DIR")
        .filter(|v| !v.is_empty() && v.len() < 55)
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("RUNNER_TEMP")
                .filter(|v| !v.is_empty() && v.len() < 55)
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("target/s"));
    fs::create_dir_all(&base)?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("v-{tag}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn wait_for_socket(sock: &Path) -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..80 {
        if sock.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("timed out waiting for socket {}", sock.display()).into())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_service_call_card(
    approvals_dir: &Path,
    card_id: &str,
    status: &str,
    expires_at_secs: u64,
    tool: &str,
    arguments: &Value,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(approvals_dir)?;
    fs::set_permissions(approvals_dir, fs::Permissions::from_mode(0o700))?;
    let path = approvals_dir.join(format!("{card_id}.json"));
    let card = json!({
        "id": card_id,
        "status": status,
        "title": format!("hardware/{tool}"),
        "badge": "Service RPC",
        "summary": "test approval card",
        "scope": "service=hardware",
        "diff_lines": [],
        "danger": false,
        "high_risk": false,
        "action": {
            "kind": "service_call",
            "service": "hardware",
            "tool": tool,
            "args_summary": "{}",
            "arguments": arguments,
        },
        "created_at_secs": now_secs().saturating_sub(5),
        "expires_at_secs": expires_at_secs,
        "result_message": null
    });
    fs::write(&path, serde_json::to_vec_pretty(&card)?)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

fn parse_tool_json(res: &owo_ipc::ToolCallResult) -> Result<Value, Box<dyn std::error::Error>> {
    let text = res
        .content
        .first()
        .map(|c| c.text.as_str())
        .ok_or("missing tool text content")?;
    Ok(serde_json::from_str(text)?)
}

#[test]
fn vial_fake_hid_reads_keymap_layers_protocol_and_macro_buffer()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("read")?;
    let cfg_dir = root.join("cfg");
    let sock_dir = root.join("hw");
    let approvals_dir = root.join("approvals");
    fs::create_dir_all(&cfg_dir)?;
    fs::create_dir_all(&sock_dir)?;
    fs::create_dir_all(&approvals_dir)?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&approvals_dir, fs::Permissions::from_mode(0o700))?;

    let sock_path = sock_dir.join("control.sock");
    let shutdown = Arc::new(AtomicBool::new(false));
    let mut fake_pad = MockVialHidTransport::default();
    fake_pad.macro_buffer[0..4].copy_from_slice(b"yes\n");
    let broker = Arc::new(HardwareBroker::with_vial(
        MockHardwareTransport::default(),
        fake_pad,
        Duration::from_millis(500),
        Some(approvals_dir),
    ));
    let server_cfg = BrokerServerConfig::new(sock_path.clone(), None);

    let server_thread = thread::spawn({
        let broker = Arc::clone(&broker);
        let shutdown = Arc::clone(&shutdown);
        move || serve_broker_until(&server_cfg, broker, shutdown)
    });
    wait_for_socket(&sock_path)?;

    let mut client = RpcClient::connect(&sock_path, Duration::from_secs(2))?;

    // Protocol version
    let proto =
        parse_tool_json(&client.call_tool("owo_hardware_vial_get_protocol_version", json!({}))?)?;
    assert_eq!(proto["ok"], json!(true));
    assert_eq!(proto["protocol_version"], json!(0x000C));
    assert_eq!(proto["device"]["vendor_id"], json!(OWO_PAD_DEFAULT_VID));
    assert_eq!(proto["device"]["product_id"], json!(OWO_PAD_DEFAULT_PID));
    assert_eq!(proto["device"]["usage_page"], json!(VIAL_USAGE_PAGE));
    assert_eq!(proto["device"]["usage"], json!(VIAL_USAGE));

    // Layer count
    let layers =
        parse_tool_json(&client.call_tool("owo_hardware_vial_get_layer_count", json!({}))?)?;
    assert_eq!(layers["layer_count"], json!(4));

    // Read single keycode (Layer 0, row 0, col 0 -> KC_RCTL = 0x00E4)
    let key0 = parse_tool_json(&client.call_tool(
        "owo_hardware_vial_get_keymap",
        json!({"layer": 0, "row": 0, "col": 0}),
    )?)?;
    assert_eq!(key0["keycode"], json!(0x00E4));

    // Read bulk keymap buffer (first 6 bytes = layer 0)
    let buf = parse_tool_json(&client.call_tool(
        "owo_hardware_vial_get_keymap",
        json!({"offset": 0, "size": 6}),
    )?)?;
    assert_eq!(buf["size"], json!(6));
    assert_eq!(buf["data"], json!([0x00, 0xE4, 0x41, 0x68, 0x42, 0x28]));

    // Read macro buffer
    let macros = parse_tool_json(&client.call_tool(
        "owo_hardware_vial_get_macro_buffer",
        json!({"offset": 0, "size": 4}),
    )?)?;
    assert_eq!(macros["buffer_size"], json!(256));
    assert_eq!(macros["data"], json!([b'y', b'e', b's', b'\n']));

    drop(client);
    shutdown.store(true, Ordering::Release);
    assert_eq!(
        server_thread.join().map_err(|_| "server panicked")??,
        BrokerExitReason::ShutdownRequested
    );
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn vial_writes_require_approval_and_succeed_once_approved_including_macro_and_eeprom()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("write")?;
    let cfg_dir = root.join("cfg");
    let sock_dir = root.join("hw");
    let approvals_dir = root.join("approvals");
    fs::create_dir_all(&cfg_dir)?;
    fs::create_dir_all(&sock_dir)?;
    fs::create_dir_all(&approvals_dir)?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&approvals_dir, fs::Permissions::from_mode(0o700))?;

    let policy_path = cfg_dir.join("mcp-policy.toml");
    fs::write(
        &policy_path,
        "schema_version = 1\ndefault_action = \"allow\"\n\n[services.hardware]\nmode = \"prompt-user\"\n",
    )?;
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600))?;

    let sock_path = sock_dir.join("control.sock");
    let shutdown = Arc::new(AtomicBool::new(false));
    let broker = Arc::new(
        HardwareBroker::with_vial(
            MockHardwareTransport::default(),
            MockVialHidTransport::default(),
            Duration::from_millis(500),
            Some(approvals_dir.clone()),
        )
        .with_config_dir(Some(cfg_dir.clone())),
    );
    let server_cfg = BrokerServerConfig::new(sock_path.clone(), None);

    let server_thread = thread::spawn({
        let broker = Arc::clone(&broker);
        let shutdown = Arc::clone(&shutdown);
        move || serve_broker_until(&server_cfg, broker, shutdown)
    });
    wait_for_socket(&sock_path)?;

    let mut client = RpcClient::connect(&sock_path, Duration::from_secs(2))?;
    let future = now_secs() + 300;

    // 1. Keymap write WITHOUT approval card -> rejected!
    let set_args = json!({"layer": 0, "row": 0, "col": 0, "keycode": 0x006B});
    let Err(err) = client.call_tool("owo_hardware_vial_set_keymap", set_args.clone()) else {
        return Err("unapproved keymap write must fail".into());
    };
    assert!(
        err.to_string().contains("approval required"),
        "unexpected error: {err}"
    );

    // 2. Pending card WITHOUT .approvals.lock held (stage-and-bypass attempt) -> rejected!
    write_service_call_card(
        &approvals_dir,
        "apr_0123456789abcdef",
        "pending",
        future,
        "vial_set_keymap",
        &set_args,
    )?;
    let Err(bypass) = client.call_tool("owo_hardware_vial_set_keymap", set_args.clone()) else {
        return Err("pending card without active ApprovalStore lock must be rejected".into());
    };
    assert!(bypass.to_string().contains("approval required"));

    // 3. Denied card -> rejected!
    write_service_call_card(
        &approvals_dir,
        "apr_0123456789abcdef",
        "denied",
        future,
        "vial_set_keymap",
        &set_args,
    )?;
    assert!(
        client
            .call_tool("owo_hardware_vial_set_keymap", set_args.clone())
            .is_err()
    );

    // 4. Expired approved card -> rejected!
    write_service_call_card(
        &approvals_dir,
        "apr_0123456789abcdef",
        "approved",
        now_secs().saturating_sub(10),
        "vial_set_keymap",
        &set_args,
    )?;
    assert!(
        client
            .call_tool("owo_hardware_vial_set_keymap", set_args.clone())
            .is_err()
    );

    // 5. Pending card WITH exclusive .approvals.lock held (simulating #14 ApprovalStore::resolve) -> succeeds!
    write_service_call_card(
        &approvals_dir,
        "apr_0123456789abcdef",
        "pending",
        future,
        "vial_set_keymap",
        &set_args,
    )?;
    let lock_path = approvals_dir.join(".approvals.lock");
    let c_lock = CString::new(lock_path.as_os_str().as_bytes())?;
    // SAFETY: `c_lock` is a valid NUL-terminated C string; fd is owned by `lock_file` and closed on drop.
    let lock_file = unsafe {
        let fd = libc::open(
            c_lock.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        );
        assert!(fd >= 0, "failed to open .approvals.lock");
        assert_eq!(libc::flock(fd, libc::LOCK_EX), 0);
        File::from_raw_fd(fd)
    };
    let wrote =
        parse_tool_json(&client.call_tool("owo_hardware_vial_set_keymap", set_args.clone())?)?;
    assert_eq!(wrote["ok"], json!(true));
    assert_eq!(wrote["keycode"], json!(0x006B));
    // Replaying the same consumed card ID must fail even while lock is held!
    let Err(replay_err) = client.call_tool("owo_hardware_vial_set_keymap", set_args) else {
        return Err("replaying a consumed approval card must be rejected".into());
    };
    assert!(replay_err.to_string().contains("approval required"));
    // SAFETY: `lock_file.as_raw_fd()` is valid; release lock before continuing.
    unsafe {
        let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
    }
    drop(lock_file);

    // Verify keymap actually updated on fake HID device
    let readback = parse_tool_json(&client.call_tool(
        "owo_hardware_vial_get_keymap",
        json!({"layer": 0, "row": 0, "col": 0}),
    )?)?;
    assert_eq!(readback["keycode"], json!(0x006B));

    // 6. Macro write: unapproved rejected, approved succeeds across >28-byte multi-chunk payload!
    let macro_bytes: Vec<u8> = (0u8..40u8).collect();
    let macro_args = json!({"offset": 8, "data": macro_bytes});
    assert!(
        client
            .call_tool("owo_hardware_vial_set_macro_buffer", macro_args.clone())
            .is_err()
    );
    write_service_call_card(
        &approvals_dir,
        "apr_fedcba9876543210",
        "approved",
        future,
        "vial_set_macro_buffer",
        &macro_args,
    )?;
    let macro_res =
        parse_tool_json(&client.call_tool("owo_hardware_vial_set_macro_buffer", macro_args)?)?;
    assert_eq!(macro_res["bytes_written"], json!(40));

    let macro_readback = parse_tool_json(&client.call_tool(
        "owo_hardware_vial_get_macro_buffer",
        json!({"offset": 8, "size": 40}),
    )?)?;
    assert_eq!(
        macro_readback["data"],
        json!((0u8..40u8).collect::<Vec<u8>>())
    );

    // 7. EEPROM reset: requires approval AND confirm == "RESET_EEPROM", resets keymap to default
    let reset_args = json!({"confirm": "RESET_EEPROM"});
    assert!(
        client
            .call_tool("owo_hardware_vial_reset_eeprom", reset_args.clone())
            .is_err()
    );
    write_service_call_card(
        &approvals_dir,
        "apr_1111222233334444",
        "approved",
        future,
        "vial_reset_eeprom",
        &reset_args,
    )?;
    let reset_res =
        parse_tool_json(&client.call_tool("owo_hardware_vial_reset_eeprom", reset_args)?)?;
    assert_eq!(reset_res["eeprom_reset"], json!(true));

    let after_reset = parse_tool_json(&client.call_tool(
        "owo_hardware_vial_get_keymap",
        json!({"layer": 0, "row": 0, "col": 0}),
    )?)?;
    assert_eq!(after_reset["keycode"], json!(0x00E4));

    // 8. Firmware flash stays permanently rejected even if an approval card were forged
    let flash_args = json!({"image": "evil.bin"});
    write_service_call_card(
        &approvals_dir,
        "apr_9999888877776666",
        "approved",
        future,
        "flash",
        &flash_args,
    )?;
    let Err(flash_err) = client.call_tool("owo_hardware_flash", flash_args) else {
        return Err("flash must stay permanently denied".into());
    };
    assert!(flash_err.to_string().contains("forbidden"));

    drop(client);
    shutdown.store(true, Ordering::Release);
    assert_eq!(
        server_thread.join().map_err(|_| "server panicked")??,
        BrokerExitReason::ShutdownRequested
    );
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn vial_rejects_oversize_packets_and_propagates_timeout_without_panicking() {
    let mut pad = MockVialHidTransport::default();
    let timeout = Duration::from_millis(50);

    // Oversize raw HID report (> 32 bytes)
    let oversize_req = vec![0x01u8; VIAL_HID_REPORT_LEN + 1];
    assert!(matches!(
        transact_vial_report(&mut pad, &oversize_req, timeout),
        Err(BrokerError::VialPacketTooLarge {
            actual: 33,
            max: 32
        })
    ));

    // Oversize macro write (> 1024 bytes)
    let huge_macro = vec![0x41u8; VIAL_MAX_BUFFER_BYTES + 1];
    assert!(matches!(
        vial_set_macro_buffer(&mut pad, 0, &huge_macro, timeout),
        Err(BrokerError::VialPacketTooLarge {
            actual: 1025,
            max: 1024
        })
    ));

    // Oversize macro read (> 1024 bytes)
    assert!(matches!(
        vial_get_macro_buffer(
            &mut pad,
            0,
            Some((VIAL_MAX_BUFFER_BYTES + 1) as u16),
            timeout
        ),
        Err(BrokerError::VialPacketTooLarge {
            actual: 1025,
            max: 1024
        })
    ));

    // Oversize response from fake HID device (> 32 bytes)
    pad.oversize_response = true;
    assert!(matches!(
        vial_get_keycode(&mut pad, 0, 0, 0, timeout),
        Err(BrokerError::VialPacketTooLarge {
            actual: 40,
            max: 32
        })
    ));
    pad.oversize_response = false;

    // Timeout from fake HID device
    pad.force_timeout = true;
    assert!(matches!(
        vial_get_keycode(&mut pad, 0, 0, 0, timeout),
        Err(BrokerError::Timeout(50))
    ));
    pad.force_timeout = false;

    // Device filter strictly matches VID/PID + 0xFF60/0x61
    let filter = VialDeviceFilter::owo_pad();
    assert!(filter.matches(&pad.info));
    let wrong_pid = VialDeviceInfo {
        product_id: 0x9999,
        ..pad.info.clone()
    };
    assert!(!filter.matches(&wrong_pid));
    let wrong_usage = VialDeviceInfo {
        usage_page: 0x0001,
        ..pad.info
    };
    assert!(!filter.matches(&wrong_usage));
}

#[derive(Default)]
struct MockLaunchctl {
    calls: Mutex<Vec<Vec<String>>>,
}

impl LaunchctlRunner for MockLaunchctl {
    fn run(&self, args: &[String]) -> Result<(bool, String), BrokerError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(args.to_vec());
        }
        Ok((true, String::new()))
    }
}

#[test]
fn launch_agent_install_generates_valid_plist_bootstraps_and_uninstall_removes_it()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("launchd")?;
    let paths = LaunchAgentPaths::from_home(&root);
    let bin = PathBuf::from("/usr/local/bin/owo-hw-broker");
    let runner = MockLaunchctl::default();

    // Non-absolute binary path is rejected
    assert!(render_launch_agent_plist(Path::new("owo-hw-broker"), &paths).is_err());

    // XML escaping protects special characters in rendered plist
    let special_xml = render_launch_agent_plist(Path::new("/tmp/a&b<c>\"'"), &paths)?;
    assert!(special_xml.contains("/tmp/a&amp;b&lt;c&gt;&quot;&apos;"));

    // Install writes socket-activated plist, creates 0700 runtime/log dirs, and calls bootout + bootstrap
    let installed = install_launch_agent(&bin, &paths, 501, &runner)?;
    assert_eq!(installed, paths.plist_path);
    assert!(paths.plist_path.is_file());
    assert!(paths.log_dir.is_dir());
    assert!(paths.runtime_dir.join("hardware").is_dir());
    assert_eq!(
        fs::symlink_metadata(&paths.log_dir)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(paths.runtime_dir.join("hardware"))?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let xml = fs::read_to_string(&paths.plist_path)?;
    assert!(xml.contains(LAUNCH_AGENT_LABEL));
    assert!(xml.contains("<key>Sockets</key>"));
    assert!(xml.contains("<key>OwoHwBrokerSocket</key>"));
    assert!(xml.contains("<key>SockPathMode</key>"));
    assert!(xml.contains("<integer>384</integer>"));
    assert!(xml.contains("/hardware/broker.sock"));
    assert!(xml.contains("<string>--launchd</string>"));
    assert!(!xml.contains("RunAtLoad"));
    assert!(!xml.contains("KeepAlive"));
    assert!(xml.contains("hw-broker.out.log"));
    assert!(xml.contains("hw-broker.err.log"));

    // Validate generated XML plist with macOS `plutil -lint`
    let lint = Command::new("/usr/bin/plutil")
        .arg("-lint")
        .arg(&paths.plist_path)
        .output()?;
    assert!(
        lint.status.success(),
        "plutil -lint failed: {}",
        String::from_utf8_lossy(&lint.stderr)
    );

    // Uninstall calls bootout and removes the plist
    let removed = uninstall_launch_agent(&paths, 501, &runner)?;
    assert!(removed);
    assert!(!paths.plist_path.exists());

    // Second uninstall is idempotent and returns false
    assert!(!uninstall_launch_agent(&paths, 501, &runner)?);

    // Verify exact launchctl call sequence
    let calls = runner.calls.lock().map_err(|_| "lock poisoned")?.clone();
    assert_eq!(calls.len(), 4);
    assert_eq!(
        calls[0],
        vec!["bootout", "gui/501/dev.constdecimalserrno.owo-hw-broker"]
    );
    assert_eq!(
        calls[1],
        vec![
            "bootstrap",
            "gui/501",
            paths.plist_path.to_string_lossy().as_ref()
        ]
    );
    assert_eq!(
        calls[2],
        vec!["bootout", "gui/501/dev.constdecimalserrno.owo-hw-broker"]
    );
    assert_eq!(
        calls[3],
        vec!["bootout", "gui/501/dev.constdecimalserrno.owo-hw-broker"]
    );

    // Symlink plist target is refused on both install and uninstall
    let decoy = root.join("decoy.plist");
    fs::write(&decoy, "decoy")?;
    symlink(&decoy, &paths.plist_path)?;
    assert!(install_launch_agent(&bin, &paths, 501, &runner).is_err());
    assert!(uninstall_launch_agent(&paths, 501, &runner).is_err());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
