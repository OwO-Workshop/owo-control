use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use owo_hw_broker::{
    BrokerError, BrokerExitReason, BrokerServerConfig, HardwareBroker, MockHardwareTransport,
    OWO_PROTOCOL_MAX_COBS_BYTES, OWO_USB_ESPRESSIF_VENDOR_ID, OWO_USB_SILABS_CP2102N_VENDOR_ID,
    OwoWireFrameType, SerialPortCandidate, WireFrameStreamDecoder, compute_crc16_ccitt_false,
    decode_canonical_cobs, encode_canonical_cobs, is_forbidden_hardware_action, pack_wire_frame,
    safe_hardware_tools, select_terminal_serial_ports, serve_broker_until, unpack_wire_frame,
};
use owo_ipc::RpcClient;
use serde_json::{Value, json};

static SOCK_SEQ: AtomicU64 = AtomicU64::new(0);

fn short_test_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    // Keep Unix domain socket paths short (< 103 bytes macOS sun_path cap) and off /tmp.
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
    let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("b-{tag}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn wait_for_socket(sock: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..80 {
        if sock.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("timed out waiting for socket {}", sock.display()).into())
}

#[test]
fn crc16_and_canonical_cobs_match_protocol_v1_spec() -> Result<(), Box<dyn std::error::Error>> {
    // Official CRC-16/CCITT-FALSE test vector from owo-terminal/docs/PROTOCOL.md §3.3
    assert_eq!(compute_crc16_ccitt_false(b"123456789"), 0x29B1);

    // Canonical COBS: exact 254 non-zero bytes must NOT emit trailing 0x01
    let run_254 = vec![0x42_u8; 254];
    let enc_254 = encode_canonical_cobs(&run_254);
    assert_eq!(enc_254.len(), 255);
    assert_eq!(enc_254[0], 0xFF);
    assert_eq!(decode_canonical_cobs(&enc_254, 4096)?, run_254);

    // Pack + unpack roundtrip + stream decoder resync over chunked input
    let payload = br#"{"cmd":"hello"}"#;
    let wire = pack_wire_frame(OwoWireFrameType::Command, 42, payload)?;
    assert_eq!(wire.last().copied(), Some(0x00));
    let decoded = unpack_wire_frame(&wire[..wire.len() - 1])?;
    assert_eq!(decoded.sequence_id, 42);
    assert_eq!(decoded.frame_type, OwoWireFrameType::Command);
    assert_eq!(decoded.payload, payload);

    // Corrupted byte fails CRC check
    let mut bad = wire[..wire.len() - 1].to_vec();
    bad[2] ^= 0x01;
    assert!(matches!(
        unpack_wire_frame(&bad),
        Err(BrokerError::CrcMismatch | BrokerError::Framing | BrokerError::UnsupportedVersion(_))
    ));

    // Stream decoder resyncs cleanly after leading 0x00 flush + oversized garbage
    let mut stream = WireFrameStreamDecoder::new();
    let mut noise = vec![0x00, 0x00];
    noise.extend(vec![0x55_u8; OWO_PROTOCOL_MAX_COBS_BYTES + 10]);
    noise.push(0x00);
    noise.extend_from_slice(&wire);
    let results = stream.feed(&noise);
    assert_eq!(results.len(), 2);
    assert!(matches!(results[0], Err(BrokerError::PayloadTooLarge)));
    assert!(results[1].is_ok());
    Ok(())
}

#[test]
fn port_discovery_selects_vid_303a_and_excludes_cp2102n_10c4() {
    let candidates = vec![
        SerialPortCandidate {
            path: "/dev/cu.Bluetooth-Incoming-Port".into(),
            vendor_id: None,
        },
        SerialPortCandidate {
            path: "/dev/cu.usbserial-1410".into(),
            vendor_id: Some(OWO_USB_SILABS_CP2102N_VENDOR_ID),
        },
        SerialPortCandidate {
            path: "/dev/tty.usbmodem14201".into(),
            vendor_id: Some(OWO_USB_ESPRESSIF_VENDOR_ID),
        },
        SerialPortCandidate {
            path: "/dev/cu.usbmodem14201".into(),
            vendor_id: Some(OWO_USB_ESPRESSIF_VENDOR_ID),
        },
        SerialPortCandidate {
            path: "/dev/cu.debug-console".into(),
            vendor_id: Some(OWO_USB_ESPRESSIF_VENDOR_ID),
        },
    ];

    let selected = select_terminal_serial_ports(&candidates, None);
    assert_eq!(selected, vec!["/dev/cu.usbmodem14201".to_string()]);
}

#[test]
fn broker_exposes_safe_terminal_and_vial_tools_and_blocks_destructive_actions() {
    let tools = safe_hardware_tools();
    assert_eq!(tools.len(), 40);
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "owo_hardware_set_avatar_state",
            "owo_hardware_play_foley",
            "owo_hardware_set_ambient_rgb",
            "owo_hardware_show_status_card",
            "owo_hardware_clear_card",
            "owo_hardware_get_terminal_status",
            "owo_hardware_vial_get_protocol_version",
            "owo_hardware_vial_get_layer_count",
            "owo_hardware_vial_get_keymap",
            "owo_hardware_vial_get_macro_buffer",
            "owo_hardware_vial_set_keymap",
            "owo_hardware_vial_set_macro_buffer",
            "owo_hardware_vial_reset_eeprom",
            "owo_hardware_system_factory_wipe",
            "owo_hardware_espflash",
            "owo_hardware_get_status",
            "owo_hardware_list_devices",
            "owo_hardware_foley_stop",
            "owo_hardware_foley_mute",
            "owo_hardware_config_get",
            "owo_hardware_config_set",
            "owo_hardware_anim_play",
            "owo_hardware_frame_push",
            "owo_hardware_asset_upload",
            "owo_hardware_asset_list",
            "owo_hardware_asset_delete",
            "owo_hardware_telemetry_subscribe",
            "owo_hardware_vial_get_switch_matrix",
            "owo_hardware_vial_get_keyboard_value",
            "owo_hardware_vial_set_lighting_value",
            "owo_hardware_vial_get_lighting_value",
            "owo_hardware_viewer_get_state",
            "owo_hardware_viewer_set_view",
            "owo_hardware_viewer_set_camera",
            "owo_hardware_viewer_set_blowout",
            "owo_hardware_viewer_select_parts",
            "owo_hardware_viewer_set_schematic",
            "owo_hardware_viewer_reset",
            "owo_hardware_viewer_capture_screenshot",
            "owo_hardware_viewer_ack_state",
        ]
    );
    let destructive_names: Vec<&str> = tools
        .iter()
        .filter(|t| t.destructive)
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(
        destructive_names,
        vec!["owo_hardware_system_factory_wipe", "owo_hardware_espflash"]
    );

    // Non-canonical raw wipe/flash/bootloader aliases remain forbidden; canonical Pillar 5
    // tools (`system_factory_wipe`, `espflash`, Vial writes) are approval-gated instead, and
    // `config_set` / `asset_delete` are now allowed with strict bounds.
    for forbidden in [
        "factory_wipe",
        "system.factory_wipe",
        "owo_hardware_factory_wipe",
        "firmware_flash",
        "flash",
        "owo_hardware_flash",
        "bootloader_reset",
    ] {
        assert!(
            is_forbidden_hardware_action(forbidden),
            "expected {forbidden} to be permanently forbidden"
        );
    }

    for allowed_surface in [
        "owo_hardware_vial_get_keymap",
        "owo_hardware_vial_set_keymap",
        "owo_hardware_vial_set_macro_buffer",
        "owo_hardware_vial_reset_eeprom",
        "owo_hardware_system_factory_wipe",
        "system_factory_wipe",
        "owo_hardware_espflash",
        "espflash",
        "owo_hardware_config_set",
        "config.set",
        "owo_hardware_asset_delete",
        "asset.delete",
    ] {
        assert!(
            !is_forbidden_hardware_action(allowed_surface),
            "expected {allowed_surface} not to be blanket-forbidden"
        );
    }
}

#[test]
fn broker_multiplexes_concurrent_clients_cleanly_over_0600_unix_socket()
-> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("mux")?;
    let cfg_dir = root.join("cfg");
    let sock_dir = root.join("hw");
    fs::create_dir_all(&cfg_dir)?;
    fs::create_dir_all(&sock_dir)?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;

    let sock_path = sock_dir.join("control.sock");
    let shutdown = Arc::new(AtomicBool::new(false));
    let broker = Arc::new(HardwareBroker::new(MockHardwareTransport::default()));
    let server_cfg = BrokerServerConfig::new(sock_path.clone(), None);

    let broker_bg = Arc::clone(&broker);
    let shutdown_bg = Arc::clone(&shutdown);
    let server_thread =
        thread::spawn(move || serve_broker_until(&server_cfg, broker_bg, shutdown_bg));

    wait_for_socket(&sock_path)?;

    // Verify 0600 socket and confirm legacy ~/.config/owo/services/hardware.json is NOT written.
    let sock_mode = fs::symlink_metadata(&sock_path)?.permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);
    let desc_path = cfg_dir.join("services").join("hardware.json");
    assert!(
        !desc_path.exists(),
        "legacy services/hardware.json registration must be retired"
    );

    // Exercise Service RPC v1 metadata, forbidden non-canonical names, and default-open Allow execution.
    {
        let mut client = RpcClient::connect(&sock_path, Duration::from_secs(2))?;
        let ping = client.ping()?;
        assert!(ping.ok);
        assert_eq!(ping.service, "hardware");
        let desc = client.describe()?;
        assert_eq!(desc.tools.len(), 40);
        let wiped = client.call_tool("system.factory_wipe", json!({"confirm": "FACTORY_WIPE"}));
        assert!(wiped.is_err(), "raw system.factory_wipe must be refused");
        let flashed = client.call_tool("owo_hardware_flash", json!({"firmware": "bad.bin"}));
        assert!(flashed.is_err(), "non-canonical flash must be refused");
    }

    // Spawn 6 concurrent clients issuing 10 mixed commands each (60 commands total) with zero contention.
    let mut client_handles = Vec::new();
    for worker_idx in 0..6usize {
        let sock_clone = sock_path.clone();
        client_handles.push(thread::spawn(move || -> Result<(), String> {
            let mut client = RpcClient::connect(&sock_clone, Duration::from_secs(3))
                .map_err(|e| e.to_string())?;
            for iter in 0..10usize {
                let res = match (worker_idx + iter) % 6 {
                    0 => client.call_tool(
                        "owo_hardware_set_avatar_state",
                        json!({"state": "working", "subtitle": format!("w{worker_idx}-{iter}")}),
                    ),
                    1 => client.call_tool(
                        "owo_hardware_play_foley",
                        json!({"clip_id": "click_confirm", "volume": 75}),
                    ),
                    2 => client.call_tool(
                        "owo_hardware_set_ambient_rgb",
                        json!({"mode": "solid", "color": "#C8A86B", "brightness": 80}),
                    ),
                    3 => client.call_tool(
                        "owo_hardware_show_status_card",
                        json!({"title": format!("Card {worker_idx}"), "progress": 50}),
                    ),
                    4 => client.call_tool("owo_hardware_clear_card", json!({})),
                    _ => client.call_tool("owo_hardware_get_terminal_status", json!({})),
                }
                .map_err(|e| e.to_string())?;
                if res.is_error {
                    return Err(format!("unexpected tool error: {:?}", res.content));
                }
                let text = res.content.first().map(|c| c.text.as_str()).unwrap_or("");
                let body: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
                if body.get("ok").and_then(Value::as_bool) != Some(true) {
                    return Err(format!("expected ok=true device response, got {body}"));
                }
            }
            Ok(())
        }));
    }

    for h in client_handles {
        let outcome = h.join().map_err(|_| "client thread panicked")?;
        outcome.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    }

    assert_eq!(broker.commands_served(), 60);

    // Verify clean shutdown & socket cleanup
    shutdown.store(true, Ordering::Release);
    let reason = server_thread
        .join()
        .map_err(|_| "server thread panicked")??;
    assert_eq!(reason, BrokerExitReason::ShutdownRequested);
    assert!(!sock_path.exists());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn factory_wipe_and_espflash_require_high_risk_approval_and_confirm()
-> Result<(), Box<dyn std::error::Error>> {
    use owo_hw_broker::MockVialHidTransport;
    use std::time::{SystemTime, UNIX_EPOCH};

    let root = short_test_dir("p5hw")?;
    let cfg_dir = root.join("cfg");
    let sock_dir = root.join("hw");
    let approvals_dir = root.join("approvals");
    for d in [&cfg_dir, &sock_dir, &approvals_dir] {
        fs::create_dir_all(d)?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }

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

    let write_card = |id: &str,
                      status: &str,
                      expires: u64,
                      high_risk: bool,
                      tool: &str,
                      args: &Value|
     -> Result<(), Box<dyn std::error::Error>> {
        let card = json!({
            "id": id,
            "status": status,
            "title": format!("High-Risk Hardware Action: {tool}"),
            "badge": "svc:hardware",
            "summary": "test",
            "scope": format!("service=hardware · tool={tool} · high_risk={high_risk}"),
            "diff_lines": [],
            "danger": high_risk,
            "high_risk": high_risk,
            "action": {
                "kind": "service_call",
                "service": "hardware",
                "tool": tool,
                "args_summary": "{}",
                "arguments": args,
            },
            "created_at_secs": 1,
            "expires_at_secs": expires,
            "result_message": null,
        });
        let p = approvals_dir.join(format!("{id}.json"));
        fs::write(&p, serde_json::to_vec_pretty(&card)?)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
        Ok(())
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let future = now + 300;

    let mut client = RpcClient::connect(&sock_path, Duration::from_secs(2))?;

    // 1. Unapproved system_factory_wipe -> rejected!
    let wipe_args = json!({"confirm": "FACTORY_WIPE"});
    let Err(err) = client.call_tool("owo_hardware_system_factory_wipe", wipe_args.clone()) else {
        return Err("unapproved system_factory_wipe must fail".into());
    };
    assert!(err.to_string().contains("approval required"), "{err}");

    // 2. Approved card WITHOUT high_risk/danger flag -> rejected fail-closed!
    write_card(
        "apr_1111222233334444",
        "approved",
        future,
        false,
        "system_factory_wipe",
        &wipe_args,
    )?;
    let Err(non_hr) = client.call_tool("owo_hardware_system_factory_wipe", wipe_args.clone())
    else {
        return Err("non-high-risk card must be rejected for system_factory_wipe".into());
    };
    assert!(non_hr.to_string().contains("approval required"), "{non_hr}");

    // 3. Pending high-risk card WITHOUT .approvals.lock held -> rejected!
    write_card(
        "apr_1111222233334444",
        "pending",
        future,
        true,
        "system_factory_wipe",
        &wipe_args,
    )?;
    assert!(
        client
            .call_tool("owo_hardware_system_factory_wipe", wipe_args.clone())
            .is_err()
    );

    // 4. Approved high-risk card with valid confirm -> succeeds once, replay rejected!
    write_card(
        "apr_1111222233334444",
        "approved",
        future,
        true,
        "system_factory_wipe",
        &wipe_args,
    )?;
    let wipe_res = client.call_tool("owo_hardware_system_factory_wipe", wipe_args.clone())?;
    assert!(!wipe_res.is_error);
    let wipe_body: Value = serde_json::from_str(&wipe_res.content[0].text)?;
    assert_eq!(wipe_body["ok"], json!(true));
    assert_eq!(wipe_body["cmd"], json!("system.factory_wipe"));
    assert_eq!(wipe_body["factory_wiped"], json!(true));

    // Replay of same card ID -> rejected!
    assert!(
        client
            .call_tool("owo_hardware_system_factory_wipe", wipe_args)
            .is_err()
    );

    // 5. espflash: unapproved rejected, invalid confirm rejected even if approved, valid succeeds!
    let bad_flash_args = json!({"confirm": "WRONG"});
    write_card(
        "apr_aaaabbbbccccdddd",
        "approved",
        future,
        true,
        "espflash",
        &bad_flash_args,
    )?;
    assert!(
        client
            .call_tool("owo_hardware_espflash", bad_flash_args)
            .is_err()
    );

    let flash_args = json!({
        "confirm": "ESPFLASH",
        "firmware_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    });
    assert!(
        client
            .call_tool("owo_hardware_espflash", flash_args.clone())
            .is_err()
    );
    write_card(
        "apr_5555666677778888",
        "approved",
        future,
        true,
        "espflash",
        &flash_args,
    )?;
    let flash_res = client.call_tool("owo_hardware_espflash", flash_args.clone())?;
    assert!(!flash_res.is_error);
    let flash_body: Value = serde_json::from_str(&flash_res.content[0].text)?;
    assert_eq!(flash_body["ok"], json!(true));
    assert_eq!(flash_body["cmd"], json!("system.bootloader"));
    assert_eq!(flash_body["mode"], json!("espflash"));
    assert_eq!(flash_body["bootloader_ready"], json!(true));

    // Replay of espflash card -> rejected!
    assert!(
        client
            .call_tool("owo_hardware_espflash", flash_args)
            .is_err()
    );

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
fn broker_auto_exits_cleanly_on_idle_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let root = short_test_dir("idle")?;
    let cfg_dir = root.join("cfg");
    let sock_dir = root.join("hw");
    fs::create_dir_all(&cfg_dir)?;
    fs::create_dir_all(&sock_dir)?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;

    let sock_path = sock_dir.join("control.sock");
    let shutdown = Arc::new(AtomicBool::new(false));
    let broker = Arc::new(HardwareBroker::new(MockHardwareTransport::default()));
    let server_cfg = BrokerServerConfig::new(sock_path.clone(), Some(Duration::from_millis(120)));

    let server_thread = thread::spawn(move || serve_broker_until(&server_cfg, broker, shutdown));
    wait_for_socket(&sock_path)?;

    {
        let mut client = RpcClient::connect(&sock_path, Duration::from_secs(2))?;
        assert!(client.ping()?.ok);
    }

    let reason = server_thread
        .join()
        .map_err(|_| "server thread panicked")??;
    assert_eq!(reason, BrokerExitReason::IdleTimeout);
    assert!(!sock_path.exists());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
