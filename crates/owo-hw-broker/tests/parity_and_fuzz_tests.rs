use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use owo_config::sha256_hex;
use owo_hw_broker::{
    HardwareBroker, MockEspflashRunner, MockHardwareTransport, MockVialHidTransport,
    OWO_USB_ESPRESSIF_VENDOR_ID, OWO_USB_SILABS_CP2102N_VENDOR_ID, SerialPortCandidate,
    VIALRGB_CMD_MODE, build_viewer_state_publish_params, select_cp2102n_flash_ports,
};
use serde_json::{Value, json};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = PathBuf::from("target/s");
    fs::create_dir_all(&base)?;
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("p279-{tag}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

#[test]
fn viewer_abilities_roundtrip_state_ack_and_write_0600_png_screenshot()
-> Result<(), Box<dyn std::error::Error>> {
    let root = scratch_dir("viewer")?;
    let shots_dir = root.join("viewer-screenshots");
    let broker = HardwareBroker::new(MockHardwareTransport::default())
        .with_viewer_screenshots_dir(Some(shots_dir.clone()));

    // 1. Initial state matches ViewerStateV1 defaults.
    let s0 = broker.invoke_ctl_command("hardware.viewer_get_state", json!({}))?;
    assert_eq!(s0["schema_version"], json!(1));
    assert_eq!(s0["revision"], json!(0));
    assert_eq!(s0["applied_revision"], json!(0));
    assert_eq!(s0["mode"], json!("3d"));

    // 2. viewer_set_view increments revision.
    let s1 = broker.invoke_ctl_command(
        "hardware.viewer_set_view",
        json!({
            "mode": "split",
            "model": {
                "asset_id": "terminal_v3",
                "variant": "component_granular",
                "revision_tag": "rev-a"
            }
        }),
    )?;
    assert_eq!(s1["revision"], json!(1));
    assert_eq!(s1["mode"], json!("split"));
    assert_eq!(s1["model"]["asset_id"], json!("terminal_v3"));
    assert_eq!(s1["model"]["variant"], json!("component_granular"));

    // 3. viewer_set_camera supports preset, explicit, and spherical forms.
    let s2 = broker.invoke_ctl_command(
        "hardware.viewer_set_camera",
        json!({ "preset": "pogo_dock" }),
    )?;
    assert_eq!(s2["revision"], json!(2));
    assert_eq!(s2["camera"]["preset"], json!("pogo_dock"));

    let s3 = broker.invoke_ctl_command(
        "hardware.viewer_set_camera",
        json!({
            "position": [100.0, 50.0, 80.0],
            "target": [0.0, 0.0, 25.0],
            "fov": 45.0
        }),
    )?;
    assert_eq!(s3["revision"], json!(3));
    assert_eq!(s3["camera"]["fov"], json!(45.0));

    let s4 = broker.invoke_ctl_command(
        "hardware.viewer_set_camera",
        json!({
            "azimuth_deg": 35.0,
            "elevation_deg": 20.0,
            "distance_mm": 180.0,
            "target": [0.0, 0.0, 20.0]
        }),
    )?;
    assert_eq!(s4["revision"], json!(4));
    assert_eq!(s4["camera"]["distance_mm"], json!(180.0));

    // 4. viewer_set_blowout, viewer_select_parts, viewer_set_schematic.
    let s5 = broker.invoke_ctl_command(
        "hardware.viewer_set_blowout",
        json!({ "mode": "pcb_ic_blowout", "factor": 0.75, "show_cables": true }),
    )?;
    assert_eq!(s5["revision"], json!(5));
    assert_eq!(s5["blowout"]["mode"], json!("pcb_ic_blowout"));
    assert_eq!(s5["blowout"]["factor"], json!(0.75));
    assert_eq!(s5["blowout"]["show_cables"], json!(true));

    let s6 = broker.invoke_ctl_command(
        "hardware.viewer_select_parts",
        json!({
            "selected": ["terminal/pcb/U1"],
            "isolated": [],
            "hidden": ["terminal/shell_top"],
            "xray": ["terminal/diffuser_rim"]
        }),
    )?;
    assert_eq!(s6["revision"], json!(6));
    assert_eq!(s6["selection"]["selected"], json!(["terminal/pcb/U1"]));

    let s7 = broker.invoke_ctl_command(
        "hardware.viewer_set_schematic",
        json!({
            "board": "terminal",
            "sheet": "power_usb",
            "zoom": 2.5,
            "pan": { "x": 120.0, "y": -40.0 },
            "highlight_designators": ["U1", "R30", "J1A"]
        }),
    )?;
    assert_eq!(s7["revision"], json!(7));
    assert_eq!(s7["schematic"]["sheet"], json!("power_usb"));
    assert_eq!(
        s7["schematic"]["highlight_designators"],
        json!(["U1", "R30", "J1A"])
    );

    // 5. StateTable publish params validate cleanly for owod.
    let snapshot = broker.viewer_state_snapshot()?;
    let publish = build_viewer_state_publish_params(&snapshot)?;
    publish.validate()?;
    assert_eq!(publish.service_id, "hardware");
    assert_eq!(publish.key, "viewer_state");

    // 6. Screenshot wait_for_revision fails with timeout before ack, succeeds after viewer_ack_state.
    let unacked = broker.invoke_ctl_command(
        "hardware.viewer_capture_screenshot",
        json!({ "width": 320, "height": 240, "wait_for_revision": 7 }),
    );
    assert!(unacked.is_err());

    let acked = broker.invoke_ctl_command(
        "hardware.viewer_ack_state",
        json!({ "applied_revision": 7 }),
    )?;
    assert_eq!(acked["applied_revision"], json!(7));

    let shot = broker.invoke_ctl_command(
        "hardware.viewer_capture_screenshot",
        json!({ "width": 320, "height": 240, "wait_for_revision": 7 }),
    )?;
    let rel_path = shot["path"]
        .as_str()
        .ok_or("missing screenshot path string")?;
    assert!(
        rel_path.starts_with("~/Library/Caches/owo/hardware/viewer-screenshots/"),
        "unexpected screenshot path: {rel_path}"
    );
    assert!(rel_path.ends_with(".png"));
    assert_eq!(shot["width"], json!(320));
    assert_eq!(shot["height"], json!(240));
    assert_eq!(shot["revision"], json!(7));
    assert!(shot.get("data").is_none() && shot.get("base64").is_none());

    // Verify on-disk 0700 dir, 0600 PNG file, PNG magic header, and exact SHA-256 digest.
    let dir_mode = fs::symlink_metadata(&shots_dir)?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let fname = rel_path
        .rsplit('/')
        .next()
        .ok_or("missing screenshot filename")?;
    let disk_path = shots_dir.join(fname);
    let file_mode = fs::symlink_metadata(&disk_path)?.permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);
    let png_bytes = fs::read(&disk_path)?;
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(shot["sha256"], json!(sha256_hex(&png_bytes)));

    // 7. viewer_reset restores defaults and increments revision.
    let s8 = broker.invoke_ctl_command("hardware.viewer_reset", json!({}))?;
    assert_eq!(s8["revision"], json!(8));
    assert_eq!(s8["applied_revision"], json!(7));
    assert_eq!(s8["mode"], json!("3d"));
    assert_eq!(s8["blowout"]["mode"], json!("assembled"));
    assert_eq!(s8["selection"]["selected"], json!([]));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn terminal_parity_controls_roundtrip_over_cobs_and_binary_pixel_frames()
-> Result<(), Box<dyn std::error::Error>> {
    let broker = HardwareBroker::new(MockHardwareTransport::default());

    // get_status alias matches get_terminal_status.
    let st = broker.invoke_ctl_command("hardware.get_status", json!({}))?;
    assert_eq!(st["ok"], json!(true));
    assert_eq!(st["cmd"], json!("device.info"));

    // list_devices reports active presence and port arrays.
    let devs = broker.invoke_ctl_command("hardware.list_devices", json!({}))?;
    assert_eq!(devs["ok"], json!(true));
    assert_eq!(devs["terminal_connected"], json!(true));
    assert!(devs["terminal_ports"].is_array());
    assert!(devs["flash_ports"].is_array());
    assert!(devs["vial_devices"].is_array());

    // foley_stop & foley_mute.
    let stop = broker.invoke_ctl_command("hardware.foley_stop", json!({}))?;
    assert_eq!(stop["ok"], json!(true));
    assert_eq!(stop["cmd"], json!("foley.stop"));

    let mute = broker.invoke_ctl_command("hardware.foley_mute", json!({ "muted": true }))?;
    assert_eq!(mute["ok"], json!(true));
    assert_eq!(mute["audio_muted"], json!(true));

    // config_get & config_set with valid bounds.
    let cfg_set = broker.invoke_ctl_command(
        "hardware.config_set",
        json!({
            "amoled_brightness": 220,
            "audio_volume": 80,
            "rgb_cap_ma": 180,
            "rgb_mode": "solid",
            "rgb_color": "#C8A86B",
            "default_avatar": "happy"
        }),
    )?;
    assert_eq!(cfg_set["ok"], json!(true));
    assert_eq!(cfg_set["amoled_brightness"], json!(220));
    assert_eq!(cfg_set["rgb_cap_ma"], json!(180));

    let cfg_get = broker.invoke_ctl_command("hardware.config_get", json!({}))?;
    assert_eq!(cfg_get["amoled_brightness"], json!(220));
    assert_eq!(cfg_get["default_avatar"], json!("happy"));

    // anim_play.
    let anim = broker.invoke_ctl_command(
        "hardware.anim_play",
        json!({ "asset_id": "sparkle_01", "duration_ms": 1500, "loop": false }),
    )?;
    assert_eq!(anim["ok"], json!(true));
    assert_eq!(anim["asset_id"], json!("sparkle_01"));

    // frame_push (binary pixel frame 0x02): 2x2 rgb565_raw = 8 bytes -> base64 "AAAAAAAAAAA="
    let frame = broker.invoke_ctl_command(
        "hardware.frame_push",
        json!({
            "x": 0,
            "y": 0,
            "w": 2,
            "h": 2,
            "encoding": "rgb565_raw",
            "flags": 1,
            "data_b64": "AAAAAAAAAAA="
        }),
    )?;
    assert_eq!(frame["ok"], json!(true));
    assert_eq!(frame["cmd"], json!("frame.push"));
    assert_eq!(frame["flushed"], json!(true));

    // asset_upload -> asset_list -> asset_delete.
    let up = broker.invoke_ctl_command(
        "hardware.asset_upload",
        json!({
            "asset_id": "custom_chime",
            "kind": "foley_wav",
            "offset": 0,
            "total_size": 4,
            "data_b64": "UklGRg==",
            "final": true
        }),
    )?;
    assert_eq!(up["ok"], json!(true));
    assert_eq!(up["bytes_written"], json!(4));
    assert_eq!(up["complete"], json!(true));

    let list = broker.invoke_ctl_command("hardware.asset_list", json!({}))?;
    assert_eq!(list["assets"][0]["asset_id"], json!("custom_chime"));

    let del = broker.invoke_ctl_command(
        "hardware.asset_delete",
        json!({ "asset_id": "custom_chime" }),
    )?;
    assert_eq!(del["ok"], json!(true));

    // telemetry_subscribe.
    let sub = broker.invoke_ctl_command(
        "hardware.telemetry_subscribe",
        json!({ "enabled": true, "rate_hz": 25 }),
    )?;
    assert_eq!(sub["ok"], json!(true));
    assert_eq!(sub["rate_hz"], json!(25));

    Ok(())
}

#[test]
fn vial_lighting_and_switch_matrix_match_pad_hid_transport_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let mock_vial = MockVialHidTransport {
        switch_matrix: vec![0b0000_0101], // Key 0 + Key 2 pressed
        ..Default::default()
    };

    let broker = HardwareBroker::with_vial(
        MockHardwareTransport::default(),
        mock_vial,
        Duration::from_millis(500),
        None,
    );

    // 1. vial_get_switch_matrix (0x02 / 0x03).
    let mat = broker.invoke_ctl_command("hardware.vial_get_switch_matrix", json!({}))?;
    assert_eq!(mat["ok"], json!(true));
    assert_eq!(mat["mask"], json!(5));
    assert_eq!(mat["row0_mask"], json!(5));
    assert_eq!(mat["pressed_keys"], json!([true, false, true]));
    assert_eq!(mat["data"][0], json!(5));

    // 2. vial_get_keyboard_value (0x02 / 0x01 uptime).
    let kv =
        broker.invoke_ctl_command("hardware.vial_get_keyboard_value", json!({ "value_id": 1 }))?;
    assert_eq!(kv["ok"], json!(true));
    assert_eq!(kv["value_id"], json!(1));
    assert!(kv["data"].is_array());

    // 3. vial_set_lighting_value (0x07) & vial_get_lighting_value (0x08).
    let set_rgb = broker.invoke_ctl_command(
        "hardware.vial_set_lighting_value",
        json!({
            "subcmd": VIALRGB_CMD_MODE,
            "data": [2, 0, 140, 120, 255, 70],
            "effect_id": 2,
            "speed": 140,
            "hue": 120,
            "sat": 255,
            "val": 70
        }),
    )?;
    assert_eq!(set_rgb["ok"], json!(true));
    assert_eq!(set_rgb["subcmd"], json!(VIALRGB_CMD_MODE));

    let get_rgb = broker.invoke_ctl_command(
        "hardware.vial_get_lighting_value",
        json!({ "subcmd": VIALRGB_CMD_MODE }),
    )?;
    assert_eq!(get_rgb["ok"], json!(true));
    assert_eq!(get_rgb["effect_id"], json!(2));
    assert_eq!(get_rgb["speed"], json!(140));
    assert_eq!(get_rgb["hue"], json!(120));
    assert_eq!(get_rgb["sat"], json!(255));
    assert_eq!(get_rgb["val"], json!(70));
    assert_eq!(get_rgb["data"][0], json!(2));
    assert_eq!(get_rgb["data"][5], json!(70));

    Ok(())
}

#[test]
fn espflash_validates_bin_sha256_triggers_bootloader_and_invokes_runner()
-> Result<(), Box<dyn std::error::Error>> {
    let root = scratch_dir("espflash")?;
    let bin_path = root.join("owo_terminal.bin");
    let bin_bytes = b"\xE9\x04\x02\x20OwO-Terminal-Test-Firmware";
    fs::write(&bin_path, bin_bytes)?;
    let expected_sha = sha256_hex(bin_bytes);

    let symlink_path = root.join("linked.bin");
    symlink(&bin_path, &symlink_path)?;

    let not_bin = root.join("notes.txt");
    fs::write(&not_bin, b"not firmware")?;

    // CP2102N port selector picks VID 0x10C4 and excludes VID 0x303A.
    let candidates = vec![
        SerialPortCandidate {
            path: "/dev/cu.usbmodem14201".into(),
            vendor_id: Some(OWO_USB_ESPRESSIF_VENDOR_ID),
        },
        SerialPortCandidate {
            path: "/dev/cu.usbserial-0001".into(),
            vendor_id: Some(OWO_USB_SILABS_CP2102N_VENDOR_ID),
        },
    ];
    assert_eq!(
        select_cp2102n_flash_ports(&candidates, None),
        vec!["/dev/cu.usbserial-0001".to_string()]
    );

    let runner = Arc::new(MockEspflashRunner::new());
    struct SharedRunner(Arc<MockEspflashRunner>);
    impl owo_hw_broker::EspflashRunner for SharedRunner {
        fn flash(
            &self,
            req: &owo_hw_broker::EspflashRequest,
        ) -> Result<Value, owo_hw_broker::BrokerError> {
            self.0.flash(req)
        }
    }

    let broker = HardwareBroker::new(MockHardwareTransport::default())
        .with_espflash_runner(Box::new(SharedRunner(Arc::clone(&runner))));

    // Reject path traversal, symlinks, non-.bin, wrong SHA-256, and bad confirm.
    for bad_args in [
        json!({ "confirm": "WRONG", "firmware_path": bin_path }),
        json!({ "confirm": "ESPFLASH", "firmware_path": "/tmp/../etc/evil.bin" }),
        json!({ "confirm": "ESPFLASH", "firmware_path": symlink_path }),
        json!({ "confirm": "ESPFLASH", "firmware_path": not_bin }),
        json!({
            "confirm": "ESPFLASH",
            "firmware_path": bin_path,
            "firmware_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        }),
    ] {
        assert!(
            broker
                .invoke_ctl_command("hardware.espflash", bad_args.clone())
                .is_err(),
            "expected invalid espflash args to fail: {bad_args}"
        );
    }
    assert!(runner.recorded_calls().is_empty());

    // Valid flash with explicit CP2102N port succeeds and records exact request.
    let res = broker.invoke_ctl_command(
        "hardware.espflash",
        json!({
            "confirm": "ESPFLASH",
            "firmware_path": bin_path,
            "firmware_sha256": expected_sha,
            "port": "/dev/cu.usbserial-0001",
            "dry_run": false
        }),
    )?;
    assert_eq!(res["ok"], json!(true));
    assert_eq!(res["cmd"], json!("espflash"));
    assert_eq!(res["firmware_sha256"], json!(expected_sha));
    assert_eq!(res["firmware_bytes"], json!(bin_bytes.len()));
    assert_eq!(res["bootloader"]["bootloader_ready"], json!(true));
    assert_eq!(res["flash"]["flashed"], json!(true));

    let calls = runner.recorded_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].port, "/dev/cu.usbserial-0001");
    assert_eq!(calls[0].firmware_sha256, expected_sha);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn adversarial_fuzz_payloads_rejected_cleanly_with_zero_panics() {
    let broker = HardwareBroker::with_vial(
        MockHardwareTransport::default(),
        MockVialHidTransport::default(),
        Duration::from_millis(200),
        None,
    );

    let bad_calls: Vec<(&str, Value)> = vec![
        // config_set bounds violations
        ("hardware.config_set", json!({ "amoled_brightness": 256 })),
        ("hardware.config_set", json!({ "audio_volume": 101 })),
        ("hardware.config_set", json!({ "rgb_cap_ma": 49 })),
        ("hardware.config_set", json!({ "rgb_cap_ma": 201 })),
        ("hardware.config_set", json!({ "wifi_password": "secret" })),
        ("hardware.config_set", json!({ "unknown_key": 1 })),
        // frame_push alignment / bounds / payload violations
        (
            "hardware.frame_push",
            json!({ "x": 1, "y": 0, "w": 2, "h": 2, "encoding": "rgb565_raw", "data_b64": "AAAAAAAAAAA=" }),
        ),
        (
            "hardware.frame_push",
            json!({ "x": 598, "y": 0, "w": 4, "h": 2, "encoding": "rgb565_raw", "data_b64": "AAAAAAAAAAA=" }),
        ),
        (
            "hardware.frame_push",
            json!({ "x": 0, "y": 0, "w": 2, "h": 2, "encoding": "qoi", "data_b64": "AAAAAAAAAAA=" }),
        ),
        (
            "hardware.frame_push",
            json!({ "x": 0, "y": 0, "w": 2, "h": 2, "encoding": "rgb565_raw", "data_b64": "!!!bad!!!" }),
        ),
        // asset_upload bounds & final mismatch
        (
            "hardware.asset_upload",
            json!({ "asset_id": "../evil", "kind": "avatar", "offset": 0, "total_size": 4, "data_b64": "AAAA", "final": true }),
        ),
        (
            "hardware.asset_upload",
            json!({ "asset_id": "ok_id", "kind": "avatar", "offset": 0, "total_size": 300_000, "data_b64": "AAAA", "final": false }),
        ),
        (
            "hardware.asset_upload",
            json!({ "asset_id": "ok_id", "kind": "avatar", "offset": 0, "total_size": 10, "data_b64": "AAAA", "final": true }),
        ),
        // telemetry_subscribe out-of-range rate
        (
            "hardware.telemetry_subscribe",
            json!({ "enabled": true, "rate_hz": 0 }),
        ),
        (
            "hardware.telemetry_subscribe",
            json!({ "enabled": true, "rate_hz": 31 }),
        ),
        // viewer_* invalid payloads
        ("hardware.viewer_set_view", json!({ "mode": "hologram" })),
        (
            "hardware.viewer_set_camera",
            json!({ "preset": "nonexistent" }),
        ),
        (
            "hardware.viewer_set_camera",
            json!({ "position": [99999.0, 0.0, 0.0], "target": [0.0, 0.0, 0.0], "fov": 45.0 }),
        ),
        (
            "hardware.viewer_set_blowout",
            json!({ "mode": "full_blowout", "factor": 1.5, "show_cables": false }),
        ),
        (
            "hardware.viewer_select_parts",
            json!({ "selected": ["terminal/../escape"] }),
        ),
        (
            "hardware.viewer_select_parts",
            json!({ "selected": ["U1", "U1"] }),
        ),
        (
            "hardware.viewer_set_schematic",
            json!({ "highlight_designators": ["bad_desig"] }),
        ),
        (
            "hardware.viewer_ack_state",
            json!({ "applied_revision": 999 }),
        ),
        (
            "hardware.viewer_capture_screenshot",
            json!({ "width": 0, "height": 100 }),
        ),
        (
            "hardware.viewer_capture_screenshot",
            json!({ "width": 8193, "height": 100 }),
        ),
        // vial lighting oversize data (> 30 bytes)
        (
            "hardware.vial_set_lighting_value",
            json!({ "subcmd": 0x41, "data": vec![0u8; 31] }),
        ),
    ];

    for (cmd, args) in bad_calls {
        assert!(
            broker.invoke_ctl_command(cmd, args.clone()).is_err(),
            "expected {cmd} with {args} to be rejected"
        );
    }
}
