use std::error::Error;
use std::time::Duration;

use owo_hw_broker::{
    HardwareBroker, MacOsSerialTransport, OWO_USB_ESPRESSIF_VENDOR_ID,
    OWO_USB_SILABS_CP2102N_VENDOR_ID, VialDeviceFilter, enumerate_serial_ports,
    enumerate_vial_devices, select_terminal_serial_ports,
};
use owo_ipc::{PeerCredentials, ServiceHandler, ToolCallParams};
use serde_json::{Value, json};

fn local_test_peer() -> PeerCredentials {
    PeerCredentials {
        uid: 0,
        gid: 0,
        pid: i32::try_from(std::process::id()).ok(),
        audit_token: None,
    }
}

#[test]
#[ignore = "HIL: requires physical OwO USB/Vial hardware"]
fn hil_live_owo_serial_discovery_and_hardware_status() -> Result<(), Box<dyn Error>> {
    let all_ports = enumerate_serial_ports();
    let terminal_ports = select_terminal_serial_ports(&all_ports, None);
    assert!(
        !terminal_ports.is_empty(),
        "expected at least one OwO Terminal S1-Audio USB serial port (VID 0x303A); discovered {all_ports:?}"
    );
    for port_path in &terminal_ports {
        let candidate = all_ports
            .iter()
            .find(|c| &c.path == port_path)
            .ok_or("selected port path missing from enumerated candidates")?;
        assert_eq!(candidate.vendor_id, Some(OWO_USB_ESPRESSIF_VENDOR_ID));
        assert_ne!(candidate.vendor_id, Some(OWO_USB_SILABS_CP2102N_VENDOR_ID));
    }

    let broker = HardwareBroker::new(MacOsSerialTransport::new(None, Duration::from_millis(500)));
    let res = broker.call_tool(
        &local_test_peer(),
        ToolCallParams {
            name: "hardware_status".into(),
            arguments: json!({}),
        },
    )?;
    assert!(!res.is_error, "hardware_status returned error: {res:?}");
    let text = res
        .content
        .first()
        .map(|c| c.text.as_str())
        .ok_or("hardware_status returned empty content")?;
    let parsed: Value = serde_json::from_str(text)?;
    assert!(
        parsed.is_object(),
        "expected JSON object from hardware_status, got: {parsed}"
    );
    Ok(())
}

#[test]
#[ignore = "HIL: requires physical OwO USB/Vial hardware"]
fn hil_live_vial_hid_device_discovery() -> Result<(), Box<dyn Error>> {
    let filter = VialDeviceFilter::owo_pad();
    let devices = enumerate_vial_devices(filter);
    assert!(
        !devices.is_empty(),
        "expected at least one connected OwO Pad Vial Raw HID device matching {filter:?}"
    );
    for dev in &devices {
        assert!(
            filter.matches(dev),
            "discovered device did not match OwO Pad filter: {dev:?}"
        );
    }
    Ok(())
}
