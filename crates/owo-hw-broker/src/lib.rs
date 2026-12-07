//! Zone B1 zero-network Apple Silicon hardware broker (`owo-hw-broker`) for
//! OwO Terminal S1-Audio (`VID 0x303A` Port 2, strictly excluding CP2102N `VID 0x10C4`)
//! and OwO Pad Vial Raw HID (`VID 0x1209`, usage page `0xFF60`, usage `0x61`).

pub mod approval;
pub mod broker;
pub mod error;
pub mod launchd;
pub mod protocol;
pub mod registry;
pub mod serial;
pub mod server;
pub mod vial;

pub use approval::{default_approvals_dir, verify_vial_write_approval};
pub use broker::{
    HARDWARE_SERVICE_NAME, HardwareBroker, is_forbidden_hardware_action, safe_hardware_tools,
};
pub use error::BrokerError;
pub use launchd::{
    LAUNCH_AGENT_LABEL, LAUNCH_AGENT_PLIST_TEMPLATE, LaunchAgentPaths, LaunchctlRunner,
    SystemLaunchctlRunner, current_uid, install_launch_agent, render_launch_agent_plist,
    uninstall_launch_agent, xml_escape,
};
pub use protocol::{
    DecodedWireFrame, OWO_PROTOCOL_MAX_COBS_BYTES, OWO_PROTOCOL_MAX_RAW_FRAME_BYTES,
    OWO_PROTOCOL_VERSION_V1, OWO_USB_ESPRESSIF_VENDOR_ID, OWO_USB_SILABS_CP2102N_VENDOR_ID,
    OwoWireFrameType, SerialPortCandidate, WireFrameStreamDecoder, compute_crc16_ccitt_false,
    decode_canonical_cobs, encode_canonical_cobs, pack_wire_frame, select_terminal_serial_ports,
    take_next_sequence, unpack_wire_frame, validate_hello_response_frame,
};
pub use registry::{default_broker_socket_path, register_hardware_service};
pub use serial::{
    HardwareTransport, MacOsSerialTransport, MockHardwareTransport, enumerate_serial_ports,
};
pub use server::{BrokerExitReason, BrokerServerConfig, serve_broker_until};
pub use vial::{
    MacOsVialHidTransport, MockVialHidTransport, OWO_PAD_DEFAULT_PID, OWO_PAD_DEFAULT_VID,
    VIA_CMD_DYNAMIC_KEYMAP_GET_BUFFER, VIA_CMD_DYNAMIC_KEYMAP_GET_KEYCODE,
    VIA_CMD_DYNAMIC_KEYMAP_GET_LAYER_COUNT, VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER,
    VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER_SIZE, VIA_CMD_DYNAMIC_KEYMAP_MACRO_SET_BUFFER,
    VIA_CMD_DYNAMIC_KEYMAP_SET_KEYCODE, VIA_CMD_EEPROM_RESET, VIA_CMD_GET_PROTOCOL_VERSION,
    VIAL_DEFAULT_TIMEOUT_MS, VIAL_HID_REPORT_LEN, VIAL_MACRO_CHUNK_MAX_BYTES,
    VIAL_MAX_BUFFER_BYTES, VIAL_USAGE, VIAL_USAGE_PAGE, VialDeviceFilter, VialDeviceInfo,
    VialHidTransport, enumerate_vial_devices, transact_vial_report, vial_get_keycode,
    vial_get_keymap_buffer, vial_get_layer_count, vial_get_macro_buffer,
    vial_get_macro_buffer_size, vial_get_protocol_version, vial_reset_eeprom, vial_set_keycode,
    vial_set_macro_buffer,
};
