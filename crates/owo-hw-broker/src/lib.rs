//! Zone B1 zero-network Apple Silicon hardware broker (`owo-hw-broker`) for
//! OwO Terminal S1-Audio (`VID 0x303A` Port 2, strictly excluding CP2102N `VID 0x10C4`)
//! and OwO Pad Vial Raw HID (`VID 0x1209`, usage page `0xFF60`, usage `0x61`).

pub mod approval;
pub mod broker;
pub mod error;
pub mod launchd;
pub mod owod_bridge;
pub mod protocol;
pub mod registry;
pub mod serial;
pub mod server;
pub mod vial;
pub mod viewer;

pub use approval::{
    MAX_APPROVAL_FILES_SCAN, default_approvals_dir, verify_and_consume_hardware_approval,
    verify_and_consume_vial_write_approval,
};
pub use broker::{
    EspflashRequest, EspflashRunner, HARDWARE_SERVICE_NAME, HardwareBroker, HardwarePresence,
    MockEspflashRunner, SystemEspflashRunner, is_approval_gated_hardware_action,
    is_forbidden_hardware_action, safe_hardware_tools,
};
pub use error::BrokerError;
pub use launchd::{
    LAUNCH_AGENT_LABEL, LAUNCHD_BROKER_SOCKET_NAME, LaunchAgentPaths, LaunchctlRunner,
    SystemLaunchctlRunner, adopt_launchd_socket, install_launch_agent, render_launch_agent_plist,
    uninstall_launch_agent,
};
pub use owod_bridge::{
    BuddyMirrorState, OwodBridgeConfig, apply_logging_state_payload, build_presence_publish_params,
    build_viewer_state_publish_params, hardware_ability_manifest, run_owod_bridge_until,
    summary_state_as_avatar,
};
pub use protocol::{
    DecodedWireFrame, MAX_ASSET_BYTES, MAX_ASSET_UPLOAD_CHUNK_BYTES, MAX_FIRMWARE_BIN_BYTES,
    MAX_PIXEL_DATA_BYTES, OWO_PROTOCOL_MAX_COBS_BYTES, OWO_PROTOCOL_MAX_RAW_FRAME_BYTES,
    OWO_PROTOCOL_VERSION_V1, OWO_USB_ESPRESSIF_VENDOR_ID, OWO_USB_SILABS_CP2102N_VENDOR_ID,
    OwoWireFrameType, SerialPortCandidate, WireFrameStreamDecoder, compute_crc16_ccitt_false,
    decode_base64_strict, decode_canonical_cobs, encode_canonical_cobs, pack_wire_frame,
    select_cp2102n_flash_ports, select_terminal_serial_ports, take_next_sequence,
    unpack_wire_frame, validate_firmware_bin_file, validate_hello_response_frame,
};
pub use registry::default_broker_socket_path;
pub use serial::{
    ESP32_FIRMWARE_LOG_TARGET, HardwareTransport, MacOsSerialTransport, MockHardwareTransport,
    emit_esp32_diagnostic, enumerate_serial_ports, log_esp32_diagnostic,
};
pub use server::{
    BrokerExitReason, BrokerServerConfig, serve_broker_until, serve_broker_with_listener,
};
pub use vial::{
    MacOsVialHidTransport, MockVialHidTransport, OWO_PAD_DEFAULT_PID, OWO_PAD_DEFAULT_VID,
    VIA_KB_VALUE_SWITCH_MATRIX_STATE, VIAL_DEFAULT_TIMEOUT_MS, VIAL_HID_REPORT_LEN,
    VIAL_MAX_BUFFER_BYTES, VIAL_SUBCMD_PAYLOAD_MAX_BYTES, VIAL_USAGE, VIAL_USAGE_PAGE,
    VIALRGB_CMD_MODE, VialDeviceFilter, VialDeviceInfo, VialHidTransport, enumerate_vial_devices,
    transact_vial_report, vial_get_keyboard_value, vial_get_keycode, vial_get_keymap_buffer,
    vial_get_layer_count, vial_get_lighting_value, vial_get_macro_buffer,
    vial_get_protocol_version, vial_get_switch_matrix, vial_reset_eeprom, vial_set_keycode,
    vial_set_lighting_value, vial_set_macro_buffer,
};
pub use viewer::{
    DEFAULT_SCREENSHOT_HEIGHT, DEFAULT_SCREENSHOT_WIDTH, MAX_SCREENSHOT_DIMENSION,
    VIEWER_STATE_TABLE_KEY, ViewerBlowoutState, ViewerCameraState, ViewerModelState,
    ViewerSchematicPan, ViewerSchematicState, ViewerScreenshotResult, ViewerSelectionState,
    ViewerStateV1, default_viewer_screenshots_dir,
};
