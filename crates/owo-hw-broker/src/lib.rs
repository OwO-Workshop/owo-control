//! Zone B1 zero-network Apple Silicon USB CDC hardware broker (`owo-hw-broker`) for
//! OwO Terminal S1-Audio (`VID 0x303A` Port 2, strictly excluding CP2102N `VID 0x10C4`).

pub mod broker;
pub mod error;
pub mod protocol;
pub mod registry;
pub mod serial;
pub mod server;

pub use broker::{
    HARDWARE_SERVICE_NAME, HardwareBroker, is_forbidden_hardware_action, safe_hardware_tools,
};
pub use error::BrokerError;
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
