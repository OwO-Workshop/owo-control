//! Exact OwO Terminal Open Wire Protocol v1 (`owo-terminal/docs/PROTOCOL.md`):
//! canonical COBS framing, `CRC-16/CCITT-FALSE`, USB VID `0x303A` Port 2 port selection
//! (strictly excluding Silicon Labs CP2102N `VID 0x10C4`), and safe command builders.

use std::collections::HashSet;
use std::path::{Component, Path};

use serde_json::{Map, Value, json};

use crate::error::BrokerError;

/// Wire Protocol v1 version byte (`0x01`).
pub const OWO_PROTOCOL_VERSION_V1: u8 = 0x01;
/// Fixed header length in bytes (`version`, `frame_type`, big-endian `seq`).
pub const OWO_PROTOCOL_HEADER_BYTES: usize = 4;
/// Trailing big-endian `CRC-16/CCITT-FALSE` length in bytes.
pub const OWO_PROTOCOL_CRC_BYTES: usize = 2;
/// Minimum unencoded raw frame size (`4`-byte header + `2`-byte CRC).
pub const OWO_PROTOCOL_MIN_RAW_FRAME_BYTES: usize =
    OWO_PROTOCOL_HEADER_BYTES + OWO_PROTOCOL_CRC_BYTES;
/// Maximum unencoded raw frame size (`4096` bytes per `PROTOCOL.md` §2).
pub const OWO_PROTOCOL_MAX_RAW_FRAME_BYTES: usize = 4096;
/// Maximum JSON/binary payload bytes inside one raw frame (`4096 - 6 = 4090`).
pub const OWO_PROTOCOL_MAX_PAYLOAD_BYTES: usize =
    OWO_PROTOCOL_MAX_RAW_FRAME_BYTES - OWO_PROTOCOL_MIN_RAW_FRAME_BYTES;
/// Canonical COBS worst-case wire length excluding trailing `0x00` delimiter (`4113` bytes).
pub const OWO_PROTOCOL_MAX_COBS_BYTES: usize =
    OWO_PROTOCOL_MAX_RAW_FRAME_BYTES + OWO_PROTOCOL_MAX_RAW_FRAME_BYTES.div_ceil(254);
/// Wire packet delimiter (`0x00`).
pub const OWO_PROTOCOL_FRAME_DELIMITER: u8 = 0x00;

/// `CRC-16/CCITT-FALSE` polynomial (`0x1021`).
pub const OWO_CRC16_POLYNOMIAL: u16 = 0x1021;
/// `CRC-16/CCITT-FALSE` initial register value (`0xFFFF`).
pub const OWO_CRC16_INITIAL_VALUE: u16 = 0xFFFF;

/// Espressif native USB CDC Vendor ID (`Hub Port 2`, Wire Protocol v1 runtime port).
pub const OWO_USB_ESPRESSIF_VENDOR_ID: u16 = 0x303A;
/// Silicon Labs CP2102N Vendor ID (`Hub Port 3`, UART0 flashing port — strictly excluded!).
pub const OWO_USB_SILABS_CP2102N_VENDOR_ID: u16 = 0x10C4;
/// Nominal baud rate for native USB CDC (`115200 8N1`).
pub const OWO_USB_DEFAULT_BAUD_RATE: u32 = 115_200;

/// Maximum UTF-8 byte lengths matching `owo-terminal/docs/PROTOCOL.md`.
pub const MAX_SUBTITLE_BYTES: usize = 64;
pub const MAX_CARD_TITLE_BYTES: usize = 64;
pub const MAX_CARD_LINES: usize = 6;
pub const MAX_CARD_LINE_BYTES: usize = 80;
pub const MAX_CARD_MONO_SNIPPET_BYTES: usize = 128;
pub const MAX_CLIP_ID_BYTES: usize = 48;
pub const MAX_SERIAL_PORT_PATH_BYTES: usize = 256;
pub const MAX_FIRMWARE_PATH_BYTES: usize = 512;
pub const MAX_FIRMWARE_BIN_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ASSET_BYTES: usize = 256 * 1024;
pub const MAX_ASSET_UPLOAD_CHUNK_BYTES: usize = 2048;
pub const MAX_PIXEL_DATA_BYTES: usize = OWO_PROTOCOL_MAX_PAYLOAD_BYTES - 12;
pub const OWO_DISPLAY_WIDTH: u16 = 600;
pub const OWO_DISPLAY_HEIGHT: u16 = 450;
pub const OWO_RGB_MIN_CAP_MA: u64 = 50;
pub const OWO_RGB_MAX_CAP_MA: u64 = 200;
pub const MAX_WIFI_SSID_BYTES: usize = 32;
pub const MAX_WIFI_PASSWORD_BYTES: usize = 64;

/// Wire Protocol v1 frame types (`PROTOCOL.md` §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OwoWireFrameType {
    Command = 0x01,
    BinaryPixel = 0x02,
    Response = 0x03,
    Event = 0x04,
}

impl OwoWireFrameType {
    /// Decodes a raw frame type byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Command),
            0x02 => Some(Self::BinaryPixel),
            0x03 => Some(Self::Response),
            0x04 => Some(Self::Event),
            _ => None,
        }
    }
}

/// Decoded Wire Protocol v1 frame after canonical COBS decoding and CRC-16 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedWireFrame {
    pub version: u8,
    pub frame_type: OwoWireFrameType,
    pub sequence_id: u16,
    pub payload: Vec<u8>,
}

/// Computes `CRC-16/CCITT-FALSE` (poly `0x1021`, init `0xFFFF`, unreflected, xorout `0x0000`).
#[must_use]
pub fn compute_crc16_ccitt_false(bytes: &[u8]) -> u16 {
    let mut crc = OWO_CRC16_INITIAL_VALUE;
    for &byte in bytes {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ OWO_CRC16_POLYNOMIAL;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Canonical COBS encoder matching `owo-terminal/docs/PROTOCOL.md` §3.4 byte-for-byte.
///
/// Exact multiples of 254 non-zero bytes omit any trailing `0x01` code byte; does not append `0x00`.
#[must_use]
pub fn encode_canonical_cobs(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return vec![0x01];
    }

    let max_output_len = input.len() + input.len().div_ceil(254) + 1;
    let mut output = vec![0_u8; max_output_len];
    let mut code_index: usize = 0;
    let mut write_index: usize = 1;
    let mut code: u8 = 1;

    for (read_index, &byte_value) in input.iter().enumerate() {
        let has_next_byte = read_index + 1 < input.len();
        if byte_value == 0x00 {
            output[code_index] = code;
            code = 1;
            code_index = write_index;
            write_index += 1;
        } else {
            output[write_index] = byte_value;
            write_index += 1;
            code += 1;
            if code == 0xFF {
                output[code_index] = code;
                code = 1;
                code_index = write_index;
                if has_next_byte {
                    write_index += 1;
                }
            }
        }
    }

    if code_index < write_index {
        output[code_index] = code;
    }
    output.truncate(write_index);
    output
}

/// Decodes one canonical COBS frame (without trailing `0x00`) with strict output size ceiling.
pub fn decode_canonical_cobs(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, BrokerError> {
    if input.is_empty() {
        return Err(BrokerError::Framing);
    }

    let mut output = Vec::with_capacity(input.len().min(max_output_bytes));
    let mut read_index: usize = 0;

    while read_index < input.len() {
        let code = input[read_index];
        read_index += 1;
        if code == 0x00 {
            return Err(BrokerError::Framing);
        }

        let copy_count = usize::from(code - 1);
        if read_index + copy_count > input.len() {
            return Err(BrokerError::Framing);
        }
        if output.len() + copy_count > max_output_bytes {
            return Err(BrokerError::PayloadTooLarge);
        }

        for _ in 0..copy_count {
            let byte_value = input[read_index];
            read_index += 1;
            if byte_value == 0x00 {
                return Err(BrokerError::Framing);
            }
            output.push(byte_value);
        }

        if code < 0xFF && read_index < input.len() {
            if output.len() >= max_output_bytes {
                return Err(BrokerError::PayloadTooLarge);
            }
            output.push(0x00);
        }
    }

    Ok(output)
}

/// Packs header + payload + big-endian CRC-16, canonical COBS-encodes, and appends trailing `0x00`.
pub fn pack_wire_frame(
    frame_type: OwoWireFrameType,
    sequence_id: u16,
    payload: &[u8],
) -> Result<Vec<u8>, BrokerError> {
    if payload.len() > OWO_PROTOCOL_MAX_PAYLOAD_BYTES {
        return Err(BrokerError::PayloadTooLarge);
    }

    let raw_len = OWO_PROTOCOL_HEADER_BYTES + payload.len() + OWO_PROTOCOL_CRC_BYTES;
    let mut raw_frame = Vec::with_capacity(raw_len);
    raw_frame.push(OWO_PROTOCOL_VERSION_V1);
    raw_frame.push(frame_type as u8);
    raw_frame.extend_from_slice(&sequence_id.to_be_bytes());
    raw_frame.extend_from_slice(payload);
    let crc = compute_crc16_ccitt_false(&raw_frame);
    raw_frame.extend_from_slice(&crc.to_be_bytes());

    let mut wire = encode_canonical_cobs(&raw_frame);
    if wire.len() > OWO_PROTOCOL_MAX_COBS_BYTES {
        return Err(BrokerError::PayloadTooLarge);
    }
    wire.push(OWO_PROTOCOL_FRAME_DELIMITER);
    Ok(wire)
}

/// Unpacks one canonical COBS frame (without trailing `0x00`), verifying CRC-16, version, and type.
pub fn unpack_wire_frame(cobs_without_delimiter: &[u8]) -> Result<DecodedWireFrame, BrokerError> {
    if cobs_without_delimiter.is_empty() {
        return Err(BrokerError::Framing);
    }
    if cobs_without_delimiter.len() > OWO_PROTOCOL_MAX_COBS_BYTES {
        return Err(BrokerError::PayloadTooLarge);
    }

    let raw_frame =
        decode_canonical_cobs(cobs_without_delimiter, OWO_PROTOCOL_MAX_RAW_FRAME_BYTES)?;
    if raw_frame.len() < OWO_PROTOCOL_MIN_RAW_FRAME_BYTES {
        return Err(BrokerError::Framing);
    }

    let crc_offset = raw_frame.len() - OWO_PROTOCOL_CRC_BYTES;
    let expected_crc = compute_crc16_ccitt_false(&raw_frame[..crc_offset]);
    let received_crc = u16::from_be_bytes([raw_frame[crc_offset], raw_frame[crc_offset + 1]]);
    if expected_crc != received_crc {
        return Err(BrokerError::CrcMismatch);
    }

    let version = raw_frame[0];
    if version != OWO_PROTOCOL_VERSION_V1 {
        return Err(BrokerError::UnsupportedVersion(version));
    }
    let Some(frame_type) = OwoWireFrameType::from_byte(raw_frame[1]) else {
        return Err(BrokerError::Framing);
    };
    let sequence_id = u16::from_be_bytes([raw_frame[2], raw_frame[3]]);
    let payload = raw_frame[OWO_PROTOCOL_HEADER_BYTES..crc_offset].to_vec();

    Ok(DecodedWireFrame {
        version,
        frame_type,
        sequence_id,
        payload,
    })
}

/// Resync-safe streaming accumulator for USB CDC byte chunks (`0x00`-delimited COBS frames).
#[derive(Debug, Clone, Default)]
pub struct WireFrameStreamDecoder {
    accumulator: Vec<u8>,
    overflowed: bool,
}

impl WireFrameStreamDecoder {
    /// Creates an empty stream decoder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            accumulator: Vec::with_capacity(256),
            overflowed: false,
        }
    }

    /// Feeds raw serial bytes and emits every decoded frame or error encountered.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Result<DecodedWireFrame, BrokerError>> {
        let mut results = Vec::new();
        for &byte_value in chunk {
            if byte_value == OWO_PROTOCOL_FRAME_DELIMITER {
                if self.overflowed {
                    self.overflowed = false;
                    self.accumulator.clear();
                    results.push(Err(BrokerError::PayloadTooLarge));
                    continue;
                }
                if self.accumulator.is_empty() {
                    continue;
                }
                let frame = unpack_wire_frame(&self.accumulator);
                self.accumulator.clear();
                results.push(frame);
                continue;
            }

            if self.overflowed {
                continue;
            }
            if self.accumulator.len() >= OWO_PROTOCOL_MAX_COBS_BYTES {
                self.overflowed = true;
                continue;
            }
            self.accumulator.push(byte_value);
        }
        results
    }
}

/// Advances a wrapping non-zero Wire Protocol v1 sequence counter (`1..=65535`).
pub fn take_next_sequence(counter: &mut u16) -> u16 {
    let current = if *counter == 0 { 1 } else { *counter };
    *counter = current.wrapping_add(1);
    if *counter == 0 {
        *counter = 1;
    }
    current
}

/// Discovered macOS serial port candidate from IOKit `IOSerialBSDClient`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialPortCandidate {
    pub path: String,
    pub vendor_id: Option<u16>,
}

/// Validates an explicit serial device path (absolute POSIX path, no control chars or `..`).
pub fn validate_serial_port_path(port: &str) -> Result<(), BrokerError> {
    if port.is_empty() || port.len() > MAX_SERIAL_PORT_PATH_BYTES {
        return Err(BrokerError::InvalidArg(format!(
            "serial_port must be 1..={MAX_SERIAL_PORT_PATH_BYTES} bytes"
        )));
    }
    if port.trim() != port || port.bytes().any(|b| b.is_ascii_control()) {
        return Err(BrokerError::InvalidArg(
            "serial_port must not contain whitespace padding or control characters".into(),
        ));
    }
    if !port.starts_with('/') {
        return Err(BrokerError::InvalidArg(
            "serial_port must be an absolute POSIX device path".into(),
        ));
    }
    if Path::new(port)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(BrokerError::InvalidArg(
            "serial_port must not contain '..' traversal".into(),
        ));
    }
    Ok(())
}

/// Filters and ranks macOS serial ports for OwO Terminal Wire Protocol v1 auto-discovery:
/// - Strictly selects Espressif native USB CDC (`VID 0x303A`, Hub Port 2) `/dev/cu.*` paths.
/// - Strictly excludes Silicon Labs CP2102N (`VID 0x10C4`, Hub Port 3 flashing UART) so DTR/RTS
///   auto-reset is never triggered during runtime!
/// - Excludes Bluetooth, debug-console, WLAN, and `/dev/tty.*` dial-in devices.
#[must_use]
pub fn select_terminal_serial_ports(
    candidates: &[SerialPortCandidate],
    configured_port: Option<&str>,
) -> Vec<String> {
    let mut ranked = Vec::new();
    let mut seen = HashSet::new();

    if let Some(explicit) = configured_port
        && validate_serial_port_path(explicit).is_ok()
        && seen.insert(explicit.to_string())
    {
        ranked.push(explicit.to_string());
    }

    for candidate in candidates {
        if !candidate.path.starts_with("/dev/cu.") {
            continue;
        }
        let lower = candidate.path.to_ascii_lowercase();
        if lower.contains("bluetooth") || lower.contains("debug-console") || lower.contains("wlan")
        {
            continue;
        }
        if candidate.vendor_id == Some(OWO_USB_SILABS_CP2102N_VENDOR_ID) {
            continue;
        }
        if candidate.vendor_id == Some(OWO_USB_ESPRESSIF_VENDOR_ID)
            && seen.insert(candidate.path.clone())
        {
            ranked.push(candidate.path.clone());
        }
    }

    ranked
}

/// Filters and ranks macOS serial ports for ESP32-S3 flashing (`espflash`) over Hub Port 3:
/// strictly selects Silicon Labs CP2102N (`VID 0x10C4`) `/dev/cu.*` paths (or an explicitly
/// validated `configured_port`) and excludes Bluetooth, debug-console, WLAN, and `/dev/tty.*`.
#[must_use]
pub fn select_cp2102n_flash_ports(
    candidates: &[SerialPortCandidate],
    configured_port: Option<&str>,
) -> Vec<String> {
    let mut ranked = Vec::new();
    let mut seen = HashSet::new();

    if let Some(explicit) = configured_port
        && validate_serial_port_path(explicit).is_ok()
        && seen.insert(explicit.to_string())
    {
        ranked.push(explicit.to_string());
    }

    for candidate in candidates {
        if !candidate.path.starts_with("/dev/cu.") {
            continue;
        }
        let lower = candidate.path.to_ascii_lowercase();
        if lower.contains("bluetooth") || lower.contains("debug-console") || lower.contains("wlan")
        {
            continue;
        }
        if candidate.vendor_id == Some(OWO_USB_SILABS_CP2102N_VENDOR_ID)
            && seen.insert(candidate.path.clone())
        {
            ranked.push(candidate.path.clone());
        }
    }

    ranked
}

/// Validates a local `.bin` firmware path (no traversal, no control chars, `.bin` suffix,
/// `O_NOFOLLOW` symlink refusal, regular file `1..=16 MiB`) and returns its lowercase SHA-256 hex
/// digest and byte length.
pub fn validate_firmware_bin_file(path_str: &str) -> Result<(String, u64), BrokerError> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    if path_str.is_empty() || path_str.len() > MAX_FIRMWARE_PATH_BYTES {
        return Err(BrokerError::InvalidArg(format!(
            "'firmware_path' must be 1..={MAX_FIRMWARE_PATH_BYTES} bytes"
        )));
    }
    if path_str.trim() != path_str || path_str.bytes().any(|b| b.is_ascii_control()) {
        return Err(BrokerError::InvalidArg(
            "'firmware_path' must not contain whitespace padding or control characters".into(),
        ));
    }
    let path = Path::new(path_str);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(BrokerError::InvalidArg(
            "'firmware_path' must not contain '..' traversal".into(),
        ));
    }
    let is_bin = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("bin"));
    if !is_bin {
        return Err(BrokerError::InvalidArg(
            "'firmware_path' must point to a .bin firmware image".into(),
        ));
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| BrokerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| BrokerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(BrokerError::InvalidArg(
            "'firmware_path' must be a regular file".into(),
        ));
    }
    let len = meta.len();
    if len == 0 || len > MAX_FIRMWARE_BIN_BYTES as u64 {
        return Err(BrokerError::InvalidArg(format!(
            "'firmware_path' size ({len} B) must be 1..={MAX_FIRMWARE_BIN_BYTES} bytes"
        )));
    }

    let mut hasher = owo_config::Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|source| BrokerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FIRMWARE_BIN_BYTES as u64 {
            return Err(BrokerError::InvalidArg(format!(
                "'firmware_path' exceeds {MAX_FIRMWARE_BIN_BYTES} byte limit"
            )));
        }
        hasher.update(&buf[..n]);
    }
    if total == 0 {
        return Err(BrokerError::InvalidArg(
            "'firmware_path' must not be empty".into(),
        ));
    }
    Ok((owo_config::encode_hex_lower(&hasher.finalize()), total))
}

/// Strictly decodes standard RFC 4648 base64 with an explicit decoded byte ceiling.
pub fn decode_base64_strict(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, BrokerError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(BrokerError::InvalidArg(
            "invalid base64 length (must be a multiple of 4)".into(),
        ));
    }
    let estimated_max = (bytes.len() / 4) * 3;
    if estimated_max > max_decoded_bytes + 2 {
        return Err(BrokerError::InvalidArg(format!(
            "base64 payload exceeds {max_decoded_bytes} decoded bytes"
        )));
    }

    let decode_val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity(estimated_max.min(max_decoded_bytes));
    let chunk_count = bytes.len() / 4;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == chunk_count;
        let a = decode_val(chunk[0])
            .ok_or_else(|| BrokerError::InvalidArg("invalid base64 character".into()))?;
        let b = decode_val(chunk[1])
            .ok_or_else(|| BrokerError::InvalidArg("invalid base64 character".into()))?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0F) != 0 {
                return Err(BrokerError::InvalidArg("invalid base64 padding".into()));
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(BrokerError::InvalidArg("invalid base64 padding".into()));
            }
            let c = decode_val(chunk[2])
                .ok_or_else(|| BrokerError::InvalidArg("invalid base64 character".into()))?;
            if (c & 0x03) != 0 {
                return Err(BrokerError::InvalidArg("invalid base64 padding".into()));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = decode_val(chunk[2])
                .ok_or_else(|| BrokerError::InvalidArg("invalid base64 character".into()))?;
            let d = decode_val(chunk[3])
                .ok_or_else(|| BrokerError::InvalidArg("invalid base64 character".into()))?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }

        if out.len() > max_decoded_bytes {
            return Err(BrokerError::InvalidArg(format!(
                "base64 payload exceeds {max_decoded_bytes} decoded bytes"
            )));
        }
    }

    Ok(out)
}

/// Returns `true` when `hex` is an exact 7-byte `#RRGGBB` ASCII hex color.
#[must_use]
pub fn is_valid_hex_rgb(hex: &str) -> bool {
    let bytes = hex.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(u8::is_ascii_hexdigit)
}

/// Validates a clip/asset ID matching `PROTOCOL.md` (`1..=48` ASCII `[a-zA-Z0-9_-]`).
#[must_use]
pub fn is_valid_clip_id(clip_id: &str) -> bool {
    !clip_id.is_empty()
        && clip_id.len() <= MAX_CLIP_ID_BYTES
        && clip_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates a `hello` handshake response frame (`PROTOCOL.md` §5.1).
pub fn validate_hello_response_frame(
    frame: &DecodedWireFrame,
    expected_seq: u16,
) -> Result<Value, BrokerError> {
    if frame.frame_type != OwoWireFrameType::Response || frame.sequence_id != expected_seq {
        return Err(BrokerError::Framing);
    }
    let parsed: Value = serde_json::from_slice(&frame.payload).map_err(|_| BrokerError::Framing)?;
    let ok = parsed.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let proto_version = parsed
        .get("protocol_version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let has_hw_rev = parsed.get("hw_rev").and_then(Value::as_str).is_some();
    if !ok || proto_version != u64::from(OWO_PROTOCOL_VERSION_V1) || !has_hw_rev {
        return Err(BrokerError::Framing);
    }
    Ok(parsed)
}

/// Builds a `hello` command payload.
#[must_use]
pub fn build_hello_command() -> Value {
    json!({ "cmd": "hello" })
}

/// Builds a validated `avatar.set` Wire Protocol v1 command JSON from MCP tool arguments.
pub fn build_avatar_set_command(args: &Value) -> Result<Value, BrokerError> {
    let state = args
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'state'".into()))?;
    if !matches!(
        state,
        "idle" | "thinking" | "working" | "happy" | "alert" | "sleeping"
    ) {
        return Err(BrokerError::InvalidArg(format!(
            "invalid avatar state '{state}' (expected idle|thinking|working|happy|alert|sleeping)"
        )));
    }

    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("avatar.set".into()));
    obj.insert("state".into(), Value::String(state.into()));

    if let Some(subtitle_val) = args.get("subtitle") {
        let subtitle = subtitle_val
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'subtitle' must be a string".into()))?;
        if subtitle.len() > MAX_SUBTITLE_BYTES {
            return Err(BrokerError::InvalidArg(format!(
                "'subtitle' exceeds {MAX_SUBTITLE_BYTES} UTF-8 bytes"
            )));
        }
        obj.insert("subtitle".into(), Value::String(subtitle.into()));
    }

    if let Some(dur_val) = args.get("duration_ms") {
        let dur = dur_val.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'duration_ms' must be an integer >= 0".into())
        })?;
        if dur > i32::MAX as u64 {
            return Err(BrokerError::InvalidArg(format!(
                "'duration_ms' exceeds {}",
                i32::MAX
            )));
        }
        obj.insert("duration_ms".into(), Value::from(dur));
    }

    if let Some(foley_val) = args.get("foley")
        && !foley_val.is_null()
    {
        let clip_id = foley_val
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'foley' must be a string clip_id".into()))?;
        if !is_valid_clip_id(clip_id) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid foley clip_id '{clip_id}'"
            )));
        }
        obj.insert("foley".into(), Value::String(clip_id.into()));
    }

    Ok(Value::Object(obj))
}

/// Builds a validated `foley.play` Wire Protocol v1 command JSON.
pub fn build_foley_play_command(args: &Value) -> Result<Value, BrokerError> {
    let clip_id = args
        .get("clip_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'clip_id'".into()))?;
    if !is_valid_clip_id(clip_id) {
        return Err(BrokerError::InvalidArg(format!(
            "invalid clip_id '{clip_id}' (expected 1..={MAX_CLIP_ID_BYTES} ASCII [a-zA-Z0-9_-])"
        )));
    }

    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("foley.play".into()));
    obj.insert("clip_id".into(), Value::String(clip_id.into()));

    if let Some(vol_val) = args.get("volume") {
        let vol = vol_val
            .as_u64()
            .ok_or_else(|| BrokerError::InvalidArg("'volume' must be an integer 0..=100".into()))?;
        if vol > 100 {
            return Err(BrokerError::InvalidArg(
                "'volume' must be in 0..=100".into(),
            ));
        }
        obj.insert("volume".into(), Value::from(vol));
    }

    Ok(Value::Object(obj))
}

/// Builds a validated `rgb.set` Wire Protocol v1 command JSON.
pub fn build_rgb_set_command(args: &Value) -> Result<Value, BrokerError> {
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'mode'".into()))?;
    if !matches!(
        mode,
        "follow_avatar" | "breathe" | "pulse" | "solid" | "pad_sync" | "uwu_match" | "off"
    ) {
        return Err(BrokerError::InvalidArg(format!(
            "invalid rgb mode '{mode}'"
        )));
    }

    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("rgb.set".into()));
    obj.insert("mode".into(), Value::String(mode.into()));

    if let Some(color_val) = args.get("color") {
        let hex = color_val
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'color' must be a #RRGGBB string".into()))?;
        if !is_valid_hex_rgb(hex) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid #RRGGBB color '{hex}'"
            )));
        }
        obj.insert("color".into(), Value::String(hex.into()));
    }

    if let Some(b_val) = args.get("brightness") {
        let b = b_val
            .as_u64()
            .ok_or_else(|| BrokerError::InvalidArg("'brightness' must be 0..=100".into()))?;
        if b > 100 {
            return Err(BrokerError::InvalidArg(
                "'brightness' must be in 0..=100".into(),
            ));
        }
        obj.insert("brightness".into(), Value::from(b));
    }

    if let Some(s_val) = args.get("speed") {
        let s = s_val
            .as_u64()
            .ok_or_else(|| BrokerError::InvalidArg("'speed' must be 0..=100".into()))?;
        if s > 100 {
            return Err(BrokerError::InvalidArg("'speed' must be in 0..=100".into()));
        }
        obj.insert("speed".into(), Value::from(s));
    }

    Ok(Value::Object(obj))
}

/// Builds a validated `card.show` Wire Protocol v1 command JSON.
pub fn build_card_show_command(args: &Value) -> Result<Value, BrokerError> {
    let title = args
        .get("title")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'title'".into()))?;
    if title.is_empty() || title.len() > MAX_CARD_TITLE_BYTES {
        return Err(BrokerError::InvalidArg(format!(
            "'title' must be 1..={MAX_CARD_TITLE_BYTES} UTF-8 bytes"
        )));
    }

    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("card.show".into()));
    obj.insert("title".into(), Value::String(title.into()));

    if let Some(lines_val) = args.get("lines") {
        let arr = lines_val
            .as_array()
            .ok_or_else(|| BrokerError::InvalidArg("'lines' must be an array of strings".into()))?;
        if arr.len() > MAX_CARD_LINES {
            return Err(BrokerError::InvalidArg(format!(
                "'lines' exceeds max {MAX_CARD_LINES} items"
            )));
        }
        let mut out_lines = Vec::with_capacity(arr.len());
        for line in arr {
            let s = line.as_str().ok_or_else(|| {
                BrokerError::InvalidArg("every item in 'lines' must be a string".into())
            })?;
            if s.len() > MAX_CARD_LINE_BYTES {
                return Err(BrokerError::InvalidArg(format!(
                    "card line exceeds {MAX_CARD_LINE_BYTES} bytes"
                )));
            }
            out_lines.push(Value::String(s.into()));
        }
        obj.insert("lines".into(), Value::Array(out_lines));
    }

    if let Some(prog_val) = args.get("progress") {
        let p = prog_val.as_i64().ok_or_else(|| {
            BrokerError::InvalidArg("'progress' must be an integer -1..=100".into())
        })?;
        if !(-1..=100).contains(&p) {
            return Err(BrokerError::InvalidArg(
                "'progress' must be in -1..=100".into(),
            ));
        }
        obj.insert("progress".into(), Value::from(p));
    }

    if let Some(accent_val) = args.get("accent") {
        let hex = accent_val
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'accent' must be a #RRGGBB string".into()))?;
        if !is_valid_hex_rgb(hex) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid #RRGGBB accent '{hex}'"
            )));
        }
        obj.insert("accent".into(), Value::String(hex.into()));
    }

    if let Some(snippet_val) = args.get("mono_snippet") {
        let snippet = snippet_val
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'mono_snippet' must be a string".into()))?;
        if snippet.len() > MAX_CARD_MONO_SNIPPET_BYTES {
            return Err(BrokerError::InvalidArg(format!(
                "'mono_snippet' exceeds {MAX_CARD_MONO_SNIPPET_BYTES} bytes"
            )));
        }
        obj.insert("mono_snippet".into(), Value::String(snippet.into()));
    }

    Ok(Value::Object(obj))
}

/// Builds a `card.clear` Wire Protocol v1 command JSON.
#[must_use]
pub fn build_card_clear_command() -> Value {
    json!({ "cmd": "card.clear" })
}

/// Builds a `device.info` Wire Protocol v1 command JSON.
#[must_use]
pub fn build_device_info_command() -> Value {
    json!({ "cmd": "device.info" })
}

/// Builds a validated `system.factory_wipe` Wire Protocol v1 command JSON.
/// Requires exact `confirm == "FACTORY_WIPE"` (`ERR_CONFIRMATION_REQUIRED` guard).
pub fn build_factory_wipe_command(args: &Value) -> Result<Value, BrokerError> {
    let confirm = args.get("confirm").and_then(Value::as_str).unwrap_or("");
    if confirm != "FACTORY_WIPE" {
        return Err(BrokerError::InvalidArg(
            "system_factory_wipe requires confirm == \"FACTORY_WIPE\"".into(),
        ));
    }
    Ok(json!({
        "cmd": "system.factory_wipe",
        "confirm": "FACTORY_WIPE",
    }))
}

/// Builds a validated `system.bootloader` (`espflash` recovery / firmware flash) Wire Protocol v1
/// command JSON. Requires exact `confirm == "ESPFLASH"`, with optional pinned `firmware_sha256`
/// (64 ASCII hex chars) and optional validated serial `port`.
pub fn build_espflash_command(args: &Value) -> Result<Value, BrokerError> {
    let confirm = args.get("confirm").and_then(Value::as_str).unwrap_or("");
    if confirm != "ESPFLASH" {
        return Err(BrokerError::InvalidArg(
            "espflash requires confirm == \"ESPFLASH\"".into(),
        ));
    }
    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("system.bootloader".into()));
    obj.insert("mode".into(), Value::String("espflash".into()));
    obj.insert("confirm".into(), Value::String("ESPFLASH".into()));

    if let Some(sha_val) = args.get("firmware_sha256")
        && !sha_val.is_null()
    {
        let sha = sha_val.as_str().ok_or_else(|| {
            BrokerError::InvalidArg("'firmware_sha256' must be a 64-char hex string".into())
        })?;
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BrokerError::InvalidArg(
                "'firmware_sha256' must be exactly 64 ASCII hex characters".into(),
            ));
        }
        obj.insert(
            "firmware_sha256".into(),
            Value::String(sha.to_ascii_lowercase()),
        );
    }

    if let Some(port_val) = args.get("port")
        && !port_val.is_null()
    {
        let port = port_val
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'port' must be an absolute path".into()))?;
        validate_serial_port_path(port)?;
        obj.insert("port".into(), Value::String(port.into()));
    }

    Ok(Value::Object(obj))
}

/// Builds a `foley.stop` Wire Protocol v1 command JSON.
#[must_use]
pub fn build_foley_stop_command() -> Value {
    json!({ "cmd": "foley.stop" })
}

/// Builds a validated `foley.mute` Wire Protocol v1 command JSON.
pub fn build_foley_mute_command(args: &Value) -> Result<Value, BrokerError> {
    let muted = args
        .get("muted")
        .and_then(Value::as_bool)
        .ok_or_else(|| BrokerError::InvalidArg("missing required boolean 'muted'".into()))?;
    Ok(json!({
        "cmd": "foley.mute",
        "muted": muted,
    }))
}

/// Builds a `config.get` Wire Protocol v1 command JSON.
#[must_use]
pub fn build_config_get_command() -> Value {
    json!({ "cmd": "config.get" })
}

/// Builds a validated `config.set` Wire Protocol v1 command JSON enforcing all hardware safety
/// bounds (`amoled_brightness: 0..=255`, `audio_volume: 0..=100`, `rgb_cap_ma: 50..=200`, etc.).
pub fn build_config_set_command(args: &Value) -> Result<Value, BrokerError> {
    let input = args
        .as_object()
        .ok_or_else(|| BrokerError::InvalidArg("config_set args must be a JSON object".into()))?;
    for key in input.keys() {
        if !matches!(
            key.as_str(),
            "amoled_brightness"
                | "audio_volume"
                | "audio_muted"
                | "rgb_mode"
                | "rgb_color"
                | "rgb_brightness"
                | "rgb_speed"
                | "rgb_cap_ma"
                | "default_avatar"
                | "wifi_enabled"
                | "wifi_ssid"
                | "wifi_password"
        ) {
            return Err(BrokerError::InvalidArg(format!(
                "unknown config_set key '{key}'"
            )));
        }
    }

    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("config.set".into()));

    if let Some(v) = input.get("amoled_brightness") {
        let b = v.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'amoled_brightness' must be an integer 0..=255".into())
        })?;
        if b > 255 {
            return Err(BrokerError::InvalidArg(
                "'amoled_brightness' must be in 0..=255".into(),
            ));
        }
        obj.insert("amoled_brightness".into(), Value::from(b));
    }

    if let Some(v) = input.get("audio_volume") {
        let vol = v.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'audio_volume' must be an integer 0..=100".into())
        })?;
        if vol > 100 {
            return Err(BrokerError::InvalidArg(
                "'audio_volume' must be in 0..=100".into(),
            ));
        }
        obj.insert("audio_volume".into(), Value::from(vol));
    }

    if let Some(v) = input.get("audio_muted") {
        let muted = v
            .as_bool()
            .ok_or_else(|| BrokerError::InvalidArg("'audio_muted' must be a boolean".into()))?;
        obj.insert("audio_muted".into(), Value::Bool(muted));
    }

    if let Some(v) = input.get("rgb_mode") {
        let mode = v
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'rgb_mode' must be a string".into()))?;
        if !matches!(
            mode,
            "follow_avatar" | "breathe" | "pulse" | "solid" | "pad_sync" | "uwu_match" | "off"
        ) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid rgb_mode '{mode}'"
            )));
        }
        obj.insert("rgb_mode".into(), Value::String(mode.into()));
    }

    if let Some(v) = input.get("rgb_color") {
        let hex = v.as_str().ok_or_else(|| {
            BrokerError::InvalidArg("'rgb_color' must be a #RRGGBB string".into())
        })?;
        if !is_valid_hex_rgb(hex) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid #RRGGBB rgb_color '{hex}'"
            )));
        }
        obj.insert("rgb_color".into(), Value::String(hex.into()));
    }

    if let Some(v) = input.get("rgb_brightness") {
        let b = v.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'rgb_brightness' must be an integer 0..=100".into())
        })?;
        if b > 100 {
            return Err(BrokerError::InvalidArg(
                "'rgb_brightness' must be in 0..=100".into(),
            ));
        }
        obj.insert("rgb_brightness".into(), Value::from(b));
    }

    if let Some(v) = input.get("rgb_speed") {
        let s = v.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'rgb_speed' must be an integer 0..=100".into())
        })?;
        if s > 100 {
            return Err(BrokerError::InvalidArg(
                "'rgb_speed' must be in 0..=100".into(),
            ));
        }
        obj.insert("rgb_speed".into(), Value::from(s));
    }

    if let Some(v) = input.get("rgb_cap_ma") {
        let cap = v.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'rgb_cap_ma' must be an integer 50..=200".into())
        })?;
        if !(OWO_RGB_MIN_CAP_MA..=OWO_RGB_MAX_CAP_MA).contains(&cap) {
            return Err(BrokerError::InvalidArg(format!(
                "'rgb_cap_ma' ({cap}) must be in {OWO_RGB_MIN_CAP_MA}..={OWO_RGB_MAX_CAP_MA}"
            )));
        }
        obj.insert("rgb_cap_ma".into(), Value::from(cap));
    }

    if let Some(v) = input.get("default_avatar") {
        let state = v
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'default_avatar' must be a string".into()))?;
        if !matches!(
            state,
            "idle" | "thinking" | "working" | "happy" | "alert" | "sleeping"
        ) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid default_avatar '{state}'"
            )));
        }
        obj.insert("default_avatar".into(), Value::String(state.into()));
    }

    if let Some(v) = input.get("wifi_enabled") {
        let enabled = v
            .as_bool()
            .ok_or_else(|| BrokerError::InvalidArg("'wifi_enabled' must be a boolean".into()))?;
        obj.insert("wifi_enabled".into(), Value::Bool(enabled));
    }

    let has_ssid = if let Some(v) = input.get("wifi_ssid") {
        let ssid = v
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'wifi_ssid' must be a string".into()))?;
        if ssid.len() > MAX_WIFI_SSID_BYTES {
            return Err(BrokerError::InvalidArg(format!(
                "'wifi_ssid' exceeds {MAX_WIFI_SSID_BYTES} UTF-8 bytes"
            )));
        }
        obj.insert("wifi_ssid".into(), Value::String(ssid.into()));
        true
    } else {
        false
    };

    if let Some(v) = input.get("wifi_password") {
        if !has_ssid {
            return Err(BrokerError::InvalidArg(
                "'wifi_password' requires 'wifi_ssid'".into(),
            ));
        }
        let pass = v
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg("'wifi_password' must be a string".into()))?;
        if pass.len() > MAX_WIFI_PASSWORD_BYTES {
            return Err(BrokerError::InvalidArg(format!(
                "'wifi_password' exceeds {MAX_WIFI_PASSWORD_BYTES} UTF-8 bytes"
            )));
        }
        obj.insert("wifi_password".into(), Value::String(pass.into()));
    }

    Ok(Value::Object(obj))
}

/// Builds a validated `anim.play` Wire Protocol v1 command JSON.
pub fn build_anim_play_command(args: &Value) -> Result<Value, BrokerError> {
    let asset_id = args
        .get("asset_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'asset_id'".into()))?;
    if !is_valid_clip_id(asset_id) {
        return Err(BrokerError::InvalidArg(format!(
            "invalid asset_id '{asset_id}'"
        )));
    }
    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("anim.play".into()));
    obj.insert("asset_id".into(), Value::String(asset_id.into()));

    if let Some(dur_val) = args.get("duration_ms")
        && !dur_val.is_null()
    {
        let dur = dur_val.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'duration_ms' must be an integer >= 0".into())
        })?;
        if dur > i32::MAX as u64 {
            return Err(BrokerError::InvalidArg(format!(
                "'duration_ms' exceeds {}",
                i32::MAX
            )));
        }
        obj.insert("duration_ms".into(), Value::from(dur));
    }

    if let Some(loop_val) = args.get("loop")
        && !loop_val.is_null()
    {
        let looped = loop_val
            .as_bool()
            .ok_or_else(|| BrokerError::InvalidArg("'loop' must be a boolean".into()))?;
        obj.insert("loop".into(), Value::Bool(looped));
    }

    Ok(Value::Object(obj))
}

/// Builds a validated `frame.push` (`0x02` `BINARY_PIXEL`) 12-byte big-endian header + pixel
/// payload matching `PROTOCOL.md` §6 (`x, y, w, h` even within `600x450`, `data_len <= 4078`).
pub fn build_frame_push_payload(args: &Value) -> Result<Vec<u8>, BrokerError> {
    let parse_u16 = |key: &str| -> Result<u16, BrokerError> {
        let raw = args
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| BrokerError::InvalidArg(format!("missing required integer '{key}'")))?;
        u16::try_from(raw)
            .map_err(|_| BrokerError::InvalidArg(format!("'{key}' ({raw}) out of u16 range")))
    };

    let x = parse_u16("x")?;
    let y = parse_u16("y")?;
    let w = parse_u16("w")?;
    let h = parse_u16("h")?;

    if !x.is_multiple_of(2) || !y.is_multiple_of(2) || !w.is_multiple_of(2) || !h.is_multiple_of(2)
    {
        return Err(BrokerError::InvalidArg(
            "frame.push coordinates (x, y, w, h) must all be even (RM690B0 2-pixel alignment)"
                .into(),
        ));
    }
    if w < 2 || h < 2 {
        return Err(BrokerError::InvalidArg(
            "frame.push 'w' and 'h' must be >= 2".into(),
        ));
    }
    if u32::from(x) + u32::from(w) > u32::from(OWO_DISPLAY_WIDTH)
        || u32::from(y) + u32::from(h) > u32::from(OWO_DISPLAY_HEIGHT)
    {
        return Err(BrokerError::InvalidArg(format!(
            "frame.push rect ({x},{y},{w}x{h}) exceeds {OWO_DISPLAY_WIDTH}x{OWO_DISPLAY_HEIGHT} display bounds"
        )));
    }

    let encoding: u8 = match args.get("encoding") {
        Some(Value::String(s)) => match s.as_str() {
            "rgb565_raw" => 0,
            "rgb565_rle" => 1,
            other => {
                return Err(BrokerError::InvalidArg(format!(
                    "unsupported frame.push encoding '{other}' (expected rgb565_raw|rgb565_rle)"
                )));
            }
        },
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) => 0,
            Some(1) => 1,
            _ => {
                return Err(BrokerError::InvalidArg(
                    "unsupported frame.push encoding (expected 0=rgb565_raw or 1=rgb565_rle)"
                        .into(),
                ));
            }
        },
        _ => {
            return Err(BrokerError::InvalidArg(
                "missing required 'encoding' (rgb565_raw|rgb565_rle)".into(),
            ));
        }
    };

    let flags: u8 = match args.get("flags") {
        None | Some(Value::Null) => 1,
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                BrokerError::InvalidArg("'flags' must be an integer 0..=255".into())
            })?;
            u8::try_from(raw)
                .map_err(|_| BrokerError::InvalidArg("'flags' must be in 0..=255".into()))?
        }
    };

    let data_b64 = args
        .get("data_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            BrokerError::InvalidArg("missing required base64 string 'data_b64'".into())
        })?;
    let pixel_bytes = decode_base64_strict(data_b64, MAX_PIXEL_DATA_BYTES)?;
    if pixel_bytes.is_empty() {
        return Err(BrokerError::InvalidArg(
            "frame.push 'data_b64' must not be empty".into(),
        ));
    }

    if encoding == 0 {
        let expected_len = usize::from(w) * usize::from(h) * 2;
        if pixel_bytes.len() != expected_len {
            return Err(BrokerError::InvalidArg(format!(
                "rgb565_raw pixel payload length {} does not match w*h*2 ({expected_len})",
                pixel_bytes.len()
            )));
        }
    } else if !pixel_bytes.len().is_multiple_of(3) {
        return Err(BrokerError::InvalidArg(
            "rgb565_rle pixel payload length must be a multiple of 3 bytes".into(),
        ));
    }

    let data_len = u16::try_from(pixel_bytes.len()).map_err(|_| BrokerError::PayloadTooLarge)?;
    let mut payload = Vec::with_capacity(12 + pixel_bytes.len());
    payload.extend_from_slice(&x.to_be_bytes());
    payload.extend_from_slice(&y.to_be_bytes());
    payload.extend_from_slice(&w.to_be_bytes());
    payload.extend_from_slice(&h.to_be_bytes());
    payload.push(encoding);
    payload.push(flags);
    payload.extend_from_slice(&data_len.to_be_bytes());
    payload.extend_from_slice(&pixel_bytes);
    Ok(payload)
}

/// Builds a validated `asset.upload` Wire Protocol v1 command JSON (`<= 256 KiB` total,
/// `<= 2048` raw bytes per chunk).
pub fn build_asset_upload_command(args: &Value) -> Result<Value, BrokerError> {
    let asset_id = args
        .get("asset_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'asset_id'".into()))?;
    if !is_valid_clip_id(asset_id) {
        return Err(BrokerError::InvalidArg(format!(
            "invalid asset_id '{asset_id}'"
        )));
    }
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'kind'".into()))?;
    if !matches!(kind, "avatar" | "foley_wav") {
        return Err(BrokerError::InvalidArg(format!(
            "invalid asset kind '{kind}' (expected avatar|foley_wav)"
        )));
    }
    let offset = args
        .get("offset")
        .and_then(Value::as_u64)
        .ok_or_else(|| BrokerError::InvalidArg("missing required integer 'offset'".into()))?;
    let total_size = args
        .get("total_size")
        .and_then(Value::as_u64)
        .ok_or_else(|| BrokerError::InvalidArg("missing required integer 'total_size'".into()))?;
    if total_size == 0 || total_size > MAX_ASSET_BYTES as u64 {
        return Err(BrokerError::InvalidArg(format!(
            "'total_size' ({total_size}) must be in 1..={MAX_ASSET_BYTES}"
        )));
    }
    let data_b64 = args
        .get("data_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'data_b64'".into()))?;
    let decoded = decode_base64_strict(data_b64, MAX_ASSET_UPLOAD_CHUNK_BYTES)?;
    let is_final = args
        .get("final")
        .and_then(Value::as_bool)
        .ok_or_else(|| BrokerError::InvalidArg("missing required boolean 'final'".into()))?;

    let end = offset
        .checked_add(decoded.len() as u64)
        .ok_or_else(|| BrokerError::InvalidArg("asset upload offset overflow".into()))?;
    if end > total_size {
        return Err(BrokerError::InvalidArg(format!(
            "asset upload offset + chunk_len ({end}) exceeds total_size ({total_size})"
        )));
    }
    if is_final && end != total_size {
        return Err(BrokerError::InvalidArg(format!(
            "final asset upload chunk ends at {end}, expected total_size {total_size}"
        )));
    }

    Ok(json!({
        "cmd": "asset.upload",
        "asset_id": asset_id,
        "kind": kind,
        "offset": offset,
        "total_size": total_size,
        "data_b64": data_b64,
        "final": is_final,
    }))
}

/// Builds an `asset.list` Wire Protocol v1 command JSON.
#[must_use]
pub fn build_asset_list_command() -> Value {
    json!({ "cmd": "asset.list" })
}

/// Builds a validated `asset.delete` Wire Protocol v1 command JSON.
pub fn build_asset_delete_command(args: &Value) -> Result<Value, BrokerError> {
    let asset_id = args
        .get("asset_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'asset_id'".into()))?;
    if !is_valid_clip_id(asset_id) {
        return Err(BrokerError::InvalidArg(format!(
            "invalid asset_id '{asset_id}'"
        )));
    }
    Ok(json!({
        "cmd": "asset.delete",
        "asset_id": asset_id,
    }))
}

/// Builds a validated `telemetry.subscribe` Wire Protocol v1 command JSON.
pub fn build_telemetry_subscribe_command(args: &Value) -> Result<Value, BrokerError> {
    let enabled = args
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| BrokerError::InvalidArg("missing required boolean 'enabled'".into()))?;
    let mut obj = Map::new();
    obj.insert("cmd".into(), Value::String("telemetry.subscribe".into()));
    obj.insert("enabled".into(), Value::Bool(enabled));

    if let Some(rate_val) = args.get("rate_hz")
        && !rate_val.is_null()
    {
        let rate = rate_val
            .as_u64()
            .ok_or_else(|| BrokerError::InvalidArg("'rate_hz' must be an integer".into()))?;
        let min_rate = if enabled { 1 } else { 0 };
        if rate < min_rate || rate > 30 {
            return Err(BrokerError::InvalidArg(format!(
                "'rate_hz' ({rate}) must be in {min_rate}..=30"
            )));
        }
        obj.insert("rate_hz".into(), Value::from(rate));
    }

    Ok(Value::Object(obj))
}
