//! Native Apple Silicon USB CDC serial discovery (IOKit `IOSerialBSDClient`) and
//! POSIX raw `115200 8N1` framing transport, plus an in-memory wire-level `MockHardwareTransport`.

use std::ffi::{CString, c_char, c_int, c_short, c_void};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::ptr;
use std::time::{Duration, Instant};

use owo_ctl::{LogLevel, OwoLogger};
use serde_json::{Map, Value, json};

/// Canonical structured log target for ESP32 USB-CDC serial diagnostics (`policies/logging.md`).
pub const ESP32_FIRMWARE_LOG_TARGET: &str = "firmware.esp32";

/// Emits one ESP32 firmware serial diagnostic record via `logger` (`target = "firmware.esp32"`).
pub fn log_esp32_diagnostic(
    logger: &OwoLogger,
    level: LogLevel,
    event: &str,
    fields: Map<String, Value>,
) -> std::io::Result<()> {
    logger.log(level, ESP32_FIRMWARE_LOG_TARGET, event, fields)
}

/// Emits one ESP32 firmware serial diagnostic record via the process-global [`OwoLogger`] if initialized.
pub fn emit_esp32_diagnostic(level: LogLevel, event: &str, fields: Map<String, Value>) {
    if let Some(logger) = OwoLogger::global() {
        let _ = log_esp32_diagnostic(logger, level, event, fields);
    }
}

use crate::error::BrokerError;
use crate::protocol::{
    OWO_PROTOCOL_FRAME_DELIMITER, OWO_USB_DEFAULT_BAUD_RATE, OwoWireFrameType, SerialPortCandidate,
    WireFrameStreamDecoder, build_hello_command, pack_wire_frame, select_terminal_serial_ports,
    take_next_sequence, validate_hello_response_frame,
};

/// Transport seam abstracting OwO Terminal USB CDC Port 2 communication (`PROG-035`).
pub trait HardwareTransport: Send {
    /// Sends one Wire Protocol v1 JSON command and returns the matching decoded JSON response.
    fn send_command(&mut self, command: &Value) -> Result<Value, BrokerError>;

    /// Sends one Wire Protocol v1 binary pixel frame (`0x02`, `frame.push`) and returns the
    /// matching decoded JSON response.
    fn send_binary_pixel_frame(&mut self, _payload: &[u8]) -> Result<Value, BrokerError> {
        Err(BrokerError::Transport(
            "binary pixel frames are not supported by this transport".into(),
        ))
    }

    /// Returns `true` when currently connected to a handshaken OwO Terminal.
    fn is_connected(&self) -> bool;

    /// Returns the active serial device path (or mock identifier), if connected.
    fn port_path(&self) -> Option<&str>;

    /// Drops the active hardware link cleanly.
    fn disconnect(&mut self);
}

// --- Native macOS IOKit + POSIX termios serial transport ---

const IO_MAIN_PORT_DEFAULT: u32 = 0;
const IO_RETURN_SUCCESS: i32 = 0;
const IO_REGISTRY_ITERATE_PARENTS_RECURSIVELY: u32 = 0x0000_0003;
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const CF_BOOLEAN_FALSE: u8 = 0;
const CF_NUMBER_SINT32_TYPE: isize = 3;
const CALLOUT_PATH_BUF_LEN: usize = 512;
const SERIAL_POLL_SLICE_MS: c_int = 50;
const SERIAL_RX_BUF_LEN: usize = 512;

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const c_char) -> *mut c_void;
    fn IOServiceGetMatchingServices(
        main_port: u32,
        matching: *mut c_void,
        existing: *mut u32,
    ) -> i32;
    fn IOIteratorNext(iterator: u32) -> u32;
    fn IOObjectRelease(object: u32) -> i32;
    fn IORegistryEntryCreateCFProperty(
        entry: u32,
        key: *const c_void,
        allocator: *const c_void,
        options: u32,
    ) -> *const c_void;
    fn IORegistryEntrySearchCFProperty(
        entry: u32,
        plane: *const c_char,
        key: *const c_void,
        allocator: *const c_void,
        options: u32,
    ) -> *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const c_void;
    fn CFStringGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFGetTypeID(cf: *const c_void) -> usize;
    fn CFStringGetCString(
        the_string: *const c_void,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
    fn CFRelease(cf: *const c_void);
}

enum OwnedNativeHandle {
    IoObject(u32),
    CfRef(*const c_void),
}

impl OwnedNativeHandle {
    const fn as_cf_ptr(&self) -> *const c_void {
        match *self {
            Self::CfRef(ptr) => ptr,
            Self::IoObject(_) => ptr::null(),
        }
    }
}

impl Drop for OwnedNativeHandle {
    fn drop(&mut self) {
        // SAFETY: Each variant uniquely owns a handle acquired from IOKit or CoreFoundation.
        unsafe {
            match *self {
                Self::IoObject(obj) if obj != 0 => {
                    let _ = IOObjectRelease(obj);
                }
                Self::CfRef(ptr) if !ptr.is_null() => CFRelease(ptr),
                _ => {}
            }
        }
    }
}

/// # Safety
/// Caller ensures `CoreFoundation` is linked (always true on `aarch64-apple-darwin`).
unsafe fn create_cf_string(text: &str) -> Option<OwnedNativeHandle> {
    let len = isize::try_from(text.len()).ok()?;
    // SAFETY: `text.as_ptr()` is valid for `len` UTF-8 bytes; CFStringCreateWithBytes copies them.
    let ptr = unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            text.as_ptr(),
            len,
            CF_STRING_ENCODING_UTF8,
            CF_BOOLEAN_FALSE,
        )
    };
    if ptr.is_null() {
        None
    } else {
        Some(OwnedNativeHandle::CfRef(ptr))
    }
}

/// # Safety
/// `cf_ref` must be null or a valid CoreFoundation object reference.
unsafe fn cf_ref_to_string(cf_ref: *const c_void) -> Option<String> {
    if cf_ref.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `cf_ref` is a valid CFTypeRef; we check CFGetTypeID before decoding.
    unsafe {
        if CFGetTypeID(cf_ref) != CFStringGetTypeID() {
            return None;
        }
        let mut buf = [0_i8; CALLOUT_PATH_BUF_LEN];
        let ok = CFStringGetCString(
            cf_ref,
            buf.as_mut_ptr(),
            buf.len() as isize,
            CF_STRING_ENCODING_UTF8,
        );
        if ok == 0 {
            return None;
        }
        let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let bytes: Vec<u8> = buf[..nul_pos].iter().map(|&b| b as u8).collect();
        String::from_utf8(bytes).ok()
    }
}

/// # Safety
/// `cf_ref` must be null or a valid CoreFoundation object reference.
unsafe fn cf_ref_to_u16(cf_ref: *const c_void) -> Option<u16> {
    if cf_ref.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `cf_ref` is a valid CFTypeRef; we verify CFNumberGetTypeID first.
    unsafe {
        if CFGetTypeID(cf_ref) != CFNumberGetTypeID() {
            return None;
        }
        let mut value: i32 = 0;
        let ok = CFNumberGetValue(
            cf_ref,
            CF_NUMBER_SINT32_TYPE,
            (&raw mut value).cast::<c_void>(),
        );
        if ok == 0 {
            return None;
        }
        u16::try_from(value).ok()
    }
}

/// Enumerates local macOS USB serial ports directly via IOKit `IOSerialBSDClient` (zero subprocesses).
#[must_use]
pub fn enumerate_serial_ports() -> Vec<SerialPortCandidate> {
    let mut candidates = Vec::new();
    let Ok(service_class) = CString::new("IOSerialBSDClient") else {
        return candidates;
    };
    let Ok(plane_name) = CString::new("IOService") else {
        return candidates;
    };

    // SAFETY: All IOKit/CF objects are wrapped in `OwnedNativeHandle` RAII guards;
    // `IOServiceMatching`'s returned dictionary is consumed by `IOServiceGetMatchingServices`.
    unsafe {
        let Some(callout_key) = create_cf_string("IOCalloutDevice") else {
            return candidates;
        };
        let Some(vid_key) = create_cf_string("idVendor") else {
            return candidates;
        };

        let matching = IOServiceMatching(service_class.as_ptr());
        if matching.is_null() {
            return candidates;
        }
        let mut raw_iterator: u32 = 0;
        if IOServiceGetMatchingServices(IO_MAIN_PORT_DEFAULT, matching, &raw mut raw_iterator)
            != IO_RETURN_SUCCESS
            || raw_iterator == 0
        {
            return candidates;
        }
        let _iter_guard = OwnedNativeHandle::IoObject(raw_iterator);

        loop {
            let raw_service = IOIteratorNext(raw_iterator);
            if raw_service == 0 {
                break;
            }
            let _svc_guard = OwnedNativeHandle::IoObject(raw_service);

            let callout_ref = OwnedNativeHandle::CfRef(IORegistryEntryCreateCFProperty(
                raw_service,
                callout_key.as_cf_ptr(),
                ptr::null(),
                0,
            ));
            let Some(path) = cf_ref_to_string(callout_ref.as_cf_ptr()) else {
                continue;
            };

            let vid_ref = OwnedNativeHandle::CfRef(IORegistryEntrySearchCFProperty(
                raw_service,
                plane_name.as_ptr(),
                vid_key.as_cf_ptr(),
                ptr::null(),
                IO_REGISTRY_ITERATE_PARENTS_RECURSIVELY,
            ));

            candidates.push(SerialPortCandidate {
                path,
                vendor_id: cf_ref_to_u16(vid_ref.as_cf_ptr()),
            });
        }
    }

    candidates
}

struct OpenSerialLink {
    path: String,
    file: File,
    decoder: WireFrameStreamDecoder,
}

impl OpenSerialLink {
    fn open(path: &str) -> Result<Self, BrokerError> {
        let meta = std::fs::symlink_metadata(path).map_err(|source| BrokerError::Io {
            path: path.into(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_char_device() {
            return Err(BrokerError::Transport(format!(
                "{path} is not a non-symlink character serial device"
            )));
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|source| BrokerError::Io {
                path: path.into(),
                source,
            })?;

        let fd_meta = file.metadata().map_err(|source| BrokerError::Io {
            path: path.into(),
            source,
        })?;
        if !fd_meta.file_type().is_char_device() {
            return Err(BrokerError::Transport(format!(
                "{path} is not a character serial device"
            )));
        }

        configure_raw_termios(file.as_raw_fd(), path)?;
        Ok(Self {
            path: path.to_string(),
            file,
            decoder: WireFrameStreamDecoder::new(),
        })
    }

    fn write_all_bounded(&mut self, bytes: &[u8], timeout: Duration) -> Result<(), BrokerError> {
        let deadline = Instant::now() + timeout;
        let mut written = 0usize;
        while written < bytes.len() {
            let remaining_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            if remaining_ms == 0 {
                return Err(BrokerError::Timeout(timeout.as_millis() as u64));
            }
            let slice_ms = c_int::try_from(remaining_ms)
                .unwrap_or(c_int::MAX)
                .min(SERIAL_POLL_SLICE_MS);
            let revents = poll_single_fd(self.file.as_raw_fd(), libc::POLLOUT, slice_ms)?;
            if (revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                return Err(BrokerError::Disconnected(
                    "serial port hung up on write".into(),
                ));
            }
            if (revents & libc::POLLOUT) == 0 {
                continue;
            }
            match self.file.write(&bytes[written..]) {
                Ok(0) => {
                    return Err(BrokerError::Disconnected("zero-byte serial write".into()));
                }
                Ok(n) => written += n,
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(e) => return Err(BrokerError::Transport(e.to_string())),
            }
        }
        Ok(())
    }

    fn read_response_for_seq(
        &mut self,
        expected_seq: u16,
        timeout: Duration,
    ) -> Result<Value, BrokerError> {
        let deadline = Instant::now() + timeout;
        let mut rx_buf = [0_u8; SERIAL_RX_BUF_LEN];
        loop {
            let remaining_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            if remaining_ms == 0 {
                return Err(BrokerError::Timeout(timeout.as_millis() as u64));
            }
            let slice_ms = c_int::try_from(remaining_ms)
                .unwrap_or(c_int::MAX)
                .min(SERIAL_POLL_SLICE_MS);
            let revents = poll_single_fd(self.file.as_raw_fd(), libc::POLLIN, slice_ms)?;
            if (revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                return Err(BrokerError::Disconnected(
                    "serial port hung up on read".into(),
                ));
            }
            if (revents & libc::POLLIN) == 0 {
                continue;
            }
            match self.file.read(&mut rx_buf) {
                Ok(0) => return Err(BrokerError::Disconnected("serial EOF".into())),
                Ok(n) => {
                    for item in self.decoder.feed(&rx_buf[..n]) {
                        let Ok(frame) = item else {
                            continue;
                        };
                        if frame.frame_type == OwoWireFrameType::Response
                            && frame.sequence_id == expected_seq
                        {
                            let val: Value = serde_json::from_slice(&frame.payload)
                                .map_err(|_| BrokerError::Framing)?;
                            return Ok(val);
                        }
                    }
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(e) => return Err(BrokerError::Transport(e.to_string())),
            }
        }
    }
}

fn configure_raw_termios(fd: c_int, path: &str) -> Result<(), BrokerError> {
    // SAFETY: `fd` is an open owned serial fd; `tio` is zero-initialized and populated by `tcgetattr`.
    unsafe {
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &raw mut tio) != 0 {
            return Err(BrokerError::Transport(format!(
                "tcgetattr failed on {path}: {}",
                std::io::Error::last_os_error()
            )));
        }
        libc::cfmakeraw(&raw mut tio);
        tio.c_cflag &= !(libc::PARENB | libc::CSTOPB | libc::CSIZE | libc::CRTSCTS);
        tio.c_cflag |= libc::CS8 | libc::CREAD | libc::CLOCAL;
        if libc::cfsetspeed(&raw mut tio, libc::speed_t::from(OWO_USB_DEFAULT_BAUD_RATE)) != 0 {
            return Err(BrokerError::Transport(format!(
                "cfsetspeed failed on {path}: {}",
                std::io::Error::last_os_error()
            )));
        }
        if libc::tcsetattr(fd, libc::TCSANOW, &raw const tio) != 0 {
            return Err(BrokerError::Transport(format!(
                "tcsetattr failed on {path}: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut dtr_flag = libc::TIOCM_DTR;
        let _ = libc::ioctl(fd, libc::TIOCMBIS, &raw mut dtr_flag);
    }
    Ok(())
}

fn poll_single_fd(fd: c_int, events: c_short, timeout_ms: c_int) -> Result<c_short, BrokerError> {
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element `pollfd` for an open fd.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc >= 0 {
            return Ok(pfd.revents);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(BrokerError::Transport(err.to_string()));
    }
}

/// Native macOS USB CDC transport holding exclusive ownership of OwO Terminal Port 2 (`VID 0x303A`).
pub struct MacOsSerialTransport {
    configured_port: Option<String>,
    response_timeout: Duration,
    next_seq: u16,
    link: Option<OpenSerialLink>,
}

impl MacOsSerialTransport {
    /// Creates a new disconnected macOS serial transport.
    #[must_use]
    pub fn new(configured_port: Option<String>, response_timeout: Duration) -> Self {
        Self {
            configured_port,
            response_timeout,
            next_seq: 1,
            link: None,
        }
    }

    fn ensure_connected(&mut self) -> Result<&mut OpenSerialLink, BrokerError> {
        if self.link.is_none() {
            let discovered = if self.configured_port.is_some() {
                Vec::new()
            } else {
                enumerate_serial_ports()
            };
            let ranked = select_terminal_serial_ports(&discovered, self.configured_port.as_deref());
            if ranked.is_empty() {
                return Err(BrokerError::Disconnected(
                    "no VID 0x303A /dev/cu.* port detected".into(),
                ));
            }

            let mut last_err = "handshake failed".to_string();
            for path in ranked {
                let mut candidate = match OpenSerialLink::open(&path) {
                    Ok(link) => link,
                    Err(e) => {
                        last_err = e.to_string();
                        continue;
                    }
                };
                let _ = candidate
                    .write_all_bounded(&[OWO_PROTOCOL_FRAME_DELIMITER], self.response_timeout);
                let seq = take_next_sequence(&mut self.next_seq);
                let hello_payload =
                    serde_json::to_vec(&build_hello_command()).map_err(|_| BrokerError::Framing)?;
                let hello_wire = pack_wire_frame(OwoWireFrameType::Command, seq, &hello_payload)?;
                if let Err(e) = candidate.write_all_bounded(&hello_wire, self.response_timeout) {
                    last_err = e.to_string();
                    continue;
                }
                match candidate.read_response_for_seq(seq, self.response_timeout) {
                    Ok(resp) => {
                        // Validate hello payload structure
                        let payload_bytes =
                            serde_json::to_vec(&resp).map_err(|_| BrokerError::Framing)?;
                        let synthetic = crate::protocol::DecodedWireFrame {
                            version: crate::protocol::OWO_PROTOCOL_VERSION_V1,
                            frame_type: OwoWireFrameType::Response,
                            sequence_id: seq,
                            payload: payload_bytes,
                        };
                        if validate_hello_response_frame(&synthetic, seq).is_ok() {
                            let mut fields = Map::new();
                            fields.insert("port".into(), Value::String(path.clone()));
                            emit_esp32_diagnostic(LogLevel::Info, "esp32.connected", fields);
                            self.link = Some(candidate);
                            break;
                        }
                        last_err = format!("{path} did not return valid OwO Terminal v1 hello ACK");
                        let mut fields = Map::new();
                        fields.insert("port".into(), Value::String(path.clone()));
                        fields.insert("reason".into(), Value::String("invalid_hello_ack".into()));
                        emit_esp32_diagnostic(LogLevel::Warn, "esp32.hello_rejected", fields);
                    }
                    Err(e) => {
                        last_err = e.to_string();
                        let mut fields = Map::new();
                        fields.insert("port".into(), Value::String(path.clone()));
                        fields.insert("error".into(), Value::String(last_err.clone()));
                        emit_esp32_diagnostic(LogLevel::Warn, "esp32.io_error", fields);
                    }
                }
            }

            if self.link.is_none() {
                return Err(BrokerError::Disconnected(last_err));
            }
        }

        self.link
            .as_mut()
            .ok_or_else(|| BrokerError::Disconnected("serial link unavailable".into()))
    }
}

impl HardwareTransport for MacOsSerialTransport {
    fn send_command(&mut self, command: &Value) -> Result<Value, BrokerError> {
        let seq = take_next_sequence(&mut self.next_seq);
        let payload = serde_json::to_vec(command).map_err(|_| BrokerError::Framing)?;
        let wire = pack_wire_frame(OwoWireFrameType::Command, seq, &payload)?;
        let timeout = self.response_timeout;

        let link = self.ensure_connected()?;
        if let Err(err) = link.write_all_bounded(&wire, timeout) {
            self.link = None;
            return Err(err);
        }
        match link.read_response_for_seq(seq, timeout) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                self.link = None;
                Err(err)
            }
        }
    }

    fn send_binary_pixel_frame(&mut self, payload: &[u8]) -> Result<Value, BrokerError> {
        let seq = take_next_sequence(&mut self.next_seq);
        let wire = pack_wire_frame(OwoWireFrameType::BinaryPixel, seq, payload)?;
        let timeout = self.response_timeout;

        let link = self.ensure_connected()?;
        if let Err(err) = link.write_all_bounded(&wire, timeout) {
            self.link = None;
            return Err(err);
        }
        match link.read_response_for_seq(seq, timeout) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                self.link = None;
                Err(err)
            }
        }
    }

    fn is_connected(&self) -> bool {
        self.link.is_some()
    }

    fn port_path(&self) -> Option<&str> {
        self.link.as_ref().map(|l| l.path.as_str())
    }

    fn disconnect(&mut self) {
        if let Some(link) = self.link.take() {
            let mut fields = Map::new();
            fields.insert("port".into(), Value::String(link.path));
            emit_esp32_diagnostic(LogLevel::Debug, "esp32.disconnected", fields);
        }
    }
}

// --- Wire-accurate in-memory MockHardwareTransport for deterministic integration tests ---

/// Simulated OwO Terminal S1-Audio device state exercised via real COBS + CRC-16 wire framing.
#[derive(Debug, Clone)]
pub struct MockHardwareTransport {
    port_label: String,
    connected: bool,
    next_seq: u16,
    active_avatar: String,
    subtitle: String,
    card_active: bool,
    card_title: Option<String>,
    rgb_mode: String,
    rgb_color: String,
    rgb_brightness: u8,
    rgb_speed: u8,
    rgb_cap_ma: u16,
    amoled_brightness: u8,
    audio_volume: u8,
    audio_muted: bool,
    default_avatar: String,
    wifi_enabled: bool,
    wifi_configured: bool,
    telemetry_enabled: bool,
    telemetry_rate_hz: u8,
    assets: std::collections::BTreeMap<String, (String, u64)>,
    foley_plays: u64,
    frames_processed: u64,
    host_decoder: WireFrameStreamDecoder,
    device_decoder: WireFrameStreamDecoder,
}

impl Default for MockHardwareTransport {
    fn default() -> Self {
        Self::new("mock://vid-0x303a-port2")
    }
}

impl MockHardwareTransport {
    /// Creates a connected wire-accurate OwO Terminal S1-Audio mock transport.
    #[must_use]
    pub fn new(port_label: impl Into<String>) -> Self {
        Self {
            port_label: port_label.into(),
            connected: true,
            next_seq: 1,
            active_avatar: "idle".into(),
            subtitle: String::new(),
            card_active: false,
            card_title: None,
            rgb_mode: "follow_avatar".into(),
            rgb_color: "#7C5CFF".into(),
            rgb_brightness: 65,
            rgb_speed: 50,
            rgb_cap_ma: 180,
            amoled_brightness: 200,
            audio_volume: 70,
            audio_muted: false,
            default_avatar: "idle".into(),
            wifi_enabled: false,
            wifi_configured: false,
            telemetry_enabled: false,
            telemetry_rate_hz: 0,
            assets: std::collections::BTreeMap::new(),
            foley_plays: 0,
            frames_processed: 0,
            host_decoder: WireFrameStreamDecoder::new(),
            device_decoder: WireFrameStreamDecoder::new(),
        }
    }

    /// Returns total Wire Protocol v1 COBS frames processed by the mock device.
    #[must_use]
    pub const fn frames_processed(&self) -> u64 {
        self.frames_processed
    }

    fn process_device_command(&mut self, req: &Value) -> Value {
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        match cmd {
            "hello" | "device.ping" => json!({
                "ok": true,
                "cmd": "hello",
                "code": 0,
                "protocol_version": 1,
                "fw_version": "0.1.0-mock",
                "hw_rev": "S1-Audio V3",
                "board": "OwO-Terminal-S1-Audio-V3"
            }),
            "avatar.set" => {
                if let Some(s) = req.get("state").and_then(Value::as_str) {
                    self.active_avatar = s.to_string();
                }
                if let Some(sub) = req.get("subtitle").and_then(Value::as_str) {
                    self.subtitle = sub.to_string();
                }
                let foley_played = req.get("foley").and_then(Value::as_str).is_some();
                if foley_played {
                    self.foley_plays += 1;
                }
                json!({
                    "ok": true,
                    "cmd": "avatar.set",
                    "code": 0,
                    "active_avatar": self.active_avatar,
                    "subtitle": self.subtitle,
                    "foley_played": foley_played
                })
            }
            "foley.play" => {
                let clip_id = req.get("clip_id").and_then(Value::as_str).unwrap_or("");
                let vol = req.get("volume").and_then(Value::as_u64).unwrap_or(70);
                self.foley_plays += 1;
                json!({
                    "ok": true,
                    "cmd": "foley.play",
                    "code": 0,
                    "clip_id": clip_id,
                    "played": true,
                    "muted": false,
                    "effective_volume": vol
                })
            }
            "rgb.set" => {
                if let Some(m) = req.get("mode").and_then(Value::as_str) {
                    self.rgb_mode = m.to_string();
                }
                if let Some(c) = req.get("color").and_then(Value::as_str) {
                    self.rgb_color = c.to_string();
                }
                if let Some(b) = req.get("brightness").and_then(Value::as_u64) {
                    self.rgb_brightness = b as u8;
                }
                json!({
                    "ok": true,
                    "cmd": "rgb.set",
                    "code": 0,
                    "rgb_mode": self.rgb_mode,
                    "rgb_color": self.rgb_color,
                    "rgb_brightness": self.rgb_brightness,
                    "rgb_cap_ma": 180,
                    "rgb_est_ma": 84
                })
            }
            "card.show" => {
                self.card_active = true;
                self.card_title = req.get("title").and_then(Value::as_str).map(String::from);
                json!({
                    "ok": true,
                    "cmd": "card.show",
                    "code": 0,
                    "card_active": true,
                    "title": self.card_title
                })
            }
            "card.clear" => {
                self.card_active = false;
                self.card_title = None;
                json!({
                    "ok": true,
                    "cmd": "card.clear",
                    "code": 0,
                    "card_active": false,
                    "active_avatar": self.active_avatar
                })
            }
            "device.info" => json!({
                "ok": true,
                "cmd": "device.info",
                "code": 0,
                "protocol_version": 1,
                "fw_version": "0.1.0-mock",
                "hw_rev": "S1-Audio V3",
                "board": "OwO-Terminal-S1-Audio-V3",
                "active_avatar": self.active_avatar,
                "card_active": self.card_active,
                "rgb_mode": self.rgb_mode,
                "rgb_color": self.rgb_color,
                "rgb_brightness": self.rgb_brightness,
                "foley_plays": self.foley_plays,
                "frames_processed": self.frames_processed
            }),
            "system.factory_wipe" => {
                if req.get("confirm").and_then(Value::as_str) != Some("FACTORY_WIPE") {
                    return json!({
                        "ok": false,
                        "cmd": "system.factory_wipe",
                        "code": 11,
                        "err": "ERR_CONFIRMATION_REQUIRED"
                    });
                }
                self.active_avatar = "idle".into();
                self.card_active = false;
                self.rgb_mode = "follow_avatar".into();
                self.rgb_color = "#C8A86B".into();
                self.rgb_brightness = 60;
                self.foley_plays = 0;
                json!({
                    "ok": true,
                    "cmd": "system.factory_wipe",
                    "code": 0,
                    "factory_wiped": true
                })
            }
            "foley.stop" => json!({
                "ok": true,
                "cmd": "foley.stop",
                "code": 0
            }),
            "foley.mute" => {
                if let Some(m) = req.get("muted").and_then(Value::as_bool) {
                    self.audio_muted = m;
                }
                json!({
                    "ok": true,
                    "cmd": "foley.mute",
                    "code": 0,
                    "audio_muted": self.audio_muted
                })
            }
            "anim.play" => {
                let asset_id = req.get("asset_id").and_then(Value::as_str).unwrap_or("");
                json!({
                    "ok": true,
                    "cmd": "anim.play",
                    "code": 0,
                    "asset_id": asset_id
                })
            }
            "config.get" => json!({
                "ok": true,
                "cmd": "config.get",
                "code": 0,
                "amoled_brightness": self.amoled_brightness,
                "audio_volume": self.audio_volume,
                "audio_muted": self.audio_muted,
                "rgb_mode": self.rgb_mode,
                "rgb_color": self.rgb_color,
                "rgb_brightness": self.rgb_brightness,
                "rgb_speed": self.rgb_speed,
                "rgb_cap_ma": self.rgb_cap_ma,
                "default_avatar": self.default_avatar,
                "wifi_enabled": self.wifi_enabled,
                "wifi_configured": self.wifi_configured
            }),
            "config.set" => {
                if let Some(v) = req.get("amoled_brightness").and_then(Value::as_u64) {
                    self.amoled_brightness = v as u8;
                }
                if let Some(v) = req.get("audio_volume").and_then(Value::as_u64) {
                    self.audio_volume = v as u8;
                }
                if let Some(v) = req.get("audio_muted").and_then(Value::as_bool) {
                    self.audio_muted = v;
                }
                if let Some(v) = req.get("rgb_mode").and_then(Value::as_str) {
                    self.rgb_mode = v.to_string();
                }
                if let Some(v) = req.get("rgb_color").and_then(Value::as_str) {
                    self.rgb_color = v.to_string();
                }
                if let Some(v) = req.get("rgb_brightness").and_then(Value::as_u64) {
                    self.rgb_brightness = v as u8;
                }
                if let Some(v) = req.get("rgb_speed").and_then(Value::as_u64) {
                    self.rgb_speed = v as u8;
                }
                if let Some(v) = req.get("rgb_cap_ma").and_then(Value::as_u64) {
                    self.rgb_cap_ma = v as u16;
                }
                if let Some(v) = req.get("default_avatar").and_then(Value::as_str) {
                    self.default_avatar = v.to_string();
                }
                if let Some(v) = req.get("wifi_enabled").and_then(Value::as_bool) {
                    self.wifi_enabled = v;
                }
                if let Some(ssid) = req.get("wifi_ssid").and_then(Value::as_str) {
                    self.wifi_configured = !ssid.is_empty();
                    if ssid.is_empty() {
                        self.wifi_enabled = false;
                    }
                }
                json!({
                    "ok": true,
                    "cmd": "config.set",
                    "code": 0,
                    "amoled_brightness": self.amoled_brightness,
                    "audio_volume": self.audio_volume,
                    "audio_muted": self.audio_muted,
                    "rgb_mode": self.rgb_mode,
                    "rgb_color": self.rgb_color,
                    "rgb_brightness": self.rgb_brightness,
                    "rgb_speed": self.rgb_speed,
                    "rgb_cap_ma": self.rgb_cap_ma,
                    "default_avatar": self.default_avatar,
                    "wifi_enabled": self.wifi_enabled,
                    "wifi_configured": self.wifi_configured
                })
            }
            "asset.upload" => {
                let asset_id = req.get("asset_id").and_then(Value::as_str).unwrap_or("");
                let kind = req.get("kind").and_then(Value::as_str).unwrap_or("avatar");
                let total_size = req.get("total_size").and_then(Value::as_u64).unwrap_or(0);
                let is_final = req.get("final").and_then(Value::as_bool).unwrap_or(false);
                let data_b64 = req.get("data_b64").and_then(Value::as_str).unwrap_or("");
                let bytes_written = crate::protocol::decode_base64_strict(
                    data_b64,
                    crate::protocol::MAX_ASSET_UPLOAD_CHUNK_BYTES,
                )
                .map_or(0, |b| b.len());
                if is_final && !asset_id.is_empty() {
                    self.assets
                        .insert(asset_id.to_string(), (kind.to_string(), total_size));
                }
                json!({
                    "ok": true,
                    "cmd": "asset.upload",
                    "code": 0,
                    "asset_id": asset_id,
                    "bytes_written": bytes_written,
                    "complete": is_final
                })
            }
            "asset.list" => {
                let items: Vec<Value> = self
                    .assets
                    .iter()
                    .map(|(id, (kind, size))| {
                        json!({
                            "asset_id": id,
                            "kind": kind,
                            "size": size
                        })
                    })
                    .collect();
                json!({
                    "ok": true,
                    "cmd": "asset.list",
                    "code": 0,
                    "assets": items
                })
            }
            "asset.delete" => {
                let asset_id = req.get("asset_id").and_then(Value::as_str).unwrap_or("");
                if self.assets.remove(asset_id).is_some() {
                    json!({
                        "ok": true,
                        "cmd": "asset.delete",
                        "code": 0,
                        "asset_id": asset_id
                    })
                } else {
                    json!({
                        "ok": false,
                        "cmd": "asset.delete",
                        "code": 11,
                        "err": "ERR_NOT_FOUND",
                        "asset_id": asset_id
                    })
                }
            }
            "telemetry.subscribe" => {
                let enabled = req.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                let rate = if enabled {
                    req.get("rate_hz").and_then(Value::as_u64).unwrap_or(25) as u8
                } else {
                    0
                };
                self.telemetry_enabled = enabled;
                self.telemetry_rate_hz = rate;
                json!({
                    "ok": true,
                    "cmd": "telemetry.subscribe",
                    "code": 0,
                    "enabled": enabled,
                    "rate_hz": rate
                })
            }
            "system.bootloader" => {
                if req.get("confirm").and_then(Value::as_str) != Some("ESPFLASH") {
                    return json!({
                        "ok": false,
                        "cmd": "system.bootloader",
                        "code": 11,
                        "err": "ERR_CONFIRMATION_REQUIRED"
                    });
                }
                json!({
                    "ok": true,
                    "cmd": "system.bootloader",
                    "mode": "espflash",
                    "code": 0,
                    "bootloader_ready": true
                })
            }
            other => json!({
                "ok": false,
                "cmd": other,
                "code": 5,
                "err": "ERR_UNKNOWN_COMMAND"
            }),
        }
    }
}

impl HardwareTransport for MockHardwareTransport {
    fn send_command(&mut self, command: &Value) -> Result<Value, BrokerError> {
        if !self.connected {
            return Err(BrokerError::Disconnected("mock device unplugged".into()));
        }
        // Exercise the exact Wire Protocol v1 COBS + CRC-16 encode -> decode -> response -> decode loop!
        let seq = take_next_sequence(&mut self.next_seq);
        let req_bytes = serde_json::to_vec(command).map_err(|_| BrokerError::Framing)?;
        let req_wire = pack_wire_frame(OwoWireFrameType::Command, seq, &req_bytes)?;

        let decoded_req = self
            .device_decoder
            .feed(&req_wire)
            .into_iter()
            .next()
            .ok_or(BrokerError::Framing)??;
        if decoded_req.frame_type != OwoWireFrameType::Command || decoded_req.sequence_id != seq {
            return Err(BrokerError::Framing);
        }
        let parsed_req: Value =
            serde_json::from_slice(&decoded_req.payload).map_err(|_| BrokerError::Framing)?;
        self.frames_processed += 1;

        let resp_val = self.process_device_command(&parsed_req);
        let resp_bytes = serde_json::to_vec(&resp_val).map_err(|_| BrokerError::Framing)?;
        let resp_wire = pack_wire_frame(OwoWireFrameType::Response, seq, &resp_bytes)?;

        let decoded_resp = self
            .host_decoder
            .feed(&resp_wire)
            .into_iter()
            .next()
            .ok_or(BrokerError::Framing)??;
        if decoded_resp.frame_type != OwoWireFrameType::Response || decoded_resp.sequence_id != seq
        {
            return Err(BrokerError::Framing);
        }
        serde_json::from_slice(&decoded_resp.payload).map_err(|_| BrokerError::Framing)
    }

    fn send_binary_pixel_frame(&mut self, payload: &[u8]) -> Result<Value, BrokerError> {
        if !self.connected {
            return Err(BrokerError::Disconnected("mock device unplugged".into()));
        }
        let seq = take_next_sequence(&mut self.next_seq);
        let req_wire = pack_wire_frame(OwoWireFrameType::BinaryPixel, seq, payload)?;

        let decoded_req = self
            .device_decoder
            .feed(&req_wire)
            .into_iter()
            .next()
            .ok_or(BrokerError::Framing)??;
        if decoded_req.frame_type != OwoWireFrameType::BinaryPixel || decoded_req.sequence_id != seq
        {
            return Err(BrokerError::Framing);
        }
        self.frames_processed += 1;

        let p = &decoded_req.payload;
        let resp_val = if p.len() < 12 {
            json!({
                "ok": false,
                "cmd": "frame.push",
                "code": 2,
                "err": "ERR_FRAMING"
            })
        } else {
            let x = u16::from_be_bytes([p[0], p[1]]);
            let y = u16::from_be_bytes([p[2], p[3]]);
            let w = u16::from_be_bytes([p[4], p[5]]);
            let h = u16::from_be_bytes([p[6], p[7]]);
            let flags = p[9];
            json!({
                "ok": true,
                "cmd": "frame.push",
                "code": 0,
                "x": x,
                "y": y,
                "w": w,
                "h": h,
                "flushed": (flags & 0x01) != 0
            })
        };

        let resp_bytes = serde_json::to_vec(&resp_val).map_err(|_| BrokerError::Framing)?;
        let resp_wire = pack_wire_frame(OwoWireFrameType::Response, seq, &resp_bytes)?;
        let decoded_resp = self
            .host_decoder
            .feed(&resp_wire)
            .into_iter()
            .next()
            .ok_or(BrokerError::Framing)??;
        if decoded_resp.frame_type != OwoWireFrameType::Response || decoded_resp.sequence_id != seq
        {
            return Err(BrokerError::Framing);
        }
        serde_json::from_slice(&decoded_resp.payload).map_err(|_| BrokerError::Framing)
    }

    fn is_connected(&self) -> bool {
        self.connected
    }

    fn port_path(&self) -> Option<&str> {
        if self.connected {
            Some(&self.port_label)
        } else {
            None
        }
    }

    fn disconnect(&mut self) {
        self.connected = false;
    }
}
