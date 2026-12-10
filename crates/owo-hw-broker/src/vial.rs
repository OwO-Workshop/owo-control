//! Native Apple Silicon Vial Raw HID (`0xFF60` / `0x61`) transport via macOS IOKit
//! `IOHIDManager` + `CoreFoundation`, bounded VIA/Vial packet codec, and an in-memory
//! `MockVialHidTransport` fake OwO Pad for deterministic tests.

use std::ffi::{c_char, c_void};
use std::ptr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::BrokerError;

/// Default USB Vendor ID for OwO Pad (`pid.codes` open-hardware VID).
pub const OWO_PAD_DEFAULT_VID: u16 = 0x1209;

/// Default USB Product ID for OwO Pad (`firmware/owo-pad/keyboards/owo_pad/keyboard.json`).
pub const OWO_PAD_DEFAULT_PID: u16 = 0x0002;

/// Canonical VIA/Vial Raw HID usage page (`0xFF60`).
pub const VIAL_USAGE_PAGE: u16 = 0xFF60;

/// Canonical VIA/Vial Raw HID usage ID (`0x61`).
pub const VIAL_USAGE: u16 = 0x61;

/// Fixed VIA/Vial Raw HID packet size in bytes.
pub const VIAL_HID_REPORT_LEN: usize = 32;

/// Maximum payload bytes carried in one VIA macro/keymap buffer chunk (`32 - 4` header bytes).
const VIAL_MACRO_CHUNK_MAX_BYTES: usize = 28;

/// Maximum payload bytes carried after `[cmd, subcmd/value_id]` in a 32-byte VIA report.
pub const VIAL_SUBCMD_PAYLOAD_MAX_BYTES: usize = VIAL_HID_REPORT_LEN - 2;

/// Hard upper bound on macro or keymap buffer bytes read or written in a single RPC call.
pub const VIAL_MAX_BUFFER_BYTES: usize = 1024;

/// Default per-report transaction timeout in milliseconds.
pub const VIAL_DEFAULT_TIMEOUT_MS: u64 = 1500;

/// VIA Raw HID command IDs (QMK/Vial protocol).
const VIA_CMD_GET_PROTOCOL_VERSION: u8 = 0x01;
const VIA_CMD_GET_KEYBOARD_VALUE: u8 = 0x02;
pub const VIA_KB_VALUE_SWITCH_MATRIX_STATE: u8 = 0x03;
const VIA_CMD_DYNAMIC_KEYMAP_GET_KEYCODE: u8 = 0x04;
const VIA_CMD_DYNAMIC_KEYMAP_SET_KEYCODE: u8 = 0x05;
const VIA_CMD_LIGHTING_SET_VALUE: u8 = 0x07;
const VIA_CMD_LIGHTING_GET_VALUE: u8 = 0x08;
const VIA_CMD_EEPROM_RESET: u8 = 0x0A;
const VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER_SIZE: u8 = 0x0D;
const VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER: u8 = 0x0E;
const VIA_CMD_DYNAMIC_KEYMAP_MACRO_SET_BUFFER: u8 = 0x0F;
const VIA_CMD_DYNAMIC_KEYMAP_GET_LAYER_COUNT: u8 = 0x11;
const VIA_CMD_DYNAMIC_KEYMAP_GET_BUFFER: u8 = 0x12;
pub const VIALRGB_CMD_MODE: u8 = 0x41;

/// USB VID/PID and HID Usage Page/Usage filter matching an OwO Pad Vial interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VialDeviceFilter {
    pub vendor_id: u16,
    pub product_id: u16,
    pub usage_page: u16,
    pub usage: u16,
}

impl VialDeviceFilter {
    /// Canonical OwO Pad Vial Raw HID filter (`VID 0x1209`, `PID 0x0002`, `0xFF60` / `0x61`).
    #[must_use]
    pub const fn owo_pad() -> Self {
        Self {
            vendor_id: OWO_PAD_DEFAULT_VID,
            product_id: OWO_PAD_DEFAULT_PID,
            usage_page: VIAL_USAGE_PAGE,
            usage: VIAL_USAGE,
        }
    }

    /// Returns `true` when `info` matches this VID, PID, usage page, and usage.
    #[must_use]
    pub const fn matches(&self, info: &VialDeviceInfo) -> bool {
        info.vendor_id == self.vendor_id
            && info.product_id == self.product_id
            && info.usage_page == self.usage_page
            && info.usage == self.usage
    }
}

impl Default for VialDeviceFilter {
    fn default() -> Self {
        Self::owo_pad()
    }
}

/// Discovered Vial Raw HID device metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VialDeviceInfo {
    pub vendor_id: u16,
    pub product_id: u16,
    pub usage_page: u16,
    pub usage: u16,
    pub product_name: String,
}

/// Transport seam abstracting OwO Pad Vial Raw HID (`0xFF60`/`0x61`) I/O.
pub trait VialHidTransport: Send {
    /// Returns metadata for the matched Vial HID device, if present.
    fn device_info(&self) -> Option<VialDeviceInfo>;

    /// Returns `true` when a matching OwO Pad Vial HID device is available.
    fn is_connected(&self) -> bool;

    /// Sends one Raw HID output report and waits up to `timeout` for the matching input report.
    fn transact(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>, BrokerError>;

    /// Releases any open HID handles during graceful shutdown.
    fn disconnect(&mut self) {}
}

/// Sends a bounded 32-byte VIA/Vial report and validates response length and command echo.
pub fn transact_vial_report(
    transport: &mut dyn VialHidTransport,
    request: &[u8],
    timeout: Duration,
) -> Result<[u8; VIAL_HID_REPORT_LEN], BrokerError> {
    if request.len() > VIAL_HID_REPORT_LEN {
        return Err(BrokerError::VialPacketTooLarge {
            actual: request.len(),
            max: VIAL_HID_REPORT_LEN,
        });
    }
    if request.len() != VIAL_HID_REPORT_LEN {
        return Err(BrokerError::Framing);
    }

    let reply = transport.transact(request, timeout)?;
    if reply.len() > VIAL_HID_REPORT_LEN {
        return Err(BrokerError::VialPacketTooLarge {
            actual: reply.len(),
            max: VIAL_HID_REPORT_LEN,
        });
    }
    if reply.len() != VIAL_HID_REPORT_LEN {
        return Err(BrokerError::Framing);
    }

    let mut fixed = [0u8; VIAL_HID_REPORT_LEN];
    fixed.copy_from_slice(&reply);
    if fixed[0] != request[0] {
        return Err(BrokerError::Framing);
    }
    Ok(fixed)
}

/// Reads the VIA/Vial protocol version (`0x01`).
pub fn vial_get_protocol_version(
    transport: &mut dyn VialHidTransport,
    timeout: Duration,
) -> Result<u16, BrokerError> {
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_GET_PROTOCOL_VERSION;
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(u16::from_be_bytes([rep[1], rep[2]]))
}

/// Reads the dynamic keymap layer count (`0x11`).
pub fn vial_get_layer_count(
    transport: &mut dyn VialHidTransport,
    timeout: Duration,
) -> Result<u8, BrokerError> {
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_DYNAMIC_KEYMAP_GET_LAYER_COUNT;
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(rep[1])
}

/// Reads a single keycode at `(layer, row, col)` (`0x04`).
pub fn vial_get_keycode(
    transport: &mut dyn VialHidTransport,
    layer: u8,
    row: u8,
    col: u8,
    timeout: Duration,
) -> Result<u16, BrokerError> {
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_DYNAMIC_KEYMAP_GET_KEYCODE;
    req[1] = layer;
    req[2] = row;
    req[3] = col;
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(u16::from_be_bytes([rep[4], rep[5]]))
}

fn read_chunked_buffer(
    transport: &mut dyn VialHidTransport,
    cmd: u8,
    offset: u16,
    size: u16,
    timeout: Duration,
    label: &str,
) -> Result<Vec<u8>, BrokerError> {
    let total = usize::from(size);
    if total > VIAL_MAX_BUFFER_BYTES {
        return Err(BrokerError::VialPacketTooLarge {
            actual: total,
            max: VIAL_MAX_BUFFER_BYTES,
        });
    }
    if u32::from(offset) + u32::from(size) > u32::from(u16::MAX) {
        return Err(BrokerError::InvalidArg(format!(
            "offset + size exceeds 16-bit {label} space"
        )));
    }

    let mut out = Vec::with_capacity(total);
    let mut cursor = 0usize;
    while cursor < total {
        let chunk_len = (total - cursor).min(VIAL_MACRO_CHUNK_MAX_BYTES);
        let chunk_offset = offset.saturating_add(cursor as u16);
        let [off_hi, off_lo] = chunk_offset.to_be_bytes();
        let mut req = [0u8; VIAL_HID_REPORT_LEN];
        req[0] = cmd;
        req[1] = off_hi;
        req[2] = off_lo;
        req[3] = chunk_len as u8;
        let rep = transact_vial_report(transport, &req, timeout)?;
        out.extend_from_slice(&rep[4..4 + chunk_len]);
        cursor += chunk_len;
    }
    Ok(out)
}

/// Reads a bounded slice of the dynamic keymap buffer (`0x12`) in <= 28-byte chunks.
pub fn vial_get_keymap_buffer(
    transport: &mut dyn VialHidTransport,
    offset: u16,
    size: u16,
    timeout: Duration,
) -> Result<Vec<u8>, BrokerError> {
    if size == 0 {
        return Err(BrokerError::InvalidArg("size must be >= 1".into()));
    }
    read_chunked_buffer(
        transport,
        VIA_CMD_DYNAMIC_KEYMAP_GET_BUFFER,
        offset,
        size,
        timeout,
        "keymap buffer",
    )
}

/// Writes a single keycode at `(layer, row, col)` (`0x05`).
pub fn vial_set_keycode(
    transport: &mut dyn VialHidTransport,
    layer: u8,
    row: u8,
    col: u8,
    keycode: u16,
    timeout: Duration,
) -> Result<u16, BrokerError> {
    let [kc_hi, kc_lo] = keycode.to_be_bytes();
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_DYNAMIC_KEYMAP_SET_KEYCODE;
    req[1] = layer;
    req[2] = row;
    req[3] = col;
    req[4] = kc_hi;
    req[5] = kc_lo;
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(u16::from_be_bytes([rep[4], rep[5]]))
}

fn vial_get_macro_buffer_size(
    transport: &mut dyn VialHidTransport,
    timeout: Duration,
) -> Result<u16, BrokerError> {
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER_SIZE;
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(u16::from_be_bytes([rep[1], rep[2]]))
}

/// Reads a bounded slice of the macro buffer (`0x0D` + chunked `0x0E`).
/// Returns `(device_buffer_size, data)`.
pub fn vial_get_macro_buffer(
    transport: &mut dyn VialHidTransport,
    offset: u16,
    requested_size: Option<u16>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), BrokerError> {
    let buffer_size = vial_get_macro_buffer_size(transport, timeout)?;
    let size = match requested_size {
        Some(s) => s,
        None => buffer_size
            .saturating_sub(offset)
            .min(VIAL_MAX_BUFFER_BYTES as u16),
    };
    let out = read_chunked_buffer(
        transport,
        VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER,
        offset,
        size,
        timeout,
        "macro buffer",
    )?;
    Ok((buffer_size, out))
}

/// Writes a bounded slice into the device macro buffer (`0x0F`) in <= 28-byte chunks.
pub fn vial_set_macro_buffer(
    transport: &mut dyn VialHidTransport,
    offset: u16,
    data: &[u8],
    timeout: Duration,
) -> Result<usize, BrokerError> {
    if data.len() > VIAL_MAX_BUFFER_BYTES {
        return Err(BrokerError::VialPacketTooLarge {
            actual: data.len(),
            max: VIAL_MAX_BUFFER_BYTES,
        });
    }
    if u32::from(offset) + (data.len() as u32) > u32::from(u16::MAX) {
        return Err(BrokerError::InvalidArg(
            "offset + data.len() exceeds 16-bit macro buffer space".into(),
        ));
    }
    if data.is_empty() {
        if !transport.is_connected() {
            return Err(BrokerError::VialDisconnected("device not connected".into()));
        }
        return Ok(0);
    }

    let mut cursor = 0usize;
    while cursor < data.len() {
        let chunk_len = (data.len() - cursor).min(VIAL_MACRO_CHUNK_MAX_BYTES);
        let chunk_offset = offset.saturating_add(cursor as u16);
        let [off_hi, off_lo] = chunk_offset.to_be_bytes();
        let mut req = [0u8; VIAL_HID_REPORT_LEN];
        req[0] = VIA_CMD_DYNAMIC_KEYMAP_MACRO_SET_BUFFER;
        req[1] = off_hi;
        req[2] = off_lo;
        req[3] = chunk_len as u8;
        req[4..4 + chunk_len].copy_from_slice(&data[cursor..cursor + chunk_len]);
        let _ = transact_vial_report(transport, &req, timeout)?;
        cursor += chunk_len;
    }
    Ok(data.len())
}

/// Resets the OwO Pad's VIA/Vial dynamic EEPROM (`0x0A`).
pub fn vial_reset_eeprom(
    transport: &mut dyn VialHidTransport,
    timeout: Duration,
) -> Result<(), BrokerError> {
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_EEPROM_RESET;
    let _ = transact_vial_report(transport, &req, timeout)?;
    Ok(())
}

/// Reads a VIA keyboard value (`0x02`, e.g. `0x03` `SWITCH_MATRIX_STATE`) returning the 30-byte
/// payload after `[0x02, value_id]`.
pub fn vial_get_keyboard_value(
    transport: &mut dyn VialHidTransport,
    value_id: u8,
    timeout: Duration,
) -> Result<Vec<u8>, BrokerError> {
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_GET_KEYBOARD_VALUE;
    req[1] = value_id;
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(rep[2..].to_vec())
}

/// Reads the live VIA switch matrix state (`0x02` / `0x03`), returning the 30-byte matrix payload.
pub fn vial_get_switch_matrix(
    transport: &mut dyn VialHidTransport,
    timeout: Duration,
) -> Result<Vec<u8>, BrokerError> {
    vial_get_keyboard_value(transport, VIA_KB_VALUE_SWITCH_MATRIX_STATE, timeout)
}

/// Writes a VIA/VialRGB lighting value (`0x07`) with `subcmd` and up to 30 payload bytes.
pub fn vial_set_lighting_value(
    transport: &mut dyn VialHidTransport,
    subcmd: u8,
    data: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, BrokerError> {
    if data.len() > VIAL_SUBCMD_PAYLOAD_MAX_BYTES {
        return Err(BrokerError::VialPacketTooLarge {
            actual: data.len(),
            max: VIAL_SUBCMD_PAYLOAD_MAX_BYTES,
        });
    }
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_LIGHTING_SET_VALUE;
    req[1] = subcmd;
    req[2..2 + data.len()].copy_from_slice(data);
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(rep[2..].to_vec())
}

/// Reads a VIA/VialRGB lighting value (`0x08`) with `subcmd` and optional query bytes (<= 30 B).
pub fn vial_get_lighting_value(
    transport: &mut dyn VialHidTransport,
    subcmd: u8,
    data: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, BrokerError> {
    if data.len() > VIAL_SUBCMD_PAYLOAD_MAX_BYTES {
        return Err(BrokerError::VialPacketTooLarge {
            actual: data.len(),
            max: VIAL_SUBCMD_PAYLOAD_MAX_BYTES,
        });
    }
    let mut req = [0u8; VIAL_HID_REPORT_LEN];
    req[0] = VIA_CMD_LIGHTING_GET_VALUE;
    req[1] = subcmd;
    req[2..2 + data.len()].copy_from_slice(data);
    let rep = transact_vial_report(transport, &req, timeout)?;
    Ok(rep[2..].to_vec())
}

// --- Native macOS IOKit IOHIDManager + CoreFoundation FFI ---

const IO_RETURN_SUCCESS: i32 = 0;
const IO_HID_OPTIONS_TYPE_NONE: u32 = 0;
const IO_HID_REPORT_TYPE_OUTPUT: u32 = 1;
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const CF_BOOLEAN_FALSE: u8 = 0;
const CF_NUMBER_SINT32_TYPE: isize = 3;
const PRODUCT_NAME_BUF_LEN: usize = 256;

type IOHIDManagerRef = *mut c_void;
type IOHIDDeviceRef = *mut c_void;
type CFTypeRef = *const c_void;
type CFRunLoopRef = *mut c_void;
type CFSetRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;

type IOHIDReportCallback = extern "C" fn(
    context: *mut c_void,
    result: i32,
    sender: *mut c_void,
    report_type: u32,
    report_id: u32,
    report: *mut u8,
    report_length: isize,
);

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOHIDManagerCreate(allocator: CFTypeRef, options: u32) -> IOHIDManagerRef;
    fn IOHIDManagerSetDeviceMatching(manager: IOHIDManagerRef, matching: CFTypeRef);
    fn IOHIDManagerOpen(manager: IOHIDManagerRef, options: u32) -> i32;
    fn IOHIDManagerClose(manager: IOHIDManagerRef, options: u32) -> i32;
    fn IOHIDManagerCopyDevices(manager: IOHIDManagerRef) -> CFSetRef;
    fn IOHIDDeviceGetProperty(device: IOHIDDeviceRef, key: CFTypeRef) -> CFTypeRef;
    fn IOHIDDeviceOpen(device: IOHIDDeviceRef, options: u32) -> i32;
    fn IOHIDDeviceClose(device: IOHIDDeviceRef, options: u32) -> i32;
    fn IOHIDDeviceScheduleWithRunLoop(
        device: IOHIDDeviceRef,
        run_loop: CFRunLoopRef,
        run_loop_mode: CFTypeRef,
    );
    fn IOHIDDeviceUnscheduleFromRunLoop(
        device: IOHIDDeviceRef,
        run_loop: CFRunLoopRef,
        run_loop_mode: CFTypeRef,
    );
    fn IOHIDDeviceRegisterInputReportCallback(
        device: IOHIDDeviceRef,
        report: *mut u8,
        report_length: isize,
        callback: Option<IOHIDReportCallback>,
        context: *mut c_void,
    );
    fn IOHIDDeviceSetReport(
        device: IOHIDDeviceRef,
        report_type: u32,
        report_id: isize,
        report: *const u8,
        report_length: isize,
    ) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    static kCFRunLoopDefaultMode: CFTypeRef;

    fn CFDictionaryCreateMutable(
        allocator: CFTypeRef,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(dict: CFMutableDictionaryRef, key: CFTypeRef, value: CFTypeRef);
    fn CFNumberCreate(allocator: CFTypeRef, the_type: isize, value_ptr: *const c_void)
    -> CFTypeRef;
    fn CFStringCreateWithBytes(
        alloc: CFTypeRef,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFTypeRef;
    fn CFStringGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFStringGetCString(
        the_string: CFTypeRef,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFNumberGetValue(number: CFTypeRef, the_type: isize, value_ptr: *mut c_void) -> u8;
    fn CFSetGetCount(the_set: CFSetRef) -> isize;
    fn CFSetGetValues(the_set: CFSetRef, values: *mut *const c_void);
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopRunInMode(mode: CFTypeRef, seconds: f64, return_after_source_handled: u8) -> i32;
    fn CFRunLoopStop(rl: CFRunLoopRef);
    fn CFRelease(cf: CFTypeRef);
}

struct OwnedCf(CFTypeRef);

impl OwnedCf {
    fn new(ptr: CFTypeRef) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    const fn as_ptr(&self) -> CFTypeRef {
        self.0
    }
}

impl Drop for OwnedCf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned CoreFoundation object reference.
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

const CF_RUN_LOOP_RUN_FINISHED: i32 = 1;
const CF_RUN_LOOP_RUN_TIMED_OUT: i32 = 4;

struct OwnedHidManager {
    raw: IOHIDManagerRef,
    opened: bool,
}

impl Drop for OwnedHidManager {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` is an owned `IOHIDManagerRef`; only close if `IOHIDManagerOpen` succeeded.
            unsafe {
                if self.opened {
                    let _ = IOHIDManagerClose(self.raw, IO_HID_OPTIONS_TYPE_NONE);
                }
                CFRelease(self.raw.cast::<c_void>());
            }
        }
    }
}

/// # Safety
/// Caller ensures `CoreFoundation` is linked (always true on `aarch64-apple-darwin`).
unsafe fn cf_string(text: &str) -> Option<OwnedCf> {
    let len = isize::try_from(text.len()).ok()?;
    // SAFETY: `text.as_ptr()` is valid for `len` UTF-8 bytes.
    let ptr = unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            text.as_ptr(),
            len,
            CF_STRING_ENCODING_UTF8,
            CF_BOOLEAN_FALSE,
        )
    };
    OwnedCf::new(ptr)
}

/// # Safety
/// Caller ensures `CoreFoundation` is linked.
unsafe fn cf_number_i32(value: i32) -> Option<OwnedCf> {
    // SAFETY: `&value` points to a valid `i32` copied by `CFNumberCreate`.
    let ptr = unsafe {
        CFNumberCreate(
            ptr::null(),
            CF_NUMBER_SINT32_TYPE,
            (&raw const value).cast(),
        )
    };
    OwnedCf::new(ptr)
}

/// # Safety
/// `cf_ref` must be null or a valid CoreFoundation object reference.
unsafe fn cf_to_u16(cf_ref: CFTypeRef) -> Option<u16> {
    if cf_ref.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `cf_ref` is a valid CFTypeRef; we check CFNumberGetTypeID first.
    unsafe {
        if CFGetTypeID(cf_ref) != CFNumberGetTypeID() {
            return None;
        }
        let mut value: i32 = 0;
        let ok = CFNumberGetValue(cf_ref, CF_NUMBER_SINT32_TYPE, (&raw mut value).cast());
        if ok == 0 {
            return None;
        }
        u16::try_from(value).ok()
    }
}

/// # Safety
/// `cf_ref` must be null or a valid CoreFoundation object reference.
unsafe fn cf_to_string(cf_ref: CFTypeRef) -> Option<String> {
    if cf_ref.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `cf_ref` is a valid CFTypeRef; we check CFStringGetTypeID first.
    unsafe {
        if CFGetTypeID(cf_ref) != CFStringGetTypeID() {
            return None;
        }
        let mut buf = [0_i8; PRODUCT_NAME_BUF_LEN];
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
/// `device` must be a valid `IOHIDDeviceRef`.
unsafe fn read_hid_device_info(device: IOHIDDeviceRef) -> Option<VialDeviceInfo> {
    // SAFETY: `IOHIDDeviceGetProperty` returns borrowed CFTypeRefs valid while `device` is alive.
    unsafe {
        let vid_key = cf_string("VendorID")?;
        let pid_key = cf_string("ProductID")?;
        let page_key = cf_string("PrimaryUsagePage")?;
        let usage_key = cf_string("PrimaryUsage")?;
        let prod_key = cf_string("Product")?;

        let vendor_id = cf_to_u16(IOHIDDeviceGetProperty(device, vid_key.as_ptr()))?;
        let product_id = cf_to_u16(IOHIDDeviceGetProperty(device, pid_key.as_ptr()))?;
        let usage_page = cf_to_u16(IOHIDDeviceGetProperty(device, page_key.as_ptr()))?;
        let usage = cf_to_u16(IOHIDDeviceGetProperty(device, usage_key.as_ptr()))?;
        let product_name = cf_to_string(IOHIDDeviceGetProperty(device, prod_key.as_ptr()))
            .unwrap_or_else(|| "OwO Pad".into());

        Some(VialDeviceInfo {
            vendor_id,
            product_id,
            usage_page,
            usage,
            product_name,
        })
    }
}

/// # Safety
/// Caller ensures `IOKit` and `CoreFoundation` are linked.
unsafe fn open_matching_hid_manager(
    filter: VialDeviceFilter,
) -> Result<OwnedHidManager, BrokerError> {
    // SAFETY: All CF objects are wrapped in RAII `OwnedCf` / `OwnedHidManager` guards.
    unsafe {
        let mgr = IOHIDManagerCreate(ptr::null(), IO_HID_OPTIONS_TYPE_NONE);
        if mgr.is_null() {
            return Err(BrokerError::Transport(
                "IOHIDManagerCreate returned null".into(),
            ));
        }
        let mut owned_mgr = OwnedHidManager {
            raw: mgr,
            opened: false,
        };

        let dict = CFDictionaryCreateMutable(
            ptr::null(),
            4,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        );
        let Some(owned_dict) = OwnedCf::new(dict.cast::<c_void>()) else {
            return Err(BrokerError::Transport(
                "CFDictionaryCreateMutable returned null".into(),
            ));
        };

        let entries = [
            ("VendorID", i32::from(filter.vendor_id)),
            ("ProductID", i32::from(filter.product_id)),
            ("DeviceUsagePage", i32::from(filter.usage_page)),
            ("DeviceUsage", i32::from(filter.usage)),
        ];
        for (k, v) in entries {
            let Some(cf_k) = cf_string(k) else {
                return Err(BrokerError::Transport(
                    "CFStringCreateWithBytes failed".into(),
                ));
            };
            let Some(cf_v) = cf_number_i32(v) else {
                return Err(BrokerError::Transport("CFNumberCreate failed".into()));
            };
            CFDictionarySetValue(dict, cf_k.as_ptr(), cf_v.as_ptr());
        }

        IOHIDManagerSetDeviceMatching(owned_mgr.raw, owned_dict.as_ptr());
        let rc = IOHIDManagerOpen(owned_mgr.raw, IO_HID_OPTIONS_TYPE_NONE);
        if rc != IO_RETURN_SUCCESS {
            return Err(BrokerError::VialDisconnected(format!(
                "IOHIDManagerOpen returned 0x{rc:08x}"
            )));
        }
        owned_mgr.opened = true;
        Ok(owned_mgr)
    }
}

/// Enumerates local macOS Vial Raw HID devices matching `filter` via IOKit `IOHIDManager`.
#[must_use]
pub fn enumerate_vial_devices(filter: VialDeviceFilter) -> Vec<VialDeviceInfo> {
    let mut found = Vec::new();
    // SAFETY: All IOHID/CF references are wrapped in RAII guards and never outlive `owned_set`.
    unsafe {
        let Ok(mgr) = open_matching_hid_manager(filter) else {
            return found;
        };
        let raw_set = IOHIDManagerCopyDevices(mgr.raw);
        let Some(owned_set) = OwnedCf::new(raw_set) else {
            return found;
        };
        let count = CFSetGetCount(owned_set.as_ptr());
        if count <= 0 {
            return found;
        }
        let mut devices = vec![ptr::null::<c_void>(); count as usize];
        CFSetGetValues(owned_set.as_ptr(), devices.as_mut_ptr());
        for dev_ptr in devices {
            if dev_ptr.is_null() {
                continue;
            }
            if let Some(info) = read_hid_device_info(dev_ptr.cast_mut())
                && filter.matches(&info)
            {
                found.push(info);
            }
        }
    }
    found
}

struct InputReportWaiter {
    expected_cmd: u8,
    received: Option<Vec<u8>>,
    run_loop: CFRunLoopRef,
}

extern "C" fn hid_input_report_callback(
    context: *mut c_void,
    result: i32,
    _sender: *mut c_void,
    _report_type: u32,
    _report_id: u32,
    report: *mut u8,
    report_length: isize,
) {
    if context.is_null() || result != IO_RETURN_SUCCESS || report.is_null() || report_length <= 0 {
        return;
    }
    // SAFETY: `context` points to a live stack-pinned `InputReportWaiter` during `CFRunLoopRunInMode`,
    // and `report` is valid for `report_length` bytes as guaranteed by IOKit.
    unsafe {
        let waiter = &mut *context.cast::<InputReportWaiter>();
        let len = (report_length as usize).min(VIAL_HID_REPORT_LEN);
        let slice = std::slice::from_raw_parts(report, len);
        if slice.first().copied() == Some(waiter.expected_cmd) {
            waiter.received = Some(slice.to_vec());
            if !waiter.run_loop.is_null() {
                CFRunLoopStop(waiter.run_loop);
            }
        }
    }
}

/// Native Apple Silicon IOKit `IOHIDManager` Vial Raw HID transport (`0xFF60`/`0x61`).
#[derive(Debug, Clone)]
pub struct MacOsVialHidTransport {
    filter: VialDeviceFilter,
}

impl MacOsVialHidTransport {
    /// Creates a new native macOS IOKit Vial HID transport matching `filter`.
    #[must_use]
    pub const fn new(filter: VialDeviceFilter) -> Self {
        Self { filter }
    }
}

impl Default for MacOsVialHidTransport {
    fn default() -> Self {
        Self::new(VialDeviceFilter::owo_pad())
    }
}

impl VialHidTransport for MacOsVialHidTransport {
    fn device_info(&self) -> Option<VialDeviceInfo> {
        enumerate_vial_devices(self.filter).into_iter().next()
    }

    fn is_connected(&self) -> bool {
        self.device_info().is_some()
    }

    fn transact(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>, BrokerError> {
        if request.len() > VIAL_HID_REPORT_LEN {
            return Err(BrokerError::VialPacketTooLarge {
                actual: request.len(),
                max: VIAL_HID_REPORT_LEN,
            });
        }
        if request.len() != VIAL_HID_REPORT_LEN {
            return Err(BrokerError::Framing);
        }

        // SAFETY: All IOHID/CF objects are released before returning; `waiter` and `rx_buf` remain
        // pinned on this stack frame for the entire lifetime of the registered callback, and the
        // callback is unregistered + unscheduled before stack teardown.
        unsafe {
            let mgr = open_matching_hid_manager(self.filter)?;
            let raw_set = IOHIDManagerCopyDevices(mgr.raw);
            let Some(owned_set) = OwnedCf::new(raw_set) else {
                return Err(BrokerError::VialDisconnected(
                    "no matching HID devices".into(),
                ));
            };
            let count = CFSetGetCount(owned_set.as_ptr());
            if count <= 0 {
                return Err(BrokerError::VialDisconnected(
                    "no matching HID devices".into(),
                ));
            }
            let mut devices = vec![ptr::null::<c_void>(); count as usize];
            CFSetGetValues(owned_set.as_ptr(), devices.as_mut_ptr());

            let mut target: Option<std::ptr::NonNull<c_void>> = None;
            for dev_ptr in devices {
                let Some(non_null) = std::ptr::NonNull::new(dev_ptr.cast_mut()) else {
                    continue;
                };
                if read_hid_device_info(non_null.as_ptr())
                    .is_some_and(|info| self.filter.matches(&info))
                {
                    target = Some(non_null);
                    break;
                }
            }
            let Some(device_nn) = target else {
                return Err(BrokerError::VialDisconnected(
                    "no OwO Pad matching VID/PID and 0xFF60/0x61".into(),
                ));
            };
            let device = device_nn.as_ptr();

            let open_rc = IOHIDDeviceOpen(device, IO_HID_OPTIONS_TYPE_NONE);
            if open_rc != IO_RETURN_SUCCESS {
                return Err(BrokerError::Transport(format!(
                    "IOHIDDeviceOpen failed: 0x{open_rc:08x}"
                )));
            }

            let run_loop = CFRunLoopGetCurrent();
            let mut rx_buf = [0u8; VIAL_HID_REPORT_LEN];
            let mut waiter = InputReportWaiter {
                expected_cmd: request[0],
                received: None,
                run_loop,
            };

            IOHIDDeviceRegisterInputReportCallback(
                device,
                rx_buf.as_mut_ptr(),
                rx_buf.len() as isize,
                Some(hid_input_report_callback),
                (&raw mut waiter).cast::<c_void>(),
            );
            IOHIDDeviceScheduleWithRunLoop(device, run_loop, kCFRunLoopDefaultMode);

            let send_rc = IOHIDDeviceSetReport(
                device,
                IO_HID_REPORT_TYPE_OUTPUT,
                0,
                request.as_ptr(),
                request.len() as isize,
            );

            if send_rc == IO_RETURN_SUCCESS {
                let deadline = std::time::Instant::now() + timeout;
                while waiter.received.is_none() {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let status =
                        CFRunLoopRunInMode(kCFRunLoopDefaultMode, remaining.as_secs_f64(), 1);
                    if status == CF_RUN_LOOP_RUN_FINISHED || status == CF_RUN_LOOP_RUN_TIMED_OUT {
                        break;
                    }
                }
            }

            // Always unregister callback, unschedule from run loop, and close device before returning.
            IOHIDDeviceRegisterInputReportCallback(
                device,
                rx_buf.as_mut_ptr(),
                rx_buf.len() as isize,
                None,
                ptr::null_mut(),
            );
            IOHIDDeviceUnscheduleFromRunLoop(device, run_loop, kCFRunLoopDefaultMode);
            let _ = IOHIDDeviceClose(device, IO_HID_OPTIONS_TYPE_NONE);

            if send_rc != IO_RETURN_SUCCESS {
                return Err(BrokerError::Transport(format!(
                    "IOHIDDeviceSetReport failed: 0x{send_rc:08x}"
                )));
            }
            waiter
                .received
                .ok_or(BrokerError::Timeout(timeout.as_millis() as u64))
        }
    }
}

// --- In-memory fake OwO Pad HID device for tests ---

/// In-memory fake OwO Pad Vial Raw HID device (`VID 0x1209`, `PID 0x0002`, `0xFF60`/`0x61`)
/// implementing VIA protocol commands for deterministic unit and integration tests.
#[derive(Debug, Clone)]
pub struct MockVialHidTransport {
    pub info: VialDeviceInfo,
    pub connected: bool,
    pub protocol_version: u16,
    pub layer_count: u8,
    pub rows: u8,
    pub cols: u8,
    pub keymap: Vec<u16>,
    pub default_keymap: Vec<u16>,
    pub macro_buffer: Vec<u8>,
    pub switch_matrix: Vec<u8>,
    pub lighting_values: std::collections::BTreeMap<u8, Vec<u8>>,
    pub force_timeout: bool,
    pub oversize_response: bool,
}

impl Default for MockVialHidTransport {
    fn default() -> Self {
        // Locked 4-layer x 1-row x 3-col OwO Pad default keymap.
        let default_keymap = vec![
            0x00E4, 0x4168, 0x4228, // Layer 0: KC_RCTL, LT(1, KC_F13), LT(2, KC_ENT)
            0x006B, 0x0001, 0x006C, // Layer 1: KC_F16, KC_TRNS, KC_F17
            0x006D, 0x4300, 0x0001, // Layer 2: KC_F18, LT(3, RGB_MOD), KC_TRNS
            0x7C00, 0x0001, 0x7C01, // Layer 3: QK_BOOT, KC_TRNS, EE_CLR
        ];
        let mut lighting_values = std::collections::BTreeMap::new();
        // Default VialRGB mode (0x41): effect_id=1 (solid), speed=128, hue=28, sat=255, val=85.
        lighting_values.insert(VIALRGB_CMD_MODE, vec![1, 0, 128, 28, 255, 85]);
        Self {
            info: VialDeviceInfo {
                vendor_id: OWO_PAD_DEFAULT_VID,
                product_id: OWO_PAD_DEFAULT_PID,
                usage_page: VIAL_USAGE_PAGE,
                usage: VIAL_USAGE,
                product_name: "OwO Pad (Fake HID)".into(),
            },
            connected: true,
            protocol_version: 0x000C,
            layer_count: 4,
            rows: 1,
            cols: 3,
            keymap: default_keymap.clone(),
            default_keymap,
            macro_buffer: vec![0u8; 256],
            switch_matrix: vec![0u8; 1],
            lighting_values,
            force_timeout: false,
            oversize_response: false,
        }
    }
}

impl MockVialHidTransport {
    fn keymap_index(&self, layer: u8, row: u8, col: u8) -> Result<usize, BrokerError> {
        if layer >= self.layer_count || row >= self.rows || col >= self.cols {
            return Err(BrokerError::InvalidArg(format!(
                "keymap coordinates ({layer}, {row}, {col}) out of bounds ({}, {}, {})",
                self.layer_count, self.rows, self.cols
            )));
        }
        Ok(
            (usize::from(layer) * usize::from(self.rows) + usize::from(row))
                * usize::from(self.cols)
                + usize::from(col),
        )
    }

    fn keymap_as_be_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.keymap.len() * 2);
        for &kc in &self.keymap {
            out.extend_from_slice(&kc.to_be_bytes());
        }
        out
    }
}

impl VialHidTransport for MockVialHidTransport {
    fn device_info(&self) -> Option<VialDeviceInfo> {
        self.connected.then(|| self.info.clone())
    }

    fn is_connected(&self) -> bool {
        self.connected
    }

    fn transact(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>, BrokerError> {
        if !self.connected {
            return Err(BrokerError::VialDisconnected(
                "fake HID disconnected".into(),
            ));
        }
        if request.len() > VIAL_HID_REPORT_LEN {
            return Err(BrokerError::VialPacketTooLarge {
                actual: request.len(),
                max: VIAL_HID_REPORT_LEN,
            });
        }
        if request.len() != VIAL_HID_REPORT_LEN {
            return Err(BrokerError::Framing);
        }
        if self.force_timeout {
            return Err(BrokerError::Timeout(timeout.as_millis() as u64));
        }
        if self.oversize_response {
            return Ok(vec![request[0]; VIAL_HID_REPORT_LEN + 8]);
        }

        let mut rep = vec![0u8; VIAL_HID_REPORT_LEN];
        rep[0] = request[0];
        match request[0] {
            VIA_CMD_GET_PROTOCOL_VERSION => {
                let [hi, lo] = self.protocol_version.to_be_bytes();
                rep[1] = hi;
                rep[2] = lo;
            }
            VIA_CMD_GET_KEYBOARD_VALUE => {
                let value_id = request[1];
                rep[1] = value_id;
                if value_id == VIA_KB_VALUE_SWITCH_MATRIX_STATE {
                    let copy_len = self.switch_matrix.len().min(VIAL_SUBCMD_PAYLOAD_MAX_BYTES);
                    rep[2..2 + copy_len].copy_from_slice(&self.switch_matrix[..copy_len]);
                } else if value_id == 0x01 {
                    // Uptime milliseconds (4-byte big-endian placeholder).
                    rep[2..6].copy_from_slice(&42_000_u32.to_be_bytes());
                }
            }
            VIA_CMD_LIGHTING_SET_VALUE => {
                let subcmd = request[1];
                let payload = request[2..].to_vec();
                self.lighting_values.insert(subcmd, payload);
                rep[1..].copy_from_slice(&request[1..]);
            }
            VIA_CMD_LIGHTING_GET_VALUE => {
                let subcmd = request[1];
                rep[1] = subcmd;
                if let Some(stored) = self.lighting_values.get(&subcmd) {
                    let copy_len = stored.len().min(VIAL_SUBCMD_PAYLOAD_MAX_BYTES);
                    rep[2..2 + copy_len].copy_from_slice(&stored[..copy_len]);
                }
            }
            VIA_CMD_DYNAMIC_KEYMAP_GET_LAYER_COUNT => {
                rep[1] = self.layer_count;
            }
            VIA_CMD_DYNAMIC_KEYMAP_GET_KEYCODE => {
                let (layer, row, col) = (request[1], request[2], request[3]);
                let idx = self.keymap_index(layer, row, col)?;
                let [hi, lo] = self.keymap[idx].to_be_bytes();
                rep[1] = layer;
                rep[2] = row;
                rep[3] = col;
                rep[4] = hi;
                rep[5] = lo;
            }
            VIA_CMD_DYNAMIC_KEYMAP_SET_KEYCODE => {
                let (layer, row, col) = (request[1], request[2], request[3]);
                let idx = self.keymap_index(layer, row, col)?;
                let kc = u16::from_be_bytes([request[4], request[5]]);
                self.keymap[idx] = kc;
                rep[1..6].copy_from_slice(&request[1..6]);
            }
            VIA_CMD_DYNAMIC_KEYMAP_GET_BUFFER => {
                let offset = usize::from(u16::from_be_bytes([request[1], request[2]]));
                let size = usize::from(request[3]).min(VIAL_MACRO_CHUNK_MAX_BYTES);
                let bytes = self.keymap_as_be_bytes();
                rep[1..4].copy_from_slice(&request[1..4]);
                for i in 0..size {
                    rep[4 + i] = bytes.get(offset + i).copied().unwrap_or(0);
                }
            }
            VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER_SIZE => {
                let [hi, lo] = (self.macro_buffer.len() as u16).to_be_bytes();
                rep[1] = hi;
                rep[2] = lo;
            }
            VIA_CMD_DYNAMIC_KEYMAP_MACRO_GET_BUFFER => {
                let offset = usize::from(u16::from_be_bytes([request[1], request[2]]));
                let size = usize::from(request[3]).min(VIAL_MACRO_CHUNK_MAX_BYTES);
                rep[1..4].copy_from_slice(&request[1..4]);
                for i in 0..size {
                    rep[4 + i] = self.macro_buffer.get(offset + i).copied().unwrap_or(0);
                }
            }
            VIA_CMD_DYNAMIC_KEYMAP_MACRO_SET_BUFFER => {
                let offset = usize::from(u16::from_be_bytes([request[1], request[2]]));
                let size = usize::from(request[3]).min(VIAL_MACRO_CHUNK_MAX_BYTES);
                if offset + size > self.macro_buffer.len() {
                    return Err(BrokerError::InvalidArg(
                        "macro write exceeds device macro buffer size".into(),
                    ));
                }
                self.macro_buffer[offset..offset + size].copy_from_slice(&request[4..4 + size]);
                rep[1..4].copy_from_slice(&request[1..4]);
            }
            VIA_CMD_EEPROM_RESET => {
                self.keymap = self.default_keymap.clone();
                self.macro_buffer.fill(0);
            }
            other => {
                return Err(BrokerError::Transport(format!(
                    "unsupported VIA command 0x{other:02x}"
                )));
            }
        }
        Ok(rep)
    }
}
