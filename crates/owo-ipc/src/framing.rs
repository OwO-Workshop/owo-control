use std::io::{BufRead, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::IpcError;

/// Strict maximum NDJSON frame size (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Reads a single newline-delimited frame bounded strictly to `MAX_FRAME_BYTES`.
///
/// Returns `Ok(None)` on clean EOF. Rejects any line exceeding `MAX_FRAME_BYTES` without
/// unbounded heap growth.
pub fn read_frame_bytes<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, IpcError> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_FRAME_BYTES + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            max_bytes: MAX_FRAME_BYTES,
        });
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(buf))
}

/// Reads and deserializes one bounded NDJSON frame.
pub fn read_frame<R: BufRead, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, IpcError> {
    let Some(bytes) = read_frame_bytes(reader)? else {
        return Ok(None);
    };
    if bytes.is_empty() {
        return Err(IpcError::Protocol("empty NDJSON frame".into()));
    }
    let val = serde_json::from_slice(&bytes)?;
    Ok(Some(val))
}

/// Serializes `value` as a single bounded NDJSON frame (`<= MAX_FRAME_BYTES` including `\n`) and flushes.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), IpcError> {
    let mut encoded = serde_json::to_vec(value)?;
    if encoded.len() + 1 > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            max_bytes: MAX_FRAME_BYTES,
        });
    }
    encoded.push(b'\n');
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}
