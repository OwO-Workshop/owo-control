use std::path::PathBuf;
use thiserror::Error;

/// Typed errors returned by `owo-hw-broker`.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("malformed OwO Wire Protocol v1 frame")]
    Framing,

    #[error("OwO Wire Protocol v1 CRC-16/CCITT-FALSE mismatch")]
    CrcMismatch,

    #[error("unsupported OwO Wire Protocol version 0x{0:02x}")]
    UnsupportedVersion(u8),

    #[error("OwO Wire Protocol v1 frame exceeds 4096-byte ceiling")]
    PayloadTooLarge,

    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error(
        "forbidden hardware action '{0}': non-allowlisted destructive action is permanently blocked"
    )]
    ForbiddenAction(String),

    #[error("approval required for privileged hardware action '{0}': confirm via owo ui approve")]
    ApprovalRequired(String),

    #[error("policy denied for hardware action: {0}")]
    PolicyDenied(String),

    #[error("unknown hardware tool '{0}'")]
    UnknownTool(String),

    #[error("no OwO Terminal USB CDC port available (VID 0x303A Port 2): {0}")]
    Disconnected(String),

    #[error("no OwO Pad Vial HID device available (usage 0xFF60/0x61): {0}")]
    VialDisconnected(String),

    #[error("Vial HID payload size {actual} exceeds maximum {max} bytes")]
    VialPacketTooLarge { actual: usize, max: usize },

    #[error("hardware transport error: {0}")]
    Transport(String),

    #[error("hardware command timed out after {0} ms")]
    Timeout(u64),

    #[error("internal broker lock poisoned")]
    LockPoisoned,

    #[error("IPC error: {0}")]
    Ipc(#[from] owo_ipc::IpcError),

    #[error("config error: {0}")]
    Config(#[from] owo_config::ConfigError),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
