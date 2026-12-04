use std::path::PathBuf;
use thiserror::Error;

/// Typed error for all `owo-config` operations.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to resolve home or config directory.
    #[error("cannot resolve directory: {0}")]
    PathResolution(String),

    /// Path contained disallowed traversal (`..`), NUL byte, or control character.
    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    /// Symlink refused at a security-sensitive location.
    #[error("refusing symlink at security-sensitive path: {}", .0.display())]
    SymlinkRefused(PathBuf),

    /// Directory or file permissions violated `0700`/`0600` or ownership invariants.
    #[error("insecure permissions on {} (mode {mode:#05o}, uid {uid}, expected uid {expected_uid}): {reason}", path.display())]
    InsecurePermissions {
        path: PathBuf,
        mode: u32,
        uid: u32,
        expected_uid: u32,
        reason: String,
    },

    /// Config file exceeded maximum allowed byte cap.
    #[error("config file {} exceeds maximum size of {max_bytes} bytes", path.display())]
    FileTooLarge { path: PathBuf, max_bytes: usize },

    /// Underlying filesystem or OS error with context.
    #[error("I/O error on {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// TOML syntax error.
    #[error("TOML syntax error in {file}: {message}")]
    TomlParse { file: String, message: String },

    /// Deserialization into typed config struct failed.
    #[error("config decode error in {file}: {message}")]
    Decode { file: String, message: String },

    /// JSON Schema validation failed against `schemas/v1/*.schema.json`.
    #[error("schema violation in {file} at '{json_path}': {message}")]
    SchemaViolation {
        file: String,
        json_path: String,
        message: String,
    },

    /// Secret or credential pattern detected in declarative config.
    #[error("secret pattern ({pattern}) rejected in {file} at '{location}'")]
    SecretDetected {
        file: String,
        pattern: String,
        location: String,
    },

    /// Profile not found.
    #[error("profile '{0}' not found in owo.toml")]
    ProfileNotFound(String),

    /// Circular or overly deep profile inheritance (`extends`).
    #[error("profile inheritance cycle or depth limit exceeded involving '{0}'")]
    ProfileCycle(String),

    /// Requested dotted key path was not found or invalid.
    #[error("invalid or missing config key '{0}'")]
    InvalidKey(String),

    /// Internal lock was poisoned.
    #[error("internal configuration lock poisoned")]
    LockPoisoned,

    /// Watcher setup or kqueue failure.
    #[error("kqueue watcher error: {0}")]
    Watcher(String),
}
