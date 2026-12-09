use std::path::PathBuf;

use crate::error::BrokerError;

/// Resolves the canonical `0600` broker socket path
/// (`~/Library/Application Support/owo/hardware/broker.sock`).
pub fn default_broker_socket_path() -> Result<PathBuf, BrokerError> {
    let app_support = owo_config::default_app_support_dir()?;
    Ok(app_support.join("hardware").join("broker.sock"))
}
