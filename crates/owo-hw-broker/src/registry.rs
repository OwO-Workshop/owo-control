use std::path::{Path, PathBuf};

use owo_config::{ensure_secure_dir, write_atomic_secure};
use serde_json::json;

use crate::broker::HARDWARE_SERVICE_NAME;
use crate::error::BrokerError;

/// Atomically writes `<config_dir>/services/hardware.json` (`0700` dir, `0600` file, `O_NOFOLLOW`, `flock`)
/// so `owo status` and `owo mcp` discover the broker's bound socket without hardcoded paths.
pub fn register_hardware_service(
    config_dir: &Path,
    socket_path: &Path,
) -> Result<PathBuf, BrokerError> {
    let services_dir = config_dir.join("services");
    ensure_secure_dir(config_dir)?;
    ensure_secure_dir(&services_dir)?;

    let descriptor_path = services_dir.join(format!("{HARDWARE_SERVICE_NAME}.json"));
    let payload = json!({
        "service": HARDWARE_SERVICE_NAME,
        "socket_path": socket_path.to_string_lossy(),
        "description": "OwO Hardware Broker (USB CDC VID 0x303A Port 2)"
    });
    let mut bytes = serde_json::to_vec_pretty(&payload).map_err(|_| BrokerError::Framing)?;
    bytes.push(b'\n');

    write_atomic_secure(&descriptor_path, &bytes)?;
    Ok(descriptor_path)
}

/// Resolves the default `0600` broker socket path (`~/Library/Application Support/owo/hardware/control.sock`).
pub fn default_broker_socket_path() -> Result<PathBuf, BrokerError> {
    let app_support = owo_config::default_app_support_dir()?;
    Ok(app_support.join("hardware").join("control.sock"))
}
