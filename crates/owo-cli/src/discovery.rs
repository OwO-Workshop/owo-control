use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use owo_config::{
    DiscoveredManifest, default_component_share_dirs, discover_component_manifests,
    discover_component_manifests_in_dirs, expand_config_path, is_valid_component_id,
    open_secure_read, read_secure_string, register_manifest_schemas, resolve_owo_home_env,
    validate_no_traversal,
};
use owo_ipc::{
    HealthResult, PingResult, RpcClient, connect_verified, read_frame, verify_socket_file,
    write_frame,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Timeout for local `AF_UNIX` liveness/health probes.
pub const SOCKET_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

/// Metadata extracted from a macOS `.app` bundle's `Contents/Info.plist` `OwOComponent` dict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredApp {
    pub name: String,
    pub path: PathBuf,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub product_id: Option<String>,
    pub schema_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    pub socket_path: Option<PathBuf>,
    pub capabilities: Vec<String>,
    pub code_signed: bool,
}

/// Optional service descriptor file stored at `~/.config/owo/services/<name>.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDescriptor {
    pub service: String,
    pub socket_path: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// Live probe result for a local `0600` `AF_UNIX` service socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SocketProbe {
    pub service: String,
    pub socket_path: PathBuf,
    pub source: String,
    pub exists: bool,
    pub permissions_ok: bool,
    pub reachable: bool,
    pub peer_uid: Option<u32>,
    pub peer_pid: Option<i32>,
    pub ping: Option<PingResult>,
    pub health: Option<HealthResult>,
    pub error: Option<String>,
}

/// Full OS-native discovery snapshot (zero `installed.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoverySnapshot {
    pub owo_home: Option<PathBuf>,
    pub owo_home_exists: bool,
    pub apps: Vec<DiscoveredApp>,
    #[serde(default)]
    pub manifests: Vec<DiscoveredManifest>,
    pub sockets: Vec<SocketProbe>,
}

/// Returns default macOS application search directories (`/Applications`, `~/Applications`).
#[must_use]
pub fn default_app_search_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        dirs.push(PathBuf::from(home).join("Applications"));
    }
    dirs
}

/// Discovers installed `OwO *.app` bundles in `search_dirs` by inspecting `Contents/Info.plist`
/// (`OwOComponent` dict) and verifying signatures read-only via `codesign --verify`.
#[must_use]
pub fn discover_app_bundles(search_dirs: &[PathBuf]) -> Vec<DiscoveredApp> {
    let mut found = Vec::new();
    for dir in search_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name_os) = path.file_name() else {
                continue;
            };
            let name = name_os.to_string_lossy();
            if !(name.starts_with("OwO ") && name.ends_with(".app")) {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&path)
                && (meta.file_type().is_symlink() || !meta.is_dir())
            {
                continue;
            }
            if let Some(app) = inspect_app_bundle(&path) {
                found.push(app);
            }
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    found
}

/// Reads an `.app` bundle's `Contents/Info.plist` safely via `plutil -convert json -o -`.
#[must_use]
pub fn inspect_app_bundle(app_path: &Path) -> Option<DiscoveredApp> {
    let plist_path = app_path.join("Contents").join("Info.plist");
    if !plist_path.is_file() {
        return None;
    }

    let name = app_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let plist_json = read_plist_as_json(&plist_path);
    let bundle_id = plist_json
        .as_ref()
        .and_then(|v| v.get("CFBundleIdentifier"))
        .and_then(Value::as_str)
        .map(String::from);
    let version = plist_json
        .as_ref()
        .and_then(|v| v.get("CFBundleShortVersionString"))
        .and_then(Value::as_str)
        .map(String::from);

    let component = plist_json.as_ref().and_then(|v| v.get("OwOComponent"));
    let product_id = component
        .and_then(|c| c.get("product_id").or_else(|| c.get("ProductId")))
        .and_then(Value::as_str)
        .map(String::from);
    let schema_version = component
        .and_then(|c| c.get("schema_version").or_else(|| c.get("SchemaVersion")))
        .and_then(Value::as_u64);
    let protocol_version = component
        .and_then(|c| {
            c.get("protocol_version")
                .or_else(|| c.get("ProtocolVersion"))
        })
        .and_then(Value::as_str)
        .map(String::from);
    let socket_path = component
        .and_then(|c| c.get("socket_path").or_else(|| c.get("SocketPath")))
        .and_then(Value::as_str)
        .and_then(|raw| expand_config_path(raw).ok());
    let capabilities = component
        .and_then(|c| c.get("capabilities").or_else(|| c.get("Capabilities")))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let code_signed = verify_app_signature(app_path);

    Some(DiscoveredApp {
        name,
        path: app_path.to_path_buf(),
        bundle_id,
        version,
        product_id,
        schema_version,
        protocol_version,
        socket_path,
        capabilities,
        code_signed,
    })
}

fn read_plist_as_json(plist_path: &Path) -> Option<Value> {
    let output = Command::new("/usr/bin/plutil")
        .arg("-convert")
        .arg("json")
        .arg("-o")
        .arg("-")
        .arg("--")
        .arg(plist_path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

fn verify_app_signature(app_path: &Path) -> bool {
    Command::new("/usr/bin/codesign")
        .arg("--verify")
        .arg("--deep")
        .arg("--strict")
        .arg("--")
        .arg(app_path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Loads validated `0600` non-symlink service descriptor JSON files from `<config_dir>/services/*.json`.
#[must_use]
pub fn load_service_descriptors(config_dir: &Path) -> Vec<(String, PathBuf)> {
    let services_dir = config_dir.join("services");
    let Ok(meta) = fs::symlink_metadata(&services_dir) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Vec::new();
    }
    if owo_config::verify_dir_permissions(&services_dir).is_err() {
        return Vec::new();
    }

    let Ok(entries) = fs::read_dir(&services_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if open_secure_read(&path).is_err() {
            continue;
        }
        let Ok((raw, _fp)) = read_secure_string(&path) else {
            continue;
        };
        let Ok(desc) = serde_json::from_str::<ServiceDescriptor>(&raw) else {
            continue;
        };
        if !is_valid_service_name(&desc.service) {
            continue;
        }
        if let Ok(expanded) = expand_config_path(&desc.socket_path)
            && validate_no_traversal(&expanded).is_ok()
        {
            out.push((desc.service, expanded));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Validates a canonical OwO service identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`).
#[must_use]
pub fn is_valid_service_name(name: &str) -> bool {
    is_valid_component_id(name)
}

/// Discovers validated drop-in component manifests across default share dirs and `app_search_dirs`,
/// and registers any declared component config schemas with `owo-config`.
#[must_use]
pub fn discover_validated_manifests(
    app_search_dirs: &[PathBuf],
    require_signed: bool,
) -> Vec<DiscoveredManifest> {
    let share_dirs = default_component_share_dirs();
    let manifests =
        discover_component_manifests_in_dirs(&share_dirs, app_search_dirs, require_signed);
    let declared = manifests
        .iter()
        .filter(|m| m.resolved_schema_path.is_some())
        .count();
    let registered = register_manifest_schemas(&manifests);
    if registered < declared {
        eprintln!("owo: registered {registered}/{declared} component manifest config schemas");
    }
    manifests
}

/// Discovers drop-in component manifests respecting `owo.toml`'s `[security].require_signed_components`
/// (fail-closed `true` by default) and registers their config schemas with `owo-config`.
pub fn ensure_manifest_schemas_registered(config_dir: &Path) {
    let require_signed = crate::ui_api::require_signed_components_in(config_dir);
    let manifests = discover_component_manifests(require_signed);
    let declared = manifests
        .iter()
        .filter(|m| m.resolved_schema_path.is_some())
        .count();
    let registered = register_manifest_schemas(&manifests);
    if registered < declared {
        eprintln!("owo: registered {registered}/{declared} component manifest config schemas");
    }
}

/// Overlays validated drop-in manifest `direct_socket` declarations onto a socket map
/// without shadowing built-in core, canonical, app-bundle, or explicit `services/*.json` entries.
pub fn overlay_manifest_sockets(
    socket_map: &mut BTreeMap<String, (PathBuf, String)>,
    runtime_dir: &Path,
    manifests: &[DiscoveredManifest],
) {
    for discovered in manifests {
        let id = discovered.manifest.service_id.as_str();
        if matches!(id, "control" | "config" | "harness") {
            continue;
        }
        if let Some(ref raw_sock) = discovered.manifest.direct_socket
            && is_valid_service_name(id)
            && let Ok(expanded) = expand_config_path(raw_sock)
            && validate_no_traversal(&expanded).is_ok()
        {
            let resolved = if expanded.is_absolute() {
                expanded
            } else {
                runtime_dir.join(expanded)
            };
            socket_map
                .entry(discovered.manifest.service_id.clone())
                .or_insert((
                    resolved,
                    format!("manifest:{}", discovered.manifest.service_id),
                ));
        }
    }
}

/// Collects candidate service sockets from canonical Zone 2 paths, `services/*.json` descriptors,
/// discovered signed `OwOComponent` app bundles, and an explicit slice of validated manifests.
#[must_use]
pub fn collect_service_sockets_with_manifests(
    config_dir: &Path,
    runtime_dir: &Path,
    apps: &[DiscoveredApp],
    manifests: &[DiscoveredManifest],
) -> BTreeMap<String, (PathBuf, String)> {
    let mut map: BTreeMap<String, (PathBuf, String)> = BTreeMap::new();

    // Canonical Zone 2 socket locations.
    map.insert(
        "mux".into(),
        (
            runtime_dir.join("mux").join("control.sock"),
            "canonical".into(),
        ),
    );
    map.insert(
        "speak".into(),
        (
            runtime_dir.join("speak").join("control.sock"),
            "canonical".into(),
        ),
    );
    map.insert(
        "hardware".into(),
        (
            runtime_dir.join("hardware").join("broker.sock"),
            "canonical".into(),
        ),
    );
    map.insert(
        "macros".into(),
        (
            runtime_dir.join("macros").join("control.sock"),
            "canonical".into(),
        ),
    );
    map.insert(
        "print".into(),
        (
            runtime_dir.join("print").join("control.sock"),
            "canonical".into(),
        ),
    );
    map.insert(
        "maker".into(),
        (
            runtime_dir.join("maker").join("control.sock"),
            "canonical".into(),
        ),
    );

    // Signed app bundle `OwOComponent` socket declarations.
    for app in apps {
        if let (Some(pid), Some(sock)) = (&app.product_id, &app.socket_path)
            && is_valid_service_name(pid)
        {
            map.insert(pid.clone(), (sock.clone(), format!("app:{}", app.name)));
        }
    }

    // Explicit `0600` service descriptors under `<config_dir>/services/*.json` override defaults.
    for (svc, sock) in load_service_descriptors(config_dir) {
        map.insert(svc, (sock, "service-descriptor".into()));
    }

    // Validated drop-in component manifests (`<service_id>.json` / `.app` bundles) fill in
    // additional services without shadowing canonical, app-bundle, or descriptor sockets.
    overlay_manifest_sockets(&mut map, runtime_dir, manifests);

    map
}

/// Collects candidate service sockets from canonical Zone 2 paths, `services/*.json` descriptors,
/// discovered signed `OwOComponent` app bundles, and validated drop-in component manifests.
#[must_use]
pub fn collect_service_sockets(
    config_dir: &Path,
    runtime_dir: &Path,
    apps: &[DiscoveredApp],
) -> BTreeMap<String, (PathBuf, String)> {
    let require_signed = crate::ui_api::require_signed_components_in(config_dir);
    let manifests = discover_validated_manifests(&default_app_search_dirs(), require_signed);
    collect_service_sockets_with_manifests(config_dir, runtime_dir, apps, &manifests)
}

/// Performs a live `lstat` + `getpeereid()` + `ping`/`health` probe on one `0600` socket.
#[must_use]
pub fn probe_socket(service: &str, socket_path: &Path, source: &str) -> SocketProbe {
    let exists = fs::symlink_metadata(socket_path).is_ok();
    if !exists {
        return SocketProbe {
            service: service.to_string(),
            socket_path: socket_path.to_path_buf(),
            source: source.to_string(),
            exists: false,
            permissions_ok: false,
            reachable: false,
            peer_uid: None,
            peer_pid: None,
            ping: None,
            health: None,
            error: None,
        };
    }

    if let Err(err) = verify_socket_file(socket_path) {
        return SocketProbe {
            service: service.to_string(),
            socket_path: socket_path.to_path_buf(),
            source: source.to_string(),
            exists: true,
            permissions_ok: false,
            reachable: false,
            peer_uid: None,
            peer_pid: None,
            ping: None,
            health: None,
            error: Some(err.to_string()),
        };
    }

    match RpcClient::connect(socket_path, SOCKET_PROBE_TIMEOUT) {
        Ok(mut client) => {
            let peer_uid = Some(client.peer().uid);
            let peer_pid = client.peer().pid;
            let pid_u32 = peer_pid.and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
            let ping = match client.call("ping", serde_json::Value::Object(serde_json::Map::new()))
            {
                Ok(val) => serde_json::from_value::<PingResult>(val.clone())
                    .ok()
                    .or_else(|| {
                        // Standard JSON-RPC 2.0 / MCP `ping` (e.g. OwO Mux) replies with `{}`.
                        val.is_object().then(|| PingResult {
                            ok: true,
                            service: service.to_string(),
                            version: val
                                .get("version")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default()
                                .to_string(),
                            pid: pid_u32,
                        })
                    }),
                Err(_) => None,
            };
            let health = client.health().ok();
            let mut reachable = ping.as_ref().is_some_and(|p| p.ok) || health.is_some();
            let mut final_ping = ping;
            if !reachable
                && let Some(status_ping) = probe_legacy_op_status(service, socket_path, pid_u32)
            {
                reachable = true;
                final_ping = Some(status_ping);
            }
            SocketProbe {
                service: service.to_string(),
                socket_path: socket_path.to_path_buf(),
                source: source.to_string(),
                exists: true,
                permissions_ok: true,
                reachable,
                peer_uid,
                peer_pid,
                ping: final_ping,
                health,
                error: None,
            }
        }
        Err(err) => SocketProbe {
            service: service.to_string(),
            socket_path: socket_path.to_path_buf(),
            source: source.to_string(),
            exists: true,
            permissions_ok: true,
            reachable: false,
            peer_uid: None,
            peer_pid: None,
            ping: None,
            health: None,
            error: Some(err.to_string()),
        },
    }
}

/// Probes services speaking the NDJSON `{"op":"status"}` protocol (e.g. `OwO Speak` `control.sock`)
/// over a fresh peer-verified `0600` `AF_UNIX` connection.
fn probe_legacy_op_status(
    service: &str,
    socket_path: &Path,
    fallback_pid: u32,
) -> Option<PingResult> {
    let (stream, peer) = connect_verified(socket_path, SOCKET_PROBE_TIMEOUT).ok()?;
    let mut writer = stream.try_clone().ok()?;
    let mut reader = std::io::BufReader::new(stream);
    write_frame(&mut writer, &serde_json::json!({ "op": "status" })).ok()?;
    let resp: serde_json::Value = read_frame(&mut reader).ok()??;
    if resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        return None;
    }
    let version = resp
        .get("data")
        .and_then(|d| d.get("version"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let pid = peer
        .pid
        .and_then(|p| u32::try_from(p).ok())
        .unwrap_or(fallback_pid);
    Some(PingResult {
        ok: true,
        service: service.to_string(),
        version,
        pid,
    })
}

/// Runs full OS-native discovery across apps, `$OWO_HOME`, and live `0600` sockets.
#[must_use]
pub fn discover_system(
    config_dir: &Path,
    runtime_dir: &Path,
    app_search_dirs: &[PathBuf],
) -> DiscoverySnapshot {
    let owo_home = resolve_owo_home_env();
    let owo_home_exists = owo_home.as_ref().is_some_and(|p| p.is_dir());
    let apps = discover_app_bundles(app_search_dirs);
    let manifests = discover_validated_manifests(app_search_dirs, true);
    let socket_map =
        collect_service_sockets_with_manifests(config_dir, runtime_dir, &apps, &manifests);
    let sockets = socket_map
        .into_iter()
        .map(|(svc, (path, source))| probe_socket(&svc, &path, &source))
        .collect();

    DiscoverySnapshot {
        owo_home,
        owo_home_exists,
        apps,
        manifests,
        sockets,
    }
}

/// Normalizes a service action into strict underscore wire naming `owo_<service>_<action>`.
/// Rejects dots, uppercase, spaces, or any character outside `[a-z0-9_]`.
#[must_use]
pub fn normalize_wire_tool_name(service: &str, raw_name: &str) -> Option<(String, String)> {
    let prefix = format!("owo_{service}_");
    let action = raw_name.strip_prefix(&prefix).unwrap_or(raw_name);
    if action.is_empty()
        || !action
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let wire = format!("{prefix}{action}");
    if wire.len() > 64 {
        return None;
    }
    Some((wire, action.to_string()))
}

/// Returns `true` for Pillar 5 privileged hardware actions (`system_factory_wipe`, `espflash`,
/// `firmware_flash`, `bootloader`, Vial EEPROM/keymap/macro writes, or any destructive hardware
/// tool) that must ALWAYS resolve to `prompt-user` high-risk Concept C Micro-Approval Cards
/// even when `[services.hardware].mode = "allow"`.
#[must_use]
pub fn is_privileged_hardware_action(action: &str, destructive: bool) -> bool {
    let lower = action.to_ascii_lowercase();
    destructive
        || lower.contains("factory_wipe")
        || lower.contains("espflash")
        || lower.contains("firmware_flash")
        || lower.contains("bootloader")
        || lower.contains("vial_eeprom")
        || lower.starts_with("vial_set_")
        || lower == "vial_reset_eeprom"
}

/// Returns `true` for canonical emergency safety kill-switch actions (`AllowSafety`) that may
/// execute immediately without Pillar 5 approval cards under `read-only` or `prompt-user` policy
/// tiers (`products/owo-room.md` §5).
#[must_use]
pub fn is_safety_kill_switch_action(service: &str, action: &str) -> bool {
    matches!(
        (service, action),
        (
            "room",
            "stop"
                | "stop_room"
                | "kick_peer"
                | "reject_knock"
                | "revoke_terminal_share"
                | "mute_local"
        )
    )
}

/// Resolves whether a tool/command qualifies for the `AllowSafety` kill-switch bypass.
///
/// Never grants bypass to `config`, `harness`, or `speak` (strictly bounded by Pillar 2 /
/// Pillar 5 hard denials) or to destructive / privileged actions.
#[must_use]
pub fn is_allowed_safety_kill_switch(
    service: &str,
    action: &str,
    explicit_flag: bool,
    destructive: bool,
) -> bool {
    if destructive || matches!(service, "config" | "harness" | "speak") {
        return false;
    }
    explicit_flag || is_safety_kill_switch_action(service, action)
}

/// Non-overridable per-service hard denials matching `mcp-policy.schema.json`.
#[must_use]
pub fn is_hard_denied(
    service: &str,
    action: &str,
    read_only: bool,
    destructive: bool,
    tier: owo_config::PolicyTier,
    mux_allow_orchestrate: bool,
) -> bool {
    is_hard_denied_with_safety(
        service,
        action,
        read_only,
        destructive,
        false,
        tier,
        mux_allow_orchestrate,
    )
}

/// Non-overridable per-service hard denials matching Pillar 2 & ADR-0014 invariants, honoring
/// opt-in `AllowSafety` kill-switches under `PolicyTier::ReadOnly` (still denied under
/// `PolicyTier::Off`).
///
/// Even under default-open `PolicyTier::Allow`, `speak` never exposes raw audio, vault keys, or
/// destructive actions (Pillar 2 privacy invariant), and `maker` never exposes cloud upload,
/// remote fabrication, or destructive actions (ADR-0014 local-only invariant). `mux` orchestration
/// actions honor `mux_allow_orchestrate` (default `true` under `PolicyTier::Allow`).
#[must_use]
pub fn is_hard_denied_with_safety(
    service: &str,
    action: &str,
    read_only: bool,
    destructive: bool,
    safety_kill_switch: bool,
    tier: owo_config::PolicyTier,
    mux_allow_orchestrate: bool,
) -> bool {
    if !tier.is_enabled() {
        return true;
    }
    let allow_safety =
        is_allowed_safety_kill_switch(service, action, safety_kill_switch, destructive);
    if matches!(tier, owo_config::PolicyTier::ReadOnly) && !read_only && !allow_safety {
        return true;
    }

    match service {
        "hardware" => false,
        "speak" => {
            destructive
                || action.contains("raw_audio")
                || action.contains("vault_key")
                || action.contains("export_vault")
                || action.contains("decrypt_key")
        }
        "mux" => {
            let is_orch = matches!(
                action,
                "create_session"
                    | "send_keys"
                    | "read_terminal"
                    | "dispatch_ticket"
                    | "quit"
                    | "orchestrate"
            );
            is_orch && !mux_allow_orchestrate
        }
        "maker" => {
            destructive
                || action.contains("upload")
                || action.starts_with("cloud_")
                || action.contains("cloud_cad")
                || action.contains("cloud_ecad")
                || action.contains("cloud_export")
                || action.contains("cloud_render")
                || action.contains("cloud_dfm")
                || action.contains("cloud_quote")
                || action.contains("remote_fab")
        }
        "config" | "harness" => false,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owo_ipc::UnixIpcListener;
    use std::io::BufReader;
    use std::thread;

    fn short_sock_dir(tag: &str) -> Result<PathBuf, String> {
        let base = owo_ctl::darwin_user_temp_dir().unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("od-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        owo_ctl::ensure_socket_dir(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn probe_socket_accepts_mux_empty_jsonrpc_ping_reply() -> Result<(), String> {
        let dir = short_sock_dir("mux")?;
        let sock = dir.join("control.sock");
        let listener = UnixIpcListener::bind(&sock).map_err(|e| e.to_string())?;

        let server = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept_verified()
                && let Ok(mut writer) = stream.try_clone()
            {
                let mut reader = BufReader::new(stream);
                if let Ok(Some(req)) = read_frame::<_, serde_json::Value>(&mut reader) {
                    let id = req.get("id").cloned().unwrap_or(serde_json::json!(1));
                    let _ = write_frame(
                        &mut writer,
                        &serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                    );
                }
            }
        });

        let probe = probe_socket("mux", &sock, "test");
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);

        assert!(probe.exists);
        assert!(probe.permissions_ok);
        assert!(
            probe.reachable,
            "Mux empty JSON-RPC ping result must be live"
        );
        assert!(probe.ping.as_ref().is_some_and(|p| p.ok));
        Ok(())
    }

    #[test]
    fn probe_socket_accepts_speak_op_status_reply() -> Result<(), String> {
        let dir = short_sock_dir("spk")?;
        let sock = dir.join("control.sock");
        let listener = UnixIpcListener::bind(&sock).map_err(|e| e.to_string())?;

        let server = thread::spawn(move || {
            // Serve 2 connections: first rejects JSON-RPC ping, second accepts {"op":"status"}.
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept_verified()
                    && let Ok(mut writer) = stream.try_clone()
                {
                    let mut reader = BufReader::new(stream);
                    if let Ok(Some(req)) = read_frame::<_, serde_json::Value>(&mut reader) {
                        if req.get("op").and_then(serde_json::Value::as_str) == Some("status") {
                            let _ = write_frame(
                                &mut writer,
                                &serde_json::json!({
                                    "ok": true,
                                    "data": { "version": "0.2.0", "encrypted": true }
                                }),
                            );
                        } else {
                            let _ = write_frame(
                                &mut writer,
                                &serde_json::json!({
                                    "ok": false,
                                    "error": { "code": "invalid_request", "message": "expected op" }
                                }),
                            );
                        }
                    }
                }
            }
        });

        let probe = probe_socket("speak", &sock, "test");
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);

        assert!(probe.exists);
        assert!(probe.permissions_ok);
        assert!(
            probe.reachable,
            "Speak op:status ok:true reply must be live"
        );
        assert_eq!(
            probe.ping.as_ref().map(|p| p.version.as_str()),
            Some("0.2.0")
        );
        Ok(())
    }

    #[test]
    fn probe_socket_marks_error_only_server_unreachable() -> Result<(), String> {
        let dir = short_sock_dir("err")?;
        let sock = dir.join("control.sock");
        let listener = UnixIpcListener::bind(&sock).map_err(|e| e.to_string())?;

        let server = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept_verified()
                    && let Ok(mut writer) = stream.try_clone()
                {
                    let mut reader = BufReader::new(stream);
                    if let Ok(Some(_)) = read_frame::<_, serde_json::Value>(&mut reader) {
                        let _ = write_frame(
                            &mut writer,
                            &serde_json::json!({
                                "ok": false,
                                "error": { "code": "internal", "message": "not ready" }
                            }),
                        );
                    }
                }
            }
        });

        let probe = probe_socket("broken", &sock, "test");
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);

        assert!(probe.exists);
        assert!(probe.permissions_ok);
        assert!(!probe.reachable);
        Ok(())
    }
}
