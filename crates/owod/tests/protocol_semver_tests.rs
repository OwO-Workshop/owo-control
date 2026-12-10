//! 4-tier tests (`RULE-030`) for `owod` `owo-ctl` SemVer 2.0.0 negotiation, fleet drift
//! reporting (`health.get` / `abilities.get`), `audit.jsonl` entries, `AbilityCache` reload
//! persistence, and fail-closed fuzzing over real `AF_UNIX` `owod.sock`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, AbilityManifest, ClientIdentity, CommandSpec,
    CtlClient, CtlError, Envelope, ErrorCode, HealthGetResult, HelloParams, HelloResult,
    MAX_FRAME_BYTES, MIN_PROTOCOL_VERSION, PROTOCOL_NAME, PROTOCOL_VERSION, PeerRole,
    ProtocolCompat, ProtocolTransport, ProtocolVersion, RegisterParams, RiskTier, connect_verified,
    darwin_user_temp_dir, read_frame, write_frame,
};
use owod::launchd::bind_self_sockets;
use owod::reactor::{OwodReactor, ReactorConfig, ShutdownHandle};
use owod::state::AbilityCache;
use serde_json::{Map, Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Result<Self, String> {
        let base = darwin_user_temp_dir().unwrap_or_else(std::env::temp_dir);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("op2-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        Ok(Self { path: dir })
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn wait_for_socket(sock: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("timed out waiting for {}", sock.display()))
}

type SpawnedOwod = (
    PathBuf,
    ShutdownHandle,
    thread::JoinHandle<Result<(), CtlError>>,
);

fn spawn_owod_with_versions(
    cfg_dir: PathBuf,
    rt_dir: PathBuf,
    share_dir: Option<PathBuf>,
    server_ver: ProtocolVersion,
    server_min_ver: ProtocolVersion,
) -> Result<SpawnedOwod, String> {
    let sock_path = rt_dir.join("owod.sock");
    let (ctl_sock, ui_sock) = bind_self_sockets(&sock_path, None).map_err(|e| e.to_string())?;
    let mut rcfg = ReactorConfig::production(cfg_dir, rt_dir, 30);
    rcfg.verify_code_signing = false;
    rcfg.install_signal_handlers = false;
    rcfg.app_search_dirs = Vec::new();
    rcfg.manifest_share_dirs = share_dir.into_iter().collect();
    rcfg.protocol_version = server_ver;
    rcfg.min_protocol_version = server_min_ver;

    let mut reactor = OwodReactor::new(ctl_sock, ui_sock, rcfg).map_err(|e| e.to_string())?;
    let shutdown = reactor.shutdown_handle();
    let handle = thread::spawn(move || reactor.run());

    wait_for_socket(&sock_path)?;
    Ok((sock_path, shutdown, handle))
}

fn hello_params(
    ver: ProtocolVersion,
    min_ver: ProtocolVersion,
    role: PeerRole,
    service_id: Option<&str>,
) -> HelloParams {
    HelloParams {
        protocol: PROTOCOL_NAME.into(),
        protocol_version: ver,
        min_protocol_version: min_ver,
        spec_version: Some("test-spec".into()),
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role,
        client: ClientIdentity {
            service_id: service_id.map(str::to_owned),
            version: "0.2.0".into(),
            pid: std::process::id(),
            instance_id: format!(
                "test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ),
        },
        capabilities: vec!["command.invoke".into()],
    }
}

fn register_service(
    client: &mut CtlClient<std::os::unix::net::UnixStream>,
    service_id: &str,
) -> Result<(), String> {
    let reg = RegisterParams {
        service_id: service_id.into(),
        version: "0.2.0".into(),
        pid: std::process::id(),
        direct_socket_path: None,
        capabilities: vec!["command.invoke".into()],
        abilities: AbilityManifest {
            commands: vec![CommandSpec {
                name: format!("{service_id}.ping"),
                description: "Ping service".into(),
                input_schema: Map::new(),
                output_schema: Map::new(),
                risk_tier: RiskTier::ReadOnly,
                requires_approval: false,
                async_job: false,
                idempotent: false,
                deprecated: false,
                since_version: None,
            }],
            events: Vec::new(),
            surfaces: Vec::new(),
        },
    };
    let Value::Object(map) = serde_json::to_value(&reg).map_err(|e| e.to_string())? else {
        return Err("register params did not serialize to object".into());
    };
    client
        .call("register", map)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn tier2_owod_negotiates_in_date_outdated_and_incompatible_peers_and_persists_cache()
-> Result<(), String> {
    let tmp = ShortTempDir::new("neg")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    let share_dir = tmp.path.join("share");
    for d in [&cfg_dir, &rt_dir, &share_dir] {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }

    // Write an offline drop-in manifest declaring incompatible protocol_version 1.0.0.
    let bin = tmp.path.join("owo-oldoffline");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").map_err(|e| e.to_string())?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let manifest_json = json!({
        "schema_version": 1,
        "protocol_version": "1.0.0",
        "service_id": "oldoffline",
        "display_name": "OwO OldOffline",
        "binary_path": bin.to_string_lossy(),
        "default_policy_tier": "read-only",
        "purge_metadata": { "runtime_dir": "oldoffline" }
    });
    let manifest_path = share_dir.join("oldoffline.json");
    fs::write(&manifest_path, manifest_json.to_string()).map_err(|e| e.to_string())?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;

    // Server at 2.1.0, min 2.0.0 -> 2.1.0 is Current (in-date), 2.0.0 is MinorBehind (outdated),
    // 1.0.0 and 3.0.0 are Incompatible.
    let (sock_path, shutdown, handle) = spawn_owod_with_versions(
        cfg_dir,
        rt_dir.clone(),
        Some(share_dir),
        ProtocolVersion::new(2, 1, 0),
        ProtocolVersion::new(2, 0, 0),
    )?;

    // 1. In-date peer (2.1.0) connects and registers as `print`.
    let mut c_indate =
        CtlClient::connect(&sock_path, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    let h_indate: HelloResult = c_indate
        .handshake(&hello_params(
            ProtocolVersion::new(2, 1, 0),
            ProtocolVersion::new(2, 0, 0),
            PeerRole::Product,
            Some("print"),
        ))
        .map_err(|e| e.to_string())?;
    assert_eq!(
        h_indate.negotiated_protocol_version,
        ProtocolVersion::new(2, 1, 0)
    );
    assert_eq!(h_indate.protocol_compat, Some(ProtocolCompat::Current));
    register_service(&mut c_indate, "print")?;

    // 2. Outdated peer (2.0.0 vs server 2.1.0) connects, logs warning audit, registers as `speak`.
    let mut c_outdated =
        CtlClient::connect(&sock_path, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    let h_outdated: HelloResult = c_outdated
        .handshake(&hello_params(
            ProtocolVersion::new(2, 0, 0),
            ProtocolVersion::new(2, 0, 0),
            PeerRole::Product,
            Some("speak"),
        ))
        .map_err(|e| e.to_string())?;
    assert_eq!(
        h_outdated.negotiated_protocol_version,
        ProtocolVersion::new(2, 0, 0)
    );
    assert_eq!(
        h_outdated.protocol_compat,
        Some(ProtocolCompat::MinorBehind)
    );
    register_service(&mut c_outdated, "speak")?;

    // 3. Incompatible peer (1.0.0) fails closed with UNSUPPORTED_VERSION + structured data + audit.
    let mut c_incompat =
        CtlClient::connect(&sock_path, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    let incompat_res = c_incompat.handshake(&hello_params(
        ProtocolVersion::new(1, 0, 0),
        ProtocolVersion::new(1, 0, 0),
        PeerRole::Product,
        Some("badpeer"),
    ));
    match incompat_res {
        Err(CtlError::Remote(obj)) => {
            assert_eq!(obj.code, ErrorCode::UnsupportedVersion);
            let Some(data) = obj.data else {
                return Err("expected structured error.data on UNSUPPORTED_VERSION".into());
            };
            assert_eq!(
                data.get("client_version").and_then(Value::as_str),
                Some("1.0.0")
            );
            assert_eq!(
                data.get("server_version").and_then(Value::as_str),
                Some("2.1.0")
            );
            assert_eq!(
                data.get("server_min_version").and_then(Value::as_str),
                Some("2.0.0")
            );
            assert!(data.get("upgrade_hint").and_then(Value::as_str).is_some());
        }
        other => return Err(format!("expected UNSUPPORTED_VERSION, got {other:?}")),
    }

    // 4. Verify `health.get` returns daemon versions + live and offline entries with protocol_compat.
    let health_map = c_indate
        .call("health.get", Map::new())
        .map_err(|e| e.to_string())?;
    let health: HealthGetResult =
        serde_json::from_value(Value::Object(health_map)).map_err(|e| e.to_string())?;
    assert_eq!(
        health.daemon_protocol_version,
        Some(ProtocolVersion::new(2, 1, 0))
    );
    assert_eq!(
        health.daemon_min_protocol_version,
        Some(ProtocolVersion::new(2, 0, 0))
    );

    let print_h = health
        .services
        .iter()
        .find(|s| s.service_id == "print")
        .ok_or("missing print in health.get")?;
    assert_eq!(print_h.protocol_version.as_deref(), Some("2.1.0"));
    assert_eq!(
        print_h.negotiated_protocol_version.as_deref(),
        Some("2.1.0")
    );
    assert_eq!(print_h.protocol_compat, Some(ProtocolCompat::Current));
    assert_eq!(print_h.transport, Some(ProtocolTransport::Owod));

    let speak_h = health
        .services
        .iter()
        .find(|s| s.service_id == "speak")
        .ok_or("missing speak in health.get")?;
    assert_eq!(speak_h.protocol_version.as_deref(), Some("2.0.0"));
    assert_eq!(speak_h.protocol_compat, Some(ProtocolCompat::MinorBehind));

    let offline_h = health
        .services
        .iter()
        .find(|s| s.service_id == "oldoffline")
        .ok_or("missing oldoffline in health.get")?;
    assert_eq!(offline_h.protocol_version.as_deref(), Some("1.0.0"));
    assert_eq!(
        offline_h.protocol_compat,
        Some(ProtocolCompat::Incompatible)
    );
    assert_eq!(offline_h.transport, Some(ProtocolTransport::Offline));

    // 5. Verify `abilities.get` returns protocol_version & protocol_compat for live products.
    let Value::Object(ab_params) = serde_json::to_value(AbilitiesGetParams {
        service_id: None,
        include_offline: true,
    })
    .map_err(|e| e.to_string())?
    else {
        return Err("abilities params did not serialize to object".into());
    };
    let ab_map = c_indate
        .call("abilities.get", ab_params)
        .map_err(|e| e.to_string())?;
    let ab: AbilitiesGetResult =
        serde_json::from_value(Value::Object(ab_map)).map_err(|e| e.to_string())?;
    let speak_ab = ab
        .products
        .iter()
        .find(|p| p.service_id == "speak")
        .ok_or("missing speak in abilities.get")?;
    assert_eq!(speak_ab.protocol_version.as_deref(), Some("2.0.0"));
    assert_eq!(speak_ab.protocol_compat, Some(ProtocolCompat::MinorBehind));

    // 6. Verify AbilityCache persisted protocol_version & protocol_compat on disk.
    let cache = AbilityCache::new(&rt_dir);
    let cached = cache.read_all();
    let cached_speak = cached
        .iter()
        .find(|r| r.service_id == "speak")
        .ok_or("missing speak in AbilityCache")?;
    assert!(!cached_speak.online);
    assert_eq!(cached_speak.protocol_version.as_deref(), Some("2.0.0"));
    assert_eq!(
        cached_speak.protocol_compat,
        Some(ProtocolCompat::MinorBehind)
    );

    // 7. Verify `audit.jsonl` recorded both `protocol_incompatible` and `protocol_outdated`.
    let audit_raw =
        fs::read_to_string(rt_dir.join("mcp").join("audit.jsonl")).map_err(|e| e.to_string())?;
    assert!(
        audit_raw.contains("\"protocol_incompatible\""),
        "expected protocol_incompatible in audit.jsonl: {audit_raw}"
    );
    assert!(
        audit_raw.contains("\"protocol_outdated\""),
        "expected protocol_outdated in audit.jsonl: {audit_raw}"
    );

    drop(c_indate);
    drop(c_outdated);
    shutdown.trigger();
    let _ = handle.join();
    Ok(())
}

#[test]
fn tier4_fuzz_malformed_semver_and_tampered_hello_over_owod_sock_fail_closed() -> Result<(), String>
{
    let tmp = ShortTempDir::new("fuzz")?;
    let cfg_dir = tmp.path.join("cfg");
    let rt_dir = tmp.path.join("rt");
    for d in [&cfg_dir, &rt_dir] {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }

    let (sock_path, shutdown, handle) = spawn_owod_with_versions(
        cfg_dir,
        rt_dir.clone(),
        None,
        PROTOCOL_VERSION,
        MIN_PROTOCOL_VERSION,
    )?;

    let fuzz_payloads: Vec<Map<String, Value>> = vec![
        // Untrusted oversized/invalid client.service_id on malformed protocol_version must never leak to audit.jsonl
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": "02.0.0",
            "min_protocol_version": "2.0.0",
            "role": "product",
            "client": {
                "service_id": "UNTRUSTED_LEAK_TOKEN_SHOULD_NEVER_BE_LOGGED_1234567890",
                "version": "0.2.0",
                "pid": 1,
                "instance_id": "fuzz-untrusted-svc"
            }
        }))
        .map_err(|e| e.to_string())?,
        // Legacy integer v1
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": 1,
            "min_version": 1,
            "role": "client",
            "client": { "version": "0.1.0", "pid": 1, "instance_id": "fuzz-legacy" }
        }))
        .map_err(|e| e.to_string())?,
        // Malformed SemVer strings
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": "",
            "min_protocol_version": "2.0.0",
            "role": "client",
            "client": { "version": "0.2.0", "pid": 1, "instance_id": "fuzz-empty" }
        }))
        .map_err(|e| e.to_string())?,
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": "02.0.0",
            "min_protocol_version": "2.0.0",
            "role": "client",
            "client": { "version": "0.2.0", "pid": 1, "instance_id": "fuzz-leadzero" }
        }))
        .map_err(|e| e.to_string())?,
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": "2.0.0-prerelease",
            "min_protocol_version": "2.0.0",
            "role": "client",
            "client": { "version": "0.2.0", "pid": 1, "instance_id": "fuzz-pre" }
        }))
        .map_err(|e| e.to_string())?,
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": "99999.0.0",
            "min_protocol_version": "2.0.0",
            "role": "client",
            "client": { "version": "0.2.0", "pid": 1, "instance_id": "fuzz-overflow" }
        }))
        .map_err(|e| e.to_string())?,
        // Out-of-range major version
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": "3.0.0",
            "min_protocol_version": "3.0.0",
            "role": "client",
            "client": { "version": "0.2.0", "pid": 1, "instance_id": "fuzz-major3" }
        }))
        .map_err(|e| e.to_string())?,
        // Inverted min > current
        serde_json::from_value(json!({
            "protocol": "owo-ctl",
            "protocol_version": "2.0.0",
            "min_protocol_version": "2.5.0",
            "role": "client",
            "client": { "version": "0.2.0", "pid": 1, "instance_id": "fuzz-inverted" }
        }))
        .map_err(|e| e.to_string())?,
        // Missing required fields
        serde_json::from_value(json!({
            "protocol": "owo-ctl"
        }))
        .map_err(|e| e.to_string())?,
    ];

    for (idx, payload) in fuzz_payloads.into_iter().enumerate() {
        let (mut stream, _) =
            connect_verified(&sock_path, Duration::from_secs(2)).map_err(|e| e.to_string())?;
        let env = Envelope::Req {
            id: 1,
            method: "hello".into(),
            params: payload,
        };
        write_frame(&mut stream, &env, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        let reply = read_frame(&mut stream, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        match reply {
            Envelope::ResErr { id: 1, error } => {
                assert!(
                    matches!(
                        error.code,
                        ErrorCode::UnsupportedVersion | ErrorCode::InvalidParams
                    ),
                    "fuzz case {idx} returned unexpected error code {:?}",
                    error.code
                );
            }
            other => {
                return Err(format!(
                    "fuzz case {idx} must fail closed with ResErr, got {other:?}"
                ));
            }
        }
    }

    // Confirm invalid/untrusted client.service_id was NOT leaked into audit.jsonl.
    let audit_raw =
        fs::read_to_string(rt_dir.join("mcp").join("audit.jsonl")).map_err(|e| e.to_string())?;
    assert!(
        !audit_raw.contains("UNTRUSTED_LEAK_TOKEN_SHOULD_NEVER_BE_LOGGED_1234567890"),
        "unvalidated client.service_id leaked into audit.jsonl"
    );

    // Confirm owod survived all fuzz cases with zero panics and still accepts a valid peer.
    let mut valid_client =
        CtlClient::connect(&sock_path, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    let res = valid_client
        .handshake(&hello_params(
            PROTOCOL_VERSION,
            MIN_PROTOCOL_VERSION,
            PeerRole::Client,
            None,
        ))
        .map_err(|e| e.to_string())?;
    assert_eq!(res.negotiated_protocol_version, PROTOCOL_VERSION);

    drop(valid_client);
    shutdown.trigger();
    let _ = handle.join();
    Ok(())
}
