use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use owo_ipc::{
    HealthResult, HealthStatus, IpcError, MAX_FRAME_BYTES, PeerCredentials, PingResult, RpcClient,
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams,
    ToolCallResult, ToolContent, UnixIpcListener, is_pid_descendant_of, parent_pid,
    read_frame_bytes, serve_rpc_connection, validate_socket_path, verify_socket_file, write_frame,
};
use serde_json::json;

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::var_os("OWO_TEST_TMPDIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(PathBuf::from)
            .ok_or("neither OWO_TEST_TMPDIR nor TMPDIR is set")?;
        fs::create_dir_all(&base)?;
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        // Keep path short for macOS 103-byte sun_path limit.
        let dir = base.join(format!("i{tag}{}{id}", std::process::id() % 10000));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { path: dir })
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MockService;

impl ServiceHandler for MockService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: "hardware".into(),
            version: "0.1.0".into(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: HealthStatus::Ok,
            service: "hardware".into(),
            version: "0.1.0".into(),
            uptime_secs: 42,
            details: json!({ "port": "vid-0x303a" }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: "hardware".into(),
            version: "0.1.0".into(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: vec![ServiceToolDef {
                name: "set_avatar".into(),
                description: "Update OwO Terminal avatar mood".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "mood": { "type": "string" } },
                    "required": ["mood"]
                }),
                read_only: false,
                destructive: false,
                safety_kill_switch: false,
            }],
        })
    }

    fn call_tool(
        &self,
        peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        let mood = params
            .arguments
            .get("mood")
            .and_then(|v| v.as_str())
            .unwrap_or("idle");
        Ok(ToolCallResult {
            content: vec![ToolContent::text(format!(
                "tool={} mood={mood} peer_uid={}",
                params.name, peer.uid
            ))],
            is_error: false,
        })
    }
}

#[test]
fn unix_socket_0600_peer_auth_and_service_rpc_roundtrip() -> Result<(), Box<dyn Error>> {
    let tmp = ShortTempDir::new("rpc")?;
    let sock_path = tmp.path.join("s.sock");
    let listener = UnixIpcListener::bind(&sock_path)?;

    // Verify 0600 permissions on bound socket.
    let mode = fs::symlink_metadata(&sock_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let server_thread = thread::spawn(move || -> Result<PeerCredentials, String> {
        let (stream, peer) = listener.accept_verified().map_err(|e| e.to_string())?;
        serve_rpc_connection(stream, &peer, &MockService).map_err(|e| e.to_string())?;
        Ok(peer)
    });

    let mut client = RpcClient::connect(&sock_path, Duration::from_secs(2))?;
    assert_eq!(client.peer().pid, Some(std::process::id() as i32));
    assert!(client.peer().audit_token.is_some());

    let ping = client.ping()?;
    assert!(ping.ok);
    assert_eq!(ping.service, "hardware");

    let health = client.health()?;
    assert_eq!(health.status, HealthStatus::Ok);
    assert_eq!(health.uptime_secs, 42);

    let desc = client.describe()?;
    assert_eq!(desc.protocol_version, SERVICE_RPC_VERSION);
    assert_eq!(desc.tools.len(), 1);
    assert_eq!(desc.tools[0].name, "set_avatar");

    let call = client.call_tool("set_avatar", json!({ "mood": "happy" }))?;
    assert!(!call.is_error);
    assert!(call.content[0].text.contains("mood=happy"));

    drop(client);
    let server_peer = server_thread
        .join()
        .map_err(|_| "server thread panicked")?
        .map_err(|e| format!("server error: {e}"))?;
    assert_eq!(server_peer.pid, Some(std::process::id() as i32));
    assert!(server_peer.audit_token.is_some());

    Ok(())
}

#[test]
fn rejects_insecure_socket_permissions_symlinks_and_long_paths() -> Result<(), Box<dyn Error>> {
    let tmp = ShortTempDir::new("sec")?;
    let sock_path = tmp.path.join("a.sock");
    let _listener = UnixIpcListener::bind(&sock_path)?;

    // 0644 socket must be rejected.
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o644))?;
    let err = verify_socket_file(&sock_path);
    assert!(matches!(err, Err(IpcError::InsecurePermissions { .. })));
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    // Symlink to socket must be rejected.
    let link_path = tmp.path.join("l.sock");
    symlink(&sock_path, &link_path)?;
    assert!(matches!(
        verify_socket_file(&link_path),
        Err(IpcError::SymlinkRefused(_))
    ));

    // > 103-byte sun_path must be rejected.
    let overlong = PathBuf::from(format!("/{}.sock", "a".repeat(110)));
    assert!(matches!(
        validate_socket_path(&overlong),
        Err(IpcError::InvalidPath { .. })
    ));

    Ok(())
}

#[test]
fn framing_enforces_one_mib_cap() -> Result<(), Box<dyn Error>> {
    let oversized = vec![b'x'; MAX_FRAME_BYTES + 16];
    let mut cursor = Cursor::new(oversized);
    let err = read_frame_bytes(&mut cursor);
    assert!(matches!(err, Err(IpcError::FrameTooLarge { .. })));

    let big_string = "a".repeat(MAX_FRAME_BYTES);
    let mut sink = Vec::new();
    let write_err = write_frame(&mut sink, &json!({ "payload": big_string }));
    assert!(matches!(write_err, Err(IpcError::FrameTooLarge { .. })));
    Ok(())
}

#[test]
fn pid_ancestry_detects_parent_process() -> Result<(), Box<dyn Error>> {
    let my_pid = std::process::id() as i32;
    let ppid = parent_pid(my_pid)?;
    assert!(ppid.is_some());
    if let Some(parent) = ppid {
        assert!(is_pid_descendant_of(my_pid, parent)?);
    }
    assert!(is_pid_descendant_of(my_pid, my_pid)?);
    Ok(())
}

#[test]
fn gap_t1_t2_t3_hardening_delegated_to_owo_ctl() -> Result<(), Box<dyn Error>> {
    // GAP-T1: 0755 user-owned parent dir is auto-tightened to 0700 on bind via owo_ctl::ensure_socket_dir.
    let tmp = ShortTempDir::new("gap")?;
    let relaxed_dir = tmp.path.join("d");
    fs::create_dir(&relaxed_dir)?;
    fs::set_permissions(&relaxed_dir, fs::Permissions::from_mode(0o755))?;
    let sock_a = relaxed_dir.join("a.sock");
    let listener_a = UnixIpcListener::bind(&sock_a)?;
    let tightened_mode = fs::symlink_metadata(&relaxed_dir)?.permissions().mode() & 0o777;
    assert_eq!(tightened_mode, 0o700);

    // GAP-T2: second bind on the same socket path fails closed on exclusive flock lockfile,
    // while a distinct socket in the same directory binds cleanly without lock collision.
    let dup = UnixIpcListener::bind(&sock_a);
    assert!(matches!(dup, Err(IpcError::InvalidPath { .. })));

    let sock_b = relaxed_dir.join("b.sock");
    let _listener_b = UnixIpcListener::bind(&sock_b)?;
    drop(listener_a);

    // GAP-T3: validate_audit_token_fields rejects all-zero and INVALID_AUDIT_TOKEN ([u32::MAX; 8]).
    // SAFETY: `geteuid()` is thread-safe and infallible.
    let euid = unsafe { libc::geteuid() };
    assert!(owo_ipc::peer::validate_audit_token_fields(&[0u32; 8], euid, None, None).is_err());
    assert!(
        owo_ipc::peer::validate_audit_token_fields(
            &owo_ipc::peer::INVALID_AUDIT_TOKEN,
            euid,
            None,
            None
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn service_tool_def_safety_kill_switch_defaults_false_and_roundtrips() -> Result<(), Box<dyn Error>>
{
    let legacy_json = json!({
        "name": "status",
        "description": "Status",
        "inputSchema": { "type": "object" },
        "read_only": true,
        "destructive": false
    });
    let legacy: ServiceToolDef = serde_json::from_value(legacy_json)?;
    assert!(!legacy.safety_kill_switch);

    let ks_json = json!({
        "name": "stop_room",
        "description": "Emergency stop",
        "inputSchema": { "type": "object" },
        "read_only": false,
        "destructive": false,
        "safety_kill_switch": true
    });
    let ks: ServiceToolDef = serde_json::from_value(ks_json)?;
    assert!(ks.safety_kill_switch);
    let rt: ServiceToolDef = serde_json::from_str(&serde_json::to_string(&ks)?)?;
    assert_eq!(rt, ks);
    Ok(())
}

#[test]
fn launchd_socket_activation_peer_policy_and_connect_fail_closed() -> Result<(), Box<dyn Error>> {
    // Only macOS launchd (UID 0, PID 1) qualifies for client-side socket-activation peer acceptance.
    assert!(owo_ipc::is_launchd_socket_activation_peer(0, 1));
    assert!(!owo_ipc::is_launchd_socket_activation_peer(0, 2));
    assert!(!owo_ipc::is_launchd_socket_activation_peer(0, 0));
    assert!(!owo_ipc::is_launchd_socket_activation_peer(0, -1));
    assert!(!owo_ipc::is_launchd_socket_activation_peer(501, 1));
    assert!(!owo_ipc::is_launchd_socket_activation_peer(501, 501));

    // Live same-UID 0600 socket in 0700 dir succeeds through connect_verified_ctl_with_policy.
    let tmp = ShortTempDir::new("lchd")?;
    let sock_path = tmp.path.join("ctl.sock");
    let listener = UnixIpcListener::bind(&sock_path)?;
    let accept_handle = thread::spawn(move || listener.accept_verified().map(|_| ()));

    let (_stream, peer) = owo_ipc::connect_verified_ctl_with_policy(
        &sock_path,
        Duration::from_secs(2),
        &owo_ctl::PeerAuthPolicy::default(),
    )?;
    // SAFETY: `geteuid()` is thread-safe and infallible.
    let my_uid = unsafe { libc::geteuid() };
    assert_eq!(peer.euid, my_uid);
    assert_eq!(peer.pid, std::process::id() as i32);
    let _ = accept_handle.join();

    // Wrong-mode (0644) and symlinked sockets MUST fail closed before connecting.
    let bad_sock = tmp.path.join("bad.sock");
    let _bad_listener = UnixIpcListener::bind(&bad_sock)?;
    fs::set_permissions(&bad_sock, fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        owo_ipc::connect_verified_ctl_with_policy(
            &bad_sock,
            Duration::from_secs(1),
            &owo_ctl::PeerAuthPolicy::default(),
        ),
        Err(owo_ctl::CtlError::InsecurePermissions { .. })
    ));

    let link_sock = tmp.path.join("link.sock");
    symlink(&bad_sock, &link_sock)?;
    assert!(matches!(
        owo_ipc::connect_verified_ctl_with_policy(
            &link_sock,
            Duration::from_secs(1),
            &owo_ctl::PeerAuthPolicy::default(),
        ),
        Err(owo_ctl::CtlError::SymlinkRefused(_))
    ));
    Ok(())
}
