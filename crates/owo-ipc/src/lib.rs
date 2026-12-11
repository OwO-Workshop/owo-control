//! Shared zero-network local `AF_UNIX` transport, macOS peer authentication, bounded 1 MiB
//! NDJSON framing, and Service RPC v1 protocol for **The OwO Line**.

pub mod error;
pub mod framing;
pub mod peer;
pub mod rpc;
pub mod transport;

pub use error::IpcError;
pub use framing::{MAX_FRAME_BYTES, read_frame, read_frame_bytes, write_frame};
pub use peer::{
    PeerCredentials, is_launchd_socket_activation_peer, is_pid_descendant_of, parent_pid,
    verify_client_peer_with_policy, verify_peer,
};
pub use rpc::{
    HealthResult, HealthStatus, PingResult, RpcClient, RpcErrorObj, RpcRequest, RpcResponse,
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams,
    ToolCallResult, ToolContent, serve_rpc_connection,
};
pub use transport::{
    MAX_SUN_PATH_BYTES, UnixIpcListener, activate_launchd_socket, connect_verified,
    connect_verified_ctl_with_policy, validate_socket_path, verify_socket_dir, verify_socket_file,
};
