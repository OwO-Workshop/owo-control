//! Optional `launchd` socket-activated, zero-network (Zone B1) `owo-ctl/v1` hub daemon
//! for **The OwO Line** (`OWOD.md`).

pub mod approvals;
pub mod audit;
pub mod auth;
pub mod launchd;
pub mod limits;
pub mod logging;
pub mod reactor;
pub mod router;
pub mod state;
pub mod ui;
pub mod updater;

pub use launchd::{
    ManagedSocket, adopt_launchd_sockets, bind_self_sockets, resolve_ui_socket_path,
};
pub use reactor::{OwodReactor, ReactorConfig, ShutdownHandle};
