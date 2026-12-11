//! Unified zero-network CLI, local WebView UI server, and standalone MCP JSON-RPC 2.0 gateway
//! for **The OwO Line**.

#[cfg(feature = "cli")]
pub mod config_cmd;
pub mod ctl_client;
pub mod daemon;
pub mod discovery;
pub mod doctor;
pub mod install;
pub mod logs;
#[cfg(feature = "cli")]
pub mod mcp;
pub mod mcp_doctor;
pub mod mcp_print;
#[cfg(feature = "cli")]
pub mod monitor;
#[cfg(feature = "cli")]
pub mod one_cli;
#[cfg(feature = "cli")]
pub mod open;
#[cfg(feature = "cli")]
pub mod schema_cli;
pub mod setup;
#[cfg(feature = "cli")]
pub mod state_cmd;
pub mod status;
pub mod touch_id;
pub mod ui_api;
pub mod ui_approvals;
pub mod ui_assets;
pub mod ui_guard;
pub mod ui_hardware_bundle;
pub mod ui_http;
