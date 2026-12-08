//! Shared zero-network declarative configuration engine for **The OwO Line**.
//!
//! Dual-licensed under `MIT OR Apache-2.0`.

pub mod edit;
pub mod effective;
pub mod error;
pub mod export;
pub mod fs_sec;
pub mod helper;
pub mod model;
pub mod paths;
pub mod schema;
pub mod secrets;
pub mod watcher;

pub use edit::{
    BootstrapReport, DEFAULT_MCP_POLICY_TOML, bootstrap_ui_config_dir, get_effective_key,
    get_file_key, parse_cli_value, remove_mux_app, set_config_key, upsert_mux_app,
};
pub use effective::{
    ConfigDiagnostic, ConfigStore, EffectiveConfig, LkgConfigStore, resolve_profile,
};
pub use error::ConfigError;
pub use export::{ExportFormat, build_env_map, format_env_exports, shell_single_quote};
pub use fs_sec::{
    DirFlock, FileFingerprint, MAX_CONFIG_FILE_BYTES, current_euid, ensure_secure_dir,
    open_secure_read, read_secure_string, tighten_dir_permissions, tighten_file_permissions,
    verify_dir_permissions, write_atomic_secure,
};
pub use helper::{
    ALLOWED_HELPER_BUILTINS, HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME, HelperActionEntry,
    HelperActionsWriteOutcome, HelperHotkeysConfig, MAX_HELPER_ACTIONS_ENTRIES,
    MAX_HELPER_HOTKEYS_BYTES, actions_requiring_approval, parse_and_validate_helper_actions,
    parse_and_validate_helper_hotkeys, read_helper_actions, read_helper_hotkeys,
    try_write_helper_actions_if_ungated, validate_helper_actions, validate_helper_hotkeys,
    write_helper_actions, write_helper_hotkeys,
};
pub use model::{
    AgentProfile, HardwareConfig, HarnessConfig, HarnessWorkspaceConfig, HotkeysConfig,
    MacroAction, MacrosConfig, MacrosSettings, MakerBlenderConfig, MakerConfig, MakerDfmConfig,
    MakerEcadConfig, MakerMcadConfig, McpAuditPolicy, McpControlServicePolicy,
    McpHardwareServicePolicy, McpHarnessServicePolicy, McpMacrosServicePolicy,
    McpMakerServicePolicy, McpMuxServicePolicy, McpPolicyConfig, McpPrintServicePolicy,
    McpProfilePolicy, McpReadOnlyServicePolicy, McpServicesPolicy, McpSpeakServicePolicy,
    MuxAppPreset, MuxApps, MuxConfig, OwoConfig, PolicyTier, PrintConfig, PrintDaemonConfig,
    PrintMuxBridgeConfig, PrintPrinterProfile, PrintSafetyConfig, PrintSlicerConfig,
    ProfileOverlay, SecurityConfig, SpeakConfig, ThemeConfig, UpdatesConfig, validate_mux_app_id,
    validate_mux_app_preset,
};
pub use paths::{
    ConfigFile, default_app_support_dir, default_config_dir, expand_config_path, resolve_owo_home,
    resolve_owo_home_env, validate_no_traversal,
};
pub use schema::{parse_and_validate_toml, raw_schema_json, toml_doc_to_json};
pub use secrets::{detect_secret_in_str, scan_json_for_secrets, scan_raw_text_for_secrets};
pub use watcher::ConfigWatcher;
