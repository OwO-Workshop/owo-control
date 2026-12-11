//! Shared zero-network declarative configuration engine for **The OwO Line**.
//!
//! Dual-licensed under `MIT OR Apache-2.0`.

pub mod edit;
pub mod effective;
pub mod error;
pub mod export;
pub mod fs_sec;
pub mod helper;
pub mod manifest;
pub mod model;
pub mod paths;
pub mod schema;
pub mod secrets;
pub mod sha256;
pub mod suites;
pub mod watcher;

pub use edit::{
    BootstrapReport, DEFAULT_MCP_POLICY_TOML, PolicyMigrationReport, bootstrap_ui_config_dir,
    get_effective_key, get_file_key, is_legacy_v1_mcp_policy, migrate_legacy_mcp_policy,
    parse_cli_value, remove_mux_app, reset_mcp_policy, set_config_key, unset_config_key,
    upsert_mux_app,
};
pub use effective::{
    ConfigDiagnostic, ConfigStore, EffectiveConfig, LkgConfigStore, resolve_profile,
};
pub use error::ConfigError;
pub use export::{ExportFormat, build_env_map, format_env_exports, shell_single_quote};
pub use fs_sec::{
    DirFlock, FileFingerprint, MAX_CONFIG_FILE_BYTES, current_euid, ensure_secure_dir,
    open_secure_read, read_secure_string, tighten_dir_permissions, tighten_file_permissions,
    verify_dir_permissions, write_atomic_mode, write_atomic_secure,
};
pub use helper::{
    ALLOWED_HELPER_BUILTINS, HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME, HelperActionEntry,
    HelperHotkeysConfig, MAX_HELPER_ACTIONS_ENTRIES, MAX_HELPER_HOTKEYS_BYTES,
    parse_and_validate_helper_actions, parse_and_validate_helper_hotkeys, read_helper_actions,
    read_helper_hotkeys, validate_helper_actions, validate_helper_hotkeys,
};
pub use manifest::{
    APP_BUNDLE_MANIFEST_FILENAME, ColdStartKind, ColdStartManifest, ComponentManifest,
    DiscoveredManifest, ManifestSourceKind, OWO_COMPONENT_DIRS_ENV, PurgeMetadata,
    UiSurfaceManifest, default_component_share_dirs, default_manifest_app_dirs,
    discover_component_manifests, discover_component_manifests_in_dirs, load_app_bundle_manifest,
    load_share_manifest, parse_and_validate_manifest_json, read_manifest_file_safe,
    resolve_share_manifest_relative_path, share_manifest_install_prefix, verify_codesign_strict,
    verify_manifest_dir_safe,
};
pub use model::{
    ActionDecision, AgentProfile, HardwareConfig, HarnessConfig, HarnessWorkspaceConfig,
    HotkeysConfig, LoggingConfig, MacroAction, MacrosConfig, MacrosSettings, MakerBlenderConfig,
    MakerConfig, MakerDfmConfig, MakerEcadConfig, MakerMcadConfig, McpAuditPolicy,
    McpControlServicePolicy, McpGenericServicePolicy, McpHardwareServicePolicy,
    McpHarnessServicePolicy, McpMacrosServicePolicy, McpMakerServicePolicy, McpMuxServicePolicy,
    McpPolicyConfig, McpPrintServicePolicy, McpProfilePolicy, McpReadOnlyServicePolicy,
    McpServicesPolicy, McpSpeakServicePolicy, MuxAppPreset, MuxApps, MuxConfig, OwoConfig,
    PolicyTier, PrintConfig, PrintDaemonConfig, PrintMuxBridgeConfig, PrintPrinterProfile,
    PrintSafetyConfig, PrintSlicerConfig, ProfileOverlay, SecurityConfig, SpeakConfig, ThemeConfig,
    UpdatesConfig, validate_mux_app_id, validate_mux_app_preset,
};
pub use paths::{
    ConfigFile, CoreConfigFile, default_app_support_dir, default_config_dir, default_log_dir,
    discover_config_files_in_dir, expand_config_path, is_valid_component_id, resolve_owo_home,
    resolve_owo_home_env, validate_no_traversal,
};
pub use schema::{
    CANONICAL_AMBIENT_PRESETS, CANONICAL_COLOR_SLOTS, has_schema_for, parse_and_validate_toml,
    raw_schema_json, register_component_schema_json, register_manifest_schemas,
    sync_manifest_schemas, toml_doc_to_json, validate_component_manifest_value,
};
pub use secrets::{detect_secret_in_str, scan_json_for_secrets, scan_raw_text_for_secrets};
pub use sha256::{Sha256, constant_time_eq, encode_hex_lower, sha256_hex};
pub use suites::{
    BUILTIN_SUITES, DefaultsConfig, DefaultsOverlay, SuiteDefinition, builtin_suite_definition,
    effective_suites, is_valid_suite_slug, resolve_suite, validate_suite_workspace,
};
pub use watcher::ConfigWatcher;
