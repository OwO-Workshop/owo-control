use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ConfigError;
use crate::fs_sec::{FileFingerprint, read_secure_string, verify_dir_permissions};
use crate::helper::{
    HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME, HelperActionEntry, HelperHotkeysConfig,
    read_helper_actions, read_helper_hotkeys,
};
use crate::model::{
    DefaultsConfig, HardwareConfig, HarnessConfig, HotkeysConfig, LoggingConfig, MacrosConfig,
    MakerConfig, McpPolicyConfig, MuxConfig, OwoConfig, PrintConfig, ProfileOverlay, SpeakConfig,
    ThemeConfig,
};
use crate::paths::{ConfigFile, discover_config_files_in_dir};
use crate::schema::parse_and_validate_toml;
use crate::suites::{SuiteDefinition, resolve_suite};

/// Non-fatal diagnostic emitted when a file fails validation during reload (LKG retained)
/// or when a deprecated legacy file triggers a migration warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiagnostic {
    pub file: String,
    pub message: String,
}

/// Resolved, effective configuration across the shared hub and any discovered component overlays.
///
/// Open-world component overlays (`<id>.toml`) are stored in [`EffectiveConfig::components`]
/// (flattened in JSON serialization so `effective.<component>` remains directly addressable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectiveConfig {
    pub active_profile: String,
    pub resolved_mcp_profile: Option<String>,
    pub owo: OwoConfig,
    pub theme: ThemeConfig,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    pub hotkeys: HotkeysConfig,
    pub logging: LoggingConfig,
    #[serde(flatten, default)]
    pub components: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper_hotkeys: Option<HelperHotkeysConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper_actions: Option<Vec<HelperActionEntry>>,
    pub mcp_policy: McpPolicyConfig,
    pub mcp_policy_valid: bool,
    pub loaded_files: Vec<String>,
}

impl Default for EffectiveConfig {
    fn default() -> Self {
        let owo = OwoConfig::default();
        Self {
            active_profile: owo.active_profile.clone(),
            resolved_mcp_profile: None,
            theme: owo.theme.clone(),
            defaults: owo.defaults.clone(),
            hotkeys: owo.hotkeys.clone(),
            logging: owo.logging.clone(),
            owo,
            components: BTreeMap::new(),
            helper_hotkeys: None,
            helper_actions: None,
            mcp_policy: McpPolicyConfig::default_open_allow_all(),
            mcp_policy_valid: true,
            loaded_files: Vec::new(),
        }
    }
}

impl EffectiveConfig {
    /// Deserializes a component overlay (`<id>.toml`) into a caller-chosen typed struct.
    #[must_use]
    pub fn component<T: DeserializeOwned>(&self, id: &str) -> Option<T> {
        let val = self.components.get(id)?;
        serde_json::from_value(val.clone()).ok()
    }

    /// Typed helper for `mux.toml` when present.
    #[must_use]
    pub fn mux(&self) -> Option<MuxConfig> {
        self.component("mux")
    }

    /// Typed helper for `speak.toml` when present.
    #[must_use]
    pub fn speak(&self) -> Option<SpeakConfig> {
        self.component("speak")
    }

    /// Typed helper for `hardware.toml` when present.
    #[must_use]
    pub fn hardware(&self) -> Option<HardwareConfig> {
        self.component("hardware")
    }

    /// Typed helper for `macros.toml` when present.
    #[must_use]
    pub fn macros(&self) -> Option<MacrosConfig> {
        self.component("macros")
    }

    /// Typed helper for `print.toml` when present.
    #[must_use]
    pub fn print(&self) -> Option<PrintConfig> {
        self.component("print")
    }

    /// Typed helper for `maker.toml` when present.
    #[must_use]
    pub fn maker(&self) -> Option<MakerConfig> {
        self.component("maker")
    }

    /// Typed helper for `harness.toml` when present.
    #[must_use]
    pub fn harness(&self) -> Option<HarnessConfig> {
        self.component("harness")
    }

    /// Resolves a named workspace suite against `[suites.*]` overrides first, then built-ins.
    #[must_use]
    pub fn resolve_suite(&self, slug: &str) -> Option<SuiteDefinition> {
        resolve_suite(slug, &self.owo.suites)
    }
}

/// Applies single-inheritance profile overlays (`extends`) onto `owo.toml` with cycle protection.
pub fn resolve_profile(
    owo: &OwoConfig,
    profile_override: Option<&str>,
) -> Result<(String, ThemeConfig, HotkeysConfig, Option<String>), ConfigError> {
    let (name, theme, _defaults, hotkeys, mcp_profile) =
        resolve_profile_full(owo, profile_override)?;
    Ok((name, theme, hotkeys, mcp_profile))
}

fn resolve_profile_full(
    owo: &OwoConfig,
    profile_override: Option<&str>,
) -> Result<
    (
        String,
        ThemeConfig,
        DefaultsConfig,
        HotkeysConfig,
        Option<String>,
    ),
    ConfigError,
> {
    let target_name = profile_override.unwrap_or(&owo.active_profile).to_string();

    if !owo.profiles.contains_key(&target_name) {
        if profile_override.is_some() {
            return Err(ConfigError::ProfileNotFound(target_name));
        }
        return Ok((
            target_name,
            owo.theme.clone(),
            owo.defaults.clone(),
            owo.hotkeys.clone(),
            None,
        ));
    }

    // Build inheritance chain from root ancestor -> target.
    let mut chain: Vec<&ProfileOverlay> = Vec::new();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut current: Option<&str> = Some(&target_name);
    const MAX_DEPTH: usize = 8;

    while let Some(name) = current {
        if chain.len() >= MAX_DEPTH || !visited.insert(name) {
            return Err(ConfigError::ProfileCycle(name.to_string()));
        }
        let overlay = owo
            .profiles
            .get(name)
            .ok_or_else(|| ConfigError::ProfileNotFound(name.to_string()))?;
        chain.push(overlay);
        current = overlay.extends.as_deref();
    }

    chain.reverse();

    let mut theme = owo.theme.clone();
    let mut defaults = owo.defaults.clone();
    let mut hotkeys = owo.hotkeys.clone();
    let mut mcp_profile: Option<String> = None;

    for overlay in chain {
        if let Some(ref t) = overlay.theme {
            if let Some(ref preset) = t.preset {
                theme.preset = preset.clone();
            }
            if let Some(follow) = t.follow_system {
                theme.follow_system = follow;
            }
            if let Some(ref accent) = t.accent_hex {
                theme.accent_hex = accent.clone();
            }
            if let Some(ref overrides) = t.color_overrides {
                for (slot, hex) in overrides {
                    theme.color_overrides.insert(slot.clone(), hex.clone());
                }
            }
            if let Some(ref ambient) = t.ambient_preset {
                theme.ambient_preset = ambient.clone();
            }
            if let Some(ref font) = t.font_family_mono {
                theme.font_family_mono = font.clone();
            }
            if let Some(size) = t.font_size_pt {
                theme.font_size_pt = size;
            }
        }
        if let Some(ref d) = overlay.defaults {
            if let Some(ref agent) = d.default_coding_agent {
                defaults.default_coding_agent = Some(agent.clone());
            }
            if let Some(ref model) = d.default_model {
                defaults.default_model = Some(model.clone());
            }
            if let Some(lazy) = d.lazy_start_coupled_driver {
                defaults.lazy_start_coupled_driver = lazy;
            }
        }
        if let Some(ref h) = overlay.hotkeys {
            if let Some(ref open_ctrl) = h.open_control {
                hotkeys.open_control = open_ctrl.clone();
            }
            if let Some(ref ptt) = h.speak_push_to_talk {
                hotkeys.speak_push_to_talk = ptt.clone();
            }
            if let Some(ref mtg) = h.speak_toggle_meeting {
                hotkeys.speak_toggle_meeting = Some(mtg.clone());
            }
            if let Some(ref hop) = h.mux_hop_next_attention {
                hotkeys.mux_hop_next_attention = hop.clone();
            }
        }
        if let Some(ref mp) = overlay.mcp_profile {
            mcp_profile = Some(mp.clone());
        }
    }

    Ok((target_name, theme, defaults, hotkeys, mcp_profile))
}

/// Stateless loader/validator bound to a Zone 1 config directory (`~/.config/owo`).
#[derive(Debug, Clone)]
pub struct ConfigStore {
    dir: PathBuf,
}

impl ConfigStore {
    /// Creates a store rooted at `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Returns the config directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Strictly loads and validates one config file. Returns `Ok(None)` if absent.
    pub fn load_file_json(
        &self,
        file: &ConfigFile,
    ) -> Result<Option<(Value, FileFingerprint)>, ConfigError> {
        let path = file.path_in(&self.dir);
        if !self.dir.exists() {
            return Ok(None);
        }
        verify_dir_permissions(&self.dir)?;

        match std::fs::symlink_metadata(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(ConfigError::Io { path, source }),
            Ok(_) => {}
        }

        let (text, fp) = read_secure_string(&path)?;
        let (_doc, json_val) = parse_and_validate_toml(file, &text)?;
        Ok(Some((json_val, fp)))
    }

    /// Strictly loads all present files in `self.dir` (core + open-world `<component>.toml`)
    /// and resolves `EffectiveConfig`.
    /// Fails on the first invalid file, permission error, symlink, or secret leak.
    pub fn load_strict(
        &self,
        profile_override: Option<&str>,
    ) -> Result<(EffectiveConfig, HashMap<ConfigFile, FileFingerprint>), ConfigError> {
        let mut fingerprints = HashMap::new();
        let mut loaded_files = Vec::new();
        let mut components = BTreeMap::new();

        if self.dir.exists() {
            verify_dir_permissions(&self.dir)?;
        }

        let owo_file = ConfigFile::owo();
        let owo: OwoConfig = match self.load_file_json(&owo_file)? {
            Some((val, fp)) => {
                fingerprints.insert(owo_file.clone(), fp);
                loaded_files.push(owo_file.filename());
                serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                    file: owo_file.filename(),
                    message: e.to_string(),
                })?
            }
            None => OwoConfig::default(),
        };

        let (active_profile, theme, defaults, hotkeys, resolved_mcp_profile) =
            resolve_profile_full(&owo, profile_override)?;

        // Open-world component overlay discovery: load every `<id>.toml` in `self.dir`.
        for file in discover_config_files_in_dir(&self.dir) {
            let Some(comp_id) = file.component_id() else {
                continue;
            };
            if let Some((val, fp)) = self.load_file_json(&file)? {
                fingerprints.insert(file.clone(), fp);
                loaded_files.push(file.filename());
                components.insert(comp_id.to_string(), val);
            }
        }

        let policy_file = ConfigFile::mcp_policy();
        let (mcp_policy, mcp_policy_valid) = match self.load_file_json(&policy_file)? {
            Some((val, fp)) => {
                fingerprints.insert(policy_file.clone(), fp);
                loaded_files.push(policy_file.filename());
                let parsed: McpPolicyConfig =
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: policy_file.filename(),
                        message: e.to_string(),
                    })?;
                (parsed, true)
            }
            None => (McpPolicyConfig::default_open_allow_all(), true),
        };

        let helper_hotkeys = match read_helper_hotkeys(&self.dir)? {
            Some((cfg, _fp)) => {
                loaded_files.push(HELPER_HOTKEYS_FILENAME.to_string());
                Some(cfg)
            }
            None => None,
        };

        let helper_actions = match read_helper_actions(&self.dir)? {
            Some((entries, _fp)) => {
                loaded_files.push(HELPER_ACTIONS_FILENAME.to_string());
                Some(entries)
            }
            None => None,
        };

        Ok((
            EffectiveConfig {
                active_profile,
                resolved_mcp_profile,
                logging: owo.logging.clone(),
                owo,
                theme,
                defaults,
                hotkeys,
                components,
                helper_hotkeys,
                helper_actions,
                mcp_policy,
                mcp_policy_valid,
                loaded_files,
            },
            fingerprints,
        ))
    }

    /// Loads `mcp-policy.toml` with default-open semantics on missing files and fail-closed on
    /// malformed, symlinked, or insecure-mode files.
    #[must_use]
    pub fn load_mcp_policy_fail_closed(&self) -> (McpPolicyConfig, bool, Option<ConfigDiagnostic>) {
        let policy_file = ConfigFile::mcp_policy();
        match self.load_file_json(&policy_file) {
            Ok(Some((val, _fp))) => match serde_json::from_value::<McpPolicyConfig>(val) {
                Ok(policy) => (policy, true, None),
                Err(err) => (
                    McpPolicyConfig::fail_closed_all_off(),
                    false,
                    Some(ConfigDiagnostic {
                        file: policy_file.filename(),
                        message: format!("fail-closed to deny: decode error: {err}"),
                    }),
                ),
            },
            Ok(None) => (McpPolicyConfig::default_open_allow_all(), true, None),
            Err(err) => {
                let policy_path = policy_file.path_in(&self.dir);
                let legacy_hint = read_secure_string(&policy_path)
                    .ok()
                    .is_some_and(|(raw, _)| crate::edit::is_legacy_v1_mcp_policy(&raw));
                let message = if legacy_hint {
                    format!(
                        "legacy v1 mcp-policy.toml detected (run `owo doctor --fix` or `owo config policy reset`); fail-closed to deny: {err}"
                    )
                } else {
                    format!("fail-closed to deny: {err}")
                };
                (
                    McpPolicyConfig::fail_closed_all_off(),
                    false,
                    Some(ConfigDiagnostic {
                        file: policy_file.filename(),
                        message,
                    }),
                )
            }
        }
    }
}

impl McpPolicyConfig {
    /// Returns `true` when the user explicitly opted into `deny_pty_descendants = true` for `service`.
    /// Defaults to `false` (default-open) when unset.
    #[must_use]
    pub fn denies_pty_descendants(&self, service: &str) -> bool {
        match service {
            "control" => self
                .services
                .control
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "mux" => self
                .services
                .mux
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "speak" => self
                .services
                .speak
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "hardware" => self
                .services
                .hardware
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "macros" => self
                .services
                .macros
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "print" => self
                .services
                .print
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "maker" => self
                .services
                .maker
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "config" => self
                .services
                .config
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            "harness" => self
                .services
                .harness
                .as_ref()
                .is_some_and(|s| s.deny_pty_descendants),
            other => self
                .services
                .extra
                .get(other)
                .is_some_and(|s| s.deny_pty_descendants),
        }
    }
}

struct LkgState {
    effective: Arc<EffectiveConfig>,
    diagnostics: Vec<ConfigDiagnostic>,
    fingerprints: HashMap<ConfigFile, FileFingerprint>,
    helper_hotkeys_fp: Option<FileFingerprint>,
    helper_actions_fp: Option<FileFingerprint>,
    profile_override: Option<String>,
}

/// Thread-safe Last-Known-Good `EffectiveConfig` store with fail-closed rollback.
///
/// - On valid reload, swaps in the new `Arc<EffectiveConfig>`.
/// - On corrupt/invalid TOML in `owo.toml` or component overlays, retains the Last-Known-Good
///   `Arc<EffectiveConfig>` and records a non-fatal diagnostic banner.
/// - On missing, corrupt, symlinked, or insecure-mode `mcp-policy.toml`, immediately degrades
///   `mcp_policy` to `McpPolicyConfig::fail_closed_all_off()` so tampered policies can never stay active.
#[derive(Clone)]
pub struct LkgConfigStore {
    store: ConfigStore,
    state: Arc<RwLock<LkgState>>,
}

impl LkgConfigStore {
    /// Initializes the LKG store by loading current files (falling back to safe defaults on errors).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, profile_override: Option<String>) -> Self {
        let store = ConfigStore::new(dir);
        let initial = Self {
            store,
            state: Arc::new(RwLock::new(LkgState {
                effective: Arc::new(EffectiveConfig::default()),
                diagnostics: Vec::new(),
                fingerprints: HashMap::new(),
                helper_hotkeys_fp: None,
                helper_actions_fp: None,
                profile_override,
            })),
        };
        let _ = initial.reload();
        initial
    }

    /// Returns the underlying `ConfigStore`.
    #[must_use]
    pub fn store(&self) -> &ConfigStore {
        &self.store
    }

    /// Returns a lock-free snapshot of the current `EffectiveConfig`.
    pub fn current(&self) -> Result<Arc<EffectiveConfig>, ConfigError> {
        let guard = self.state.read().map_err(|_| ConfigError::LockPoisoned)?;
        Ok(Arc::clone(&guard.effective))
    }

    /// Returns diagnostics from the most recent reload attempt.
    pub fn diagnostics(&self) -> Result<Vec<ConfigDiagnostic>, ConfigError> {
        let guard = self.state.read().map_err(|_| ConfigError::LockPoisoned)?;
        Ok(guard.diagnostics.clone())
    }

    /// Reloads from disk. Returns `Ok(true)` if the effective config or policy changed,
    /// `Ok(false)` if unchanged (echo-suppressed via `(ino, mtime, blake3)`).
    pub fn reload(&self) -> Result<bool, ConfigError> {
        let (
            prev_effective,
            prev_fps,
            prev_helper_hotkeys_fp,
            prev_helper_actions_fp,
            profile_override,
        ) = {
            let guard = self.state.read().map_err(|_| ConfigError::LockPoisoned)?;
            (
                Arc::clone(&guard.effective),
                guard.fingerprints.clone(),
                guard.helper_hotkeys_fp.clone(),
                guard.helper_actions_fp.clone(),
                guard.profile_override.clone(),
            )
        };

        let mut next = (*prev_effective).clone();
        let mut diagnostics = Vec::new();
        let mut new_fps = HashMap::new();
        let mut new_helper_hotkeys_fp: Option<FileFingerprint> = None;
        let mut new_helper_actions_fp: Option<FileFingerprint> = None;
        let mut loaded_files = Vec::new();

        // Check directory permissions first. If directory permissions drifted, fail closed on MCP
        // policy immediately and keep LKG for non-policy config.
        if self.store.dir().exists()
            && let Err(err) = verify_dir_permissions(self.store.dir())
        {
            next.mcp_policy = McpPolicyConfig::fail_closed_all_off();
            next.mcp_policy_valid = false;
            diagnostics.push(ConfigDiagnostic {
                file: self.store.dir().display().to_string(),
                message: err.to_string(),
            });
            let changed = *prev_effective != next;
            let mut guard = self.state.write().map_err(|_| ConfigError::LockPoisoned)?;
            guard.effective = Arc::new(next);
            guard.diagnostics = diagnostics;
            return Ok(changed);
        }

        // Reload owo.toml (LKG retained on error).
        let owo_file = ConfigFile::owo();
        match self.store.load_file_json(&owo_file) {
            Ok(Some((val, fp))) => {
                new_fps.insert(owo_file.clone(), fp);
                loaded_files.push(owo_file.filename());
                match serde_json::from_value::<OwoConfig>(val) {
                    Ok(owo) => match resolve_profile_full(&owo, profile_override.as_deref()) {
                        Ok((active_profile, theme, defaults, hotkeys, resolved_mcp_profile)) => {
                            next.active_profile = active_profile;
                            next.theme = theme;
                            next.defaults = defaults;
                            next.hotkeys = hotkeys;
                            next.logging = owo.logging.clone();
                            next.resolved_mcp_profile = resolved_mcp_profile;
                            next.owo = owo;
                        }
                        Err(err) => diagnostics.push(ConfigDiagnostic {
                            file: owo_file.filename(),
                            message: format!("retaining LKG: {err}"),
                        }),
                    },
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: owo_file.filename(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => {
                let default_owo = OwoConfig::default();
                next.active_profile = default_owo.active_profile.clone();
                next.theme = default_owo.theme.clone();
                next.defaults = default_owo.defaults.clone();
                next.hotkeys = default_owo.hotkeys.clone();
                next.logging = default_owo.logging.clone();
                next.resolved_mcp_profile = None;
                next.owo = default_owo;
            }
            Err(err) => {
                diagnostics.push(ConfigDiagnostic {
                    file: owo_file.filename(),
                    message: format!("retaining LKG: {err}"),
                });
            }
        }

        // Reload all open-world component overlays (present on disk or previously loaded).
        let mut candidate_ids: BTreeSet<String> = next.components.keys().cloned().collect();
        for file in discover_config_files_in_dir(self.store.dir()) {
            if let Some(id) = file.component_id() {
                candidate_ids.insert(id.to_string());
            }
        }

        for id in candidate_ids {
            let Some(file) = ConfigFile::component(id.clone()) else {
                continue;
            };
            match self.store.load_file_json(&file) {
                Ok(Some((val, fp))) => {
                    new_fps.insert(file.clone(), fp);
                    loaded_files.push(file.filename());
                    next.components.insert(id, val);
                }
                Ok(None) => {
                    next.components.remove(&id);
                }
                Err(err) => {
                    if let Some(prev_fp) = prev_fps.get(&file) {
                        new_fps.insert(file.clone(), prev_fp.clone());
                    }
                    if next.components.contains_key(&id) {
                        loaded_files.push(file.filename());
                    }
                    diagnostics.push(ConfigDiagnostic {
                        file: file.filename(),
                        message: format!("retaining LKG: {err}"),
                    });
                }
            }
        }

        // Reload mcp-policy.toml strictly FAIL-CLOSED (never retains permissive policy if invalid/tampered).
        let policy_file = ConfigFile::mcp_policy();
        match self.store.load_file_json(&policy_file) {
            Ok(Some((val, fp))) => {
                new_fps.insert(policy_file.clone(), fp);
                loaded_files.push(policy_file.filename());
                match serde_json::from_value::<McpPolicyConfig>(val) {
                    Ok(policy) => {
                        next.mcp_policy = policy;
                        next.mcp_policy_valid = true;
                    }
                    Err(err) => {
                        next.mcp_policy = McpPolicyConfig::fail_closed_all_off();
                        next.mcp_policy_valid = false;
                        diagnostics.push(ConfigDiagnostic {
                            file: policy_file.filename(),
                            message: format!("fail-closed to off: {err}"),
                        });
                    }
                }
            }
            Ok(None) => {
                next.mcp_policy = McpPolicyConfig::default_open_allow_all();
                next.mcp_policy_valid = true;
            }
            Err(err) => {
                next.mcp_policy = McpPolicyConfig::fail_closed_all_off();
                next.mcp_policy_valid = false;
                diagnostics.push(ConfigDiagnostic {
                    file: policy_file.filename(),
                    message: format!("fail-closed to off: {err}"),
                });
            }
        }

        // Reload legacy OwO Helper JSON files (read-only 1-release fallback + migration warning).
        match read_helper_hotkeys(self.store.dir()) {
            Ok(Some((cfg, fp))) => {
                new_helper_hotkeys_fp = Some(fp);
                loaded_files.push(HELPER_HOTKEYS_FILENAME.to_string());
                next.helper_hotkeys = Some(cfg);
                diagnostics.push(ConfigDiagnostic {
                    file: HELPER_HOTKEYS_FILENAME.into(),
                    message: "deprecated legacy JSON file loaded read-only; migrate bindings to macros.toml / owo.toml".into(),
                });
            }
            Ok(None) => next.helper_hotkeys = None,
            Err(err) => {
                new_helper_hotkeys_fp = prev_helper_hotkeys_fp.clone();
                if next.helper_hotkeys.is_some() {
                    loaded_files.push(HELPER_HOTKEYS_FILENAME.to_string());
                }
                diagnostics.push(ConfigDiagnostic {
                    file: HELPER_HOTKEYS_FILENAME.into(),
                    message: format!("retaining LKG: {err}"),
                });
            }
        }

        match read_helper_actions(self.store.dir()) {
            Ok(Some((entries, fp))) => {
                new_helper_actions_fp = Some(fp);
                loaded_files.push(HELPER_ACTIONS_FILENAME.to_string());
                next.helper_actions = Some(entries);
                diagnostics.push(ConfigDiagnostic {
                    file: HELPER_ACTIONS_FILENAME.into(),
                    message: "deprecated legacy JSON file loaded read-only; migrate actions to macros.toml".into(),
                });
            }
            Ok(None) => next.helper_actions = None,
            Err(err) => {
                new_helper_actions_fp = prev_helper_actions_fp.clone();
                if next.helper_actions.is_some() {
                    loaded_files.push(HELPER_ACTIONS_FILENAME.to_string());
                }
                diagnostics.push(ConfigDiagnostic {
                    file: HELPER_ACTIONS_FILENAME.into(),
                    message: format!("retaining LKG: {err}"),
                });
            }
        }

        next.loaded_files = loaded_files;

        let changed = *prev_effective != next
            || prev_fps != new_fps
            || prev_helper_hotkeys_fp != new_helper_hotkeys_fp
            || prev_helper_actions_fp != new_helper_actions_fp;
        let mut guard = self.state.write().map_err(|_| ConfigError::LockPoisoned)?;
        guard.effective = Arc::new(next);
        guard.diagnostics = diagnostics;
        guard.fingerprints = new_fps;
        guard.helper_hotkeys_fp = new_helper_hotkeys_fp;
        guard.helper_actions_fp = new_helper_actions_fp;
        Ok(changed)
    }

    /// Records a self-written file fingerprint to suppress self-write echo reloads.
    pub fn record_self_write(
        &self,
        file: ConfigFile,
        fp: FileFingerprint,
    ) -> Result<(), ConfigError> {
        let mut guard = self.state.write().map_err(|_| ConfigError::LockPoisoned)?;
        guard.fingerprints.insert(file, fp);
        Ok(())
    }
}
