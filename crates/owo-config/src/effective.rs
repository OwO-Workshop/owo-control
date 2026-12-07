use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::fs_sec::{FileFingerprint, read_secure_string, verify_dir_permissions};
use crate::helper::{
    HELPER_ACTIONS_FILENAME, HELPER_HOTKEYS_FILENAME, HelperActionEntry, HelperHotkeysConfig,
    read_helper_actions, read_helper_hotkeys,
};
use crate::model::{
    HardwareConfig, HarnessConfig, HotkeysConfig, MacrosConfig, MakerConfig, McpPolicyConfig,
    MuxConfig, OwoConfig, PrintConfig, ProfileOverlay, SpeakConfig, ThemeConfig,
};
use crate::paths::ConfigFile;
use crate::schema::parse_and_validate_toml;

/// Non-fatal diagnostic emitted when a file fails validation during reload and LKG is retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiagnostic {
    pub file: String,
    pub message: String,
}

/// Resolved, effective configuration across the shared hub and any installed product overlays.
///
/// Optional overlays (`mux`, `speak`, `hardware`, `macros`, `print`, `maker`, `harness`) remain `None` when their TOML files
/// are absent so single-product installations have zero dead config sections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectiveConfig {
    pub active_profile: String,
    pub resolved_mcp_profile: Option<String>,
    pub owo: OwoConfig,
    pub theme: ThemeConfig,
    pub hotkeys: HotkeysConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mux: Option<MuxConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speak: Option<SpeakConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware: Option<HardwareConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macros: Option<MacrosConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub print: Option<PrintConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maker: Option<MakerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessConfig>,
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
            hotkeys: owo.hotkeys.clone(),
            owo,
            mux: None,
            speak: None,
            hardware: None,
            macros: None,
            print: None,
            maker: None,
            harness: None,
            helper_hotkeys: None,
            helper_actions: None,
            mcp_policy: McpPolicyConfig::fail_closed_all_off(),
            mcp_policy_valid: false,
            loaded_files: Vec::new(),
        }
    }
}

/// Applies single-inheritance profile overlays (`extends`) onto `owo.toml` with cycle protection.
pub fn resolve_profile(
    owo: &OwoConfig,
    profile_override: Option<&str>,
) -> Result<(String, ThemeConfig, HotkeysConfig, Option<String>), ConfigError> {
    let target_name = profile_override.unwrap_or(&owo.active_profile).to_string();

    if !owo.profiles.contains_key(&target_name) {
        if profile_override.is_some() {
            return Err(ConfigError::ProfileNotFound(target_name));
        }
        return Ok((target_name, owo.theme.clone(), owo.hotkeys.clone(), None));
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
            if let Some(ref font) = t.font_family_mono {
                theme.font_family_mono = font.clone();
            }
            if let Some(size) = t.font_size_pt {
                theme.font_size_pt = size;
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

    Ok((target_name, theme, hotkeys, mcp_profile))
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
        file: ConfigFile,
    ) -> Result<Option<(serde_json::Value, FileFingerprint)>, ConfigError> {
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

    /// Strictly loads all present files in `self.dir` and resolves `EffectiveConfig`.
    /// Fails on the first invalid file, permission error, symlink, or secret leak.
    pub fn load_strict(
        &self,
        profile_override: Option<&str>,
    ) -> Result<(EffectiveConfig, HashMap<ConfigFile, FileFingerprint>), ConfigError> {
        let mut fingerprints = HashMap::new();
        let mut loaded_files = Vec::new();

        if self.dir.exists() {
            verify_dir_permissions(&self.dir)?;
        }

        let owo: OwoConfig = match self.load_file_json(ConfigFile::Owo)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Owo, fp);
                loaded_files.push(ConfigFile::Owo.filename().to_string());
                serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                    file: ConfigFile::Owo.filename().into(),
                    message: e.to_string(),
                })?
            }
            None => OwoConfig::default(),
        };

        let (active_profile, theme, hotkeys, resolved_mcp_profile) =
            resolve_profile(&owo, profile_override)?;

        let mux: Option<MuxConfig> = match self.load_file_json(ConfigFile::Mux)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Mux, fp);
                loaded_files.push(ConfigFile::Mux.filename().to_string());
                Some(
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::Mux.filename().into(),
                        message: e.to_string(),
                    })?,
                )
            }
            None => None,
        };

        let speak: Option<SpeakConfig> = match self.load_file_json(ConfigFile::Speak)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Speak, fp);
                loaded_files.push(ConfigFile::Speak.filename().to_string());
                Some(
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::Speak.filename().into(),
                        message: e.to_string(),
                    })?,
                )
            }
            None => None,
        };

        let hardware: Option<HardwareConfig> = match self.load_file_json(ConfigFile::Hardware)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Hardware, fp);
                loaded_files.push(ConfigFile::Hardware.filename().to_string());
                Some(
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::Hardware.filename().into(),
                        message: e.to_string(),
                    })?,
                )
            }
            None => None,
        };

        let macros: Option<MacrosConfig> = match self.load_file_json(ConfigFile::Macros)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Macros, fp);
                loaded_files.push(ConfigFile::Macros.filename().to_string());
                Some(
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::Macros.filename().into(),
                        message: e.to_string(),
                    })?,
                )
            }
            None => None,
        };

        let print: Option<PrintConfig> = match self.load_file_json(ConfigFile::Print)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Print, fp);
                loaded_files.push(ConfigFile::Print.filename().to_string());
                Some(
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::Print.filename().into(),
                        message: e.to_string(),
                    })?,
                )
            }
            None => None,
        };

        let maker: Option<MakerConfig> = match self.load_file_json(ConfigFile::Maker)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Maker, fp);
                loaded_files.push(ConfigFile::Maker.filename().to_string());
                Some(
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::Maker.filename().into(),
                        message: e.to_string(),
                    })?,
                )
            }
            None => None,
        };

        let harness: Option<HarnessConfig> = match self.load_file_json(ConfigFile::Harness)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::Harness, fp);
                loaded_files.push(ConfigFile::Harness.filename().to_string());
                Some(
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::Harness.filename().into(),
                        message: e.to_string(),
                    })?,
                )
            }
            None => None,
        };

        let (mcp_policy, mcp_policy_valid) = match self.load_file_json(ConfigFile::McpPolicy)? {
            Some((val, fp)) => {
                fingerprints.insert(ConfigFile::McpPolicy, fp);
                loaded_files.push(ConfigFile::McpPolicy.filename().to_string());
                let parsed: McpPolicyConfig =
                    serde_json::from_value(val).map_err(|e| ConfigError::Decode {
                        file: ConfigFile::McpPolicy.filename().into(),
                        message: e.to_string(),
                    })?;
                (parsed, true)
            }
            None => (McpPolicyConfig::fail_closed_all_off(), false),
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
                owo,
                theme,
                hotkeys,
                mux,
                speak,
                hardware,
                macros,
                print,
                maker,
                harness,
                helper_hotkeys,
                helper_actions,
                mcp_policy,
                mcp_policy_valid,
                loaded_files,
            },
            fingerprints,
        ))
    }

    /// Loads `mcp-policy.toml` fail-closed: any missing, malformed, symlinked, or insecure-mode
    /// file returns `(McpPolicyConfig::fail_closed_all_off(), Some(diagnostic))`.
    #[must_use]
    pub fn load_mcp_policy_fail_closed(&self) -> (McpPolicyConfig, bool, Option<ConfigDiagnostic>) {
        match self.load_file_json(ConfigFile::McpPolicy) {
            Ok(Some((val, _fp))) => match serde_json::from_value::<McpPolicyConfig>(val) {
                Ok(policy) => (policy, true, None),
                Err(err) => (
                    McpPolicyConfig::fail_closed_all_off(),
                    false,
                    Some(ConfigDiagnostic {
                        file: ConfigFile::McpPolicy.filename().into(),
                        message: format!("fail-closed to off: decode error: {err}"),
                    }),
                ),
            },
            Ok(None) => (
                McpPolicyConfig::fail_closed_all_off(),
                false,
                Some(ConfigDiagnostic {
                    file: ConfigFile::McpPolicy.filename().into(),
                    message: "mcp-policy.toml missing; failing closed to off".into(),
                }),
            ),
            Err(err) => (
                McpPolicyConfig::fail_closed_all_off(),
                false,
                Some(ConfigDiagnostic {
                    file: ConfigFile::McpPolicy.filename().into(),
                    message: format!("fail-closed to off: {err}"),
                }),
            ),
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
/// - On corrupt/invalid TOML in `owo.toml` or product overlays, retains the Last-Known-Good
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
        match self.store.load_file_json(ConfigFile::Owo) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Owo, fp);
                loaded_files.push(ConfigFile::Owo.filename().to_string());
                match serde_json::from_value::<OwoConfig>(val) {
                    Ok(owo) => match resolve_profile(&owo, profile_override.as_deref()) {
                        Ok((active_profile, theme, hotkeys, resolved_mcp_profile)) => {
                            next.active_profile = active_profile;
                            next.theme = theme;
                            next.hotkeys = hotkeys;
                            next.resolved_mcp_profile = resolved_mcp_profile;
                            next.owo = owo;
                        }
                        Err(err) => diagnostics.push(ConfigDiagnostic {
                            file: ConfigFile::Owo.filename().into(),
                            message: format!("retaining LKG: {err}"),
                        }),
                    },
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Owo.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => {
                let default_owo = OwoConfig::default();
                next.active_profile = default_owo.active_profile.clone();
                next.theme = default_owo.theme.clone();
                next.hotkeys = default_owo.hotkeys.clone();
                next.resolved_mcp_profile = None;
                next.owo = default_owo;
            }
            Err(err) => {
                diagnostics.push(ConfigDiagnostic {
                    file: ConfigFile::Owo.filename().into(),
                    message: format!("retaining LKG: {err}"),
                });
            }
        }

        // Reload optional overlays (LKG retained on error; None when absent).
        match self.store.load_file_json(ConfigFile::Mux) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Mux, fp);
                loaded_files.push(ConfigFile::Mux.filename().to_string());
                match serde_json::from_value::<MuxConfig>(val) {
                    Ok(cfg) => next.mux = Some(cfg),
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Mux.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => next.mux = None,
            Err(err) => diagnostics.push(ConfigDiagnostic {
                file: ConfigFile::Mux.filename().into(),
                message: format!("retaining LKG: {err}"),
            }),
        }

        match self.store.load_file_json(ConfigFile::Speak) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Speak, fp);
                loaded_files.push(ConfigFile::Speak.filename().to_string());
                match serde_json::from_value::<SpeakConfig>(val) {
                    Ok(cfg) => next.speak = Some(cfg),
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Speak.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => next.speak = None,
            Err(err) => diagnostics.push(ConfigDiagnostic {
                file: ConfigFile::Speak.filename().into(),
                message: format!("retaining LKG: {err}"),
            }),
        }

        match self.store.load_file_json(ConfigFile::Hardware) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Hardware, fp);
                loaded_files.push(ConfigFile::Hardware.filename().to_string());
                match serde_json::from_value::<HardwareConfig>(val) {
                    Ok(cfg) => next.hardware = Some(cfg),
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Hardware.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => next.hardware = None,
            Err(err) => diagnostics.push(ConfigDiagnostic {
                file: ConfigFile::Hardware.filename().into(),
                message: format!("retaining LKG: {err}"),
            }),
        }

        match self.store.load_file_json(ConfigFile::Macros) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Macros, fp);
                loaded_files.push(ConfigFile::Macros.filename().to_string());
                match serde_json::from_value::<MacrosConfig>(val) {
                    Ok(cfg) => next.macros = Some(cfg),
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Macros.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => next.macros = None,
            Err(err) => diagnostics.push(ConfigDiagnostic {
                file: ConfigFile::Macros.filename().into(),
                message: format!("retaining LKG: {err}"),
            }),
        }

        match self.store.load_file_json(ConfigFile::Print) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Print, fp);
                loaded_files.push(ConfigFile::Print.filename().to_string());
                match serde_json::from_value::<PrintConfig>(val) {
                    Ok(cfg) => next.print = Some(cfg),
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Print.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => next.print = None,
            Err(err) => diagnostics.push(ConfigDiagnostic {
                file: ConfigFile::Print.filename().into(),
                message: format!("retaining LKG: {err}"),
            }),
        }

        match self.store.load_file_json(ConfigFile::Maker) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Maker, fp);
                loaded_files.push(ConfigFile::Maker.filename().to_string());
                match serde_json::from_value::<MakerConfig>(val) {
                    Ok(cfg) => next.maker = Some(cfg),
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Maker.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => next.maker = None,
            Err(err) => diagnostics.push(ConfigDiagnostic {
                file: ConfigFile::Maker.filename().into(),
                message: format!("retaining LKG: {err}"),
            }),
        }

        match self.store.load_file_json(ConfigFile::Harness) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::Harness, fp);
                loaded_files.push(ConfigFile::Harness.filename().to_string());
                match serde_json::from_value::<HarnessConfig>(val) {
                    Ok(cfg) => next.harness = Some(cfg),
                    Err(err) => diagnostics.push(ConfigDiagnostic {
                        file: ConfigFile::Harness.filename().into(),
                        message: format!("retaining LKG: {err}"),
                    }),
                }
            }
            Ok(None) => next.harness = None,
            Err(err) => diagnostics.push(ConfigDiagnostic {
                file: ConfigFile::Harness.filename().into(),
                message: format!("retaining LKG: {err}"),
            }),
        }

        // Reload mcp-policy.toml strictly FAIL-CLOSED (never retains permissive policy if invalid/tampered).
        match self.store.load_file_json(ConfigFile::McpPolicy) {
            Ok(Some((val, fp))) => {
                new_fps.insert(ConfigFile::McpPolicy, fp);
                loaded_files.push(ConfigFile::McpPolicy.filename().to_string());
                match serde_json::from_value::<McpPolicyConfig>(val) {
                    Ok(policy) => {
                        next.mcp_policy = policy;
                        next.mcp_policy_valid = true;
                    }
                    Err(err) => {
                        next.mcp_policy = McpPolicyConfig::fail_closed_all_off();
                        next.mcp_policy_valid = false;
                        diagnostics.push(ConfigDiagnostic {
                            file: ConfigFile::McpPolicy.filename().into(),
                            message: format!("fail-closed to off: {err}"),
                        });
                    }
                }
            }
            Ok(None) => {
                next.mcp_policy = McpPolicyConfig::fail_closed_all_off();
                next.mcp_policy_valid = false;
            }
            Err(err) => {
                next.mcp_policy = McpPolicyConfig::fail_closed_all_off();
                next.mcp_policy_valid = false;
                diagnostics.push(ConfigDiagnostic {
                    file: ConfigFile::McpPolicy.filename().into(),
                    message: format!("fail-closed to off: {err}"),
                });
            }
        }

        // Reload OwO Helper JSON files (LKG retained on error; None when absent).
        match read_helper_hotkeys(self.store.dir()) {
            Ok(Some((cfg, fp))) => {
                new_helper_hotkeys_fp = Some(fp);
                loaded_files.push(HELPER_HOTKEYS_FILENAME.to_string());
                next.helper_hotkeys = Some(cfg);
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
