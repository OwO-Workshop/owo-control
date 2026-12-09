//! Five authoritative in-memory hub tables (`OWOD.md` §3.1) plus atomic `0600` offline
//! ability cache (`~/Library/Application Support/owo/cache/abilities/<service_id>.json`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use owo_config::{
    ConfigFile as OwoConfigFile, ensure_secure_dir, read_secure_string, write_atomic_secure,
};
use owo_ctl::{
    AbilityManifest, AuditToken, ComponentUpdateRecord, ConfigFile, FleetHealthEntry,
    FleetHealthStatus, HealthReportParams, ProductAbilitiesRecord, ReadinessState, RegisterParams,
    ServiceHealthStatus, ThemePreset, UpdateSource, VerifiedPeer, is_valid_service_id,
    is_valid_topic_pattern,
};

/// Unique connection identifier assigned by the `kqueue` reactor.
pub type ConnId = u64;

/// Live product registration entry in the authoritative `Registry` table.
#[derive(Debug, Clone)]
pub struct RegisteredProduct {
    pub conn_id: ConnId,
    pub peer: VerifiedPeer,
    pub service_id: String,
    pub version: String,
    pub instance_id: Option<String>,
    pub direct_socket_path: Option<String>,
    pub capabilities: Vec<String>,
    pub abilities: AbilityManifest,
    pub registered_at: Instant,
}

/// Table 1: Live connected products (`service_id -> RegisteredProduct`).
#[derive(Debug, Default)]
pub struct Registry {
    by_service: BTreeMap<String, RegisteredProduct>,
    by_conn: HashMap<ConnId, String>,
}

impl Registry {
    /// Registers or updates a product for `conn_id`, rejecting hijacking of an active
    /// `service_id` owned by a different connection (`VERIFICATION.md` §3.4).
    pub fn register(
        &mut self,
        conn_id: ConnId,
        peer: VerifiedPeer,
        params: RegisterParams,
        instance_id: Option<String>,
        now: Instant,
    ) -> Result<RegisteredProduct, &'static str> {
        if let Some(existing) = self.by_service.get(&params.service_id)
            && existing.conn_id != conn_id
        {
            return Err("service_id is already registered by another active connection");
        }
        // If this connection previously registered a different service_id, clean it up.
        if let Some(prev_svc) = self.by_conn.get(&conn_id)
            && prev_svc != &params.service_id
        {
            let prev = prev_svc.clone();
            self.by_service.remove(&prev);
        }

        let record = RegisteredProduct {
            conn_id,
            peer,
            service_id: params.service_id.clone(),
            version: params.version,
            instance_id,
            direct_socket_path: params.direct_socket_path,
            capabilities: params.capabilities,
            abilities: params.abilities,
            registered_at: now,
        };
        self.by_conn.insert(conn_id, params.service_id.clone());
        self.by_service.insert(params.service_id, record.clone());
        Ok(record)
    }

    /// Removes any registration owned by `conn_id` on disconnect or `NOTE_EXIT`.
    pub fn unregister_conn(&mut self, conn_id: ConnId) -> Option<String> {
        let svc = self.by_conn.remove(&conn_id)?;
        self.by_service.remove(&svc);
        Some(svc)
    }

    /// Looks up a live product by `service_id`.
    #[must_use]
    pub fn get(&self, service_id: &str) -> Option<&RegisteredProduct> {
        self.by_service.get(service_id)
    }

    /// Looks up the `service_id` owned by `conn_id`.
    #[must_use]
    pub fn service_for_conn(&self, conn_id: ConnId) -> Option<&str> {
        self.by_conn.get(&conn_id).map(String::as_str)
    }

    /// Iterates all live registered products in deterministic `service_id` order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &RegisteredProduct)> {
        self.by_service.iter()
    }

    /// Returns all currently registered `OwO Mux` kernel `(pid, audit_token)` pairs (`OWOD.md` §4.2).
    #[must_use]
    pub fn registered_mux_peers(&self) -> Vec<(i32, AuditToken)> {
        self.by_service
            .get("mux")
            .map(|p| vec![(p.peer.pid, p.peer.audit_token)])
            .unwrap_or_default()
    }

    /// Returns all currently registered `OwO Mux` kernel PIDs (`OWOD.md` §4.2).
    #[must_use]
    pub fn registered_mux_pids(&self) -> Vec<i32> {
        self.by_service
            .get("mux")
            .map(|p| vec![p.peer.pid])
            .unwrap_or_default()
    }
}

/// Table 2: Latest `health.report` per `service_id`.
#[derive(Debug, Default)]
pub struct HealthTable {
    reports: BTreeMap<String, (HealthReportParams, Instant)>,
}

impl HealthTable {
    /// Records a `health.report` notification.
    pub fn update(&mut self, report: HealthReportParams, now: Instant) {
        self.reports
            .insert(report.service_id.clone(), (report, now));
    }

    /// Removes a service's live health entry on disconnect.
    pub fn remove(&mut self, service_id: &str) {
        self.reports.remove(service_id);
    }

    /// Builds the merged fleet health list (live registered services + synthesized `offline`
    /// entries for cached/stopped services).
    #[must_use]
    pub fn snapshot(
        &self,
        registry: &Registry,
        offline_services: &[String],
        filter_service: Option<&str>,
        now: Instant,
    ) -> Vec<FleetHealthEntry> {
        let mut seen = HashSet::new();
        let mut entries = Vec::new();

        for (service_id, prod) in registry.iter() {
            if let Some(filter) = filter_service
                && filter != service_id
            {
                continue;
            }
            seen.insert(service_id.clone());
            if let Some((rep, reported_at)) = self.reports.get(service_id) {
                let age_ms = now.saturating_duration_since(*reported_at).as_millis() as u64;
                entries.push(FleetHealthEntry {
                    service_id: service_id.clone(),
                    status: match rep.status {
                        ServiceHealthStatus::Starting => FleetHealthStatus::Starting,
                        ServiceHealthStatus::Healthy => FleetHealthStatus::Healthy,
                        ServiceHealthStatus::Degraded => FleetHealthStatus::Degraded,
                        ServiceHealthStatus::Error => FleetHealthStatus::Error,
                        ServiceHealthStatus::Stopping => FleetHealthStatus::Stopping,
                        _ => FleetHealthStatus::Degraded,
                    },
                    version: rep.version.clone(),
                    uptime_secs: rep.uptime_secs,
                    heartbeat_age_ms: Some(rep.heartbeat_age_ms.unwrap_or(age_ms)),
                    ui_hang_count: rep.ui_hang_count,
                    subsystems: rep.subsystems.clone(),
                    last_error: rep.last_error.clone(),
                });
            } else {
                entries.push(FleetHealthEntry {
                    service_id: service_id.clone(),
                    status: FleetHealthStatus::Healthy,
                    version: prod.version.clone(),
                    uptime_secs: now.saturating_duration_since(prod.registered_at).as_secs(),
                    heartbeat_age_ms: Some(0),
                    ui_hang_count: None,
                    subsystems: Vec::new(),
                    last_error: None,
                });
            }
        }

        for svc in offline_services {
            if seen.contains(svc) {
                continue;
            }
            if let Some(filter) = filter_service
                && filter != svc
            {
                continue;
            }
            entries.push(FleetHealthEntry {
                service_id: svc.clone(),
                status: FleetHealthStatus::Offline,
                version: "0.0.0".into(),
                uptime_secs: 0,
                heartbeat_age_ms: None,
                ui_hang_count: None,
                subsystems: Vec::new(),
                last_error: None,
            });
        }

        entries
    }
}

/// Echo-suppression fingerprint `(ino, mtime_sec, mtime_nsec, blake3_hex)` (`OWOD.md` §2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEchoFingerprint {
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub blake3_hex: String,
}

/// Table 3: Monotonic `config_rev`, per-file BLAKE3 echo suppression, and active theme preset.
#[derive(Debug)]
pub struct ConfigGeneration {
    pub config_rev: u64,
    pub theme_preset: ThemePreset,
    pub accent_hex: Option<String>,
    pub follow_system: bool,
    fingerprints: HashMap<ConfigFile, FileEchoFingerprint>,
}

impl Default for ConfigGeneration {
    fn default() -> Self {
        Self {
            config_rev: 1,
            theme_preset: ThemePreset::OwoBrass,
            accent_hex: None,
            follow_system: false,
            fingerprints: HashMap::new(),
        }
    }
}

impl ConfigGeneration {
    /// Increments `config_rev` and records the new theme preset.
    pub fn apply_theme(
        &mut self,
        preset: ThemePreset,
        follow_system: Option<bool>,
        accent_hex: Option<String>,
    ) -> u64 {
        self.config_rev = self.config_rev.saturating_add(1);
        self.theme_preset = preset;
        if let Some(follow) = follow_system {
            self.follow_system = follow;
        }
        if accent_hex.is_some() {
            self.accent_hex = accent_hex;
        }
        self.config_rev
    }

    /// Scans `config_dir` for real (non-echo) changes across canonical OwO TOML files.
    ///
    /// Returns `(ConfigFile, generation, blake3_hex)` for every file whose `(ino, mtime, blake3)`
    /// changed since the last scan.
    pub fn scan_dir_changes(&mut self, config_dir: &Path) -> Vec<(ConfigFile, u64, String)> {
        let mappings: [(ConfigFile, OwoConfigFile); 8] = [
            (ConfigFile::OwoToml, OwoConfigFile::Owo),
            (ConfigFile::MuxToml, OwoConfigFile::Mux),
            (ConfigFile::SpeakToml, OwoConfigFile::Speak),
            (ConfigFile::HardwareToml, OwoConfigFile::Hardware),
            (ConfigFile::MacrosToml, OwoConfigFile::Macros),
            (ConfigFile::PrintToml, OwoConfigFile::Print),
            (ConfigFile::MakerToml, OwoConfigFile::Maker),
            (ConfigFile::McpPolicyToml, OwoConfigFile::McpPolicy),
        ];

        let mut changed = Vec::new();
        for (ctl_file, cfg_file) in mappings {
            let path = config_dir.join(cfg_file.filename());
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Ok((content, _)) = read_secure_string(&path) else {
                continue;
            };
            let blake3_hex = blake3::hash(content.as_bytes()).to_hex().to_string();
            let fp = FileEchoFingerprint {
                ino: meta.ino(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                blake3_hex: blake3_hex.clone(),
            };
            if self.fingerprints.get(&ctl_file) != Some(&fp) {
                let is_initial = !self.fingerprints.contains_key(&ctl_file);
                self.fingerprints.insert(ctl_file, fp);
                if !is_initial {
                    self.config_rev = self.config_rev.saturating_add(1);
                    changed.push((ctl_file, self.config_rev, blake3_hex));
                }
            }
        }
        changed
    }
}

/// Table 4: Zone B1 zero-network update inventory and live per-service readiness.
#[derive(Debug, Default)]
pub struct UpdateInventory {
    components: BTreeMap<String, ComponentUpdateRecord>,
}

impl UpdateInventory {
    /// Ensures a registered product is present in the inventory with its current version.
    pub fn upsert_registered(&mut self, service_id: &str, version: &str) {
        let entry = self
            .components
            .entry(service_id.to_owned())
            .or_insert_with(|| ComponentUpdateRecord {
                service_id: service_id.to_owned(),
                installed_version: version.to_owned(),
                available_version: None,
                checked_at_unix_ms: None,
                source: UpdateSource::None,
                readiness: ReadinessState::Ready,
                busy_reason: None,
            });
        entry.installed_version = version.to_owned();
    }

    /// Updates a product's live readiness (`ready` | `busy` | `draining`).
    pub fn set_readiness(
        &mut self,
        service_id: &str,
        readiness: ReadinessState,
        busy_reason: Option<String>,
    ) {
        let entry = self
            .components
            .entry(service_id.to_owned())
            .or_insert_with(|| ComponentUpdateRecord {
                service_id: service_id.to_owned(),
                installed_version: "0.0.0".into(),
                available_version: None,
                checked_at_unix_ms: None,
                source: UpdateSource::None,
                readiness,
                busy_reason: busy_reason.clone(),
            });
        entry.readiness = readiness;
        entry.busy_reason = busy_reason;
    }

    /// Records the result of an explicit update check.
    pub fn set_available(
        &mut self,
        service_id: &str,
        available_version: Option<String>,
        source: UpdateSource,
        checked_at_unix_ms: u64,
    ) {
        if let Some(entry) = self.components.get_mut(service_id) {
            entry.available_version = available_version;
            entry.source = source;
            entry.checked_at_unix_ms = Some(checked_at_unix_ms);
        }
    }

    /// Returns a component record by `service_id`.
    #[must_use]
    pub fn get(&self, service_id: &str) -> Option<&ComponentUpdateRecord> {
        self.components.get(service_id)
    }

    /// Returns all inventory records in deterministic order.
    #[must_use]
    pub fn list(&self, filter_service: Option<&str>) -> Vec<ComponentUpdateRecord> {
        self.components
            .values()
            .filter(|c| filter_service.is_none_or(|f| f == c.service_id))
            .cloned()
            .collect()
    }
}

/// Table 5: Allowlisted topic subscriptions per connection (`SPEC.md` §6.7).
#[derive(Debug, Default)]
pub struct EventBus {
    subscriptions: HashMap<ConnId, BTreeMap<String, ()>>,
    next_seq: u64,
}

impl EventBus {
    /// Subscribes `conn_id` to `topics` (validated allowlisted patterns) and returns all active topics.
    pub fn subscribe(&mut self, conn_id: ConnId, topics: &[String]) -> Vec<String> {
        let set = self.subscriptions.entry(conn_id).or_default();
        for topic in topics {
            if is_valid_topic_pattern(topic) {
                set.insert(topic.clone(), ());
            }
        }
        set.keys().cloned().collect()
    }

    /// Unsubscribes `conn_id` from `topics` and returns remaining active topics.
    pub fn unsubscribe(&mut self, conn_id: ConnId, topics: &[String]) -> Vec<String> {
        let Some(set) = self.subscriptions.get_mut(&conn_id) else {
            return Vec::new();
        };
        for topic in topics {
            set.remove(topic);
        }
        set.keys().cloned().collect()
    }

    /// Removes all subscriptions for `conn_id` on disconnect.
    pub fn remove_conn(&mut self, conn_id: ConnId) {
        self.subscriptions.remove(&conn_id);
    }

    /// Allocates the next monotonic event sequence number.
    pub fn next_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    /// Returns all `ConnId`s whose subscription patterns match `topic`.
    #[must_use]
    pub fn matching_subscribers(&self, topic: &str) -> Vec<ConnId> {
        self.subscriptions
            .iter()
            .filter_map(|(&conn_id, patterns)| {
                if patterns.keys().any(|pat| topic_matches(pat, topic)) {
                    Some(conn_id)
                } else {
                    None
                }
            })
            .collect()
    }
}

/// Matches a topic pattern (exact or trailing `.*` wildcard) against a concrete event topic.
#[must_use]
pub fn topic_matches(pattern: &str, topic: &str) -> bool {
    if pattern == topic {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return topic.starts_with(prefix) && topic.as_bytes().get(prefix.len()) == Some(&b'.');
    }
    false
}

/// Atomic `0600` offline ability cache at `<runtime_dir>/cache/abilities/<service_id>.json`.
#[derive(Debug, Clone)]
pub struct AbilityCache {
    cache_dir: PathBuf,
}

impl AbilityCache {
    /// Creates an ability cache rooted at `<runtime_dir>/cache/abilities/`.
    #[must_use]
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            cache_dir: runtime_dir.join("cache").join("abilities"),
        }
    }

    /// Atomically writes a product's offline manifest (`online: false`, `pid: None`) at mode `0600`.
    pub fn write_product(&self, prod: &RegisteredProduct) -> Result<(), String> {
        if !is_valid_service_id(&prod.service_id) {
            return Err("invalid service_id".into());
        }
        ensure_secure_dir(&self.cache_dir).map_err(|e| e.to_string())?;
        let offline_record = ProductAbilitiesRecord {
            service_id: prod.service_id.clone(),
            online: false,
            version: prod.version.clone(),
            pid: None,
            capabilities: prod.capabilities.clone(),
            abilities: prod.abilities.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&offline_record).map_err(|e| e.to_string())?;
        let path = self.cache_dir.join(format!("{}.json", prod.service_id));
        write_atomic_secure(&path, &bytes)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Reads all valid `0600` non-symlink cached manifests from disk (`online: false`, `pid: None`).
    #[must_use]
    pub fn read_all(&self) -> Vec<ProductAbilitiesRecord> {
        let Ok(entries) = fs::read_dir(&self.cache_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok((raw, _)) = read_secure_string(&path) else {
                continue;
            };
            let Ok(mut record) = serde_json::from_str::<ProductAbilitiesRecord>(&raw) else {
                continue;
            };
            record.online = false;
            record.pid = None;
            if record.validate().is_ok() {
                out.push(record);
            }
        }
        out.sort_by(|a, b| a.service_id.cmp(&b.service_id));
        out
    }

    /// Returns cached offline `service_id`s for synthesizing `offline` entries in `health.get`.
    #[must_use]
    pub fn cached_service_ids(&self) -> Vec<String> {
        self.read_all().into_iter().map(|r| r.service_id).collect()
    }
}

/// Returns current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_matches_exact_and_wildcard() {
        assert!(topic_matches("speak.*", "speak.dictation.state"));
        assert!(topic_matches(
            "mux.session.attention",
            "mux.session.attention"
        ));
        assert!(!topic_matches("speak.*", "speaker.state"));
        assert!(!topic_matches("print.job.state", "print.job.done"));
    }

    #[test]
    fn ability_cache_round_trips_0600_and_forces_offline_without_pid() {
        let dir = owo_ctl::darwin_user_temp_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("owo-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cache = AbilityCache::new(&dir);
        let prod = RegisteredProduct {
            conn_id: 1,
            peer: VerifiedPeer {
                euid: 501,
                egid: 20,
                pid: 4242,
                pidversion: 1,
                audit_token: [1; 8],
                code_signing: None,
                origin: owo_ctl::CallerOrigin::Product("speak".into()),
            },
            service_id: "speak".into(),
            version: "0.2.0".into(),
            instance_id: None,
            direct_socket_path: None,
            capabilities: vec!["events".into()],
            abilities: AbilityManifest::default(),
            registered_at: Instant::now(),
        };
        assert!(cache.write_product(&prod).is_ok());
        let records = cache.read_all();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].service_id, "speak");
        assert!(!records[0].online);
        assert!(records[0].pid.is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
