//! Six authoritative in-memory hub tables (`OWOD.md` §3.1) plus atomic `0600` offline
//! ability cache (`~/Library/Application Support/owo/cache/abilities/<service_id>.json`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use owo_config::{DiscoveredManifest, ensure_secure_dir, read_secure_string, write_atomic_secure};
use owo_ctl::{
    AbilityManifest, AuditToken, CallerOrigin, ComponentUpdateRecord, ErrorCode, ErrorObject,
    FleetHealthEntry, FleetHealthStatus, HealthReportParams, ProductAbilitiesRecord,
    ProtocolCompat, ProtocolTransport, ProtocolVersion, ReadinessState, RegisterParams,
    ServiceHealthStatus, StateDeltaParams, StateEntry, SummaryState, ThemePreset, UpdateSource,
    VerifiedPeer, classify_compat, is_valid_config_file, is_valid_service_id,
    is_valid_topic_pattern,
};
use serde_json::{Map, Value};

/// Unique connection identifier assigned by the `kqueue` reactor.
pub type ConnId = u64;

/// Negotiated `owo-ctl` protocol metadata captured during a peer's `hello` handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerProtocolMeta {
    pub peer_protocol_version: Option<String>,
    pub negotiated_protocol_version: Option<String>,
    pub protocol_compat: ProtocolCompat,
}

/// Live product registration entry in the authoritative `Registry` table.
#[derive(Debug, Clone)]
pub struct RegisteredProduct {
    pub conn_id: ConnId,
    pub peer: VerifiedPeer,
    pub service_id: String,
    pub version: String,
    pub instance_id: Option<String>,
    pub protocol_version: Option<String>,
    pub negotiated_protocol_version: Option<String>,
    pub protocol_compat: ProtocolCompat,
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
        protocol: PeerProtocolMeta,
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
            protocol_version: protocol.peer_protocol_version,
            negotiated_protocol_version: protocol.negotiated_protocol_version,
            protocol_compat: protocol.protocol_compat,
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
    /// entries for cached/stopped services and discovered manifests).
    #[must_use]
    pub fn snapshot(
        &self,
        registry: &Registry,
        offline_cached: &[ProductAbilitiesRecord],
        discovered_manifests: &BTreeMap<String, DiscoveredManifest>,
        server_versions: (ProtocolVersion, ProtocolVersion),
        filter_service: Option<&str>,
        now: Instant,
    ) -> Vec<FleetHealthEntry> {
        let (server_version, server_min_version) = server_versions;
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
                    protocol_version: prod.protocol_version.clone(),
                    negotiated_protocol_version: prod.negotiated_protocol_version.clone(),
                    transport: Some(ProtocolTransport::Owod),
                    protocol_compat: Some(prod.protocol_compat),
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
                    protocol_version: prod.protocol_version.clone(),
                    negotiated_protocol_version: prod.negotiated_protocol_version.clone(),
                    transport: Some(ProtocolTransport::Owod),
                    protocol_compat: Some(prod.protocol_compat),
                    uptime_secs: now.saturating_duration_since(prod.registered_at).as_secs(),
                    heartbeat_age_ms: Some(0),
                    ui_hang_count: None,
                    subsystems: Vec::new(),
                    last_error: None,
                });
            }
        }

        let mut offline_by_id: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
        for cached in offline_cached {
            offline_by_id.insert(
                cached.service_id.clone(),
                (cached.version.clone(), cached.protocol_version.clone()),
            );
        }
        for (svc_id, disc) in discovered_manifests {
            let entry = offline_by_id
                .entry(svc_id.clone())
                .or_insert_with(|| ("0.0.0".to_owned(), None));
            if disc.manifest.protocol_version.is_some() {
                entry.1 = disc.manifest.protocol_version.clone();
            }
        }

        for (svc, (version, protocol_version)) in offline_by_id {
            if seen.contains(&svc) {
                continue;
            }
            if let Some(filter) = filter_service
                && filter != svc
            {
                continue;
            }
            let compat = classify_compat(
                protocol_version.as_deref(),
                server_version,
                server_min_version,
            );
            entries.push(FleetHealthEntry {
                service_id: svc,
                status: FleetHealthStatus::Offline,
                version,
                protocol_version,
                negotiated_protocol_version: None,
                transport: Some(ProtocolTransport::Offline),
                protocol_compat: Some(compat),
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

/// Tracked state for one config file in `ConfigGeneration`.
#[derive(Debug, Clone)]
struct TrackedConfigFile {
    fingerprint: FileEchoFingerprint,
    generation: u64,
    top_level_keys: BTreeMap<String, String>,
}

/// Change notification emitted by [`ConfigGeneration::scan_dir_changes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFileChange {
    pub file: String,
    pub generation: u64,
    pub blake3: String,
    pub changed_keys: Vec<String>,
}

/// Table 3: Monotonic `config_rev`, per-file BLAKE3 echo suppression, and active theme preset.
#[derive(Debug)]
pub struct ConfigGeneration {
    pub config_rev: u64,
    pub theme_preset: ThemePreset,
    pub accent_hex: Option<String>,
    pub follow_system: bool,
    files: HashMap<String, TrackedConfigFile>,
}

impl Default for ConfigGeneration {
    fn default() -> Self {
        Self {
            config_rev: 1,
            theme_preset: ThemePreset::OwoBrass,
            accent_hex: None,
            follow_system: false,
            files: HashMap::new(),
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

    /// Returns tracked `(generation, blake3_hex)` for `filename` if known.
    #[must_use]
    pub fn file_meta(&self, filename: &str) -> Option<(u64, &str)> {
        self.files
            .get(filename)
            .map(|t| (t.generation, t.fingerprint.blake3_hex.as_str()))
    }

    /// Primes initial fingerprints for existing `*.toml` files without emitting change events.
    pub fn prime_dir(&mut self, config_dir: &Path) {
        let _ = self.scan_dir_inner(config_dir, true);
    }

    /// Scans `config_dir` for real (non-echo) changes across valid `*.toml` config files.
    ///
    /// Returns a [`ConfigFileChange`] for every file created or modified since priming whose
    /// content hash changed, and prunes deleted files from the tracked table.
    pub fn scan_dir_changes(&mut self, config_dir: &Path) -> Vec<ConfigFileChange> {
        self.scan_dir_inner(config_dir, false)
    }

    fn scan_dir_inner(&mut self, config_dir: &Path, priming: bool) -> Vec<ConfigFileChange> {
        let Ok(entries) = fs::read_dir(config_dir) else {
            return Vec::new();
        };
        let mut filenames: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|name| is_valid_config_file(name))
            .collect();
        filenames.sort();

        let present: HashSet<&str> = filenames.iter().map(String::as_str).collect();
        self.files.retain(|k, _| present.contains(k.as_str()));

        let mut changed = Vec::new();
        for filename in filenames {
            let path = config_dir.join(&filename);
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
            let new_keys = extract_toml_top_keys(&content);

            if let Some(prev) = self.files.get(&filename) {
                if prev.fingerprint == fp {
                    continue;
                }
                let content_changed = prev.fingerprint.blake3_hex != fp.blake3_hex;
                let changed_keys = diff_top_keys(&prev.top_level_keys, &new_keys);
                let next_gen = if content_changed {
                    self.config_rev = self.config_rev.saturating_add(1);
                    self.config_rev
                } else {
                    prev.generation
                };
                self.files.insert(
                    filename.clone(),
                    TrackedConfigFile {
                        fingerprint: fp,
                        generation: next_gen,
                        top_level_keys: new_keys,
                    },
                );
                if content_changed && !priming {
                    changed.push(ConfigFileChange {
                        file: filename,
                        generation: next_gen,
                        blake3: blake3_hex,
                        changed_keys,
                    });
                }
            } else {
                let next_gen = if priming {
                    self.config_rev
                } else {
                    self.config_rev = self.config_rev.saturating_add(1);
                    self.config_rev
                };
                let changed_keys: Vec<String> = new_keys.keys().take(128).cloned().collect();
                self.files.insert(
                    filename.clone(),
                    TrackedConfigFile {
                        fingerprint: fp,
                        generation: next_gen,
                        top_level_keys: new_keys,
                    },
                );
                if !priming {
                    changed.push(ConfigFileChange {
                        file: filename,
                        generation: next_gen,
                        blake3: blake3_hex,
                        changed_keys,
                    });
                }
            }
        }
        changed
    }
}

fn extract_toml_top_keys(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(doc) = content.parse::<toml_edit::DocumentMut>() else {
        return map;
    };
    for (k, item) in doc.as_table() {
        map.insert(k.to_owned(), item.to_string());
    }
    map
}

fn diff_top_keys(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) -> Vec<String> {
    let mut keys = Vec::new();
    for (k, v) in new {
        if old.get(k) != Some(v) {
            keys.push(k.clone());
        }
    }
    for k in old.keys() {
        if !new.contains_key(k) {
            keys.push(k.clone());
        }
    }
    keys.sort();
    keys.truncate(128);
    keys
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

#[derive(Debug, Clone)]
struct EventSubscription {
    origin: CallerOrigin,
    pid: i32,
    patterns: BTreeMap<String, ()>,
}

/// Table 5: Allowlisted topic subscriptions per connection (`SPEC.md` §6.7).
#[derive(Debug, Default)]
pub struct EventBus {
    subscriptions: HashMap<ConnId, EventSubscription>,
    next_seq: u64,
}

impl EventBus {
    /// Subscribes `conn_id` to `topics` (validated allowlisted patterns) and returns all active topics.
    pub fn subscribe(
        &mut self,
        conn_id: ConnId,
        origin: CallerOrigin,
        pid: i32,
        topics: &[String],
    ) -> Vec<String> {
        let entry = self
            .subscriptions
            .entry(conn_id)
            .or_insert_with(|| EventSubscription {
                origin: origin.clone(),
                pid,
                patterns: BTreeMap::new(),
            });
        entry.origin = origin;
        entry.pid = pid;
        for topic in topics {
            if is_valid_topic_pattern(topic) {
                entry.patterns.insert(topic.clone(), ());
            }
        }
        entry.patterns.keys().cloned().collect()
    }

    /// Unsubscribes `conn_id` from `topics` and returns remaining active topics.
    pub fn unsubscribe(&mut self, conn_id: ConnId, topics: &[String]) -> Vec<String> {
        let Some(entry) = self.subscriptions.get_mut(&conn_id) else {
            return Vec::new();
        };
        for topic in topics {
            entry.patterns.remove(topic);
        }
        entry.patterns.keys().cloned().collect()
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
        self.matching_subscribers_filtered(topic, |_, _| true)
    }

    /// Returns all `ConnId`s whose subscription patterns match `topic` AND pass `allow_subscriber`.
    #[must_use]
    pub fn matching_subscribers_filtered<F>(
        &self,
        topic: &str,
        mut allow_subscriber: F,
    ) -> Vec<ConnId>
    where
        F: FnMut(&CallerOrigin, i32) -> bool,
    {
        self.subscriptions
            .iter()
            .filter_map(|(&conn_id, sub)| {
                if sub.patterns.keys().any(|pat| topic_matches(pat, topic))
                    && allow_subscriber(&sub.origin, sub.pid)
                {
                    Some(conn_id)
                } else {
                    None
                }
            })
            .collect()
    }
}

/// Maximum retained `StateTable` keys per registered service (`OWOD.md` §3.1).
pub const MAX_STATE_KEYS_PER_SERVICE: usize = 64;

/// Maximum retained `StateTable` entries globally (matches `state.schema.json` `maxItems: 256`).
pub const MAX_STATE_TOTAL_ENTRIES: usize = 256;

/// Maximum distinct `state.watch` filters retained per connection.
pub const MAX_WATCH_FILTERS_PER_CONN: usize = 64;

/// Filter criteria for a `state.watch` subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateWatchFilter {
    pub service_id: Option<String>,
    pub key: Option<String>,
}

impl StateWatchFilter {
    #[must_use]
    fn matches(&self, service_id: &str, key: &str) -> bool {
        self.service_id.as_deref().is_none_or(|s| s == service_id)
            && self.key.as_deref().is_none_or(|k| k == key)
    }
}

#[derive(Debug, Clone)]
struct StateWatcher {
    origin: CallerOrigin,
    pid: i32,
    filters: Vec<StateWatchFilter>,
}

/// Table 6: Authoritative in-memory Brokered Logical Store (`StateTable`, `OWOD.md` §3.1).
///
/// Keyed by `(service_id, key)`, storing bounded JSON metadata payloads, standardized 6-state
/// `SummaryState`, monotonic revision (`rev`), and `updated_at_unix_ms`. All entries for a
/// `service_id` are auto-cleared on disconnect or `EVFILT_PROC` `NOTE_EXIT`.
#[derive(Debug, Default)]
pub struct StateTable {
    entries: BTreeMap<(String, String), StateEntry>,
    watchers: HashMap<ConnId, StateWatcher>,
    rev: u64,
}

impl StateTable {
    /// Returns the current monotonic `StateTable` revision.
    #[must_use]
    pub const fn rev(&self) -> u64 {
        self.rev
    }

    /// Returns total number of retained entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no state entries are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Upserts a validated state entry for `(service_id, key)`, enforcing per-service and global
    /// entry caps, advancing `rev`, and returning the corresponding `StateDeltaParams`.
    pub fn publish(
        &mut self,
        service_id: String,
        key: String,
        summary_state: Option<SummaryState>,
        payload: Map<String, Value>,
        updated_at_unix_ms: u64,
    ) -> Result<(u64, StateDeltaParams), ErrorObject> {
        let map_key = (service_id.clone(), key.clone());
        let is_new = !self.entries.contains_key(&map_key);
        if is_new {
            let service_count = self
                .entries
                .keys()
                .filter(|(svc, _)| svc == &service_id)
                .count();
            if service_count >= MAX_STATE_KEYS_PER_SERVICE {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    format!(
                        "service '{service_id}' exceeded maximum state keys ({MAX_STATE_KEYS_PER_SERVICE})"
                    ),
                ));
            }
            if self.entries.len() >= MAX_STATE_TOTAL_ENTRIES {
                return Err(ErrorObject::new(
                    ErrorCode::Unavailable,
                    format!("StateTable global capacity ({MAX_STATE_TOTAL_ENTRIES}) reached"),
                ));
            }
        }

        self.rev = self.rev.saturating_add(1);
        let entry = StateEntry {
            service_id: service_id.clone(),
            key: key.clone(),
            summary_state,
            payload: payload.clone(),
            updated_at_unix_ms,
        };
        self.entries.insert(map_key, entry);

        let delta = StateDeltaParams {
            service_id,
            key,
            removed: false,
            summary_state,
            payload: Some(payload),
            updated_at_unix_ms,
        };
        Ok((self.rev, delta))
    }

    /// Removes a single `(service_id, key)` entry (tombstone), advancing `rev` if present.
    pub fn remove_key(
        &mut self,
        service_id: &str,
        key: &str,
        updated_at_unix_ms: u64,
    ) -> Option<(u64, StateDeltaParams)> {
        self.entries
            .remove(&(service_id.to_owned(), key.to_owned()))?;
        self.rev = self.rev.saturating_add(1);
        Some((
            self.rev,
            StateDeltaParams {
                service_id: service_id.to_owned(),
                key: key.to_owned(),
                removed: true,
                summary_state: None,
                payload: None,
                updated_at_unix_ms,
            },
        ))
    }

    /// Clears all entries owned by `service_id` (on disconnect or `EVFILT_PROC` `NOTE_EXIT`),
    /// returning one `removed: true` `StateDeltaParams` per cleared key in deterministic order.
    pub fn clear_service(
        &mut self,
        service_id: &str,
        updated_at_unix_ms: u64,
    ) -> Vec<StateDeltaParams> {
        let keys: Vec<(String, String)> = self
            .entries
            .keys()
            .filter(|(svc, _)| svc == service_id)
            .cloned()
            .collect();
        let mut deltas = Vec::with_capacity(keys.len());
        for (svc, key) in keys {
            if self.entries.remove(&(svc.clone(), key.clone())).is_some() {
                self.rev = self.rev.saturating_add(1);
                deltas.push(StateDeltaParams {
                    service_id: svc,
                    key,
                    removed: true,
                    summary_state: None,
                    payload: None,
                    updated_at_unix_ms,
                });
            }
        }
        deltas
    }

    /// Returns a policy-filtered deterministic snapshot of retained entries.
    #[must_use]
    pub fn snapshot<F>(
        &self,
        service_id: Option<&str>,
        key: Option<&str>,
        mut allow_service: F,
    ) -> Vec<StateEntry>
    where
        F: FnMut(&str) -> bool,
    {
        self.entries
            .values()
            .filter(|e| service_id.is_none_or(|s| s == e.service_id))
            .filter(|e| key.is_none_or(|k| k == e.key))
            .filter(|e| allow_service(&e.service_id))
            .take(MAX_STATE_TOTAL_ENTRIES)
            .cloned()
            .collect()
    }

    /// Registers a `state.watch` filter for `conn_id`, bounded at [`MAX_WATCH_FILTERS_PER_CONN`].
    pub fn add_watch(
        &mut self,
        conn_id: ConnId,
        origin: CallerOrigin,
        pid: i32,
        filter: StateWatchFilter,
    ) -> Result<(), ErrorObject> {
        let entry = self
            .watchers
            .entry(conn_id)
            .or_insert_with(|| StateWatcher {
                origin: origin.clone(),
                pid,
                filters: Vec::new(),
            });
        entry.origin = origin;
        entry.pid = pid;
        if !entry.filters.contains(&filter) {
            if entry.filters.len() >= MAX_WATCH_FILTERS_PER_CONN {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    format!(
                        "maximum state.watch filters per connection ({MAX_WATCH_FILTERS_PER_CONN}) exceeded"
                    ),
                ));
            }
            entry.filters.push(filter);
        }
        Ok(())
    }

    /// Removes all `state.watch` subscriptions owned by `conn_id` on disconnect.
    pub fn remove_conn(&mut self, conn_id: ConnId) {
        self.watchers.remove(&conn_id);
    }

    /// Returns all watching `ConnId`s matching `(service_id, key)` that pass `allow_watcher`.
    #[must_use]
    pub fn matching_watchers<F>(
        &self,
        service_id: &str,
        key: &str,
        mut allow_watcher: F,
    ) -> Vec<ConnId>
    where
        F: FnMut(&CallerOrigin, i32, &str) -> bool,
    {
        self.watchers
            .iter()
            .filter_map(|(&conn_id, watcher)| {
                if watcher.filters.iter().any(|f| f.matches(service_id, key))
                    && allow_watcher(&watcher.origin, watcher.pid, service_id)
                {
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
            protocol_version: prod.protocol_version.clone(),
            negotiated_protocol_version: prod.negotiated_protocol_version.clone(),
            transport: Some(ProtocolTransport::Offline),
            protocol_compat: Some(prod.protocol_compat),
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
            protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
            negotiated_protocol_version: Some(owo_ctl::PROTOCOL_VERSION_STR.into()),
            protocol_compat: ProtocolCompat::Current,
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

    #[test]
    fn state_table_publish_overwrite_tombstone_rev_and_clear_service() {
        let mut table = StateTable::default();
        assert_eq!(table.rev(), 0);
        assert!(table.is_empty());

        let mut p1 = Map::new();
        p1.insert("model".into(), Value::String("whisper".into()));
        let res1 = table.publish(
            "speak".into(),
            "summary".into(),
            Some(SummaryState::Working),
            p1,
            100,
        );
        assert!(res1.is_ok());
        if let Ok((rev, delta)) = res1 {
            assert_eq!(rev, 1);
            assert!(!delta.removed);
            assert_eq!(delta.summary_state, Some(SummaryState::Working));
        }

        // Overwriting the same key advances rev without increasing entry count.
        let mut p2 = Map::new();
        p2.insert("model".into(), Value::String("parakeet".into()));
        let res2 = table.publish(
            "speak".into(),
            "summary".into(),
            Some(SummaryState::Idle),
            p2,
            200,
        );
        assert!(res2.is_ok());
        assert_eq!(table.rev(), 2);
        assert_eq!(table.len(), 1);

        // Publish a second key, then tombstone the first.
        let _ = table.publish("speak".into(), "mic".into(), None, Map::new(), 250);
        assert_eq!(table.len(), 2);
        let removed = table.remove_key("speak", "summary", 300);
        assert!(removed.is_some());
        if let Some((rev, delta)) = removed {
            assert_eq!(rev, 4);
            assert!(delta.removed);
            assert!(delta.payload.is_none());
        }
        assert_eq!(table.len(), 1);

        // Clear remaining entries for service on disconnect/NOTE_EXIT.
        let cleared = table.clear_service("speak", 400);
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].key, "mic");
        assert!(cleared[0].removed);
        assert!(table.is_empty());
        assert_eq!(table.rev(), 5);
    }

    #[test]
    fn state_table_enforces_per_service_and_global_bounds() {
        let mut table = StateTable::default();
        for i in 0..MAX_STATE_KEYS_PER_SERVICE {
            let res = table.publish(
                "speak".into(),
                format!("k{i}"),
                Some(SummaryState::Idle),
                Map::new(),
                100 + i as u64,
            );
            assert!(res.is_ok());
        }
        // 65th distinct key for same service is rejected.
        let overflow = table.publish(
            "speak".into(),
            "k_overflow".into(),
            Some(SummaryState::Idle),
            Map::new(),
            999,
        );
        assert!(overflow.is_err());
        // Updating an existing key still succeeds at capacity.
        let update_ok = table.publish(
            "speak".into(),
            "k0".into(),
            Some(SummaryState::Working),
            Map::new(),
            1000,
        );
        assert!(update_ok.is_ok());
    }

    #[test]
    fn state_table_watchers_filter_by_service_key_and_policy() {
        let mut table = StateTable::default();
        assert!(
            table
                .add_watch(
                    1,
                    CallerOrigin::HumanUi,
                    1001,
                    StateWatchFilter {
                        service_id: None,
                        key: None,
                    },
                )
                .is_ok()
        );
        assert!(
            table
                .add_watch(
                    2,
                    CallerOrigin::AgentMcp,
                    1002,
                    StateWatchFilter {
                        service_id: Some("speak".into()),
                        key: None,
                    },
                )
                .is_ok()
        );
        assert!(
            table
                .add_watch(
                    3,
                    CallerOrigin::LocalCli,
                    1003,
                    StateWatchFilter {
                        service_id: Some("mux".into()),
                        key: Some("summary".into()),
                    },
                )
                .is_ok()
        );

        // Policy hides `speak` from AgentMcp (`conn_id 2`).
        let mut matched = table.matching_watchers("speak", "summary", |origin, _pid, svc| {
            !(*origin == CallerOrigin::AgentMcp && svc == "speak")
        });
        matched.sort_unstable();
        assert_eq!(matched, vec![1]);

        let mut matched_mux = table.matching_watchers("mux", "summary", |_, _, _| true);
        matched_mux.sort_unstable();
        assert_eq!(matched_mux, vec![1, 3]);
    }
}
