//! Centralized `[logging]` state propagation and live `owo_ctl::logging` reload for `owod`
//! (`policies/logging.md`).

use std::collections::HashSet;
use std::sync::Arc;

use owo_config::{LkgConfigStore, LoggingConfig, McpPolicyConfig};
use owo_ctl::{CallerOrigin, LogLevel, OwoLogger};
use serde_json::{Map, Value, json};

use crate::limits::EventCoalesceKey;
use crate::router::{HubRouter, RouteAction, is_peer_visible_for_service};
use crate::state::{ConfigFileChange, ConnId, StateTable, now_unix_ms};

/// Resolves the configured log level for `owod` (`logging.services.control` ->
/// `logging.services.owod` -> `logging.level` -> `info`). `OWO_LOG` precedence is enforced
/// automatically by [`OwoLogger::effective_level`].
#[must_use]
pub fn resolve_owod_log_level(logging: &LoggingConfig) -> LogLevel {
    let raw = logging
        .services
        .get("control")
        .or_else(|| logging.services.get("owod"))
        .map(String::as_str)
        .unwrap_or(logging.level.as_str());
    raw.parse::<LogLevel>().unwrap_or(LogLevel::Info)
}

pub(crate) fn logging_state_payload(logging: &LoggingConfig) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("level".into(), Value::String(logging.level.clone()));
    let services_obj: Map<String, Value> = logging
        .services
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    map.insert("services".into(), Value::Object(services_obj));
    map.insert(
        "max_file_mb".into(),
        Value::Number(serde_json::Number::from(logging.max_file_mb)),
    );
    map.insert(
        "max_rotated_files".into(),
        Value::Number(serde_json::Number::from(logging.max_rotated_files)),
    );
    map
}

pub(crate) fn publish_initial_logging_state(
    state_table: &mut StateTable,
    config_store: &LkgConfigStore,
) {
    let initial_logging = config_store
        .current()
        .map(|eff| eff.logging.clone())
        .unwrap_or_default();
    if let Err(err) = state_table.publish(
        "control".into(),
        "logging".into(),
        None,
        logging_state_payload(&initial_logging),
        now_unix_ms(),
    ) {
        eprintln!(
            "owod: failed to publish initial logging state: {}",
            err.message
        );
    }
    if let Some(global_logger) = OwoLogger::global() {
        global_logger.set_level(resolve_owod_log_level(&initial_logging));
    }
}

impl HubRouter {
    /// Attaches an explicit [`OwoLogger`] (useful for isolated tests) and applies the current
    /// `[logging]` level immediately.
    #[must_use]
    pub fn with_logger(mut self, logger: Arc<OwoLogger>) -> Self {
        let logging = self
            .config_store
            .current()
            .map(|eff| eff.logging.clone())
            .unwrap_or_default();
        logger.set_level(resolve_owod_log_level(&logging));
        self.logger = Some(logger);
        self
    }

    pub(crate) fn apply_live_logging(&self, logging: &LoggingConfig) -> LogLevel {
        let next_level = resolve_owod_log_level(logging);
        if let Some(ref logger) = self.logger {
            logger.set_level(next_level);
        }
        if let Some(global_logger) = OwoLogger::global() {
            global_logger.set_level(next_level);
        }
        next_level
    }

    pub(crate) fn emit_log(
        &self,
        level: LogLevel,
        target: &str,
        event: &str,
        fields: Map<String, Value>,
    ) {
        let res = if let Some(ref logger) = self.logger {
            logger.log(level, target, event, fields)
        } else if let Some(global_logger) = OwoLogger::global() {
            global_logger.log(level, target, event, fields)
        } else {
            Ok(())
        };
        if let Err(err) = res {
            eprintln!("owod: structured log write failed: {err}");
        }
    }

    pub(crate) fn handle_owo_toml_changed(
        &mut self,
        change: &ConfigFileChange,
        params: &Value,
        policy: Option<&McpPolicyConfig>,
        mux_pids: &[i32],
        handshaken_ids: &HashSet<ConnId>,
        actions: &mut Vec<RouteAction>,
    ) {
        if change.changed_keys.iter().any(|k| k == "theme") {
            let theme_targets: Vec<ConnId> = self
                .events
                .matching_subscribers_filtered("theme.changed", |orig: &CallerOrigin, pid: i32| {
                    is_peer_visible_for_service(policy, "config", orig, pid, mux_pids)
                })
                .into_iter()
                .filter(|c| handshaken_ids.contains(c))
                .collect();
            if !theme_targets.is_empty()
                && let Value::Object(ev_map) = json!({
                    "topic": "theme.changed",
                    "source_service": "control",
                    "payload": params.clone(),
                })
            {
                actions.push(RouteAction::BroadcastNotify {
                    targets: theme_targets,
                    method: "event.emit".into(),
                    params: ev_map,
                    coalesce: EventCoalesceKey::None,
                });
            }
        }
        if change.changed_keys.iter().any(|k| k == "logging") {
            self.handle_logging_reload(change, policy, mux_pids, handshaken_ids, actions);
        }
    }

    pub(crate) fn handle_logging_reload(
        &mut self,
        change: &ConfigFileChange,
        policy: Option<&McpPolicyConfig>,
        mux_pids: &[i32],
        handshaken_ids: &HashSet<ConnId>,
        actions: &mut Vec<RouteAction>,
    ) {
        let logging = self
            .config_store
            .current()
            .map(|eff| eff.logging.clone())
            .unwrap_or_default();
        let applied = self.apply_live_logging(&logging);
        let state_payload = logging_state_payload(&logging);
        if let Ok((_rev, delta)) = self.state_table.publish(
            "control".into(),
            "logging".into(),
            None,
            state_payload.clone(),
            now_unix_ms(),
        ) && let Some(bcast) = self.build_state_delta_broadcast(&delta)
        {
            actions.push(bcast);
        }

        let logging_targets: Vec<ConnId> = self
            .events
            .matching_subscribers_filtered("logging.changed", |orig: &CallerOrigin, pid: i32| {
                is_peer_visible_for_service(policy, "config", orig, pid, mux_pids)
            })
            .into_iter()
            .filter(|c| handshaken_ids.contains(c))
            .collect();
        if !logging_targets.is_empty() {
            let mut ev_payload = state_payload;
            ev_payload.insert("file".into(), Value::String(change.file.clone()));
            ev_payload.insert(
                "generation".into(),
                Value::Number(serde_json::Number::from(change.generation)),
            );
            ev_payload.insert("blake3".into(), Value::String(change.blake3.clone()));
            if let Value::Object(ev_map) = json!({
                "topic": "logging.changed",
                "source_service": "control",
                "payload": Value::Object(ev_payload),
            }) {
                actions.push(RouteAction::BroadcastNotify {
                    targets: logging_targets,
                    method: "event.emit".into(),
                    params: ev_map,
                    coalesce: EventCoalesceKey::None,
                });
            }
        }

        let mut fields = Map::new();
        fields.insert("level".into(), Value::String(logging.level.clone()));
        fields.insert(
            "effective_level".into(),
            Value::String(applied.as_str().to_string()),
        );
        fields.insert(
            "generation".into(),
            Value::Number(serde_json::Number::from(change.generation)),
        );
        self.emit_log(LogLevel::Debug, "owod::router", "logging.reloaded", fields);
    }
}
