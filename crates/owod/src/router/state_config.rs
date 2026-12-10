//! Live state-table and config-read handlers for `HubRouter`.

use owo_config::{
    ConfigFile as OwoConfigFile, has_schema_for, read_secure_string, toml_doc_to_json,
};
use owo_ctl::{
    CallerOrigin, ConfigGetParams, ConfigGetResult, ErrorCode, ErrorObject, PeerRole,
    StateDeltaParams, StateGetParams, StateGetResult, StatePublishParams, StateWatchParams,
    StateWatchResult, VerifiedPeer, is_valid_service_id, is_valid_state_key,
};
use serde_json::{Map, Value, json};

use crate::audit::enforce_no_secrets;
use crate::limits::EventCoalesceKey;
use crate::state::{ConnId, StateWatchFilter, now_unix_ms};

use super::policy::{
    config_file_owning_service, is_peer_visible_for_service, is_service_visible, load_mcp_policy,
};
use super::{HubRouter, RouteAction};

impl HubRouter {
    pub(crate) fn build_state_delta_broadcast(
        &self,
        delta: &StateDeltaParams,
    ) -> Option<RouteAction> {
        let policy = load_mcp_policy(&self.config_dir).ok();
        let mux_pids = self.registry.registered_mux_pids();
        let targets =
            self.state_table
                .matching_watchers(&delta.service_id, &delta.key, |orig, pid, svc| {
                    is_peer_visible_for_service(policy.as_ref(), svc, orig, pid, &mux_pids)
                });
        if targets.is_empty() {
            return None;
        }
        let Value::Object(map) = serde_json::to_value(delta).ok()? else {
            return None;
        };
        Some(RouteAction::BroadcastNotify {
            targets,
            method: "state.delta".into(),
            params: map,
            coalesce: EventCoalesceKey::StateDelta {
                service_id: delta.service_id.clone(),
                key: delta.key.clone(),
            },
        })
    }

    pub(super) fn apply_state_publish(
        &mut self,
        conn_id: ConnId,
        params_val: Value,
    ) -> Result<(u64, bool, u64, Option<StateDeltaParams>), ErrorObject> {
        let Some(registered_svc) = self.registry.service_for_conn(conn_id).map(str::to_owned)
        else {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "Only a registered product connection may publish to StateTable.",
            ));
        };

        let is_tombstone = params_val.get("payload") == Some(&Value::Null)
            || params_val.get("removed") == Some(&Value::Bool(true));

        let ts_ms = now_unix_ms();
        if is_tombstone {
            let service_id = params_val
                .get("service_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErrorObject::new(ErrorCode::InvalidParams, "missing service_id for tombstone")
                })?;
            let key = params_val
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErrorObject::new(ErrorCode::InvalidParams, "missing key for tombstone")
                })?;
            if !is_valid_service_id(service_id) || !is_valid_state_key(key) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "invalid service_id or state key for tombstone",
                ));
            }
            if service_id != registered_svc {
                return Err(ErrorObject::new(
                    ErrorCode::Unauthorized,
                    "state.publish service_id must match the caller's registered service_id.",
                ));
            }
            if let Some((rev, delta)) = self.state_table.remove_key(service_id, key, ts_ms) {
                return Ok((rev, true, ts_ms, Some(delta)));
            }
            return Ok((self.state_table.rev(), false, ts_ms, None));
        }

        let params: StatePublishParams = serde_json::from_value(params_val).map_err(|e| {
            ErrorObject::new(
                ErrorCode::InvalidParams,
                format!("invalid state.publish params: {e}"),
            )
        })?;
        params.validate().map_err(|e| e.to_error_object())?;
        if params.service_id != registered_svc {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "state.publish service_id must match the caller's registered service_id.",
            ));
        }

        let (rev, delta) = self.state_table.publish(
            params.service_id,
            params.key,
            params.summary_state,
            params.payload,
            ts_ms,
        )?;
        Ok((rev, false, ts_ms, Some(delta)))
    }

    pub(super) fn handle_state_publish_req(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        role: Option<PeerRole>,
    ) -> Vec<RouteAction> {
        if role != Some(PeerRole::Product) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: ErrorObject::new(
                    ErrorCode::Unauthorized,
                    "Only authenticated product peers may call state.publish.",
                ),
                close_after: false,
            }];
        }
        match self.apply_state_publish(conn_id, params_val) {
            Ok((rev, removed, updated_at_unix_ms, maybe_delta)) => {
                let mut result = Map::new();
                result.insert("published".into(), Value::Bool(true));
                result.insert("rev".into(), Value::from(rev));
                result.insert("removed".into(), Value::Bool(removed));
                result.insert("updated_at_unix_ms".into(), Value::from(updated_at_unix_ms));
                let mut actions = vec![RouteAction::ReplyOk {
                    conn_id,
                    req_id,
                    result,
                }];
                if let Some(delta) = maybe_delta
                    && let Some(bcast) = self.build_state_delta_broadcast(&delta)
                {
                    actions.push(bcast);
                }
                actions
            }
            Err(error) => vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error,
                close_after: false,
            }],
        }
    }

    pub(super) fn handle_state_publish_notify(
        &mut self,
        conn_id: ConnId,
        params_val: Value,
    ) -> Vec<RouteAction> {
        if let Ok((_, _, _, Some(delta))) = self.apply_state_publish(conn_id, params_val)
            && let Some(bcast) = self.build_state_delta_broadcast(&delta)
        {
            return vec![bcast];
        }
        Vec::new()
    }

    pub(super) fn handle_state_get(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: StateGetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid state.get params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }

        let policy = if matches!(origin, CallerOrigin::AgentMcp | CallerOrigin::PtyDescendant) {
            load_mcp_policy(&self.config_dir).ok()
        } else {
            None
        };
        let entries =
            self.state_table
                .snapshot(params.service_id.as_deref(), params.key.as_deref(), |svc| {
                    is_service_visible(policy.as_ref(), svc, origin)
                });
        let reply = StateGetResult { entries };
        let val = serde_json::to_value(&reply).unwrap_or(Value::Null);
        if let Err(secret_err) = enforce_no_secrets("state.get", &val) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: secret_err,
                close_after: false,
            }];
        }
        let result_map = match val {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    pub(super) fn handle_state_watch(
        &mut self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        peer: &VerifiedPeer,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: StateWatchParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid state.watch params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }

        let policy = if matches!(origin, CallerOrigin::AgentMcp | CallerOrigin::PtyDescendant) {
            load_mcp_policy(&self.config_dir).ok()
        } else {
            None
        };
        let snapshot =
            self.state_table
                .snapshot(params.service_id.as_deref(), params.key.as_deref(), |svc| {
                    is_service_visible(policy.as_ref(), svc, origin)
                });
        let reply = StateWatchResult {
            subscribed: true,
            snapshot,
        };
        let val = serde_json::to_value(&reply).unwrap_or(Value::Null);
        if let Err(secret_err) = enforce_no_secrets("state.watch", &val) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: secret_err,
                close_after: false,
            }];
        }
        if let Err(err) = self.state_table.add_watch(
            conn_id,
            origin.clone(),
            peer.pid,
            StateWatchFilter {
                service_id: params.service_id,
                key: params.key,
            },
        ) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err,
                close_after: false,
            }];
        }
        let result_map = match val {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }

    pub(super) fn handle_config_get(
        &self,
        conn_id: ConnId,
        req_id: u64,
        params_val: Value,
        origin: &CallerOrigin,
    ) -> Vec<RouteAction> {
        let params: ConfigGetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(e) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid config.get params: {e}"),
                    ),
                    close_after: false,
                }];
            }
        };
        if let Err(err) = params.validate() {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: err.to_error_object(),
                close_after: false,
            }];
        }

        let owning_svc = config_file_owning_service(&params.file);
        if matches!(origin, CallerOrigin::AgentMcp | CallerOrigin::PtyDescendant) {
            let policy = load_mcp_policy(&self.config_dir).ok();
            if !is_service_visible(policy.as_ref(), "config", origin)
                || !is_service_visible(policy.as_ref(), owning_svc, origin)
            {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::PolicyDenied,
                        format!("Access to '{}' is denied by mcp-policy.toml.", params.file),
                    ),
                    close_after: false,
                }];
            }
        }

        let effective = match self.config_store.current() {
            Ok(eff) => eff,
            Err(err) => {
                return vec![RouteAction::ReplyErr {
                    conn_id,
                    req_id,
                    error: ErrorObject::new(
                        ErrorCode::InternalError,
                        format!("failed to read LKG config snapshot: {err}"),
                    ),
                    close_after: false,
                }];
            }
        };
        let config_val: Value = match params.file.as_str() {
            "owo.toml" => json!({
                "active_profile": effective.active_profile,
                "resolved_mcp_profile": effective.resolved_mcp_profile,
                "theme": effective.theme,
                "hotkeys": effective.hotkeys,
                "owo": effective.owo,
            }),
            "mcp-policy.toml" => {
                serde_json::to_value(&effective.mcp_policy).unwrap_or_else(|_| json!({}))
            }
            other => {
                if let Some(cfg_file) = OwoConfigFile::from_name(other)
                    && let Some(slug) = cfg_file.component_id()
                    && has_schema_for(&cfg_file)
                {
                    effective
                        .components
                        .get(slug)
                        .cloned()
                        .unwrap_or_else(|| json!({}))
                } else {
                    let path = self.config_dir.join(other);
                    match std::fs::symlink_metadata(&path) {
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => json!({}),
                        Err(err) => {
                            return vec![RouteAction::ReplyErr {
                                conn_id,
                                req_id,
                                error: ErrorObject::new(
                                    ErrorCode::PolicyDenied,
                                    format!("refused to inspect '{other}': {err}"),
                                ),
                                close_after: false,
                            }];
                        }
                        Ok(_) => match read_secure_string(&path) {
                            Ok((raw, _)) => match raw.parse::<toml_edit::DocumentMut>() {
                                Ok(doc) => match toml_doc_to_json(&doc, other) {
                                    Ok(val) => val,
                                    Err(err) => {
                                        return vec![RouteAction::ReplyErr {
                                            conn_id,
                                            req_id,
                                            error: ErrorObject::new(
                                                ErrorCode::InvalidParams,
                                                format!("failed to convert '{other}': {err}"),
                                            ),
                                            close_after: false,
                                        }];
                                    }
                                },
                                Err(err) => {
                                    return vec![RouteAction::ReplyErr {
                                        conn_id,
                                        req_id,
                                        error: ErrorObject::new(
                                            ErrorCode::InvalidParams,
                                            format!("malformed TOML in '{other}': {err}"),
                                        ),
                                        close_after: false,
                                    }];
                                }
                            },
                            Err(err) => {
                                return vec![RouteAction::ReplyErr {
                                    conn_id,
                                    req_id,
                                    error: ErrorObject::new(
                                        ErrorCode::PolicyDenied,
                                        format!("refused insecure or symlinked '{other}': {err}"),
                                    ),
                                    close_after: false,
                                }];
                            }
                        },
                    }
                }
            }
        };

        if let Err(secret_err) = enforce_no_secrets("config.get", &config_val) {
            return vec![RouteAction::ReplyErr {
                conn_id,
                req_id,
                error: secret_err,
                close_after: false,
            }];
        }

        let config_map = match config_val {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        let (generation, blake3) =
            if let Some((gen_num, hash)) = self.config_gen.file_meta(&params.file) {
                (gen_num, hash.to_owned())
            } else {
                let bytes = serde_json::to_vec(&config_map).unwrap_or_default();
                (
                    self.config_gen.config_rev,
                    blake3::hash(&bytes).to_hex().to_string(),
                )
            };

        let reply = ConfigGetResult {
            file: params.file,
            generation,
            blake3,
            config: config_map,
        };
        let result_map = match serde_json::to_value(&reply) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        vec![RouteAction::ReplyOk {
            conn_id,
            req_id,
            result: result_map,
        }]
    }
}
