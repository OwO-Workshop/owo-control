//! Master UI Shell navigation, manifest surface metadata, and status badge derivation.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_config::{
    ConfigError, ConfigFile, ConfigStore, DiscoveredManifest, LkgConfigStore, expand_config_path,
    read_secure_string,
};
use owo_ctl::{
    AbilitiesGetParams, AbilitiesGetResult, StateEntry, StateGetParams, StateGetResult,
    SummaryState,
};
use owo_ipc::HealthStatus;
use serde_json::{Value, json};

use crate::ctl_client::{connect_owod_client, owod_call_typed};
use crate::discovery::{
    SocketProbe, collect_service_sockets_with_manifests, discover_app_bundles, probe_socket,
};
use crate::ui_approvals::ApprovalStatus;
use crate::ui_assets::normalize_theme_preset;
use crate::ui_guard::{
    BUNDLED_PRODUCT_SURFACES, DEFAULT_SURFACE, is_valid_surface_name, static_path, surface_label,
};

use super::console::{redact_console_value, redact_scalar_str};
use super::{ApiReply, UiAppState};

impl UiAppState {
    /// Returns unified Master UI Shell navigation metadata: core views, dynamically discovered
    /// drop-in component manifests, mounted `ui_surface` metadata, and live 6-state `StateTable`
    /// status badges (with Pillar 1 standalone fallback when `owod` is stopped).
    pub(crate) fn handle_shell_nav(&self) -> ApiReply {
        let manifests = self.discover_manifests();

        let pending_approvals = self
            .approvals
            .list()
            .map(|cards| {
                cards
                    .iter()
                    .filter(|c| c.status == ApprovalStatus::Pending)
                    .count()
            })
            .unwrap_or(0);

        let lkg = LkgConfigStore::new(&self.config_dir, None);
        let (active_profile, active_theme, active_ambient_preset, color_override_count) =
            match lkg.current() {
                Ok(eff) => (
                    eff.active_profile.clone(),
                    normalize_theme_preset(&eff.theme.preset)
                        .unwrap_or("owo_brass")
                        .to_string(),
                    eff.theme.ambient_preset.clone(),
                    eff.theme.color_overrides.len(),
                ),
                Err(_) => (
                    "default".to_string(),
                    "owo_brass".to_string(),
                    "harmonic_ribbons".to_string(),
                    0,
                ),
            };

        let mut owod_connected = false;
        let mut state_by_svc: BTreeMap<String, Vec<StateEntry>> = BTreeMap::new();
        let mut abilities_by_svc: BTreeMap<String, owo_ctl::ProductAbilitiesRecord> =
            BTreeMap::new();

        if let Ok(mut client) = connect_owod_client(
            &self.runtime_dir,
            "owo-ui",
            "origin:ui",
            Duration::from_secs(1),
        ) {
            owod_connected = true;
            if let Ok(state_res) = owod_call_typed::<_, StateGetResult>(
                &mut client,
                "state.get",
                &StateGetParams::default(),
            ) {
                for entry in state_res.entries {
                    state_by_svc
                        .entry(entry.service_id.clone())
                        .or_default()
                        .push(entry);
                }
            }
            if let Ok(ab_res) = owod_call_typed::<_, AbilitiesGetResult>(
                &mut client,
                "abilities.get",
                &AbilitiesGetParams::default(),
            ) {
                for product in ab_res.products {
                    abilities_by_svc.insert(product.service_id.clone(), product);
                }
            }
        }

        // Pillar 1 standalone fallback when `owod` is stopped/unavailable.
        let probes: BTreeMap<String, SocketProbe> = if !owod_connected {
            let apps = discover_app_bundles(&self.app_search_dirs);
            let socket_map = collect_service_sockets_with_manifests(
                &self.config_dir,
                &self.runtime_dir,
                &apps,
                &manifests,
            );
            socket_map
                .into_iter()
                .map(|(svc, (path, source))| {
                    let probe = probe_socket(&svc, &path, &source);
                    (svc, probe)
                })
                .collect()
        } else {
            BTreeMap::new()
        };

        let mut products_map: BTreeMap<String, Value> = BTreeMap::new();

        // 1. Seed bundled product surfaces (overridden by drop-in manifests if present).
        for &bundled_id in BUNDLED_PRODUCT_SURFACES.iter() {
            let entry = build_shell_product_entry(
                bundled_id,
                bundled_id,
                surface_label(bundled_id),
                bundled_surface_description(bundled_id),
                product_icon_for(bundled_id, None),
                "bundled",
                if matches!(bundled_id, "mux" | "speak" | "hardware" | "print") {
                    "builtin"
                } else {
                    "schema_rpc"
                },
                None,
                Some(format!("{bundled_id}.toml")),
                state_by_svc.get(bundled_id),
                abilities_by_svc.get(bundled_id),
                probes.get(bundled_id),
            );
            products_map.insert(bundled_id.to_string(), entry);
        }

        // 2. Overlay validated drop-in component manifests (open-world, zero recompile).
        for discovered in &manifests {
            let m = &discovered.manifest;
            let surface_id = m
                .ui_surface
                .as_ref()
                .map(|u| u.surface.as_str())
                .unwrap_or(m.service_id.as_str());
            if !is_valid_surface_name(surface_id) {
                continue;
            }
            let title = m
                .ui_surface
                .as_ref()
                .map(|u| u.title.as_str())
                .filter(|t| !t.trim().is_empty())
                .unwrap_or(m.display_name.as_str());
            let desc = m
                .ui_surface
                .as_ref()
                .map(|u| u.description.as_str())
                .filter(|d| !d.trim().is_empty())
                .unwrap_or("Installed OwO component");
            let icon = product_icon_for(
                surface_id,
                m.ui_surface.as_ref().and_then(|u| u.icon.as_deref()),
            );
            let bundle_dir = m
                .ui_surface
                .as_ref()
                .map(|u| u.bundle_dir.clone())
                .filter(|b| !b.trim().is_empty());
            let panel_kind = if bundle_dir.is_some() {
                "bundle"
            } else if matches!(surface_id, "mux" | "speak" | "hardware" | "print") {
                "builtin"
            } else {
                "schema_rpc"
            };
            let entry = build_shell_product_entry(
                &m.service_id,
                surface_id,
                title,
                desc,
                icon,
                "manifest",
                panel_kind,
                bundle_dir,
                m.config_file.clone(),
                state_by_svc.get(&m.service_id),
                abilities_by_svc.get(&m.service_id),
                probes.get(&m.service_id),
            );
            products_map.insert(surface_id.to_string(), entry);
        }

        let core_views = json!([
            {
                "id": "overview",
                "label": "Overview",
                "icon": "/icons/owo-line.svg",
                "subtitle": "Unified OwO Line ecosystem status, quick cards & mounted product surfaces"
            },
            {
                "id": "config",
                "label": "Config",
                "icon": "/icons/owo-control.svg",
                "subtitle": "Shared hub configuration (~/.config/owo/owo.toml)"
            },
            {
                "id": "approve",
                "label": "Approvals",
                "icon": "/icons/owo-control.svg",
                "subtitle": "Concept C Micro-Approval Cards for trust-boundary actions",
                "badge_count": pending_approvals
            },
            {
                "id": "install",
                "label": "Install & Updates",
                "icon": "/icons/owo-line.svg",
                "subtitle": "Modular 3-Zone component installation & updates (Micro-Approval gated)"
            },
            {
                "id": "setup",
                "label": "Setup Wizard",
                "icon": "/icons/owo-line.svg",
                "subtitle": "Guided Apple Silicon onboarding, Persona Suites & lifecycle toggles"
            },
            {
                "id": "console",
                "label": "Console",
                "icon": "/icons/owo-control.svg",
                "subtitle": "Live redacted daemon console, MCP stream & interactive command runner"
            }
        ]);

        let products: Vec<Value> = products_map.into_values().collect();

        ApiReply::ok(json!({
            "owod_connected": owod_connected,
            "default_surface": DEFAULT_SURFACE,
            "active_profile": active_profile,
            "active_theme": active_theme,
            "active_ambient_preset": active_ambient_preset,
            "color_override_count": color_override_count,
            "pending_approvals": pending_approvals,
            "core_views": core_views,
            "products": products,
        }))
    }
}

/// Extracts deduplicated valid dynamic surface names from discovered drop-in component manifests.
#[must_use]
pub fn dynamic_surfaces_from_manifests(manifests: &[DiscoveredManifest]) -> Vec<String> {
    let mut surfaces = Vec::new();
    for discovered in manifests {
        let candidate = discovered
            .manifest
            .ui_surface
            .as_ref()
            .map(|u| u.surface.as_str())
            .unwrap_or(discovered.manifest.service_id.as_str());
        if is_valid_surface_name(candidate) && !surfaces.iter().any(|s| s == candidate) {
            surfaces.push(candidate.to_string());
        }
    }
    surfaces
}

/// Resolves a display title for `surface` from an already-discovered manifest slice.
#[must_use]
pub fn surface_title_from_manifests(surface: &str, manifests: &[DiscoveredManifest]) -> String {
    for discovered in manifests {
        let sid = discovered
            .manifest
            .ui_surface
            .as_ref()
            .map(|u| u.surface.as_str())
            .unwrap_or(discovered.manifest.service_id.as_str());
        if sid == surface {
            if let Some(ref ui) = discovered.manifest.ui_surface
                && !ui.title.trim().is_empty()
            {
                return ui.title.clone();
            }
            if !discovered.manifest.display_name.trim().is_empty() {
                return discovered.manifest.display_name.clone();
            }
        }
    }
    surface_label(surface).to_string()
}

/// Reads `[security].require_signed_components` from `owo.toml` (fail-closed `true` default).
#[must_use]
pub fn require_signed_components_in(config_dir: &Path) -> bool {
    ConfigStore::new(config_dir)
        .load_file_json(&ConfigFile::owo())
        .ok()
        .flatten()
        .and_then(|(val, _)| {
            val.get("security")
                .and_then(|s| s.get("require_signed_components"))
                .and_then(Value::as_bool)
        })
        .unwrap_or(true)
}

fn bundled_surface_description(surface: &str) -> &'static str {
    match surface {
        "mux" => "Live OwO Mux settings over its 0600 control socket",
        "speak" => "Dictation overlay, Touch ID policy & vault status",
        "hardware" => "USB CDC broker, OwO Terminal & OwO Pad controls",
        "macros" => "Global hotkeys, keypad profiles, actions & permissions",
        "maker" => "Local CAD, ECAD, Blender & offline DFM toolchain",
        "harness" => "Zone A workspace ($OWO_HOME) & read-only skills",
        "print" => "Local LAN slicer, printer telemetry & safety-gated print jobs",
        _ => "OwO Line product surface",
    }
}

fn product_icon_for(surface: &str, manifest_icon: Option<&str>) -> String {
    if let Some(raw) = manifest_icon
        && raw.starts_with("/icons/")
        && let Some(rel) = static_path(raw)
        && crate::ui_assets::embedded_asset(&rel).is_some()
    {
        return raw.to_string();
    }
    crate::ui_assets::canonical_product_icon(surface).to_string()
}

fn summary_state_name(state: SummaryState) -> &'static str {
    match state {
        SummaryState::Idle => "idle",
        SummaryState::Thinking => "thinking",
        SummaryState::Working => "working",
        SummaryState::Happy => "happy",
        SummaryState::Alert => "alert",
        SummaryState::Sleeping => "sleeping",
        _ => "idle",
    }
}

fn summary_state_priority(state: SummaryState) -> u8 {
    match state {
        SummaryState::Alert => 5,
        SummaryState::Working => 4,
        SummaryState::Thinking => 3,
        SummaryState::Happy => 2,
        SummaryState::Idle => 1,
        SummaryState::Sleeping => 0,
        _ => 1,
    }
}

/// Maps live `StateTable` entries, `owod` abilities, and standalone socket probes into the
/// canonical 6-state badge (`running`, `idle`, `busy`, `degraded`, `stopped`, `error`).
fn derive_status_badge(
    entries: Option<&Vec<StateEntry>>,
    abilities: Option<&owo_ctl::ProductAbilitiesRecord>,
    probe: Option<&SocketProbe>,
) -> (&'static str, Option<&'static str>, String) {
    if let Some(list) = entries
        && !list.is_empty()
    {
        let top_summary = list
            .iter()
            .filter_map(|e| e.summary_state)
            .max_by_key(|s| summary_state_priority(*s));

        for entry in list {
            if let Some(raw_status) = entry.payload.get("status").and_then(Value::as_str) {
                let badge = match raw_status.to_ascii_lowercase().as_str() {
                    "running" | "ok" | "healthy" | "live" => Some("running"),
                    "idle" => Some("idle"),
                    "busy" | "working" | "thinking" => Some("busy"),
                    "degraded" | "warning" => Some("degraded"),
                    "stopped" | "offline" | "sleeping" => Some("stopped"),
                    "error" | "alert" | "failed" => Some("error"),
                    _ => None,
                };
                if let Some(b) = badge {
                    let raw_summary = entry
                        .payload
                        .get("summary")
                        .or_else(|| entry.payload.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or(b);
                    return (
                        b,
                        top_summary.map(summary_state_name),
                        redact_scalar_str(raw_summary),
                    );
                }
            }
        }

        if let Some(s) = top_summary {
            let badge = match s {
                SummaryState::Alert => "error",
                SummaryState::Working | SummaryState::Thinking => "busy",
                SummaryState::Happy => "running",
                SummaryState::Idle => "idle",
                SummaryState::Sleeping => "stopped",
                _ => "idle",
            };
            return (
                badge,
                Some(summary_state_name(s)),
                format!("state: {}", summary_state_name(s)),
            );
        }

        return (
            "running",
            None,
            format!("{} live state entries", list.len()),
        );
    }

    if let Some(ab) = abilities {
        if ab.online {
            return (
                "running",
                Some("happy"),
                format!("online ({} commands)", ab.abilities.commands.len()),
            );
        }
        return (
            "stopped",
            Some("sleeping"),
            "registered (offline)".to_string(),
        );
    }

    if let Some(p) = probe {
        if !p.exists {
            return ("stopped", None, "stopped (socket not present)".to_string());
        }
        if !p.permissions_ok {
            return (
                "error",
                Some("alert"),
                p.error
                    .clone()
                    .unwrap_or_else(|| "socket permissions invalid".to_string()),
            );
        }
        if p.reachable {
            if let Some(ref h) = p.health {
                return match h.status {
                    HealthStatus::Ok => ("running", Some("happy"), "ok".to_string()),
                    HealthStatus::Degraded => ("degraded", Some("working"), "degraded".to_string()),
                    HealthStatus::Error => ("error", Some("alert"), "error".to_string()),
                };
            }
            return ("running", Some("happy"), "socket reachable".to_string());
        }
        return (
            "stopped",
            None,
            p.error
                .as_deref()
                .map(|e| format!("stale socket ({e})"))
                .unwrap_or_else(|| "stale socket (connection refused)".to_string()),
        );
    }

    ("stopped", None, "not running".to_string())
}

#[allow(clippy::too_many_arguments)]
fn build_shell_product_entry(
    service_id: &str,
    surface: &str,
    label: &str,
    description: &str,
    icon: String,
    source: &str,
    panel_kind: &str,
    bundle_dir: Option<String>,
    config_file: Option<String>,
    entries: Option<&Vec<StateEntry>>,
    abilities: Option<&owo_ctl::ProductAbilitiesRecord>,
    probe: Option<&SocketProbe>,
) -> Value {
    let (status_badge, summary_state, health_summary) =
        derive_status_badge(entries, abilities, probe);
    let version = abilities
        .map(|a| a.version.clone())
        .or_else(|| {
            entries.and_then(|list| {
                list.iter().find_map(|e| {
                    e.payload
                        .get("version")
                        .and_then(Value::as_str)
                        .map(redact_scalar_str)
                })
            })
        })
        .or_else(|| probe.and_then(|p| p.ping.as_ref().map(|ping| ping.version.clone())));

    let tools: Vec<Value> = abilities
        .map(|a| {
            a.abilities
                .commands
                .iter()
                .map(|c| {
                    json!({
                        "name": c.name,
                        "description": c.description,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let state_entries: Vec<Value> = entries
        .map(|list| {
            list.iter()
                .map(|e| {
                    let payload_val = redact_console_value(&Value::Object(e.payload.clone()));
                    json!({
                        "key": e.key,
                        "summary_state": e.summary_state.map(summary_state_name),
                        "payload": payload_val,
                        "updated_at_unix_ms": e.updated_at_unix_ms,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "service_id": service_id,
        "surface": surface,
        "label": label,
        "description": description,
        "icon": icon,
        "source": source,
        "panel_kind": panel_kind,
        "bundle_dir": bundle_dir,
        "config_file": config_file,
        "status_badge": status_badge,
        "summary_state": summary_state,
        "version": version,
        "health_summary": health_summary,
        "tools": tools,
        "state_entries": state_entries,
    })
}

/// Resolves Mux's `control.sock` in strict priority order (closes GAP-2):
/// 1. Explicit `[mcp].socket_path` in `mux.toml` (when configured).
/// 2. Canonical `<runtime_dir>/mux/control.sock` (`~/Library/Application Support/owo/mux/control.sock`).
/// 3. 1-release compat `<runtime_dir>/../owo-mux/control.sock` (only if canonical is absent and compat exists).
pub(super) fn mux_control_socket(config_dir: &Path, runtime_dir: &Path) -> Result<PathBuf, String> {
    let mux_toml = ConfigFile::Component("mux".into()).path_in(config_dir);
    let configured = match read_secure_string(&mux_toml) {
        Ok((text, _)) => text
            .parse::<toml_edit::DocumentMut>()
            .map_err(|err| format!("cannot parse {}: {err}", mux_toml.display()))?
            .get("mcp")
            .and_then(|mcp| mcp.get("socket_path"))
            .and_then(|item| item.as_str())
            .map(str::to_owned),
        Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(format!("cannot read {}: {err}", mux_toml.display())),
    };
    if let Some(explicit) = configured {
        return expand_config_path(&explicit)
            .map_err(|err| format!("invalid OwO Mux control socket path: {err}"));
    }

    let canonical = runtime_dir.join("mux").join("control.sock");
    if fs::symlink_metadata(&canonical).is_ok() {
        return Ok(canonical);
    }
    if let Some(compat) = runtime_dir
        .parent()
        .map(|p| p.join("owo-mux").join("control.sock"))
        && fs::symlink_metadata(&compat).is_ok()
    {
        return Ok(compat);
    }
    Ok(canonical)
}

#[cfg(test)]
mod icon_tests {
    use super::*;
    use crate::ui_assets::embedded_asset;

    #[test]
    fn all_manifest_product_icons_are_embedded_and_mapped() -> Result<(), String> {
        let raw_manifest = include_str!("../../../../.owo-spec/assets/product-icons/manifest.json");
        let parsed: Value = serde_json::from_str(raw_manifest).map_err(|e| e.to_string())?;
        let icons = parsed
            .get("icons")
            .and_then(Value::as_array)
            .ok_or_else(|| "manifest.json missing icons array".to_string())?;
        assert_eq!(icons.len(), 15, "expected all 15 canonical product icons");

        for entry in icons {
            let slug = entry
                .get("slug")
                .and_then(Value::as_str)
                .ok_or_else(|| "manifest icon missing slug".to_string())?;
            let rel_path = format!("icons/{slug}.svg");
            let asset = embedded_asset(&rel_path)
                .ok_or_else(|| format!("missing embedded asset for {rel_path}"))?;
            assert_eq!(asset.content_type, "image/svg+xml; charset=utf-8");
            let text = std::str::from_utf8(asset.bytes).map_err(|e| e.to_string())?;
            assert!(text.contains("<svg"), "{rel_path} must contain <svg");

            let surface = slug.strip_prefix("owo-").unwrap_or(slug);
            let mapped = product_icon_for(surface, None);
            let expected = format!("/icons/{slug}.svg");
            assert_eq!(
                mapped, expected,
                "product_icon_for({surface:?}, None) mismatch"
            );
            let mapped_rel = mapped.strip_prefix('/').unwrap_or(&mapped);
            assert!(
                embedded_asset(mapped_rel).is_some(),
                "mapped icon {mapped} must be embedded"
            );
        }

        assert_eq!(
            product_icon_for("hardware", None),
            "/icons/owo-terminal.svg"
        );
        Ok(())
    }

    #[test]
    fn product_icon_for_rejects_unembedded_manifest_paths() {
        assert_eq!(
            product_icon_for("custom", Some("/icons/not-embedded.svg")),
            "/icons/owo-line.svg"
        );
        assert_eq!(
            product_icon_for("room", Some("/icons/does-not-exist.svg")),
            "/icons/owo-room.svg"
        );
        assert_eq!(
            product_icon_for("custom", Some("/icons/owo-engine.svg")),
            "/icons/owo-engine.svg"
        );
        assert_eq!(
            product_icon_for("custom", Some("/icons/../app.js")),
            "/icons/owo-line.svg"
        );
    }
}
