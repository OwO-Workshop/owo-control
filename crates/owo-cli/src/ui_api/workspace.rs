//! Workspace preset listing, saving, launching, and secure deletion for `owo ui`.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use owo_config::{current_euid, read_secure_string, validate_no_traversal, verify_dir_permissions};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiReply, UiAppState};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceSaveBody {
    slug: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceSlugBody {
    slug: String,
}

/// Directory name under `<config_dir>` holding declarative workspace preset TOML files.
const WORKSPACES_DIR_NAME: &str = "workspaces";

/// Maximum length of a workspace preset slug (`[a-z0-9][a-z0-9_-]{0,63}`).
const MAX_WORKSPACE_SLUG_BYTES: usize = 64;

/// Maximum Unicode scalar length of a workspace preset label.
pub(crate) const MAX_WORKSPACE_LABEL_CHARS: usize = 128;

/// Validates a workspace preset slug strictly matching `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn validate_workspace_slug(raw: &str) -> Result<&str, String> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_WORKSPACE_SLUG_BYTES {
        return Err(format!(
            "invalid workspace preset slug '{raw}': expected 1..={MAX_WORKSPACE_SLUG_BYTES} chars matching [a-z0-9][a-z0-9_-]*"
        ));
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if first_ok && rest_ok {
        Ok(raw)
    } else {
        Err(format!(
            "invalid workspace preset slug '{raw}': expected [a-z0-9][a-z0-9_-]{{0,63}}"
        ))
    }
}

/// Validates and deletes `<config_dir>/workspaces/<slug>.toml` with strict symlink/mode checks.
pub(crate) fn delete_workspace_file(
    config_dir: &Path,
    raw_slug: &str,
) -> Result<String, (u16, String)> {
    let slug = validate_workspace_slug(raw_slug).map_err(|e| (400, e))?;
    let dir = config_dir.join(WORKSPACES_DIR_NAME);
    validate_no_traversal(&dir).map_err(|e| (400, e.to_string()))?;
    match fs::symlink_metadata(&dir) {
        Ok(_) => verify_dir_permissions(&dir).map_err(|e| (400, e.to_string()))?,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err((404, format!("workspace preset '{slug}' not found")));
        }
        Err(err) => {
            return Err((
                500,
                format!(
                    "cannot inspect workspaces directory {}: {err}",
                    dir.display()
                ),
            ));
        }
    }
    let target = dir.join(format!("{slug}.toml"));
    validate_no_traversal(&target).map_err(|e| (400, e.to_string()))?;
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err((404, format!("workspace preset '{slug}' not found")));
        }
        Err(err) => {
            return Err((
                500,
                format!(
                    "cannot inspect workspace preset {}: {err}",
                    target.display()
                ),
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err((
            400,
            format!(
                "refusing to delete symlinked workspace preset {}",
                target.display()
            ),
        ));
    }
    if !meta.is_file() {
        return Err((
            400,
            format!(
                "workspace preset target {} is not a regular file",
                target.display()
            ),
        ));
    }
    let expected_uid = current_euid();
    let mode = meta.mode() & 0o7777;
    if meta.uid() != expected_uid || (mode & 0o077) != 0 {
        return Err((
            400,
            format!(
                "refusing to delete workspace preset {} with insecure permissions (mode {:04o}, must be 0600 owned by current user)",
                target.display(),
                mode
            ),
        ));
    }
    match fs::remove_file(&target) {
        Ok(()) => Ok(slug.to_string()),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            Err((404, format!("workspace preset '{slug}' not found")))
        }
        Err(err) => Err((
            500,
            format!("failed to delete workspace preset '{slug}': {err}"),
        )),
    }
}

impl UiAppState {
    pub(crate) fn handle_mux_workspaces_list(&self) -> ApiReply {
        let dir = self.config_dir.join(WORKSPACES_DIR_NAME);
        if let Err(err) = validate_no_traversal(&dir) {
            return ApiReply::err(400, err.to_string());
        }
        match fs::symlink_metadata(&dir) {
            Ok(_) => {
                if let Err(err) = verify_dir_permissions(&dir) {
                    return ApiReply::err(400, err.to_string());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return ApiReply::ok(json!({ "presets": [], "warnings": [] }));
            }
            Err(err) => {
                return ApiReply::err(
                    500,
                    format!(
                        "cannot inspect workspaces directory {}: {err}",
                        dir.display()
                    ),
                );
            }
        }

        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                return ApiReply::err(
                    500,
                    format!("cannot read workspaces directory {}: {err}", dir.display()),
                );
            }
        };

        let mut presets: Vec<(String, Value)> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    warnings.push(format!("failed to read directory entry: {err}"));
                    continue;
                }
            };
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(slug) = name_str.strip_suffix(".toml") else {
                continue;
            };
            if let Err(err) = validate_workspace_slug(slug) {
                warnings.push(format!("skipped '{name_str}': {err}"));
                continue;
            }
            let path = dir.join(name_str);
            let raw = match read_secure_string(&path) {
                Ok((text, _)) => text,
                Err(err) => {
                    warnings.push(format!("skipped '{name_str}': {err}"));
                    continue;
                }
            };
            match parse_workspace_preset_summary(slug, &raw) {
                Ok(summary) => presets.push((slug.to_string(), summary)),
                Err(err) => warnings.push(format!("skipped '{name_str}': {err}")),
            }
        }

        presets.sort_by(|a, b| a.0.cmp(&b.0));
        let ordered: Vec<Value> = presets.into_iter().map(|(_, v)| v).collect();
        ApiReply::ok(json!({
            "presets": ordered,
            "warnings": warnings,
        }))
    }

    pub(crate) fn handle_mux_workspaces_save(&self, body_bytes: &[u8]) -> ApiReply {
        let req: WorkspaceSaveBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let slug = match validate_workspace_slug(req.slug.trim()) {
            Ok(s) => s,
            Err(err) => return ApiReply::err(400, err),
        };
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(l) = label
            && l.chars().count() > MAX_WORKSPACE_LABEL_CHARS
        {
            return ApiReply::err(
                400,
                format!("workspace preset label exceeds {MAX_WORKSPACE_LABEL_CHARS} characters"),
            );
        }
        let args = match label {
            Some(l) => json!({ "slug": slug, "label": l }),
            None => json!({ "slug": slug }),
        };
        self.forward_mux_tool("save_preset", args)
    }

    pub(crate) fn handle_mux_workspaces_launch(&self, body_bytes: &[u8]) -> ApiReply {
        let req: WorkspaceSlugBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        let slug = match validate_workspace_slug(req.slug.trim()) {
            Ok(s) => s,
            Err(err) => return ApiReply::err(400, err),
        };
        self.forward_mux_tool("launch_preset", json!({ "slug": slug }))
    }

    pub(crate) fn handle_mux_workspaces_delete(&self, body_bytes: &[u8]) -> ApiReply {
        let req: WorkspaceSlugBody = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(err) => return ApiReply::err(400, format!("invalid JSON body: {err}")),
        };
        match delete_workspace_file(&self.config_dir, req.slug.trim()) {
            Ok(slug) => ApiReply::ok(json!({
                "ok": true,
                "slug": slug,
                "deleted": true,
            })),
            Err((status, msg)) => ApiReply::err(status, msg),
        }
    }
}

fn parse_workspace_preset_summary(slug: &str, raw: &str) -> Result<Value, String> {
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|err| format!("invalid TOML: {err}"))?;

    let label = doc
        .get("label")
        .and_then(|item| item.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(slug);

    let mut include: Vec<String> = Vec::new();
    if let Some(arr) = doc.get("include").and_then(|item| item.as_array()) {
        for elem in arr {
            if let Some(s) = elem.as_str() {
                include.push(s.to_string());
            }
        }
    }

    let mut session_count: usize = 0;
    let mut host_counts: Vec<(String, usize)> = Vec::new();
    if let Some(tables) = doc
        .get("sessions")
        .and_then(|item| item.as_array_of_tables())
    {
        for table in tables {
            session_count = session_count.saturating_add(1);
            let host = table
                .get("host")
                .and_then(|item| item.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local");
            if let Some((_, count)) = host_counts.iter_mut().find(|(h, _)| h == host) {
                *count = count.saturating_add(1);
            } else {
                host_counts.push((host.to_string(), 1));
            }
        }
    }

    let host_summary = host_counts
        .iter()
        .map(|(h, c)| format!("{h} ({c})"))
        .collect::<Vec<_>>()
        .join(", ");
    let hosts: Vec<Value> = host_counts
        .into_iter()
        .map(|(host, count)| json!({ "host": host, "count": count }))
        .collect();

    Ok(json!({
        "slug": slug,
        "label": label,
        "include": include,
        "session_count": session_count,
        "hosts": hosts,
        "host_summary": host_summary,
    }))
}
