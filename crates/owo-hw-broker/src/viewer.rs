//! Declarative `ViewerStateV1` state machine and `0600` PNG screenshot cache writer for
//! `owo ui hardware/viewer` (`.owo-spec/schemas/v1/hardware-viewer-state.schema.json`).
//!
//! All viewer mutations increment `revision`, while the WebView acknowledges rendered state via
//! `hardware.viewer_ack_state` (`applied_revision <= revision`). Screenshots are written atomically
//! as `0600` PNG files inside `0700` `~/Library/Caches/owo/hardware/viewer-screenshots/` and return
//! path-only metadata (`{ path, width, height, revision, sha256 }`) with zero image bytes on IPC.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use owo_config::{sha256_hex, verify_dir_permissions};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::BrokerError;

/// Canonical `StateTable` key published to `owod` under `service_id: "hardware"`.
pub const VIEWER_STATE_TABLE_KEY: &str = "viewer_state";

/// Maximum safe JSON integer (`2^53 - 1`) matching `hardware-viewer-state.schema.json`.
pub const VIEWER_MAX_REVISION: u64 = 9_007_199_254_740_991;

/// Default screenshot width when omitted by `hardware.viewer_capture_screenshot`.
pub const DEFAULT_SCREENSHOT_WIDTH: u32 = 1280;

/// Default screenshot height when omitted by `hardware.viewer_capture_screenshot`.
pub const DEFAULT_SCREENSHOT_HEIGHT: u32 = 720;

/// Maximum permitted screenshot dimension (width or height) per schema.
pub const MAX_SCREENSHOT_DIMENSION: u32 = 8192;

const MAX_SELECTION_ITEMS: usize = 256;
const MAX_DESIGNATORS: usize = 128;
const VIEWER_SCREENSHOT_REL_PREFIX: &str = "~/Library/Caches/owo/hardware/viewer-screenshots/";

static SCREENSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Active GLB model selection inside `ViewerStateV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerModelState {
    pub asset_id: String,
    pub variant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_tag: Option<String>,
}

/// Deterministic camera specification (`preset` OR `explicit` OR `spherical`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ViewerCameraState {
    Preset {
        preset: String,
    },
    Explicit {
        position: [f64; 3],
        target: [f64; 3],
        fov: f64,
    },
    Spherical {
        azimuth_deg: f64,
        elevation_deg: f64,
        distance_mm: f64,
        target: [f64; 3],
    },
}

/// Assembly blowout / cutaway parameters inside `ViewerStateV1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewerBlowoutState {
    pub mode: String,
    pub factor: f64,
    pub show_cables: bool,
}

/// Part selection / isolation / visibility / x-ray lists inside `ViewerStateV1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerSelectionState {
    pub selected: Vec<String>,
    pub isolated: Vec<String>,
    pub hidden: Vec<String>,
    pub xray: Vec<String>,
}

/// 2D schematic viewport pan offset in SVG user units.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ViewerSchematicPan {
    pub x: f64,
    pub y: f64,
}

/// KiCad 10 hierarchical SVG schematic viewport state inside `ViewerStateV1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewerSchematicState {
    pub board: String,
    pub sheet: String,
    pub zoom: f64,
    pub pan: ViewerSchematicPan,
    pub highlight_designators: Vec<String>,
}

/// Declarative `ViewerStateV1` contract matching `hardware-viewer-state.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewerStateV1 {
    pub schema_version: u32,
    pub revision: u64,
    pub applied_revision: u64,
    pub mode: String,
    pub model: ViewerModelState,
    pub camera: ViewerCameraState,
    pub blowout: ViewerBlowoutState,
    pub selection: ViewerSelectionState,
    pub schematic: ViewerSchematicState,
}

impl Default for ViewerStateV1 {
    fn default() -> Self {
        Self {
            schema_version: 1,
            revision: 0,
            applied_revision: 0,
            mode: "3d".into(),
            model: ViewerModelState {
                asset_id: "docked_pair".into(),
                variant: "real_cad".into(),
                revision_tag: None,
            },
            camera: ViewerCameraState::Preset {
                preset: "iso_front".into(),
            },
            blowout: ViewerBlowoutState {
                mode: "assembled".into(),
                factor: 0.0,
                show_cables: false,
            },
            selection: ViewerSelectionState::default(),
            schematic: ViewerSchematicState {
                board: "terminal".into(),
                sheet: "root".into(),
                zoom: 1.0,
                pan: ViewerSchematicPan { x: 0.0, y: 0.0 },
                highlight_designators: Vec::new(),
            },
        }
    }
}

/// Path-only screenshot result envelope (`$defs.screenshotResult`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerScreenshotResult {
    pub path: String,
    pub width: u32,
    pub height: u32,
    pub revision: u64,
    pub sha256: String,
}

/// Resolves the default `0700` viewer screenshot cache directory
/// (`~/Library/Caches/owo/hardware/viewer-screenshots`).
pub fn default_viewer_screenshots_dir() -> Result<PathBuf, BrokerError> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| BrokerError::InvalidArg("HOME environment variable is not set".into()))?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Caches")
        .join("owo")
        .join("hardware")
        .join("viewer-screenshots"))
}

fn has_forbidden_path_pattern(s: &str) -> bool {
    if s.contains("//") || s.ends_with('/') {
        return true;
    }
    s.split('/').any(|seg| seg == "..")
}

fn is_valid_asset_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    if !bytes.iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-')
    }) {
        return false;
    }
    !has_forbidden_path_pattern(s)
}

fn is_valid_revision_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_part_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'))
    {
        return false;
    }
    !has_forbidden_path_pattern(s)
}

fn is_valid_sheet_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_valid_designator(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 16 {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_uppercase() {
        i += 1;
    }
    if i == 0 || i > 6 {
        return false;
    }
    let digit_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let digit_len = i - digit_start;
    if digit_len == 0 || digit_len > 5 {
        return false;
    }
    if i == bytes.len() {
        return true;
    }
    i + 1 == bytes.len() && bytes[i].is_ascii_uppercase()
}

fn parse_finite_f64(val: &Value, key: &str, min: f64, max: f64) -> Result<f64, BrokerError> {
    let n = val
        .as_f64()
        .ok_or_else(|| BrokerError::InvalidArg(format!("'{key}' must be a finite number")))?;
    if !n.is_finite() || n < min || n > max {
        return Err(BrokerError::InvalidArg(format!(
            "'{key}' ({n}) must be in {min}..={max}"
        )));
    }
    Ok(n)
}

fn parse_vec3(val: &Value, key: &str) -> Result<[f64; 3], BrokerError> {
    let arr = val
        .as_array()
        .ok_or_else(|| BrokerError::InvalidArg(format!("'{key}' must be a 3-element array")))?;
    if arr.len() != 3 {
        return Err(BrokerError::InvalidArg(format!(
            "'{key}' must have exactly 3 numeric elements"
        )));
    }
    Ok([
        parse_finite_f64(&arr[0], key, -5000.0, 5000.0)?,
        parse_finite_f64(&arr[1], key, -5000.0, 5000.0)?,
        parse_finite_f64(&arr[2], key, -5000.0, 5000.0)?,
    ])
}

fn parse_part_id_list(val: &Value, key: &str) -> Result<Vec<String>, BrokerError> {
    let arr = val
        .as_array()
        .ok_or_else(|| BrokerError::InvalidArg(format!("'{key}' must be an array of part IDs")))?;
    if arr.len() > MAX_SELECTION_ITEMS {
        return Err(BrokerError::InvalidArg(format!(
            "'{key}' exceeds maxItems {MAX_SELECTION_ITEMS}"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = HashSet::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| BrokerError::InvalidArg(format!("'{key}' items must be strings")))?;
        if !is_valid_part_id(s) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid part ID '{s}' in '{key}'"
            )));
        }
        if !seen.insert(s) {
            return Err(BrokerError::InvalidArg(format!(
                "duplicate part ID '{s}' in '{key}'"
            )));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_designators(val: &Value) -> Result<Vec<String>, BrokerError> {
    let arr = val.as_array().ok_or_else(|| {
        BrokerError::InvalidArg("'highlight_designators' must be an array of strings".into())
    })?;
    if arr.len() > MAX_DESIGNATORS {
        return Err(BrokerError::InvalidArg(format!(
            "'highlight_designators' exceeds maxItems {MAX_DESIGNATORS}"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = HashSet::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            BrokerError::InvalidArg("'highlight_designators' items must be strings".into())
        })?;
        if !is_valid_designator(s) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid schematic reference designator '{s}'"
            )));
        }
        if !seen.insert(s) {
            return Err(BrokerError::InvalidArg(format!(
                "duplicate reference designator '{s}'"
            )));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_model_state(val: &Value) -> Result<ViewerModelState, BrokerError> {
    let obj = val
        .as_object()
        .ok_or_else(|| BrokerError::InvalidArg("'model' must be an object".into()))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "asset_id" | "variant" | "revision_tag") {
            return Err(BrokerError::InvalidArg(format!(
                "unknown field 'model.{key}'"
            )));
        }
    }
    let asset_id = obj.get("asset_id").and_then(Value::as_str).ok_or_else(|| {
        BrokerError::InvalidArg("missing required string 'model.asset_id'".into())
    })?;
    if !is_valid_asset_id(asset_id) {
        return Err(BrokerError::InvalidArg(format!(
            "invalid model.asset_id '{asset_id}'"
        )));
    }
    let variant = obj
        .get("variant")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'model.variant'".into()))?;
    if !matches!(variant, "real_cad" | "component_granular") {
        return Err(BrokerError::InvalidArg(format!(
            "invalid model.variant '{variant}' (expected real_cad|component_granular)"
        )));
    }
    let revision_tag = match obj.get("revision_tag") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let tag = v.as_str().ok_or_else(|| {
                BrokerError::InvalidArg("'model.revision_tag' must be a string".into())
            })?;
            if !is_valid_revision_tag(tag) {
                return Err(BrokerError::InvalidArg(format!(
                    "invalid model.revision_tag '{tag}'"
                )));
            }
            Some(tag.to_string())
        }
    };
    Ok(ViewerModelState {
        asset_id: asset_id.to_string(),
        variant: variant.to_string(),
        revision_tag,
    })
}

fn parse_camera_state(args: &Value) -> Result<ViewerCameraState, BrokerError> {
    let obj = args
        .as_object()
        .ok_or_else(|| BrokerError::InvalidArg("camera payload must be a JSON object".into()))?;
    if obj.contains_key("preset") {
        if obj.len() != 1 {
            return Err(BrokerError::InvalidArg(
                "preset camera must contain only 'preset'".into(),
            ));
        }
        let preset = obj
            .get("preset")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::InvalidArg("'preset' must be a string".into()))?;
        if !matches!(
            preset,
            "iso_front"
                | "iso_rear"
                | "front"
                | "rear"
                | "left"
                | "right"
                | "top"
                | "bottom"
                | "pcb_top"
                | "pcb_bottom"
                | "pogo_dock"
                | "display_ramp"
        ) {
            return Err(BrokerError::InvalidArg(format!(
                "invalid camera preset '{preset}'"
            )));
        }
        return Ok(ViewerCameraState::Preset {
            preset: preset.to_string(),
        });
    }
    if obj.contains_key("position") {
        for key in obj.keys() {
            if !matches!(key.as_str(), "position" | "target" | "fov") {
                return Err(BrokerError::InvalidArg(format!(
                    "unknown field '{key}' in explicit camera"
                )));
            }
        }
        let position = parse_vec3(
            obj.get("position")
                .ok_or_else(|| BrokerError::InvalidArg("missing 'position'".into()))?,
            "position",
        )?;
        let target = parse_vec3(
            obj.get("target")
                .ok_or_else(|| BrokerError::InvalidArg("missing 'target'".into()))?,
            "target",
        )?;
        let fov = parse_finite_f64(
            obj.get("fov")
                .ok_or_else(|| BrokerError::InvalidArg("missing 'fov'".into()))?,
            "fov",
            10.0,
            120.0,
        )?;
        return Ok(ViewerCameraState::Explicit {
            position,
            target,
            fov,
        });
    }
    if obj.contains_key("azimuth_deg") {
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "azimuth_deg" | "elevation_deg" | "distance_mm" | "target"
            ) {
                return Err(BrokerError::InvalidArg(format!(
                    "unknown field '{key}' in spherical camera"
                )));
            }
        }
        let azimuth_deg = parse_finite_f64(
            obj.get("azimuth_deg")
                .ok_or_else(|| BrokerError::InvalidArg("missing 'azimuth_deg'".into()))?,
            "azimuth_deg",
            -360.0,
            360.0,
        )?;
        let elevation_deg = parse_finite_f64(
            obj.get("elevation_deg")
                .ok_or_else(|| BrokerError::InvalidArg("missing 'elevation_deg'".into()))?,
            "elevation_deg",
            -89.9,
            89.9,
        )?;
        let distance_mm = parse_finite_f64(
            obj.get("distance_mm")
                .ok_or_else(|| BrokerError::InvalidArg("missing 'distance_mm'".into()))?,
            "distance_mm",
            10.0,
            2000.0,
        )?;
        let target = parse_vec3(
            obj.get("target")
                .ok_or_else(|| BrokerError::InvalidArg("missing 'target'".into()))?,
            "target",
        )?;
        return Ok(ViewerCameraState::Spherical {
            azimuth_deg,
            elevation_deg,
            distance_mm,
            target,
        });
    }

    Err(BrokerError::InvalidArg(
        "camera must specify either 'preset', explicit {position, target, fov}, or spherical {azimuth_deg, elevation_deg, distance_mm, target}".into(),
    ))
}

fn bump_revision(state: &mut ViewerStateV1) -> Result<(), BrokerError> {
    if state.revision >= VIEWER_MAX_REVISION {
        return Err(BrokerError::InvalidArg(
            "viewer revision reached schema maximum".into(),
        ));
    }
    state.revision += 1;
    Ok(())
}

/// Applies `hardware.viewer_set_view` to `state` and increments `revision`.
pub fn apply_viewer_set_view(
    state: &mut ViewerStateV1,
    args: &Value,
) -> Result<ViewerStateV1, BrokerError> {
    let obj = args
        .as_object()
        .ok_or_else(|| BrokerError::InvalidArg("viewer_set_view args must be an object".into()))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "mode" | "model") {
            return Err(BrokerError::InvalidArg(format!(
                "unknown viewer_set_view field '{key}'"
            )));
        }
    }
    let mode = obj
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::InvalidArg("missing required string 'mode'".into()))?;
    if !matches!(mode, "3d" | "schematic" | "split") {
        return Err(BrokerError::InvalidArg(format!(
            "invalid viewer mode '{mode}' (expected 3d|schematic|split)"
        )));
    }
    let next_model = match obj.get("model") {
        None | Some(Value::Null) => state.model.clone(),
        Some(v) => parse_model_state(v)?,
    };

    state.mode = mode.to_string();
    state.model = next_model;
    bump_revision(state)?;
    Ok(state.clone())
}

/// Applies `hardware.viewer_set_camera` to `state` and increments `revision`.
pub fn apply_viewer_set_camera(
    state: &mut ViewerStateV1,
    args: &Value,
) -> Result<ViewerStateV1, BrokerError> {
    let camera = parse_camera_state(args)?;
    state.camera = camera;
    bump_revision(state)?;
    Ok(state.clone())
}

/// Applies `hardware.viewer_set_blowout` to `state` and increments `revision`.
pub fn apply_viewer_set_blowout(
    state: &mut ViewerStateV1,
    args: &Value,
) -> Result<ViewerStateV1, BrokerError> {
    let obj = args.as_object().ok_or_else(|| {
        BrokerError::InvalidArg("viewer_set_blowout args must be an object".into())
    })?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "mode" | "factor" | "show_cables") {
            return Err(BrokerError::InvalidArg(format!(
                "unknown viewer_set_blowout field '{key}'"
            )));
        }
    }
    let mode = match obj.get("mode") {
        Some(v) => {
            let m = v
                .as_str()
                .ok_or_else(|| BrokerError::InvalidArg("'mode' must be a string".into()))?;
            if !matches!(
                m,
                "assembled" | "cutaway" | "full_blowout" | "pcb_ic_blowout"
            ) {
                return Err(BrokerError::InvalidArg(format!(
                    "invalid blowout mode '{m}'"
                )));
            }
            m.to_string()
        }
        None => state.blowout.mode.clone(),
    };
    let factor = match obj.get("factor") {
        Some(v) => parse_finite_f64(v, "factor", 0.0, 1.0)?,
        None => state.blowout.factor,
    };
    let show_cables = match obj.get("show_cables") {
        Some(v) => v
            .as_bool()
            .ok_or_else(|| BrokerError::InvalidArg("'show_cables' must be a boolean".into()))?,
        None => state.blowout.show_cables,
    };

    state.blowout = ViewerBlowoutState {
        mode,
        factor,
        show_cables,
    };
    bump_revision(state)?;
    Ok(state.clone())
}

/// Applies `hardware.viewer_select_parts` to `state` and increments `revision`.
pub fn apply_viewer_select_parts(
    state: &mut ViewerStateV1,
    args: &Value,
) -> Result<ViewerStateV1, BrokerError> {
    let obj = args.as_object().ok_or_else(|| {
        BrokerError::InvalidArg("viewer_select_parts args must be an object".into())
    })?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "selected" | "isolated" | "hidden" | "xray") {
            return Err(BrokerError::InvalidArg(format!(
                "unknown viewer_select_parts field '{key}'"
            )));
        }
    }
    let selected = match obj.get("selected") {
        Some(v) => parse_part_id_list(v, "selected")?,
        None => state.selection.selected.clone(),
    };
    let isolated = match obj.get("isolated") {
        Some(v) => parse_part_id_list(v, "isolated")?,
        None => state.selection.isolated.clone(),
    };
    let hidden = match obj.get("hidden") {
        Some(v) => parse_part_id_list(v, "hidden")?,
        None => state.selection.hidden.clone(),
    };
    let xray = match obj.get("xray") {
        Some(v) => parse_part_id_list(v, "xray")?,
        None => state.selection.xray.clone(),
    };

    state.selection = ViewerSelectionState {
        selected,
        isolated,
        hidden,
        xray,
    };
    bump_revision(state)?;
    Ok(state.clone())
}

/// Applies `hardware.viewer_set_schematic` to `state` and increments `revision`.
pub fn apply_viewer_set_schematic(
    state: &mut ViewerStateV1,
    args: &Value,
) -> Result<ViewerStateV1, BrokerError> {
    let obj = args.as_object().ok_or_else(|| {
        BrokerError::InvalidArg("viewer_set_schematic args must be an object".into())
    })?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "board" | "sheet" | "zoom" | "pan" | "highlight_designators"
        ) {
            return Err(BrokerError::InvalidArg(format!(
                "unknown viewer_set_schematic field '{key}'"
            )));
        }
    }
    let board = match obj.get("board") {
        Some(v) => {
            let b = v
                .as_str()
                .ok_or_else(|| BrokerError::InvalidArg("'board' must be a string".into()))?;
            if !matches!(b, "terminal" | "pad") {
                return Err(BrokerError::InvalidArg(format!(
                    "invalid schematic board '{b}' (expected terminal|pad)"
                )));
            }
            b.to_string()
        }
        None => state.schematic.board.clone(),
    };
    let sheet = match obj.get("sheet") {
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| BrokerError::InvalidArg("'sheet' must be a string".into()))?;
            if !is_valid_sheet_id(s) {
                return Err(BrokerError::InvalidArg(format!(
                    "invalid schematic sheet '{s}'"
                )));
            }
            s.to_string()
        }
        None => state.schematic.sheet.clone(),
    };
    let zoom = match obj.get("zoom") {
        Some(v) => parse_finite_f64(v, "zoom", 0.1, 20.0)?,
        None => state.schematic.zoom,
    };
    let pan = match obj.get("pan") {
        Some(v) => {
            let p_obj = v
                .as_object()
                .ok_or_else(|| BrokerError::InvalidArg("'pan' must be an object {x, y}".into()))?;
            for k in p_obj.keys() {
                if !matches!(k.as_str(), "x" | "y") {
                    return Err(BrokerError::InvalidArg(format!("unknown pan field '{k}'")));
                }
            }
            let x = parse_finite_f64(
                p_obj
                    .get("x")
                    .ok_or_else(|| BrokerError::InvalidArg("missing 'pan.x'".into()))?,
                "pan.x",
                -10000.0,
                10000.0,
            )?;
            let y = parse_finite_f64(
                p_obj
                    .get("y")
                    .ok_or_else(|| BrokerError::InvalidArg("missing 'pan.y'".into()))?,
                "pan.y",
                -10000.0,
                10000.0,
            )?;
            ViewerSchematicPan { x, y }
        }
        None => state.schematic.pan,
    };
    let highlight_designators = match obj.get("highlight_designators") {
        Some(v) => parse_designators(v)?,
        None => state.schematic.highlight_designators.clone(),
    };

    state.schematic = ViewerSchematicState {
        board,
        sheet,
        zoom,
        pan,
        highlight_designators,
    };
    bump_revision(state)?;
    Ok(state.clone())
}

/// Applies `hardware.viewer_reset`, restoring defaults while preserving monotonic `revision`
/// and `applied_revision`.
pub fn apply_viewer_reset(state: &mut ViewerStateV1) -> Result<ViewerStateV1, BrokerError> {
    let prev_rev = state.revision;
    let prev_applied = state.applied_revision;
    *state = ViewerStateV1 {
        revision: prev_rev,
        applied_revision: prev_applied,
        ..ViewerStateV1::default()
    };
    bump_revision(state)?;
    Ok(state.clone())
}

/// Applies `hardware.viewer_ack_state`, updating `applied_revision` monotonically while enforcing
/// the `applied_revision <= revision` invariant.
pub fn apply_viewer_ack_state(
    state: &mut ViewerStateV1,
    args: &Value,
) -> Result<ViewerStateV1, BrokerError> {
    let obj = args
        .as_object()
        .ok_or_else(|| BrokerError::InvalidArg("viewer_ack_state args must be an object".into()))?;
    for key in obj.keys() {
        if key != "applied_revision" {
            return Err(BrokerError::InvalidArg(format!(
                "unknown viewer_ack_state field '{key}'"
            )));
        }
    }
    let ack = obj
        .get("applied_revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            BrokerError::InvalidArg(
                "missing required non-negative integer 'applied_revision'".into(),
            )
        })?;
    if ack > VIEWER_MAX_REVISION {
        return Err(BrokerError::InvalidArg(format!(
            "'applied_revision' ({ack}) exceeds maximum {VIEWER_MAX_REVISION}"
        )));
    }
    if ack > state.revision {
        return Err(BrokerError::InvalidArg(format!(
            "'applied_revision' ({ack}) cannot exceed current revision ({})",
            state.revision
        )));
    }
    if ack > state.applied_revision {
        state.applied_revision = ack;
    }
    Ok(state.clone())
}

/// Parses and validates `hardware.viewer_capture_screenshot` arguments, writes a `0600` PNG file
/// atomically inside the `0700` `screenshots_dir`, and returns a path-only [`ViewerScreenshotResult`].
pub fn capture_viewer_screenshot_to_dir(
    state: &ViewerStateV1,
    args: &Value,
    screenshots_dir: &Path,
) -> Result<ViewerScreenshotResult, BrokerError> {
    let obj = args.as_object().ok_or_else(|| {
        BrokerError::InvalidArg("viewer_capture_screenshot args must be an object".into())
    })?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "width" | "height" | "wait_for_revision") {
            return Err(BrokerError::InvalidArg(format!(
                "unknown viewer_capture_screenshot field '{key}'"
            )));
        }
    }
    let width = match obj.get("width") {
        None | Some(Value::Null) => DEFAULT_SCREENSHOT_WIDTH,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                BrokerError::InvalidArg("'width' must be an integer 1..=8192".into())
            })?;
            if n == 0 || n > u64::from(MAX_SCREENSHOT_DIMENSION) {
                return Err(BrokerError::InvalidArg(format!(
                    "'width' ({n}) must be in 1..={MAX_SCREENSHOT_DIMENSION}"
                )));
            }
            n as u32
        }
    };
    let height = match obj.get("height") {
        None | Some(Value::Null) => DEFAULT_SCREENSHOT_HEIGHT,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                BrokerError::InvalidArg("'height' must be an integer 1..=8192".into())
            })?;
            if n == 0 || n > u64::from(MAX_SCREENSHOT_DIMENSION) {
                return Err(BrokerError::InvalidArg(format!(
                    "'height' ({n}) must be in 1..={MAX_SCREENSHOT_DIMENSION}"
                )));
            }
            n as u32
        }
    };
    if let Some(wait_val) = obj.get("wait_for_revision")
        && !wait_val.is_null()
    {
        let wait_rev = wait_val.as_u64().ok_or_else(|| {
            BrokerError::InvalidArg("'wait_for_revision' must be a non-negative integer".into())
        })?;
        if wait_rev > VIEWER_MAX_REVISION {
            return Err(BrokerError::InvalidArg(format!(
                "'wait_for_revision' ({wait_rev}) exceeds maximum {VIEWER_MAX_REVISION}"
            )));
        }
        if wait_rev > state.applied_revision {
            return Err(BrokerError::Timeout(0));
        }
    }

    ensure_secure_cache_dir(screenshots_dir)?;

    let png_bytes = encode_solid_indexed_png(width, height)?;
    let sha256 = sha256_hex(&png_bytes);
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let seq = SCREENSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let filename = format!("viewer-r{}-{ts_ms}-{seq}.png", state.revision);
    let tmp_name = format!(".{filename}.tmp.{}", std::process::id());
    let tmp_path = screenshots_dir.join(&tmp_name);
    let final_path = screenshots_dir.join(&filename);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|source| BrokerError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    if let Err(source) = file.write_all(&png_bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BrokerError::Io {
            path: tmp_path,
            source,
        });
    }
    drop(file);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        BrokerError::Io {
            path: tmp_path.clone(),
            source,
        }
    })?;
    fs::rename(&tmp_path, &final_path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        BrokerError::Io {
            path: final_path,
            source,
        }
    })?;

    Ok(ViewerScreenshotResult {
        path: format!("{VIEWER_SCREENSHOT_REL_PREFIX}{filename}"),
        width,
        height,
        revision: state.revision,
        sha256,
    })
}

fn ensure_secure_cache_dir(dir: &Path) -> Result<(), BrokerError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| BrokerError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            BrokerError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    verify_dir_permissions(dir)?;
    Ok(())
}

/// Encodes a valid, minimal 1-bit indexed PNG (`color_type = 3`, `bit_depth = 1`) of exact
/// dimensions `width x height` using zlib stored blocks and IEEE CRC-32 + Adler-32.
fn encode_solid_indexed_png(width: u32, height: u32) -> Result<Vec<u8>, BrokerError> {
    let row_bytes = usize::try_from(width)
        .map_err(|_| BrokerError::InvalidArg("width overflow".into()))?
        .div_ceil(8);
    let scanline_len = row_bytes + 1; // 1 filter byte (0x00) + packed 1-bit pixels
    let height_usize =
        usize::try_from(height).map_err(|_| BrokerError::InvalidArg("height overflow".into()))?;
    let raw_len = scanline_len
        .checked_mul(height_usize)
        .ok_or_else(|| BrokerError::InvalidArg("screenshot buffer size overflow".into()))?;

    // Zlib stream: 2-byte header (0x78 0x01) + stored deflate blocks (max 65535 B each) + 4-byte Adler-32.
    let mut zlib = Vec::with_capacity(raw_len + (raw_len / 65535 + 1) * 5 + 8);
    zlib.push(0x78);
    zlib.push(0x01);

    let mut remaining = raw_len;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    const ADLER_MOD: u32 = 65_521;

    // All raw bytes are 0x00 (filter=0, palette index=0); Adler-32 for N zero bytes is s1=1, s2=(N % 65521).
    while remaining > 0 {
        let block_len = remaining.min(65_535);
        remaining -= block_len;
        let is_final = u8::from(remaining == 0);
        zlib.push(is_final);
        let len_u16 = block_len as u16;
        let nlen_u16 = !len_u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&nlen_u16.to_le_bytes());
        zlib.resize(zlib.len() + block_len, 0u8);
        s2 = (s2 + (block_len as u32 % ADLER_MOD) * s1) % ADLER_MOD;
    }
    s1 %= ADLER_MOD;
    let adler32 = (s2 << 16) | s1;
    zlib.extend_from_slice(&adler32.to_be_bytes());

    let mut png = Vec::with_capacity(64 + zlib.len());
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 1; // bit depth = 1
    ihdr[9] = 3; // color type = indexed
    ihdr[10] = 0; // compression = deflate
    ihdr[11] = 0; // filter = standard
    ihdr[12] = 0; // interlace = none
    append_png_chunk(&mut png, b"IHDR", &ihdr);

    // 1-color dark obsidian palette (#121418) matching OwO Hardware Viewer background.
    append_png_chunk(&mut png, b"PLTE", &[0x12, 0x14, 0x18]);
    append_png_chunk(&mut png, b"IDAT", &zlib);
    append_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn append_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

/// Serializes `ViewerStateV1` to a JSON `Value`.
pub fn viewer_state_to_value(state: &ViewerStateV1) -> Result<Value, BrokerError> {
    serde_json::to_value(state).map_err(|_| BrokerError::Framing)
}

/// JSON Schema helpers for `hardware.viewer_*` tool definitions.
#[must_use]
pub fn viewer_set_view_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "mode": { "type": "string", "enum": ["3d", "schematic", "split"] },
            "model": {
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "variant": { "type": "string", "enum": ["real_cad", "component_granular"] },
                    "revision_tag": { "type": "string", "minLength": 1, "maxLength": 64 }
                },
                "required": ["asset_id", "variant"],
                "additionalProperties": false
            }
        },
        "required": ["mode"],
        "additionalProperties": false
    })
}
