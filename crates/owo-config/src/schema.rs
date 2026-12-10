use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};

use regex_lite::Regex;
use serde_json::{Map, Number, Value};
use toml_edit::{DocumentMut, Item, TableLike, Value as TomlValue};

use crate::error::ConfigError;
use crate::manifest::{DiscoveredManifest, read_manifest_file_safe};
use crate::model::{MuxApps, validate_mux_app_preset};
use crate::paths::{ConfigFile, CoreConfigFile, is_reserved_core_name, is_valid_component_id};
use crate::secrets::{scan_json_for_secrets, scan_raw_text_for_secrets};

/// All 24 canonical color slot keys matching `schemas/v1/owo.schema.json` and `themes/themes.json`.
pub const CANONICAL_COLOR_SLOTS: [&str; 24] = [
    "canvas_bg",
    "bg_window",
    "bg_panel",
    "bg_surface",
    "bg_surface_active",
    "bg_surface_hover",
    "border_subtle",
    "border_accent",
    "text_primary",
    "text_secondary",
    "text_muted",
    "status_running",
    "status_attention",
    "status_stopped",
    "status_error",
    "context_warn",
    "accent_primary",
    "accent_primary_hover",
    "accent_text",
    "helper_accent",
    "helper_text",
    "terminal_bg",
    "terminal_fg",
    "terminal_cursor",
];

/// All 6 canonical 56px Vector Ambient Top Bar preset IDs matching `themes/themes.json`.
pub const CANONICAL_AMBIENT_PRESETS: [&str; 6] = [
    "harmonic_ribbons",
    "topographic_isolines",
    "constellation_telemetry",
    "voice_oscilloscope",
    "architectural_horizon",
    "watchmaker_orbital_arcs",
];

/// Core schemas embedded directly in `owo-config` (minified at build time by `build.rs`).
const OWO_SCHEMA_JSON: &str =
    include_str!(concat!(env!("OUT_DIR"), "/schemas_min/owo.schema.json"));
const MCP_POLICY_SCHEMA_JSON: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/schemas_min/mcp-policy.schema.json"
));
const COMPONENT_MANIFEST_SCHEMA_JSON: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/schemas_min/component-manifest.schema.json"
));

/// Built-in offline fallback schemas for migration compatibility when a drop-in manifest is not
/// yet installed on disk. Dynamic schemas registered from validated drop-in manifests always win.
const BUILTIN_FALLBACK_SCHEMAS: &[(&str, &str)] = &[
    (
        "mux",
        include_str!(concat!(env!("OUT_DIR"), "/schemas_min/mux.schema.json")),
    ),
    (
        "speak",
        include_str!(concat!(env!("OUT_DIR"), "/schemas_min/speak.schema.json")),
    ),
    (
        "hardware",
        include_str!(concat!(
            env!("OUT_DIR"),
            "/schemas_min/hardware.schema.json"
        )),
    ),
    (
        "macros",
        include_str!(concat!(env!("OUT_DIR"), "/schemas_min/macros.schema.json")),
    ),
    (
        "print",
        include_str!(concat!(env!("OUT_DIR"), "/schemas_min/print.schema.json")),
    ),
    (
        "maker",
        include_str!(concat!(env!("OUT_DIR"), "/schemas_min/maker.schema.json")),
    ),
    (
        "harness",
        include_str!(concat!(env!("OUT_DIR"), "/schemas_min/harness.schema.json")),
    ),
];

fn dynamic_registry() -> &'static RwLock<HashMap<String, Arc<Value>>> {
    static REGISTRY: OnceLock<RwLock<HashMap<String, Arc<Value>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

fn builtin_fallback_cache() -> &'static RwLock<HashMap<String, Arc<Value>>> {
    static CACHE: OnceLock<RwLock<HashMap<String, Arc<Value>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Maximum JSON Schema validation / `$ref` recursion depth (prevents stack overflow on cyclic `$ref`).
const MAX_SCHEMA_DEPTH: usize = 64;

fn parse_component_schema(service_id: &str, raw_json: &str) -> Result<Arc<Value>, ConfigError> {
    if !is_valid_component_id(service_id) || is_reserved_core_name(service_id) {
        return Err(ConfigError::InvalidKey(format!(
            "invalid component schema id '{service_id}'"
        )));
    }
    let label = format!("{service_id}.schema.json");
    scan_raw_text_for_secrets(&label, raw_json)?;
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|err| ConfigError::SchemaViolation {
            file: label.clone(),
            json_path: "$".into(),
            message: format!("failed to parse component schema JSON: {err}"),
        })?;
    if !parsed.is_object() {
        return Err(ConfigError::SchemaViolation {
            file: label,
            json_path: "$".into(),
            message: "component schema root must be a JSON object".into(),
        });
    }
    scan_json_for_secrets(&label, &parsed)?;
    Ok(Arc::new(parsed))
}

/// Registers a Draft 2020-12 JSON Schema for a drop-in component (`<service_id>.toml`).
pub fn register_component_schema_json(service_id: &str, raw_json: &str) -> Result<(), ConfigError> {
    let schema = parse_component_schema(service_id, raw_json)?;
    let mut guard = dynamic_registry()
        .write()
        .map_err(|_| ConfigError::LockPoisoned)?;
    guard.insert(service_id.to_string(), schema);
    Ok(())
}

/// Loads and registers config schemas from a slice of validated [`DiscoveredManifest`]s.
/// Returns the number of component schemas successfully registered.
pub fn register_manifest_schemas(manifests: &[DiscoveredManifest]) -> usize {
    let mut count = 0usize;
    for discovered in manifests {
        let Some(ref schema_path) = discovered.resolved_schema_path else {
            continue;
        };
        let Ok(raw) = read_manifest_file_safe(schema_path) else {
            continue;
        };
        if register_component_schema_json(&discovered.manifest.service_id, &raw).is_ok() {
            count += 1;
        }
    }
    count
}

/// Replaces the dynamic component schema registry with schemas from `manifests`.
/// Components whose manifests were removed are unregistered automatically.
pub fn sync_manifest_schemas(manifests: &[DiscoveredManifest]) {
    let mut next: HashMap<String, Arc<Value>> = HashMap::new();
    for discovered in manifests {
        let Some(ref schema_path) = discovered.resolved_schema_path else {
            continue;
        };
        let Ok(raw) = read_manifest_file_safe(schema_path) else {
            continue;
        };
        if let Ok(schema) = parse_component_schema(&discovered.manifest.service_id, &raw) {
            next.insert(discovered.manifest.service_id.clone(), schema);
        }
    }
    if let Ok(mut guard) = dynamic_registry().write() {
        *guard = next;
    }
}

/// Returns the canonical embedded JSON Schema text for core files or built-in offline fallbacks.
#[must_use]
pub fn raw_schema_json(file: &ConfigFile) -> Option<&'static str> {
    match file {
        ConfigFile::Core(CoreConfigFile::Owo) => Some(OWO_SCHEMA_JSON),
        ConfigFile::Core(CoreConfigFile::McpPolicy) => Some(MCP_POLICY_SCHEMA_JSON),
        ConfigFile::Component(id) => BUILTIN_FALLBACK_SCHEMAS
            .iter()
            .find(|(k, _)| *k == id.as_str())
            .map(|(_, v)| *v),
    }
}

/// Returns `true` if a schema is available (core, dynamic manifest, or built-in fallback) for `file`.
#[must_use]
pub fn has_schema_for(file: &ConfigFile) -> bool {
    match file {
        ConfigFile::Core(_) => true,
        ConfigFile::Component(id) => {
            if let Ok(guard) = dynamic_registry().read()
                && guard.contains_key(id.as_str())
            {
                return true;
            }
            BUILTIN_FALLBACK_SCHEMAS
                .iter()
                .any(|(k, _)| *k == id.as_str())
        }
    }
}

fn parse_static_schema(
    slot: &'static OnceLock<Result<Arc<Value>, String>>,
    raw: &str,
    name: &str,
) -> Result<Arc<Value>, ConfigError> {
    let res = slot.get_or_init(|| {
        serde_json::from_str::<Value>(raw)
            .map(Arc::new)
            .map_err(|e| e.to_string())
    });
    match res {
        Ok(v) => Ok(Arc::clone(v)),
        Err(msg) => Err(ConfigError::SchemaViolation {
            file: name.to_string(),
            json_path: "$".into(),
            message: format!("failed to parse embedded schema: {msg}"),
        }),
    }
}

fn parsed_schema(file: &ConfigFile) -> Result<Arc<Value>, ConfigError> {
    static OWO: OnceLock<Result<Arc<Value>, String>> = OnceLock::new();
    static MCP_POLICY: OnceLock<Result<Arc<Value>, String>> = OnceLock::new();

    match file {
        ConfigFile::Core(CoreConfigFile::Owo) => {
            parse_static_schema(&OWO, OWO_SCHEMA_JSON, CoreConfigFile::Owo.filename())
        }
        ConfigFile::Core(CoreConfigFile::McpPolicy) => parse_static_schema(
            &MCP_POLICY,
            MCP_POLICY_SCHEMA_JSON,
            CoreConfigFile::McpPolicy.filename(),
        ),
        ConfigFile::Component(id) => {
            // 1. Dynamic schema from validated drop-in component manifest wins.
            if let Ok(guard) = dynamic_registry().read()
                && let Some(schema) = guard.get(id.as_str())
            {
                return Ok(Arc::clone(schema));
            }
            // 2. Built-in offline fallback cache for migration compatibility.
            if let Ok(guard) = builtin_fallback_cache().read()
                && let Some(schema) = guard.get(id.as_str())
            {
                return Ok(Arc::clone(schema));
            }
            if let Some((_, raw)) = BUILTIN_FALLBACK_SCHEMAS
                .iter()
                .find(|(k, _)| *k == id.as_str())
            {
                let parsed: Value =
                    serde_json::from_str(raw).map_err(|msg| ConfigError::SchemaViolation {
                        file: file.filename(),
                        json_path: "$".into(),
                        message: format!("failed to parse fallback schema: {msg}"),
                    })?;
                let arc = Arc::new(parsed);
                if let Ok(mut guard) = builtin_fallback_cache().write() {
                    guard.insert(id.clone(), Arc::clone(&arc));
                }
                return Ok(arc);
            }
            // 3. Fail-closed: unknown component with no registered schema.
            Err(ConfigError::SchemaViolation {
                file: file.filename(),
                json_path: "$".into(),
                message: format!(
                    "no registered component manifest schema for '{id}' (drop-in manifest required)"
                ),
            })
        }
    }
}

/// Validates a parsed JSON value against `component-manifest.schema.json`.
pub fn validate_component_manifest_value(file: &str, val: &Value) -> Result<(), ConfigError> {
    static MANIFEST_SCHEMA: OnceLock<Result<Arc<Value>, String>> = OnceLock::new();
    let schema = parse_static_schema(
        &MANIFEST_SCHEMA,
        COMPONENT_MANIFEST_SCHEMA_JSON,
        "component-manifest.schema.json",
    )?;
    validate_against_schema(file, &schema, &schema, val, "$", false, 0)
}

/// Parses TOML text, rejects secrets, converts to JSON, and validates against the resolved
/// Draft 2020-12 JSON Schema (core embedded, drop-in component manifest, or offline fallback).
pub fn parse_and_validate_toml(
    file: &ConfigFile,
    toml_text: &str,
) -> Result<(DocumentMut, Value), ConfigError> {
    let fname = file.filename();
    scan_raw_text_for_secrets(&fname, toml_text)?;

    let doc: DocumentMut =
        toml_text
            .parse::<DocumentMut>()
            .map_err(|err| ConfigError::TomlParse {
                file: fname.clone(),
                message: err.to_string(),
            })?;

    let json_val = toml_doc_to_json(&doc, &fname)?;
    scan_json_for_secrets(&fname, &json_val)?;

    let schema = parsed_schema(file)?;
    validate_against_schema(&fname, &schema, &schema, &json_val, "$", false, 0)?;

    if file.is_component("mux")
        && let Some(mux_ns) = json_val.get("mux")
    {
        let parsed: MuxApps =
            serde_json::from_value(mux_ns.clone()).map_err(|err| ConfigError::Decode {
                file: fname.clone(),
                message: err.to_string(),
            })?;
        for (id, preset) in &parsed.apps {
            validate_mux_app_preset(id, preset)?;
        }
    }

    Ok((doc, json_val))
}

/// Converts a `toml_edit::DocumentMut` to `serde_json::Value`.
pub fn toml_doc_to_json(doc: &DocumentMut, file: &str) -> Result<Value, ConfigError> {
    table_like_to_json(doc.as_table(), file)
}

fn table_like_to_json(table: &dyn TableLike, file: &str) -> Result<Value, ConfigError> {
    let mut map = Map::new();
    for (k, item) in table.iter() {
        if let Some(val) = item_to_json(item, file)? {
            map.insert(k.to_string(), val);
        }
    }
    Ok(Value::Object(map))
}

fn item_to_json(item: &Item, file: &str) -> Result<Option<Value>, ConfigError> {
    match item {
        Item::None => Ok(None),
        Item::Value(v) => Ok(Some(toml_value_to_json(v, file)?)),
        Item::Table(t) => Ok(Some(table_like_to_json(t, file)?)),
        Item::ArrayOfTables(aot) => {
            let mut arr = Vec::with_capacity(aot.len());
            for tbl in aot.iter() {
                arr.push(table_like_to_json(tbl, file)?);
            }
            Ok(Some(Value::Array(arr)))
        }
    }
}

fn toml_value_to_json(val: &TomlValue, file: &str) -> Result<Value, ConfigError> {
    match val {
        TomlValue::String(s) => Ok(Value::String(s.value().clone())),
        TomlValue::Integer(i) => Ok(Value::Number(Number::from(*i.value()))),
        TomlValue::Float(f) => {
            let n = Number::from_f64(*f.value()).ok_or_else(|| ConfigError::TomlParse {
                file: file.to_string(),
                message: "non-finite float (NaN/Infinity) is not valid in JSON Schema".into(),
            })?;
            Ok(Value::Number(n))
        }
        TomlValue::Boolean(b) => Ok(Value::Bool(*b.value())),
        TomlValue::Datetime(dt) => Ok(Value::String(dt.value().to_string())),
        TomlValue::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr.iter() {
                out.push(toml_value_to_json(elem, file)?);
            }
            Ok(Value::Array(out))
        }
        TomlValue::InlineTable(it) => table_like_to_json(it, file),
    }
}

fn resolve_ref<'a>(
    root: &'a Value,
    reference: &str,
    file: &str,
    path: &str,
) -> Result<&'a Value, ConfigError> {
    let pointer = reference
        .strip_prefix('#')
        .ok_or_else(|| ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("unsupported external $ref '{reference}'"),
        })?;
    root.pointer(pointer)
        .ok_or_else(|| ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("unresolvable $ref '{reference}'"),
        })
}

fn validate_against_schema(
    file: &str,
    root: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
    inherit_no_additional: bool,
    depth: usize,
) -> Result<(), ConfigError> {
    if depth >= MAX_SCHEMA_DEPTH {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("schema validation exceeded maximum depth ({MAX_SCHEMA_DEPTH})"),
        });
    }
    let Some(obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(Value::String(reference)) = obj.get("$ref") {
        let target = resolve_ref(root, reference, file, path)?;
        validate_against_schema(
            file,
            root,
            target,
            instance,
            path,
            inherit_no_additional,
            depth + 1,
        )?;
    }

    if let Some(expected_const) = obj.get("const")
        && instance != expected_const
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("must equal constant {expected_const}"),
        });
    }

    if let Some(Value::Array(variants)) = obj.get("enum")
        && !variants.iter().any(|v| v == instance)
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("value {instance} is not one of allowed enum values"),
        });
    }

    if let Some(not_schema) = obj.get("not")
        && validate_against_schema(file, root, not_schema, instance, path, false, depth + 1).is_ok()
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: "value matched disallowed 'not' constraint".into(),
        });
    }

    if let Some(Value::String(expected_type)) = obj.get("type") {
        let type_ok = match expected_type.as_str() {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            "number" => instance.is_number(),
            "null" => instance.is_null(),
            _ => true,
        };
        if !type_ok {
            return Err(ConfigError::SchemaViolation {
                file: file.to_string(),
                json_path: path.to_string(),
                message: format!("expected type '{expected_type}'"),
            });
        }
    }

    match instance {
        Value::String(s) => validate_string(file, obj, s, path)?,
        Value::Number(n) => validate_number(file, obj, n, path)?,
        Value::Array(arr) => validate_array(file, root, obj, arr, path, depth + 1)?,
        Value::Object(map) => {
            validate_object(file, root, obj, map, path, inherit_no_additional, depth + 1)?
        }
        Value::Null | Value::Bool(_) => {}
    }

    if let Some(Value::Array(branches)) = obj.get("anyOf") {
        let matched = branches.iter().any(|branch| {
            validate_against_schema(file, root, branch, instance, path, false, depth + 1).is_ok()
        });
        if !matched {
            return Err(ConfigError::SchemaViolation {
                file: file.to_string(),
                json_path: path.to_string(),
                message: "value did not match any 'anyOf' branch".into(),
            });
        }
    }

    if let Some(Value::Array(branches)) = obj.get("allOf") {
        for branch in branches {
            validate_against_schema(file, root, branch, instance, path, false, depth + 1)?;
        }
    }

    if let Some(Value::Array(branches)) = obj.get("oneOf") {
        let enforce_closed = obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            .map(|b| !b)
            .unwrap_or(false)
            && !obj.contains_key("properties")
            && !obj.contains_key("patternProperties");
        let mut match_count = 0usize;
        for branch in branches {
            if validate_against_schema(
                file,
                root,
                branch,
                instance,
                path,
                enforce_closed,
                depth + 1,
            )
            .is_ok()
            {
                match_count += 1;
            }
        }
        if match_count != 1 {
            return Err(ConfigError::SchemaViolation {
                file: file.to_string(),
                json_path: path.to_string(),
                message: format!("must match exactly one 'oneOf' branch (matched {match_count})"),
            });
        }
    }

    Ok(())
}

fn validate_string(
    file: &str,
    obj: &Map<String, Value>,
    s: &str,
    path: &str,
) -> Result<(), ConfigError> {
    let char_len = s.chars().count();
    if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64)
        && (char_len as u64) < min_len
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("string length {char_len} is less than minLength {min_len}"),
        });
    }
    if let Some(max_len) = obj.get("maxLength").and_then(Value::as_u64)
        && (char_len as u64) > max_len
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("string length {char_len} exceeds maxLength {max_len}"),
        });
    }
    if let Some(Value::String(pat)) = obj.get("pattern") {
        let re = Regex::new(pat).map_err(|err| ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("invalid regex in schema '{pat}': {err}"),
        })?;
        if !re.is_match(s) {
            return Err(ConfigError::SchemaViolation {
                file: file.to_string(),
                json_path: path.to_string(),
                message: format!("string does not match required pattern '{pat}'"),
            });
        }
    }
    Ok(())
}

fn validate_number(
    file: &str,
    obj: &Map<String, Value>,
    n: &Number,
    path: &str,
) -> Result<(), ConfigError> {
    let Some(val) = n.as_f64() else {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: "number out of representable f64 range".into(),
        });
    };
    if let Some(min) = obj.get("minimum").and_then(Value::as_f64)
        && val < min
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("number {val} is below minimum {min}"),
        });
    }
    if let Some(max) = obj.get("maximum").and_then(Value::as_f64)
        && val > max
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!("number {val} exceeds maximum {max}"),
        });
    }
    Ok(())
}

fn validate_array(
    file: &str,
    root: &Value,
    obj: &Map<String, Value>,
    arr: &[Value],
    path: &str,
    depth: usize,
) -> Result<(), ConfigError> {
    if let Some(min_items) = obj.get("minItems").and_then(Value::as_u64)
        && (arr.len() as u64) < min_items
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!(
                "array has {} items, fewer than minItems {min_items}",
                arr.len()
            ),
        });
    }
    if let Some(max_items) = obj.get("maxItems").and_then(Value::as_u64)
        && (arr.len() as u64) > max_items
    {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: path.to_string(),
            message: format!(
                "array has {} items, exceeding maxItems {max_items}",
                arr.len()
            ),
        });
    }
    if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
        let mut seen = HashSet::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let serialized = serde_json::to_string(item).unwrap_or_default();
            if !seen.insert(serialized) {
                return Err(ConfigError::SchemaViolation {
                    file: file.to_string(),
                    json_path: format!("{path}[{idx}]"),
                    message: "duplicate item violates uniqueItems".into(),
                });
            }
        }
    }
    if let Some(item_schema) = obj.get("items") {
        for (idx, item) in arr.iter().enumerate() {
            validate_against_schema(
                file,
                root,
                item_schema,
                item,
                &format!("{path}[{idx}]"),
                false,
                depth,
            )?;
        }
    }
    Ok(())
}

fn validate_object(
    file: &str,
    root: &Value,
    obj: &Map<String, Value>,
    map: &Map<String, Value>,
    path: &str,
    inherit_no_additional: bool,
    depth: usize,
) -> Result<(), ConfigError> {
    if let Some(Value::Array(req)) = obj.get("required") {
        for key in req {
            if let Some(key_str) = key.as_str()
                && !map.contains_key(key_str)
            {
                return Err(ConfigError::SchemaViolation {
                    file: file.to_string(),
                    json_path: path.to_string(),
                    message: format!("missing required key '{key_str}'"),
                });
            }
        }
    }

    let props = obj.get("properties").and_then(Value::as_object);
    let pat_props = obj.get("patternProperties").and_then(Value::as_object);
    let defer_additional_to_oneof =
        obj.contains_key("oneOf") && props.is_none() && pat_props.is_none();
    let disallow_additional = if defer_additional_to_oneof {
        false
    } else {
        inherit_no_additional
            || obj.get("additionalProperties").and_then(Value::as_bool) == Some(false)
    };

    for (key, val) in map {
        let child_path = format!("{path}.{key}");
        let mut matched = false;

        if let Some(props_map) = props
            && let Some(prop_schema) = props_map.get(key)
        {
            matched = true;
            validate_against_schema(file, root, prop_schema, val, &child_path, false, depth)?;
        }

        if let Some(pat_map) = pat_props {
            for (pat, pat_schema) in pat_map {
                let re = Regex::new(pat).map_err(|err| ConfigError::SchemaViolation {
                    file: file.to_string(),
                    json_path: child_path.clone(),
                    message: format!("invalid patternProperties regex '{pat}': {err}"),
                })?;
                if re.is_match(key) {
                    matched = true;
                    validate_against_schema(
                        file,
                        root,
                        pat_schema,
                        val,
                        &child_path,
                        false,
                        depth,
                    )?;
                }
            }
        }

        if !matched && disallow_additional {
            return Err(ConfigError::SchemaViolation {
                file: file.to_string(),
                json_path: child_path,
                message: format!("unexpected property '{key}' (additionalProperties is false)"),
            });
        }
    }

    Ok(())
}
