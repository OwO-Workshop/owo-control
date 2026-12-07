use std::collections::HashSet;
use std::sync::OnceLock;

use regex_lite::Regex;
use serde_json::{Map, Number, Value};
use toml_edit::{DocumentMut, Item, TableLike, Value as TomlValue};

use crate::error::ConfigError;
use crate::model::{MuxApps, validate_mux_app_preset};
use crate::paths::ConfigFile;
use crate::secrets::{scan_json_for_secrets, scan_raw_text_for_secrets};

const OWO_SCHEMA_JSON: &str = include_str!("../../../.owo-spec/schemas/v1/owo.schema.json");
const MUX_SCHEMA_JSON: &str = include_str!("../../../.owo-spec/schemas/v1/mux.schema.json");
const SPEAK_SCHEMA_JSON: &str = include_str!("../../../.owo-spec/schemas/v1/speak.schema.json");
const HARDWARE_SCHEMA_JSON: &str =
    include_str!("../../../.owo-spec/schemas/v1/hardware.schema.json");
const MACROS_SCHEMA_JSON: &str = include_str!("../../../.owo-spec/schemas/v1/macros.schema.json");
const PRINT_SCHEMA_JSON: &str = include_str!("../../../.owo-spec/schemas/v1/print.schema.json");
const MAKER_SCHEMA_JSON: &str = include_str!("../../../.owo-spec/schemas/v1/maker.schema.json");
const HARNESS_SCHEMA_JSON: &str = include_str!("../../../.owo-spec/schemas/v1/harness.schema.json");
const MCP_POLICY_SCHEMA_JSON: &str =
    include_str!("../../../.owo-spec/schemas/v1/mcp-policy.schema.json");

/// Returns the canonical JSON Schema text synced from `OwO-Workshop/owo-spec`.
#[must_use]
pub const fn raw_schema_json(file: ConfigFile) -> &'static str {
    match file {
        ConfigFile::Owo => OWO_SCHEMA_JSON,
        ConfigFile::Mux => MUX_SCHEMA_JSON,
        ConfigFile::Speak => SPEAK_SCHEMA_JSON,
        ConfigFile::Hardware => HARDWARE_SCHEMA_JSON,
        ConfigFile::Macros => MACROS_SCHEMA_JSON,
        ConfigFile::Print => PRINT_SCHEMA_JSON,
        ConfigFile::Maker => MAKER_SCHEMA_JSON,
        ConfigFile::Harness => HARNESS_SCHEMA_JSON,
        ConfigFile::McpPolicy => MCP_POLICY_SCHEMA_JSON,
    }
}

fn parsed_schema(file: ConfigFile) -> Result<&'static Value, ConfigError> {
    fn parse_once<'a>(
        slot: &'a OnceLock<Result<Value, String>>,
        raw: &str,
        name: &str,
    ) -> Result<&'a Value, ConfigError> {
        let res = slot.get_or_init(|| serde_json::from_str(raw).map_err(|e| e.to_string()));
        match res {
            Ok(v) => Ok(v),
            Err(msg) => Err(ConfigError::SchemaViolation {
                file: name.to_string(),
                json_path: "$".into(),
                message: format!("failed to parse embedded schema: {msg}"),
            }),
        }
    }

    static OWO: OnceLock<Result<Value, String>> = OnceLock::new();
    static MUX: OnceLock<Result<Value, String>> = OnceLock::new();
    static SPEAK: OnceLock<Result<Value, String>> = OnceLock::new();
    static HARDWARE: OnceLock<Result<Value, String>> = OnceLock::new();
    static MACROS: OnceLock<Result<Value, String>> = OnceLock::new();
    static PRINT: OnceLock<Result<Value, String>> = OnceLock::new();
    static MAKER: OnceLock<Result<Value, String>> = OnceLock::new();
    static HARNESS: OnceLock<Result<Value, String>> = OnceLock::new();
    static MCP_POLICY: OnceLock<Result<Value, String>> = OnceLock::new();

    match file {
        ConfigFile::Owo => parse_once(&OWO, OWO_SCHEMA_JSON, file.filename()),
        ConfigFile::Mux => parse_once(&MUX, MUX_SCHEMA_JSON, file.filename()),
        ConfigFile::Speak => parse_once(&SPEAK, SPEAK_SCHEMA_JSON, file.filename()),
        ConfigFile::Hardware => parse_once(&HARDWARE, HARDWARE_SCHEMA_JSON, file.filename()),
        ConfigFile::Macros => parse_once(&MACROS, MACROS_SCHEMA_JSON, file.filename()),
        ConfigFile::Print => parse_once(&PRINT, PRINT_SCHEMA_JSON, file.filename()),
        ConfigFile::Maker => parse_once(&MAKER, MAKER_SCHEMA_JSON, file.filename()),
        ConfigFile::Harness => parse_once(&HARNESS, HARNESS_SCHEMA_JSON, file.filename()),
        ConfigFile::McpPolicy => parse_once(&MCP_POLICY, MCP_POLICY_SCHEMA_JSON, file.filename()),
    }
}

/// Parses TOML text, rejects secrets, converts to JSON, and validates against `schemas/v1/<file>.schema.json`.
pub fn parse_and_validate_toml(
    file: ConfigFile,
    toml_text: &str,
) -> Result<(DocumentMut, Value), ConfigError> {
    let fname = file.filename();
    scan_raw_text_for_secrets(fname, toml_text)?;

    let doc: DocumentMut =
        toml_text
            .parse::<DocumentMut>()
            .map_err(|err| ConfigError::TomlParse {
                file: fname.to_string(),
                message: err.to_string(),
            })?;

    let json_val = toml_doc_to_json(&doc, fname)?;
    scan_json_for_secrets(fname, &json_val)?;

    let schema = parsed_schema(file)?;
    if file == ConfigFile::Owo
        && let Some(updates_val) = json_val.get("updates")
    {
        validate_owo_updates_section(fname, updates_val)?;
        let mut stripped = json_val.clone();
        if let Some(map) = stripped.as_object_mut() {
            map.remove("updates");
        }
        validate_against_schema(fname, schema, schema, &stripped, "$", false)?;
    } else {
        validate_against_schema(fname, schema, schema, &json_val, "$", false)?;
    }

    if file == ConfigFile::Mux
        && let Some(mux_ns) = json_val.get("mux")
    {
        let parsed: MuxApps =
            serde_json::from_value(mux_ns.clone()).map_err(|err| ConfigError::Decode {
                file: fname.to_string(),
                message: err.to_string(),
            })?;
        for (id, preset) in &parsed.apps {
            validate_mux_app_preset(id, preset)?;
        }
    }

    Ok((doc, json_val))
}

fn validate_owo_updates_section(file: &str, val: &Value) -> Result<(), ConfigError> {
    let Some(map) = val.as_object() else {
        return Err(ConfigError::SchemaViolation {
            file: file.to_string(),
            json_path: "$.updates".into(),
            message: "expected type 'object'".into(),
        });
    };
    for (k, v) in map {
        if !matches!(k.as_str(), "auto_check" | "auto_apply") {
            return Err(ConfigError::SchemaViolation {
                file: file.to_string(),
                json_path: format!("$.updates.{k}"),
                message: format!("unexpected property '{k}' (additionalProperties is false)"),
            });
        }
        if !v.is_boolean() {
            return Err(ConfigError::SchemaViolation {
                file: file.to_string(),
                json_path: format!("$.updates.{k}"),
                message: "expected type 'boolean'".into(),
            });
        }
    }
    Ok(())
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
) -> Result<(), ConfigError> {
    let Some(obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(Value::String(reference)) = obj.get("$ref") {
        let target = resolve_ref(root, reference, file, path)?;
        validate_against_schema(file, root, target, instance, path, inherit_no_additional)?;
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
        && validate_against_schema(file, root, not_schema, instance, path, false).is_ok()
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
        Value::Array(arr) => validate_array(file, root, obj, arr, path)?,
        Value::Object(map) => validate_object(file, root, obj, map, path, inherit_no_additional)?,
        Value::Null | Value::Bool(_) => {}
    }

    if let Some(Value::Array(branches)) = obj.get("anyOf") {
        let matched = branches.iter().any(|branch| {
            validate_against_schema(file, root, branch, instance, path, false).is_ok()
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
            validate_against_schema(file, root, branch, instance, path, false)?;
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
            if validate_against_schema(file, root, branch, instance, path, enforce_closed).is_ok() {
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
            validate_against_schema(file, root, prop_schema, val, &child_path, false)?;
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
                    validate_against_schema(file, root, pat_schema, val, &child_path, false)?;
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
