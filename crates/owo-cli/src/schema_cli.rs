//! Deterministic Draft 2020-12 JSON Schema -> CLI flag parser and dynamic `--help` renderer
//! for One-CLI schema-driven dispatch (`products/owo-control.md` §3b).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use owo_config::scan_json_for_secrets;
use owo_ctl::{
    CommandSpec, MAX_JSON_DEPTH, ProductAbilitiesRecord, RiskTier, check_json_depth,
    is_valid_approval_id,
};
use serde_json::{Map, Value};

/// Maximum invocation timeout accepted by `--timeout-ms` (`OWOD.md` §3.3).
pub const MAX_TIMEOUT_MS: u64 = 30_000;
/// Minimum invocation timeout accepted by `--timeout-ms` (`command.schema.json`).
pub const MIN_TIMEOUT_MS: u64 = 100;

/// Global dispatch options shared by `owo <service> <action>` and `owo run`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DispatchOptions {
    pub as_json: bool,
    pub approval_token: Option<String>,
    pub timeout_ms: Option<u64>,
    pub no_start: bool,
}

/// Outcome of parsing CLI arguments against a [`CommandSpec`].
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedActionArgs {
    /// Caller passed `-h` or `--help`.
    Help,
    /// Validated arguments + dispatch options ready for `command.invoke`.
    Invoke {
        arguments: Map<String, Value>,
        options: DispatchOptions,
    },
}

/// Maps a `snake_case` schema property name to its deterministic `--kebab-case` CLI flag.
#[must_use]
pub fn prop_to_flag(prop: &str) -> String {
    format!("--{}", prop.replace('_', "-"))
}

/// Formats a [`RiskTier`] as a lowercase label for `--help` output.
#[must_use]
pub fn risk_tier_label(tier: RiskTier) -> &'static str {
    match tier {
        RiskTier::ReadOnly => "read-only",
        RiskTier::Write => "write",
        RiskTier::Privileged => "privileged",
        RiskTier::Physical => "physical",
        _ => "unknown",
    }
}

/// Extracts the action portion after `<service>.` from a qualified command name.
#[must_use]
pub fn action_name<'a>(service_id: &str, full_name: &'a str) -> &'a str {
    full_name
        .strip_prefix(service_id)
        .and_then(|rest| rest.strip_prefix('.'))
        .unwrap_or(full_name)
}

/// Renders dynamic `owo <service> --help` listing all registered actions, risk tiers, and descriptions.
#[must_use]
pub fn render_service_help(record: &ProductAbilitiesRecord) -> String {
    let mut out = String::new();
    let status = if record.online { "online" } else { "offline" };
    let _ = writeln!(
        out,
        "owo {} — {} v{} ({status})\n",
        record.service_id, record.service_id, record.version
    );
    let _ = writeln!(
        out,
        "Usage:\n  owo {} <action> [flags...] [--args '<json>'] [--approval-token <apr_...>] [--timeout-ms <n>] [--no-start] [--json]",
        record.service_id
    );
    let _ = writeln!(out, "  owo {} <action> --help\n", record.service_id);

    if record.abilities.commands.is_empty() {
        let _ = writeln!(out, "Actions:\n  (no commands advertised)");
        return out;
    }

    let _ = writeln!(out, "Actions:");
    let mut cmds: Vec<&CommandSpec> = record.abilities.commands.iter().collect();
    cmds.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let width = cmds
        .iter()
        .map(|c| action_name(&record.service_id, &c.name).len())
        .max()
        .unwrap_or(8)
        .max(8);

    for cmd in cmds {
        let act = action_name(&record.service_id, &cmd.name);
        let tier = risk_tier_label(cmd.risk_tier);
        let approval = if cmd.requires_approval {
            ", approval"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {act:<width$}  [{tier}{approval}] {}",
            cmd.description
        );
    }

    if !record.online {
        let _ = writeln!(
            out,
            "\nNote: '{}' is currently offline (rendered from cached abilities).",
            record.service_id
        );
    }
    out
}

/// Renders dynamic `owo <service> <action> --help` from `CommandSpec.input_schema`.
#[must_use]
pub fn render_action_help(service_id: &str, spec: &CommandSpec, online: bool) -> String {
    let mut out = String::new();
    let act = action_name(service_id, &spec.name);
    let status = if online { "online" } else { "offline" };
    let tier = risk_tier_label(spec.risk_tier);
    let approval = if spec.requires_approval {
        ", requires approval"
    } else {
        ""
    };

    let _ = writeln!(
        out,
        "owo {service_id} {act} — {} [{tier}{approval}] ({status})\n",
        spec.description
    );
    let _ = writeln!(
        out,
        "Usage:\n  owo {service_id} {act} [flags...] [--args '<json>'] [--approval-token <apr_...>] [--timeout-ms <n>] [--no-start] [--json]\n"
    );

    let required = required_props(&spec.input_schema);
    let props = schema_properties(&spec.input_schema);

    if !props.is_empty() {
        let _ = writeln!(out, "Options:");
        for (prop_name, prop_schema) in &props {
            let flag = prop_to_flag(prop_name);
            let ty = schema_type_summary(prop_schema);
            let is_req = required.contains(prop_name);
            let req_marker = if is_req { " (required)" } else { "" };
            let default_str = prop_schema
                .get("default")
                .map(|v| format!(" [default: {v}]"))
                .unwrap_or_default();
            let enum_str = prop_schema
                .get("enum")
                .and_then(Value::as_array)
                .map(|vals| {
                    let rendered: Vec<String> = vals.iter().map(format_enum_literal).collect();
                    format!(" [values: {}]", rendered.join("|"))
                })
                .unwrap_or_default();
            let desc = prop_schema
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");

            if ty == "boolean" {
                let _ = writeln!(
                    out,
                    "  {flag}, --no-{} <{ty}>{req_marker}{default_str}{enum_str}",
                    prop_name.replace('_', "-")
                );
            } else {
                let _ = writeln!(out, "  {flag} <{ty}>{req_marker}{default_str}{enum_str}");
            }
            if !desc.is_empty() {
                let _ = writeln!(out, "      {desc}");
            }
        }
        out.push('\n');
    }

    let _ = writeln!(out, "Global dispatch options:");
    let _ = writeln!(
        out,
        "  --args <json>             Raw JSON arguments object (mutually exclusive with schema flags)"
    );
    let _ = writeln!(
        out,
        "  --approval-token <apr_..> Single-use Pillar 5 Micro-Approval token"
    );
    let _ = writeln!(
        out,
        "  --timeout-ms <n>          Invocation timeout in milliseconds ({MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS})"
    );
    let _ = writeln!(
        out,
        "  --no-start                Do not cold-start an installed-but-stopped service"
    );
    let _ = writeln!(
        out,
        "  --json                    Print machine-readable JSON output"
    );
    let _ = writeln!(out, "  -h, --help                Show this help");
    out
}

/// Parses CLI arguments for `<service> <action>` against `spec.input_schema`.
pub fn parse_action_args(
    spec: &CommandSpec,
    raw_args: &[String],
) -> Result<ParsedActionArgs, String> {
    if raw_args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(ParsedActionArgs::Help);
    }

    let props = schema_properties(&spec.input_schema);
    let mut flag_to_prop: BTreeMap<String, (&str, &Map<String, Value>)> = BTreeMap::new();
    let mut neg_flag_to_prop: BTreeMap<String, &str> = BTreeMap::new();
    for (prop_name, prop_schema) in &props {
        let kebab = prop_name.replace('_', "-");
        flag_to_prop.insert(format!("--{kebab}"), (prop_name.as_str(), prop_schema));
        if is_boolean_schema(prop_schema) {
            neg_flag_to_prop.insert(format!("--no-{kebab}"), prop_name.as_str());
        }
    }

    let mut options = DispatchOptions::default();
    let mut raw_json_args: Option<Map<String, Value>> = None;
    let mut flag_args: Map<String, Value> = Map::new();
    let mut used_schema_flag = false;

    let mut i = 0;
    while i < raw_args.len() {
        let token = raw_args[i].as_str();

        // Global dispatch flags.
        if token == "--json" {
            options.as_json = true;
            i += 1;
            continue;
        }
        if token == "--no-start" {
            options.no_start = true;
            i += 1;
            continue;
        }
        if let Some(val) = consume_global_value(raw_args, &mut i, "--approval-token")? {
            if !is_valid_approval_id(&val) {
                return Err(format!(
                    "invalid --approval-token '{val}': expected apr_<16..64 lowercase hex>"
                ));
            }
            options.approval_token = Some(val);
            continue;
        }
        if let Some(val) = consume_global_value(raw_args, &mut i, "--timeout-ms")? {
            let ms: u64 = val
                .parse()
                .map_err(|_| format!("invalid --timeout-ms '{val}': expected integer"))?;
            if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "--timeout-ms {ms} outside allowed range {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"
                ));
            }
            options.timeout_ms = Some(ms);
            continue;
        }
        if let Some(val) = consume_global_value(raw_args, &mut i, "--args")? {
            if raw_json_args.is_some() {
                return Err("--args may only be specified once".into());
            }
            let parsed = parse_json_object_arg("--args", &val)?;
            raw_json_args = Some(parsed);
            continue;
        }

        // Negated boolean flag (`--no-<flag>`).
        if let Some(&prop_name) = neg_flag_to_prop.get(token) {
            used_schema_flag = true;
            flag_args.insert(prop_name.to_string(), Value::Bool(false));
            i += 1;
            continue;
        }

        // Schema-derived `--<flag>` or `--<flag>=<val>`.
        let (flag_name, inline_val) = match token.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (token, None),
        };

        let Some(&(prop_name, prop_schema)) = flag_to_prop.get(flag_name) else {
            return Err(format!(
                "unknown flag '{token}' for '{}'; run with --help to see supported flags",
                spec.name
            ));
        };

        used_schema_flag = true;
        let prop_type = schema_primary_type(prop_schema);

        if prop_type == Some("boolean") {
            let b = match inline_val {
                Some("true") => true,
                Some("false") => false,
                Some(other) => {
                    return Err(format!(
                        "invalid boolean value '{other}' for {flag_name}: expected true or false"
                    ));
                }
                None => true,
            };
            validate_enum(flag_name, prop_schema, &Value::Bool(b))?;
            flag_args.insert(prop_name.to_string(), Value::Bool(b));
            i += 1;
            continue;
        }

        let raw_val = if let Some(v) = inline_val {
            i += 1;
            v.to_string()
        } else {
            i += 1;
            let Some(next) = raw_args.get(i) else {
                return Err(format!("{flag_name} requires a value"));
            };
            i += 1;
            next.clone()
        };

        if prop_type == Some("array") {
            let items_schema = prop_schema.get("items").and_then(Value::as_object);
            if raw_val.starts_with('[') {
                check_json_depth(raw_val.as_bytes(), MAX_JSON_DEPTH)
                    .map_err(|e| format!("{flag_name}: {e}"))?;
                let parsed: Value = serde_json::from_str(&raw_val)
                    .map_err(|e| format!("invalid JSON array for {flag_name}: {e}"))?;
                let Value::Array(arr) = parsed else {
                    return Err(format!("{flag_name} must be a JSON array"));
                };
                let mut coerced = Vec::with_capacity(arr.len());
                for item in arr {
                    validate_array_item(flag_name, items_schema, &item)?;
                    coerced.push(item);
                }
                flag_args.insert(prop_name.to_string(), Value::Array(coerced));
            } else {
                let coerced_item = coerce_scalar_or_json(flag_name, items_schema, &raw_val)?;
                match flag_args.get_mut(prop_name) {
                    Some(Value::Array(existing)) => existing.push(coerced_item),
                    _ => {
                        flag_args.insert(prop_name.to_string(), Value::Array(vec![coerced_item]));
                    }
                }
            }
            continue;
        }

        let val = coerce_scalar_or_json(flag_name, Some(prop_schema), &raw_val)?;
        flag_args.insert(prop_name.to_string(), val);
    }

    if raw_json_args.is_some() && used_schema_flag {
        return Err(
            "--args cannot be combined with individual --<flag> options (mutually exclusive)"
                .into(),
        );
    }

    let arguments = match raw_json_args {
        Some(obj) => {
            validate_object_against_schema(&spec.input_schema, &obj)?;
            obj
        }
        None => {
            check_required_properties(&spec.input_schema, &flag_args)?;
            flag_args
        }
    };

    // RULE-036: scan final JSON arguments for secrets before IPC (never echo matched text).
    if scan_json_for_secrets("cli.arguments", &Value::Object(arguments.clone())).is_err() {
        return Err(
            "SECRET_REJECTED: arguments contain a disallowed secret or credential pattern. Remove sensitive values before retrying."
                .into(),
        );
    }

    Ok(ParsedActionArgs::Invoke { arguments, options })
}

/// Parses a JSON object string (depth `<= 64`) for `--args` or `owo run`.
pub fn parse_json_object_arg(flag_name: &str, raw: &str) -> Result<Map<String, Value>, String> {
    check_json_depth(raw.as_bytes(), MAX_JSON_DEPTH).map_err(|e| format!("{flag_name}: {e}"))?;
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid JSON for {flag_name}: {e}"))?;
    let Value::Object(map) = val else {
        return Err(format!("{flag_name} must be a JSON object"));
    };
    Ok(map)
}

fn consume_global_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
) -> Result<Option<String>, String> {
    let token = args[*idx].as_str();
    if token == flag {
        *idx += 1;
        let val = args
            .get(*idx)
            .ok_or_else(|| format!("{flag} requires a value"))?
            .clone();
        *idx += 1;
        return Ok(Some(val));
    }
    if let Some(rest) = token.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        *idx += 1;
        return Ok(Some(rest.to_string()));
    }
    Ok(None)
}

fn schema_properties(schema: &Map<String, Value>) -> BTreeMap<String, Map<String, Value>> {
    let mut out = BTreeMap::new();
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (k, v) in props {
            if let Some(obj) = v.as_object() {
                out.insert(k.clone(), obj.clone());
            } else {
                out.insert(k.clone(), Map::new());
            }
        }
    }
    out
}

fn required_props(schema: &Map<String, Value>) -> Vec<String> {
    schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn schema_primary_type(prop: &Map<String, Value>) -> Option<&str> {
    if let Some(t) = prop.get("type").and_then(Value::as_str) {
        return Some(t);
    }
    if let Some(arr) = prop.get("type").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str()
                && s != "null"
            {
                return Some(s);
            }
        }
    }
    None
}

fn is_boolean_schema(prop: &Map<String, Value>) -> bool {
    schema_primary_type(prop) == Some("boolean")
}

fn schema_type_summary(prop: &Map<String, Value>) -> String {
    match schema_primary_type(prop) {
        Some("array") => {
            let item_ty = prop
                .get("items")
                .and_then(Value::as_object)
                .and_then(schema_primary_type)
                .unwrap_or("value");
            format!("{item_ty}[]")
        }
        Some(t) => t.to_string(),
        None => "value".to_string(),
    }
}

fn format_enum_literal(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn coerce_scalar_or_json(
    flag_name: &str,
    schema: Option<&Map<String, Value>>,
    raw: &str,
) -> Result<Value, String> {
    let ty = schema.and_then(schema_primary_type);
    let val = match ty {
        Some("integer") => {
            let n: i64 = raw
                .parse()
                .map_err(|_| format!("invalid integer '{raw}' for {flag_name}"))?;
            if let Some(s) = schema {
                validate_numeric_bounds(flag_name, s, n as f64)?;
            }
            Value::from(n)
        }
        Some("number") => {
            let n: f64 = raw
                .parse()
                .map_err(|_| format!("invalid number '{raw}' for {flag_name}"))?;
            if !n.is_finite() {
                return Err(format!("{flag_name} must be a finite number (got '{raw}')"));
            }
            if let Some(s) = schema {
                validate_numeric_bounds(flag_name, s, n)?;
            }
            let num = serde_json::Number::from_f64(n)
                .ok_or_else(|| format!("{flag_name} must be a finite JSON number"))?;
            Value::Number(num)
        }
        Some("boolean") => match raw {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => {
                return Err(format!(
                    "invalid boolean '{raw}' for {flag_name}: expected true or false"
                ));
            }
        },
        Some("object") => {
            let obj = parse_json_object_arg(flag_name, raw)?;
            if let Some(s) = schema {
                validate_object_against_schema(s, &obj)?;
            }
            Value::Object(obj)
        }
        Some("string") | None => {
            if let Some(s) = schema {
                validate_string_constraints(flag_name, s, raw)?;
            }
            Value::String(raw.to_string())
        }
        Some(other) => {
            return Err(format!("unsupported schema type '{other}' for {flag_name}"));
        }
    };

    if let Some(s) = schema {
        validate_enum(flag_name, s, &val)?;
    }
    Ok(val)
}

fn validate_array_item(
    flag_name: &str,
    items_schema: Option<&Map<String, Value>>,
    item: &Value,
) -> Result<(), String> {
    let Some(schema) = items_schema else {
        return Ok(());
    };
    validate_value_against_schema(flag_name, schema, item)
}

fn validate_object_against_schema(
    schema: &Map<String, Value>,
    obj: &Map<String, Value>,
) -> Result<(), String> {
    check_required_properties(schema, obj)?;
    let props = schema_properties(schema);
    let disallow_additional =
        schema.get("additionalProperties").and_then(Value::as_bool) == Some(false);
    for (k, v) in obj {
        if let Some(prop_schema) = props.get(k) {
            validate_value_against_schema(&prop_to_flag(k), prop_schema, v)?;
        } else if disallow_additional {
            return Err(format!("unknown property '{k}'"));
        }
    }
    Ok(())
}

fn validate_value_against_schema(
    label: &str,
    schema: &Map<String, Value>,
    val: &Value,
) -> Result<(), String> {
    match schema_primary_type(schema) {
        Some("string") => {
            let Some(s) = val.as_str() else {
                return Err(format!("{label} must be a string"));
            };
            validate_string_constraints(label, schema, s)?;
        }
        Some("integer") => {
            let Some(n) = val.as_i64() else {
                return Err(format!("{label} must be an integer"));
            };
            validate_numeric_bounds(label, schema, n as f64)?;
        }
        Some("number") => {
            let Some(n) = val.as_f64() else {
                return Err(format!("{label} must be a number"));
            };
            if !n.is_finite() {
                return Err(format!("{label} must be a finite number"));
            }
            validate_numeric_bounds(label, schema, n)?;
        }
        Some("boolean") => {
            if !val.is_boolean() {
                return Err(format!("{label} must be a boolean"));
            }
        }
        Some("array") => {
            let Some(arr) = val.as_array() else {
                return Err(format!("{label} must be an array"));
            };
            let item_schema = schema.get("items").and_then(Value::as_object);
            for item in arr {
                validate_array_item(label, item_schema, item)?;
            }
        }
        Some("object") => {
            let Some(obj) = val.as_object() else {
                return Err(format!("{label} must be a JSON object"));
            };
            validate_object_against_schema(schema, obj)?;
        }
        _ => {}
    }
    validate_enum(label, schema, val)
}

fn validate_numeric_bounds(
    label: &str,
    schema: &Map<String, Value>,
    val: f64,
) -> Result<(), String> {
    if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
        && val < min
    {
        return Err(format!("{label} value {val} is below minimum {min}"));
    }
    if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
        && val > max
    {
        return Err(format!("{label} value {val} exceeds maximum {max}"));
    }
    Ok(())
}

fn validate_string_constraints(
    label: &str,
    schema: &Map<String, Value>,
    val: &str,
) -> Result<(), String> {
    let char_len = val.chars().count();
    if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64)
        && (char_len as u64) < min_len
    {
        return Err(format!(
            "{label} length {char_len} is below minLength {min_len}"
        ));
    }
    if let Some(max_len) = schema.get("maxLength").and_then(Value::as_u64)
        && (char_len as u64) > max_len
    {
        return Err(format!(
            "{label} length {char_len} exceeds maxLength {max_len}"
        ));
    }
    Ok(())
}

fn validate_enum(label: &str, schema: &Map<String, Value>, val: &Value) -> Result<(), String> {
    let Some(allowed) = schema.get("enum").and_then(Value::as_array) else {
        return Ok(());
    };
    if allowed.iter().any(|candidate| candidate == val) {
        return Ok(());
    }
    let choices: Vec<String> = allowed.iter().map(format_enum_literal).collect();
    Err(format!(
        "invalid value {} for {label}; allowed values: {}",
        format_enum_literal(val),
        choices.join(", ")
    ))
}

fn check_required_properties(
    schema: &Map<String, Value>,
    provided: &Map<String, Value>,
) -> Result<(), String> {
    let missing: Vec<String> = required_props(schema)
        .into_iter()
        .filter(|req| !provided.contains_key(req))
        .map(|req| prop_to_flag(&req))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "missing required option(s): {}",
            missing.join(", ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use owo_ctl::AbilityManifest;
    use serde_json::json;

    use super::*;

    fn sample_spec() -> CommandSpec {
        let Value::Object(input_schema) = json!({
            "type": "object",
            "required": ["session_id"],
            "additionalProperties": false,
            "properties": {
                "session_id": {
                    "type": "string",
                    "minLength": 2,
                    "maxLength": 32,
                    "description": "Target Mux session identifier"
                },
                "count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 5,
                    "description": "Number of items"
                },
                "scale": {
                    "type": "number",
                    "minimum": 0.5,
                    "maximum": 4.0
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "Preview without executing"
                },
                "mode": {
                    "type": "string",
                    "enum": ["fast", "accurate"],
                    "description": "Execution mode"
                },
                "tags": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Filter tags"
                },
                "meta": {
                    "type": "object",
                    "properties": {
                        "priority": { "type": "integer", "minimum": 0 }
                    }
                }
            }
        }) else {
            unreachable!();
        };
        let Value::Object(output_schema) = json!({"type": "object"}) else {
            unreachable!();
        };
        CommandSpec {
            name: "mux.open_session".into(),
            description: "Open or focus a Mux session".into(),
            input_schema,
            output_schema,
            risk_tier: RiskTier::Write,
            requires_approval: true,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        }
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_all_schema_flag_types_and_global_options() {
        let spec = sample_spec();
        let parsed = parse_action_args(
            &spec,
            &args(&[
                "--session-id",
                "main-1",
                "--count=12",
                "--scale",
                "1.5",
                "--dry-run",
                "--mode",
                "accurate",
                "--tags",
                "alpha",
                "--tags",
                "beta",
                "--meta",
                r#"{"priority":2}"#,
                "--approval-token",
                "apr_0123456789abcdef",
                "--timeout-ms",
                "5000",
                "--no-start",
                "--json",
            ]),
        );
        assert!(
            matches!(parsed, Ok(ParsedActionArgs::Invoke { .. })),
            "expected Invoke, got {parsed:?}"
        );
        if let Ok(ParsedActionArgs::Invoke { arguments, options }) = parsed {
            assert_eq!(arguments.get("session_id"), Some(&json!("main-1")));
            assert_eq!(arguments.get("count"), Some(&json!(12)));
            assert_eq!(arguments.get("scale"), Some(&json!(1.5)));
            assert_eq!(arguments.get("dry_run"), Some(&json!(true)));
            assert_eq!(arguments.get("mode"), Some(&json!("accurate")));
            assert_eq!(arguments.get("tags"), Some(&json!(["alpha", "beta"])));
            assert_eq!(arguments.get("meta"), Some(&json!({"priority": 2})));
            assert!(options.as_json);
            assert!(options.no_start);
            assert_eq!(
                options.approval_token.as_deref(),
                Some("apr_0123456789abcdef")
            );
            assert_eq!(options.timeout_ms, Some(5000));
        }
    }

    #[test]
    fn supports_negated_boolean_and_json_array_literal() {
        let spec = sample_spec();
        let parsed = parse_action_args(
            &spec,
            &args(&[
                "--session-id",
                "s1",
                "--no-dry-run",
                "--tags",
                r#"["one","two"]"#,
            ]),
        );
        assert!(
            matches!(parsed, Ok(ParsedActionArgs::Invoke { .. })),
            "expected Invoke, got {parsed:?}"
        );
        if let Ok(ParsedActionArgs::Invoke { arguments, .. }) = parsed {
            assert_eq!(arguments.get("dry_run"), Some(&json!(false)));
            assert_eq!(arguments.get("tags"), Some(&json!(["one", "two"])));
        }
    }

    #[test]
    fn rejects_missing_required_unknown_flag_bad_enum_and_bounds() {
        let spec = sample_spec();
        let missing = parse_action_args(&spec, &args(&["--count", "2"]));
        assert!(missing.is_err());
        assert!(missing.err().is_some_and(|e| e.contains("--session-id")));

        let unknown = parse_action_args(&spec, &args(&["--session-id", "s1", "--bogus", "1"]));
        assert!(unknown.is_err());
        assert!(unknown.err().is_some_and(|e| e.contains("unknown flag")));

        let bad_enum = parse_action_args(&spec, &args(&["--session-id", "s1", "--mode", "turbo"]));
        assert!(bad_enum.is_err());
        assert!(
            bad_enum
                .err()
                .is_some_and(|e| e.contains("fast") && e.contains("accurate"))
        );

        let out_of_range =
            parse_action_args(&spec, &args(&["--session-id", "s1", "--count", "999"]));
        assert!(out_of_range.is_err());
        assert!(out_of_range.err().is_some_and(|e| e.contains("maximum")));

        let nan_num = parse_action_args(&spec, &args(&["--session-id", "s1", "--scale", "NaN"]));
        assert!(nan_num.is_err());
    }

    #[test]
    fn supports_args_json_escape_hatch_and_rejects_mixing_with_flags() {
        let spec = sample_spec();
        let ok = parse_action_args(
            &spec,
            &args(&["--args", r#"{"session_id":"s1","count":3}"#, "--json"]),
        );
        assert!(
            matches!(ok, Ok(ParsedActionArgs::Invoke { .. })),
            "expected Invoke, got {ok:?}"
        );
        if let Ok(ParsedActionArgs::Invoke { arguments, options }) = ok {
            assert_eq!(arguments.get("session_id"), Some(&json!("s1")));
            assert_eq!(arguments.get("count"), Some(&json!(3)));
            assert!(options.as_json);
        }

        let mixed = parse_action_args(
            &spec,
            &args(&["--args", r#"{"session_id":"s1"}"#, "--count", "3"]),
        );
        assert!(mixed.is_err());
        assert!(
            mixed
                .err()
                .is_some_and(|e| e.contains("mutually exclusive"))
        );
    }

    #[test]
    fn renders_dynamic_service_and_action_help() {
        let spec = sample_spec();
        let record = ProductAbilitiesRecord {
            service_id: "mux".into(),
            version: "0.2.0".into(),
            online: false,
            pid: None,
            protocol_version: None,
            negotiated_protocol_version: None,
            transport: None,
            protocol_compat: None,
            capabilities: vec![],
            abilities: AbilityManifest {
                commands: vec![spec.clone()],
                events: vec![],
                surfaces: vec![],
            },
        };

        let svc_help = render_service_help(&record);
        assert!(svc_help.contains("owo mux"));
        assert!(svc_help.contains("open_session"));
        assert!(svc_help.contains("[write, approval]"));
        assert!(svc_help.contains("offline"));

        let act_help = render_action_help("mux", &spec, true);
        assert!(act_help.contains("owo mux open_session"));
        assert!(act_help.contains("--session-id <string> (required)"));
        assert!(act_help.contains("--dry-run, --no-dry-run <boolean>"));
        assert!(act_help.contains("[default: 5]"));
        assert!(act_help.contains("[values: fast|accurate]"));
        assert!(act_help.contains("--args <json>"));
    }
}
