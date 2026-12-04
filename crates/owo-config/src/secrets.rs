use std::sync::OnceLock;

use regex_lite::Regex;
use serde_json::Value;

use crate::error::ConfigError;

struct SecretRule {
    name: &'static str,
    regex: Regex,
}

fn compiled_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: [(&str, &str); 9] = [
            ("anthropic-api-key", r"sk-ant-[A-Za-z0-9_-]{8,}"),
            ("openai-api-key", r"sk-(?:proj|live|test)-[A-Za-z0-9_-]{8,}"),
            ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
            (
                "github-fine-grained-pat",
                r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            ),
            ("pem-private-key", r"BEGIN [A-Z0-9 ]*PRIVATE KEY"),
            ("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b"),
            ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
            ("generic-bearer-secret", r"sk-[A-Za-z0-9]{24,}"),
        ];
        specs
            .into_iter()
            .filter_map(|(name, pat)| Regex::new(pat).ok().map(|regex| SecretRule { name, regex }))
            .collect()
    })
}

/// Checks a single text string against all secret patterns.
/// Returns the matched pattern name without echoing the secret material.
#[must_use]
pub fn detect_secret_in_str(text: &str) -> Option<&'static str> {
    for rule in compiled_rules() {
        if rule.regex.is_match(text) {
            return Some(rule.name);
        }
    }
    None
}

/// Scans raw TOML source text line-by-line (including comments) for accidental secret material.
pub fn scan_raw_text_for_secrets(file: &str, text: &str) -> Result<(), ConfigError> {
    for (idx, line) in text.lines().enumerate() {
        if let Some(pattern) = detect_secret_in_str(line) {
            return Err(ConfigError::SecretDetected {
                file: file.to_string(),
                pattern: pattern.to_string(),
                location: format!("line {}", idx + 1),
            });
        }
    }
    Ok(())
}

/// Recursively scans every key and string value in a parsed JSON representation of a config file.
pub fn scan_json_for_secrets(file: &str, value: &Value) -> Result<(), ConfigError> {
    scan_json_recursive(file, "$", value)
}

fn scan_json_recursive(file: &str, path: &str, value: &Value) -> Result<(), ConfigError> {
    match value {
        Value::String(s) => {
            if let Some(pattern) = detect_secret_in_str(s) {
                return Err(ConfigError::SecretDetected {
                    file: file.to_string(),
                    pattern: pattern.to_string(),
                    location: path.to_string(),
                });
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                scan_json_recursive(file, &format!("{path}[{idx}]"), item)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if let Some(pattern) = detect_secret_in_str(k) {
                    return Err(ConfigError::SecretDetected {
                        file: file.to_string(),
                        pattern: pattern.to_string(),
                        location: format!("{path}.{k}"),
                    });
                }
                scan_json_recursive(file, &format!("{path}.{k}"), v)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}
