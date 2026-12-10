use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

const SCHEMAS: &[&str] = &[
    "owo.schema.json",
    "mcp-policy.schema.json",
    "component-manifest.schema.json",
    "mux.schema.json",
    "speak.schema.json",
    "hardware.schema.json",
    "macros.schema.json",
    "print.schema.json",
    "maker.schema.json",
    "harness.schema.json",
];

fn main() -> ExitCode {
    match build() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("owo-config build.rs: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn build() -> Result<(), String> {
    let out_dir =
        PathBuf::from(std::env::var("OUT_DIR").map_err(|_| "OUT_DIR is not set".to_string())?);
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR")
            .map_err(|_| "CARGO_MANIFEST_DIR is not set".to_string())?,
    );
    let schema_src_dir = manifest_dir.join("../../.owo-spec/schemas/v1");
    let schema_out_dir = out_dir.join("schemas_min");
    fs::create_dir_all(&schema_out_dir).map_err(|e| format!("create schemas_min dir: {e}"))?;

    for name in SCHEMAS {
        let src = schema_src_dir.join(name);
        println!("cargo:rerun-if-changed={}", src.display());
        let raw = fs::read_to_string(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
        let minified = minify_json(&raw);
        let dst = schema_out_dir.join(name);
        fs::write(&dst, minified).map_err(|e| format!("write {}: {e}", dst.display()))?;
    }
    Ok(())
}

/// Strips JSON structural whitespace outside string literals to reduce embedded binary size.
fn minify_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in input.chars() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if !ch.is_ascii_whitespace() {
            out.push(ch);
        }
    }
    out
}
