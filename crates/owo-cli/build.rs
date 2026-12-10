use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const SPEC_DOC_KEYS: &[&str] = &[
    "CHARTER.md",
    "products/README.md",
    "products/owo-control.md",
    "products/owo-hardware.md",
    "products/owo-harness.md",
    "products/owo-macros.md",
    "products/owo-maker.md",
    "products/owo-mux.md",
    "products/owo-print.md",
    "products/owo-speak.md",
    "schemas/v1/hardware.schema.json",
    "schemas/v1/harness.schema.json",
    "schemas/v1/macros.schema.json",
    "schemas/v1/maker.schema.json",
    "schemas/v1/mcp-policy.schema.json",
    "schemas/v1/mux.schema.json",
    "schemas/v1/owo.schema.json",
    "schemas/v1/print.schema.json",
    "schemas/v1/speak.schema.json",
    "protocols/owo-ctl/v1/SPEC.md",
    "protocols/owo-ctl/v1/OWOD.md",
    "protocols/owo-ctl/v1/MIGRATION.md",
    "protocols/owo-ctl/v1/VERIFICATION.md",
];

fn main() -> ExitCode {
    match build() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("owo-cli build.rs: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn build() -> Result<(), String> {
    println!("cargo:rerun-if-changed=src/touch_id.m");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");

    let out_dir =
        PathBuf::from(std::env::var("OUT_DIR").map_err(|_| "OUT_DIR is not set".to_string())?);
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR")
            .map_err(|_| "CARGO_MANIFEST_DIR is not set".to_string())?,
    );
    let spec_root = manifest_dir.join("../../.owo-spec");
    build_compressed_spec_docs(&spec_root, &out_dir)?;
    build_compressed_ui_assets(&manifest_dir, &spec_root, &out_dir)?;
    println!("cargo:rustc-link-lib=z");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return Ok(());
    }

    let obj_path = out_dir.join("touch_id.o");
    let lib_path = out_dir.join("libowo_touch_id.a");

    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => {
            return Err(format!("unsupported macOS target arch: {other:?}"));
        }
    };

    let cc_status = Command::new("/usr/bin/clang")
        .args([
            "-arch",
            arch,
            "-fobjc-arc",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            "src/touch_id.m",
            "-o",
        ])
        .arg(&obj_path)
        .status()
        .map_err(|e| format!("failed to spawn /usr/bin/clang: {e}"))?;
    if !cc_status.success() {
        return Err(format!(
            "clang failed compiling src/touch_id.m ({cc_status})"
        ));
    }

    let ar_status = Command::new("/usr/bin/ar")
        .arg("rcs")
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .map_err(|e| format!("failed to spawn /usr/bin/ar: {e}"))?;
    if !ar_status.success() {
        return Err(format!(
            "ar failed creating libowo_touch_id.a ({ar_status})"
        ));
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=owo_touch_id");
    println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    println!("cargo:rustc-link-lib=framework=Foundation");
    Ok(())
}

fn build_compressed_spec_docs(spec_root: &Path, out_dir: &Path) -> Result<(), String> {
    let docs_dir = out_dir.join("spec_docs_z");
    fs::create_dir_all(&docs_dir).map_err(|e| format!("create spec_docs_z dir: {e}"))?;

    let mut solid_raw = Vec::new();
    let mut index_entries = String::new();

    for key in SPEC_DOC_KEYS {
        let src_path = spec_root.join(key);
        println!("cargo:rerun-if-changed={}", src_path.display());
        let raw = fs::read_to_string(&src_path)
            .map_err(|e| format!("read {}: {e}", src_path.display()))?;
        let title = extract_title(key, &raw);
        let offset = solid_raw.len();
        let len = raw.len();
        solid_raw.extend_from_slice(raw.as_bytes());
        index_entries.push_str(&format!("    ({key:?}, {title:?}, {offset}, {len}),\n"));
    }

    let compressed = compress_zlib(&solid_raw)?;
    let bin_path = docs_dir.join("spec_docs_solid.zlib");
    fs::write(&bin_path, &compressed).map_err(|e| format!("write {}: {e}", bin_path.display()))?;

    let generated = format!(
        "/// Solid zlib-compressed `.owo-spec/` doc archive (zero filesystem/network I/O).\n\
         const EMBEDDED_SPEC_DOCS_SOLID: (usize, &[u8]) = ({}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/spec_docs_z/spec_docs_solid.zlib\")));\n\
         const EMBEDDED_SPEC_DOCS: &[(&str, &str, usize, usize)] = &[\n\
         {index_entries}\
         ];\n",
        solid_raw.len()
    );

    let rs_path = out_dir.join("embedded_spec_docs.rs");
    fs::write(&rs_path, generated).map_err(|e| format!("write {}: {e}", rs_path.display()))?;
    Ok(())
}

fn build_compressed_ui_assets(
    manifest_dir: &Path,
    spec_root: &Path,
    out_dir: &Path,
) -> Result<(), String> {
    let assets_dir = out_dir.join("ui_assets_z");
    fs::create_dir_all(&assets_dir).map_err(|e| format!("create ui_assets_z dir: {e}"))?;

    let items: [(&str, &str, PathBuf); 6] = [
        (
            "TOKENS_CSS_Z",
            "tokens_css.zlib",
            spec_root.join("tokens/tokens.css"),
        ),
        (
            "THEMES_CSS_Z",
            "themes_css.zlib",
            spec_root.join("themes/themes.css"),
        ),
        (
            "THEMES_JSON_Z",
            "themes_json.zlib",
            spec_root.join("themes/themes.json"),
        ),
        (
            "OWO_UI_CSS_Z",
            "owo_ui_css.zlib",
            spec_root.join("ui-kit/owo-ui.css"),
        ),
        (
            "OWO_UI_JS_Z",
            "owo_ui_js.zlib",
            spec_root.join("ui-kit/owo-ui.js"),
        ),
        (
            "APP_CSS_Z",
            "app_css.zlib",
            manifest_dir.join("assets/app.css"),
        ),
    ];

    let mut generated = String::from(
        "/// Build-time zlib-compressed UI assets (decompressed once into `OnceLock` at runtime).\n",
    );
    for (const_name, bin_name, src_path) in &items {
        println!("cargo:rerun-if-changed={}", src_path.display());
        let raw = fs::read(src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
        let compressed = compress_zlib(&raw)?;
        let bin_path = assets_dir.join(bin_name);
        fs::write(&bin_path, &compressed)
            .map_err(|e| format!("write {}: {e}", bin_path.display()))?;
        generated.push_str(&format!(
            "const {const_name}: (usize, &[u8]) = ({}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/ui_assets_z/{bin_name}\")));\n",
            raw.len()
        ));
    }

    const APP_JS_PARTS: &[&str] = &[
        "assets/panels/mux.js",
        "assets/panels/speak.js",
        "assets/panels/print.js",
        "assets/panels/surfaces.js",
        "assets/app.js",
    ];
    let mut app_js_raw = Vec::new();
    for part in APP_JS_PARTS {
        let src_path = manifest_dir.join(part);
        println!("cargo:rerun-if-changed={}", src_path.display());
        let bytes = fs::read(&src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
        app_js_raw.extend_from_slice(&bytes);
        if !app_js_raw.ends_with(b"\n") {
            app_js_raw.push(b'\n');
        }
    }
    let app_js_compressed = compress_zlib(&app_js_raw)?;
    let app_js_bin_path = assets_dir.join("app_js.zlib");
    fs::write(&app_js_bin_path, &app_js_compressed)
        .map_err(|e| format!("write {}: {e}", app_js_bin_path.display()))?;
    generated.push_str(&format!(
        "const APP_JS_Z: (usize, &[u8]) = ({}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/ui_assets_z/app_js.zlib\")));\n",
        app_js_raw.len()
    ));

    const ICON_NAMES: &[&str] = &[
        "owo-line.svg",
        "owo-mux.svg",
        "owo-control.svg",
        "owo-speak.svg",
        "owo-terminal.svg",
        "owo-pad.svg",
        "owo-studio.svg",
        "owo-macros.svg",
        "owo-maker.svg",
        "owo-print.svg",
        "owo-harness.svg",
        "owo-monitor.svg",
        "owo-room.svg",
        "owo-engine.svg",
        "owo-pixel.svg",
    ];
    generated.push_str("const EMBEDDED_ICONS_Z: &[(&str, usize, &[u8])] = &[\n");
    for (idx, name) in ICON_NAMES.iter().enumerate() {
        let src_path = spec_root.join("assets/product-icons/svg").join(name);
        println!("cargo:rerun-if-changed={}", src_path.display());
        let raw = fs::read(&src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
        let compressed = compress_zlib(&raw)?;
        let bin_name = format!("icon_{idx}.zlib");
        let bin_path = assets_dir.join(&bin_name);
        fs::write(&bin_path, &compressed)
            .map_err(|e| format!("write {}: {e}", bin_path.display()))?;
        generated.push_str(&format!(
            "    (\"icons/{name}\", {}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/ui_assets_z/{bin_name}\"))),\n",
            raw.len()
        ));
    }
    generated.push_str("];\n");

    let rs_path = out_dir.join("embedded_ui_assets.rs");
    fs::write(&rs_path, generated).map_err(|e| format!("write {}: {e}", rs_path.display()))?;
    Ok(())
}

fn extract_title(key: &str, content: &str) -> String {
    if key.ends_with(".md") {
        if let Some(first) = content.lines().find(|l| !l.trim().is_empty()) {
            let trimmed = first.trim_start_matches('#').trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    } else if key.ends_with(".json") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("\"title\"")
                && let Some((_, val_part)) = rest.split_once(':')
            {
                let v = val_part.trim().trim_end_matches(',').trim();
                if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                    && !inner.is_empty()
                {
                    return inner.to_string();
                }
            }
        }
    }
    key.to_string()
}

fn compress_zlib(input: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write;

    let mut child = Command::new("/usr/bin/python3")
        .args([
            "-c",
            "import sys, zlib; sys.stdout.buffer.write(zlib.compress(sys.stdin.buffer.read(), 9))",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn /usr/bin/python3 for zlib compression: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|e| format!("write stdin to python3 zlib: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait python3 zlib: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "python3 zlib compression failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output.stdout)
}
