use std::path::PathBuf;
use std::process::{Command, ExitCode};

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

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return Ok(());
    }

    let out_dir =
        PathBuf::from(std::env::var("OUT_DIR").map_err(|_| "OUT_DIR is not set".to_string())?);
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
