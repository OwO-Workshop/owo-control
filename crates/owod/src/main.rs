//! `owod` binary entry point (`dev.constdecimalserrno.owod`).

use std::path::PathBuf;
use std::process::ExitCode;

use owo_config::{default_app_support_dir, default_config_dir};
use owo_ctl::resolve_socket_path;
use owod::{
    OwodReactor, ReactorConfig, adopt_launchd_sockets, bind_self_sockets, resolve_ui_socket_path,
};

const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 120;

fn usage() -> &'static str {
    "Usage: owod [--launchd] [--idle-timeout-secs <secs>] [--socket <path>] [--ui-socket <path>] [--config-dir <dir>] [--runtime-dir <dir>] [--version]"
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut launchd_mode = false;
    let mut idle_timeout_secs = DEFAULT_IDLE_TIMEOUT_SECS;
    let mut ctl_socket_override: Option<PathBuf> = None;
    let mut ui_socket_override: Option<PathBuf> = None;
    let mut config_dir_override: Option<PathBuf> = None;
    let mut runtime_dir_override: Option<PathBuf> = None;
    #[cfg(debug_assertions)]
    let mut no_code_signing = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", usage());
                return Ok(());
            }
            "--version" | "-V" => {
                println!("owod {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--launchd" => launchd_mode = true,
            #[cfg(debug_assertions)]
            "--no-code-signing-check" => no_code_signing = true,
            "--idle-timeout-secs" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--idle-timeout-secs requires an integer argument")?;
                idle_timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --idle-timeout-secs '{raw}'"))?;
            }
            "--socket" => {
                i += 1;
                let raw = args.get(i).ok_or("--socket requires a path")?;
                ctl_socket_override = Some(PathBuf::from(raw));
            }
            "--ui-socket" => {
                i += 1;
                let raw = args.get(i).ok_or("--ui-socket requires a path")?;
                ui_socket_override = Some(PathBuf::from(raw));
            }
            "--config-dir" => {
                i += 1;
                let raw = args.get(i).ok_or("--config-dir requires a path")?;
                config_dir_override = Some(PathBuf::from(raw));
            }
            "--runtime-dir" => {
                i += 1;
                let raw = args.get(i).ok_or("--runtime-dir requires a path")?;
                runtime_dir_override = Some(PathBuf::from(raw));
            }
            other => {
                return Err(format!("unknown argument '{other}'\n{}", usage()));
            }
        }
        i += 1;
    }

    let ctl_path = match ctl_socket_override {
        Some(p) => p,
        None => resolve_socket_path().map_err(|e| e.to_string())?,
    };
    let ui_path = match ui_socket_override {
        Some(p) => p,
        None => resolve_ui_socket_path(&ctl_path).map_err(|e| e.to_string())?,
    };
    let config_dir = match config_dir_override {
        Some(p) => p,
        None => default_config_dir().map_err(|e| e.to_string())?,
    };
    let runtime_dir = match runtime_dir_override {
        Some(p) => p,
        None => ctl_path
            .parent()
            .map(PathBuf::from)
            .or_else(|| default_app_support_dir().ok())
            .ok_or("failed to resolve runtime directory")?,
    };

    let (ctl_sock, ui_sock) = if launchd_mode {
        adopt_launchd_sockets(Some(ctl_path), Some(ui_path)).map_err(|e| e.to_string())?
    } else {
        bind_self_sockets(&ctl_path, Some(&ui_path)).map_err(|e| e.to_string())?
    };

    #[cfg(debug_assertions)]
    let reactor_cfg = {
        let mut cfg = ReactorConfig::production(config_dir, runtime_dir, idle_timeout_secs);
        if no_code_signing {
            cfg.verify_code_signing = false;
        }
        cfg
    };
    #[cfg(not(debug_assertions))]
    let reactor_cfg = ReactorConfig::production(config_dir, runtime_dir, idle_timeout_secs);
    let mut reactor =
        OwodReactor::new(ctl_sock, ui_sock, reactor_cfg).map_err(|e| e.to_string())?;
    reactor.run().map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("owod: {err}");
            ExitCode::FAILURE
        }
    }
}
