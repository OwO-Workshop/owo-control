use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use owo_config::default_config_dir;
use owo_hw_broker::{
    BrokerServerConfig, HardwareBroker, MacOsSerialTransport, default_broker_socket_path,
    enumerate_serial_ports, select_terminal_serial_ports, serve_broker_until,
};

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::Release);
}

fn install_signal_handlers() {
    // SAFETY: `handle_termination_signal` only performs an async-signal-safe atomic store.
    unsafe {
        let handler = handle_termination_signal as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("owo-hw-broker: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> &'static str {
    "owo-hw-broker — Zero-network Apple Silicon USB CDC hardware broker (VID 0x303A Port 2)\n\n\
Usage:\n\
  owo-hw-broker [--socket <path>] [--config-dir <dir>] [--serial-port <path>] [--idle-timeout-secs <n>] [--response-timeout-ms <ms>]\n\
  owo-hw-broker --list-ports\n\
  owo-hw-broker --version | --help\n"
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket_path: Option<PathBuf> = None;
    let mut config_dir: Option<PathBuf> = None;
    let mut serial_port: Option<String> = None;
    let mut idle_timeout_secs: u64 = 300;
    let mut response_timeout_ms: u64 = 1500;
    let mut list_ports = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                print!("{}", usage());
                return Ok(());
            }
            "-V" | "--version" => {
                println!("owo-hw-broker {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--list-ports" => list_ports = true,
            "--socket" => {
                i += 1;
                socket_path = Some(PathBuf::from(
                    args.get(i).ok_or("--socket requires a path")?,
                ));
            }
            "--config-dir" => {
                i += 1;
                config_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--config-dir requires a directory path")?,
                ));
            }
            "--serial-port" => {
                i += 1;
                serial_port = Some(args.get(i).ok_or("--serial-port requires a path")?.clone());
            }
            "--idle-timeout-secs" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--idle-timeout-secs requires an integer")?;
                idle_timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --idle-timeout-secs '{raw}': {e}"))?;
            }
            "--response-timeout-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--response-timeout-ms requires an integer")?;
                response_timeout_ms = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --response-timeout-ms '{raw}': {e}"))?;
                if !(100..=10_000).contains(&response_timeout_ms) {
                    return Err("--response-timeout-ms must be in 100..=10000".into());
                }
            }
            other => return Err(format!("unknown argument '{other}'\n\n{}", usage())),
        }
        i += 1;
    }

    if list_ports {
        let all = enumerate_serial_ports();
        let selected = select_terminal_serial_ports(&all, serial_port.as_deref());
        if selected.is_empty() {
            println!(
                "No OwO Terminal USB CDC ports detected (VID 0x303A Port 2; excluding CP2102N VID 0x10C4)."
            );
        } else {
            for port in selected {
                println!("{port}");
            }
        }
        return Ok(());
    }

    let sock = match socket_path {
        Some(p) => p,
        None => default_broker_socket_path().map_err(|e| e.to_string())?,
    };
    let cfg_dir = match config_dir {
        Some(d) => d,
        None => default_config_dir().map_err(|e| e.to_string())?,
    };
    let idle = if idle_timeout_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(idle_timeout_secs))
    };

    install_signal_handlers();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bridge = Arc::clone(&shutdown);
    let _watcher = std::thread::spawn(move || {
        while !SHUTDOWN_FLAG.load(Ordering::Acquire) {
            if shutdown_bridge.load(Ordering::Acquire) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        shutdown_bridge.store(true, Ordering::Release);
    });

    let transport =
        MacOsSerialTransport::new(serial_port, Duration::from_millis(response_timeout_ms));
    let broker = Arc::new(HardwareBroker::new(transport));
    let server_cfg = BrokerServerConfig::new(sock, cfg_dir, idle);

    let reason = serve_broker_until(&server_cfg, broker, Arc::clone(&shutdown))
        .map_err(|e| e.to_string())?;
    shutdown.store(true, Ordering::Release);
    eprintln!("owo-hw-broker: exited cleanly ({reason:?})");
    Ok(())
}
