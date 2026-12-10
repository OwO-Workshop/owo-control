use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use owo_config::{LkgConfigStore, current_euid, default_log_dir};
use owo_ctl::{LogLevel, LoggerConfig, OwoLogger, resolve_socket_path};
use owo_hw_broker::{
    BrokerServerConfig, HardwareBroker, LAUNCH_AGENT_LABEL, LaunchAgentPaths, MacOsSerialTransport,
    MacOsVialHidTransport, OWO_PAD_DEFAULT_PID, OWO_PAD_DEFAULT_VID, SystemLaunchctlRunner,
    VIAL_USAGE, VIAL_USAGE_PAGE, VialDeviceFilter, default_approvals_dir,
    default_broker_socket_path, enumerate_serial_ports, enumerate_vial_devices,
    install_launch_agent, render_launch_agent_plist, select_terminal_serial_ports,
    serve_broker_until, uninstall_launch_agent,
};
use serde_json::{Map, Value};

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
    "owo-hw-broker — Zero-network Apple Silicon USB CDC + Vial HID hardware broker\n\n\
Usage:\n\
  owo-hw-broker [--launchd] [--socket <path>] [--owod-socket <path>] [--approvals-dir <dir>] [--serial-port <path>] [--vial-vid <hex>] [--vial-pid <hex>] [--idle-timeout-secs <n>] [--response-timeout-ms <ms>]\n\
  owo-hw-broker --list-ports\n\
  owo-hw-broker install-agent [--binary <path>] [--dry-run]\n\
  owo-hw-broker uninstall-agent [--dry-run]\n\
  owo-hw-broker --version | --help\n"
}

fn parse_u16_hex_or_dec(raw: &str, flag: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u16::from_str_radix(hex, 16).map_err(|e| format!("invalid {flag} '{raw}': {e}"))
    } else {
        trimmed
            .parse::<u16>()
            .map_err(|e| format!("invalid {flag} '{raw}': {e}"))
    }
}

fn run_install_agent(args: &[String]) -> Result<(), String> {
    let mut binary_override: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                i += 1;
                binary_override = Some(PathBuf::from(
                    args.get(i).ok_or("--binary requires an absolute path")?,
                ));
            }
            "--dry-run" => dry_run = true,
            "-h" | "--help" => {
                print!("{}", usage());
                return Ok(());
            }
            other => return Err(format!("unknown install-agent argument '{other}'")),
        }
        i += 1;
    }

    let binary_path = match binary_override {
        Some(p) => p,
        None => std::env::current_exe()
            .map_err(|e| format!("failed to resolve current executable: {e}"))?,
    };
    let paths = LaunchAgentPaths::from_env().map_err(|e| e.to_string())?;
    let uid = current_euid();

    if dry_run {
        let xml = render_launch_agent_plist(&binary_path, &paths).map_err(|e| e.to_string())?;
        println!("# Target plist: {}", paths.plist_path.display());
        println!(
            "# Command: /bin/launchctl bootstrap gui/$(id -u) {}",
            paths.plist_path.display()
        );
        print!("{xml}");
        return Ok(());
    }

    let installed = install_launch_agent(&binary_path, &paths, uid, &SystemLaunchctlRunner)
        .map_err(|e| e.to_string())?;
    println!(
        "Installed and loaded LaunchAgent {LAUNCH_AGENT_LABEL} at {}",
        installed.display()
    );
    Ok(())
}

fn run_uninstall_agent(args: &[String]) -> Result<(), String> {
    let mut dry_run = false;
    for arg in args {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            "-h" | "--help" => {
                print!("{}", usage());
                return Ok(());
            }
            other => return Err(format!("unknown uninstall-agent argument '{other}'")),
        }
    }

    let paths = LaunchAgentPaths::from_env().map_err(|e| e.to_string())?;
    let uid = current_euid();
    if dry_run {
        println!("# Command: /bin/launchctl bootout gui/$(id -u)/{LAUNCH_AGENT_LABEL}");
        println!("# Remove: {}", paths.plist_path.display());
        return Ok(());
    }

    let removed =
        uninstall_launch_agent(&paths, uid, &SystemLaunchctlRunner).map_err(|e| e.to_string())?;
    if removed {
        println!(
            "Unloaded and removed LaunchAgent {LAUNCH_AGENT_LABEL} ({})",
            paths.plist_path.display()
        );
    } else {
        println!("LaunchAgent {LAUNCH_AGENT_LABEL} was not installed.");
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = args.first().map(String::as_str) {
        if first == "install-agent" {
            return run_install_agent(&args[1..]);
        }
        if first == "uninstall-agent" {
            return run_uninstall_agent(&args[1..]);
        }
    }

    let mut launchd_mode = false;
    let mut socket_path: Option<PathBuf> = None;
    let mut owod_socket_path: Option<PathBuf> = None;
    let mut approvals_dir: Option<PathBuf> = None;
    let mut serial_port: Option<String> = None;
    let mut vial_vid: u16 = OWO_PAD_DEFAULT_VID;
    let mut vial_pid: u16 = OWO_PAD_DEFAULT_PID;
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
            "--launchd" => launchd_mode = true,
            "--list-ports" => list_ports = true,
            "--socket" => {
                i += 1;
                socket_path = Some(PathBuf::from(
                    args.get(i).ok_or("--socket requires a path")?,
                ));
            }
            "--owod-socket" => {
                i += 1;
                owod_socket_path = Some(PathBuf::from(
                    args.get(i).ok_or("--owod-socket requires a path")?,
                ));
            }
            "--config-dir" => {
                // Retired legacy flag (services/hardware.json removed); accept and ignore cleanly.
                i += 1;
                let _ = args
                    .get(i)
                    .ok_or("--config-dir requires a directory path")?;
            }
            "--approvals-dir" => {
                i += 1;
                approvals_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--approvals-dir requires a directory path")?,
                ));
            }
            "--serial-port" => {
                i += 1;
                serial_port = Some(args.get(i).ok_or("--serial-port requires a path")?.clone());
            }
            "--vial-vid" => {
                i += 1;
                let raw = args.get(i).ok_or("--vial-vid requires a 16-bit integer")?;
                vial_vid = parse_u16_hex_or_dec(raw, "--vial-vid")?;
            }
            "--vial-pid" => {
                i += 1;
                let raw = args.get(i).ok_or("--vial-pid requires a 16-bit integer")?;
                vial_pid = parse_u16_hex_or_dec(raw, "--vial-pid")?;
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

    let vial_filter = VialDeviceFilter {
        vendor_id: vial_vid,
        product_id: vial_pid,
        usage_page: VIAL_USAGE_PAGE,
        usage: VIAL_USAGE,
    };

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
        let pads = enumerate_vial_devices(vial_filter);
        if pads.is_empty() {
            println!(
                "No OwO Pad Vial HID devices detected (VID 0x{vial_vid:04x}, PID 0x{vial_pid:04x}, usage 0xFF60/0x61)."
            );
        } else {
            for pad in pads {
                println!(
                    "vial:{} (VID 0x{:04x} PID 0x{:04x} usage 0x{:04x}/0x{:02x})",
                    pad.product_name, pad.vendor_id, pad.product_id, pad.usage_page, pad.usage
                );
            }
        }
        return Ok(());
    }

    let sock = match socket_path {
        Some(p) => p,
        None => default_broker_socket_path().map_err(|e| e.to_string())?,
    };
    let resolved_owod_sock = match owod_socket_path {
        Some(p) => Some(p),
        None => resolve_socket_path().ok(),
    };
    let resolved_approvals_dir = match approvals_dir {
        Some(d) => Some(d),
        None => default_approvals_dir().ok(),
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

    let timeout = Duration::from_millis(response_timeout_ms);
    let transport = MacOsSerialTransport::new(serial_port, timeout);
    let vial = MacOsVialHidTransport::new(vial_filter);
    let resolved_config_dir = owo_config::default_config_dir().ok();
    init_broker_logger(resolved_config_dir.as_deref());
    let broker = Arc::new(
        HardwareBroker::with_vial(transport, vial, timeout, resolved_approvals_dir)
            .with_config_dir(resolved_config_dir),
    );
    let server_cfg = BrokerServerConfig::new(sock, idle)
        .with_launchd(launchd_mode)
        .with_owod_socket(resolved_owod_sock);

    if let Some(logger) = OwoLogger::global() {
        let mut fields = Map::new();
        fields.insert(
            "version".into(),
            Value::String(env!("CARGO_PKG_VERSION").to_string()),
        );
        fields.insert("launchd".into(), Value::Bool(launchd_mode));
        let _ = logger.log(
            LogLevel::Info,
            "owo_hw_broker::main",
            "daemon.start",
            fields,
        );
    }

    let reason = serve_broker_until(&server_cfg, broker, Arc::clone(&shutdown))
        .map_err(|e| e.to_string())?;
    shutdown.store(true, Ordering::Release);
    if let Some(logger) = OwoLogger::global() {
        let mut fields = Map::new();
        fields.insert("reason".into(), Value::String(format!("{reason:?}")));
        let _ = logger.log(LogLevel::Info, "owo_hw_broker::main", "daemon.stop", fields);
    }
    eprintln!("owo-hw-broker: exited cleanly ({reason:?})");
    Ok(())
}

fn init_broker_logger(config_dir: Option<&std::path::Path>) {
    let logging = config_dir
        .and_then(|dir| LkgConfigStore::new(dir, None).current().ok())
        .map(|eff| eff.logging.clone())
        .unwrap_or_default();
    let mut cfg = LoggerConfig::for_service("hardware")
        .with_max_file_mb(logging.max_file_mb)
        .with_max_rotated_files(logging.max_rotated_files);
    cfg.level = logging
        .effective_level_for("hardware")
        .parse::<LogLevel>()
        .unwrap_or(LogLevel::Info);
    cfg.log_dir = default_log_dir().ok();
    if let Err(err) = OwoLogger::init_global(cfg) {
        eprintln!("owo-hw-broker: structured logging disabled ({err})");
    }
}
