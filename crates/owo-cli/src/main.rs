use std::io::{self, BufReader};
use std::process::ExitCode;

use owo_cli::config_cmd::run_config_command;
use owo_cli::ctl_client::{OwodClientConfig, spec_version};
use owo_cli::daemon::{maybe_auto_bootstrap_owod, run_daemon_command};
use owo_cli::discovery::default_app_search_dirs;
use owo_cli::doctor::run_doctor_command;
use owo_cli::install::{InstallPaths, RealSystemOps, run_install_command, run_uninstall_command};
use owo_cli::logs::run_logs_command;
use owo_cli::mcp::{McpGateway, McpOptions};
use owo_cli::mcp_doctor::{render_doctor_text, run_doctor};
use owo_cli::mcp_print::render_mcp_print;
use owo_cli::monitor::run_monitor_command;
use owo_cli::one_cli::{
    OneCliContext, run_abilities_command, run_dynamic_service_command, run_health_command,
    run_invoke_command,
};
use owo_cli::open::run_open_command;
use owo_cli::setup::{
    parse_setup_options, render_setup_text, run_setup, run_update_command, setup_usage,
};
use owo_cli::state_cmd::run_state_command;
use owo_cli::status::{build_status_report, render_status_text};
use owo_cli::ui_http::run_ui_command;
use owo_config::{LkgConfigStore, default_app_support_dir, default_config_dir, default_log_dir};
use owo_ctl::{LogLevel, LoggerConfig, OwoLogger};
use serde_json::{Map, Value};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("owo: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> &'static str {
    "owo — Unified local-only control CLI, local WebView UI & modular MCP gateway for The OwO Line\n\n\
Usage:\n\
  owo <service> <action> [--flag val ...] [--args '<json>'] [--approval-token <apr_...>] [--timeout-ms <n>] [--no-start] [--json]\n\
  owo <service> --help | owo <service> <action> --help\n\
  owo abilities [--service <id>] [--offline] [--json]\n\
  owo health [--service <id>] [--probe-live] [--json]\n\
  owo run <service>.<command> [--args '<json>'] [--approval-token <apr_...>] [--timeout-ms <n>] [--json]\n\
  owo daemon <install|ensure|uninstall|status|restart|drain> [options...]\n\
  owo monitor [args...]\n\
  owo state <get|list|watch|query> [args...]\n\
  owo logs [--service <id>...] [--level <lvl>] [--since <dur>] [--limit <n>] [--follow] [--json]\n\
  owo status [--json]\n\
  owo config <get|set|profile|validate|export-env> [args...]\n\
  owo ui [<surface>[/<path>]] [--detach] [--json] [--browser] [--no-open] [--idle-timeout-secs <n>]\n\
  owo ui serve-socket [--socket <path>] [--idle-timeout-secs <n>]\n\
  owo open <tool|suite> [--workspace <dir>] [--detach] [--json] [--browser] [--no-open] [--idle-timeout-secs <n>]\n\
  owo mcp [--service <svc>...] [--profile <dev|maker|hardware|name>]\n\
  owo mcp print [--agent <claude|codex|agy|opencode|goose|cursor|all>] [--service <svc>...] [--profile <dev|maker|hardware|name>]\n\
  owo mcp doctor [--json]\n\
  owo setup [--suite <dev|maker|hardware>] [--install <comp>] [--update <comp>] [--remove <comp> [--purge-data]] [--ui] [--dry-run] [--yes|-y] [--json]\n\
  owo update [<service>...] [--all] [--check] [--channel <release|homebrew|dev>] [--dry-run] [--yes|-y] [--force] [--approval-token <apr_...>] [--from-file <bundle>.owo-pkg | --url <https-url>] [--sha256 <hex> | --sha256sums <file>] [--json]\n\
  owo install <component> (--from-file <bundle>.owo-pkg | --url <https-url>) (--sha256 <hex> | --sha256sums <file>) [options...]\n\
  owo uninstall (<component> | --all) [--purge-data] [--dry-run] [--yes|-y] [--json]\n\
  owo doctor [--json]\n\
  owo --version | --help\n"
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print!("{}", usage());
        return Ok(());
    };
    let rest = &args[1..];

    init_cli_logger(cmd);

    match cmd {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            Ok(())
        }
        "-V" | "--version" => {
            println!(
                "owo {} (owo-ctl {}, spec {})",
                env!("CARGO_PKG_VERSION"),
                owo_ctl::PROTOCOL_VERSION_STR,
                spec_version()
            );
            Ok(())
        }
        "status" => {
            let _ = maybe_auto_bootstrap_owod();
            let as_json = rest.iter().any(|a| a == "--json");
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            let report =
                build_status_report(&config_dir, &runtime_dir, &default_app_search_dirs())?;
            if as_json {
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                print!("{}", render_status_text(&report));
            }
            Ok(())
        }
        "config" => {
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let out = run_config_command(&config_dir, rest)?;
            print!("{out}");
            Ok(())
        }
        "ui" => {
            if !rest
                .iter()
                .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
            {
                let _ = maybe_auto_bootstrap_owod();
            }
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            run_ui_command(&config_dir, &runtime_dir, &default_app_search_dirs(), rest)
        }
        "open" => {
            if !rest
                .iter()
                .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
            {
                let _ = maybe_auto_bootstrap_owod();
            }
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            run_open_command(&config_dir, &runtime_dir, &default_app_search_dirs(), rest)
        }
        "mcp" => run_mcp_subcommand(rest),
        "setup" => {
            let Some(opts) = parse_setup_options(rest)? else {
                print!("{}", setup_usage());
                return Ok(());
            };
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            let app_dirs = default_app_search_dirs();
            if opts.open_ui {
                return run_ui_command(
                    &config_dir,
                    &runtime_dir,
                    &app_dirs,
                    &["setup".to_string()],
                );
            }
            let paths = InstallPaths::from_defaults(config_dir.clone(), runtime_dir.clone())?;
            let report = run_setup(
                &opts,
                &config_dir,
                &runtime_dir,
                &app_dirs,
                &paths,
                &RealSystemOps,
            )?;
            if opts.as_json {
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                print!("{}", render_setup_text(&report, opts.print_agent_snippets));
            }
            Ok(())
        }
        "update" => {
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            let out =
                run_update_command(&config_dir, &runtime_dir, &default_app_search_dirs(), rest)?;
            print!("{out}");
            Ok(())
        }
        "install" => {
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            let out = run_install_command(&config_dir, &runtime_dir, rest)?;
            print!("{out}");
            Ok(())
        }
        "uninstall" => {
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            let out = run_uninstall_command(&config_dir, &runtime_dir, rest)?;
            print!("{out}");
            Ok(())
        }
        "doctor" => {
            let config_dir = default_config_dir().map_err(|e| e.to_string())?;
            let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
            let out =
                run_doctor_command(&config_dir, &runtime_dir, &default_app_search_dirs(), rest)?;
            print!("{out}");
            Ok(())
        }
        "abilities" => {
            let ctx = default_one_cli_context()?;
            let out = run_abilities_command(&ctx, rest)?;
            print!("{out}");
            Ok(())
        }
        "health" => {
            let ctx = default_one_cli_context()?;
            let out = run_health_command(&ctx, rest)?;
            print!("{out}");
            Ok(())
        }
        "run" => {
            let _ = maybe_auto_bootstrap_owod();
            let ctx = default_one_cli_context()?;
            let out = run_invoke_command(&ctx, rest)?;
            print!("{out}");
            Ok(())
        }
        "monitor" => run_monitor_command(rest),
        "daemon" => {
            let out = run_daemon_command(rest)?;
            print!("{out}");
            Ok(())
        }
        "state" => {
            let cfg = OwodClientConfig::from_defaults()?;
            let out = run_state_command(&cfg, rest)?;
            print!("{out}");
            Ok(())
        }
        "logs" => {
            let log_dir = default_log_dir().map_err(|e| e.to_string())?;
            let mut stdout = io::stdout().lock();
            run_logs_command(&log_dir, rest, &mut stdout)
        }
        other => {
            let ctx = default_one_cli_context()?;
            let out = run_dynamic_service_command(&ctx, other, rest)?;
            print!("{out}");
            Ok(())
        }
    }
}

fn default_one_cli_context() -> Result<OneCliContext, String> {
    let config_dir = default_config_dir().map_err(|e| e.to_string())?;
    let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
    OneCliContext::from_defaults(config_dir, runtime_dir, default_app_search_dirs())
}

fn init_cli_logger(cmd: &str) {
    let logging = default_config_dir()
        .ok()
        .and_then(|dir| LkgConfigStore::new(&dir, None).current().ok())
        .map(|eff| eff.logging.clone())
        .unwrap_or_default();
    let mut cfg = LoggerConfig::for_service("control")
        .with_max_file_mb(logging.max_file_mb)
        .with_max_rotated_files(logging.max_rotated_files);
    cfg.level = logging
        .effective_level_for("control")
        .parse::<LogLevel>()
        .unwrap_or(LogLevel::Info);
    cfg.log_dir = default_log_dir().ok();
    if let Ok(logger) = OwoLogger::init_global(cfg)
        && cmd != "logs"
    {
        let mut fields = Map::new();
        fields.insert("command".into(), Value::String(cmd.to_string()));
        let _ = logger.log(LogLevel::Debug, "owo_cli::main", "cli.exec", fields);
    }
}

fn run_mcp_subcommand(args: &[String]) -> Result<(), String> {
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "print" => return run_mcp_print(&args[1..]),
            "doctor" => return run_mcp_doctor(&args[1..]),
            "-h" | "--help" | "help" => {
                print!("{}", usage());
                return Ok(());
            }
            _ => {}
        }
    }

    let mut services = Vec::new();
    let mut profile: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--service" => {
                i += 1;
                let val = args.get(i).ok_or("--service requires a service name")?;
                for part in val.split(',').filter(|s| !s.is_empty()) {
                    services.push(part.to_string());
                }
            }
            "--profile" => {
                i += 1;
                profile = Some(args.get(i).ok_or("--profile requires a name")?.clone());
            }
            other => return Err(format!("unknown mcp flag '{other}'")),
        }
        i += 1;
    }

    let _ = maybe_auto_bootstrap_owod();
    let config_dir = default_config_dir().map_err(|e| e.to_string())?;
    let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
    let gateway = McpGateway::new(McpOptions {
        config_dir,
        runtime_dir,
        services_filter: services,
        profile,
        watch_kqueue: true,
    });

    let stdin = BufReader::new(io::stdin());
    let stdout = io::stdout();
    gateway.serve(stdin, stdout)
}

fn run_mcp_print(args: &[String]) -> Result<(), String> {
    let mut agent = "all".to_string();
    let mut services = Vec::new();
    let mut profile: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" => {
                i += 1;
                agent = args.get(i).ok_or("--agent requires a name")?.clone();
            }
            "--service" => {
                i += 1;
                let val = args.get(i).ok_or("--service requires a service name")?;
                for part in val.split(',').filter(|s| !s.is_empty()) {
                    services.push(part.to_string());
                }
            }
            "--profile" => {
                i += 1;
                profile = Some(args.get(i).ok_or("--profile requires a name")?.clone());
            }
            other => return Err(format!("unknown mcp print flag '{other}'")),
        }
        i += 1;
    }

    let text = render_mcp_print(&agent, &services, profile.as_deref())?;
    print!("{text}");
    Ok(())
}

fn run_mcp_doctor(args: &[String]) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    let config_dir = default_config_dir().map_err(|e| e.to_string())?;
    let runtime_dir = default_app_support_dir().map_err(|e| e.to_string())?;
    let report = run_doctor(&config_dir, &runtime_dir);
    if as_json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        print!("{}", render_doctor_text(&report));
    }
    Ok(())
}
