//! Canonical `owo logs` CLI reader/follower and WebView log ingestion helpers
//! (`policies/logging.md`, `ADR-0002`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

use owo_config::{LkgConfigStore, current_euid};
use owo_ctl::{
    LogContext, LogLevel, LoggerConfig, OwoLogger, format_rfc3339_utc, is_valid_service_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Maximum number of log entries returned by `GET /api/logs`.
pub const MAX_API_LOG_LIMIT: usize = 1000;

/// Default number of log entries returned by `GET /api/logs`.
pub const DEFAULT_API_LOG_LIMIT: usize = 200;

/// Maximum allowed byte length of a WebView-ingested `target`, `event`, or correlation ID.
const MAX_INGEST_IDENT_BYTES: usize = 128;

/// Poll interval used by `owo logs --follow`.
const FOLLOW_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Parsed JSONL log entry matching `policies/logging.md` §3.2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: String,
    pub level: LogLevel,
    pub service: String,
    pub target: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default)]
    pub fields: Map<String, Value>,
}

/// Filter criteria for querying or tailing `~/Library/Logs/OwO/*.jsonl`.
#[derive(Debug, Clone, Default)]
pub struct LogQuery {
    pub services: Vec<String>,
    pub min_level: Option<LogLevel>,
    pub since_ts: Option<String>,
    pub limit: Option<usize>,
}

impl LogQuery {
    /// Returns `true` when `entry` satisfies all active filters in `self`.
    #[must_use]
    pub fn matches(&self, entry: &LogEntry) -> bool {
        if !self.services.is_empty() && !self.services.iter().any(|s| s == &entry.service) {
            return false;
        }
        if let Some(min_lvl) = self.min_level
            && !min_lvl.allows(entry.level)
        {
            return false;
        }
        if let Some(ref since) = self.since_ts
            && entry.ts.as_str() < since.as_str()
        {
            return false;
        }
        true
    }
}

/// CLI options parsed from `owo logs [...]`.
#[derive(Debug, Clone, Default)]
pub struct LogsCliOptions {
    pub query: LogQuery,
    pub follow: bool,
    pub as_json: bool,
}

/// Usage text for `owo logs`.
#[must_use]
pub const fn logs_usage() -> &'static str {
    "Usage:\n  owo logs [--service <id>...] [--level <trace|debug|info|warn|error|off>] [--since <dur|rfc3339>] [--limit <n>] [--follow] [--json]\n"
}

/// Parses a `--since` duration (`30s`, `5m`, `2h`, `1d`) or RFC 3339 UTC timestamp into a
/// canonical `YYYY-MM-DDTHH:MM:SS.mmmZ` cutoff string.
pub fn parse_since_cutoff(raw: &str, now: SystemTime) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--since requires a duration (e.g. 5m, 1h) or RFC 3339 UTC timestamp".into());
    }
    if trimmed.contains('T') && trimmed.ends_with('Z') {
        return normalize_rfc3339_utc(trimmed);
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len().saturating_sub(1));
    let amount = num_str
        .parse::<u64>()
        .map_err(|_| format!("invalid --since duration '{raw}' (expected e.g. 30s, 5m, 2h, 1d)"))?;
    let secs = match unit {
        "s" | "S" => amount,
        "m" | "M" => amount.saturating_mul(60),
        "h" | "H" => amount.saturating_mul(3_600),
        "d" | "D" => amount.saturating_mul(86_400),
        _ => {
            return Err(format!(
                "invalid --since unit in '{raw}' (expected s, m, h, d, or RFC 3339 UTC timestamp)"
            ));
        }
    };
    let cutoff = now.checked_sub(Duration::from_secs(secs)).unwrap_or(now);
    Ok(format_rfc3339_utc(cutoff))
}

fn normalize_rfc3339_utc(raw: &str) -> Result<String, String> {
    // Minimal validation: YYYY-MM-DDTHH:MM:SS[.fff...]Z
    let bytes = raw.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || !raw.ends_with('Z')
    {
        return Err(format!(
            "invalid RFC 3339 UTC timestamp '{raw}' (expected YYYY-MM-DDTHH:MM:SS[.mmm]Z)"
        ));
    }
    if bytes.len() == 20 {
        let base = &raw[..19];
        return Ok(format!("{base}.000Z"));
    }
    Ok(raw.to_string())
}

/// Parses CLI arguments for `owo logs`.
pub fn parse_logs_args(args: &[String], now: SystemTime) -> Result<Option<LogsCliOptions>, String> {
    let mut opts = LogsCliOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => return Ok(None),
            "--service" | "-s" => {
                i += 1;
                let val = args.get(i).ok_or("--service requires a service ID")?;
                for part in val.split(',').filter(|s| !s.is_empty()) {
                    let svc = part.trim();
                    if !is_valid_service_id(svc) {
                        return Err(format!("invalid service ID '{svc}'"));
                    }
                    if !opts.query.services.iter().any(|s| s == svc) {
                        opts.query.services.push(svc.to_string());
                    }
                }
            }
            "--level" | "-l" => {
                i += 1;
                let val = args.get(i).ok_or("--level requires a log level")?;
                let parsed = LogLevel::from_str(val)?;
                opts.query.min_level = Some(parsed);
            }
            "--since" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--since requires a duration or timestamp")?;
                opts.query.since_ts = Some(parse_since_cutoff(val, now)?);
            }
            "--limit" | "-n" => {
                i += 1;
                let val = args.get(i).ok_or("--limit requires a positive integer")?;
                let n = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit '{val}'"))?;
                opts.query.limit = Some(n);
            }
            "--follow" | "-f" => opts.follow = true,
            "--json" => opts.as_json = true,
            other => {
                return Err(format!(
                    "unknown logs argument '{other}'\n\n{}",
                    logs_usage()
                ));
            }
        }
        i += 1;
    }
    Ok(Some(opts))
}

/// Verifies that `log_dir` is a safe, user-owned, non-symlink, non-group/world-writable directory.
/// Returns `Ok(false)` when `log_dir` does not exist yet.
fn verify_log_dir_for_read(log_dir: &Path) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(log_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "cannot inspect log directory {}: {err}",
                log_dir.display()
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink log directory: {}",
            log_dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "log path is not a directory: {}",
            log_dir.display()
        ));
    }
    if meta.uid() != current_euid() {
        return Err(format!(
            "log directory not owned by current user: {}",
            log_dir.display()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "refusing group/world-writable log directory ({mode:04o}): {}",
            log_dir.display()
        ));
    }
    Ok(true)
}

fn open_log_file_readonly(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("log target is not a regular file: {}", path.display()),
        ));
    }
    if meta.uid() != current_euid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("log file not owned by current user: {}", path.display()),
        ));
    }
    Ok(file)
}

fn target_log_files(log_dir: &Path, services: &[String]) -> Result<Vec<PathBuf>, String> {
    if !services.is_empty() {
        let mut paths = Vec::new();
        for svc in services {
            if !is_valid_service_id(svc) {
                return Err(format!("invalid service ID '{svc}'"));
            }
            let p = log_dir.join(format!("{svc}.jsonl"));
            if fs::symlink_metadata(&p).is_ok() {
                paths.push(p);
            }
        }
        return Ok(paths);
    }

    let entries = fs::read_dir(log_dir)
        .map_err(|e| format!("failed to list log directory {}: {e}", log_dir.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            let stem = s.strip_suffix(".jsonl")?;
            if is_valid_service_id(stem) {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    paths.sort();
    Ok(paths)
}

/// Queries matching JSONL log entries from `log_dir` sorted chronologically by `ts`.
pub fn query_logs(log_dir: &Path, query: &LogQuery) -> Result<Vec<LogEntry>, String> {
    if !verify_log_dir_for_read(log_dir)? {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();
    for path in target_log_files(log_dir, &query.services)? {
        let Ok(file) = open_log_file_readonly(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let Ok(text) = line else {
                break;
            };
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<LogEntry>(trimmed)
                && query.matches(&entry)
            {
                entries.push(entry);
            }
        }
    }

    entries.sort_by(|a, b| a.ts.cmp(&b.ts));
    if let Some(limit) = query.limit
        && entries.len() > limit
    {
        let start = entries.len() - limit;
        entries.drain(..start);
    }
    Ok(entries)
}

/// Formats one [`LogEntry`] as either JSONL or concise human-readable text.
pub fn format_log_entry(entry: &LogEntry, as_json: bool) -> Result<String, String> {
    if as_json {
        serde_json::to_string(entry).map_err(|e| e.to_string())
    } else {
        let lvl = entry.level.as_str().to_ascii_uppercase();
        if entry.fields.is_empty() {
            Ok(format!(
                "{} {:5} [{}] {} {}",
                entry.ts, lvl, entry.service, entry.target, entry.event
            ))
        } else {
            let fields_str = serde_json::to_string(&entry.fields).map_err(|e| e.to_string())?;
            Ok(format!(
                "{} {:5} [{}] {} {} {}",
                entry.ts, lvl, entry.service, entry.target, entry.event, fields_str
            ))
        }
    }
}

/// Executes `owo logs` writing formatted records to `out`.
pub fn run_logs_command(
    log_dir: &Path,
    args: &[String],
    out: &mut dyn Write,
) -> Result<(), String> {
    let Some(opts) = parse_logs_args(args, SystemTime::now())? else {
        write!(out, "{}", logs_usage()).map_err(|e| e.to_string())?;
        return Ok(());
    };

    if opts.follow {
        let stop = AtomicBool::new(false);
        return follow_logs_until(log_dir, &opts.query, opts.as_json, &stop, out);
    }

    let entries = query_logs(log_dir, &opts.query)?;
    for entry in &entries {
        let line = format_log_entry(entry, opts.as_json)?;
        writeln!(out, "{line}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Tails matching JSONL records from `log_dir` until `stop` becomes `true`.
pub fn follow_logs_until(
    log_dir: &Path,
    query: &LogQuery,
    as_json: bool,
    stop: &AtomicBool,
    out: &mut dyn Write,
) -> Result<(), String> {
    // Emit initial backlog first.
    let initial = query_logs(log_dir, query)?;
    for entry in &initial {
        let line = format_log_entry(entry, as_json)?;
        writeln!(out, "{line}").map_err(|e| e.to_string())?;
    }
    let _ = out.flush();

    let mut offsets: BTreeMap<PathBuf, (u64, u64)> = BTreeMap::new();
    if verify_log_dir_for_read(log_dir)? {
        for path in target_log_files(log_dir, &query.services)? {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.is_file()
            {
                offsets.insert(path, (meta.ino(), meta.len()));
            }
        }
    }

    while !stop.load(Ordering::Acquire) {
        thread::sleep(FOLLOW_POLL_INTERVAL);
        if stop.load(Ordering::Acquire) {
            break;
        }
        if !verify_log_dir_for_read(log_dir)? {
            continue;
        }
        let files = target_log_files(log_dir, &query.services)?;
        for path in files {
            let Ok(mut file) = open_log_file_readonly(&path) else {
                continue;
            };
            let Ok(meta) = file.metadata() else {
                continue;
            };
            let ino = meta.ino();
            let len = meta.len();
            let start_pos = match offsets.get(&path) {
                Some(&(prev_ino, prev_len)) if prev_ino == ino && len >= prev_len => prev_len,
                _ => 0,
            };
            if len <= start_pos {
                offsets.insert(path, (ino, len));
                continue;
            }
            if file.seek(SeekFrom::Start(start_pos)).is_err() {
                continue;
            }
            let mut buf = String::new();
            if file.read_to_string(&mut buf).is_err() {
                continue;
            }
            let mut consumed = 0usize;
            for segment in buf.split_inclusive('\n') {
                if !segment.ends_with('\n') {
                    break;
                }
                consumed += segment.len();
                let trimmed = segment.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<LogEntry>(trimmed)
                    && query.matches(&entry)
                {
                    let line = format_log_entry(&entry, as_json)?;
                    writeln!(out, "{line}").map_err(|e| e.to_string())?;
                    let _ = out.flush();
                }
            }
            offsets.insert(path, (ino, start_pos.saturating_add(consumed as u64)));
        }
    }
    Ok(())
}

/// Request payload accepted by `POST /api/logs/ingest` from authenticated local WebViews.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogIngestRequest {
    #[serde(default = "default_ingest_service")]
    pub service: String,
    pub level: String,
    pub target: String,
    pub event: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub fields: Map<String, Value>,
}

fn default_ingest_service() -> String {
    "control".to_string()
}

/// Result of ingesting a WebView structured log record.
#[derive(Debug, Serialize)]
pub struct LogIngestResult {
    pub accepted: bool,
    pub written: bool,
    pub service: String,
    pub level: LogLevel,
}

fn validate_ingest_ident(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > MAX_INGEST_IDENT_BYTES
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!(
            "invalid {name}: must be 1..={MAX_INGEST_IDENT_BYTES} non-control bytes"
        ));
    }
    Ok(())
}

/// Validates and ingests one structured log record from a local WebView into `<log_dir>/<service>.jsonl`,
/// enforcing `[logging]` config level filtering, `ADR-0002` redaction, and `0700`/`0600` `O_NOFOLLOW` I/O.
pub fn ingest_webview_log(
    config_dir: &Path,
    log_dir: &Path,
    req: LogIngestRequest,
) -> Result<LogIngestResult, String> {
    if !is_valid_service_id(&req.service) {
        return Err(format!("invalid service ID '{}'", req.service));
    }
    let record_level = LogLevel::from_str(&req.level)?;
    if record_level == LogLevel::Off {
        return Err("log record level cannot be 'off'".into());
    }
    validate_ingest_ident("target", &req.target)?;
    validate_ingest_ident("event", &req.event)?;
    if let Some(ref sid) = req.session_id {
        validate_ingest_ident("session_id", sid)?;
    }
    if let Some(ref rid) = req.request_id {
        validate_ingest_ident("request_id", rid)?;
    }

    let logging = LkgConfigStore::new(config_dir, None)
        .current()
        .map(|eff| eff.logging.clone())
        .unwrap_or_default();
    let configured_level = logging
        .effective_level_for(&req.service)
        .parse::<LogLevel>()
        .unwrap_or(LogLevel::Info);

    let mut cfg = LoggerConfig::for_service(&req.service)
        .with_max_file_mb(logging.max_file_mb)
        .with_max_rotated_files(logging.max_rotated_files);
    cfg.level = configured_level;
    cfg.log_dir = Some(log_dir.to_path_buf());

    let logger = OwoLogger::new(cfg).map_err(|e| e.to_string())?;
    let written = logger.is_enabled(record_level);
    logger
        .emit(
            record_level,
            &req.target,
            &req.event,
            LogContext {
                session_id: req.session_id.as_deref(),
                request_id: req.request_id.as_deref(),
            },
            req.fields,
        )
        .map_err(|e| e.to_string())?;

    Ok(LogIngestResult {
        accepted: true,
        written,
        service: req.service,
        level: record_level,
    })
}

/// Parses URL query string parameters for `GET /api/logs` (`service`, `level`, `since`, `limit`).
pub fn parse_api_logs_query(raw_query: Option<&str>, now: SystemTime) -> Result<LogQuery, String> {
    let mut query = LogQuery {
        limit: Some(DEFAULT_API_LOG_LIMIT),
        ..LogQuery::default()
    };
    let Some(qs) = raw_query else {
        return Ok(query);
    };
    let mut seen_services: HashSet<String> = HashSet::new();
    for pair in qs.split('&').filter(|p| !p.is_empty()) {
        let (key, val) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "service" => {
                for part in val.split(',').filter(|s| !s.is_empty()) {
                    if !is_valid_service_id(part) {
                        return Err(format!("invalid service ID '{part}'"));
                    }
                    if seen_services.insert(part.to_string()) {
                        query.services.push(part.to_string());
                    }
                }
            }
            "level" if !val.is_empty() => {
                query.min_level = Some(LogLevel::from_str(val)?);
            }
            "since" if !val.is_empty() => {
                let decoded = val.replace("%3A", ":").replace("%3a", ":");
                query.since_ts = Some(parse_since_cutoff(&decoded, now)?);
            }
            "limit" if !val.is_empty() => {
                let n = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid limit '{val}'"))?;
                query.limit = Some(n.min(MAX_API_LOG_LIMIT));
            }
            _ => {}
        }
    }
    Ok(query)
}
