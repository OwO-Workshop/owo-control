//! Unified `owo state` CLI subcommands (`get`, `list`, `watch`, `query`) backed by `owod`'s
//! in-memory `StateTable` (`OWOD.md` §3.4 / §4.1), with graceful Pillar 1 standalone behavior
//! when `owod` is stopped and ephemeral `:memory:` SQLite read-only querying via system `libsqlite3`.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::{self, ErrorKind, Write};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use owo_ctl::{
    CtlError, Envelope, StateDeltaParams, StateEntry, StateGetParams, StateWatchParams,
    SummaryState, is_valid_service_id, is_valid_state_key,
};
use serde_json::{Map, Value, json};

use crate::ctl_client::{
    OwodClientConfig, OwodOutcome, format_ctl_error, owod_state_get, owod_state_watch,
};

/// Maximum rows returned by `owo state query` (anti-DoS bound).
const MAX_QUERY_ROWS: usize = 4_096;

/// Global `SIGINT` flag used by `owo state watch` for clean Ctrl-C termination.
static WATCH_STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigint(_sig: c_int) {
    WATCH_STOP_FLAG.store(true, Ordering::SeqCst);
}

/// Returns usage text for `owo state`.
#[must_use]
pub fn state_usage() -> &'static str {
    "Usage:\n\
     \x20 owo state get <service>[.<key>] [--json]\n\
     \x20 owo state list [--service <id>] [--json]\n\
     \x20 owo state watch [<service>[.<key>]] [--json]\n\
     \x20 owo state query \"<sql>\" [--json]\n\
     \n\
     In-memory SQL table schema for `owo state query` (strictly read-only `:memory:`):\n\
     \x20 state(service, key, status, value_json, rev, updated_at_ms)\n"
}

/// Formats a [`SummaryState`] into its canonical 6-state badge label.
#[must_use]
pub const fn summary_state_label(state: Option<SummaryState>) -> &'static str {
    match state {
        Some(SummaryState::Idle) => "idle",
        Some(SummaryState::Thinking) => "thinking",
        Some(SummaryState::Working) => "working",
        Some(SummaryState::Happy) => "happy",
        Some(SummaryState::Alert) => "alert",
        Some(SummaryState::Sleeping) => "sleeping",
        Some(_) => "unknown",
        None => "-",
    }
}

/// Parses `<service>` or `<service>.<key>` and validates both segments.
pub fn parse_service_and_key(target: &str) -> Result<(String, Option<String>), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("target must be <service> or <service>.<key>".to_string());
    }
    if let Some((svc, key)) = trimmed.split_once('.') {
        if !is_valid_service_id(svc) {
            return Err(format!("invalid service_id '{svc}'"));
        }
        if !is_valid_state_key(key) {
            return Err(format!("invalid state key '{key}'"));
        }
        Ok((svc.to_string(), Some(key.to_string())))
    } else {
        if !is_valid_service_id(trimmed) {
            return Err(format!("invalid service_id '{trimmed}'"));
        }
        Ok((trimmed.to_string(), None))
    }
}

/// Executes `owo state <get|list|watch|query>` against `cfg`.
///
/// For `get`, `list`, `query`, and `--help`, returns formatted text to print to stdout.
/// For `watch`, streams snapshot and live `state.delta` events directly to stdout until `SIGINT`.
pub fn run_state_command(cfg: &OwodClientConfig, args: &[String]) -> Result<String, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(state_usage().to_string());
    };
    let rest = &args[1..];
    match sub {
        "-h" | "--help" | "help" => Ok(state_usage().to_string()),
        "get" => run_state_get(cfg, rest),
        "list" => run_state_list(cfg, rest),
        "watch" => {
            if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
                return Ok(state_usage().to_string());
            }
            let (service_id, key, as_json) = parse_watch_args(rest)?;
            WATCH_STOP_FLAG.store(false, Ordering::SeqCst);
            // SAFETY: `handle_sigint` is async-signal-safe (only performs an atomic store).
            let prev = unsafe {
                libc::signal(
                    libc::SIGINT,
                    handle_sigint as *const () as libc::sighandler_t,
                )
            };
            let mut stdout = io::stdout();
            let res = run_state_watch_with_writer(
                cfg,
                service_id,
                key,
                as_json,
                &WATCH_STOP_FLAG,
                &mut stdout,
            );
            // SAFETY: restores the previous `SIGINT` handler returned by `libc::signal`.
            unsafe {
                libc::signal(libc::SIGINT, prev);
            }
            res?;
            Ok(String::new())
        }
        "query" => run_state_query(cfg, rest),
        other => Err(format!(
            "unknown state subcommand '{other}' (expected get, list, watch, or query)"
        )),
    }
}

fn run_state_get(cfg: &OwodClientConfig, args: &[String]) -> Result<String, String> {
    let mut target: Option<String> = None;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            "-h" | "--help" => return Ok(state_usage().to_string()),
            other if other.starts_with('-') => {
                return Err(format!("unknown state get flag '{other}'"));
            }
            other => {
                if target.is_some() {
                    return Err(format!("unexpected extra argument '{other}'"));
                }
                target = Some(other.to_string());
            }
        }
    }
    let Some(raw_target) = target else {
        return Err("state get requires <service>[.<key>]".to_string());
    };
    let (service_id, key) = parse_service_and_key(&raw_target)?;
    let params = StateGetParams {
        service_id: Some(service_id),
        key,
    };

    match owod_state_get(cfg, &params) {
        OwodOutcome::Ok(res) => format_state_entries(&res.entries, true, as_json),
        OwodOutcome::Fallback(_) => format_state_entries(&[], false, as_json),
        OwodOutcome::FailClosed(err) => Err(format_ctl_error(&err)),
    }
}

fn run_state_list(cfg: &OwodClientConfig, args: &[String]) -> Result<String, String> {
    let mut service_id: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--service" => {
                i += 1;
                let val = args.get(i).ok_or("--service requires a service id")?;
                if !is_valid_service_id(val) {
                    return Err(format!("invalid service_id '{val}'"));
                }
                service_id = Some(val.clone());
            }
            "-h" | "--help" => return Ok(state_usage().to_string()),
            other => return Err(format!("unknown state list flag '{other}'")),
        }
        i += 1;
    }

    let params = StateGetParams {
        service_id,
        key: None,
    };
    match owod_state_get(cfg, &params) {
        OwodOutcome::Ok(res) => format_state_entries(&res.entries, true, as_json),
        OwodOutcome::Fallback(_) => format_state_entries(&[], false, as_json),
        OwodOutcome::FailClosed(err) => Err(format_ctl_error(&err)),
    }
}

fn parse_watch_args(args: &[String]) -> Result<(Option<String>, Option<String>, bool), String> {
    let mut target: Option<String> = None;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown state watch flag '{other}'"));
            }
            other => {
                if target.is_some() {
                    return Err(format!("unexpected extra argument '{other}'"));
                }
                target = Some(other.to_string());
            }
        }
    }
    let (service_id, key) = match target {
        Some(raw) => {
            let (svc, k) = parse_service_and_key(&raw)?;
            (Some(svc), k)
        }
        None => (None, None),
    };
    Ok((service_id, key, as_json))
}

/// Runs `state.watch` against `cfg`, writing snapshot and live `state.delta` lines to `writer`
/// until `stop_flag` becomes `true` or the peer closes the connection.
pub fn run_state_watch_with_writer<W: Write>(
    cfg: &OwodClientConfig,
    service_id: Option<String>,
    key: Option<String>,
    as_json: bool,
    stop_flag: &AtomicBool,
    writer: &mut W,
) -> Result<(), String> {
    let params = StateWatchParams { service_id, key };
    let (mut client, watch_res) = match owod_state_watch(cfg, &params) {
        OwodOutcome::Ok(pair) => pair,
        OwodOutcome::Fallback(_) => {
            if as_json {
                let line = serde_json::to_string(&json!({
                    "event": "stopped",
                    "owod_running": false,
                }))
                .map_err(|e| e.to_string())?;
                writeln!(writer, "{line}").map_err(|e| e.to_string())?;
            } else {
                writeln!(
                    writer,
                    "owod is not running (standalone mode — no live StateTable stream)."
                )
                .map_err(|e| e.to_string())?;
            }
            let _ = writer.flush();
            return Ok(());
        }
        OwodOutcome::FailClosed(err) => return Err(format_ctl_error(&err)),
    };

    for entry in &watch_res.snapshot {
        write_snapshot_line(entry, as_json, writer)?;
    }
    writer.flush().map_err(|e| e.to_string())?;

    while !stop_flag.load(Ordering::SeqCst) {
        match client.recv_envelope() {
            Ok(Envelope::Notify { method, params, .. }) => {
                if method == "state.delta"
                    && let Ok(delta) =
                        serde_json::from_value::<StateDeltaParams>(Value::Object(params))
                {
                    write_delta_line(&delta, as_json, writer)?;
                    writer.flush().map_err(|e| e.to_string())?;
                }
            }
            Ok(Envelope::Ping { ts_ms }) => {
                let _ = client.send_pong(ts_ms);
            }
            Ok(_) => {}
            Err(CtlError::Timeout(ref msg)) if msg.contains("timed out reading frame header") => {}
            Err(CtlError::Io { ref source, .. })
                if matches!(
                    source.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(CtlError::Io { ref source, .. })
                if matches!(
                    source.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                break;
            }
            Err(CtlError::InvalidFrame(ref msg))
                if msg.contains("unexpected EOF while reading frame header (0/4 bytes)") =>
            {
                break;
            }
            Err(err) => return Err(format_ctl_error(&err)),
        }
    }

    Ok(())
}

fn write_snapshot_line<W: Write>(
    entry: &StateEntry,
    as_json: bool,
    writer: &mut W,
) -> Result<(), String> {
    if as_json {
        let line = serde_json::to_string(&json!({
            "event": "snapshot",
            "entry": entry,
        }))
        .map_err(|e| e.to_string())?;
        writeln!(writer, "{line}").map_err(|e| e.to_string())
    } else {
        let badge = summary_state_label(entry.summary_state);
        let payload = serde_json::to_string(&entry.payload).unwrap_or_else(|_| "{}".to_string());
        writeln!(
            writer,
            "SNAPSHOT  {}.{}  [{}]  ts={}  {}",
            entry.service_id, entry.key, badge, entry.updated_at_unix_ms, payload
        )
        .map_err(|e| e.to_string())
    }
}

fn write_delta_line<W: Write>(
    delta: &StateDeltaParams,
    as_json: bool,
    writer: &mut W,
) -> Result<(), String> {
    if as_json {
        let line = serde_json::to_string(&json!({
            "event": "delta",
            "delta": delta,
        }))
        .map_err(|e| e.to_string())?;
        writeln!(writer, "{line}").map_err(|e| e.to_string())
    } else if delta.removed {
        writeln!(
            writer,
            "REMOVED   {}.{}  ts={}",
            delta.service_id, delta.key, delta.updated_at_unix_ms
        )
        .map_err(|e| e.to_string())
    } else {
        let badge = summary_state_label(delta.summary_state);
        let payload = delta
            .payload
            .as_ref()
            .and_then(|p| serde_json::to_string(p).ok())
            .unwrap_or_else(|| "{}".to_string());
        writeln!(
            writer,
            "DELTA     {}.{}  [{}]  ts={}  {}",
            delta.service_id, delta.key, badge, delta.updated_at_unix_ms, payload
        )
        .map_err(|e| e.to_string())
    }
}

fn format_state_entries(
    entries: &[StateEntry],
    owod_running: bool,
    as_json: bool,
) -> Result<String, String> {
    if as_json {
        let payload = json!({
            "owod_running": owod_running,
            "entries": entries,
        });
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        return Ok(format!("{text}\n"));
    }

    if !owod_running {
        return Ok(
            "owod is not running (standalone mode — no live StateTable entries).\n".to_string(),
        );
    }
    if entries.is_empty() {
        return Ok("No matching StateTable entries.\n".to_string());
    }

    let mut out = String::new();
    out.push_str("SERVICE       KEY                   STATUS      UPDATED_AT_MS   VALUE\n");
    for entry in entries {
        let badge = summary_state_label(entry.summary_state);
        let val = serde_json::to_string(&entry.payload).unwrap_or_else(|_| "{}".to_string());
        out.push_str(&format!(
            "{:<12}  {:<20}  [{:<8}]  {:<14}  {}\n",
            entry.service_id, entry.key, badge, entry.updated_at_unix_ms, val
        ));
    }
    Ok(out)
}

fn run_state_query(cfg: &OwodClientConfig, args: &[String]) -> Result<String, String> {
    let mut sql: Option<String> = None;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            "-h" | "--help" => return Ok(state_usage().to_string()),
            other if other.starts_with('-') => {
                return Err(format!("unknown state query flag '{other}'"));
            }
            other => {
                if sql.is_some() {
                    return Err(format!("unexpected extra argument '{other}'"));
                }
                sql = Some(other.to_string());
            }
        }
    }
    let Some(query_sql) = sql else {
        return Err("state query requires a read-only SQL SELECT statement".to_string());
    };

    let (owod_running, entries) = match owod_state_get(cfg, &StateGetParams::default()) {
        OwodOutcome::Ok(res) => (true, res.entries),
        OwodOutcome::Fallback(_) => (false, Vec::new()),
        OwodOutcome::FailClosed(err) => return Err(format_ctl_error(&err)),
    };

    let result = query_state_entries_in_memory(&entries, &query_sql)?;
    if as_json {
        let payload = json!({
            "owod_running": owod_running,
            "columns": result.columns,
            "rows": result.rows,
        });
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        Ok(format!("{text}\n"))
    } else {
        let mut out = String::new();
        if !owod_running {
            out.push_str("(owod is not running — queried empty in-memory StateTable snapshot)\n");
        }
        if result.rows.is_empty() {
            out.push_str("(0 rows)\n");
            return Ok(out);
        }
        out.push_str(&result.columns.join("\t"));
        out.push('\n');
        for row in &result.rows {
            let cells: Vec<String> = result
                .columns
                .iter()
                .map(|col| match row.get(col) {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Null) | None => "NULL".to_string(),
                    Some(v) => v.to_string(),
                })
                .collect();
            out.push_str(&cells.join("\t"));
            out.push('\n');
        }
        Ok(out)
    }
}

/// Result of running a read-only SQL query over an ephemeral `:memory:` SQLite `StateTable` snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct StateQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Map<String, Value>>,
}

// --- Minimal macOS system libsqlite3 FFI (`:memory:` read-only snapshot queries, zero crate bloat) ---

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct Sqlite3Stmt {
    _private: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_DENY: c_int = 1;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;

const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_MEMORY: c_int = 0x0000_0080;

const SQLITE_READ: c_int = 20;
const SQLITE_SELECT: c_int = 21;
const SQLITE_FUNCTION: c_int = 31;

const SQLITE_INTEGER: c_int = 1;
const SQLITE_FLOAT: c_int = 2;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;

/// `SQLITE_TRANSIENT` sentinel telling SQLite to copy bound strings immediately.
const SQLITE_TRANSIENT: isize = -1;

type AuthorizerFn = unsafe extern "C" fn(
    *mut c_void,
    c_int,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
) -> c_int;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut Sqlite3) -> c_int;
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: Option<
            unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
        >,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_set_authorizer(
        db: *mut Sqlite3,
        x_auth: Option<AuthorizerFn>,
        p_user_data: *mut c_void,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut Sqlite3Stmt,
        idx: c_int,
        val: *const c_char,
        n_bytes: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut Sqlite3Stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_reset(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_clear_bindings(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_count(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_name(stmt: *mut Sqlite3Stmt, col: c_int) -> *const c_char;
    fn sqlite3_column_type(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut Sqlite3Stmt, col: c_int) -> i64;
    fn sqlite3_column_double(stmt: *mut Sqlite3Stmt, col: c_int) -> f64;
    fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, col: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
}

/// Fail-closed SQLite authorizer: allows strictly `SELECT`, `READ`, and `FUNCTION` operations.
/// Denies all writes (`INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`), `ATTACH`,
/// `DETACH`, `PRAGMA`, `TRANSACTION`, and `SAVEPOINT`.
unsafe extern "C" fn readonly_authorizer(
    _user_data: *mut c_void,
    action_code: c_int,
    _arg1: *const c_char,
    _arg2: *const c_char,
    _db_name: *const c_char,
    _trigger_name: *const c_char,
) -> c_int {
    match action_code {
        SQLITE_SELECT | SQLITE_READ | SQLITE_FUNCTION => SQLITE_OK,
        _ => SQLITE_DENY,
    }
}

struct SqliteDbGuard(*mut Sqlite3);

impl Drop for SqliteDbGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned handle returned by `sqlite3_open_v2`.
            unsafe {
                let _ = sqlite3_close(self.0);
            }
        }
    }
}

struct SqliteStmtGuard(*mut Sqlite3Stmt);

impl Drop for SqliteStmtGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned statement returned by `sqlite3_prepare_v2`.
            unsafe {
                let _ = sqlite3_finalize(self.0);
            }
        }
    }
}

fn sqlite_last_error(db: *mut Sqlite3) -> String {
    if db.is_null() {
        return "sqlite3 error (null handle)".to_string();
    }
    // SAFETY: `db` is a valid open `sqlite3` handle; `sqlite3_errmsg` returns a valid NUL-terminated UTF-8 string.
    let msg_ptr = unsafe { sqlite3_errmsg(db) };
    if msg_ptr.is_null() {
        return "unknown sqlite3 error".to_string();
    }
    // SAFETY: `msg_ptr` is non-null and NUL-terminated by SQLite.
    unsafe { CStr::from_ptr(msg_ptr) }
        .to_string_lossy()
        .into_owned()
}

fn sqlite_exec_simple(db: *mut Sqlite3, sql: &str) -> Result<(), String> {
    let c_sql = CString::new(sql).map_err(|_| "SQL contains NUL byte".to_string())?;
    let mut errmsg: *mut c_char = ptr::null_mut();
    // SAFETY: `db` is open and valid; `c_sql` is NUL-terminated; `errmsg` is freed if allocated.
    let rc = unsafe { sqlite3_exec(db, c_sql.as_ptr(), None, ptr::null_mut(), &mut errmsg) };
    if rc != SQLITE_OK {
        let msg = if !errmsg.is_null() {
            // SAFETY: `errmsg` was allocated by `sqlite3_exec` as a NUL-terminated C string.
            let text = unsafe { CStr::from_ptr(errmsg) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: `errmsg` must be freed via `sqlite3_free`.
            unsafe { sqlite3_free(errmsg.cast()) };
            text
        } else {
            sqlite_last_error(db)
        };
        return Err(msg);
    }
    Ok(())
}

/// Loads `entries` into an ephemeral `:memory:` SQLite database with table
/// `state(service, key, status, value_json, rev, updated_at_ms)`, locks the connection
/// read-only via `PRAGMA query_only = ON` and a fail-closed `sqlite3_set_authorizer`,
/// and executes a single read-only `SELECT` query with zero files created on disk.
pub fn query_state_entries_in_memory(
    entries: &[StateEntry],
    sql: &str,
) -> Result<StateQueryResult, String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("SQL query must not be empty".to_string());
    }

    let mut raw_db: *mut Sqlite3 = ptr::null_mut();
    // SAFETY: `c":memory:"` is a static NUL-terminated C string; `SQLITE_OPEN_MEMORY` guarantees zero disk files.
    let open_rc = unsafe {
        sqlite3_open_v2(
            c":memory:".as_ptr(),
            &mut raw_db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_MEMORY,
            ptr::null(),
        )
    };
    let db = SqliteDbGuard(raw_db);
    if open_rc != SQLITE_OK || db.0.is_null() {
        return Err(format!(
            "failed to open :memory: sqlite3 database: {}",
            sqlite_last_error(db.0)
        ));
    }

    sqlite_exec_simple(
        db.0,
        "CREATE TABLE state (\
            service TEXT NOT NULL, \
            key TEXT NOT NULL, \
            status TEXT NOT NULL, \
            value_json TEXT NOT NULL, \
            rev INTEGER NOT NULL, \
            updated_at_ms INTEGER NOT NULL\
        );",
    )?;

    // Populate snapshot rows using parameterized bindings.
    {
        let insert_sql = c"INSERT INTO state (service, key, status, value_json, rev, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6);";
        let mut raw_stmt: *mut Sqlite3Stmt = ptr::null_mut();
        // SAFETY: `db.0` is open; `insert_sql` is a valid NUL-terminated static C string.
        let prep_rc = unsafe {
            sqlite3_prepare_v2(
                db.0,
                insert_sql.as_ptr(),
                -1,
                &mut raw_stmt,
                ptr::null_mut(),
            )
        };
        let stmt = SqliteStmtGuard(raw_stmt);
        if prep_rc != SQLITE_OK || stmt.0.is_null() {
            return Err(format!(
                "failed to prepare snapshot insert: {}",
                sqlite_last_error(db.0)
            ));
        }

        for (idx, entry) in entries.iter().enumerate() {
            let status = summary_state_label(entry.summary_state);
            let value_json =
                serde_json::to_string(&entry.payload).unwrap_or_else(|_| "{}".to_string());
            let rev = i64::try_from(idx.saturating_add(1)).unwrap_or(i64::MAX);
            let ts = i64::try_from(entry.updated_at_unix_ms).unwrap_or(i64::MAX);

            bind_str(stmt.0, 1, &entry.service_id)?;
            bind_str(stmt.0, 2, &entry.key)?;
            bind_str(stmt.0, 3, status)?;
            bind_str(stmt.0, 4, &value_json)?;
            // SAFETY: `stmt.0` is a valid prepared statement; indices 5 and 6 exist.
            unsafe {
                if sqlite3_bind_int64(stmt.0, 5, rev) != SQLITE_OK
                    || sqlite3_bind_int64(stmt.0, 6, ts) != SQLITE_OK
                {
                    return Err(format!("bind error: {}", sqlite_last_error(db.0)));
                }
                if sqlite3_step(stmt.0) != SQLITE_DONE {
                    return Err(format!("insert error: {}", sqlite_last_error(db.0)));
                }
                let _ = sqlite3_reset(stmt.0);
                let _ = sqlite3_clear_bindings(stmt.0);
            }
        }
    }

    // Lock connection strictly read-only before preparing any operator SQL.
    sqlite_exec_simple(db.0, "PRAGMA query_only = ON;")?;
    // SAFETY: `db.0` is valid; `readonly_authorizer` has static lifetime and no shared mutable state.
    let auth_rc =
        unsafe { sqlite3_set_authorizer(db.0, Some(readonly_authorizer), ptr::null_mut()) };
    if auth_rc != SQLITE_OK {
        return Err(format!(
            "failed to install read-only authorizer: {}",
            sqlite_last_error(db.0)
        ));
    }

    let c_query = CString::new(trimmed).map_err(|_| "SQL query contains NUL byte".to_string())?;
    let mut raw_stmt: *mut Sqlite3Stmt = ptr::null_mut();
    let mut tail: *const c_char = ptr::null();
    // SAFETY: `db.0` is valid; `c_query` is NUL-terminated; `tail` points into `c_query`.
    let prep_rc =
        unsafe { sqlite3_prepare_v2(db.0, c_query.as_ptr(), -1, &mut raw_stmt, &mut tail) };
    let stmt = SqliteStmtGuard(raw_stmt);
    if prep_rc != SQLITE_OK || stmt.0.is_null() {
        return Err(format!(
            "read-only SQL query rejected: {}",
            sqlite_last_error(db.0)
        ));
    }

    // Reject multi-statement SQL (allow only optional whitespace/trailing semicolon).
    if !tail.is_null() {
        // SAFETY: `tail` points into the NUL-terminated buffer `c_query`.
        let tail_str = unsafe { CStr::from_ptr(tail) }.to_string_lossy();
        if !tail_str.trim().is_empty() {
            return Err("multi-statement SQL is not permitted".to_string());
        }
    }

    // SAFETY: `stmt.0` is a valid prepared statement.
    let col_count = unsafe { sqlite3_column_count(stmt.0) };
    let mut columns = Vec::with_capacity(usize::try_from(col_count).unwrap_or(0));
    for col in 0..col_count {
        // SAFETY: `col` is in `0..col_count`.
        let name_ptr = unsafe { sqlite3_column_name(stmt.0, col) };
        let base_name = if name_ptr.is_null() {
            format!("col_{col}")
        } else {
            // SAFETY: `name_ptr` is non-null and NUL-terminated by SQLite.
            unsafe { CStr::from_ptr(name_ptr) }
                .to_string_lossy()
                .into_owned()
        };
        let mut unique_name = base_name.clone();
        let mut suffix = 2usize;
        while columns.contains(&unique_name) {
            unique_name = format!("{base_name}_{suffix}");
            suffix = suffix.saturating_add(1);
        }
        columns.push(unique_name);
    }

    let mut rows = Vec::new();
    loop {
        // SAFETY: `stmt.0` is a valid prepared statement.
        let rc = unsafe { sqlite3_step(stmt.0) };
        match rc {
            SQLITE_ROW => {
                if rows.len() >= MAX_QUERY_ROWS {
                    return Err(format!(
                        "query exceeded maximum row limit ({MAX_QUERY_ROWS})"
                    ));
                }
                let mut row = Map::with_capacity(columns.len());
                for (i, col_name) in columns.iter().enumerate() {
                    let col_idx = c_int::try_from(i).unwrap_or(0);
                    let val = read_column_value(stmt.0, col_idx);
                    row.insert(col_name.clone(), val);
                }
                rows.push(row);
            }
            SQLITE_DONE => break,
            _ => {
                return Err(format!("SQL execution failed: {}", sqlite_last_error(db.0)));
            }
        }
    }

    Ok(StateQueryResult { columns, rows })
}

fn bind_str(stmt: *mut Sqlite3Stmt, idx: c_int, val: &str) -> Result<(), String> {
    let n_bytes = c_int::try_from(val.len()).map_err(|_| "string too long to bind".to_string())?;
    // SAFETY: `stmt` is valid; `val.as_ptr()` is valid for `n_bytes` bytes; `SQLITE_TRANSIENT` copies immediately.
    let rc = unsafe {
        sqlite3_bind_text(
            stmt,
            idx,
            val.as_ptr().cast::<c_char>(),
            n_bytes,
            SQLITE_TRANSIENT,
        )
    };
    if rc != SQLITE_OK {
        return Err(format!("sqlite3_bind_text failed (rc={rc})"));
    }
    Ok(())
}

fn read_column_value(stmt: *mut Sqlite3Stmt, col: c_int) -> Value {
    // SAFETY: `stmt` is currently positioned on a `SQLITE_ROW` and `col` is in bounds.
    let col_type = unsafe { sqlite3_column_type(stmt, col) };
    match col_type {
        SQLITE_INTEGER => {
            // SAFETY: `stmt` is positioned on a row and `col` is in bounds.
            let v = unsafe { sqlite3_column_int64(stmt, col) };
            Value::from(v)
        }
        SQLITE_FLOAT => {
            // SAFETY: `stmt` is positioned on a row and `col` is in bounds.
            let v = unsafe { sqlite3_column_double(stmt, col) };
            serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number)
        }
        SQLITE_TEXT => {
            // SAFETY: `stmt` is positioned on a row and `col` is in bounds.
            let ptr = unsafe { sqlite3_column_text(stmt, col) };
            // SAFETY: `stmt` is positioned on a row and `col` is in bounds.
            let len = unsafe { sqlite3_column_bytes(stmt, col) };
            if ptr.is_null() || len <= 0 {
                Value::String(String::new())
            } else {
                let slice_len = usize::try_from(len).unwrap_or(0);
                // SAFETY: `ptr` is non-null and valid for `slice_len` bytes until the next `sqlite3_step`.
                let bytes = unsafe { std::slice::from_raw_parts(ptr, slice_len) };
                Value::String(String::from_utf8_lossy(bytes).into_owned())
            }
        }
        SQLITE_BLOB => {
            // SAFETY: `stmt` is positioned on a row and `col` is in bounds.
            let len = unsafe { sqlite3_column_bytes(stmt, col) };
            Value::String(format!("<blob:{len}B>"))
        }
        _ => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries() -> Vec<StateEntry> {
        let mut p1 = Map::new();
        p1.insert("tabs".into(), json!(4));
        let mut p2 = Map::new();
        p2.insert("recording".into(), json!(true));
        vec![
            StateEntry {
                service_id: "mux".into(),
                key: "session".into(),
                summary_state: Some(SummaryState::Working),
                payload: p1,
                updated_at_unix_ms: 1_700_000_001_000,
            },
            StateEntry {
                service_id: "speak".into(),
                key: "mic".into(),
                summary_state: Some(SummaryState::Alert),
                payload: p2,
                updated_at_unix_ms: 1_700_000_002_000,
            },
        ]
    }

    #[test]
    fn parse_service_and_key_splits_and_validates() {
        assert_eq!(
            parse_service_and_key("mux").ok(),
            Some(("mux".to_string(), None))
        );
        assert_eq!(
            parse_service_and_key("mux.session.active").ok(),
            Some(("mux".to_string(), Some("session.active".to_string())))
        );
        assert!(parse_service_and_key("").is_err());
        assert!(parse_service_and_key("../bad").is_err());
    }

    #[test]
    fn query_in_memory_select_works_and_rejects_writes_and_attach() {
        let entries = sample_entries();

        let res = query_state_entries_in_memory(
            &entries,
            "SELECT service, key, status, rev FROM state WHERE status = 'working' ORDER BY rev",
        );
        assert!(res.is_ok(), "SELECT failed: {:?}", res.err());
        if let Ok(res) = res {
            assert_eq!(res.columns, vec!["service", "key", "status", "rev"]);
            assert_eq!(res.rows.len(), 1);
            assert_eq!(res.rows[0].get("service"), Some(&json!("mux")));
            assert_eq!(res.rows[0].get("key"), Some(&json!("session")));
            assert_eq!(res.rows[0].get("status"), Some(&json!("working")));
            assert_eq!(res.rows[0].get("rev"), Some(&json!(1)));
        }

        // Fail-closed read-only authorizer rejects every mutation, ATTACH, PRAGMA, and multi-stmt.
        for forbidden in [
            "DELETE FROM state",
            "INSERT INTO state VALUES ('x','y','idle','{}',9,1)",
            "UPDATE state SET status = 'idle'",
            "DROP TABLE state",
            "ATTACH DATABASE '/tmp/should-never-exist.db' AS evil",
            "PRAGMA query_only = OFF",
            "SELECT * FROM state; DROP TABLE state",
        ] {
            let err = query_state_entries_in_memory(&entries, forbidden);
            assert!(
                err.is_err(),
                "forbidden SQL unexpectedly succeeded: {forbidden}"
            );
        }
    }
}
