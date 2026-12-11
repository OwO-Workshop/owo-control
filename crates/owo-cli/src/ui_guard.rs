//! Pure-function security guard for `owo ui` local WebViews.
//!
//! Zero I/O, zero clocks, zero logging: parses untrusted request metadata and returns
//! either a validated [`Route`] or a fail-closed [`Denial`].

use std::net::SocketAddr;

/// Maximum POST request body size (64 KiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Maximum HTTP header block size (16 KiB).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Maximum allowed JSON nesting depth before parsing.
pub const MAX_JSON_DEPTH: usize = 64;

/// Maximum length of a static asset path.
const MAX_STATIC_PATH_LENGTH: usize = 160;

/// Maximum byte length of a client-side UI deep-link subpath (`<surface>/<path>`).
pub const MAX_SUBPATH_BYTES: usize = 128;

/// Strict Content-Security-Policy emitted on every `owo ui` response (`.owo-spec/ui-kit/README.md`).
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'";

/// Route prefix forwarding one OwO Mux settings tool to Mux's `control.sock` as `ctl/call`.
pub const MUX_TOOL_PREFIX: &str = "/api/svc/mux/";

/// Route prefix forwarding a policy-checked product Service RPC v1 call (`POST /api/svc/<service>/<tool>`).
pub const SVC_TOOL_PREFIX: &str = "/api/svc/";

/// OwO Mux control tools the `mux` surface may call; Mux re-validates every argument.
pub const MUX_SETTINGS_TOOLS: [&str; 12] = [
    "get_settings",
    "get_state",
    "update_settings",
    "list_terminal_themes",
    "import_ghostty_config",
    "list_palettes",
    "list_ambients",
    "send_toast",
    "get_keep_alive_status",
    "add_remote_host",
    "remove_remote_host",
    "manage_addon",
];

/// Default landing surface for the Single Master UI Shell (`owo ui` with no args).
pub const DEFAULT_SURFACE: &str = "overview";

/// Core built-in views always available in the Single Master UI Shell.
pub const CORE_SURFACES: [&str; 6] = [
    "overview", "config", "approve", "install", "setup", "console",
];

/// Bundled product surfaces shipped in `owo-cli` (also extensible via drop-in manifests).
pub const BUNDLED_PRODUCT_SURFACES: [&str; 7] = [
    "mux", "speak", "hardware", "macros", "maker", "harness", "print",
];

/// Validates a strict lowercase surface identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`).
///
/// Rejects empty strings, names > 32 bytes, uppercase letters, path separators, dots, and traversal.
#[must_use]
pub fn is_valid_surface_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    first_ok && rest_ok
}

/// Returns `true` if `name` is a valid, registered surface (core view, bundled product, or
/// manifest-registered dynamic surface). Rejects unregistered and traversal names fail-closed.
#[must_use]
pub fn is_allowed_surface(name: &str, dynamic_surfaces: &[String]) -> bool {
    is_valid_surface_name(name)
        && (CORE_SURFACES.contains(&name)
            || BUNDLED_PRODUCT_SURFACES.contains(&name)
            || dynamic_surfaces.iter().any(|s| s == name))
}

/// Formats a consistent fail-closed error message for an unknown UI surface.
#[must_use]
pub fn unknown_surface_error(raw: &str, dynamic_surfaces: &[String]) -> String {
    let mut expected: Vec<&str> = CORE_SURFACES
        .iter()
        .chain(BUNDLED_PRODUCT_SURFACES.iter())
        .copied()
        .collect();
    for dyn_s in dynamic_surfaces {
        if !expected.contains(&dyn_s.as_str()) {
            expected.push(dyn_s.as_str());
        }
    }
    format!(
        "unknown ui surface '{raw}' (expected one of: {})",
        expected.join(", ")
    )
}

/// Returns a human-readable default title for a core or bundled surface, falling back to `surface`.
#[must_use]
pub fn surface_label(surface: &str) -> &str {
    match surface {
        "overview" => "Overview",
        "config" => "Config",
        "approve" => "Approvals",
        "install" => "Install & Updates",
        "setup" => "Setup Wizard",
        "console" => "Console",
        "mux" => "OwO Mux",
        "speak" => "OwO Speak",
        "hardware" => "OwO Hardware",
        "macros" => "OwO Macros",
        "maker" => "OwO Maker",
        "harness" => "OwO Harness",
        "print" => "OwO Print",
        other => other,
    }
}

/// Validates a client-side UI subpath: `/`-separated non-empty segments of `[A-Za-z0-9_-]`,
/// at most [`MAX_SUBPATH_BYTES`] bytes (no leading/trailing slash, no `.`/`..`/`%`/`:`).
pub fn validate_subpath(raw: &str) -> Result<&str, String> {
    if raw.is_empty() {
        return Err("ui subpath must not be empty".to_string());
    }
    if raw.len() > MAX_SUBPATH_BYTES {
        return Err(format!(
            "ui subpath exceeds maximum length of {MAX_SUBPATH_BYTES} bytes"
        ));
    }
    if raw.split('/').all(is_valid_subpath_segment) {
        Ok(raw)
    } else {
        Err(format!(
            "invalid ui subpath '{raw}' (expected '/'-separated segments of [A-Za-z0-9_-])"
        ))
    }
}

fn is_valid_subpath_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('-')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parsed `owo ui` launch target (`<surface>` or `<surface>/<path>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiTarget {
    pub surface: String,
    pub path: Option<String>,
}

impl UiTarget {
    /// Default target launching the Single Master UI Shell at `overview`.
    #[must_use]
    pub fn default_overview() -> Self {
        Self {
            surface: DEFAULT_SURFACE.to_string(),
            path: None,
        }
    }

    /// Parses `<surface>[/<path>]` against built-in core and bundled product surfaces.
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_with_surfaces(raw, &[])
    }

    /// Parses `<surface>[/<path>]` against core views, bundled products, and manifest-registered
    /// dynamic surfaces, rejecting unknown surfaces and invalid subpaths fail-closed.
    pub fn parse_with_surfaces(raw: &str, dynamic_surfaces: &[String]) -> Result<Self, String> {
        let (surface_raw, subpath_raw) = match raw.split_once('/') {
            Some((s, p)) => (s, Some(p)),
            None => (raw, None),
        };
        if !is_allowed_surface(surface_raw, dynamic_surfaces) {
            return Err(unknown_surface_error(surface_raw, dynamic_surfaces));
        }
        let path = match subpath_raw {
            Some(p) => Some(validate_subpath(p)?.to_string()),
            None => None,
        };
        Ok(Self {
            surface: surface_raw.to_string(),
            path,
        })
    }

    /// Formats the canonical `<surface>` or `<surface>/<path>` CLI argument.
    #[must_use]
    pub fn to_arg(&self) -> String {
        match &self.path {
            Some(p) => format!("{}/{p}", self.surface),
            None => self.surface.clone(),
        }
    }
}

/// Validates that a bind address is strictly loopback (`127.0.0.1` or `::1`).
pub fn validate_loopback_addr(addr: SocketAddr) -> Result<SocketAddr, String> {
    if addr.ip().is_loopback() {
        Ok(addr)
    } else {
        Err(format!(
            "refusing non-loopback bind address '{addr}' (Zone B1 allows loopback only)"
        ))
    }
}

/// Supported HTTP methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Other,
}

/// Active transport security context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode<'a> {
    /// Transport A: `0600` `AF_UNIX` socket verified by `getpeereid()` (`owo-ipc`).
    UnixSocket,
    /// Transport B: Ephemeral `127.0.0.1:<port>` loopback with 32-hex CSPRNG session token.
    Loopback { port: u16, token: &'a str },
}

/// Parsed HTTP request metadata inspected before reading body or dispatching.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: Method,
    pub target: &'a str,
    pub host_header: Option<&'a str>,
    pub origin_header: Option<&'a str>,
    pub token_header: Option<&'a str>,
    pub content_length_header: Option<&'a str>,
    pub has_transfer_encoding: bool,
}

/// Validated API endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiEndpoint {
    Status,
    ConfigGet,
    ConfigSet,
    MuxAppsList,
    MuxAppsSet,
    MuxAppsRemove,
    MuxWorkspacesList,
    MuxWorkspacesSave,
    MuxWorkspacesLaunch,
    MuxWorkspacesDelete,
    ThemeGet,
    ThemeSet,
    McpDoctor,
    SetupStatus,
    ApproveList,
    ApproveStage,
    ApproveConfirm,
    ShellNav,
    ConsoleStream,
    ConsoleInvoke,
    LogsQuery {
        query: Option<String>,
    },
    LogsIngest,
    ComponentStart,
    ComponentRestart,
    Bye,
    /// One allowlisted OwO Mux control tool from [`MUX_SETTINGS_TOOLS`].
    MuxTool(&'static str),
    /// Policy-checked product Service RPC proxy call (`POST /api/svc/<service>/<tool>`).
    ServiceCall {
        service: String,
        tool: String,
    },
}

/// Validated route returned by [`route`] / [`route_with_surfaces`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Index {
        surface: String,
    },
    Static(String),
    Api {
        endpoint: ApiEndpoint,
        body_length: usize,
    },
}

/// Fail-closed refusal mapped directly to an HTTP status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    BadRequest,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    LengthRequired,
    PayloadTooLarge,
}

impl Denial {
    /// HTTP numeric status code.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::LengthRequired => 411,
            Self::PayloadTooLarge => 413,
        }
    }

    /// HTTP reason phrase.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::BadRequest => "Bad Request",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not Found",
            Self::MethodNotAllowed => "Method Not Allowed",
            Self::LengthRequired => "Length Required",
            Self::PayloadTooLarge => "Payload Too Large",
        }
    }

    /// Machine-readable JSON error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::LengthRequired => "length_required",
            Self::PayloadTooLarge => "payload_too_large",
        }
    }
}

/// Validates RFC 9110 header field name (`1*tchar`, no whitespace or control bytes).
#[must_use]
pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Single entry point validating Host, Origin, Token, Content-Length, and route path
/// against built-in core and bundled product surfaces.
pub fn route(req: &Request<'_>, mode: TransportMode<'_>) -> Result<Route, Denial> {
    route_with_surfaces(req, mode, &[])
}

/// Validates Host, Origin, Token, Content-Length, and route path against core views,
/// bundled product surfaces, and manifest-registered `dynamic_surfaces`.
pub fn route_with_surfaces(
    req: &Request<'_>,
    mode: TransportMode<'_>,
    dynamic_surfaces: &[String],
) -> Result<Route, Denial> {
    check_host_and_origin(req.host_header, req.origin_header, mode)?;

    let (path, query) = split_target(req.target);

    if path.starts_with("/api/") {
        check_api_token(req.token_header, mode)?;
        let (endpoint, expects_body) = match (req.method, path) {
            (Method::Get, "/api/status") => (ApiEndpoint::Status, false),
            (Method::Get, "/api/config") => (ApiEndpoint::ConfigGet, false),
            (Method::Post, "/api/config/set") => (ApiEndpoint::ConfigSet, true),
            (Method::Get, "/api/mux/apps") => (ApiEndpoint::MuxAppsList, false),
            (Method::Post, "/api/mux/apps/set") => (ApiEndpoint::MuxAppsSet, true),
            (Method::Post, "/api/mux/apps/remove") => (ApiEndpoint::MuxAppsRemove, true),
            (Method::Get, "/api/mux/workspaces") => (ApiEndpoint::MuxWorkspacesList, false),
            (Method::Post, "/api/mux/workspaces/save") => (ApiEndpoint::MuxWorkspacesSave, true),
            (Method::Post, "/api/mux/workspaces/launch") => {
                (ApiEndpoint::MuxWorkspacesLaunch, true)
            }
            (Method::Post, "/api/mux/workspaces/delete") => {
                (ApiEndpoint::MuxWorkspacesDelete, true)
            }
            (Method::Get, "/api/theme") => (ApiEndpoint::ThemeGet, false),
            (Method::Post, "/api/theme") => (ApiEndpoint::ThemeSet, true),
            (Method::Get, "/api/mcp/doctor") => (ApiEndpoint::McpDoctor, false),
            (Method::Get, "/api/setup/status") => (ApiEndpoint::SetupStatus, false),
            (Method::Get, "/api/approve/list") => (ApiEndpoint::ApproveList, false),
            (Method::Post, "/api/approve/stage") => (ApiEndpoint::ApproveStage, true),
            (Method::Post, "/api/approve/confirm") => (ApiEndpoint::ApproveConfirm, true),
            (Method::Get, "/api/shell/nav") => (ApiEndpoint::ShellNav, false),
            (Method::Get, "/api/console/stream") => (ApiEndpoint::ConsoleStream, false),
            (Method::Post, "/api/console/invoke") => (ApiEndpoint::ConsoleInvoke, true),
            (Method::Get, "/api/logs") => (
                ApiEndpoint::LogsQuery {
                    query: (!query.is_empty()).then(|| query.to_owned()),
                },
                false,
            ),
            (Method::Post, "/api/logs/ingest") => (ApiEndpoint::LogsIngest, true),
            (Method::Post, "/api/component/start") => (ApiEndpoint::ComponentStart, true),
            (Method::Post, "/api/component/restart") => (ApiEndpoint::ComponentRestart, true),
            (Method::Post, "/api/bye") => (ApiEndpoint::Bye, true),
            (Method::Post, _) if path.starts_with(MUX_TOOL_PREFIX) => (mux_tool(path)?, true),
            (Method::Post, _) if path.starts_with(SVC_TOOL_PREFIX) => (svc_tool(path)?, true),
            (Method::Get | Method::Post, _) => return Err(Denial::NotFound),
            (Method::Other, _) => return Err(Denial::MethodNotAllowed),
        };
        let body_length = if expects_body {
            check_body_length(req)?
        } else {
            0
        };
        return Ok(Route::Api {
            endpoint,
            body_length,
        });
    }

    match req.method {
        Method::Get => {
            if path == "/" {
                return Ok(Route::Index {
                    surface: DEFAULT_SURFACE.to_string(),
                });
            }
            if let Some(rest) = path.strip_prefix('/') {
                match rest.split_once('/') {
                    None => {
                        if is_allowed_surface(rest, dynamic_surfaces) {
                            return Ok(Route::Index {
                                surface: rest.to_string(),
                            });
                        }
                    }
                    Some((surface, subpath)) => {
                        if is_allowed_surface(surface, dynamic_surfaces)
                            && validate_subpath(subpath).is_ok()
                        {
                            return Ok(Route::Index {
                                surface: surface.to_string(),
                            });
                        }
                    }
                }
            }
            static_path(path).map(Route::Static).ok_or(Denial::NotFound)
        }
        Method::Post => Err(Denial::NotFound),
        Method::Other => Err(Denial::MethodNotAllowed),
    }
}

fn mux_tool(path: &str) -> Result<ApiEndpoint, Denial> {
    let name = path.get(MUX_TOOL_PREFIX.len()..).unwrap_or_default();
    MUX_SETTINGS_TOOLS
        .iter()
        .find(|tool| **tool == name)
        .map(|tool| ApiEndpoint::MuxTool(tool))
        .ok_or(Denial::NotFound)
}

/// Validates a strict Service RPC tool identifier: underscore or dot-separated lowercase
/// segments (`^[a-z0-9_]+(\.[a-z0-9_]+)*$`, 1..=64 bytes).
#[must_use]
pub fn is_valid_tool_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    name.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
}

fn svc_tool(path: &str) -> Result<ApiEndpoint, Denial> {
    let rest = path.get(SVC_TOOL_PREFIX.len()..).unwrap_or_default();
    let Some((service, tool)) = rest.split_once('/') else {
        return Err(Denial::NotFound);
    };
    if tool.contains('/')
        || !crate::discovery::is_valid_service_name(service)
        || !is_valid_tool_name(tool)
    {
        return Err(Denial::NotFound);
    }
    let canonical_service = if service == "hw-broker" {
        "hardware"
    } else {
        service
    };
    let canonical_tool = if service == "hw-broker" {
        match tool {
            "terminal.status" => "get_terminal_status".to_string(),
            "terminal.set_avatar_state" => "set_avatar_state".to_string(),
            "terminal.set_ambient_rgb" => "set_ambient_rgb".to_string(),
            "terminal.play_foley" => "play_foley".to_string(),
            other => other.replace('.', "_"),
        }
    } else {
        tool.replace('.', "_")
    };
    Ok(ApiEndpoint::ServiceCall {
        service: canonical_service.to_string(),
        tool: canonical_tool,
    })
}

/// Validates Host (anti-DNS-rebinding) and Origin headers according to active transport.
fn check_host_and_origin(
    host: Option<&str>,
    origin: Option<&str>,
    mode: TransportMode<'_>,
) -> Result<(), Denial> {
    match mode {
        TransportMode::UnixSocket => {
            if let Some(orig) = origin {
                let allowed = orig.starts_with("owo-ui://") || orig == "null";
                if !allowed {
                    return Err(Denial::Forbidden);
                }
            }
            Ok(())
        }
        TransportMode::Loopback { port, .. } => {
            let expected_host = format!("127.0.0.1:{port}");
            let host_ok = host.is_some_and(|h| h == expected_host);
            let origin_ok = origin_allowed_loopback(origin, port);
            if host_ok && origin_ok {
                Ok(())
            } else {
                Err(Denial::Forbidden)
            }
        }
    }
}

fn check_api_token(token_header: Option<&str>, mode: TransportMode<'_>) -> Result<(), Denial> {
    match mode {
        TransportMode::UnixSocket => Ok(()),
        TransportMode::Loopback { token, .. } => {
            if token_header.is_some_and(|given| tokens_match(given, token)) {
                Ok(())
            } else {
                Err(Denial::Forbidden)
            }
        }
    }
}

/// Constant-time token comparison (fixed 32-hex session token length).
#[must_use]
pub fn tokens_match(given: &str, expected: &str) -> bool {
    if expected.is_empty() || given.len() != expected.len() {
        return false;
    }
    let diff = given
        .bytes()
        .zip(expected.bytes())
        .fold(0u8, |acc, (l, r)| acc | (l ^ r));
    diff == 0
}

/// Checks `Origin` header on loopback transport: absent is ok (same-origin GET / curl),
/// present must match `http://127.0.0.1:<port>` exactly.
#[must_use]
pub fn origin_allowed_loopback(origin: Option<&str>, port: u16) -> bool {
    match origin {
        None => true,
        Some(orig) => orig
            .strip_prefix("http://127.0.0.1:")
            .is_some_and(|rest| rest == port.to_string()),
    }
}

/// Validates a relative static asset path with strict segment rules (no `..`, no leading `.`, no `%`).
#[must_use]
pub fn static_path(path: &str) -> Option<String> {
    let relative = path.strip_prefix('/')?;
    let valid = !relative.is_empty()
        && relative.len() <= MAX_STATIC_PATH_LENGTH
        && relative.split('/').all(is_valid_segment);
    valid.then(|| relative.to_string())
}

fn is_valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn check_body_length(req: &Request<'_>) -> Result<usize, Denial> {
    if req.has_transfer_encoding {
        return Err(Denial::LengthRequired);
    }
    let text = req.content_length_header.ok_or(Denial::LengthRequired)?;
    let len = parse_decimal(text).ok_or(Denial::BadRequest)?;
    if len > MAX_BODY_BYTES {
        Err(Denial::PayloadTooLarge)
    } else {
        Ok(len)
    }
}

fn split_target(target: &str) -> (&str, &str) {
    target.split_once('?').unwrap_or((target, ""))
}

fn parse_decimal(text: &str) -> Option<usize> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Validates that `bytes` does not exceed `max_depth` nested JSON arrays/objects.
#[must_use]
pub fn check_json_depth(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return false;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unix_get(target: &str) -> Request<'_> {
        Request {
            method: Method::Get,
            target,
            host_header: None,
            origin_header: None,
            token_header: None,
            content_length_header: None,
            has_transfer_encoding: false,
        }
    }

    #[test]
    fn open_world_surface_routing_accepts_core_and_manifest_surfaces() {
        for core in CORE_SURFACES {
            assert!(is_allowed_surface(core, &[]));
            assert_eq!(
                route(&unix_get(&format!("/{core}")), TransportMode::UnixSocket),
                Ok(Route::Index {
                    surface: core.to_string(),
                })
            );
        }

        // Bare root defaults to the Master UI Shell overview home.
        assert_eq!(
            route(&unix_get("/"), TransportMode::UnixSocket),
            Ok(Route::Index {
                surface: "overview".to_string(),
            })
        );

        // Unregistered dynamic surface is rejected as Index (falls through to Static which 404s in HTTP).
        assert_eq!(
            route(&unix_get("/synthwave"), TransportMode::UnixSocket),
            Ok(Route::Static("synthwave".to_string()))
        );
        assert!(UiTarget::parse("synthwave").is_err());

        // Once registered via a validated drop-in manifest, both bare and deep-linked paths route to Index.
        let dyn_surfaces = vec!["synthwave".to_string()];
        assert_eq!(
            route_with_surfaces(
                &unix_get("/synthwave"),
                TransportMode::UnixSocket,
                &dyn_surfaces
            ),
            Ok(Route::Index {
                surface: "synthwave".to_string(),
            })
        );
        assert_eq!(
            route_with_surfaces(
                &unix_get("/synthwave/presets/lead"),
                TransportMode::UnixSocket,
                &dyn_surfaces
            ),
            Ok(Route::Index {
                surface: "synthwave".to_string(),
            })
        );
        assert_eq!(
            UiTarget::parse_with_surfaces("synthwave/presets", &dyn_surfaces),
            Ok(UiTarget {
                surface: "synthwave".to_string(),
                path: Some("presets".to_string()),
            })
        );
    }

    #[test]
    fn open_world_surface_routing_rejects_traversal_and_invalid_names_fail_closed() {
        let dyn_surfaces = vec!["../escape".to_string(), "BadCaps".to_string()];
        for bad in [
            "",
            "../etc/passwd",
            "..%2fconfig",
            "Config",
            "terminal",
            "pad",
            "unknown",
            "-leading-dash",
            "has.dot",
            "../escape",
            "BadCaps",
        ] {
            assert!(
                !is_allowed_surface(bad, &dyn_surfaces),
                "must reject invalid or unregistered surface '{bad}'"
            );
            assert!(UiTarget::parse_with_surfaces(bad, &dyn_surfaces).is_err());
        }

        assert_eq!(
            route_with_surfaces(
                &unix_get("/../etc/passwd"),
                TransportMode::UnixSocket,
                &dyn_surfaces
            ),
            Err(Denial::NotFound)
        );
        assert_eq!(
            route_with_surfaces(
                &unix_get("/config/../secret"),
                TransportMode::UnixSocket,
                &dyn_surfaces
            ),
            Err(Denial::NotFound)
        );
        // Hardware static bundle asset with `.` falls through to Route::Static, not Index.
        assert_eq!(
            route(&unix_get("/hardware/app.js"), TransportMode::UnixSocket),
            Ok(Route::Static("hardware/app.js".to_string()))
        );
        // Shell nav API route is recognized.
        assert_eq!(
            route(&unix_get("/api/shell/nav"), TransportMode::UnixSocket),
            Ok(Route::Api {
                endpoint: ApiEndpoint::ShellNav,
                body_length: 0,
            })
        );
    }
}
