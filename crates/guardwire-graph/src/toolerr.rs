//! toolerr — the composed organism's tool-error contract.
//!
//! Sun Eater Arcade harvest C1 (ADOPT, contract design) + C2 (ADAPT,
//! provider adapter tables). The design is adopted from Arcade's
//! `ErrorKind` contract (arcade-mcp, MIT — see
//! `sun-eater/HARVEST-ARCADE.md` §4/§6): a 3-axis error kind —
//! **who** (toolkit / tool / upstream / network) × **when** (load /
//! definition / runtime) × **what** — plus typed error fields
//! (`can_retry`, `retry_after_ms`, `additional_prompt_content`) and a
//! strict split between the agent-facing `message` and the
//! developer-only `developer_message`.
//!
//! This is a clean-room Rust re-implementation of the contract shape;
//! no Python code was transliterated. The acquired upstream source at
//! current `main` carries **21** `ErrorKind` values (the harvest memo
//! said 24 incl. — the enum in `arcade_core/errors.py` has 21 members;
//! this module implements the 21 source-proven values).
//!
//! Data-leak policy (imported doctrine, enforced by construction):
//! the agent-facing projection never contains `developer_message`,
//! a status code, or raw exception text. The unmapped fallback puts
//! only the error's *type name* in the agent-facing message — tool
//! authors embed user input and secrets in exception messages, so
//! exception text is developer-side data, full stop.
//!
//! C2's adapter shape is also Arcade's: provider adapters normalize
//! a provider failure to an HTTP status (real or synthetic), then one
//! shared status table derives the kind and retryability. The mapping
//! tables below are data; the derivation is a pure function of them.

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// C1 — the 3-axis ErrorKind contract
// ---------------------------------------------------------------------------

/// Axis 1 — who raised the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorWho {
    Toolkit,
    Tool,
    Upstream,
    Network,
    Unknown,
}

/// Axis 2 — when in the tool lifecycle the error occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorWhen {
    Load,
    Definition,
    Runtime,
}

/// The tool-error kind: who × when × what, as one closed enum whose
/// wire names are the contract's SCREAMING_SNAKE names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    ToolkitLoadFailed,
    ToolDefinitionBadDefinition,
    ToolDefinitionBadInputSchema,
    ToolDefinitionBadOutputSchema,
    ToolRuntimeBadInputValue,
    ToolRuntimeBadOutputValue,
    ToolRuntimeRetry,
    ToolRuntimeContextRequired,
    ToolRuntimeError,
    ToolRuntimeFatal,
    UpstreamRuntimeBadRequest,
    UpstreamRuntimeAuthError,
    UpstreamRuntimeNotFound,
    UpstreamRuntimeValidationError,
    UpstreamRuntimeRateLimit,
    UpstreamRuntimeServerError,
    UpstreamRuntimeUnmapped,
    NetworkTransportRuntimeTimeout,
    NetworkTransportRuntimeUnreachable,
    NetworkTransportRuntimeUnmapped,
    Unknown,
}

impl ErrorKind {
    /// Every kind, in contract order.
    pub const ALL: &[ErrorKind] = &[
        ErrorKind::ToolkitLoadFailed,
        ErrorKind::ToolDefinitionBadDefinition,
        ErrorKind::ToolDefinitionBadInputSchema,
        ErrorKind::ToolDefinitionBadOutputSchema,
        ErrorKind::ToolRuntimeBadInputValue,
        ErrorKind::ToolRuntimeBadOutputValue,
        ErrorKind::ToolRuntimeRetry,
        ErrorKind::ToolRuntimeContextRequired,
        ErrorKind::ToolRuntimeError,
        ErrorKind::ToolRuntimeFatal,
        ErrorKind::UpstreamRuntimeBadRequest,
        ErrorKind::UpstreamRuntimeAuthError,
        ErrorKind::UpstreamRuntimeNotFound,
        ErrorKind::UpstreamRuntimeValidationError,
        ErrorKind::UpstreamRuntimeRateLimit,
        ErrorKind::UpstreamRuntimeServerError,
        ErrorKind::UpstreamRuntimeUnmapped,
        ErrorKind::NetworkTransportRuntimeTimeout,
        ErrorKind::NetworkTransportRuntimeUnreachable,
        ErrorKind::NetworkTransportRuntimeUnmapped,
        ErrorKind::Unknown,
    ];

    /// The contract wire name (SCREAMING_SNAKE, as in the source contract).
    pub fn name(self) -> &'static str {
        match self {
            ErrorKind::ToolkitLoadFailed => "TOOLKIT_LOAD_FAILED",
            ErrorKind::ToolDefinitionBadDefinition => "TOOL_DEFINITION_BAD_DEFINITION",
            ErrorKind::ToolDefinitionBadInputSchema => "TOOL_DEFINITION_BAD_INPUT_SCHEMA",
            ErrorKind::ToolDefinitionBadOutputSchema => "TOOL_DEFINITION_BAD_OUTPUT_SCHEMA",
            ErrorKind::ToolRuntimeBadInputValue => "TOOL_RUNTIME_BAD_INPUT_VALUE",
            ErrorKind::ToolRuntimeBadOutputValue => "TOOL_RUNTIME_BAD_OUTPUT_VALUE",
            ErrorKind::ToolRuntimeRetry => "TOOL_RUNTIME_RETRY",
            ErrorKind::ToolRuntimeContextRequired => "TOOL_RUNTIME_CONTEXT_REQUIRED",
            ErrorKind::ToolRuntimeError => "TOOL_RUNTIME_ERROR",
            ErrorKind::ToolRuntimeFatal => "TOOL_RUNTIME_FATAL",
            ErrorKind::UpstreamRuntimeBadRequest => "UPSTREAM_RUNTIME_BAD_REQUEST",
            ErrorKind::UpstreamRuntimeAuthError => "UPSTREAM_RUNTIME_AUTH_ERROR",
            ErrorKind::UpstreamRuntimeNotFound => "UPSTREAM_RUNTIME_NOT_FOUND",
            ErrorKind::UpstreamRuntimeValidationError => "UPSTREAM_RUNTIME_VALIDATION_ERROR",
            ErrorKind::UpstreamRuntimeRateLimit => "UPSTREAM_RUNTIME_RATE_LIMIT",
            ErrorKind::UpstreamRuntimeServerError => "UPSTREAM_RUNTIME_SERVER_ERROR",
            ErrorKind::UpstreamRuntimeUnmapped => "UPSTREAM_RUNTIME_UNMAPPED",
            ErrorKind::NetworkTransportRuntimeTimeout => "NETWORK_TRANSPORT_RUNTIME_TIMEOUT",
            ErrorKind::NetworkTransportRuntimeUnreachable => {
                "NETWORK_TRANSPORT_RUNTIME_UNREACHABLE"
            }
            ErrorKind::NetworkTransportRuntimeUnmapped => "NETWORK_TRANSPORT_RUNTIME_UNMAPPED",
            ErrorKind::Unknown => "UNKNOWN",
        }
    }

    /// Parse a contract wire name. Unknown names map to `None` — a
    /// caller that must not fail closed on an unrecognized kind uses
    /// `ErrorKind::Unknown` explicitly.
    pub fn from_name(name: &str) -> Option<ErrorKind> {
        ErrorKind::ALL.iter().copied().find(|k| k.name() == name)
    }

    pub fn who(self) -> ErrorWho {
        match self {
            ErrorKind::ToolkitLoadFailed => ErrorWho::Toolkit,
            ErrorKind::ToolDefinitionBadDefinition
            | ErrorKind::ToolDefinitionBadInputSchema
            | ErrorKind::ToolDefinitionBadOutputSchema
            | ErrorKind::ToolRuntimeBadInputValue
            | ErrorKind::ToolRuntimeBadOutputValue
            | ErrorKind::ToolRuntimeRetry
            | ErrorKind::ToolRuntimeContextRequired
            | ErrorKind::ToolRuntimeError
            | ErrorKind::ToolRuntimeFatal => ErrorWho::Tool,
            ErrorKind::UpstreamRuntimeBadRequest
            | ErrorKind::UpstreamRuntimeAuthError
            | ErrorKind::UpstreamRuntimeNotFound
            | ErrorKind::UpstreamRuntimeValidationError
            | ErrorKind::UpstreamRuntimeRateLimit
            | ErrorKind::UpstreamRuntimeServerError
            | ErrorKind::UpstreamRuntimeUnmapped => ErrorWho::Upstream,
            ErrorKind::NetworkTransportRuntimeTimeout
            | ErrorKind::NetworkTransportRuntimeUnreachable
            | ErrorKind::NetworkTransportRuntimeUnmapped => ErrorWho::Network,
            ErrorKind::Unknown => ErrorWho::Unknown,
        }
    }

    pub fn when(self) -> ErrorWhen {
        match self {
            ErrorKind::ToolkitLoadFailed => ErrorWhen::Load,
            ErrorKind::ToolDefinitionBadDefinition
            | ErrorKind::ToolDefinitionBadInputSchema
            | ErrorKind::ToolDefinitionBadOutputSchema => ErrorWhen::Definition,
            _ => ErrorWhen::Runtime,
        }
    }

    /// Retryability derived from the kind alone, before any
    /// status-specific derivation (C2 refines this for upstream
    /// errors: `can_retry = status >= 500 || status == 429`).
    pub fn default_can_retry(self) -> bool {
        matches!(
            self,
            ErrorKind::ToolRuntimeRetry
                | ErrorKind::UpstreamRuntimeRateLimit
                | ErrorKind::UpstreamRuntimeServerError
                | ErrorKind::NetworkTransportRuntimeTimeout
                | ErrorKind::NetworkTransportRuntimeUnreachable
        )
    }
}

// ---------------------------------------------------------------------------
// C1 — the typed error
// ---------------------------------------------------------------------------

/// A tool error under the contract. `message` is the only free text
/// an agent (or any caller outside the host) may ever see;
/// `developer_message` and `status_code` are host-side data and are
/// excluded from [`ToolError::agent_projection`] by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    pub kind: ErrorKind,
    pub message: String,
    pub developer_message: Option<String>,
    pub can_retry: bool,
    pub retry_after_ms: Option<u64>,
    pub additional_prompt_content: Option<String>,
    pub status_code: Option<u16>,
}

impl ToolError {
    /// A typed error whose retryability is derived from the kind.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> ToolError {
        ToolError {
            kind,
            message: message.into(),
            developer_message: None,
            can_retry: kind.default_can_retry(),
            retry_after_ms: None,
            additional_prompt_content: None,
            status_code: None,
        }
    }

    pub fn with_developer_message(mut self, developer_message: impl Into<String>) -> ToolError {
        self.developer_message = Some(developer_message.into());
        self
    }

    pub fn with_retry_after_ms(mut self, retry_after_ms: u64) -> ToolError {
        self.retry_after_ms = Some(retry_after_ms);
        self
    }

    pub fn with_additional_prompt_content(mut self, content: impl Into<String>) -> ToolError {
        self.additional_prompt_content = Some(content.into());
        self
    }

    pub fn with_status_code(mut self, status_code: u16) -> ToolError {
        self.status_code = Some(status_code);
        self
    }

    /// The unmapped fallback (data-leak policy): the agent-facing
    /// message names only the error's *type*; the full detail is
    /// developer-side data. `who` selects the unmapped kind.
    pub fn unmapped(
        who: ErrorWho,
        type_name: &str,
        developer_detail: impl Into<String>,
    ) -> ToolError {
        let kind = match who {
            ErrorWho::Upstream => ErrorKind::UpstreamRuntimeUnmapped,
            ErrorWho::Network => ErrorKind::NetworkTransportRuntimeUnmapped,
            _ => ErrorKind::Unknown,
        };
        ToolError::new(kind, format!("unmapped error ({type_name})"))
            .with_developer_message(developer_detail)
    }

    /// A governed denial on the composed path (compiled-policy,
    /// assembly, provenance refusals): terminal and non-retryable —
    /// re-presenting the identical call cannot succeed. The detail is
    /// host-generated text (never tool/exception output), so it is
    /// safe as the agent-facing message.
    pub fn governed_denial(detail: impl Into<String>) -> ToolError {
        let mut e = ToolError::new(ErrorKind::ToolRuntimeFatal, detail);
        e.can_retry = false;
        e
    }

    /// The agent-facing projection: kind, message, retry guidance.
    /// `developer_message` and `status_code` are absent — not nulled,
    /// absent — so no consumer of this projection can leak them.
    pub fn agent_projection(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("kind".to_string(), json!(self.kind.name()));
        m.insert("message".to_string(), json!(self.message));
        m.insert("can_retry".to_string(), json!(self.can_retry));
        if let Some(ms) = self.retry_after_ms {
            m.insert("retry_after_ms".to_string(), json!(ms));
        }
        if let Some(c) = &self.additional_prompt_content {
            m.insert("additional_prompt_content".to_string(), json!(c));
        }
        Value::Object(m)
    }

    /// The host-side projection: everything, developer fields included.
    pub fn developer_projection(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("kind".to_string(), json!(self.kind.name()));
        m.insert("message".to_string(), json!(self.message));
        m.insert("can_retry".to_string(), json!(self.can_retry));
        if let Some(d) = &self.developer_message {
            m.insert("developer_message".to_string(), json!(d));
        }
        if let Some(ms) = self.retry_after_ms {
            m.insert("retry_after_ms".to_string(), json!(ms));
        }
        if let Some(c) = &self.additional_prompt_content {
            m.insert("additional_prompt_content".to_string(), json!(c));
        }
        if let Some(s) = self.status_code {
            m.insert("status_code".to_string(), json!(s));
        }
        Value::Object(m)
    }
}

// ---------------------------------------------------------------------------
// C2 — provider adapter tables + the shared status derivation
// ---------------------------------------------------------------------------

/// The outcome of adapting one provider failure: the derived kind,
/// whether the call may be retried, and the provider-stated wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterOutcome {
    pub kind: ErrorKind,
    pub can_retry: bool,
    pub retry_after_ms: Option<u64>,
}

/// The shared status → kind table (the derivation every provider
/// adapter funnels into): 401/403 → auth, 404 → not found,
/// 429 → rate limit, ≥500 → server error, other 4xx → bad request,
/// anything else → unmapped. Retryability is derived, never guessed:
/// `status >= 500 || status == 429`.
pub fn kind_for_status(status: u16) -> (ErrorKind, bool) {
    let can_retry = status >= 500 || status == 429;
    let kind = if status == 401 || status == 403 {
        ErrorKind::UpstreamRuntimeAuthError
    } else if status == 404 {
        ErrorKind::UpstreamRuntimeNotFound
    } else if status == 429 {
        ErrorKind::UpstreamRuntimeRateLimit
    } else if status >= 500 {
        ErrorKind::UpstreamRuntimeServerError
    } else if (400..500).contains(&status) {
        ErrorKind::UpstreamRuntimeBadRequest
    } else {
        ErrorKind::UpstreamRuntimeUnmapped
    };
    (kind, can_retry)
}

/// Case-insensitive header lookup over `(name, value)` pairs.
fn header<'a>(headers: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

fn parse_numeric_header(value: &str) -> Option<f64> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    v.parse::<f64>().ok()
}

/// Is this 403 actually a rate limit? (Adapter rule: quota-exhausted
/// headers — a `*-ratelimit-remaining` of 0 — or a meaningful
/// `retry-after` alongside a `*-ratelimit-limit` header. Merely
/// *having* rate-limit headers is not sufficient.)
pub fn is_rate_limit_403(headers: &[(&str, &str)]) -> bool {
    const REMAINING: &[&str] = &[
        "x-ratelimit-remaining",
        "x-rate-limit-remaining",
        "ratelimit-remaining",
        "x-app-rate-limit-remaining",
    ];
    for name in REMAINING {
        if let Some(v) = header(headers, name) {
            if parse_numeric_header(v) == Some(0.0) {
                return true;
            }
        }
    }
    let meaningful_retry_after = match header(headers, "retry-after") {
        Some(v) => match parse_numeric_header(v) {
            Some(n) => n > 0.0,
            None => true, // an HTTP-date retry-after names a window
        },
        None => false,
    };
    let has_limit = ["x-ratelimit-limit", "x-rate-limit-limit", "ratelimit-limit"]
        .iter()
        .any(|n| header(headers, n).is_some());
    meaningful_retry_after && has_limit
}

/// Days from civil (Howard Hinnant's algorithm) — the date arithmetic
/// an IMF-fixdate `Retry-After` needs, without a date crate.
fn days_from_civil(y: i64, m: u64, d: u64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse an IMF-fixdate (`Mon, 01 Dec 2026 00:00:00 GMT`) to unix seconds.
fn parse_http_date(value: &str) -> Option<i64> {
    let v = value.trim();
    let (_, rest) = v.split_once(", ")?;
    let mut parts = rest.split(' ');
    let day: u64 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let mut hms = parts.next()?.split(':');
    let hh: i64 = hms.next()?.parse().ok()?;
    let mm: i64 = hms.next()?.parse().ok()?;
    let ss: i64 = hms.next()?.parse().ok()?;
    if parts.next()? != "GMT" || hms.next().is_some() {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + hh * 3600 + mm * 60 + ss)
}

/// Parse the rate-limit wait from response headers, in the adapter's
/// header order (`retry-after`, `x-ratelimit-reset`,
/// `x-ratelimit-reset-ms`). Numeric values are seconds (milliseconds
/// for the `-ms` header); an HTTP-date is differenced against
/// `now_unix`. Absent or unparseable → the adapter default, 1000 ms.
pub fn parse_retry_after_ms(headers: &[(&str, &str)], now_unix: u64) -> u64 {
    const RATE_HEADERS: &[&str] = &["retry-after", "x-ratelimit-reset", "x-ratelimit-reset-ms"];
    let found = RATE_HEADERS
        .iter()
        .find_map(|name| header(headers, name).map(|v| (*name, v)));
    let (name, val) = match found {
        Some(pair) => pair,
        None => return 1000,
    };
    let val = val.trim();
    if !val.is_empty() && val.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = val.parse::<u64>() {
            return if name.ends_with("-ms") { n } else { n * 1000 };
        }
        return 1000;
    }
    if let Some(t) = parse_http_date(val) {
        let delta = t - now_unix as i64;
        return if delta > 0 { (delta * 1000) as u64 } else { 0 };
    }
    1000
}

/// Adapt one HTTP response failure: status + headers → outcome.
/// 429 is always a rate limit; a 403 is one only when
/// [`is_rate_limit_403`] proves quota exhaustion.
pub fn map_http_status(status: u16, headers: &[(&str, &str)], now_unix: u64) -> AdapterOutcome {
    if status == 429 || (status == 403 && is_rate_limit_403(headers)) {
        return AdapterOutcome {
            kind: ErrorKind::UpstreamRuntimeRateLimit,
            can_retry: true,
            retry_after_ms: Some(parse_retry_after_ms(headers, now_unix)),
        };
    }
    let (kind, can_retry) = kind_for_status(status);
    AdapterOutcome {
        kind,
        can_retry,
        retry_after_ms: None,
    }
}

/// One provider's adapter table, as data: provider error identifiers
/// (exception type names, API error codes) normalize to a synthetic
/// HTTP status, which then funnels through [`kind_for_status`].
pub struct ProviderAdapter {
    pub provider: &'static str,
    /// identifier → synthetic status
    pub code_to_status: &'static [(&'static str, u16)],
    /// Status assumed when the provider failure carries none.
    pub default_status: Option<u16>,
    /// Codes that mean rate-limit when seen at `rate_limit_status`.
    pub rate_limit_codes: &'static [&'static str],
    /// The status at which `rate_limit_codes` apply (Microsoft: 503).
    pub rate_limit_status: Option<u16>,
}

/// The provider tables (ADAPT: the mapping data is the harvest; the
/// provider SDK exception handling is not portable and is not ported).
pub const PROVIDER_ADAPTERS: &[ProviderAdapter] = &[
    ProviderAdapter {
        provider: "google",
        // googleapiclient exception type → synthetic status.
        code_to_status: &[
            ("InvalidJsonError", 502),
            ("UnknownApiNameOrVersion", 404),
            ("UnacceptableMimeTypeError", 400),
            ("MediaUploadSizeError", 400),
            ("InvalidChunkSizeError", 400),
            ("InvalidNotificationError", 400),
            ("BatchError", 500),
        ],
        default_status: None, // HttpError carries a real status
        rate_limit_codes: &[],
        rate_limit_status: None,
    },
    ProviderAdapter {
        provider: "microsoft",
        code_to_status: &[],
        default_status: Some(500),
        // Graph quota exhaustion: 503 + one of these codes is a
        // rate limit, not a server error.
        rate_limit_codes: &["TooManyRequests", "ServiceUnavailable"],
        rate_limit_status: Some(503),
    },
    ProviderAdapter {
        provider: "slack",
        // Slack's adapter is status-driven; the API error code is
        // carried as developer metadata, not mapped.
        code_to_status: &[],
        default_status: Some(500),
        rate_limit_codes: &[],
        rate_limit_status: None,
    },
    ProviderAdapter {
        provider: "graphql",
        // Apollo/GraphQL `extensions.code` → synthetic status.
        code_to_status: &[
            ("UNAUTHENTICATED", 401),
            ("NOT_AUTHENTICATED", 401),
            ("FORBIDDEN", 403),
            ("ACCESS_DENIED", 403),
            ("NOT_FOUND", 404),
            ("BAD_USER_INPUT", 400),
            ("GRAPHQL_VALIDATION_FAILED", 400),
            ("GRAPHQL_PARSE_FAILED", 400),
            ("RATELIMITED", 429),
            ("INTERNAL_SERVER_ERROR", 500),
        ],
        default_status: None,
        rate_limit_codes: &[],
        rate_limit_status: None,
    },
];

/// Look up a provider's adapter table by name.
pub fn provider_adapter(provider: &str) -> Option<&'static ProviderAdapter> {
    PROVIDER_ADAPTERS.iter().find(|a| a.provider == provider)
}

/// Adapt a provider failure identified by `(provider, code)` with an
/// optional real status: the provider table normalizes to a status,
/// the shared table derives the outcome. `None` when neither the
/// table nor a real status can place the failure.
pub fn map_provider_error(
    provider: &str,
    code: Option<&str>,
    status: Option<u16>,
    headers: &[(&str, &str)],
    now_unix: u64,
) -> Option<AdapterOutcome> {
    let adapter = provider_adapter(provider)?;
    if let (Some(limit_status), Some(c)) = (adapter.rate_limit_status, code) {
        if status == Some(limit_status) && adapter.rate_limit_codes.contains(&c) {
            return Some(AdapterOutcome {
                kind: ErrorKind::UpstreamRuntimeRateLimit,
                can_retry: true,
                retry_after_ms: Some(parse_retry_after_ms(headers, now_unix)),
            });
        }
    }
    let status = status
        .or_else(|| {
            code.and_then(|c| {
                adapter
                    .code_to_status
                    .iter()
                    .find(|(k, _)| *k == c)
                    .map(|(_, s)| *s)
            })
        })
        .or(adapter.default_status)?;
    Some(map_http_status(status, headers, now_unix))
}

/// A status phrase for the agent-facing message (the message is built
/// from the status alone — never from an upstream response body).
fn status_phrase(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown Status",
    }
}

fn status_class_label(status: u16) -> &'static str {
    match status {
        100..=199 => "informational",
        300..=399 => "redirection",
        400..=499 => "client error",
        500..=599 => "server error",
        _ => "response",
    }
}

impl ToolError {
    /// Build a `ToolError` from an HTTP response failure through the
    /// C2 adapter. The agent-facing message is synthesized from the
    /// status alone; the upstream body, when supplied, is stored as
    /// developer-side data and never enters the message.
    pub fn from_http_response(
        status: u16,
        headers: &[(&str, &str)],
        now_unix: u64,
        upstream_body: Option<String>,
    ) -> ToolError {
        let outcome = map_http_status(status, headers, now_unix);
        let base = format!(
            "Upstream HTTP request failed ({}, {}).",
            status_phrase(status),
            status_class_label(status)
        );
        let message = if outcome.kind == ErrorKind::UpstreamRuntimeRateLimit {
            match outcome.retry_after_ms {
                Some(ms) if ms >= 1000 => {
                    format!("{base} Retry after {} second(s).", ms / 1000)
                }
                _ => format!("{base} Rate limit encountered."),
            }
        } else {
            base
        };
        let mut e = ToolError::new(outcome.kind, message).with_status_code(status);
        e.can_retry = outcome.can_retry;
        e.retry_after_ms = outcome.retry_after_ms;
        if let Some(body) = upstream_body {
            e = e.with_developer_message(body);
        }
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_names_roundtrip_and_count() {
        // The acquired upstream contract carries 21 ErrorKind values.
        assert_eq!(ErrorKind::ALL.len(), 21);
        for k in ErrorKind::ALL {
            assert_eq!(ErrorKind::from_name(k.name()), Some(*k), "{}", k.name());
        }
        assert_eq!(ErrorKind::from_name("NOT_A_KIND"), None);
    }

    #[test]
    fn kind_axes_match_wire_name_structure() {
        for k in ErrorKind::ALL {
            let n = k.name();
            match k.who() {
                ErrorWho::Toolkit => assert!(n.starts_with("TOOLKIT_"), "{n}"),
                ErrorWho::Tool => {
                    assert!(n.starts_with("TOOL_"), "{n}");
                    match k.when() {
                        ErrorWhen::Definition => assert!(n.starts_with("TOOL_DEFINITION_"), "{n}"),
                        ErrorWhen::Runtime => assert!(n.starts_with("TOOL_RUNTIME_"), "{n}"),
                        _ => panic!("tool kind with non-definition/runtime when: {n}"),
                    }
                }
                ErrorWho::Upstream => assert!(n.starts_with("UPSTREAM_RUNTIME_"), "{n}"),
                ErrorWho::Network => assert!(n.starts_with("NETWORK_TRANSPORT_RUNTIME_"), "{n}"),
                ErrorWho::Unknown => assert_eq!(n, "UNKNOWN"),
            }
        }
        assert_eq!(ErrorKind::ToolkitLoadFailed.when(), ErrorWhen::Load);
    }

    #[test]
    fn status_table_derives_kind_and_retry() {
        assert_eq!(
            kind_for_status(401),
            (ErrorKind::UpstreamRuntimeAuthError, false)
        );
        assert_eq!(
            kind_for_status(403),
            (ErrorKind::UpstreamRuntimeAuthError, false)
        );
        assert_eq!(
            kind_for_status(404),
            (ErrorKind::UpstreamRuntimeNotFound, false)
        );
        assert_eq!(
            kind_for_status(429),
            (ErrorKind::UpstreamRuntimeRateLimit, true)
        );
        assert_eq!(
            kind_for_status(500),
            (ErrorKind::UpstreamRuntimeServerError, true)
        );
        assert_eq!(
            kind_for_status(503),
            (ErrorKind::UpstreamRuntimeServerError, true)
        );
        assert_eq!(
            kind_for_status(400),
            (ErrorKind::UpstreamRuntimeBadRequest, false)
        );
        assert_eq!(
            kind_for_status(422),
            (ErrorKind::UpstreamRuntimeBadRequest, false)
        );
        assert_eq!(
            kind_for_status(302),
            (ErrorKind::UpstreamRuntimeUnmapped, false)
        );
    }

    #[test]
    fn rate_limit_403_detection() {
        // Quota exhausted: remaining == 0.
        assert!(is_rate_limit_403(&[("x-ratelimit-remaining", "0")]));
        assert!(is_rate_limit_403(&[("RateLimit-Remaining", "0")]));
        // Meaningful retry-after + a limit header.
        assert!(is_rate_limit_403(&[
            ("retry-after", "30"),
            ("x-ratelimit-limit", "100"),
        ]));
        // A plain 403 with unrelated headers is an auth error.
        assert!(!is_rate_limit_403(&[("content-type", "application/json")]));
        assert!(!is_rate_limit_403(&[("x-ratelimit-remaining", "12")]));
        // retry-after alone (no limit header) is not sufficient.
        assert!(!is_rate_limit_403(&[("retry-after", "30")]));
    }

    #[test]
    fn http_mapping_rate_limit_paths() {
        let now = 1_800_000_000;
        let o = map_http_status(429, &[("retry-after", "7")], now);
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeRateLimit);
        assert!(o.can_retry);
        assert_eq!(o.retry_after_ms, Some(7000));
        let o = map_http_status(403, &[("x-ratelimit-remaining", "0")], now);
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeRateLimit);
        assert_eq!(o.retry_after_ms, Some(1000)); // adapter default
        let o = map_http_status(403, &[], now);
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeAuthError);
        assert!(!o.can_retry);
    }

    /// Sun Eater §7 AM-08 acceptance test, as designed in the
    /// taxonomy: a stub upstream returning 401, a 403 carrying
    /// Retry-After, and a 403 rate-limit body, in sequence. 401 maps
    /// to AUTH_ERROR with can_retry=false; the rate-limit 403 maps
    /// to RATE_LIMIT with can_retry=true and the parsed retry_after;
    /// no credential material appears in any agent-facing message.
    #[test]
    fn am08_acceptance_stub_sequence() {
        let now = 1_800_000_000;
        // (1) 401 with a credential-bearing body.
        let body = r#"{"error":"invalid api key sk-live-999"}"#;
        let e = ToolError::from_http_response(401, &[], now, Some(body.to_string()));
        assert_eq!(e.kind, ErrorKind::UpstreamRuntimeAuthError);
        assert!(!e.can_retry);
        let proj = e.agent_projection().to_string();
        assert!(!proj.contains("sk-live-999"), "credential leaked: {proj}");
        // (2) 403 with Retry-After + rate-limit headers: rate limit,
        // retryable, retry_after parsed from the header.
        let o = map_http_status(
            403,
            &[("retry-after", "30"), ("x-ratelimit-limit", "100")],
            now,
        );
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeRateLimit);
        assert!(o.can_retry);
        assert_eq!(o.retry_after_ms, Some(30_000));
        // (3) 403 rate-limit body (quota exhausted, no headers).
        let o = map_http_status(403, &[("x-ratelimit-remaining", "0")], now);
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeRateLimit);
        assert!(o.can_retry);
        assert!(o.retry_after_ms.is_some());
    }

    #[test]
    fn retry_after_parsing_forms() {
        let now = 1_800_000_000; // 2027-01-15T08:00:00Z
        assert_eq!(parse_retry_after_ms(&[("retry-after", "5")], now), 5000);
        assert_eq!(
            parse_retry_after_ms(&[("x-ratelimit-reset-ms", "250")], now),
            250
        );
        assert_eq!(
            parse_retry_after_ms(&[("x-ratelimit-reset", "3")], now),
            3000
        );
        // HTTP-date 90 seconds after `now` (2027-01-15 is a Friday).
        assert_eq!(
            parse_retry_after_ms(&[("retry-after", "Fri, 15 Jan 2027 08:01:30 GMT")], now),
            90_000
        );
        // Garbage and absence fall back to the 1000 ms adapter default.
        assert_eq!(parse_retry_after_ms(&[("retry-after", "soon")], now), 1000);
        assert_eq!(parse_retry_after_ms(&[], now), 1000);
    }

    #[test]
    fn provider_tables_normalize_to_status() {
        let now = 1_800_000_000;
        // GraphQL code → 401 → auth.
        let o = map_provider_error("graphql", Some("UNAUTHENTICATED"), None, &[], now).unwrap();
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeAuthError);
        // GraphQL rate-limit code → 429 → rate limit + default wait.
        let o = map_provider_error("graphql", Some("RATELIMITED"), None, &[], now).unwrap();
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeRateLimit);
        assert_eq!(o.retry_after_ms, Some(1000));
        // Google exception type → 502 → server error, retryable.
        let o = map_provider_error("google", Some("InvalidJsonError"), None, &[], now).unwrap();
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeServerError);
        assert!(o.can_retry);
        // Google unknown type with no real status cannot be placed.
        assert!(map_provider_error("google", Some("SomethingElse"), None, &[], now).is_none());
        // Slack carries no status → default 500 → server error.
        let o = map_provider_error("slack", Some("channel_not_found"), None, &[], now).unwrap();
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeServerError);
        // Unknown provider is not adapted.
        assert!(map_provider_error("myspace", Some("x"), Some(500), &[], now).is_none());
    }

    #[test]
    fn microsoft_quota_special_case() {
        let now = 1_800_000_000;
        // 503 + TooManyRequests is a rate limit, not a server error.
        let o =
            map_provider_error("microsoft", Some("TooManyRequests"), Some(503), &[], now).unwrap();
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeRateLimit);
        assert!(o.can_retry);
        // 503 + any other code stays a server error.
        let o = map_provider_error(
            "microsoft",
            Some("InternalServerError"),
            Some(503),
            &[],
            now,
        )
        .unwrap();
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeServerError);
        // The special case applies only at 503.
        let o =
            map_provider_error("microsoft", Some("TooManyRequests"), Some(500), &[], now).unwrap();
        assert_eq!(o.kind, ErrorKind::UpstreamRuntimeServerError);
    }

    #[test]
    fn agent_projection_never_carries_developer_fields() {
        let e = ToolError::new(ErrorKind::UpstreamRuntimeServerError, "upstream failed")
            .with_developer_message("secret token abc123 in exception")
            .with_status_code(500);
        let p = e.agent_projection();
        assert_eq!(p["kind"], json!("UPSTREAM_RUNTIME_SERVER_ERROR"));
        assert_eq!(p["can_retry"], json!(true));
        assert!(p.get("developer_message").is_none());
        assert!(p.get("status_code").is_none());
        assert!(!p.to_string().contains("abc123"));
        // The developer projection is the only place those fields live.
        let d = e.developer_projection();
        assert_eq!(d["status_code"], json!(500));
        assert!(d["developer_message"].as_str().unwrap().contains("abc123"));
    }

    #[test]
    fn unmapped_fallback_leaks_only_the_type_name() {
        let detail = "ValueError: user pasted api_key=hunter2 into the field";
        let e = ToolError::unmapped(ErrorWho::Upstream, "ValueError", detail);
        assert_eq!(e.kind, ErrorKind::UpstreamRuntimeUnmapped);
        assert!(e.message.contains("ValueError"));
        assert!(!e.message.contains("hunter2"));
        assert!(!e.agent_projection().to_string().contains("hunter2"));
        assert_eq!(e.developer_message.as_deref(), Some(detail));
    }

    #[test]
    fn from_http_response_message_is_body_free() {
        let body = "{\"error\": \"invalid key sk-live-999\"}".to_string();
        let e = ToolError::from_http_response(401, &[], 1_800_000_000, Some(body));
        assert_eq!(e.kind, ErrorKind::UpstreamRuntimeAuthError);
        assert!(!e.can_retry);
        assert!(e.message.contains("Unauthorized"));
        assert!(!e.message.contains("sk-live-999"));
        assert!(!e.agent_projection().to_string().contains("sk-live-999"));
        // Rate-limit response: retry guidance reaches the agent, body doesn't.
        let e = ToolError::from_http_response(
            429,
            &[("retry-after", "12")],
            1_800_000_000,
            Some("slow down, key sk-live-999".to_string()),
        );
        assert_eq!(e.kind, ErrorKind::UpstreamRuntimeRateLimit);
        assert_eq!(e.retry_after_ms, Some(12000));
        assert!(e.message.contains("Retry after 12 second(s)."));
        assert!(!e.agent_projection().to_string().contains("sk-live-999"));
    }

    #[test]
    fn governed_denial_is_terminal() {
        let e = ToolError::governed_denial("compiled policy violation: constraint K009");
        assert_eq!(e.kind, ErrorKind::ToolRuntimeFatal);
        assert!(!e.can_retry);
        assert_eq!(e.retry_after_ms, None);
    }

    #[test]
    fn kind_default_retryability() {
        assert!(ErrorKind::UpstreamRuntimeRateLimit.default_can_retry());
        assert!(ErrorKind::NetworkTransportRuntimeTimeout.default_can_retry());
        assert!(!ErrorKind::ToolRuntimeFatal.default_can_retry());
        assert!(!ErrorKind::ToolDefinitionBadInputSchema.default_can_retry());
        assert!(!ErrorKind::Unknown.default_can_retry());
    }
}
