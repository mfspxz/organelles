//! The call kit: the time, receipt-sink, and async-transport
//! machinery every HTTPS-calling reference organelle needs,
//! implemented exactly once here.
//!
//! Until 2026-11-27 this kit existed as two verbatim copies —
//! one in ref-mem0-client, one in ref-model-call-live — both
//! transcribed from org-035's original (the mem0 copy's header
//! said so).  Category Dominance consolidation N-12 extracted
//! the survivor into ref-common; the two crates now consume it
//! from here, and any future caller inherits it instead of
//! copying it a third time.
//!
//! The receipt structs themselves stay in the calling crates
//! (their fields are each caller's contract); the sink kit is
//! generic over the receipt type.  The async transport seam is
//! org-035's pattern over org-026's `HttpsTransport`.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ref_https_transport::{HttpsRequest, HttpsResponse, HttpsTransport, TransportError};

// ---------------------------------------------------------------------
// Time helpers.  Receipts carry the estate's ISO-8601 UTC shape
// ("2026-11-23T03:46:05Z"); the conversion is done by hand so no
// date dependency is needed, and it is exact (proleptic
// Gregorian, Howard Hinnant's civil-from-days algorithm),
// including org-035's wasm clock resolution.
// ---------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// wasm32-unknown-unknown has no std clock: `SystemTime::now()`
/// and `Instant::now()` trap with `unreachable` (proven
/// 2026-11-23 — in a Worker the trap is error 1101 on every
/// request).  The host's `Date` is the clock on that target.
#[cfg(target_arch = "wasm32")]
pub fn now_unix_ms() -> i64 {
    js_sys::Date::now() as i64
}

/// A latency mark.  Native: std `Instant`.  wasm32: the host
/// `Date` clock in milliseconds (wall clock — latency figures are
/// telemetry, and `Date` is the only clock the target has).
#[cfg(not(target_arch = "wasm32"))]
pub struct Mark(Instant);
#[cfg(target_arch = "wasm32")]
pub struct Mark(f64);

pub fn mark_now() -> Mark {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Mark(Instant::now())
    }
    #[cfg(target_arch = "wasm32")]
    {
        Mark(js_sys::Date::now())
    }
}

impl Mark {
    pub fn elapsed_ms(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.0.elapsed().as_millis() as u64
        }
        #[cfg(target_arch = "wasm32")]
        {
            (js_sys::Date::now() - self.0).max(0.0) as u64
        }
    }
}

/// (year, month, day, hour, minute, second) in UTC for a Unix
/// timestamp in seconds.
pub fn civil_from_unix(unix_s: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix_s.div_euclid(86_400);
    let secs = unix_s.rem_euclid(86_400);
    let (h, mi, s) = (
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    );
    // Civil from days (Hinnant): shift epoch to 0000-03-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, h, mi, s)
}

/// ISO-8601 UTC timestamp ("2026-11-23T03:46:05Z") for receipt `ts`.
pub fn iso_ts(unix_ms: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_from_unix(unix_ms.div_euclid(1000));
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Compact timestamp for call ids ("20261123T034605"), the estate
/// usage-log shape.
pub fn compact_ts(unix_ms: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_from_unix(unix_ms.div_euclid(1000));
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}")
}

// ---------------------------------------------------------------------
// Receipt sinks, generic over the caller's receipt type.
// Implementations are best-effort by design (the estate CLIs' log
// appends swallow I/O errors rather than failing the call they
// describe); a sink that needs durability should say so in its
// own docs.
// ---------------------------------------------------------------------

/// Where receipts go.
pub trait ReceiptSink<R>: Send + Sync {
    fn record(&self, receipt: &R);
}

/// Receipts go nowhere.
pub struct NoopSink;

impl<R> ReceiptSink<R> for NoopSink {
    fn record(&self, _receipt: &R) {}
}

/// Receipts accumulate in memory — tests, and hosts that batch
/// their own persistence.
pub struct MemorySink<R> {
    receipts: std::sync::Mutex<Vec<R>>,
}

impl<R> Default for MemorySink<R> {
    fn default() -> Self {
        MemorySink {
            receipts: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl<R: Clone> MemorySink<R> {
    pub fn new() -> Self {
        MemorySink::default()
    }

    pub fn receipts(&self) -> Vec<R> {
        self.receipts.lock().unwrap().clone()
    }
}

impl<R: Clone + Send> ReceiptSink<R> for MemorySink<R> {
    fn record(&self, receipt: &R) {
        self.receipts.lock().unwrap().push(receipt.clone());
    }
}

/// Receipts append as JSON lines to a file — the estate
/// usage-log sink.  Append failures are counted, not hidden and
/// not fatal: [`JsonlFileSink::dropped`] reports how many
/// receipts never landed.
#[cfg(not(target_arch = "wasm32"))]
pub struct JsonlFileSink {
    path: std::path::PathBuf,
    dropped: AtomicU64,
}

#[cfg(not(target_arch = "wasm32"))]
impl JsonlFileSink {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        JsonlFileSink {
            path: path.into(),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<R: serde::Serialize> ReceiptSink<R> for JsonlFileSink {
    fn record(&self, receipt: &R) {
        use std::io::Write as _;
        let line = match serde_json::to_string(receipt) {
            Ok(l) => l,
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                return;
            }
        };
        let appended = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut f| writeln!(f, "{line}"));
        if appended.is_err() {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
}

// ---------------------------------------------------------------------
// The async transport seam (org-035's pattern).  org-026's
// `HttpsTransport` is synchronous; on wasm32 a send is a host
// `fetch`, which is a promise — the blocking face of org-026
// reports itself `Unsupported` there.  This trait is the same
// request/response contract with the send as a future.  The
// caller's policy — request shapes, status mapping, receipts —
// is shared verbatim between the two drivers; only the send
// itself differs.
// ---------------------------------------------------------------------

/// The future an async send returns.  On native targets it is
/// `Send` (the ureq-backed future is).  On wasm32 it cannot be:
/// the host fetch future (`JsFuture`) is built on
/// `Rc<RefCell<..>>`, and the host itself is single-threaded —
/// so the bound is stated per-target rather than faked with an
/// unsafe assertion.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub type TransportFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub type TransportFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + 'a>>;

/// An HTTPS transport whose send is a future.  Implementations
/// must honour the org-026 contract exactly: any HTTP status is
/// an `Ok` response; `Err` means no response exists.
pub trait AsyncHttpsTransport: Send + Sync {
    fn send_async<'a>(
        &'a self,
        req: &'a HttpsRequest,
    ) -> TransportFuture<'a, Result<HttpsResponse, TransportError>>;
}

/// The bridge: org-026's `HostTransport` over its async host
/// send.  Natively this delegates to the same ureq client the
/// blocking send uses; on wasm32 it is the host `fetch` — the
/// only send a Worker can perform.
impl AsyncHttpsTransport for ref_https_transport::HostTransport {
    fn send_async<'a>(
        &'a self,
        req: &'a HttpsRequest,
    ) -> TransportFuture<'a, Result<HttpsResponse, TransportError>> {
        Box::pin(ref_https_transport::send_async(req))
    }
}

/// Adapter: a synchronous transport serving the async seam by
/// answering from its blocking send.  For native embedders and
/// test doubles whose send never actually waits; on wasm32 a
/// blocking send is `Unsupported`, so this adapter is honest
/// there too — it surfaces the same error the sync path would.
pub struct AsyncFromSync<T: HttpsTransport> {
    pub inner: T,
}

impl<T: HttpsTransport> AsyncFromSync<T> {
    pub fn new(inner: T) -> Self {
        AsyncFromSync { inner }
    }
}

impl<T: HttpsTransport + Send + Sync> AsyncHttpsTransport for AsyncFromSync<T> {
    fn send_async<'a>(
        &'a self,
        req: &'a HttpsRequest,
    ) -> TransportFuture<'a, Result<HttpsResponse, TransportError>> {
        Box::pin(async move { self.inner.send(req) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_epoch_and_known_instant() {
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0));
        // 2026-11-23T03:46:05Z — the estate usage-log example.
        assert_eq!(iso_ts(1_795_405_565_000), "2026-11-23T03:46:05Z");
        assert_eq!(compact_ts(1_795_405_565_000), "20261123T034605");
    }

    #[test]
    fn memory_sink_accumulates_and_noop_drops() {
        let sink = MemorySink::<String>::new();
        ReceiptSink::record(&sink, &"one".to_string());
        ReceiptSink::record(&sink, &"two".to_string());
        assert_eq!(sink.receipts(), vec!["one".to_string(), "two".to_string()]);
        ReceiptSink::record(&NoopSink, &"ignored".to_string());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn jsonl_sink_appends_serialized_lines() {
        let path = std::env::temp_dir().join(format!(
            "ref-common-callkit-test-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let sink = JsonlFileSink::new(&path);
        ReceiptSink::record(&sink, &serde_json::json!({"a": 1}));
        ReceiptSink::record(&sink, &serde_json::json!({"b": 2}));
        let body = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "{\"a\":1}");
        assert_eq!(sink.dropped(), 0);
        let _ = std::fs::remove_file(&path);
    }
}
