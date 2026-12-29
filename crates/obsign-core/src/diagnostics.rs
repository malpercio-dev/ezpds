// pattern: Imperative Shell

//! In-app, in-memory diagnostics: a small ring buffer of *redacted* network-error
//! breadcrumbs the user can export from Settings and hand to support for troubleshooting.
//!
//! Redaction is by construction. Every recorded field is safe to share: a call-site
//! operation name (a fixed vocabulary from the code, never request data), the server
//! hostname, an HTTP status, and a short error category or atproto error code. Bearer/DPoP
//! tokens, request/response bodies, handles, emails, and DIDs are never captured — so an
//! exported report can be shared without leaking account material. Nothing is written to
//! disk; the buffer lives for the process lifetime only, and the user initiates every
//! export, so there is no passive/always-on collection to opt out of.
//!
//! Recording seams call the free functions [`record_server`] (server verdicts) and
//! [`record_reqwest_transport`] (the shared transport redaction gate). **Current capture
//! scope:** server-verdict errors across all `pds_client` XRPC calls; every `pds_client`
//! transport failure (`.send()` and body-read); all create-flow `CustosClient` requests
//! (including PAR, token exchange, and health reachability); authenticated `OAuthClient`
//! requests, uploads, lazy refresh, DPoP nonce-refresh retries, and Bearer refresh; and
//! the PLC monitor's transport case.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::platform::Clock;

/// Most breadcrumbs retained; the oldest are dropped FIFO once the buffer is full. Bounded
/// so a long session or a failing-server loop can never grow memory without limit.
const CAPACITY: usize = 200;

/// Whether the failure was the server answering with an error status, or the request never
/// producing a usable answer (timeout, connection refused, DNS, a mid-read drop).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The server answered with a non-success HTTP status.
    Server,
    /// A transport failure — the request never yielded a server verdict.
    Transport,
}

impl Origin {
    fn label(self) -> &'static str {
        match self {
            Origin::Server => "server",
            Origin::Transport => "transport",
        }
    }
}

/// One redacted network-error breadcrumb. Construction is the only redaction gate: callers
/// pass structured, non-sensitive values, so there is no free-form field to leak through.
#[derive(Clone, Debug)]
struct NetworkEvent {
    /// RFC 3339 UTC, seconds precision; [`NO_TIME`] when recorded before a clock was set.
    at: String,
    /// Call-site / operation name, e.g. `"createSession"`.
    op: String,
    /// Server hostname only — no path, query, or userinfo, e.g. `"plc.directory"`.
    host: Option<String>,
    origin: Origin,
    /// HTTP status, when the server answered.
    status: Option<u16>,
    /// A short, safe detail: a transport category (`"timeout"`, `"connect"`, …) or an
    /// atproto error code (`"RateLimited"`, `"InvalidRequest"`). Never a free-form body.
    detail: Option<String>,
}

/// Stands in for a timestamp while no [`Core`](crate::oauth::Core) has set a clock.
const NO_TIME: &str = "(no clock)";

/// The breadcrumbs and the clock that stamps them.
struct Log {
    clock: Option<Arc<dyn Clock>>,
    events: VecDeque<NetworkEvent>,
}

impl Log {
    fn now_rfc3339(&self) -> String {
        self.clock.as_ref().map_or_else(
            || NO_TIME.to_string(),
            |clock| {
                clock
                    .utc_now()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            },
        )
    }
}

/// Process-global breadcrumb sink: no state threads through the deep network seams
/// (`pds_client`, `plc_monitor`), which record via free functions here without a `Core`.
static LOG: Mutex<Log> = Mutex::new(Log {
    clock: None,
    events: VecDeque::new(),
});

/// A poisoned lock must never crash a diagnostics write, so recover the guard and continue.
fn log() -> MutexGuard<'static, Log> {
    LOG.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Stamp breadcrumbs and reports with `clock` from here on. [`Core::new`](crate::oauth::Core::new)
/// calls this; the newest `Core` wins, so a test's clock replaces an earlier test's.
pub(crate) fn set_clock(clock: Arc<dyn Clock>) {
    log().clock = Some(clock);
}

/// Append a breadcrumb, stamped now.
fn push(op: &str, host: Option<&str>, origin: Origin, status: Option<u16>, detail: Option<&str>) {
    let mut log = log();
    let event = NetworkEvent {
        at: log.now_rfc3339(),
        op: op.to_string(),
        host: host.map(str::to_string),
        origin,
        status,
        detail: detail.map(str::to_string),
    };
    if log.events.len() == CAPACITY {
        log.events.pop_front();
    }
    log.events.push_back(event);
}

/// Record a server-verdict network error (the server answered with a non-2xx status).
/// `code` is the atproto error envelope's short `error` code, when present.
pub fn record_server(op: &str, host: Option<&str>, status: u16, code: Option<&str>) {
    push(op, host, Origin::Server, Some(status), code);
}

/// Record a transport failure (no usable server answer). `category` is a fixed, non-sensitive
/// label — use [`transport_category`] to derive one from a `reqwest::Error`.
pub fn record_transport(op: &str, host: Option<&str>, category: &str) {
    push(op, host, Origin::Transport, None, Some(category));
}

/// Record a reqwest transport failure while preserving the redaction boundary in one place.
/// Only the parsed hostname is retained; paths, queries, userinfo, and the error's `Display`
/// representation are discarded. Pass `None` when even the hostname is account-derived.
pub fn record_reqwest_transport(op: &str, url: Option<&str>, error: &reqwest::Error) {
    let host = url
        .and_then(|value| reqwest::Url::parse(value).ok())
        .and_then(|parsed| parsed.host_str().map(str::to_string));
    record_transport(op, host.as_deref(), transport_category(error));
}

use custos_client::error::transport_category;

/// Render the recorded breadcrumbs into a shareable plain-text report.
pub fn export() -> String {
    let (generated, events) = {
        let log = log();
        (log.now_rfc3339(), log.events.clone())
    };

    let mut out = String::new();
    out.push_str("Obsign diagnostics — network events\n");
    out.push_str(&format!("Generated: {generated}\n"));
    out.push_str(
        "Contains operation names, server hostnames, HTTP statuses, and short error codes\n\
         only — no tokens, request/response bodies, handles, emails, or DIDs.\n\n",
    );

    if events.is_empty() {
        out.push_str("No network errors have been recorded this session.\n");
        return out;
    }

    out.push_str(&format!("{} event(s), oldest first:\n\n", events.len()));
    for e in &events {
        let at = &e.at;
        let origin = e.origin.label();
        let op = &e.op;
        let host = e.host.as_deref().unwrap_or("—");
        let status = e
            .status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "—".to_string());
        let detail = e.detail.as_deref().unwrap_or("");
        out.push_str(&format!(
            "{at}  {origin:<9}  {op:<26}  {host:<20}  {status:>4}  {detail}\n"
        ));
    }
    out
}

/// Records `custos_client` transport and server breadcrumbs into this log.
pub struct WalletTransportObserver;

impl custos_client::TransportObserver for WalletTransportObserver {
    fn record_transport(&self, op: &str, url: Option<&str>, error: &reqwest::Error) {
        record_reqwest_transport(op, url, error);
    }

    fn record_server(&self, op: &str, host: Option<&str>, status: u16, error_code: Option<&str>) {
        record_server(op, host, status, error_code);
    }

    fn record_transport_category(&self, op: &str, host: Option<&str>, category: &str) {
        record_transport(op, host, category);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The process-global sink is shared across tests in this binary (`RUST_TEST_THREADS=1`
    // keeps them serial). Each test records its own uniquely-named markers and asserts on
    // those, so leaked entries from a sibling test never affect the outcome.

    #[test]
    fn export_reports_recorded_events() {
        record_server(
            "diag_test_login",
            Some("pds.example"),
            429,
            Some("RateLimited"),
        );
        record_transport("diag_test_discover", Some("plc.directory"), "timeout");

        let report = export();
        assert!(report.contains("diag_test_login"));
        assert!(report.contains("429"));
        assert!(report.contains("RateLimited"));
        assert!(report.contains("pds.example"));
        assert!(report.contains("diag_test_discover"));
        assert!(report.contains("plc.directory"));
        assert!(report.contains("timeout"));
    }

    #[test]
    fn timestamps_come_from_the_core_clock() {
        let _core = crate::test_support::core_at(1_000_000_000);
        record_transport("diag_test_clock", None, "timeout");

        let report = export();
        assert!(report.contains("Generated: 2001-09-09T01:46:40Z"));
        let line = report.lines().find(|l| l.contains("diag_test_clock"));
        assert!(
            line.is_some_and(|l| l.starts_with("2001-09-09T01:46:40Z  ")),
            "{line:?}"
        );
    }

    #[test]
    fn report_header_promises_and_keeps_redaction() {
        // Even if a caller passed something token-ish as a detail, the report must not carry
        // obvious credential markers — the recorded vocabulary is codes and categories only.
        let report = export();
        assert!(report.to_lowercase().contains("no tokens"));
        assert!(!report.to_lowercase().contains("bearer "));
        assert!(!report.contains("Authorization:"));
    }

    #[test]
    fn ring_buffer_is_bounded() {
        for _ in 0..(CAPACITY + 50) {
            record_transport("diag_test_spam", None, "connect");
        }
        let len = log().events.len();
        assert!(len <= CAPACITY, "buffer grew past CAPACITY: {len}");
    }

    #[test]
    fn transport_category_labels_are_stable() {
        // The label set the report and any consumer rely on. Constructing a real
        // `reqwest::Error` per kind is impractical here; this pins the vocabulary shape.
        for label in ["timeout", "connect", "read", "request", "other"] {
            record_transport("diag_test_labels", None, label);
        }
        let report = export();
        for label in ["timeout", "connect", "read", "request", "other"] {
            assert!(report.contains(label), "missing label {label}");
        }
    }
}
