// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OpenTelemetry distributed tracing integration
//!
//! Provides end-to-end trace propagation across all HTTP transports:
//! - HTTP/1.1 and HTTP/2 (axum middleware in http_listener.rs)
//! - HTTP/3 / QUIC (quic_listener.rs)
//! - WebTransport (webtransport_server.rs)
//!
//! Propagation formats supported:
//! - **W3C Trace Context** (`traceparent` / `tracestate`, a W3C Recommendation)
//! - **B3 multi-header** (`x-b3-traceid`, `x-b3-spanid`, `x-b3-sampled`)
//! - **B3 single-header** (`b3`)
//!
//! The composite propagator extracts from whichever format is present in the
//! incoming request (W3C takes priority) and injects both formats into every
//! upstream/backend request so downstream services can correlate traces.
//!
//! A request continues the trace it names only from `otel.trusted_parents`.
//! From anywhere else the context is a client's claim: its trace ID is
//! chosen by the client and its sampled flag, under the parent-based
//! sampler, would make the proxy trace and export every request the client
//! marks. Such a request begins a trace of the proxy's own, sampled by the
//! proxy's ratio, and carries the context it named as a span link, so the
//! two can still be found together.
//!
//! OTLP export uses HTTP/JSON transport via the existing `reqwest` client.
//! The global tracer provider is a NOOP until `init_otel()` is called, so
//! spans created during startup are silently dropped — request-handling spans
//! created after startup are fully exported.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, OnceLock};

use http::{HeaderMap, HeaderName, HeaderValue};
use opentelemetry::propagation::text_map_propagator::FieldIter;
use opentelemetry::{
    global,
    propagation::{Extractor, Injector, TextMapCompositePropagator, TextMapPropagator},
    trace::{SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState},
    Context, KeyValue,
};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::{
    propagation::TraceContextPropagator,
    trace::{Sampler, SdkTracerProvider},
    Resource,
};
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::config::OtelConfig;

// ── Internal carrier implementations ─────────────────────────────────────────

/// Extractor over an HTTP `HeaderMap` (immutable).
struct HeaderMapCarrier<'a>(&'a HeaderMap);

impl Extractor for HeaderMapCarrier<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(http::HeaderName::as_str).collect()
    }
}

/// Injector over a mutable HTTP `HeaderMap`.
struct HeaderMapInjector<'a>(&'a mut HeaderMap);

impl Injector for HeaderMapInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(key.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            self.0.insert(name, val);
        }
    }
}

/// Injector into a mutable `HashMap<String, String>` (lower-cased keys).
/// Used by the QUIC/HTTP3 and backend proxy paths.
struct HashMapInjector<'a>(&'a mut HashMap<String, String>);

impl Injector for HashMapInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        self.0.insert(key.to_lowercase(), value);
    }
}

/// Extractor over a `HashMap<String, String>` with case-insensitive key lookup.
struct HashMapCarrier<'a>(&'a HashMap<String, String>);

impl Extractor for HashMapCarrier<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(&key.to_lowercase()).map(String::as_str)
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }
}

// ── B3 propagator ─────────────────────────────────────────────────────────────

/// B3 propagator implementing both multi-header and single-header formats.
///
/// **Extraction priority**: single-header `b3` → multi-header `x-b3-*`.
/// **Injection**: always writes both forms for maximum downstream compatibility.
#[derive(Debug, Default)]
pub struct B3Propagator;

/// Header name constants (str slices — converted to Strings on demand)
const B3_SINGLE: &str = "b3";
const B3_TRACE_ID: &str = "x-b3-traceid";
const B3_SPAN_ID: &str = "x-b3-spanid";
const B3_SAMPLED: &str = "x-b3-sampled";

/// Static field list as `Vec<String>` — required by `FieldIter::new(&[String])`.
static B3_FIELD_NAMES: OnceLock<Vec<String>> = OnceLock::new();

fn b3_field_names() -> &'static Vec<String> {
    B3_FIELD_NAMES.get_or_init(|| {
        vec![
            B3_SINGLE.to_string(),
            B3_TRACE_ID.to_string(),
            B3_SPAN_ID.to_string(),
            B3_SAMPLED.to_string(),
        ]
    })
}

impl TextMapPropagator for B3Propagator {
    fn inject_context(&self, cx: &Context, carrier: &mut dyn Injector) {
        let span_ref = cx.span();
        let span_ctx = span_ref.span_context();
        if !span_ctx.is_valid() {
            return;
        }

        let trace_id = format!("{}", span_ctx.trace_id());
        let span_id = format!("{}", span_ctx.span_id());
        let sampled = if span_ctx.is_sampled() { "1" } else { "0" };

        // Multi-header B3
        carrier.set(B3_TRACE_ID, trace_id.clone());
        carrier.set(B3_SPAN_ID, span_id.clone());
        carrier.set(B3_SAMPLED, sampled.to_string());
        // Single-header b3: {traceId}-{spanId}-{flag}
        carrier.set(B3_SINGLE, format!("{}-{}-{}", trace_id, span_id, sampled));
    }

    fn extract_with_context(&self, cx: &Context, carrier: &dyn Extractor) -> Context {
        // A context the W3C headers already named takes priority.
        let named = cx.span().span_context().clone();
        if named.is_valid() && named.is_remote() {
            return cx.clone();
        }
        // Try single-header first: {traceId}-{spanId}[-{flag}[-{parentSpanId}]]
        let (trace_str, span_str, sampled) = if let Some(b3) = carrier.get(B3_SINGLE) {
            let parts: Vec<&str> = b3.splitn(4, '-').collect();
            if parts.len() < 2 {
                return cx.clone();
            }
            let s = parts.get(2).is_none_or(|&f| f != "0");
            (parts[0].to_owned(), parts[1].to_owned(), s)
        } else {
            let tid = carrier.get(B3_TRACE_ID).unwrap_or("").to_owned();
            let sid = carrier.get(B3_SPAN_ID).unwrap_or("").to_owned();
            if tid.is_empty() || sid.is_empty() {
                return cx.clone();
            }
            let s = carrier.get(B3_SAMPLED) != Some("0");
            (tid, sid, s)
        };

        let trace_id = match TraceId::from_hex(&trace_str) {
            Ok(id) if id != TraceId::INVALID => id,
            _ => return cx.clone(),
        };
        let span_id = match SpanId::from_hex(&span_str) {
            Ok(id) if id != SpanId::INVALID => id,
            _ => return cx.clone(),
        };

        let flags = if sampled {
            TraceFlags::SAMPLED
        } else {
            TraceFlags::default()
        };

        let span_ctx = SpanContext::new(trace_id, span_id, flags, true, TraceState::NONE);
        cx.with_remote_span_context(span_ctx)
    }

    fn fields(&self) -> FieldIter<'_> {
        FieldIter::new(b3_field_names().as_slice())
    }
}

// ── Initialisation ────────────────────────────────────────────────────────────

/// Initialise OpenTelemetry with OTLP HTTP/JSON export and a composite
/// W3C TraceContext + B3 propagator.
///
/// This function is synchronous — it only builds the OTLP HTTP client and
/// registers the global provider/propagator.  Actual span export happens in
/// the batch processor's own thread, off the tokio runtime.
///
/// # Errors
/// Returns an error if the OTLP exporter cannot be constructed (e.g. invalid endpoint).
pub fn init_otel(config: &OtelConfig) -> anyhow::Result<SdkTracerProvider> {
    // 1. Install composite propagator: W3C TraceContext first, then B3
    install_propagators();

    // 2. Build OTLP span exporter (HTTP/JSON, no protobuf required)
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(&config.otlp_endpoint)
        .build()
        .map_err(|e| anyhow::anyhow!("OTLP exporter init failed: {}", e))?;

    // 3. Build service resource with user-supplied attributes. `builder()`
    //    also runs the SDK's standard detectors: telemetry.sdk.* and anything
    //    in OTEL_RESOURCE_ATTRIBUTES / OTEL_SERVICE_NAME, with the configured
    //    service name taking precedence.
    let resource = Resource::builder()
        .with_service_name(config.service_name.clone())
        .with_attributes(
            config
                .resource_attributes
                .iter()
                .map(|(k, v)| KeyValue::new(k.clone(), v.clone())),
        )
        .build();

    // 4. Sampler — parentBased wraps the configured root sampler
    let root_sampler = if config.sample_ratio >= 1.0 {
        Sampler::AlwaysOn
    } else if config.sample_ratio <= 0.0 {
        Sampler::AlwaysOff
    } else {
        Sampler::TraceIdRatioBased(config.sample_ratio)
    };

    // 5. Build tracer provider with the batch exporter. The batch processor
    //    runs on a thread of its own and exports with a blocking client, so a
    //    slow or unreachable collector can never occupy a runtime worker.
    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(resource)
        .with_sampler(Sampler::ParentBased(Box::new(root_sampler)))
        .build();

    // 6. Register as global provider — the tracing_opentelemetry layer picks this up
    global::set_tracer_provider(provider.clone());

    tracing::info!(
        endpoint = %config.otlp_endpoint,
        service = %config.service_name,
        sample_ratio = config.sample_ratio,
        "OpenTelemetry tracing initialised (OTLP HTTP/JSON)"
    );

    Ok(provider)
}

/// The composite propagator: W3C TraceContext first, then B3.
fn composite_propagator() -> TextMapCompositePropagator {
    let propagators: Vec<Box<dyn TextMapPropagator + Send + Sync>> = vec![
        Box::new(TraceContextPropagator::new()),
        Box::new(B3Propagator),
    ];
    TextMapCompositePropagator::new(propagators)
}

/// Install the composite propagator.
fn install_propagators() {
    global::set_text_map_propagator(composite_propagator());
}

/// Flush and shut down the OTLP exporter, blocking until the queue is drained.
pub fn shutdown_otel(provider: &SdkTracerProvider) {
    if let Err(e) = provider.shutdown() {
        tracing::warn!("OpenTelemetry shutdown error: {}", e);
    }
}

// ── Propagation helpers ───────────────────────────────────────────────────────

/// Extract the remote parent context from an HTTP `HeaderMap` using the
/// globally configured propagator (W3C TraceContext + B3).
pub fn extract_context_from_headers(headers: &HeaderMap) -> Context {
    global::get_text_map_propagator(|p| p.extract(&HeaderMapCarrier(headers)))
}

/// Extract the remote parent context from a `HashMap<String, String>`.
/// Used by the QUIC/HTTP3 and WebTransport paths.
#[expect(clippy::implicit_hasher)]
pub fn extract_context_from_map(map: &HashMap<String, String>) -> Context {
    global::get_text_map_propagator(|p| p.extract(&HashMapCarrier(map)))
}

/// Inject the given context into an HTTP `HeaderMap` (writes both W3C and B3).
pub fn inject_context_into_headers(ctx: &Context, headers: &mut HeaderMap) {
    global::get_text_map_propagator(|p| p.inject_context(ctx, &mut HeaderMapInjector(headers)));
}

/// Inject the given context into a `HashMap<String, String>`.
#[expect(clippy::implicit_hasher)]
pub fn inject_context_into_map(ctx: &Context, map: &mut HashMap<String, String>) {
    global::get_text_map_propagator(|p| p.inject_context(ctx, &mut HashMapInjector(map)));
}

/// Attach the remote context in a request's headers to `span`: as its
/// parent when `peer` is in `otel.trusted_parents`, as a link otherwise.
///
/// Call this at the top of every server-side request handler, before the
/// span is entered.
pub fn set_parent_from_headers(span: &Span, headers: &HeaderMap, peer: IpAddr) {
    attach(span, extract_context_from_headers(headers), peer);
}

/// Set the parent from a `HashMap<String, String>` (QUIC / WebTransport path).
#[expect(clippy::implicit_hasher)]
pub fn set_parent_from_map(span: &Span, map: &HashMap<String, String>, peer: IpAddr) {
    attach(span, extract_context_from_map(map), peer);
}

/// `otel.trusted_parents`, as last configured.
static TRUSTED_PARENTS: LazyLock<arc_swap::ArcSwap<Vec<ipnet::IpNet>>> =
    LazyLock::new(|| arc_swap::ArcSwap::from_pointee(Vec::new()));

/// `otel.trusted_parents` read: addresses (one host each) or CIDR ranges.
pub fn parse_trusted_parents(entries: &[String]) -> Result<Vec<ipnet::IpNet>, String> {
    entries
        .iter()
        .map(|entry| {
            entry
                .parse::<ipnet::IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(ipnet::IpNet::from))
                .map_err(|_| format!("{entry:?} is not an address or CIDR range"))
        })
        .collect()
}

/// Apply `otel.trusted_parents`, at startup and on every reload.
pub fn configure_trusted_parents(entries: &[String]) {
    match parse_trusted_parents(entries) {
        Ok(parsed) => TRUSTED_PARENTS.store(Arc::new(parsed)),
        Err(e) => tracing::warn!("otel.trusted_parents not applied: {e}"),
    }
}

/// Attach what a request from `peer` named: as the parent where `peer` is
/// trusted to name it, as a link otherwise (see the module documentation).
fn attach(span: &Span, ctx: Context, peer: IpAddr) {
    let named = ctx.span().span_context().clone();
    if !named.is_valid() {
        return;
    }
    let peer = peer.to_canonical();
    if TRUSTED_PARENTS.load().iter().any(|net| net.contains(&peer)) {
        set_parent(span, ctx);
    } else {
        span.add_link(named);
    }
}

/// Attach `ctx` as the parent of `span`, which must not have been entered yet.
///
/// An entered span has already begun a trace of its own, and a span the
/// filters dropped has nothing to attach to: either way the caller's trace is
/// not continued, and a disconnected trace is otherwise invisible.
fn set_parent(span: &Span, ctx: Context) {
    if let Err(e) = span.set_parent(ctx) {
        tracing::debug!("incoming trace context not applied: {e}");
    }
}

/// Inject the **current** active tracing span's context into an HTTP `HeaderMap`.
/// Use this immediately before forwarding a request to an upstream backend so
/// that the backend can continue the trace.
pub fn inject_current_context_into_headers(headers: &mut HeaderMap) {
    let ctx = Span::current().context();
    inject_context_into_headers(&ctx, headers);
}

/// Inject the current span context into a `HashMap<String, String>`.
#[expect(clippy::implicit_hasher)]
pub fn inject_current_context_into_map(map: &mut HashMap<String, String>) {
    let ctx = Span::current().context();
    inject_context_into_map(&ctx, map);
}

/// Return the trace-ID hex string of the currently active tracing span.
///
/// Returns an empty string when there is no active span. Used to stamp trace IDs
/// into access-log entries for log → trace correlation.
pub fn current_trace_id() -> String {
    trace_id_of(&Span::current())
}

/// Return the trace-ID hex string of `span`, or an empty string when it has none.
pub fn trace_id_of(span: &Span) -> String {
    let trace_id = span.context().span().span_context().trace_id();
    if trace_id == TraceId::INVALID {
        String::new()
    } else {
        format!("{}", trace_id)
    }
}

/// Run `f` under a subscriber that records spans into an in-process tracer,
/// with the propagators `init_otel` installs.
#[cfg(test)]
pub(crate) fn with_test_tracing<R>(f: impl FnOnce() -> R) -> R {
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::layer::SubscriberExt;

    install_propagators();
    let provider = SdkTracerProvider::builder().build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
    tracing::subscriber::with_default(subscriber, f)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    /// The trusted parents every test sets (the same list, so tests running
    /// at once agree), and a peer in it and one outside it.
    pub(crate) fn trust_test_parents() -> (IpAddr, IpAddr) {
        configure_trusted_parents(&["192.0.2.0/28".to_string()]);
        (
            "192.0.2.5".parse().unwrap(),
            "198.51.100.7".parse().unwrap(),
        )
    }

    #[test]
    fn a_span_joins_the_trace_its_headers_name_from_a_trusted_peer() {
        with_test_tracing(|| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "traceparent",
                HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            );
            let (trusted, untrusted) = trust_test_parents();
            let span = tracing::info_span!("t");
            set_parent_from_headers(&span, &headers, trusted);
            assert_eq!(trace_id_of(&span), TRACE);

            // From anywhere else the trace is the proxy's own
            let span = tracing::info_span!("t");
            set_parent_from_headers(&span, &headers, untrusted);
            let own = trace_id_of(&span);
            assert!(!own.is_empty() && own != TRACE, "{own}");
            // An IPv4-mapped spelling of a trusted address is trusted
            let span = tracing::info_span!("t");
            set_parent_from_headers(&span, &headers, "::ffff:192.0.2.5".parse().unwrap());
            assert_eq!(trace_id_of(&span), TRACE);
        });
    }

    #[test]
    fn w3c_takes_priority_over_a_conflicting_b3_context() {
        const B3_TRACE: &str = "a3ce929d0e0e47364bf92f3577b34da6";
        let both = HashMap::from([
            (
                "traceparent".to_string(),
                format!("00-{TRACE}-00f067aa0ba902b7-01"),
            ),
            ("b3".to_string(), format!("{B3_TRACE}-00f067aa0ba902b8-1")),
        ]);
        let context = composite_propagator().extract(&both);
        assert_eq!(context.span().span_context().trace_id().to_string(), TRACE);

        let b3_only = HashMap::from([("b3".to_string(), both["b3"].clone())]);
        let context = composite_propagator().extract(&b3_only);
        assert_eq!(
            context.span().span_context().trace_id().to_string(),
            B3_TRACE
        );
    }

    #[test]
    fn a_span_joins_a_b3_trace_from_a_map() {
        with_test_tracing(|| {
            let map = HashMap::from([("b3".to_string(), format!("{TRACE}-00f067aa0ba902b7-1"))]);
            let (trusted, _) = trust_test_parents();
            let span = tracing::info_span!("t");
            set_parent_from_map(&span, &map, trusted);
            assert_eq!(trace_id_of(&span), TRACE);
        });
    }

    /// The reason every caller attaches the parent before entering: once a
    /// span is entered it has begun a trace of its own.
    #[test]
    fn an_entered_span_keeps_its_own_trace() {
        with_test_tracing(|| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "traceparent",
                HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            );
            let (trusted, _) = trust_test_parents();
            let span = tracing::info_span!("t");
            let _entered = span.enter();
            set_parent_from_headers(&span, &headers, trusted);
            assert_ne!(trace_id_of(&span), TRACE);
        });
    }
}
