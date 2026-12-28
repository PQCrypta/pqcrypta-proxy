// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The HTTP/3 request pipeline: everything that happens between accepting an
//! h3 stream and writing the response back to it.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http_body_util::BodyExt as _;
use tracing::{debug, error, info, trace, warn};

use crate::access_logger::{log_access, AccessLogEntry};
use crate::cache::ResponseCache;
use crate::config::{BackendConfig, ProxyConfig};
use crate::http3_features::EarlyHintsState;
use crate::load_balancer::{LoadBalancer, SelectionContext};
use crate::metrics::MetricsRegistry;
use crate::proxy::BackendPool;
use crate::rate_limiter::{build_context_from_request, AdvancedRateLimiter, RateLimitResult};
use crate::security::SecurityState;

use super::cors::add_cors_headers_to_builder;
use super::{resolve_route_policy, QuicListener, ServerHeader};

/// How long, and how much, of a request body nobody will read is taken
/// before the client is asked to stop sending it.
const DRAIN_TIME: Duration = Duration::from_secs(2);
const DRAIN_BYTES: usize = 64 * 1024;

/// Take whatever the client already sent, so the receive side closes cleanly.
///
/// Used by the in-process responders that write their own body and so cannot
/// use [`respond_and_finish`]. Same reason: finishing a bidirectional stream
/// whose receive side is still open makes h3 reset it, and the client throws
/// away a response it already has.
///
/// Within `DRAIN_TIME` and `DRAIN_BYTES`: a body that is still coming past
/// either is not needed by an answer already given, and the client is told
/// to stop sending it with STOP_SENDING and H3_NO_ERROR (RFC 9114 section
/// 4.1.2). Bounded, so the request ends once its answer is given, whatever
/// the body does.
async fn drain_request<S>(stream: &mut h3::server::RequestStream<S, Bytes>)
where
    S: h3::quic::BidiStream<Bytes>,
{
    let until = tokio::time::Instant::now() + DRAIN_TIME;
    let mut taken = 0usize;
    loop {
        match tokio::time::timeout_at(until, stream.recv_data()).await {
            Ok(Ok(Some(mut chunk))) => {
                taken = taken.saturating_add(chunk.remaining());
                chunk.advance(chunk.remaining());
                if taken > DRAIN_BYTES {
                    break;
                }
            }
            // The body ended, or the client went: nothing more to stop
            Ok(Ok(None) | Err(_)) => return,
            Err(_) => break,
        }
    }
    stream.stop_sending(h3::error::Code::H3_NO_ERROR);
}

/// What a request answered here sent, taken before the answer is given.
enum RequestBody {
    /// It ended, or ran past `DRAIN_TIME` or `DRAIN_BYTES` and the client was
    /// asked to stop sending it (STOP_SENDING, H3_NO_ERROR): the answer stands
    Taken,
    /// It broke HTTP/3's message rules or framing: a body that does not add up
    /// to its content-length, a frame where none may be (RFC 9114 section
    /// 4.1.2). Answered 400 where the stream can still answer; otherwise h3
    /// has reset it with the error
    Malformed { answerable: bool },
    /// The client reset its stream or went away: nobody to answer
    Gone,
}

/// Take a request's body before answering it here. A malformed request must
/// be refused (RFC 9114 section 4.1.2), and one answered before its body was
/// read never was: the name servers' 307 for `/` answered a POST whose
/// content-length said 10 bytes with 4 of DATA, where pqcrypta.com, whose `/`
/// is proxied and so read, answered 400. Bounded as `drain_request` is: a
/// body still coming after `DRAIN_TIME` or past `DRAIN_BYTES` is not needed
/// by the answer, and the client is told to stop sending it.
async fn take_request_body<S>(stream: &mut h3::server::RequestStream<S, Bytes>) -> RequestBody
where
    S: h3::quic::BidiStream<Bytes>,
{
    let until = tokio::time::Instant::now() + DRAIN_TIME;
    let mut taken = 0usize;
    loop {
        match tokio::time::timeout_at(until, stream.recv_data()).await {
            Ok(Ok(Some(mut chunk))) => {
                taken = taken.saturating_add(chunk.remaining());
                chunk.advance(chunk.remaining());
                if taken > DRAIN_BYTES {
                    break;
                }
            }
            Ok(Ok(None)) => return RequestBody::Taken,
            Ok(Err(e)) => {
                return match body_read_failure_status(&e) {
                    (http::StatusCode::BAD_REQUEST, answerable) => {
                        RequestBody::Malformed { answerable }
                    }
                    (_, true) => RequestBody::Taken,
                    (_, false) => RequestBody::Gone,
                };
            }
            Err(_) => break,
        }
    }
    stream.stop_sending(h3::error::Code::H3_NO_ERROR);
    RequestBody::Taken
}

/// When a request answered here is answered: after its body has been taken
/// (`BodyFirst`), so that a malformed one is refused, or at once
/// (`AnswerFirst`) where the body has already been read, or where the client
/// waits for an answer before sending it (`Expect: 100-continue`, RFC 9110
/// section 10.1.1)
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    BodyFirst,
    AnswerFirst,
}

/// Send a body-less response and close the stream cleanly, returning the
/// status sent: a 400 in place of `response` where the request turned out
/// malformed (`Answer::BodyFirst`), logged here since the caller may have
/// recorded its own decision already.
///
/// The drain is the point. An early return answers without ever reading the
/// request body, which leaves the receive side of the bidirectional stream open;
/// finishing and dropping it there makes h3 reset the stream, and the client
/// discards a response it had already received in full. Over HTTP/3 that made
/// every early return unusable — `curl -L` could not follow a 308 redirect and
/// reported `stream 0 reset by server` on a WAF 403, while the same verdicts on
/// TCP were fine. Proxied responses were never affected because forwarding
/// reads the request body first.
async fn respond_and_finish<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    response: http::Response<()>,
    when: Answer,
) -> anyhow::Result<http::StatusCode>
where
    S: h3::quic::BidiStream<Bytes>,
{
    if when == Answer::BodyFirst {
        let decided = response.status();
        match take_request_body(stream).await {
            RequestBody::Taken => {
                stream.send_response(response).await?;
                stream.finish().await?;
                return Ok(decided);
            }
            RequestBody::Gone => return Ok(decided),
            RequestBody::Malformed { answerable } => {
                info!(
                    "[QUIC/H3] malformed request body (RFC 9114 section 4.1.2): {} in place of {}",
                    if answerable { "400" } else { "stream reset" },
                    decided.as_u16()
                );
                if answerable {
                    let refusal = http::Response::builder()
                        .status(http::StatusCode::BAD_REQUEST)
                        .body(())?;
                    stream.send_response(refusal).await?;
                    stream.finish().await?;
                }
                return Ok(http::StatusCode::BAD_REQUEST);
            }
        }
    }
    let status = response.status();
    stream.send_response(response).await?;
    // Whatever the client already sent, take it: a GET usually has nothing and
    // this returns immediately (drain_request bounds the rest). Errors are
    // ignored because a client that has already gone away is not a failure
    // of this response.
    drain_request(stream).await;
    stream.finish().await?;
    Ok(status)
}

/// [`respond_and_finish`] with a body.
async fn respond_with_body_and_finish<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    response: http::Response<()>,
    body: String,
    when: Answer,
) -> anyhow::Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    if when == Answer::BodyFirst {
        match take_request_body(stream).await {
            RequestBody::Taken => {}
            RequestBody::Gone => return Ok(()),
            RequestBody::Malformed { answerable } => {
                info!(
                    "[QUIC/H3] malformed request body (RFC 9114 section 4.1.2): {} in place of {}",
                    if answerable { "400" } else { "stream reset" },
                    response.status().as_u16()
                );
                if answerable {
                    let refusal = http::Response::builder()
                        .status(http::StatusCode::BAD_REQUEST)
                        .body(())?;
                    stream.send_response(refusal).await?;
                    stream.finish().await?;
                }
                return Ok(());
            }
        }
        stream.send_response(response).await?;
        if !body.is_empty() {
            stream.send_data(Bytes::from(body)).await?;
        }
        stream.finish().await?;
        return Ok(());
    }
    stream.send_response(response).await?;
    if !body.is_empty() {
        stream.send_data(Bytes::from(body)).await?;
    }
    drain_request(stream).await;
    stream.finish().await?;
    Ok(())
}

/// Write an `axum::response::Response` produced by the shared cache and
/// compression pipeline onto an HTTP/3 request stream, honouring RFC 9218
/// priority headers and client `PRIORITY_UPDATE` frames.
async fn send_h3_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    response: axum::response::Response,
) -> anyhow::Result<usize>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let (parts, mut resp_body) = response.into_parts();
    let head = http::Response::from_parts(parts, ());

    if let Some(origin) = head
        .headers()
        .get("priority")
        .and_then(|v| v.to_str().ok())
        .and_then(crate::http3_features::PriorityState::parse_client_priority)
    {
        stream.set_priority(origin.urgency, origin.incremental);
    }
    fn reprioritise<S: h3::quic::BidiStream<Bytes>>(
        stream: &mut h3::server::RequestStream<S, Bytes>,
    ) {
        if let Some(update) = stream
            .take_priority_update()
            .and_then(|field| String::from_utf8(field.to_vec()).ok())
            .and_then(|field| crate::http3_features::PriorityState::parse_client_priority(&field))
        {
            stream.set_priority(update.urgency, update.incremental);
        }
    }
    reprioritise(stream);

    stream.send_response(head).await?;

    let mut sent = 0usize;
    let mut frames = 0usize;
    while let Some(frame_result) = resp_body.frame().await {
        let frame = match frame_result {
            Ok(frame) => frame,
            Err(e) => {
                // The head is out, and perhaps part of the body. Returning the
                // error dropped the stream, and a send stream dropped unfinished
                // is finished: the client read a FIN, and a response cut short
                // as one that was complete. A response abandoned after partial
                // processing is reset with H3_REQUEST_CANCELLED (RFC 9114
                // section 4.1.1).
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(anyhow::anyhow!(
                    "HTTP/3 response body stream failed after {sent} bytes: {e}"
                ));
            }
        };
        if let Some(data) = frame.data_ref() {
            if !data.is_empty() {
                sent += data.len();
                frames += 1;
                reprioritise(stream);
                stream.send_data(data.clone()).await?;
            }
        }
    }
    trace!("HTTP/3 sent {sent} bytes to client in {frames} frames");
    stream.finish().await?;
    Ok(sent)
}

/// The headers this proxy derives from the connection rather than taking
/// from the client -- the fingerprint, the client certificate, early data, the
/// protocol and the key exchange -- set on `h` once any copy the client sent
/// is removed, along with every header only the proxy may set.
///
/// It runs before anything reads a request's headers: `security.evaluate`
/// checks a route's JA3 allowlist against `x-ja3-hash`, and the route gate
/// reads the client-certificate, early-data and protocol fields, so each is
/// the connection's own. Every HTTP/3 request goes through it, an ordinary one
/// and an extended CONNECT alike, as the TCP listeners set the same fields
/// before their router runs.
///
/// Strip first, then set: a field this connection cannot supply is absent,
/// never the client's value.
pub(super) fn derive_connection_headers(
    h: &mut http::HeaderMap,
    handshake: &crate::tls_acceptor::HandshakeFacts,
    conn_headers: &super::H3ConnHeaders,
    fingerprint: &crate::fingerprint::FingerprintResult,
    early_data: bool,
) {
    // Every name this path derives from the connection rather than
    // taking from the client. Constants, so neither the check nor the
    // removals parse a name.
    const DERIVED: [HeaderName; 8] = [
        HeaderName::from_static("x-ja3-hash"),
        HeaderName::from_static("x-ja4-hash"),
        HeaderName::from_static("x-client-name"),
        HeaderName::from_static("x-client-type"),
        HeaderName::from_static("x-client-cert"),
        HeaderName::from_static("x-tls-early-data"),
        HeaderName::from_static("x-connection-protocol"),
        HeaderName::from_static("x-pqc-enabled"),
    ];
    // Room for what is inserted below — up to five handshake values,
    // the protocol, three fingerprint values, the client type, the
    // client-certificate flag and the PQC flag — so the map h3 built to
    // the request's exact size is not regrown.
    h.reserve(12);
    // A request carries a handful of headers and almost never one of
    // these, so look at its own names first: that is a few short
    // comparisons, where removing unconditionally was eight hashed
    // lookups on every request. The handshake names are handled by
    // `inject_headers`, which replaces or removes each of them itself.
    if h.keys().any(|n| DERIVED.contains(n)) {
        for name in &DERIVED {
            h.remove(name);
        }
    }
    // Headers only the proxy may set (see `PROXY_ONLY_HEADERS`).
    for name in crate::tls_acceptor::PROXY_ONLY_HEADERS {
        h.remove(name);
    }

    handshake.inject_headers(h);
    h.insert(
        HeaderName::from_static("x-connection-protocol"),
        HeaderValue::from_static("h3"),
    );
    // Built once per connection; see `H3ConnHeaders`.
    if let Some(v) = &conn_headers.ja3 {
        h.insert(HeaderName::from_static("x-ja3-hash"), v.clone());
    }
    if let Some(v) = &conn_headers.ja4 {
        h.insert(HeaderName::from_static("x-ja4-hash"), v.clone());
    }
    if let Some(v) = &conn_headers.client_name {
        h.insert(HeaderName::from_static("x-client-name"), v.clone());
    }
    if matches!(
        fingerprint.classification,
        Some(crate::security::FingerprintClass::Browser)
    ) {
        h.insert(
            HeaderName::from_static("x-client-type"),
            HeaderValue::from_static("browser"),
        );
    }
    // A request accepted before the handshake completed rode on 0-RTT:
    // marked for the route gate, which answers 425 wherever a replay is
    // not acceptable (RFC 8470), and never credited with a client
    // certificate the handshake has not yet verified.
    if early_data {
        h.insert(
            HeaderName::from_static("x-tls-early-data"),
            HeaderValue::from_static("1"),
        );
    } else if conn_headers.client_cert.get() == Some(&true) {
        h.insert(
            HeaderName::from_static("x-client-cert"),
            HeaderValue::from_static("1"),
        );
    }
    h.insert(
        HeaderName::from_static("x-pqc-enabled"),
        conn_headers.pqc_enabled.clone(),
    );
}

impl QuicListener {
    /// Handle a single HTTP/3 request
    #[expect(clippy::too_many_arguments)]
    pub(super) async fn handle_h3_request<S>(
        mut stream: h3::server::RequestStream<S, Bytes>,
        mut request: http::Request<()>,
        remote_addr: SocketAddr,
        config: Arc<ProxyConfig>,
        backend_pool: Arc<BackendPool>,
        early_hints_state: Arc<EarlyHintsState>,
        security: Arc<SecurityState>,
        metrics: Arc<MetricsRegistry>,
        advanced_rate_limiter: Arc<AdvancedRateLimiter>,
        load_balancer: Arc<LoadBalancer>,
        cache: Arc<ResponseCache>,
        handshake: Arc<crate::tls_acceptor::HandshakeFacts>,
        fingerprint: Arc<crate::fingerprint::FingerprintResult>,
        conn_headers: Arc<super::H3ConnHeaders>,
        quic: quinn::Connection,
    ) -> anyhow::Result<()>
    where
        S: h3::quic::BidiStream<Bytes>,
    {
        let start_time = std::time::Instant::now();
        // How an answer given here meets the request's body (Answer): taken
        // first, so a malformed request is refused, unless the client waits
        // for an answer before sending it
        let local_answer = if request
            .headers()
            .get(http::header::EXPECT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            Answer::AnswerFirst
        } else {
            Answer::BodyFirst
        };

        // RFC 9218: the client's Priority for this request, or the default
        // (u=3, not incremental), orders its response beside the
        // connection's others. The origin's priority response header and a
        // PRIORITY_UPDATE the client sends later can change it.
        let client_priority = request
            .headers()
            .get("priority")
            .and_then(|v| v.to_str().ok())
            .and_then(crate::http3_features::PriorityState::parse_client_priority);
        {
            let (urgency, incremental) = client_priority
                .as_ref()
                .map_or((3, false), |p| (p.urgency, p.incremental));
            stream.set_priority(urgency, incremental);
        }

        // Establish the connection-derived headers before anything reads them
        // (see `derive_connection_headers`).
        derive_connection_headers(
            request.headers_mut(),
            &handshake,
            &conn_headers,
            &fingerprint,
            stream.is_0rtt(),
        );

        let uri = request.uri();
        // `Cow`: the common request has no query and no path normalisation, and
        // then neither of these allocates at all. Before, every request built a
        // `path` String, an (often empty) `query` String, and a third String
        // concatenating them.
        // Canonical (dot segments, repeated slashes, case) and borrowed when
        // the path already is, as almost every path is; see crate::path_canon
        let path: Cow<'_, str> = crate::path_canon::canonical_path(
            uri.path(),
            crate::path_canon::PathCanon::from(&config.server),
        );
        let path_with_query: Cow<'_, str> = match uri.query() {
            Some(q) => Cow::Owned(format!("{path}?{q}")),
            None => match &path {
                Cow::Borrowed(p) => Cow::Borrowed(p),
                Cow::Owned(p) => Cow::Borrowed(p.as_str()),
            },
        };
        // Borrowed, not owned. `request` is `Request<()>` — the body lives on
        // `stream` — and nothing below mutates it, so these all outlive their
        // uses. Every one of them was an allocation on the hot path.
        let method = request.method().as_str();
        // The host this request names, as every layer and transport reads it
        // (crate::request_target): lowercase and without its port, the form
        // route hosts are written in.
        let host: Option<Cow<'_, str>> =
            match crate::request_target::effective_host(uri, request.headers()) {
                Ok(host) => host.map(|h| {
                    let h = crate::config::host_without_port(h);
                    if h.bytes().any(|b| b.is_ascii_uppercase()) {
                        Cow::Owned(h.to_ascii_lowercase())
                    } else {
                        Cow::Borrowed(h)
                    }
                }),
                Err(crate::request_target::HostMismatch) => {
                    warn!(
                        "[QUIC/H3] request from {} names two hosts (:authority and Host)",
                        remote_addr
                    );
                    metrics
                        .requests
                        .request_end_full(400, start_time.elapsed(), 0, 0, Some(&path));
                    let response = http::Response::builder()
                        .status(http::StatusCode::BAD_REQUEST)
                        .server_header(&config)
                        .body(())?;
                    respond_and_finish(&mut stream, response, local_answer).await?;
                    return Ok(());
                }
            };

        // A connection whose key exchange was classical, where the server
        // refuses those (pqc.downgrade_action = "block"; see pqc_policy.rs).
        let post_quantum = conn_headers.pqc_enabled == "true";
        let pqc_refused = crate::pqc_policy::refuses(post_quantum);
        metrics
            .tls
            .hndl_posture()
            .record_shadow_gate(post_quantum, pqc_refused);
        if pqc_refused {
            let kex_group = handshake.kex_group.as_deref();
            let post_quantum = kex_group.map(|_| handshake.is_post_quantum());
            let ech = (!handshake.ech.is_empty()).then_some(handshake.ech);
            metrics
                .tls
                .hndl_posture()
                .record(&crate::hndl_posture::RequestPostureInput {
                    client_tls: true,
                    kex_group,
                    post_quantum,
                    ech,
                    ja4: fingerprint.ja4_hash.as_deref(),
                    configured_host: None,
                    configured_route: None,
                    origin_configured_tls_mode: None,
                    origin_connected_leg: None,
                    enforced_refused: true,
                });
            metrics
                .requests
                .request_end_full(421, start_time.elapsed(), 0, 0, Some(&path));
            let response = http::Response::builder()
                .status(http::StatusCode::MISDIRECTED_REQUEST)
                .server_header(&config)
                .body(())?;
            respond_and_finish(&mut stream, response, local_answer).await?;
            return Ok(());
        }
        let user_agent = request
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok());
        let referer = request
            .headers()
            .get("referer")
            .and_then(|v| v.to_str().ok());
        // In progress until this handler returns or is dropped
        let _in_progress = metrics.requests.request_start();

        debug!(
            "HTTP/3 request: {} {} host={:?} from {}",
            method, path, host, remote_addr
        );

        // Per-request security checks, run from the same `SecurityState` the TCP
        // path uses. Connection-level blocking is enforced at accept time, but the
        // blocklist may grow while a connection is live, so `evaluate` re-checks it
        // per request.
        let ip = remote_addr.ip();
        // Cache for `resolve_route_policy`. The header-pass WAF evaluation and
        // the body-pass inspection both need the same per-route policy, and the
        // body pass used to rebuild it from scratch — repeating the host
        // derivation, an O(routes) `find_route` scan and a clone of every policy
        // field. Resolved lazily so a request that reaches neither pays nothing.
        let mut route_policy: Option<crate::security::RequestPolicy> = None;
        // What the WAF made of the head, completed with the body once it is
        // read; a request that ends first is judged on its head (PendingWaf's
        // drop). One assessment, one count, one verdict.
        let mut waf_pending: Option<crate::security::PendingWaf> = None;
        // This request's place in its address's in-flight count, taken once
        // the request has passed the rules below and held until it is done.
        let _in_flight: Option<crate::security::InFlight> = if security.is_trusted(&ip) {
            None
        } else {
            // Correlate the connection's fingerprint with what the request calls
            // itself. This is the only layer that has both, and it is what lets the
            // directory name a client instead of listing an opaque hash.
            if let Some(ref ja3) = fingerprint.ja3_hash {
                if let Some(ua) = user_agent {
                    security.note_user_agent(ja3, ua);
                }
            }

            // 1. Advanced multi-dimensional rate limiting.
            //
            // The only limiter that is genuinely this path's own work: it is a
            // separate subsystem from the per-IP limiter and `evaluate` does not
            // call it. The blocklist, the per-IP rate limit (with its crawler
            // exemption and auto-block) and the header-size check used to be
            // open-coded here as well, immediately before the `evaluate` call
            // below re-ran every one of them — so an h3 request was charged
            // *two* tokens against the per-IP limiter, giving HTTP/3 clients
            // half the configured request rate of the same client on TCP.
            {
                // From the connection's own handshake, not from request
                // headers. These used to read `x-ja3-hash` / `x-ja4-hash` off
                // the incoming request — headers that nothing on this path ever
                // set, so both were always None and every fingerprint-keyed
                // rate limit rule silently matched nothing over HTTP/3. Worse,
                // a client could set them itself and choose which bucket to be
                // counted in.
                let ja3_hash = fingerprint.ja3_hash.clone();
                let ja4_hash = fingerprint.ja4_hash.clone();
                let adv_ctx = build_context_from_request(
                    ip,
                    request.headers(),
                    &path,
                    method,
                    ja3_hash,
                    ja4_hash,
                    None,
                );
                match advanced_rate_limiter.check(&adv_ctx).await {
                    RateLimitResult::Allowed { .. } => {}
                    RateLimitResult::Limited {
                        reason,
                        retry_after_ms,
                        limit,
                    } => {
                        warn!(
                            "[QUIC/H3] Advanced rate limit exceeded for {} (reason: {:?})",
                            ip, reason
                        );
                        log_h3_refusal(
                            remote_addr,
                            method,
                            &path,
                            host.as_deref(),
                            referer,
                            user_agent,
                            fingerprint.ja3_hash.as_deref(),
                            fingerprint.ja4_hash.as_deref(),
                            start_time,
                            429,
                        );
                        metrics.requests.request_end_full(
                            429,
                            start_time.elapsed(),
                            0,
                            0,
                            Some(&path),
                        );
                        // CORS headers on 429 so browsers see the status code
                        // rather than an opaque CORS failure. The allowlist is
                        // the one `security` renders its own refusals from.
                        let req_origin_adv = request
                            .headers()
                            .get("origin")
                            .and_then(|v| v.to_str().ok());
                        let retry_secs = crate::rate_limiter::retry_after_secs(retry_after_ms);
                        let mut builder_adv = http::Response::builder()
                            .status(http::StatusCode::TOO_MANY_REQUESTS)
                            .header("retry-after", retry_secs.to_string())
                            .header("x-ratelimit-limit", limit.to_string())
                            .header("x-ratelimit-remaining", "0")
                            .header(
                                "x-ratelimit-reason",
                                format!("{:?}", reason).to_ascii_lowercase(),
                            )
                            .server_header(&config);
                        let cors = {
                            let sc = security.config.read();
                            crate::security::cors_refusal_headers(
                                &sc.refusal_cors_origins,
                                req_origin_adv,
                            )
                        };
                        for (k, v) in cors {
                            builder_adv = builder_adv.header(k, v);
                        }
                        let response = builder_adv.body(())?;
                        respond_and_finish(&mut stream, response, local_answer).await?;
                        return Ok(());
                    }
                    RateLimitResult::Blocked { reason } => {
                        warn!(
                            "[QUIC/H3] Advanced rate limiter blocked {} (reason: {})",
                            ip, reason
                        );
                        log_h3_refusal(
                            remote_addr,
                            method,
                            &path,
                            host.as_deref(),
                            referer,
                            user_agent,
                            fingerprint.ja3_hash.as_deref(),
                            fingerprint.ja4_hash.as_deref(),
                            start_time,
                            403,
                        );
                        metrics.requests.request_end_full(
                            403,
                            start_time.elapsed(),
                            0,
                            0,
                            Some(&path),
                        );
                        let response = http::Response::builder()
                            .status(http::StatusCode::FORBIDDEN)
                            .server_header(&config)
                            .body(())?;
                        respond_and_finish(&mut stream, response, local_answer).await?;
                        return Ok(());
                    }
                }
            }

            // 2. Shared security evaluation.
            //
            // Every rule below is the SAME implementation the TCP path runs —
            // SecurityState::evaluate. This handler used to carry its own copy,
            // which omitted the WAF entirely and let every rule be bypassed over
            // QUIC; it also never enforced GeoIP blocking or per-route policy.
            // Only the rendering of the verdict is transport-specific.
            // Resolved at most once per request: the body-pass WAF inspection
            // below reuses this instead of repeating the host derivation, the
            // route scan and the policy-field clones.
            let h3_route_policy = route_policy.get_or_insert_with(|| {
                resolve_route_policy(&security, &request, host.as_deref(), &path)
            });

            {
                let waf_path = crate::security::waf_path(request.uri().path());
                let view = crate::security::SecurityRequestView {
                    ip,
                    peer_port: Some(remote_addr.port()),
                    method,
                    // The raw path lowercased, exactly what the TCP security
                    // middleware passes: the canonical one has already resolved
                    // away the `../` a traversal rule looks for
                    path: &waf_path,
                    query: request.uri().query().unwrap_or(""),
                    headers: request.headers(),
                    body: None,
                    version: Some(http::Version::HTTP_3),
                    authority: host.as_deref(),
                    raw_path: Some(request.uri().path()),
                };
                let (decision, pending) = security.evaluate_head(&view, h3_route_policy);
                waf_pending = pending;
                let request_origin = request
                    .headers()
                    .get("origin")
                    .and_then(|v| v.to_str().ok());
                let rendering = {
                    let sc = security.config.read();
                    crate::security::decision_rendering(&decision, request_origin, &sc)
                };
                if let Some(rendering) = rendering {
                    warn!(
                        "[QUIC/H3] security decision {:?} for {} {}",
                        decision, ip, path
                    );
                    log_h3_refusal(
                        remote_addr,
                        method,
                        &path,
                        host.as_deref(),
                        referer,
                        user_agent,
                        fingerprint.ja3_hash.as_deref(),
                        fingerprint.ja4_hash.as_deref(),
                        start_time,
                        rendering.status.as_u16(),
                    );
                    metrics.requests.request_end_full(
                        rendering.status.as_u16(),
                        start_time.elapsed(),
                        0,
                        0,
                        Some(&path),
                    );
                    let mut builder = http::Response::builder()
                        .status(rendering.status)
                        .server_header(&config);
                    for (k, v) in rendering.headers {
                        builder = builder.header(k, v);
                    }
                    let response = builder.body(())?;
                    // The challenge's page and resources are the response
                    // itself; every other refusal is its status
                    if rendering.carries_body && method != "HEAD" {
                        respond_with_body_and_finish(
                            &mut stream,
                            response,
                            rendering.body,
                            local_answer,
                        )
                        .await?;
                    } else {
                        respond_and_finish(&mut stream, response, local_answer).await?;
                    }
                    return Ok(());
                }
            }

            // 3. The per-address limit on requests in flight
            // (security.max_connections_per_ip), the one the TCP listeners
            // apply: a QUIC connection carries many requests at once.
            match security.enter_request(ip, user_agent) {
                Ok(slot) => slot,
                Err(crate::security::TooManyInFlight { .. }) => {
                    log_h3_refusal(
                        remote_addr,
                        method,
                        &path,
                        host.as_deref(),
                        referer,
                        user_agent,
                        fingerprint.ja3_hash.as_deref(),
                        fingerprint.ja4_hash.as_deref(),
                        start_time,
                        503,
                    );
                    metrics
                        .requests
                        .request_end_full(503, start_time.elapsed(), 0, 0, Some(&path));
                    let response = http::Response::builder()
                        .status(http::StatusCode::SERVICE_UNAVAILABLE)
                        .server_header(&config)
                        .body(())?;
                    respond_and_finish(&mut stream, response, local_answer).await?;
                    return Ok(());
                }
            }
        };

        // Send 103 Early Hints if enabled and we have hints for this path
        // This is a key HTTP/3 optimization - send resource hints before proxying to backend
        // Only send for GET/HEAD requests - 103 on POST/PUT/DELETE can break cookie handling -
        // and only for page loads: a page's own stylesheet and script fetches got them too
        if early_hints_state.is_enabled()
            && (method == "GET" || method == "HEAD")
            && crate::http3_features::is_page_load(request.headers())
        {
            let hints =
                early_hints_state.get_hints_for_request(host.as_deref().unwrap_or(""), &path);
            if !hints.is_empty() {
                // Build 103 Early Hints response with Link headers and alt-svc for QUIC advertisement
                let mut early_response_builder = http::Response::builder()
                    .status(http::StatusCode::EARLY_HINTS)
                    .header(
                        header::ALT_SVC,
                        conn_headers.alt_svc(&config, host.as_deref()),
                    )
                    .server_header(&config);

                for hint in &hints {
                    early_response_builder = early_response_builder.header("link", hint.as_str());
                }

                if let Ok(early_response) = early_response_builder.body(()) {
                    match tokio::time::timeout(
                        Duration::from_millis(50),
                        stream.send_response(early_response),
                    )
                    .await
                    {
                        Ok(Ok(())) => {
                            debug!(
                                "Sent 103 Early Hints to {} with {} link hints",
                                remote_addr,
                                hints.len()
                            );
                        }
                        Ok(Err(e)) => {
                            debug!(
                                "Failed to send 103 Early Hints to {}: {} (continuing with request)",
                                remote_addr, e
                            );
                        }
                        Err(_) => {
                            debug!(
                                "103 Early Hints timed out for {} (QUIC window full, continuing)",
                                remote_addr
                            );
                        }
                    }
                }
            }
        }

        // ── Conformance vhost, over HTTP/3 ────────────────────────────────────
        //
        // The TCP listener has served this vhost from the start; this path had
        // never heard of it, so `https://conformance.pqcrypta.com/` answered 200
        // over HTTP/1.1 and HTTP/2 and 404 over HTTP/3. Browsers upgrade on the
        // Alt-Svc header, which meant the one audience most likely to open the
        // page in the first place was the audience that could not.
        //
        // The instance comes from `conformance::shared`, so it is the *same*
        // registry the TCP path uses. A second instance here would have given a
        // session started over one transport no results from the other.
        if let Some(conf) = crate::conformance::shared(&config.conformance) {
            let conformance_host: &str = host.as_deref().unwrap_or_default();

            if conf.owns_host(conformance_host) {
                if let Some(resp) = crate::conformance::http::route(
                    &conf,
                    request.method(),
                    &path,
                    crate::security::canonical_addr(remote_addr).ip(),
                ) {
                    let (parts, body) = resp.into_parts();
                    let bytes = http_body_util::BodyExt::collect(body)
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();

                    let mut builder = http::Response::builder().status(parts.status);
                    for (name, value) in parts.headers.iter() {
                        builder = builder.header(name, value);
                    }
                    let response = builder
                        .server_header(&config)
                        .header(
                            header::ALT_SVC,
                            conn_headers.alt_svc(&config, Some(conformance_host)),
                        )
                        .body(())?;

                    stream.send_response(response).await?;
                    // HEAD carries the headers a GET would have and no body
                    // (RFC 9110 §9.3.2), which is also why the length above is
                    // taken from the response rather than from what is sent.
                    if request.method() != http::Method::HEAD && !bytes.is_empty() {
                        stream.send_data(bytes).await?;
                    }
                    drain_request(&mut stream).await;
                    stream.finish().await?;
                    return Ok(());
                }
            }
        }

        // ── Speedtest: direct download streaming (H3) ─────────────────────────
        // The default proxy path buffers the entire PHP response before sending —
        // for 12 parallel 100 MB streams that's 1.2 GB RAM and a ~10× throughput
        // hit. Intercept here and stream bytes directly over H3 without PHP.
        // A TCP-only host's speed test never runs here: it falls through to the
        // 421 below, so the browser retries it over TCP, which it measures.
        let tcp_only_host = host
            .as_deref()
            .is_some_and(|h| config.server.is_tcp_only_host(h));
        if !tcp_only_host
            && path == "/speedtest/tcp-download.php"
            && (method == "GET" || method == "HEAD")
        {
            let bytes_requested: u64 = crate::speedtest::download_size(uri.query());
            let bytes_to_send: u64 =
                bytes_requested.clamp(65_536, crate::speedtest::MAX_DOWNLOAD_BYTES as u64);

            let dl_start = std::time::Instant::now();
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("content-type", "application/octet-stream")
                .header("content-length", bytes_to_send.to_string())
                .header("cache-control", "no-store")
                .header("x-content-type-options", "nosniff")
                .server_header(&config)
                .body(())?;
            stream.send_response(response).await?;

            if method != "HEAD" {
                // 256 KB chunk — pseudo-random bytes (LCG); QUIC doesn't compress
                // data payloads so any pattern gives accurate bandwidth measurement.
                const CHUNK: usize = 256 * 1024;
                let mut chunk_buf = vec![0u8; CHUNK];
                let mut lcg: u64 = 0xdead_beef_cafe_babe;
                for b in chunk_buf.iter_mut() {
                    lcg = lcg
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    *b = u8::try_from(lcg >> 56 & 0xFF).unwrap_or(0);
                }
                let chunk_bytes = Bytes::from(chunk_buf);

                let mut remaining = usize::try_from(bytes_to_send).unwrap_or(usize::MAX);
                while remaining > 0 {
                    let n = remaining.min(CHUNK);
                    // Client cancels when the time limit hits — that's normal; just stop.
                    if stream
                        .send_data(if n == CHUNK {
                            chunk_bytes.clone()
                        } else {
                            chunk_bytes.slice(..n)
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    remaining -= n;
                }
            }

            let _ = stream.finish().await; // ignore error if client already cancelled
            let elapsed = dl_start.elapsed();
            info!(
                "[speedtest-dl/h3] sent {} bytes in {:.2}s from {}",
                bytes_to_send,
                elapsed.as_secs_f64(),
                remote_addr
            );
            metrics
                .requests
                .request_end_full(200, elapsed, 0, bytes_to_send, Some(&path));
            return Ok(());
        }

        // ── Speedtest: server-side upload measurement ─────────────────────────
        // An upload to this path over HTTP/3. With `?test=ID` its bytes are
        // counted, on arrival, on that test's shared meter
        // (crate::speedtest_meter), as they are over TCP and WebTransport.
        if !tcp_only_host && path == "/speedtest/tcp-upload-stream" && method == "POST" {
            let meter = crate::speedtest_meter::test_id_from_query(uri.query()).and_then(|t| {
                crate::speedtest_meter::open_stream(
                    &t,
                    crate::speedtest::canonical_ip(remote_addr.ip()),
                )
            });
            let measure_start = std::time::Instant::now();
            let mut total_bytes: u64 = 0;
            let mut chunk_count: u64 = 0;

            loop {
                match stream.recv_data().await {
                    Ok(None) => break,
                    Ok(Some(mut chunk)) => {
                        let n = chunk.remaining();
                        chunk.advance(n);
                        total_bytes += n as u64;
                        chunk_count += 1;
                        if let Some(m) = &meter {
                            m.record(n);
                        }
                    }
                    Err(_) => break,
                }
            }
            drop(meter);

            let total_elapsed = measure_start.elapsed();
            info!(
                "[speedtest-upload/h3] {} bytes in {:.2}s ({} chunks) from {}",
                total_bytes,
                total_elapsed.as_secs_f64(),
                chunk_count,
                remote_addr
            );
            // Return bytes_received only — client divides by the known test duration
            // for an accurate mbps figure with no server-side timing complexity.
            let steady_mbps = 0.0_f64; // unused; client computes from bytes + duration
            let duration_ms = total_elapsed.as_millis().try_into().unwrap_or(u64::MAX);

            info!(
                "[speedtest-upload/h3] result: bytes={} steady_mbps={:.2} duration_ms={} from {}",
                total_bytes, steady_mbps, duration_ms, remote_addr
            );
            let json = format!(
                r#"{{"ok":true,"bytes_received":{},"duration_ms":{},"steady_mbps":{:.2},"throughput_mbps":{:.2}}}"#,
                total_bytes, duration_ms, steady_mbps, steady_mbps,
            );
            let json_bytes = Bytes::from(json);
            let json_len = json_bytes.len();

            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("content-type", "application/json")
                .header("content-length", json_len.to_string())
                .header("cache-control", "no-store")
                .server_header(&config)
                .header(
                    header::ALT_SVC,
                    conn_headers.alt_svc(&config, host.as_deref()),
                )
                .body(())?;
            stream.send_response(response).await?;
            stream.send_data(json_bytes).await?;
            drain_request(&mut stream).await;
            stream.finish().await?;

            metrics.requests.request_end_full(
                200,
                total_elapsed,
                total_bytes,
                json_len as u64,
                Some(&path),
            );
            return Ok(());
        }
        // ── End speedtest upload handler ───────────────────────────────────────

        // A TCP-only host asked for over QUIC: the browser coalesced it onto an
        // h3 connection made for another name on this address, or kept an
        // Alt-Svc from before. These answered 404, so a TCP speedtest's ping or
        // upload failed outright (13 a day on fortress). 421 Misdirected Request
        // (RFC 9110 §15.5.20) is the status for exactly this: browsers mark the
        // alternative broken and retry the same request on a new connection,
        // which for this host is TCP. Alt-Svc "clear" goes with it.
        if let Some(h) = host.as_deref() {
            if config.server.is_tcp_only_host(h) {
                debug!("HTTP/3 request for TCP-only host {h}: 421 so the client retries over TCP");
                log_access(&AccessLogEntry {
                    ja3: fingerprint.ja3_hash.as_deref(),
                    ja4: fingerprint.ja4_hash.as_deref(),
                    backend: None,
                    remote_addr,
                    method,
                    path: &path,
                    protocol: "HTTP/3",
                    status: 421,
                    body_size: 0,
                    referer,
                    user_agent,
                    host: Some(h),
                    response_time_ms: start_time
                        .elapsed()
                        .as_millis()
                        .try_into()
                        .unwrap_or(u64::MAX),
                });
                metrics
                    .requests
                    .request_end_full(421, start_time.elapsed(), 0, 0, Some(&path));
                let response = http::Response::builder()
                    .status(http::StatusCode::MISDIRECTED_REQUEST)
                    .server_header(&config)
                    .header(header::ALT_SVC, conn_headers.alt_svc(&config, Some(h)))
                    .body(())?;
                respond_and_finish(&mut stream, response, local_answer).await?;
                return Ok(());
            }
        }

        // Find route first so we can use per-route CORS config
        let route = match config.find_route(host.as_deref(), &path, false) {
            Some(r) => {
                let route_name = r.name.as_deref().unwrap_or("unnamed");
                debug!(
                    "HTTP/3 route matched: {} -> backend {}",
                    route_name, r.backend
                );
                r
            }
            None => {
                // An ordinary not-found, as it is over TCP (http_listener):
                // a visitor at a host's root that serves only some paths, or a
                // scanner trying names, is nothing the operator acts on
                debug!("HTTP/3 no route found for host={:?} path={}", host, path);
                // Log 404 response
                log_access(&AccessLogEntry {
                    ja3: fingerprint.ja3_hash.as_deref(),
                    ja4: fingerprint.ja4_hash.as_deref(),
                    backend: None,
                    remote_addr,
                    method,
                    path: &path,
                    protocol: "HTTP/3",
                    status: 404,
                    // The 404 below is built with `.body(())` — genuinely no body.
                    body_size: 0,
                    referer,
                    user_agent,
                    host: host.as_deref(),
                    response_time_ms: start_time
                        .elapsed()
                        .as_millis()
                        .try_into()
                        .unwrap_or(u64::MAX),
                });
                metrics
                    .requests
                    .request_end_full(404, start_time.elapsed(), 0, 0, Some(&path));
                // Return 404 — include Alt-Svc so tcp_only_hosts origins
                // receive "clear" and the browser stops upgrading to HTTP/3.
                let response = http::Response::builder()
                    .status(http::StatusCode::NOT_FOUND)
                    .server_header(&config)
                    .header(
                        header::ALT_SVC,
                        conn_headers.alt_svc(&config, host.as_deref()),
                    )
                    .body(())?;

                respond_and_finish(&mut stream, response, local_answer).await?;
                return Ok(());
            }
        };

        // Per-route rate limits, applied after route matching exactly as the TCP
        // path does.  This check did not exist here at all, so every
        // `[advanced_rate_limiting.route_limits.*]` block was enforced over
        // HTTP/1.1 and HTTP/2 and skipped over HTTP/3 — a login endpoint pinned
        // to 2 rps was served at the global per-IP rate to any client willing to
        // negotiate h3, which browsers do by default off the Alt-Svc header.
        // The two listeners are separate implementations; a control added to one
        // is not a control until it is added to both.
        if let Some(limit) = config
            .advanced_rate_limiting
            .route_limit_for(route.name.as_deref(), &path)
        {
            let route_ctx = build_context_from_request(
                ip,
                request.headers(),
                &path,
                method,
                fingerprint.ja3_hash.clone(),
                fingerprint.ja4_hash.clone(),
                Some(limit.to_string()),
            );
            // Every verdict, as the TCP path takes them: a blocked key (a
            // blocked fingerprint) is 403 here too, where matching `Limited`
            // alone let it through the route's limit
            let refused = match advanced_rate_limiter.check(&route_ctx).await {
                RateLimitResult::Allowed { .. } => None,
                RateLimitResult::Blocked { reason } => {
                    warn!("HTTP/3 route limit {} refused {}: {}", limit, ip, reason);
                    Some((
                        http::Response::builder().status(http::StatusCode::FORBIDDEN),
                        403,
                    ))
                }
                RateLimitResult::Limited {
                    retry_after_ms,
                    limit,
                    ..
                } => {
                    warn!("HTTP/3 route limit {} exceeded for {}", limit, ip);
                    Some((
                        http::Response::builder()
                            .status(http::StatusCode::TOO_MANY_REQUESTS)
                            .header(
                                "retry-after",
                                crate::rate_limiter::retry_after_secs(retry_after_ms).to_string(),
                            )
                            .header("x-ratelimit-limit", limit.to_string())
                            .header("x-ratelimit-remaining", "0"),
                        429,
                    ))
                }
            };
            if let Some((builder, status)) = refused {
                // The refusal CORS headers every other refusal carries, so a
                // page on an allowed origin reads the status rather than an
                // opaque CORS failure
                let cors = {
                    let sc = security.config.read();
                    crate::security::cors_refusal_headers(
                        &sc.refusal_cors_origins,
                        request
                            .headers()
                            .get("origin")
                            .and_then(|v| v.to_str().ok()),
                    )
                };
                let mut builder = builder.server_header(&config).header(
                    header::ALT_SVC,
                    conn_headers.alt_svc(&config, host.as_deref()),
                );
                for (k, v) in cors {
                    builder = builder.header(k, v);
                }
                respond_and_finish(&mut stream, builder.body(())?, local_answer).await?;
                log_h3_refusal(
                    remote_addr,
                    method,
                    &path,
                    host.as_deref(),
                    referer,
                    user_agent,
                    fingerprint.ja3_hash.as_deref(),
                    fingerprint.ja4_hash.as_deref(),
                    start_time,
                    status,
                );
                metrics
                    .requests
                    .request_end_full(status, start_time.elapsed(), 0, 0, Some(&path));
                return Ok(());
            }
        }

        // Redirect routes, before the CORS preflight below so a preflight to an
        // authenticated route is still answered — the order the TCP path uses.
        // This path had no redirect handling at all, so the six SEO redirects in
        // production answered 308 over TCP and 502 over HTTP/3.
        {
            let query = request
                .uri()
                .query()
                .map(|q| format!("?{}", q))
                .unwrap_or_default();
            if let Some((target, permanent)) =
                crate::route_gate::redirect_target(route, &path, &query)
            {
                let status = if permanent {
                    http::StatusCode::PERMANENT_REDIRECT
                } else {
                    http::StatusCode::TEMPORARY_REDIRECT
                };
                let response = http::Response::builder()
                    .status(status)
                    .header("location", &target)
                    .server_header(&config)
                    .header(
                        header::ALT_SVC,
                        conn_headers.alt_svc(&config, host.as_deref()),
                    )
                    .body(())?;
                let sent = respond_and_finish(&mut stream, response, local_answer).await?;
                metrics.requests.request_end_full(
                    sent.as_u16(),
                    start_time.elapsed(),
                    0,
                    0,
                    Some(&path),
                );
                return Ok(());
            }
        }

        // Handle CORS preflight OPTIONS requests using route.cors
        if request.method() == http::Method::OPTIONS {
            if let Some(ref cors) = route.cors {
                let mut response_builder = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(
                        header::ALT_SVC,
                        conn_headers.alt_svc(&config, host.as_deref()),
                    )
                    .server_header(&config);

                // Access-Control-Allow-Origin — reflect when allow_origins list is set
                let req_origin_str = request
                    .headers()
                    .get("origin")
                    .and_then(|v| v.to_str().ok());
                let resolved_origin = if !cors.allow_origins.is_empty() {
                    req_origin_str
                        .filter(|o| cors.allow_origins.iter().any(|a| a == *o))
                        .map(String::from)
                } else {
                    cors.allow_origin.clone()
                };
                // `Vary: Origin` whenever the answer depends on the request's origin.
                //
                // Required by the Fetch standard, and load-bearing for anything in front of
                // this: without it a cache may hand one origin the header that names
                // another. Set only when reflecting from an allowlist — a fixed
                // `allow_origin` is the same for every caller and needs no Vary.
                if !cors.allow_origins.is_empty() {
                    response_builder = response_builder.header("vary", "Origin");
                }
                if let Some(ref origin) = resolved_origin {
                    response_builder =
                        response_builder.header("access-control-allow-origin", origin);
                }

                // Access-Control-Allow-Methods
                if !cors.allow_methods.is_empty() {
                    let methods = cors.allow_methods.join(", ");
                    response_builder =
                        response_builder.header("access-control-allow-methods", methods);
                }

                // Access-Control-Allow-Headers
                if !cors.allow_headers.is_empty() {
                    let hdrs = cors.allow_headers.join(", ");
                    response_builder =
                        response_builder.header("access-control-allow-headers", hdrs);
                }

                // Access-Control-Allow-Credentials
                if cors.allow_credentials {
                    response_builder =
                        response_builder.header("access-control-allow-credentials", "true");
                }

                // Access-Control-Max-Age
                if cors.max_age > 0 {
                    response_builder =
                        response_builder.header("access-control-max-age", cors.max_age.to_string());
                }

                let response = response_builder.body(())?;
                let sent = respond_and_finish(&mut stream, response, local_answer).await?;
                metrics
                    .requests
                    .request_end_full(sent.as_u16(), start_time.elapsed(), 0, 0, None);
                return Ok(());
            }
            // If no CORS config, fall through to normal handling / backend
        }

        // Per-route gates: 0-RTT policy, the HTTP/1.1 restriction, internal-route
        // mTLS and HMAC proof-of-possession. The SAME implementation the TCP path
        // runs. None of these existed on this path: a route protected by
        // `mtls_required` or an `hmac_secret` was enforced over HTTP/1.1 and
        // HTTP/2 and wide open over HTTP/3.
        {
            // The request target as the client sent it, which is what an HMAC
            // signs (`GateContext::path_and_query`); the canonical path is
            // what routes the request.
            let received = request.uri();
            let path_and_query = received
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or_else(|| received.path());
            let gate_cx = crate::route_gate::GateContext {
                route,
                method,
                path_and_query,
                path: &path,
                headers: request.headers(),
                // Nothing is decoded before the gates over HTTP/3
                verified_content_digest: None,
                client_ip: ip,
                // HTTP/3 by construction, so the HTTP/1.1 gate never fires here.
                is_http11: false,
                is_websocket_upgrade: false,
                is_http3: true,
                zero_rtt_safe_methods: &config.tls.zero_rtt_safe_methods,
                hmac_nonce_store: crate::route_gate::shared_nonce_store(),
            };
            if let crate::route_gate::GateOutcome::Refuse {
                status,
                headers: extra,
            } = crate::route_gate::evaluate(&gate_cx)
            {
                let mut builder = http::Response::builder()
                    .status(status)
                    .server_header(&config)
                    .header(
                        header::ALT_SVC,
                        conn_headers.alt_svc(&config, host.as_deref()),
                    );
                for (k, v) in extra {
                    builder = builder.header(k, v);
                }
                let sent = respond_and_finish(&mut stream, builder.body(())?, local_answer).await?;
                metrics.requests.request_end_full(
                    sent.as_u16(),
                    start_time.elapsed(),
                    0,
                    0,
                    Some(&path),
                );
                return Ok(());
            }
        }

        // Read request body — handle recv_data errors gracefully so a single
        // stream error (e.g. QUIC flow-control exhaustion on large uploads) does
        // not propagate up and kill the entire QUIC connection.
        let mut body = Vec::new();
        // This body's share of the memory request bodies may occupy together,
        // given back when the request is done (see body_budget.rs).
        let mut body_memory = crate::body_budget::Reservation::new();
        // At the pace a body must keep (crate::body_pace), as over TCP: one
        // that falls behind is answered 408 and lets go of the backend slot
        // and the body budget it held
        let pace = crate::body_pace::BodyPace::starting_now(&config.security);
        loop {
            let Ok(part) = pace.next(body.len(), stream.recv_data()).await else {
                log_body_stall(
                    &quic,
                    remote_addr,
                    &path,
                    body.len(),
                    "fell behind its pace",
                );
                log_h3_refusal(
                    remote_addr,
                    method,
                    &path,
                    host.as_deref(),
                    referer,
                    user_agent,
                    fingerprint.ja3_hash.as_deref(),
                    fingerprint.ja4_hash.as_deref(),
                    start_time,
                    408,
                );
                metrics.requests.request_end_full(
                    408,
                    start_time.elapsed(),
                    body.len() as u64,
                    0,
                    Some(&path),
                );
                let response = http::Response::builder()
                    .status(http::StatusCode::REQUEST_TIMEOUT)
                    .server_header(&config)
                    .body(())?;
                respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                return Ok(());
            };
            match part {
                Ok(None) => break, // body fully received
                Ok(Some(mut chunk)) => {
                    if !body_memory.grow(chunk.remaining()) {
                        warn!(
                            "[QUIC/H3] request body from {} refused: body memory budget spent",
                            remote_addr
                        );
                        log_h3_refusal(
                            remote_addr,
                            method,
                            &path,
                            host.as_deref(),
                            referer,
                            user_agent,
                            fingerprint.ja3_hash.as_deref(),
                            fingerprint.ja4_hash.as_deref(),
                            start_time,
                            503,
                        );
                        metrics.requests.request_end_full(
                            503,
                            start_time.elapsed(),
                            body.len() as u64,
                            0,
                            Some(&path),
                        );
                        let response = http::Response::builder()
                            .status(http::StatusCode::SERVICE_UNAVAILABLE)
                            .header("retry-after", "5")
                            .server_header(&config)
                            .body(())?;
                        respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                        return Ok(());
                    }
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        body.extend_from_slice(bytes);
                        chunk.advance(bytes.len());
                    }
                    if body.len() > config.security.max_request_size {
                        log_h3_refusal(
                            remote_addr,
                            method,
                            &path,
                            host.as_deref(),
                            referer,
                            user_agent,
                            fingerprint.ja3_hash.as_deref(),
                            fingerprint.ja4_hash.as_deref(),
                            start_time,
                            413,
                        );
                        metrics.requests.request_end_full(
                            413,
                            start_time.elapsed(),
                            body.len() as u64,
                            0,
                            Some(&path),
                        );
                        let response = http::Response::builder()
                            .status(http::StatusCode::PAYLOAD_TOO_LARGE)
                            .body(())?;

                        respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                        return Ok(());
                    }
                }
                Err(e) => {
                    // The body could not be read. Whose doing it was decides
                    // the status recorded, and whether there is anyone left to
                    // answer; the QUIC connection stays up for other streams.
                    debug!("QUIC recv_data error on {} {}: {}", method, path, e);
                    // Whose doing it was, and whether its stream is still there
                    // to answer on (body_read_failure_status). Recorded as the
                    // server's own 500 until 2026-11-06: every client that
                    // cancelled mid-request, and every connection closed for
                    // breaking HTTP/3, read as a server error.
                    let (status, answerable) = body_read_failure_status(&e);
                    if status.as_u16() == 499 || status == http::StatusCode::REQUEST_TIMEOUT {
                        log_body_stall(
                            &quic,
                            remote_addr,
                            &path,
                            body.len(),
                            &format!("ended ({status})"),
                        );
                    }
                    log_h3_refusal(
                        remote_addr,
                        method,
                        &path,
                        host.as_deref(),
                        referer,
                        user_agent,
                        fingerprint.ja3_hash.as_deref(),
                        fingerprint.ja4_hash.as_deref(),
                        start_time,
                        status.as_u16(),
                    );
                    metrics.requests.request_end_full(
                        status.as_u16(),
                        start_time.elapsed(),
                        body.len() as u64,
                        0,
                        Some(&path),
                    );
                    if answerable {
                        if let Ok(response) = http::Response::builder().status(status).body(()) {
                            let _ = stream.send_response(response).await;
                            let _ = stream.finish().await;
                        }
                    }
                    return Ok(());
                }
            }
        }

        // A signed route's body is held to the digest its signature covered
        // (route_gate), as received, before any content coding is decoded.
        if let Some(digests) =
            crate::route_gate::expected_body_digest(route, request.headers(), false)
        {
            if !digests.matches(&body) {
                warn!(
                    "HTTP/3 {} {}: the body does not match its signed Content-Digest",
                    method, path
                );
                metrics.requests.request_end_full(
                    400,
                    start_time.elapsed(),
                    body.len() as u64,
                    0,
                    Some(&path),
                );
                let response = http::Response::builder()
                    .status(http::StatusCode::BAD_REQUEST)
                    .server_header(&config)
                    .body(())?;
                respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                return Ok(());
            }
        }

        // A body with a content coding is decoded here and forwarded decoded,
        // so what the WAF reads is what the backend receives
        // (request_encoding.rs), as on TCP.
        let mut body_decoded = false;
        if security.waf().is_some_and(|waf| waf.decodes_bodies()) {
            let coding = request
                .headers()
                .get(http::header::CONTENT_ENCODING)
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
            // Decoded within the body budget (request_encoding.rs); the
            // encoded body's share is given back once it is replaced.
            let refused = match crate::request_encoding::decode(
                coding.as_deref(),
                &body,
                config.security.max_request_size,
                &mut body_memory,
            ) {
                Ok(None) => None,
                Ok(Some(decoded)) => {
                    let encoded = std::mem::replace(&mut body, decoded);
                    body_memory.shrink(encoded.len());
                    body_decoded = true;
                    None
                }
                Err(refusal) => Some((
                    refusal.status(),
                    matches!(refusal, crate::request_encoding::Refusal::Unsupported(_)),
                )),
            };
            if let Some((status, unsupported)) = refused {
                log_h3_refusal(
                    remote_addr,
                    method,
                    &path,
                    host.as_deref(),
                    referer,
                    user_agent,
                    fingerprint.ja3_hash.as_deref(),
                    fingerprint.ja4_hash.as_deref(),
                    start_time,
                    status.as_u16(),
                );
                metrics.requests.request_end_full(
                    status.as_u16(),
                    start_time.elapsed(),
                    body.len() as u64,
                    0,
                    Some(&path),
                );
                let mut response = http::Response::builder()
                    .status(status)
                    .server_header(&config);
                if unsupported {
                    response = response.header(
                        http::header::ACCEPT_ENCODING,
                        crate::request_encoding::ACCEPTED,
                    );
                }
                respond_and_finish(&mut stream, response.body(())?, Answer::AnswerFirst).await?;
                return Ok(());
            }
        }
        // The request head the WAF reads with a decoded body: without the
        // coding it no longer has.
        let decoded_head;
        let body_head = if body_decoded {
            let mut h = request.headers().clone();
            h.remove(http::header::CONTENT_ENCODING);
            decoded_head = h;
            &decoded_head
        } else {
            request.headers()
        };

        // WAF body inspection over HTTP/3.
        //
        // The header/path/query pass ran through `security.evaluate()` above
        // with `body: None` — the request body is only available here, once it
        // has been read. The TCP listener buffers and inspects the body the same
        // way; without this, a body-borne attack (SQLi/XXE/prototype pollution
        // in a POST body) was blocked over TCP but sailed through over QUIC,
        // exactly the transport divergence this proxy exists not to have. The
        // whole buffered body is passed by reference, and the engine reads
        // all of it (see waf.max_body_scan_bytes).
        // The body (empty for a request without one) added to what the head
        // scored: the request's one verdict.
        if let Some(pending) = waf_pending.take() {
            // The policy the head pass used, resolved once per request.
            let body_route_policy = route_policy.get_or_insert_with(|| {
                resolve_route_policy(&security, &request, host.as_deref(), &path)
            });
            // The path the head pass scored (security::waf_path), as the TCP
            // listener's body pass scores it
            let body_waf_path = crate::security::waf_path(request.uri().path());
            let body_view = crate::security::SecurityRequestView {
                ip,
                peer_port: Some(remote_addr.port()),
                method,
                path: &body_waf_path,
                query: request.uri().query().unwrap_or(""),
                headers: body_head,
                body: Some(&body),
                version: Some(http::Version::HTTP_3),
                authority: host.as_deref(),
                raw_path: Some(request.uri().path()),
            };
            let decision = security.inspect_rest(pending, &body_view, body_route_policy);
            let body_origin = request
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok());
            let rendering = {
                let sc = security.config.read();
                crate::security::decision_rendering(&decision, body_origin, &sc)
            };
            if let Some(rendering) = rendering {
                warn!(
                    "[QUIC/H3] WAF body decision {:?} for {} {}",
                    decision, ip, path
                );
                log_h3_refusal(
                    remote_addr,
                    method,
                    &path,
                    host.as_deref(),
                    referer,
                    user_agent,
                    fingerprint.ja3_hash.as_deref(),
                    fingerprint.ja4_hash.as_deref(),
                    start_time,
                    rendering.status.as_u16(),
                );
                metrics.requests.request_end_full(
                    rendering.status.as_u16(),
                    start_time.elapsed(),
                    body.len() as u64,
                    0,
                    Some(&path),
                );
                let mut builder = http::Response::builder()
                    .status(rendering.status)
                    .server_header(&config);
                for (k, v) in rendering.headers {
                    builder = builder.header(k, v);
                }
                let response = builder.body(())?;
                respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                return Ok(());
            }
        }

        // RFC 9114 §4.2: HTTP/3 has no Transfer-Encoding; reject malformed
        // requests before consulting the cache or selecting a backend.
        if request
            .headers()
            .contains_key(http::header::TRANSFER_ENCODING)
        {
            metrics
                .requests
                .request_end_full(400, start_time.elapsed(), 0, 0, Some(&path));
            let response = http::Response::builder()
                .status(http::StatusCode::BAD_REQUEST)
                .server_header(&config)
                .header(
                    header::ALT_SVC,
                    conn_headers.alt_svc(&config, host.as_deref()),
                )
                .body(())?;
            respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
            return Ok(());
        }

        // Resolve per-request ID and compression inputs once for both cache hits and misses.
        let request_id =
            crate::request_id::header_name(&config.server.request_id_header).map(|name| {
                let id = crate::request_id::resolve(request.headers(), &name);
                (name, id)
            });
        let comp_req = crate::compression::CompressionRequest::from_parts(
            request.method(),
            &path,
            request.headers(),
            host.as_deref(),
        );

        // Evaluate transport steering only when enabled so cache hits with
        // steering off avoid querying `quic.path_stats` on the hot path.
        let steering = crate::transport_steering::shared();
        let (pool_steering_active, steering_wait) = steering.with_config(|ts_cfg| {
            if !ts_cfg.enabled {
                return (false, None);
            }
            if let Some(pool_cfg) = config.backend_pools.get(&route.backend) {
                let path_telemetry =
                    crate::transport_steering::PathTelemetry::from_quinn_connection(&quic);
                let has_canary = pool_cfg.canary.as_ref().is_some_and(|c| c.enabled)
                    || pool_cfg.servers.iter().any(|s| s.canary);
                let has_affinity = pool_cfg.affinity != crate::config::AffinityMode::None;
                let has_custom_weights = pool_cfg
                    .servers
                    .iter()
                    .any(|s| s.weight != 100 && s.weight != 1);
                let (link, pool_active) = steering.evaluate_path_with_config(
                    ts_cfg,
                    &path_telemetry,
                    &pool_cfg.algorithm,
                    has_canary,
                    has_affinity,
                    has_custom_weights,
                );
                (
                    pool_active,
                    crate::transport_steering::TransportSteering::coalescing_wait_for(ts_cfg, link),
                )
            } else if ts_cfg.coalescing_enabled {
                let path_telemetry =
                    crate::transport_steering::PathTelemetry::from_quinn_connection(&quic);
                let link = path_telemetry.classify(ts_cfg);
                (
                    false,
                    crate::transport_steering::TransportSteering::coalescing_wait_for(ts_cfg, link),
                )
            } else {
                (false, None)
            }
        });

        // Shared response cache lookup (GET / HEAD), using the same lookup and
        // compression pipeline as the TCP listener.
        let cache_plan = cache.plan(
            request.method(),
            request.headers(),
            host.as_deref().unwrap_or(""),
            &path,
            request.uri().query(),
        );
        let leading: Option<crate::cache::Leading> = if let Some(plan) =
            cache_plan.as_ref().filter(|plan| plan.lookup)
        {
            let (cached, leading, coalesced) = cache
                .lookup_response_with_steering(
                    plan,
                    request.method(),
                    &path,
                    request.headers(),
                    steering_wait,
                )
                .await;
            if coalesced && steering_wait.is_some() {
                crate::transport_steering::shared().record_coalesced_request();
            }
            if let Some(mut response) = cached {
                if response
                    .extensions()
                    .get::<crate::cache::StaleWhileRevalidatePending>()
                    .is_some()
                {
                    let listener_port = conn_headers
                        .forwarded_port
                        .to_str()
                        .ok()
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(config.server.udp_port);
                    crate::cache::spawn_stale_revalidation(crate::cache::StaleRevalidationJob {
                        cache: Arc::clone(&cache),
                        cache_key: plan.key.clone(),
                        credentialed: plan.credentialed,
                        method: request.method().clone(),
                        path_with_query: path_with_query.to_string(),
                        request_headers: request.headers().clone(),
                        host: host.as_deref().unwrap_or("").to_string(),
                        client_ip: remote_addr.ip(),
                        listener_port,
                        route: route.clone(),
                        request_id: request_id.clone(),
                        config: Arc::clone(&config),
                        load_balancer: Arc::clone(&load_balancer),
                        security: Arc::clone(&security),
                        transport: crate::cache::RevalidationTransport::H3(Arc::clone(
                            &backend_pool,
                        )),
                    });
                }
                let status = response.status().as_u16();
                debug!(
                    "HTTP/3 cache HIT ({}): {} {}",
                    status, method, path_with_query
                );
                {
                    let h = response.headers_mut();
                    for key in &route.remove_headers {
                        if let Ok(name) = HeaderName::from_bytes(key.as_bytes()) {
                            h.remove(&name);
                        }
                    }
                    super::apply_response_policy_headers_to_map(
                        h,
                        Some(route),
                        &conn_headers.response_headers,
                        conn_headers.server.as_ref(),
                        host.as_deref(),
                        &path,
                    );
                    h.insert(
                        header::ALT_SVC,
                        conn_headers.alt_svc(&config, host.as_deref()),
                    );
                    if let Some((name, id)) = &request_id {
                        h.insert(name.clone(), id.clone());
                    }
                    if config.headers.server_timing_enabled {
                        let processing_time = start_time.elapsed();
                        let server_timing = format!(
                            "proxy;dur={:.2};desc=\"{}\", quic;desc=\"QUIC v1\"",
                            processing_time.as_secs_f64() * 1000.0,
                            config.headers.server_timing_desc.replace('"', "'")
                        );
                        if let Ok(v) = HeaderValue::from_str(&server_timing) {
                            h.insert("server-timing", v);
                        }
                    }
                }
                let response = crate::compression::compress_response(
                    &comp_req,
                    response,
                    &conn_headers.compression,
                )
                .await;
                let body_size = send_h3_response(&mut stream, response).await?;
                let latency = start_time.elapsed();
                metrics.requests.request_end_full(
                    status,
                    latency,
                    body.len() as u64,
                    body_size as u64,
                    Some(&path),
                );
                log_access(&AccessLogEntry {
                    ja3: fingerprint.ja3_hash.as_deref(),
                    ja4: fingerprint.ja4_hash.as_deref(),
                    backend: Some("cache"),
                    remote_addr,
                    method,
                    path: &path,
                    protocol: "HTTP/3",
                    status,
                    body_size,
                    referer,
                    user_agent,
                    host: host.as_deref(),
                    response_time_ms: latency.as_millis().try_into().unwrap_or(u64::MAX),
                });
                let kex_group = handshake.kex_group.as_deref();
                let post_quantum = kex_group.map(|_| handshake.is_post_quantum());
                let ech = (!handshake.ech.is_empty()).then_some(handshake.ech);
                metrics
                    .tls
                    .hndl_posture()
                    .record(&crate::hndl_posture::RequestPostureInput {
                        client_tls: true,
                        kex_group,
                        post_quantum,
                        ech,
                        ja4: fingerprint.ja4_hash.as_deref(),
                        configured_host: route.host.as_deref(),
                        configured_route: Some(
                            route.name.as_deref().unwrap_or(route.backend.as_str()),
                        ),
                        origin_configured_tls_mode: None,
                        origin_connected_leg: None,
                        enforced_refused: false,
                    });
                return Ok(());
            }
            leading
        } else {
            None
        };

        // Pool-aware backend selection on cache miss, matching the TCP listener order.
        let mut pool_slot: Option<crate::load_balancer::ConnectionSlot> = None;
        let mut pool_choice: Option<(Arc<crate::load_balancer::BackendPool>, SelectionContext)> =
            None;
        let (backend, mut canary_cookie_to_set, mut pool_server): (
            Cow<'_, BackendConfig>,
            Option<String>,
            Option<Arc<crate::load_balancer::BackendServer>>,
        ) = {
            if let Some(pool) = load_balancer.get_pool(&route.backend) {
                let ctx = SelectionContext::for_request(
                    &pool,
                    &load_balancer.cookie_config,
                    request.headers(),
                    remote_addr.ip(),
                    &path,
                    host.as_deref().unwrap_or_default(),
                    request.uri().query(),
                );
                let chosen = if pool_steering_active {
                    pool.select_steered(&ctx).await
                } else {
                    pool.select_queued(&ctx).await
                };
                pool_choice = Some((Arc::clone(&pool), ctx));
                match chosen {
                    Some(result) => {
                        let cfg = result.server.backend_config();
                        pool_slot = Some(result.slot);
                        (
                            Cow::Owned(cfg),
                            result.set_canary_cookie,
                            Some(result.server),
                        )
                    }
                    None => {
                        error!("No healthy server available in pool: {}", route.backend);
                        metrics.requests.request_end_full(
                            503,
                            start_time.elapsed(),
                            body.len() as u64,
                            0,
                            Some(&path),
                        );
                        let response = http::Response::builder()
                            .status(http::StatusCode::SERVICE_UNAVAILABLE)
                            .server_header(&config)
                            .body(())?;
                        respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                        return Ok(());
                    }
                }
            } else {
                match config.get_backend(&route.backend) {
                    Some(_) if !security.circuit_allows(&route.backend) => {
                        warn!(
                            "Circuit breaker open for backend '{}', rejecting HTTP/3 request",
                            route.backend
                        );
                        metrics.requests.request_end_full(
                            503,
                            start_time.elapsed(),
                            body.len() as u64,
                            0,
                            Some(&path),
                        );
                        log_h3_refusal(
                            remote_addr,
                            method,
                            &path,
                            host.as_deref(),
                            referer,
                            user_agent,
                            fingerprint.ja3_hash.as_deref(),
                            fingerprint.ja4_hash.as_deref(),
                            start_time,
                            503,
                        );
                        let response = http::Response::builder()
                            .status(http::StatusCode::SERVICE_UNAVAILABLE)
                            .server_header(&config)
                            .body(())?;
                        respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                        return Ok(());
                    }
                    Some(b) => (Cow::Borrowed(b), None, None),
                    None => {
                        error!("Backend not found: {}", route.backend);
                        metrics.requests.request_end_full(
                            502,
                            start_time.elapsed(),
                            body.len() as u64,
                            0,
                            Some(&path),
                        );
                        let response = http::Response::builder()
                            .status(http::StatusCode::BAD_GATEWAY)
                            .server_header(&config)
                            .body(())?;
                        respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                        return Ok(());
                    }
                }
            }
        };

        // Build the header map the backend will receive.
        //
        // A `HeaderMap`, not a `HashMap<String, String>`: this used to allocate
        // two Strings per header on the way in and the forwarding code then
        // re-parsed and re-validated every name to rebuild a `HeaderMap` from
        // them. Cloning a `HeaderName` is cheap and a `HeaderValue` is
        // `Bytes`-backed, so carrying the real type costs no allocations at all.
        let mut headers = HeaderMap::with_capacity(request.headers().len() + 8);
        // The same copy as the TCP listeners'; see its notes on repeated
        // fields, cookie crumbs and Early-Data.
        crate::http_listener::copy_forwardable_headers(request.headers(), &mut headers);
        // A body decoded above goes on as what it now is.
        if body_decoded {
            headers.remove(http::header::CONTENT_ENCODING);
            for digest in ["content-digest", "repr-digest", "content-md5"] {
                headers.remove(digest);
            }
            headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        }
        // The route's own headers after the client's, as on TCP, so a client
        // cannot overwrite one by sending it. They went in first here, and the
        // client's copy replaced them.
        for (name, value) in &route.add_headers {
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.insert(n, v);
            }
        }
        // A route that strips fields from its responses reads them whole
        crate::json_strip::prepare_backend_request(route, &mut headers);

        // The connection-derived headers were established on `request` at entry
        // (see the top of this function) and copied verbatim by the forwarding
        // loop above, so they arrive at the backend already authoritative.
        // Stripping them again here would have discarded the real JA3/JA4 and
        // re-asserted only the subset this block knew about.

        // Forward the resolved request ID after copying client headers so a
        // client's malformed ID cannot survive.
        if let Some((name, id)) = &request_id {
            headers.insert(name.clone(), id.clone());
        }

        // Forward Host header to backend (required for virtual host routing)
        if let Some(ref host_value) = host {
            if let Some(v) = conn_headers.host_value(host_value) {
                headers.insert(header::HOST, v);
            }
        }

        // Forward X-Forwarded headers. The IP is formatted once and shared.
        headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("https"),
        );
        headers.insert(
            HeaderName::from_static("x-forwarded-port"),
            conn_headers.forwarded_port.clone(),
        );
        if let Some(ip_value) = conn_headers.client_ip.clone() {
            headers.insert(HeaderName::from_static("x-forwarded-for"), ip_value.clone());
            headers.insert(HeaderName::from_static("x-real-ip"), ip_value.clone());

            if route.forward_client_identity {
                let header_name = route
                    .client_identity_header
                    .as_deref()
                    .unwrap_or("x-client-ip");
                if let Ok(n) = HeaderName::from_bytes(header_name.as_bytes()) {
                    headers.insert(n, ip_value);
                }
            }
        }

        // Traffic shadowing: fire-and-forget async copy to shadow backend (if configured)
        if let Some(ref shadow_cfg) = route.shadow {
            if !shadow_cfg.backend.is_empty() && shadow_cfg.percent > 0 {
                let roll: u8 = rand::random_range(0..100);
                // A place among the mirrors in flight, shared with TCP's
                let room = (roll < shadow_cfg.percent.min(100))
                    .then(crate::http_listener::shadow_room)
                    .flatten();
                if let Some(room) = room {
                    if let Some(shadow_backend) = config.get_backend(&shadow_cfg.backend).cloned() {
                        // The shadow path still takes the older
                        // `HashMap<String, String>` interface. Converting here
                        // rather than upstream keeps the per-request path on
                        // `HeaderMap`: shadowing is off by default, so this
                        // allocation belongs on this branch.
                        let mut shadow_headers: std::collections::HashMap<String, String> = headers
                            .iter()
                            .filter_map(|(n, v)| {
                                v.to_str()
                                    .ok()
                                    .map(|v| (n.as_str().to_string(), v.to_string()))
                            })
                            .collect();
                        shadow_headers.insert(
                            shadow_cfg.shadow_header.clone(),
                            shadow_cfg.shadow_header_value.clone(),
                        );
                        let shadow_body = body.clone();
                        // Owned here and nowhere else: the spawned task is
                        // `'static`, and shadowing is off by default, so the
                        // allocation belongs on this branch rather than on every
                        // request.
                        let shadow_method = method.to_owned();
                        let shadow_path = path_with_query.clone().into_owned();
                        let shadow_bp = backend_pool.clone();
                        let shadow_timeout_ms = shadow_cfg.timeout_ms;
                        let shadow_log = shadow_cfg.log_responses;
                        let shadow_name = shadow_cfg.backend.clone();
                        tokio::task::spawn(async move {
                            let _room = room;
                            let result = tokio::time::timeout(
                                Duration::from_millis(shadow_timeout_ms),
                                shadow_bp.proxy_http_full(
                                    &shadow_backend,
                                    &shadow_method,
                                    &shadow_path,
                                    shadow_headers,
                                    &shadow_body,
                                ),
                            )
                            .await;
                            match result {
                                Ok(Ok(resp)) if shadow_log => {
                                    info!("H3 Shadow → '{}' status={}", shadow_name, resp.status);
                                }
                                Ok(Ok(_)) => {}
                                Ok(Err(e)) => {
                                    warn!("H3 Shadow error for '{}': {}", shadow_name, e);
                                }
                                Err(_) => {
                                    warn!("H3 Shadow timeout for '{}'", shadow_name);
                                }
                            }
                        });
                    } else {
                        warn!(
                            "H3 Shadow backend '{}' not found in config",
                            shadow_cfg.backend
                        );
                    }
                }
            }
        }

        // A route may raise or lower its backend's timeout for its own traffic
        // (`timeout_override_ms`), on this transport as on TCP, pool members
        // included: the override belongs to the route.
        fn with_route_timeout(
            backend: Cow<'_, BackendConfig>,
            override_ms: Option<u64>,
        ) -> Cow<'_, BackendConfig> {
            match override_ms {
                Some(ms) if ms != backend.timeout_ms => {
                    let mut overridden = backend.into_owned();
                    overridden.timeout_ms = ms;
                    Cow::Owned(overridden)
                }
                _ => backend,
            }
        }
        let mut backend = with_route_timeout(backend, route.timeout_override_ms);

        // Proxy to backend (include query string in path).
        // Use the streaming path for all requests: inspect content-type from response
        // headers to decide whether to pump chunks (SSE) or buffer (everything else).
        // `Bytes::from(Vec)` takes ownership without copying; the clone handed
        // to the forwarder below is then a refcount bump.
        let request_body = Bytes::from(body);
        let request_body_len = request_body.len() as u64;

        let backend_start = std::time::Instant::now();
        // Kept for another member of a pool, should the first be unreachable
        let headers_again = pool_choice.as_ref().map(|_| headers.clone());
        let mut proxied = backend_pool
            .proxy_stream(
                &backend,
                request.method(),
                &path_with_query,
                headers,
                request_body.clone(),
            )
            .await;
        // A pool member that could not be reached was sent nothing of the
        // request: it leaves rotation (its health check puts it back) and the
        // request goes to another member, while the pool has one to offer.
        if let (Some((pool, ctx)), Some(headers_again)) = (&pool_choice, &headers_again) {
            for _ in 1..pool.member_count() {
                let Err(error) = &proxied else { break };
                if !error.is::<crate::proxy::BackendUnreached>() {
                    break;
                }
                if let Some(server) = &pool_server {
                    server.mark_unreachable();
                    load_balancer.record_completion(
                        &route.backend,
                        server,
                        backend_start.elapsed(),
                        false,
                    );
                }
                drop(pool_slot.take());
                let Some(next) = pool.select(ctx).filter(|next| {
                    pool_server
                        .as_ref()
                        .is_none_or(|failed| !Arc::ptr_eq(failed, &next.server))
                }) else {
                    break;
                };
                warn!(
                    "Pool '{}': {} could not be reached ({:#}); sent to {}",
                    route.backend,
                    pool_server.as_ref().map_or("a member", |s| s.id.as_str()),
                    error,
                    next.server.id
                );
                backend = with_route_timeout(
                    Cow::Owned(next.server.backend_config()),
                    route.timeout_override_ms,
                );
                if next.set_canary_cookie.is_some() {
                    canary_cookie_to_set = next.set_canary_cookie;
                }
                pool_slot = Some(next.slot);
                pool_server = Some(next.server);
                proxied = backend_pool
                    .proxy_stream(
                        &backend,
                        request.method(),
                        &path_with_query,
                        headers_again.clone(),
                        request_body.clone(),
                    )
                    .await;
            }
        }
        if let (Err(error), Some(server)) = (&proxied, &pool_server) {
            if error.is::<crate::proxy::BackendUnreached>() {
                server.mark_unreachable();
            }
        }
        // The outcome goes to the pool and the circuit breaker, as it does on TCP.
        let backend_ok = proxied.is_ok();
        {
            let kex_group = handshake.kex_group.as_deref();
            let post_quantum = kex_group.map(|_| handshake.is_post_quantum());
            let ech = (!handshake.ech.is_empty()).then_some(handshake.ech);
            let origin_connected_leg = proxied
                .as_ref()
                .ok()
                .and_then(|(_, _, _, lease)| lease.connection_facts())
                .map(|facts| crate::hndl_posture::OriginLegSecurity::from_upstream_facts(&facts));
            metrics
                .tls
                .hndl_posture()
                .record(&crate::hndl_posture::RequestPostureInput {
                    client_tls: true,
                    kex_group,
                    post_quantum,
                    ech,
                    ja4: fingerprint.ja4_hash.as_deref(),
                    configured_host: route.host.as_deref(),
                    configured_route: Some(route.name.as_deref().unwrap_or(route.backend.as_str())),
                    origin_configured_tls_mode: Some(backend.tls_mode.clone()),
                    origin_connected_leg,
                    enforced_refused: false,
                });
        }
        if let Some(server) = &pool_server {
            match &proxied {
                Ok((status, ..)) => load_balancer.record_response(
                    &route.backend,
                    server,
                    backend_start.elapsed(),
                    status.as_u16(),
                ),
                Err(_) => load_balancer.record_completion(
                    &route.backend,
                    server,
                    backend_start.elapsed(),
                    false,
                ),
            }
        } else {
            security.record_backend_result(&route.backend, backend_ok);
        }
        // A response whose body fails after its head counts against the server.
        let body_failed = || {
            if let Some(server) = &pool_server {
                load_balancer.record_body_failure(&route.backend, server);
            }
        };
        let (stream_status, mut stream_headers, stream_body, backend_lease) = match proxied {
            Ok((status, hdrs, body, lease)) if status.is_server_error() => {
                if let Some(stale) = cache_plan.as_ref().filter(|p| p.lookup).and_then(|p| {
                    cache.lookup_stale_on_error(&p.key, *request.method() == http::Method::HEAD)
                }) {
                    let _ = send_h3_response(&mut stream, stale).await?;
                    return Ok(());
                }
                (status, hdrs, body, lease)
            }
            Ok(r) => r,
            Err(e) => {
                if let Some(stale) = cache_plan.as_ref().filter(|p| p.lookup).and_then(|p| {
                    cache.lookup_stale_on_error(&p.key, *request.method() == http::Method::HEAD)
                }) {
                    let _ = send_h3_response(&mut stream, stale).await?;
                    return Ok(());
                }
                // A failed backend request is answered, not dropped. The `?`
                // here reset the stream with no final response at all, so a
                // client saw nothing — or only the 103 sent ahead of it —
                // where HTTP/1.1 and HTTP/2 answer 502.
                let status = if e.is::<crate::proxy::BackendTimeout>() {
                    http::StatusCode::GATEWAY_TIMEOUT
                } else {
                    http::StatusCode::BAD_GATEWAY
                };
                error!(
                    "HTTP/3 backend request to '{}' failed: {:#}",
                    route.backend, e
                );
                metrics.requests.request_end_full(
                    status.as_u16(),
                    start_time.elapsed(),
                    request_body_len,
                    0,
                    Some(&path),
                );
                log_access(&AccessLogEntry {
                    ja3: fingerprint.ja3_hash.as_deref(),
                    ja4: fingerprint.ja4_hash.as_deref(),
                    backend: Some(route.backend.as_str()),
                    remote_addr,
                    method,
                    path: &path,
                    protocol: "HTTP/3",
                    status: status.as_u16(),
                    body_size: 0,
                    referer,
                    user_agent,
                    host: host.as_deref(),
                    response_time_ms: start_time
                        .elapsed()
                        .as_millis()
                        .try_into()
                        .unwrap_or(u64::MAX),
                });
                let response = http::Response::builder()
                    .status(status)
                    .server_header(&config)
                    .body(())?;
                respond_and_finish(&mut stream, response, Answer::AnswerFirst).await?;
                return Ok(());
            }
        };

        // The route's Set-Cookie policy, before anything forwards or caches a
        // header: the same method the TCP paths call, so the transports agree.
        route.apply_set_cookie_policy(&mut stream_headers);
        crate::proxy::upgrade_backend_location(&mut stream_headers);
        // routes.remove_headers, as on the TCP path: HTTP/3 forwards only an
        // allowlist, but a listed header on that allowlist (cache-control,
        // vary, ...) used to reach HTTP/3 clients regardless.
        for key in &route.remove_headers {
            if let Ok(name) = HeaderName::from_bytes(key.as_bytes()) {
                stream_headers.remove(&name);
            }
        }

        let is_sse = stream_headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/event-stream"));

        // SSE fast path: send headers immediately, then pump body frames as they arrive.
        if is_sse {
            drop(pool_slot.take());
            let mut sse_builder = http::Response::builder().status(stream_status);
            // The origin's headers as the other responses forward them: no
            // length (an event stream has none), this listener's own Alt-Svc,
            // the origin's Server only where none is configured, and no
            // connection-specific field, which makes an HTTP/3 response
            // malformed (RFC 9114 section 4.2: Connection, Keep-Alive and the
            // rest of proxy::HOP_BY_HOP)
            for (name, value) in &stream_headers {
                let forwarded = match name.as_str() {
                    "content-length" | "alt-svc" => false,
                    "server" => config.server.server_header.is_empty(),
                    other => !crate::proxy::HOP_BY_HOP.contains(&other),
                };
                if forwarded {
                    sse_builder = sse_builder.header(name, value);
                }
            }
            sse_builder = sse_builder.header("cache-control", "no-cache");
            if let Some((name, id)) = &request_id {
                sse_builder = sse_builder.header(name, id);
            }
            sse_builder = sse_builder.header(
                header::ALT_SVC,
                conn_headers.alt_svc(&config, host.as_deref()),
            );
            // CORS headers must be present on the streamed response itself, not
            // just the preflight — otherwise browsers block the SSE fetch with
            // "No 'Access-Control-Allow-Origin' header". The non-SSE path adds
            // these below; the SSE fast path must do the same.
            if let Some(ref cors) = route.cors {
                let req_origin = request
                    .headers()
                    .get("origin")
                    .and_then(|v| v.to_str().ok());
                sse_builder = add_cors_headers_to_builder(sse_builder, cors, req_origin);
            }
            // The route's overrides and the security headers, as on every
            // other response (and the configured Server)
            sse_builder = super::apply_response_policy_headers(
                sse_builder,
                Some(route),
                &conn_headers.response_headers,
                conn_headers.server.as_ref(),
                host.as_deref(),
                &path,
            );
            stream.send_response(sse_builder.body(())?).await?;

            let mut body_stream = stream_body;
            // Counted as it is written: this loop is the only place these bytes
            // pass through, so the access log can report what was actually sent
            // instead of the 0 a streamed response used to record.
            let mut sse_bytes = 0usize;
            // The backend connection goes back to the pool only if the event
            // stream reached its end; one that failed part-way is closed.
            let mut sse_complete = false;
            loop {
                match body_stream.frame().await {
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref() {
                            if !data.is_empty() {
                                sse_bytes += data.len();
                                stream.send_data(data.clone()).await?;
                            }
                        }
                    }
                    Some(Err(_)) => {
                        body_failed();
                        break;
                    }
                    None => {
                        sse_complete = true;
                        break;
                    }
                }
            }
            if sse_complete {
                backend_lease.release();
                stream.finish().await?;
            } else {
                // The event stream failed part-way: a FIN would tell the client
                // it had ended. Reset with H3_REQUEST_CANCELLED, as a response
                // abandoned after partial processing (RFC 9114 section 4.1.1)
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }

            metrics.requests.request_end_full(
                stream_status.as_u16(),
                start_time.elapsed(),
                request_body_len,
                0,
                Some(&path),
            );
            log_access(&AccessLogEntry {
                ja3: fingerprint.ja3_hash.as_deref(),
                ja4: fingerprint.ja4_hash.as_deref(),
                backend: Some(route.backend.as_str()),
                remote_addr,
                method,
                path: &path,
                protocol: "HTTP/3",
                status: stream_status.as_u16(),
                body_size: sse_bytes,
                referer,
                user_agent,
                host: host.as_deref(),
                response_time_ms: start_time
                    .elapsed()
                    .as_millis()
                    .try_into()
                    .unwrap_or(u64::MAX),
            });
            return Ok(());
        }

        // Build the response body using the same ReleaseOnEnd + HeldBody streaming
        // wrapper as the TCP listener, then pass it through the shared cache and
        // compression pipeline.
        let strip_json = method != "HEAD" && crate::json_strip::applies(route, &stream_headers);
        let response_body: axum::body::Body = if method == "HEAD" {
            let _ = stream_body.collect().await.map_err(|e| {
                body_failed();
                anyhow::anyhow!("Failed to read response body: {}", e)
            })?;
            backend_lease.release();
            axum::body::Body::empty()
        } else if strip_json {
            let whole = http_body_util::Limited::new(stream_body, crate::json_strip::MAX_BYTES)
                .collect()
                .await
                .map_err(|e| {
                    body_failed();
                    anyhow::anyhow!("Failed to read a response body to strip: {}", e)
                })?
                .to_bytes();
            backend_lease.release();
            let stripped = crate::json_strip::strip(
                whole,
                &route.strip_response_json_fields,
                &mut stream_headers,
            )
            .map_err(|_| {
                anyhow::anyhow!(
                    "A response to strip fields from does not decode as its Content-Encoding says"
                )
            })?;
            axum::body::Body::from(stripped)
        } else {
            let leased = crate::backend_client::ReleaseOnEnd::new(stream_body, backend_lease);
            axum::body::Body::new(crate::http_listener::HeldBody {
                body: axum::body::Body::new(leased),
                slot: pool_slot.take(),
                on_failure: pool_server
                    .clone()
                    .map(|server| (Arc::clone(&load_balancer), route.backend.clone(), server)),
            })
        };

        let mut response_builder = http::Response::builder().status(stream_status);
        if let Some(h) = response_builder.headers_mut() {
            h.reserve(stream_headers.len() + conn_headers.response_headers.len() + 8);
        }
        for (name, value) in &stream_headers {
            let forwarded = match name.as_str() {
                "alt-svc" => false,
                "server" => config.server.server_header.is_empty(),
                other => !crate::proxy::HOP_BY_HOP.contains(&other),
            };
            if forwarded {
                response_builder = response_builder.header(name, value);
            }
        }
        if let Some(ref cookie_header) = canary_cookie_to_set {
            response_builder = response_builder.header("set-cookie", cookie_header.as_str());
        }
        if let Some(ref cors) = route.cors {
            let req_origin = request
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok());
            response_builder = add_cors_headers_to_builder(response_builder, cors, req_origin);
        }
        if let Some(h) = response_builder.headers_mut() {
            for (key, value) in &route.headers_override {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(key.as_bytes()),
                    HeaderValue::from_str(value),
                ) {
                    h.insert(name, val);
                }
            }
            if route.stripe_compatibility {
                h.remove("cross-origin-embedder-policy");
                h.remove("cross-origin-opener-policy");
            }
            if let Some(server) = &conn_headers.server {
                h.insert(header::SERVER, server.clone());
            }
            if let Some((name, id)) = &request_id {
                h.insert(name.clone(), id.clone());
            }
        }
        let response = response_builder.body(response_body)?;

        // Store cacheable GET responses through the same store_or_stream path as TCP
        // (emitting x-cache: MISS and decoding backend-compressed entries to identity).
        let mut response = match &cache_plan {
            Some(plan) if method == "GET" && !strip_json => {
                let (parts, body) = response.into_parts();
                cache
                    .store_or_stream_for_listener(
                        plan,
                        request_id.as_ref().map(|(name, _)| name),
                        parts,
                        body,
                        Some(&config.compression),
                    )
                    .await
            }
            _ => response,
        };
        // Wake coalesced waiters immediately once the response has been stored.
        drop(leading);

        // Apply security headers, Alt-Svc, and Server-Timing outside cache storage.
        {
            let h = response.headers_mut();
            let owned = crate::http_listener::layers::RouteOwnedHeaders::of(route);
            conn_headers.response_headers.apply(
                h,
                conn_headers
                    .response_headers
                    .is_addin(host.as_deref(), &path),
                (!owned.is_empty()).then_some(&owned),
            );
            h.insert(
                header::ALT_SVC,
                conn_headers.alt_svc(&config, host.as_deref()),
            );
            if config.headers.server_timing_enabled {
                let processing_time = start_time.elapsed();
                let server_timing = format!(
                    "proxy;dur={:.2};desc=\"{}\", quic;desc=\"QUIC v1\"",
                    processing_time.as_secs_f64() * 1000.0,
                    config.headers.server_timing_desc.replace('"', "'")
                );
                if let Ok(v) = HeaderValue::from_str(&server_timing) {
                    h.insert("server-timing", v);
                }
            }
        }

        // Compress or re-encode using the shared TCP/HTTP/3 compression pipeline.
        let response =
            crate::compression::compress_response(&comp_req, response, &conn_headers.compression)
                .await;
        let response_status = response.status().as_u16();
        let body_size = send_h3_response(&mut stream, response).await?;

        // Record metrics
        let latency = start_time.elapsed();
        metrics.requests.request_end_full(
            response_status,
            latency,
            request_body_len,
            body_size as u64,
            Some(&path),
        );

        // Log successful response
        log_access(&AccessLogEntry {
            ja3: fingerprint.ja3_hash.as_deref(),
            ja4: fingerprint.ja4_hash.as_deref(),
            backend: Some(route.backend.as_str()),
            remote_addr,
            method,
            path: &path,
            protocol: "HTTP/3",
            status: response_status,
            body_size,
            referer,
            user_agent,
            host: host.as_deref(),
            response_time_ms: latency.as_millis().try_into().unwrap_or(u64::MAX),
        });

        Ok(())
    }
}

/// Write the access-log line for a response the proxy refuses on its own —
/// rate limit, block, WAF, oversize body — which never reaches the logging
/// in the proxied path. These were missing from the log entirely on HTTP/3,
/// so the responses an operator most needs to see were the ones not there.
#[expect(clippy::too_many_arguments)]
fn log_h3_refusal(
    remote_addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    host: Option<&str>,
    referer: Option<&str>,
    user_agent: Option<&str>,
    ja3: Option<&str>,
    ja4: Option<&str>,
    start: std::time::Instant,
    status: u16,
) {
    log_access(&AccessLogEntry {
        remote_addr,
        method,
        path,
        protocol: "HTTP/3",
        status,
        body_size: 0,
        referer,
        user_agent,
        host,
        response_time_ms: start.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        ja3,
        ja4,
        backend: None,
    });
}

/// The status a request whose body could not be read is recorded with, and
/// whether there is anyone left to answer.
///
/// - The client reset its request stream, cancelled it, or its connection
///   closed: 499 (client closed request; nginx's code, which the access log
///   readers use). Not answered.
/// - The connection timed out waiting for the client: 408. Not answered.
/// - The client's stream broke HTTP/3's framing or its message rules (a body
///   that does not add up to its content-length, RFC 9114 section 4.1.2, a
///   frame where none may be, a request that ends before it is complete): 400,
///   which section 4.1.2 lets a server send before closing the stream.
/// - This side closed the connection because the client broke HTTP/3 or QPACK
///   on it (settings late or twice, a push stream from a client, a second
///   control stream, a frame on the wrong stream): 400, not answered, since
///   the connection is gone. These were the server's 500s, one for every
///   conformance probe of that kind.
/// - This side was closing the connection gracefully (a shutdown or reload):
///   503, not answered.
/// - Anything else raised on this side: 500.
fn body_read_failure_status(e: &h3::error::StreamError) -> (http::StatusCode, bool) {
    use h3::error::{ConnectionError, LocalError, StreamError};
    match e {
        // Its variants are non-exhaustive outside h3: matched as structs, with `..`
        StreamError::RemoteTerminate { .. } => (client_closed_request(), false),
        StreamError::ConnectionError {
            0: ConnectionError::Remote { .. },
            ..
        } => (client_closed_request(), false),
        StreamError::ConnectionError {
            0: ConnectionError::Timeout { .. },
            ..
        } => (http::StatusCode::REQUEST_TIMEOUT, false),
        StreamError::ConnectionError {
            0:
                ConnectionError::Local {
                    error: LocalError::Application { code, .. },
                    ..
                },
            ..
        } if client_protocol_error(code) => (http::StatusCode::BAD_REQUEST, false),
        StreamError::ConnectionError {
            0:
                ConnectionError::Local {
                    error: LocalError::Closing { .. },
                    ..
                },
            ..
        } => (http::StatusCode::SERVICE_UNAVAILABLE, false),
        StreamError::StreamError { code, .. } if *code == h3::error::Code::H3_REQUEST_CANCELLED => {
            (client_closed_request(), false)
        }
        StreamError::StreamError { code, .. } if client_protocol_error(code) => {
            (http::StatusCode::BAD_REQUEST, true)
        }
        _ => (http::StatusCode::INTERNAL_SERVER_ERROR, true),
    }
}

/// An HTTP/3 or QPACK error code that names something the peer did wrong
/// (RFC 9114 section 8.1, RFC 9204 section 6), as opposed to this side's own
/// failure (H3_INTERNAL_ERROR, H3_EXCESSIVE_LOAD) or a neutral close
fn client_protocol_error(code: &h3::error::Code) -> bool {
    use h3::error::Code;
    [
        Code::H3_GENERAL_PROTOCOL_ERROR,
        Code::H3_STREAM_CREATION_ERROR,
        Code::H3_CLOSED_CRITICAL_STREAM,
        Code::H3_FRAME_UNEXPECTED,
        Code::H3_FRAME_ERROR,
        Code::H3_ID_ERROR,
        Code::H3_SETTINGS_ERROR,
        Code::H3_MISSING_SETTINGS,
        Code::H3_REQUEST_INCOMPLETE,
        Code::H3_MESSAGE_ERROR,
        Code::QPACK_DECOMPRESSION_FAILED,
        Code::QPACK_ENCODER_STREAM_ERROR,
        Code::QPACK_DECODER_STREAM_ERROR,
    ]
    .contains(code)
}

/// A request body that stopped arriving: it fell behind its pace (408), or
/// the client gave up on it (499) or the connection timed out (408). Its
/// connection's QUIC state is logged, the evidence the next one leaves:
/// about one HTTP/3 upload in thirty to pqpdf.com ended so while HTTP/2's
/// did not (2026-12-05 to 12-12), one having delivered about 10 KB in 40 s.
/// Whether the client was waiting on this side's flow control
/// (`*_blocked` frames received), on acknowledgements (what it asked of them
/// with ACK_FREQUENCY and IMMEDIATE_ACK, what was sent), or on a path that
/// lost its packets, is in these counts.
fn log_body_stall(
    quic: &quinn::Connection,
    remote_addr: SocketAddr,
    path: &str,
    received: usize,
    how: &str,
) {
    let s = quic.stats();
    let p = quic.path_stats(quinn::PathId::ZERO).unwrap_or_default();
    info!(
        "HTTP/3 request body from {} for {} {} after {} bytes: rtt={:?} cwnd={} mtu={} \
         rx_datagrams={} rx_bytes={} lost_packets={} congestion_events={} \
         acks_sent={} max_data_sent={} max_stream_data_sent={} \
         data_blocked_rx={} stream_data_blocked_rx={} ack_frequency_rx={} immediate_ack_rx={} \
         path_challenge_rx={} path_abandon_rx={}",
        remote_addr,
        path,
        how,
        received,
        p.rtt,
        p.cwnd,
        p.current_mtu,
        s.udp_rx.datagrams,
        s.udp_rx.bytes,
        s.lost_packets,
        p.congestion_events,
        s.frame_tx.acks + s.frame_tx.path_acks,
        s.frame_tx.max_data,
        s.frame_tx.max_stream_data,
        s.frame_rx.data_blocked,
        s.frame_rx.stream_data_blocked,
        s.frame_rx.ack_frequency,
        s.frame_rx.immediate_ack,
        s.frame_rx.path_challenge,
        s.frame_rx.path_abandon,
    );
}

/// 499, "client closed request": not a registered status, so built from its
/// number (within 100-999, which `from_u16` accepts; the fallback is unreachable)
fn client_closed_request() -> http::StatusCode {
    http::StatusCode::from_u16(499).unwrap_or(http::StatusCode::BAD_REQUEST)
}
