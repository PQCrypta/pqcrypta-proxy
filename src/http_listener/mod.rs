// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HTTP/1.1 and HTTP/2 reverse proxy with TLS termination, re-encryption, and passthrough
//!
//! This module provides a comprehensive TCP-based HTTP listener that supports:
//! - **TLS Terminate**: Decrypt at proxy, plain HTTP to backend (default)
//! - **TLS Re-encrypt**: Decrypt at proxy, re-encrypt HTTPS to backend
//! - **TLS Passthrough**: SNI-based routing without decryption
//! - Full HTTP/1.1 and HTTP/2 reverse proxy
//! - Alt-Svc advertisement for HTTP/3 and WebTransport
//! - Security headers injection
//! - CORS handling
//! - **PQC hybrid key exchange** via OpenSSL 3.5+ with native ML-KEM support
//!
//! ## TLS Backend Options
//!
//! - **OpenSSL 3.5+** (default when `pqc` feature enabled): Native ML-KEM support with
//!   multiple hybrid modes (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024),
//!   hardware acceleration, and broader algorithm choices
//! - **rustls-post-quantum** (fallback): Pure Rust implementation with X25519MLKEM768 hybrid

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Body returned when no route matches. Named so the access log can report its
/// length without the literal drifting from the response.
const NO_ROUTE_BODY: &str = "Not Found";
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use bytes;

use axum::{
    body::Body,
    extract::{ConnectInfo, FromRequestParts, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri},
    middleware,
    response::{IntoResponse, Redirect, Response},
    Router,
};
use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use request_host::RequestHost;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tower::ServiceExt;
use tracing::{debug, error, info, trace, warn};

use crate::tls_acceptor::FingerprintingTlsAcceptor;

#[cfg(feature = "pqc")]
use crate::pqc_tls::{openssl_pqc, PqcTlsProvider};

use crate::access_logger::{log_access, AccessLogEntry};
use crate::backend_client::BackendClient;
use crate::compression::{compression_middleware, CompressionState};
use crate::config::{BackendConfig, ProxyConfig, ShadowConfig, TlsMode};
use crate::fingerprint::{
    fingerprint_middleware, FingerprintExtractor, FingerprintMiddlewareState,
};
use crate::http3_features::{http3_features_middleware, Http3FeaturesState};
use crate::load_balancer::{LoadBalancer, SelectionContext};
use crate::metrics::{ConnectionProtocol, MetricsRegistry};
use crate::rate_limiter::{build_context_from_request, AdvancedRateLimiter, RateLimitResult};
use crate::security::{security_middleware, SecurityState};

mod backend_tls;
mod cors;
mod request_host;
// Shared with the HTTP/3 path: the security headers (layers::ResponseHeaderSet)
pub(crate) mod layers;
pub mod passthrough;
pub(crate) mod proxy_protocol;
mod speedtest_tcp;
mod tls_config;
mod websocket;

pub(crate) use layers::build_alt_svc_header_with_override;

pub use backend_tls::{backend_client_config, create_backend_tls_connector};

use cors::{add_cors_headers, handle_cors_preflight, is_mobile_user_agent};
use layers::{
    advanced_rate_limit_middleware, alt_svc_middleware, security_headers_middleware,
    trace_context_middleware,
};
use speedtest_tcp::{tcp_upload_cors_preflight, tcp_upload_measure_handler};
#[cfg(feature = "pqc")]
use tls_config::EarlyOpensslAcceptor;
use tls_config::{
    build_rustls_server_config, private_resolver, EarlyRustlsAcceptor, ALPN_H2_HTTP11, ALPN_HTTP11,
};
use websocket::handle_websocket_tunnel;

/// HTTP listener state
#[derive(Clone)]
pub struct HttpListenerState {
    pub config: Arc<ProxyConfig>,
    pub port: u16,
    /// `alt-svc` and `x-webtransport-port`, built once at startup.
    ///
    /// Both are a function of `port` and `config.server.additional_ports`, so
    /// they cannot change while the listener is alive — but they were being
    /// rebuilt on every single response: a `Vec`, one `format!` per advertised
    /// port, a `join`, and then a `HeaderValue::from_str` to parse the result
    /// back, plus a second `to_string` + parse for the port header. Cloning a
    /// `HeaderValue` is a refcount bump on its backing `Bytes`, so holding the
    /// finished values costs nothing per request.
    ///
    /// Note this is deliberately NOT `SecurityState::alt_svc_header`, which is
    /// built from `config.server.udp_port`; this one advertises `port`, the
    /// port this listener actually terminates.
    pub alt_svc_value: Option<HeaderValue>,
    pub webtransport_port_value: HeaderValue,
    /// `[headers]`, validated once at startup.
    pub(crate) response_headers: Arc<layers::ResponseHeaderSet>,
    /// `server.server_header`; `None` passes the backend's `Server` through.
    pub server_header_value: Option<HeaderValue>,
    // Behind `Arc` for the same reason as `security`: axum clones the state per
    // request, and hyper's `Client::clone` copies its config, its HTTP/1 and
    // HTTP/2 builders and its connector — real struct copies, not refcounts.
    // Three of them per request came to 7.4 % of CPU in the profile.
    /// Pooled HTTP/1.1 connections to the backends, plain and TLS, honouring
    /// each backend's TLS settings and `disable_pooling`; see
    /// [`crate::backend_client`]. One client where there were three: plain,
    /// HTTPS with native roots only, and unpooled.
    pub backend_client: Arc<BackendClient<Body>>,
    /// Behind an `Arc` because axum clones the whole `State<T>` for every
    /// request, and `SecurityState` holds 19 `Arc` fields — so cloning it by
    /// value cost 19 atomic increments and 19 decrements per request, on cache
    /// lines shared by every worker thread. A profile under load attributed
    /// **32 % of all CPU** to exactly that: 16.7 % in `drop_glue::<SecurityState>`
    /// and 15.7 % in its `clone`. One `Arc` makes it one increment and one
    /// decrement. Every other field here was already `Arc` for this reason;
    /// this one was the exception.
    pub security: Arc<SecurityState>,
    /// Fingerprint extractor for TLS client identification
    pub fingerprint: Arc<FingerprintExtractor>,
    pub load_balancer: Arc<LoadBalancer>,
    /// The process's response cache, consulted once a request has passed its
    /// route's gates.
    pub cache: Arc<crate::cache::ResponseCache>,
    /// Metrics registry for request tracking
    pub metrics: Arc<MetricsRegistry>,
    /// Nonce store for per-route HMAC replay protection (shared across all routes).
    /// Rate limiter for per-route secondary rate limit checks.
    pub rate_limiter: Arc<AdvancedRateLimiter>,
    /// Client conformance suite, when enabled. Serves its own vhost's
    /// catalogue, sessions, reports and badge; the tests themselves live on
    /// their own UDP ports.
    pub conformance: Option<Arc<crate::conformance::Conformance>>,
}

// ============================================================================
// Request dispatch
// ============================================================================
// Every request used to go through an `axum::Router`. A Router matches the path
// and then hands the caller a *clone* of the matched endpoint, and that clone is
// not a refcount bump: `Route` wraps a `BoxCloneService`, so cloning it heap-
// allocates, and the `MethodRouter` behind a named route is boxed again. An
// HTTP/2 profile put 4.21% in `Route::clone`, 1.07% in `BoxedIntoRoute::clone`
// and 1.03% in `MethodRouter` drop glue — 6.3% of CPU rebuilding a routing table
// that has exactly one named entry in it.
//
// `ProxyDispatch` is that table written out longhand: one path comparison, then
// the proxy handler. Cloning it is an `Arc` bump. The middleware stack around it
// is unchanged, and so is what the client sees — including the 405 that axum's
// `MethodRouter` returned for a method the named route does not register.

/// The one path that is not proxied.
const TCP_UPLOAD_PATH: &str = "/speedtest/tcp-upload-stream";

/// The router replacement: the speedtest upload endpoint, or the proxy.
#[derive(Clone)]
struct ProxyDispatch {
    state: Arc<HttpListenerState>,
}

impl tower::Service<Request<Body>> for ProxyDispatch {
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let state = self.state.clone();
        Box::pin(async move { Ok(dispatch(state, req).await) })
    }
}

/// The accepting side of every `axum_server` TCP listener: `TCP_NODELAY` when
/// configured, and the PROXY protocol header from a trusted load balancer.
///
/// A peer in `server.proxy_protocol_trusted` must open with a PROXY header,
/// v1 or v2 — as with HAProxy's `accept-proxy`, a connection without one is
/// refused — and the address it names becomes the client address everywhere
/// downstream. Any other peer is never parsed for one, so a client cannot
/// claim an address by sending a header of its own.
#[derive(Clone)]
pub(crate) struct TcpAcceptor {
    nodelay: bool,
    proxy_trusted: Arc<[ipnet::IpNet]>,
    proxy_timeout: std::time::Duration,
    /// Who is outside the per-address connection limit besides a load
    /// balancer in front (`SecurityState::is_limit_exempt`: trusted
    /// addresses and `security.pentest_bypass_ips`, as last reloaded)
    security: SecurityState,
    /// `server.max_idle_timeout_secs`, for the socket's keep-alive probes
    idle: std::time::Duration,
    /// `tls.handshake_timeout_secs`: how long the ClientHello may take, when
    /// it is peeked for TLS passthrough
    handshake: std::time::Duration,
}

impl TcpAcceptor {
    fn new(config: &ProxyConfig, security: &SecurityState) -> Self {
        Self {
            nodelay: config.server.tcp_nodelay,
            proxy_trusted: config.server.proxy_protocol_trusted.clone().into(),
            proxy_timeout: std::time::Duration::from_millis(
                config.server.proxy_protocol_timeout_ms,
            ),
            security: security.clone(),
            idle: idle_time(config),
            handshake: std::time::Duration::from_secs(config.tls.handshake_timeout_secs.max(1)),
        }
    }
}

/// `server.max_idle_timeout_secs`: how long a connection may have nothing in
/// flight, and how long a request head may take to arrive.
fn idle_time(config: &ProxyConfig) -> std::time::Duration {
    std::time::Duration::from_secs(config.server.max_idle_timeout_secs.max(1))
}

/// The client address a PROXY header supplied, carried on each request of the
/// connection until [`BodyShim`] makes it the `ConnectInfo`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxiedPeer(pub(crate) SocketAddr);

/// Tags every request on one connection with its [`ProxiedPeer`].
#[derive(Clone)]
pub(crate) struct ProxiedPeerService<S> {
    inner: S,
    peer: Option<SocketAddr>,
    /// The connection's place under the connection limits: the service is
    /// the connection's own, so its last copy goes when the connection does,
    /// and a tunnel opened from one of its requests holds one of its own.
    slot: Arc<crate::conn_limits::ConnectionSlot>,
}

impl<S, B> tower::Service<Request<B>> for ProxiedPeerService<S>
where
    S: tower::Service<Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        if let Some(peer) = self.peer {
            req.extensions_mut().insert(ProxiedPeer(peer));
        }
        req.extensions_mut()
            .insert(crate::conn_limits::HeldSlot(Arc::clone(&self.slot)));
        self.inner.call(req)
    }
}

/// A client connection's socket, and the client a trusted load balancer's
/// PROXY header named for it ([`proxied_peer`]), where it named one: what
/// the TLS stream carries up to where the handshake's facts are read, so
/// they are the client's.
pub(crate) struct PeerStream {
    inner: TcpStream,
    proxied: Option<SocketAddr>,
}

impl tokio::io::AsyncRead for PeerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PeerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The client a transport is for, where a PROXY header named one.
pub(crate) trait ClientPeer {
    fn client_peer(&self) -> Option<SocketAddr> {
        None
    }
}

impl ClientPeer for TcpStream {}

impl PeerStream {
    /// The socket, for what reads it before TLS does (the ClientHello peek)
    pub(crate) fn tcp(&self) -> &TcpStream {
        &self.inner
    }
}

impl ClientPeer for PeerStream {
    fn client_peer(&self) -> Option<SocketAddr> {
        self.proxied
    }
}

/// What a TLS stream reports once its handshake is done.
pub(crate) trait HandshakeSource {
    /// The client a trusted load balancer's PROXY header named for this
    /// connection, where it named one.
    fn proxied_peer(&self) -> Option<SocketAddr> {
        None
    }
    fn handshake_facts(&self) -> crate::tls_acceptor::HandshakeFacts;
    fn client_cert_present(&self) -> bool;
    /// Complete by the time a stream is returned, unless it serves early data.
    fn handshake_done(&self) -> crate::early_data::HandshakeDone {
        crate::early_data::HandshakeDone::completed()
    }
}

impl<T> HandshakeSource for crate::early_data::EarlyRustls<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ClientPeer,
{
    fn proxied_peer(&self) -> Option<SocketAddr> {
        self.io.client_peer()
    }
    fn handshake_facts(&self) -> crate::tls_acceptor::HandshakeFacts {
        crate::tls_acceptor::HandshakeFacts::from_connection(self.connection())
    }
    fn client_cert_present(&self) -> bool {
        self.connection()
            .peer_certificates()
            .is_some_and(|c| !c.is_empty())
    }
    fn handshake_done(&self) -> crate::early_data::HandshakeDone {
        crate::early_data::EarlyRustls::handshake_done(self)
    }
}

#[cfg(feature = "pqc")]
impl<T> HandshakeSource for crate::early_data::EarlyOpenssl<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ClientPeer,
{
    fn proxied_peer(&self) -> Option<SocketAddr> {
        self.inner.get_ref().client_peer()
    }
    fn handshake_facts(&self) -> crate::tls_acceptor::HandshakeFacts {
        pqc_handshake_facts(self.ssl())
    }
    fn client_cert_present(&self) -> bool {
        self.ssl().peer_certificate().is_some()
    }
    fn handshake_done(&self) -> crate::early_data::HandshakeDone {
        crate::early_data::EarlyOpenssl::handshake_done(self)
    }
}

impl<T: ClientPeer> HandshakeSource for tokio_rustls::server::TlsStream<T> {
    fn proxied_peer(&self) -> Option<SocketAddr> {
        self.get_ref().0.client_peer()
    }
    fn handshake_facts(&self) -> crate::tls_acceptor::HandshakeFacts {
        crate::tls_acceptor::HandshakeFacts::from_connection(self.get_ref().1)
    }
    fn client_cert_present(&self) -> bool {
        self.get_ref()
            .1
            .peer_certificates()
            .is_some_and(|c| !c.is_empty())
    }
}

#[cfg(feature = "pqc")]
impl<T: ClientPeer> HandshakeSource for tokio_openssl::SslStream<T> {
    fn proxied_peer(&self) -> Option<SocketAddr> {
        self.get_ref().client_peer()
    }
    fn handshake_facts(&self) -> crate::tls_acceptor::HandshakeFacts {
        pqc_handshake_facts(self.ssl())
    }
    fn client_cert_present(&self) -> bool {
        self.ssl().peer_certificate().is_some()
    }
}

/// Sets the connection-derived headers on every request of a connection
/// accepted through `axum_server`: the standard rustls listener and the
/// OpenSSL listener without fingerprinting.
///
/// Those two had no accept loop of their own to do it in, and so did nothing:
/// a client's own `x-client-cert: 1` reached the internal-route mTLS gate, its
/// own `x-ja3-hash` reached a route's JA3 allowlist, and a certificate the
/// client really had presented was never reported. Sits outside the TLS
/// acceptor, reads the handshake once it completes, and applies
/// [`FingerprintedConnection::apply_headers`](crate::tls_acceptor::FingerprintedConnection::apply_headers)
/// -- the same method the fingerprinting listeners use.
#[derive(Clone)]
pub(crate) struct ConnectionHeadersAcceptor<A> {
    inner: A,
    /// Every handshake is counted where its facts are read, as on the other
    /// listeners and over QUIC. These two listeners counted none, so the
    /// monitor's handshake and PQC-handshake figures described HTTP/3 alone.
    metrics: Arc<MetricsRegistry>,
}

impl<A> ConnectionHeadersAcceptor<A> {
    pub(crate) fn new(inner: A, metrics: Arc<MetricsRegistry>) -> Self {
        Self { inner, metrics }
    }
}

impl<A, S> Accept<TcpStream, S> for ConnectionHeadersAcceptor<A>
where
    A: Accept<TcpStream, S>,
    A::Stream: HandshakeSource + Send + 'static,
    A::Service: Send + 'static,
    A::Future: Send + 'static,
{
    type Stream = A::Stream;
    type Service = ConnectionHeadersService<A::Service>;
    type Future =
        Pin<Box<dyn Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let remote_addr = stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let accepted = self.inner.accept(stream, service);
        let metrics = Arc::clone(&self.metrics);
        Box::pin(async move {
            let (stream, inner) = match accepted.await {
                Ok(accepted) => accepted,
                Err(e) => {
                    metrics.handshake_failed();
                    return Err(e);
                }
            };
            // The client: the one a trusted load balancer's PROXY header
            // named, where there was one, as on the other listeners
            let remote_addr = stream.proxied_peer().unwrap_or(remote_addr);
            let handshake = stream.handshake_facts();
            metrics
                .tls
                .handshake_completed(true, handshake.is_post_quantum());
            crate::pqc_policy::handshake_completed(
                remote_addr.ip(),
                handshake.kex_group.as_deref(),
                handshake.is_post_quantum(),
            );
            let is_http1 = handshake.alpn.as_deref() != Some("h2");
            let conn = crate::tls_acceptor::FingerprintedConnection {
                remote_addr,
                ja3_hash: None,
                ja4_hash: None,
                client_name: None,
                is_browser: false,
                handshake_done: stream.handshake_done(),
                client_cert_present: stream.client_cert_present(),
                handshake,
            };
            Ok((
                stream,
                ConnectionHeadersService {
                    inner,
                    conn: Arc::new(conn),
                    is_http1,
                },
            ))
        })
    }
}

/// The per-connection service [`ConnectionHeadersAcceptor`] wraps.
#[derive(Clone)]
pub(crate) struct ConnectionHeadersService<S> {
    inner: S,
    conn: Arc<crate::tls_acceptor::FingerprintedConnection>,
    is_http1: bool,
}

impl<S, B> tower::Service<Request<B>> for ConnectionHeadersService<S>
where
    S: tower::Service<Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        self.conn.apply_headers(req.headers_mut(), self.is_http1);
        req.extensions_mut().insert(Arc::clone(&self.conn));
        self.inner.call(req)
    }
}

/// Read the PROXY header if `peer` is a trusted load balancer. `Ok(None)`: not
/// trusted, or a v2 LOCAL / v1 UNKNOWN health check — keep the socket address.
pub(crate) async fn proxied_peer<R>(
    stream: &mut R,
    peer: SocketAddr,
    trusted: &[ipnet::IpNet],
    timeout: std::time::Duration,
) -> std::io::Result<Option<SocketAddr>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let ip = crate::security::canonical_addr(peer).ip();
    if !trusted.iter().any(|net| net.contains(&ip)) {
        return Ok(None);
    }
    match tokio::time::timeout(timeout, proxy_protocol::read_proxy_header(stream)).await {
        Ok(Ok(header)) => Ok(header.source.map(crate::security::canonical_addr)),
        Ok(Err(e)) => {
            warn!("Refusing {}: {}", peer, e);
            Err(e)
        }
        Err(_) => {
            warn!("Refusing {}: no PROXY header within {:?}", peer, timeout);
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "PROXY header timeout",
            ))
        }
    }
}

impl<S: Send + 'static> Accept<tokio::net::TcpStream, S> for TcpAcceptor {
    type Stream = PeerStream;
    type Service = ProxiedPeerService<S>;
    type Future = std::pin::Pin<
        Box<dyn Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send>,
    >;

    fn accept(&self, mut stream: TcpStream, service: S) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let peer = stream.peer_addr()?;
            // The connection limits every listener applies (conn_limits.rs):
            // a load balancer in front connects for all of its clients, and
            // the operator's own hosts probe in bursts.
            let ip = peer.ip();
            let exempt = this.security.is_limit_exempt(&ip)
                || this.proxy_trusted.iter().any(|net| net.contains(&ip));
            let slot = crate::conn_limits::admit(ip, exempt).ok_or_else(|| {
                debug!("Connection from {} refused: connection limit reached", peer);
                std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "connection limit reached",
                )
            })?;
            crate::conn_limits::tune_client_socket(&stream, this.nodelay, this.idle);
            let proxied =
                proxied_peer(&mut stream, peer, &this.proxy_trusted, this.proxy_timeout).await?;
            // A ClientHello naming a passthrough route is relayed, not served
            let client = proxied.unwrap_or(peer);
            let deadline = tokio::time::Instant::now() + this.handshake;
            let Some(stream) =
                passthrough::peek_and_divert(stream, client, this.idle, deadline).await
            else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "relayed by TLS passthrough",
                ));
            };
            Ok((
                PeerStream {
                    inner: stream,
                    proxied,
                },
                ProxiedPeerService {
                    inner: service,
                    peer: proxied,
                    slot: Arc::new(slot),
                },
            ))
        })
    }
}

/// The origin a speed-test response names in `Access-Control-Allow-Origin`:
/// the request's, when the WebTransport allowlist has it (so the test runs from
/// any allowed front end), otherwise the first allowed origin.
fn speedtest_cors_origin(state: &HttpListenerState, headers: &HeaderMap) -> String {
    let allowed = &state.config.server.webtransport_allowed_origins;
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|o| allowed.iter().any(|a| a == o))
        .map(str::to_string)
        .or_else(|| allowed.first().cloned())
        .unwrap_or_else(|| "https://pqcrypta.com".to_string())
}

/// CORS and Resource Timing headers for a speed-test response.
///
/// `Timing-Allow-Origin` lets the page read the request's full Resource Timing
/// entry (W3C Resource Timing §4.5): `requestStart` to `responseStart` is one
/// round trip plus this handler's time, without the browser's own fetch and
/// scheduling overhead around it, which is what a TCP latency figure should
/// be. Without it a cross-origin entry reports those fields as zero.
pub(super) fn speedtest_cross_origin_headers(h: &mut HeaderMap, origin: &str) {
    let value = HeaderValue::from_str(origin)
        .unwrap_or_else(|_| HeaderValue::from_static("https://pqcrypta.com"));
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value.clone());
    h.insert(HeaderName::from_static("timing-allow-origin"), value);
    h.insert(header::VARY, HeaderValue::from_static("origin"));
}

/// Route one request. `Host` and `ConnectInfo` were extractor arguments while
/// this went through the Router; they are run by hand here so `proxy_handler`
/// keeps its signature.
async fn dispatch(state: Arc<HttpListenerState>, req: Request<Body>) -> Response {
    if req.uri().path() == TCP_UPLOAD_PATH {
        let origin = speedtest_cors_origin(&state, req.headers());
        return match *req.method() {
            Method::POST => {
                let Some(client) = req
                    .extensions()
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|c| crate::speedtest::canonical_ip(c.0.ip()))
                else {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                };
                let test = crate::speedtest_meter::test_id_from_query(req.uri().query());
                let meter = test.and_then(|t| crate::speedtest_meter::open_stream(&t, client));
                tcp_upload_measure_handler(req.into_body(), &origin, meter, client).await
            }
            Method::OPTIONS => tcp_upload_cors_preflight(&origin).await,
            _ => (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "POST,OPTIONS")],
            )
                .into_response(),
        };
    }

    let (mut parts, body) = req.into_parts();
    let host = match RequestHost::from_request_parts(&mut parts, &()).await {
        Ok(host) => host,
        Err(rejection) => return rejection.into_response(),
    };
    let connect_info = match ConnectInfo::<SocketAddr>::from_request_parts(&mut parts, &()).await {
        Ok(info) => info,
        Err(rejection) => return rejection.into_response(),
    };

    proxy_handler(
        State(state),
        host,
        connect_info,
        Request::from_parts(parts, body),
    )
    .await
}

/// `server.server_header` as a header value; `None` when empty (pass-through)
/// or not a valid header value.
fn server_header_value(config: &ProxyConfig) -> Option<HeaderValue> {
    let raw = &config.server.server_header;
    if raw.is_empty() {
        return None;
    }
    match HeaderValue::from_str(raw) {
        Ok(v) => Some(v),
        Err(e) => {
            warn!(
                "server.server_header is not a valid header value, omitting it: {}",
                e
            );
            None
        }
    }
}

/// How a proxied response body leaves the proxy.
enum BodySource {
    /// Forwarded as it arrives.
    Streamed(Body),
    /// Held whole because a transformation needed the complete document.
    Buffered(bytes::Bytes),
}

/// Forward `body` as a stream, counting its bytes, and write the access-log
/// line when the stream ends or the client goes away mid-stream.
fn logged_stream(body: Body, log: crate::access_logger::DeferredAccessLog) -> Body {
    let (guard, counter) = crate::access_logger::StreamedBodyLogger::new(log);
    let counted = futures_util::StreamExt::filter_map(
        futures_util::StreamExt::map(http_body_util::BodyStream::new(body), move |frame| {
            // `guard` is owned by this closure, so it is dropped with the stream
            // and logs exactly once.
            let _logger = &guard;
            match frame {
                Ok(f) => match f.into_data() {
                    Ok(data) => {
                        counter.fetch_add(data.len(), Ordering::Relaxed);
                        Some(Ok(data))
                    }
                    // Trailers carry no body bytes.
                    Err(_) => None,
                },
                Err(e) => Some(Err(e)),
            }
        }),
        |item| async move { item },
    );
    Body::from_stream(counted)
}

/// A backend's response body on its way to the client. The request keeps its
/// place on the pool's server until the body has ended, as it does on HTTP/3,
/// and a body that fails counts against that server.
pub(crate) struct HeldBody {
    pub(crate) body: Body,
    pub(crate) slot: Option<crate::load_balancer::ConnectionSlot>,
    pub(crate) on_failure: Option<(
        Arc<LoadBalancer>,
        String,
        Arc<crate::load_balancer::BackendServer>,
    )>,
}

impl hyper::body::Body for HeldBody {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => self.slot = None,
            Poll::Ready(Some(Err(_))) => {
                self.slot = None;
                if let Some((balancer, pool, server)) = self.on_failure.take() {
                    balancer.record_body_failure(&pool, &server);
                }
            }
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        hyper::body::Body::is_end_stream(&self.body)
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::Body::size_hint(&self.body)
    }
}

/// Static dispatch for a layer the configuration may leave out.
///
/// A disabled feature used to stay in the chain and return early: its layer
/// still boxed a future and cloned its state on every request, and several did
/// real work before looking at `enabled` (cloning the request's `HeaderMap`,
/// building a rate-limit context, stamping `x-ratelimit-limit: 4294967295`).
/// Every layer here is fixed at startup — a hot reload rebuilds TLS and PQC,
/// not this chain — so a feature that is off is now simply not in it.
///
/// `tower::util::Either` maps both branches onto `BoxError`, which would break
/// the `Error = Infallible` bound the surrounding axum layers require, and
/// boxing a branch would put back the per-request allocation this exists to
/// remove. `futures::future::Either` forwards the output unchanged.
#[derive(Clone)]
enum Maybe<A, B> {
    With(A),
    Without(B),
}

impl<A, B> Maybe<A, B> {
    fn new(enabled: bool, with: impl FnOnce(B) -> A, inner: B) -> Self {
        if enabled {
            Self::With(with(inner))
        } else {
            Self::Without(inner)
        }
    }
}

impl<A, B> tower::Service<Request<Body>> for Maybe<A, B>
where
    A: tower::Service<Request<Body>, Response = Response, Error = Infallible>,
    B: tower::Service<Request<Body>, Response = Response, Error = Infallible>,
{
    type Response = Response;
    type Error = Infallible;
    type Future = futures::future::Either<A::Future, B::Future>;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Infallible>> {
        match self {
            Self::With(svc) => svc.poll_ready(cx),
            Self::Without(svc) => svc.poll_ready(cx),
        }
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        match self {
            Self::With(svc) => futures::future::Either::Left(svc.call(req)),
            Self::Without(svc) => futures::future::Either::Right(svc.call(req)),
        }
    }
}

/// Adapts the server's body type to `axum::body::Body`.
///
/// `Router` did this conversion at its own boundary. The `from_fn` middleware
/// stack only speaks `Request<Body>`, so hyper's `Incoming` has to be converted
/// before it reaches the outermost layer.
#[derive(Clone)]
struct BodyShim<S>(S);

impl<S, B> tower::Service<Request<B>> for BodyShim<S>
where
    S: tower::Service<Request<Body>>,
    B: hyper::body::Body<Data = bytes::Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let (mut parts, body) = req.into_parts();
        // A PROXY header's address replaces the socket's: `ConnectInfo` was set
        // from the load balancer's address before the header was read.
        if let Some(ProxiedPeer(peer)) = parts.extensions.get::<ProxiedPeer>().copied() {
            parts.extensions.insert(ConnectInfo(peer));
        }
        self.0.call(Request::from_parts(parts, Body::new(body)))
    }
}

/// Apply one layer, pinning the extractor-tuple type parameter that a bare
/// `Layer::layer` call leaves ambiguous — `Router::layer` carries the same
/// `L::Service: Service<_>` bound for the same reason.
fn wrap<L, I>(layer: L, inner: I) -> L::Service
where
    L: tower::Layer<I>,
    L::Service: tower::Service<Request<Body>, Response = Response, Error = Infallible>,
{
    layer.layer(inner)
}

/// Build the request-handling stack: the same middleware, in the same
/// outside-to-inside order the `Router` applied it, around `ProxyDispatch`.
///
/// Order (outside to inside): trace context -> advanced rate limit ->
/// fingerprint -> security -> http3 features -> compression -> Alt-Svc ->
/// security headers -> dispatch. The response cache is not a layer: the
/// handler consults it once a request has passed its route's gates.
///
/// Every layer but `security` is optional and present only when its feature is
/// on. `security` always runs: it carries the request-size, header-size and
/// blocklist enforcement that has no switch of its own.
fn build_proxy_service(
    state: &Arc<HttpListenerState>,
    compression_state: CompressionState,
    http3_features_state: Http3FeaturesState,
    security_state: Arc<SecurityState>,
    fingerprint_state: Option<FingerprintMiddlewareState>,
    rl_state: layers::RateLimitLayer,
) -> impl tower::Service<
    Request<Body>,
    Response = Response,
    Error = Infallible,
    Future = impl Future<Output = Result<Response, Infallible>> + Send + 'static,
> + Clone
       + Send
       + 'static {
    // MEASUREMENT ONLY: collapse the chain so the cost of the layering itself — a
    // boxed future and a clone per layer per request — can be measured instead of
    // inferred from a profile's share. NOT deployable: it removes the security
    // evaluator, both rate limiters, the response cache, and every response header
    // the chain adds. Its `--version` says so, and scripts/deploy.sh refuses it.
    #[cfg(feature = "bench-no-middleware")]
    let svc = {
        let _ = (
            &compression_state,
            &http3_features_state,
            &security_state,
            &fingerprint_state,
            &rl_state,
        );
        ProxyDispatch {
            state: state.clone(),
        }
    };

    #[cfg(not(feature = "bench-no-middleware"))]
    let svc = {
        let config = state.config.clone();
        let layers_on = LayerSelection::from_config(&config, state, &http3_features_state);
        layers_on.log();

        // The dispatcher answers from the response cache itself, so every
        // layer here applies to a stored response as to a new one.
        let svc = ProxyDispatch {
            state: state.clone(),
        };
        let svc = Maybe::new(
            layers_on.security_headers,
            |inner| {
                wrap(
                    middleware::from_fn_with_state(state.clone(), security_headers_middleware),
                    inner,
                )
            },
            svc,
        );
        let svc = Maybe::new(
            layers_on.alt_svc,
            |inner| {
                wrap(
                    middleware::from_fn_with_state(state.clone(), alt_svc_middleware),
                    inner,
                )
            },
            svc,
        );
        let svc = Maybe::new(
            layers_on.compression,
            |inner| {
                wrap(
                    middleware::from_fn_with_state(compression_state, compression_middleware),
                    inner,
                )
            },
            svc,
        );
        let svc = Maybe::new(
            layers_on.http3_features,
            |inner| {
                wrap(
                    middleware::from_fn_with_state(http3_features_state, http3_features_middleware),
                    inner,
                )
            },
            svc,
        );
        // Arc: axum clones the layer's state per request, and this one holds 19 Arcs
        // of its own.
        let svc = wrap(
            middleware::from_fn_with_state(security_state, security_middleware),
            svc,
        );

        let svc = match fingerprint_state {
            Some(fp_state) => Maybe::With(wrap(
                middleware::from_fn_with_state(fp_state, fingerprint_middleware),
                svc,
            )),
            None => Maybe::Without(svc),
        };

        let svc = Maybe::new(
            layers_on.advanced_rate_limit,
            |inner| {
                wrap(
                    middleware::from_fn_with_state(rl_state, advanced_rate_limit_middleware),
                    inner,
                )
            },
            svc,
        );

        // Trace context is the absolute outermost layer so the trace ID is available
        // to every inner middleware and to the access logger.
        Maybe::new(
            layers_on.trace_context,
            |inner| wrap(middleware::from_fn(trace_context_middleware), inner),
            svc,
        )
    };

    svc
}

/// Which optional layers `build_proxy_service` puts in the chain.
#[cfg(not(feature = "bench-no-middleware"))]
#[derive(Debug, Clone, Copy)]
#[expect(clippy::struct_excessive_bools)]
struct LayerSelection {
    trace_context: bool,
    advanced_rate_limit: bool,
    http3_features: bool,
    compression: bool,
    alt_svc: bool,
    security_headers: bool,
}

#[cfg(not(feature = "bench-no-middleware"))]
impl LayerSelection {
    fn from_config(
        config: &ProxyConfig,
        state: &HttpListenerState,
        http3_features: &Http3FeaturesState,
    ) -> Self {
        Self {
            // The span it opens carries method and path into every log line
            // written during the request, and is the OTel parent. With OTel off
            // and INFO spans filtered out it opens a disabled span and nothing
            // else. The level filter is fixed at startup.
            trace_context: config.otel.enabled || layers::request_span_enabled(),
            advanced_rate_limit: config.advanced_rate_limiting.enabled,
            http3_features: http3_features.priority.config.read().enabled,
            compression: config.compression.enabled,
            // Also sends `alt-svc: clear` to tcp_only_hosts, which stays needed
            // even when this listener advertises nothing.
            alt_svc: state.alt_svc_value.is_some() || !config.server.tcp_only_hosts.is_empty(),
            security_headers: !state.response_headers.is_empty(),
        }
    }

    fn log(&self) {
        let off: Vec<&str> = [
            ("trace_context", self.trace_context),
            ("advanced_rate_limit", self.advanced_rate_limit),
            ("http3_features", self.http3_features),
            ("compression", self.compression),
            ("alt_svc", self.alt_svc),
            ("security_headers", self.security_headers),
        ]
        .into_iter()
        .filter_map(|(name, on)| (!on).then_some(name))
        .collect();
        if off.is_empty() {
            info!("Middleware chain: every layer enabled");
        } else {
            info!(
                "Middleware chain: disabled by configuration, left out: {}",
                off.join(", ")
            );
        }
    }
}

/// What a TCP listener's app is built from besides the configuration: the
/// process-wide shared state, and the fingerprint extractor its TLS acceptor
/// feeds. Kept across rebuilds.
#[derive(Clone)]
struct AppParts {
    port: u16,
    metrics: Arc<MetricsRegistry>,
    load_balancer: Arc<LoadBalancer>,
    security_state: SecurityState,
    rate_limiter: Arc<AdvancedRateLimiter>,
    fingerprint_extractor: Arc<FingerprintExtractor>,
}

/// Build a TCP listener's whole request-handling app from `config`: backend
/// clients, routes, headers, and the middleware chain. The four listener
/// kinds each carried their own copy of this; there is one now, which is also
/// what a reload rebuilds.
fn build_listener_app(
    config: &Arc<ProxyConfig>,
    parts: &AppParts,
) -> impl tower::Service<
    Request<Body>,
    Response = Response,
    Error = Infallible,
    Future = impl Future<Output = Result<Response, Infallible>> + Send + 'static,
> + Clone
       + Send
       + Sync
       + 'static {
    let config = config.clone();
    let pool_config = &config.connection_pool;
    let backend_client = Arc::new(BackendClient::new(
        Duration::from_secs(pool_config.idle_timeout_secs),
        pool_config.max_idle_per_host,
        Duration::from_secs(config.security.connection_timeout_secs),
    ));

    let AppParts {
        port,
        metrics,
        load_balancer,
        security_state,
        rate_limiter,
        fingerprint_extractor,
    } = parts.clone();
    let state_metrics = metrics.clone();
    let alt_svc_value = layers::alt_svc_header_value(port, &config);
    let rl_state = layers::RateLimitLayer {
        limiter: rate_limiter.clone(),
        metrics,
        alt_svc: alt_svc_value.clone(),
        refusal_cors_origins: config.security.refusal_cors_origins.clone().into(),
        canon: crate::path_canon::PathCanon::from(&config.server),
    };
    if config.advanced_rate_limiting.enabled {
        info!(
            "🚦 Advanced rate limiter enabled (key strategy: {:?})",
            config.advanced_rate_limiting.key_strategy.order.first()
        );
    }

    let state = HttpListenerState {
        conformance: crate::conformance::shared(&config.conformance),
        config: config.clone(),
        port,
        alt_svc_value,
        response_headers: Arc::new(layers::ResponseHeaderSet::from_config(
            &config.headers,
            crate::path_canon::PathCanon::from(&config.server),
        )),
        server_header_value: server_header_value(&config),
        webtransport_port_value: HeaderValue::from_str(&port.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("443")),
        backend_client,
        security: Arc::new(security_state.clone()),
        fingerprint: fingerprint_extractor.clone(),
        load_balancer,
        cache: crate::cache::shared(&config.cache),
        metrics: state_metrics,
        rate_limiter,
    };

    // axum clones `State<T>` for the handler and again for every middleware
    // layer that takes it, so the struct was being copied field-by-field several
    // times per request. One `Arc` makes each of those a refcount bump; field
    // access is unchanged through `Deref`.
    let state = Arc::new(state);

    // Initialize compression state with the process-wide RFC 9842 dictionary store
    let compression_state = CompressionState::shared(config.compression.clone());

    // Initialize HTTP/3 features state (Early Hints, Priority, Coalescing)
    let http3_features_state = Http3FeaturesState::from_proxy_config(&config.http3);

    if config.cache.enabled {
        info!(
            "💾 Response cache enabled (max {}MiB, default TTL {}s)",
            config.cache.max_size_mb, config.cache.default_ttl_secs
        );
    }

    // Initialize fingerprint middleware state (if enabled)
    let fingerprint_state = if config.fingerprint.enabled {
        info!("🔍 TLS fingerprinting middleware enabled");
        Some(FingerprintMiddlewareState::new(
            fingerprint_extractor,
            security_state.clone(),
            Arc::new(config.fingerprint.clone()),
        ))
    } else {
        None
    };

    build_proxy_service(
        &state,
        compression_state,
        http3_features_state,
        Arc::new(security_state),
        fingerprint_state,
        rl_state,
    )
}

/// A service whose implementation can be replaced while it serves.
///
/// Cloning takes the current snapshot, and hyper clones the service for every
/// request, so a new app is picked up by the next request on every connection
/// — including keep-alive connections already open — while requests in flight
/// finish on the one they started with. No connection is dropped.
struct Swappable<S> {
    cell: Arc<arc_swap::ArcSwap<S>>,
    current: S,
}

impl<S: Clone> Clone for Swappable<S> {
    fn clone(&self) -> Self {
        Self {
            cell: self.cell.clone(),
            current: (**self.cell.load()).clone(),
        }
    }
}

impl<S> tower::Service<Request<Body>> for Swappable<S>
where
    S: tower::Service<Request<Body>, Response = Response, Error = Infallible>,
{
    type Response = Response;
    type Error = Infallible;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Infallible>> {
        self.current.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        self.current.call(req)
    }
}

/// The listener's app, rebuilt from every configuration `updates` delivers:
/// routes, backends, headers, compression, cache and middleware all follow a
/// reload. The bind address, ports and TLS listener kind are fixed at start.
fn reloadable_app(
    config: &Arc<ProxyConfig>,
    parts: AppParts,
    mut updates: watch::Receiver<Arc<ProxyConfig>>,
) -> Swappable<
    impl tower::Service<
            Request<Body>,
            Response = Response,
            Error = Infallible,
            Future = impl Future<Output = Result<Response, Infallible>> + Send + 'static,
        > + Clone
        + Send
        + Sync
        + 'static,
> {
    let first = build_listener_app(config, &parts);
    let cell = Arc::new(arc_swap::ArcSwap::from_pointee(first.clone()));
    let swap = cell.clone();
    let port = parts.port;
    tokio::spawn(async move {
        // Mark the configuration we started with as seen.
        updates.borrow_and_update();
        while updates.changed().await.is_ok() {
            let config = updates.borrow_and_update().clone();
            swap.store(Arc::new(build_listener_app(&config, &parts)));
            info!(
                "TCP listener on port {}: routes and middleware reloaded",
                port
            );
        }
    });
    Swappable {
        cell,
        current: first,
    }
}

/// Create and run the HTTP listener with TLS termination
#[expect(clippy::too_many_arguments)]
pub async fn run_http_listener(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    config: Arc<ProxyConfig>,
    metrics: Arc<MetricsRegistry>,
    load_balancer: Arc<LoadBalancer>,
    // The process-wide security state, constructed once in `main`. This used to be
    // built here, which meant every listener had its own blocklist, its own
    // suspicious-pattern counters and its own rate buckets — a source blocked on one
    // port began clean on the next — and the startup attestation could only ever probe
    // a further instance that served nobody. One instance, shared.
    security_state: SecurityState,
    // One limiter for the whole process, like `security_state`: a limiter per
    // listener gave a client a separate budget on every port and protocol.
    advanced_rate_limiter: Arc<AdvancedRateLimiter>,
    // Every reloaded configuration; the listener rebuilds its app from each.
    config_updates: watch::Receiver<Arc<ProxyConfig>>,
    // Fires when the process begins to shut down.
    shutdown: watch::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let handle = shutdown_handle(shutdown);
    let idle = idle_time(&config);
    // Read once here: `config` is moved into builders further down in
    // several of these functions.
    let port = addr.port();

    info!(
        "🌐 Starting HTTP/1.1 & HTTP/2 reverse proxy on {} (TCP)",
        addr
    );
    info!("📢 Will advertise Alt-Svc: h3=\":{}\"; ma=86400", port);

    // Create HTTP client for plain backend connections (terminate mode)
    // Using configurable connection pool settings
    let fingerprint_extractor = Arc::new(FingerprintExtractor::new());
    let app = reloadable_app(
        &config,
        AppParts {
            port,
            metrics: Arc::clone(&metrics),
            load_balancer,
            security_state: security_state.clone(),
            rate_limiter: advanced_rate_limiter,
            fingerprint_extractor: fingerprint_extractor.clone(),
        },
        config_updates.clone(),
    );

    // Build TLS config using the per-domain SNI resolver (no single cert required),
    // on the same policy as every other listener.
    let policy = crate::tls::ServerTlsPolicy::from_config(
        &config.tls,
        &config.pqc,
        config.pqc.enabled,
        config.client_auth(),
    )?;
    let resolver = private_resolver(cert_path, key_path)?;
    let rustls_server_config = Arc::new(
        build_rustls_server_config(&policy, Arc::clone(&resolver), ALPN_H2_HTTP11).map_err(
            |e| {
                error!("❌ TLS configuration error: {}", e);
                e
            },
        )?,
    );
    let handshake_timeout = std::time::Duration::from_secs(config.tls.handshake_timeout_secs);
    // The configuration each handshake takes: the 0-RTT acceptor reads `current`,
    // axum_server's acceptor its `RustlsConfig`; a TLS reload rebuilds both.
    let current = Arc::new(arc_swap::ArcSwap::new(Arc::clone(&rustls_server_config)));
    let rustls_config = RustlsConfig::from_config(rustls_server_config);
    {
        let (current, rustls_config) = (Arc::clone(&current), rustls_config.clone());
        refresh_on_tls_reload(
            "HTTPS listener",
            &config,
            config_updates,
            Arc::clone(&resolver),
            true,
            move |config, resolver| {
                let policy = crate::tls::ServerTlsPolicy::from_config(
                    &config.tls,
                    &config.pqc,
                    config.pqc.enabled,
                    config.client_auth(),
                )?;
                build_rustls_server_config(&policy, Arc::clone(resolver), ALPN_H2_HTTP11)
                    .map(Arc::new)
            },
            move |server_config| {
                current.store(Arc::clone(&server_config));
                rustls_config.reload_from_config(server_config);
            },
        );
    }

    info!("✅ TLS configured for HTTP listener (SNI per-domain resolver)");
    info!("🔒 HTTPS reverse proxy ready on port {} (TCP)", port);
    // SEC-A04: Hardcoded backend addresses removed from logs to prevent topology disclosure.

    // Spelled out: `ServiceExt` is generic over the request type, and hyper
    // hands `axum_server` an `Incoming` body that only `BodyShim` converts.
    let make_service =
        axum::ServiceExt::<Request<hyper::body::Incoming>>::into_make_service_with_connect_info::<
            SocketAddr,
        >(BodyShim(app));

    // Run HTTPS server
    // Spelled out rather than `bind_rustls`, which composes the same acceptor
    // over `DefaultAcceptor` and so leaves Nagle on every accepted socket.
    if config.tls.enable_0rtt {
        // SEC-002: early data served before the handshake completes.
        let mut server = axum_server::from_tcp(crate::inherited::std_tcp_listener(addr)?)?
            .handle(handle.clone())
            .acceptor(ConnectionHeadersAcceptor::new(
                EarlyRustlsAcceptor::new(
                    current,
                    TcpAcceptor::new(&config, &security_state),
                    handshake_timeout,
                    crate::tls_acceptor::ZeroRttReplayGuard::from_config(
                        &config.tls.zero_rtt_replay_protection,
                        config.tls.zero_rtt_nonce_window_secs,
                    ),
                ),
                Arc::clone(&metrics),
            ));
        connection_times(server.http_builder(), idle);
        server.serve(make_service).await?;
    } else {
        let mut server = axum_server::from_tcp(crate::inherited::std_tcp_listener(addr)?)?
            .handle(handle.clone())
            .acceptor(ConnectionHeadersAcceptor::new(
                RustlsAcceptor::new(rustls_config)
                    .handshake_timeout(handshake_timeout)
                    .acceptor(TcpAcceptor::new(&config, &security_state)),
                Arc::clone(&metrics),
            ));
        connection_times(server.http_builder(), idle);
        server.serve(make_service).await?;
    }

    Ok(())
}

/// The settings a PQC listener's OpenSSL contexts are built from: `[pqc]`
/// (groups, the OQS groups, the provider), `[tls]` (versions, ciphers, client
/// authentication, 0-RTT, the certificates) and `server.http11_only_hosts`
/// (the SNI contexts that offer only HTTP/1.1). A reload that leaves these as
/// they were has nothing to rebuild.
#[cfg(feature = "pqc")]
fn pqc_tls_identity(config: &ProxyConfig) -> String {
    serde_json::to_string(&(&config.pqc, &config.tls, &config.server.http11_only_hosts))
        .unwrap_or_default()
}

/// What tells a PQC listener to rebuild its OpenSSL contexts: a reloaded
/// configuration, and a reload of the TLS material.
#[cfg(feature = "pqc")]
struct PqcTlsReloads {
    config: watch::Receiver<Arc<ProxyConfig>>,
    material: watch::Receiver<u64>,
}

#[cfg(feature = "pqc")]
impl PqcTlsReloads {
    /// A listener's configuration updates, and the process's TLS reloads
    fn of(config: watch::Receiver<Arc<ProxyConfig>>) -> Self {
        Self {
            config,
            material: crate::ech_config::reloads(),
        }
    }
}

/// Rebuild a PQC listener's OpenSSL acceptor, and the per-SNI contexts its
/// servername callback switches to, whenever a reloaded configuration changes
/// its TLS settings or the TLS material is reloaded (`tls_reloads`: the admin
/// API's reload, the certificate poller's, ACME's), and hand each new
/// acceptor to `install`. A certificate added to the certificates directory
/// reaches TCP clients with the reload that brings it to QUIC ones, and the
/// acceptor's own certificate, which a client sending no server name gets, is
/// the one on disk.
///
/// `--watch-config` applied a changed `[pqc]` to nothing: the log said
/// "Configuration hot-reloaded", while the acceptor kept the groups it was
/// built with at startup, so adding HQC to `experimental_groups` took effect
/// only after a restart. The reload handler updates the shared provider
/// (`update_config`, `update_tls_settings`) before it sends the configuration
/// here, so this rebuilds from it; the ACME handler's SNI rebuilds use the
/// same provider and so keep the new settings. The build runs off the runtime
/// (it loads every certificate). A build that fails keeps the previous
/// acceptor and says so.
#[cfg(feature = "pqc")]
fn spawn_pqc_tls_reload(
    reloads: PqcTlsReloads,
    initial: &ProxyConfig,
    cert_path: &str,
    key_path: &str,
    pqc_provider: Arc<PqcTlsProvider>,
    sni_map: openssl_pqc::PqcSniMap,
    install: impl Fn(openssl::ssl::SslAcceptor) + Send + 'static,
) {
    let mut applied = pqc_tls_identity(initial);
    let (cert_path, key_path) = (cert_path.to_string(), key_path.to_string());
    let PqcTlsReloads {
        config: mut updates,
        material: mut tls_reloads,
    } = reloads;
    tokio::spawn(async move {
        let mut reloads_open = true;
        loop {
            let (config, why) = tokio::select! {
                changed = updates.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let config = updates.borrow_and_update().clone();
                    if pqc_tls_identity(&config) == applied {
                        continue;
                    }
                    (config, "the reloaded [pqc] and [tls]")
                }
                changed = tls_reloads.changed(), if reloads_open => {
                    if changed.is_err() {
                        reloads_open = false;
                        continue;
                    }
                    tls_reloads.borrow_and_update();
                    (updates.borrow().clone(), "the reloaded certificates")
                }
            };
            let identity = pqc_tls_identity(&config);
            let (cert, key) = (cert_path.clone(), key_path.clone());
            let (provider, map) = (Arc::clone(&pqc_provider), sni_map.clone());
            let built = tokio::task::spawn_blocking(move || {
                let certs_dir = config
                    .tls
                    .cert_path
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("/etc/pqcrypta/certs"))
                    .to_path_buf();
                openssl_pqc::reload_sni_map(
                    &map,
                    &certs_dir,
                    &provider,
                    &config.server.http11_only_hosts,
                );
                openssl_pqc::create_pqc_acceptor_with_sni(
                    std::path::Path::new(&cert),
                    std::path::Path::new(&key),
                    &provider,
                    map,
                )
            })
            .await;
            match built {
                Ok(Ok(acceptor)) => {
                    install(acceptor);
                    applied = identity;
                    info!(
                        "🔒 OpenSSL listener rebuilt from {}: groups {}, {} certificate context(s)",
                        why,
                        pqc_provider.groups_string(),
                        sni_map.read().len()
                    );
                }
                Ok(Err(e)) => warn!(
                    "TLS settings not reloaded, keeping the previous ones: {}",
                    e
                ),
                Err(e) => warn!("TLS reload did not run: {}", e),
            }
        }
    });
}

/// Create and run the HTTP listener with PQC-enabled OpenSSL TLS
/// Uses OpenSSL 3.5+ with ML-KEM hybrid key exchange for quantum-resistant connections
#[cfg(feature = "pqc")]
#[expect(clippy::too_many_arguments)]
pub async fn run_http_listener_pqc(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    config: Arc<ProxyConfig>,
    pqc_provider: Arc<PqcTlsProvider>,
    metrics: Arc<MetricsRegistry>,
    load_balancer: Arc<LoadBalancer>,
    sni_map: openssl_pqc::PqcSniMap,
    // Shared with every other listener. Each of these built its own
    // `SecurityState` before, so a blocked IP, a rate-limit counter, an
    // observed fingerprint or a DB-synced blocklist entry existed only on
    // whichever listener happened to see it.
    security_state: SecurityState,
    // One limiter for the whole process, like `security_state`: a limiter per
    // listener gave a client a separate budget on every port and protocol.
    advanced_rate_limiter: Arc<AdvancedRateLimiter>,
    // Every reloaded configuration; the listener rebuilds its app from each.
    config_updates: watch::Receiver<Arc<ProxyConfig>>,
    // Fires when the process begins to shut down.
    shutdown: watch::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let handle = shutdown_handle(shutdown);
    let idle = idle_time(&config);
    // Read once here: `config` is moved into builders further down in
    // several of these functions.
    let port = addr.port();

    info!(
        "🔐 Starting PQC-enabled HTTP/1.1 & HTTP/2 reverse proxy on {} (TCP)",
        addr
    );
    info!("📢 Will advertise Alt-Svc: h3=\":{}\"; ma=86400", port);

    // Create HTTP client for plain backend connections (terminate mode)
    // Using configurable connection pool settings
    let fingerprint_extractor = Arc::new(FingerprintExtractor::new());
    let tls_updates = config_updates.clone();
    let app = reloadable_app(
        &config,
        AppParts {
            port,
            metrics: Arc::clone(&metrics),
            load_balancer,
            security_state: security_state.clone(),
            rate_limiter: advanced_rate_limiter,
            fingerprint_extractor: fingerprint_extractor.clone(),
        },
        config_updates,
    );

    // =========================================================================
    // OpenSSL 3.5+ PQC TLS Backend
    // =========================================================================
    // Uses native ML-KEM support with multiple hybrid modes:
    // - X25519MLKEM768 (IETF standard, recommended)
    // - SecP256r1MLKEM768 (NIST curve variant)
    // - SecP384r1MLKEM1024 (higher security)
    // - X448MLKEM1024 (maximum security)
    // =========================================================================
    use axum_server::tls_openssl::{OpenSSLAcceptor, OpenSSLConfig};

    // Create OpenSSL SSL acceptor with PQC hybrid key exchange + SNI multi-domain support.
    // `sni_map` is shared with the ACME handler so hot-reload works without restart.
    let cert_path_buf = std::path::Path::new(cert_path);
    let key_path_buf = std::path::Path::new(key_path);

    let ssl_acceptor = openssl_pqc::create_pqc_acceptor_with_sni(
        cert_path_buf,
        key_path_buf,
        &pqc_provider,
        sni_map.clone(),
    )
    .map_err(|e| format!("Failed to create PQC SSL acceptor: {}", e))?;

    // Create OpenSSL config from the PQC-enabled acceptor (requires Arc)
    let ssl_acceptor = Arc::new(ssl_acceptor);
    let handshake_timeout = std::time::Duration::from_secs(config.tls.handshake_timeout_secs);

    // Get PQC status for logging
    let pqc_status = pqc_provider.status();
    let kem_info = if let Some(kem) = pqc_status.configured_kem {
        format!(
            "{} (Security Level {})",
            kem.openssl_name(),
            kem.security_level()
        )
    } else {
        "X25519MLKEM768 (default)".to_string()
    };

    info!("✅ PQC TLS configured via OpenSSL 3.5+ (native ML-KEM)");
    info!("🔒 OpenSSL version: {}", pqc_status.openssl_version);
    info!("🔒 TLS 1.3 ONLY - required for ML-KEM key exchange");
    info!(
        "🔒 Post-Quantum HTTPS reverse proxy ready on port {} (TCP)",
        port
    );
    info!("🛡️  PQC KEM: {}", kem_info);
    info!("🛡️  Hybrid Mode: {}", pqc_status.hybrid_mode);
    info!(
        "🛡️  Available KEMs: {}",
        pqc_status.available_kems.join(", ")
    );
    info!("📊 Configured groups: {}", pqc_provider.groups_string());
    // SEC-A04: Hardcoded backend addresses removed from logs to prevent topology disclosure.

    // Spelled out: `ServiceExt` is generic over the request type, and hyper
    // hands `axum_server` an `Incoming` body that only `BodyShim` converts.
    let make_service =
        axum::ServiceExt::<Request<hyper::body::Incoming>>::into_make_service_with_connect_info::<
            SocketAddr,
        >(BodyShim(app));

    // Run HTTPS server with OpenSSL 3.5+ (PQC-enabled with native ML-KEM)
    // Spelled out rather than `bind_openssl`, for the reason above.
    if config.tls.enable_0rtt {
        // SEC-002: every connection through SSL_read_early_data, as OpenSSL
        // requires once the context allows early data.
        let mut server = axum_server::from_tcp(crate::inherited::std_tcp_listener(addr)?)?
            .handle(handle.clone())
            .acceptor(ConnectionHeadersAcceptor::new(
                EarlyOpensslAcceptor::new(
                    {
                        let current = Arc::new(arc_swap::ArcSwap::from(ssl_acceptor));
                        let swap = Arc::clone(&current);
                        spawn_pqc_tls_reload(
                            PqcTlsReloads::of(tls_updates),
                            &config,
                            cert_path,
                            key_path,
                            Arc::clone(&pqc_provider),
                            sni_map,
                            move |acceptor| swap.store(Arc::new(acceptor)),
                        );
                        current
                    },
                    TcpAcceptor::new(&config, &security_state),
                    handshake_timeout,
                    crate::tls_acceptor::ZeroRttReplayGuard::from_config(
                        &config.tls.zero_rtt_replay_protection,
                        config.tls.zero_rtt_nonce_window_secs,
                    ),
                ),
                Arc::clone(&metrics),
            ));
        connection_times(server.http_builder(), idle);
        server.serve(make_service).await?;
    } else {
        let mut server = axum_server::from_tcp(crate::inherited::std_tcp_listener(addr)?)?
            .handle(handle.clone())
            .acceptor(ConnectionHeadersAcceptor::new(
                OpenSSLAcceptor::new({
                    let openssl_config = OpenSSLConfig::from_acceptor(ssl_acceptor);
                    let reload = openssl_config.clone();
                    spawn_pqc_tls_reload(
                        PqcTlsReloads::of(tls_updates),
                        &config,
                        cert_path,
                        key_path,
                        Arc::clone(&pqc_provider),
                        sni_map,
                        move |acceptor| reload.reload_from_acceptor(Arc::new(acceptor)),
                    );
                    openssl_config
                })
                .handshake_timeout(handshake_timeout)
                .acceptor(TcpAcceptor::new(&config, &security_state)),
                Arc::clone(&metrics),
            ));
        connection_times(server.http_builder(), idle);
        server.serve(make_service).await?;
    }

    Ok(())
}

// ============================================================================
// Custom TLS Accept Loop with Full Fingerprinting
// ============================================================================
// This implementation captures ClientHello before TLS handshake, extracts
// JA3/JA4 fingerprints, and blocks malicious clients before they can waste
// resources on a full handshake. Envoy and HAProxy use the same architecture.

/// Run HTTP listener with custom TLS accept loop and full fingerprinting
///
/// This is the preferred method for production deployments as it provides:
/// - Full JA3/JA4 fingerprint capture from ClientHello
/// - Early blocking of malicious fingerprints (before TLS handshake)
/// - Fingerprint data injected into request extensions
/// - Unified security posture across all connections
///
/// # Architecture
/// ```text
/// TcpListener
///    → FingerprintingTlsAcceptor (captures ClientHello)
///        → Early block if malicious fingerprint
///        → TLS Handshake
///            → Inject fingerprint into connection extensions
///                → Hyper HTTP/1.1 service
///                    → Axum router with middleware stack
/// ```
// Every argument is a distinct per-listener dependency with no natural
// grouping; bundling them into a struct purely to satisfy the lint would add an
// indirection none of the sibling listeners have.
#[expect(clippy::too_many_arguments)]
pub async fn run_http_listener_with_fingerprint(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    config: Arc<ProxyConfig>,
    shutdown_rx: watch::Receiver<()>,
    metrics: Arc<MetricsRegistry>,
    load_balancer: Arc<LoadBalancer>,
    security_state: SecurityState,
    advanced_rate_limiter: Arc<AdvancedRateLimiter>,
    config_updates: watch::Receiver<Arc<ProxyConfig>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    run_http_listener_with_fingerprint_and_resolver(
        addr,
        cert_path,
        key_path,
        config,
        shutdown_rx,
        metrics,
        load_balancer,
        None,
        security_state,
        advanced_rate_limiter,
        config_updates,
    )
    .await
}

/// Like `run_http_listener_with_fingerprint` but with a shared SNI cert resolver.
///
/// When `shared_resolver` is `Some`, the same `MultiDomainCertResolver` instance
/// used by the ACME subsystem is wired into the TLS config so that newly-issued
/// certificates are served immediately without restarting the listener.
#[expect(clippy::too_many_arguments)]
pub async fn run_http_listener_with_fingerprint_and_resolver(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    config: Arc<ProxyConfig>,
    shutdown_rx: watch::Receiver<()>,
    metrics: Arc<MetricsRegistry>,
    load_balancer: Arc<LoadBalancer>,
    shared_resolver: Option<std::sync::Arc<crate::tls::MultiDomainCertResolver>>,
    // Shared with every other listener. Each of these built its own
    // `SecurityState` before, so a blocked IP, a rate-limit counter, an
    // observed fingerprint or a DB-synced blocklist entry existed only on
    // whichever listener happened to see it.
    security_state: SecurityState,
    // One limiter for the whole process, like `security_state`: a limiter per
    // listener gave a client a separate budget on every port and protocol.
    advanced_rate_limiter: Arc<AdvancedRateLimiter>,
    // Every reloaded configuration; the listener rebuilds its app from each.
    config_updates: watch::Receiver<Arc<ProxyConfig>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Read once here: `config` is moved into builders further down in
    // several of these functions.
    let nodelay = config.server.tcp_nodelay;
    let times = ConnectionTimes::of(&config);
    let proxy_trusted: Arc<[ipnet::IpNet]> = config.server.proxy_protocol_trusted.clone().into();
    let proxy_timeout = std::time::Duration::from_millis(config.server.proxy_protocol_timeout_ms);
    let mut shutdown_rx = shutdown_rx;
    let port = addr.port();

    info!(
        "🔐 Starting HTTP listener with custom TLS accept loop on {} (TCP)",
        addr
    );
    info!("🔍 Full JA3/JA4 fingerprinting enabled at TLS layer");
    info!("📢 Will advertise Alt-Svc: h3=\":{}\"; ma=86400", port);

    // Create HTTP client for plain backend connections (terminate mode)
    let fingerprint_extractor = Arc::new(FingerprintExtractor::new());
    let conn_metrics = metrics.clone();
    let app = reloadable_app(
        &config,
        AppParts {
            port,
            metrics,
            load_balancer,
            security_state: security_state.clone(),
            rate_limiter: advanced_rate_limiter,
            fingerprint_extractor: fingerprint_extractor.clone(),
        },
        config_updates.clone(),
    );

    // Build rustls server config (h2 + http/1.1).
    // Use the shared resolver when provided so ACME-issued certs are hot-reloaded
    // without restarting the listener; fall back to a private resolver otherwise.
    let (resolver, owns_resolver) = match shared_resolver {
        Some(ref resolver) => (std::sync::Arc::clone(resolver), false),
        None => (private_resolver(cert_path, key_path)?, true),
    };
    let limits_security = security_state.clone();
    let fingerprinting_acceptor = Arc::new(build_fingerprinting_acceptor(
        &config,
        &resolver,
        fingerprint_extractor,
        security_state,
    )?);
    {
        let acceptor = Arc::clone(&fingerprinting_acceptor);
        refresh_on_tls_reload(
            "fingerprinting HTTPS listener",
            &config,
            config_updates,
            Arc::clone(&resolver),
            owns_resolver,
            fingerprinting_configs,
            move |(main, http11_only)| acceptor.replace_configs(main, http11_only),
        );
    }

    // Bind TCP listener
    let listener = crate::inherited::tcp_listener(addr).await?;

    info!("✅ Custom TLS accept loop configured");
    info!("🔒 HTTPS reverse proxy ready on port {} (TCP)", port);
    info!("🔍 JA3/JA4 fingerprinting active at TLS layer");
    // SEC-A04: Hardcoded backend addresses removed from logs to prevent topology disclosure.

    // Accept loop with graceful shutdown
    loop {
        tokio::select! {
            // Accept new connections
            accept_result = listener.accept() => {
                let (stream, remote_addr) = match accept_result {
                    Ok((stream, addr)) => (stream, crate::security::canonical_addr(addr)),
                    Err(e) => {
                        warn!("Failed to accept TCP connection: {}", e);
                        crate::conn_limits::after_accept_error(&e).await;
                        continue;
                    }
                };
                let Some(slot) = admit_connection(remote_addr, &limits_security, &proxy_trusted)
                else {
                    continue;
                };

                // Nagle has to go on a client-facing socket. A proxy writes a
                // response and then waits, so a small write left buffered waits
                // out the peer's delayed-ACK timer -- 40 ms, on every response
                // whose last segment is short. `axum_server` covers the
                // listeners it owns via `NoDelayAcceptor`; this accept loop is
                // ours, so it has to do it here. Keep-alive probes go on with
                // it, so a peer that has gone is noticed.
                crate::conn_limits::tune_client_socket(&stream, nodelay, times.idle);

                // Clone resources for the spawned task
                let acceptor = fingerprinting_acceptor.clone();
                let app = app.clone();

                // Spawn connection handler
                let conn_metrics_clone = conn_metrics.clone();
                let proxy_trusted = proxy_trusted.clone();
                let conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    // Held until the connection ends, and by a tunnel
                    // opened from it until the tunnel does
                    let activity = crate::conn_limits::Activity::holding(slot);
                    let mut stream = stream;
                    // PROXY header from a trusted load balancer, read in the
                    // connection's own task so a slow one cannot stall accept().
                    let remote_addr = match proxied_peer(&mut stream, remote_addr, &proxy_trusted, proxy_timeout).await {
                        Ok(Some(client)) => client,
                        Ok(None) => remote_addr,
                        Err(_) => return,
                    };
                    handle_fingerprinted_connection(stream, remote_addr, activity, acceptor, app, conn_metrics_clone, times, conn_shutdown).await;
                });
            }

            // Graceful shutdown signal
            _ = shutdown_rx.changed() => {
                info!("🛑 Received shutdown signal, stopping HTTP listener");
                break;
            }
        }
    }

    info!("✅ HTTP listener stopped gracefully");
    Ok(())
}

/// The rustls acceptor of a fingerprinting TCP listener: the server policy
/// (groups in tuples, versions, client auth, tickets), the domain resolver
/// (ML-DSA companions included), ECH, the 0-RTT replay guard, the handshake
/// timeout and the HTTP/1.1-only hosts. The rustls listener serves every
/// connection through it; the OpenSSL listener, which cannot do ECH, hands
/// it the connections that offer one of this server's ECH configs.
/// The rustls configurations a fingerprinting acceptor serves: the default one
/// (h2 and HTTP/1.1) and, when `server.http11_only_hosts` names any, the
/// HTTP/1.1-only one, so browsers that negotiate http/1.1 open independent TCP
/// connections per stream (up to 6 per origin) instead of coalescing them on
/// one HTTP/2 pipe. Both carry the current ECH configs.
#[expect(clippy::type_complexity)]
fn fingerprinting_configs(
    config: &ProxyConfig,
    resolver: &std::sync::Arc<crate::tls::MultiDomainCertResolver>,
) -> Result<
    (Arc<rustls::ServerConfig>, Option<Arc<rustls::ServerConfig>>),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let policy = crate::tls::ServerTlsPolicy::from_config(
        &config.tls,
        &config.pqc,
        config.pqc.enabled,
        config.client_auth(),
    )?;
    let main = Arc::new(build_rustls_server_config(
        &policy,
        std::sync::Arc::clone(resolver),
        ALPN_H2_HTTP11,
    )?);
    let http11_only = if config.server.http11_only_hosts.is_empty() {
        None
    } else {
        Some(Arc::new(build_rustls_server_config(
            &policy,
            std::sync::Arc::clone(resolver),
            ALPN_HTTP11,
        )?))
    };
    Ok((main, http11_only))
}

/// What a rustls listener's TLS configuration is built from: `[tls]`,
/// `[pqc]`, `server.http11_only_hosts`, and whether client certificates are
/// asked for (`tls.require_client_cert`, or a route that needs one). A
/// reloaded configuration that leaves these as they were has nothing to
/// rebuild, and keeps the session tickets its listeners issued.
fn rustls_tls_identity(config: &ProxyConfig) -> String {
    let client_auth = match config.client_auth() {
        crate::config::ClientAuth::None => "none",
        crate::config::ClientAuth::Requested => "requested",
        crate::config::ClientAuth::Required => "required",
    };
    serde_json::to_string(&(
        &config.pqc,
        &config.tls,
        &config.server.http11_only_hosts,
        client_auth,
    ))
    .unwrap_or_default()
}

/// Rebuild a TCP listener's rustls configuration after every TLS reload
/// (`ech_config::reloads`) and every reloaded configuration that changes its
/// TLS settings ([`rustls_tls_identity`]), and hand it to `install`. The
/// configuration carries the ECH configs: without this, a rotated ECH key that
/// DNS already published was accepted over QUIC only, and TCP clients' ECH
/// failed until a restart. It carries `[tls]` and `[pqc]` too, which a reload
/// changed for the OpenSSL listener alone: a rustls listener, and a client the
/// OpenSSL listener hands to one (an ECH offer), kept the startup policy (its
/// 0-RTT, minimum version, groups, client certificates) until a restart. A
/// listener with a certificate resolver of its own (`owns_resolver`) reloads
/// it first; the shared one is reloaded by the TLS provider, which signals.
fn refresh_on_tls_reload<T: Send + 'static>(
    what: &'static str,
    initial: &ProxyConfig,
    mut updates: watch::Receiver<Arc<ProxyConfig>>,
    resolver: std::sync::Arc<crate::tls::MultiDomainCertResolver>,
    owns_resolver: bool,
    rebuild: impl Fn(
            &ProxyConfig,
            &std::sync::Arc<crate::tls::MultiDomainCertResolver>,
        ) -> Result<T, Box<dyn std::error::Error + Send + Sync>>
        + Send
        + 'static,
    install: impl Fn(T) + Send + 'static,
) {
    let mut applied = rustls_tls_identity(initial);
    let mut reloads = crate::ech_config::reloads();
    tokio::spawn(async move {
        let mut reloads_open = true;
        loop {
            let (config, why) = tokio::select! {
                changed = updates.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let config = updates.borrow_and_update().clone();
                    if rustls_tls_identity(&config) == applied {
                        continue;
                    }
                    (config, "the reloaded configuration's TLS settings")
                }
                changed = reloads.changed(), if reloads_open => {
                    if changed.is_err() {
                        reloads_open = false;
                        continue;
                    }
                    reloads.borrow_and_update();
                    if owns_resolver {
                        if let Err(e) = resolver.reload() {
                            warn!("{what}: certificates not reloaded: {e}");
                        }
                    }
                    (updates.borrow().clone(), "the current ECH configs and certificates")
                }
            };
            match rebuild(&config, &resolver) {
                Ok(built) => {
                    install(built);
                    applied = rustls_tls_identity(&config);
                    info!("🔏 {what}: TLS configuration rebuilt with {why}");
                }
                Err(e) => warn!(
                    "{what}: TLS configuration not rebuilt after a TLS reload, keeping the previous one: {e}"
                ),
            }
        }
    });
}

fn build_fingerprinting_acceptor(
    config: &ProxyConfig,
    resolver: &std::sync::Arc<crate::tls::MultiDomainCertResolver>,
    fingerprint_extractor: Arc<FingerprintExtractor>,
    security_state: SecurityState,
) -> Result<FingerprintingTlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    let (rustls_config, http11_only_config) = fingerprinting_configs(config, resolver)?;

    // Create fingerprinting TLS acceptor
    let mut acceptor_builder = FingerprintingTlsAcceptor::new(
        rustls_config,
        fingerprint_extractor,
        security_state,
        config.fingerprint.clone(),
        // SEC-002: with 0-RTT on, handshakes serve early data before they
        // complete (crate::early_data).
        config.tls.enable_0rtt,
    );
    // The acceptor defaulted to mode "strict" with a 60 s window regardless of
    // what the operator configured, so `tls.zero_rtt_replay_protection` and
    // `tls.zero_rtt_nonce_window_secs` were validated at startup and then
    // discarded.  Selecting "none" or "session" silently still got "strict",
    // and — worse for anyone who trusted the knob — shortening the window did
    // nothing.  Feed the acceptor the real values.
    acceptor_builder = acceptor_builder.with_zero_rtt_protection(
        &config.tls.zero_rtt_replay_protection,
        config.tls.zero_rtt_nonce_window_secs,
    );
    acceptor_builder = acceptor_builder.with_handshake_timeout(std::time::Duration::from_secs(
        config.tls.handshake_timeout_secs,
    ));
    if let Some(h11_cfg) = http11_only_config {
        acceptor_builder = acceptor_builder
            .with_http11_only_acceptor(h11_cfg, config.server.http11_only_hosts.clone());
        info!(
            "🔒 HTTP/1.1-only ALPN active for: {:?}",
            config.server.http11_only_hosts
        );
    }
    Ok(acceptor_builder)
}

/// Handle a single connection with fingerprinting
#[expect(clippy::too_many_arguments)]
async fn handle_fingerprinted_connection<S>(
    stream: TcpStream,
    remote_addr: SocketAddr,
    activity: Arc<crate::conn_limits::Activity>,
    acceptor: Arc<FingerprintingTlsAcceptor>,
    app: S,
    metrics: Arc<MetricsRegistry>,
    times: ConnectionTimes,
    shutdown: watch::Receiver<()>,
) where
    S: tower::Service<Request<Body>, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    trace!("New TCP connection from {}", remote_addr);
    let idle = times.idle;

    // A ClientHello naming a passthrough route is relayed, not served
    let deadline = tokio::time::Instant::now() + times.handshake;
    let Some(stream) = passthrough::peek_and_divert(stream, remote_addr, idle, deadline).await
    else {
        return;
    };

    // Accept TLS connection with fingerprint capture
    let accepted = tokio::time::timeout(times.handshake, acceptor.accept(stream, remote_addr))
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TLS handshake timed out",
            ))
        });
    let tls_stream = match accepted {
        Ok(Some(stream)) => stream,
        Ok(None) => {
            // Connection blocked by fingerprint policy
            debug!(
                "Connection from {} blocked by fingerprint policy",
                remote_addr
            );
            return;
        }
        Err(e) => {
            metrics.handshake_failed();
            debug!("TLS accept failed for {}: {}", remote_addr, e);
            return;
        }
    };

    // Detect HTTP protocol from ALPN negotiation
    let protocol = {
        let server_conn = tls_stream.get_ref().connection();
        match server_conn.alpn_protocol() {
            Some(b"h2") => ConnectionProtocol::Http2,
            _ => ConnectionProtocol::Http1,
        }
    };
    // Counted open until this function returns, however it returns
    let _open = metrics.connections.connection_opened(protocol);
    let is_http1 = protocol == ConnectionProtocol::Http1;

    // Extract fingerprint info from the connection
    let conn_info = tls_stream.conn_info.clone();
    metrics
        .tls
        .handshake_completed(true, conn_info.handshake.is_post_quantum());
    crate::pqc_policy::handshake_completed(
        conn_info.remote_addr.ip(),
        conn_info.handshake.kex_group.as_deref(),
        conn_info.handshake.is_post_quantum(),
    );
    let ja3_hash = conn_info.ja3_hash.clone();
    let ja4_hash = conn_info.ja4_hash.clone();

    trace!(
        "TLS connection from {} established (JA3={:?}, JA4={:?}, client={:?})",
        remote_addr,
        ja3_hash,
        ja4_hash,
        conn_info.client_name
    );

    // Create service that injects fingerprint headers and routes to axum
    let exchanges = Arc::clone(&activity);
    let service = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        let ci = conn_info.clone();
        let router = app.clone();
        let flight = exchanges.begin();
        req.extensions_mut()
            .insert(crate::conn_limits::ConnectionActivity(Arc::clone(
                &exchanges,
            )));

        async move {
            // Every connection-derived header, strip-then-set; see
            // FingerprintedConnection::apply_headers.
            ci.apply_headers(req.headers_mut(), is_http1);

            // Store connection info in extensions
            req.extensions_mut().insert(ci);
            req.extensions_mut().insert(ConnectInfo(remote_addr));

            // Convert hyper request to axum request
            let (parts, body) = req.into_parts();
            let body = Body::new(body);
            let req = Request::from_parts(parts, body);

            // Call the axum router
            let response = router.oneshot(req).await;

            match response {
                Ok(res) => Ok::<_, std::convert::Infallible>(in_flight_until_sent(res, flight)),
                Err(infallible) => match infallible {},
            }
        }
    });

    // Serve HTTP/1.1 and HTTP/2 connections (via ALPN negotiation)
    let io = TokioIo::new(tls_stream);
    let auto_builder = connection_builder(idle);

    if let Err(e) = serve_until_shutdown(
        auto_builder.serve_connection_with_upgrades(io, service),
        shutdown,
        &activity,
        idle,
    )
    .await
    {
        if !e.to_string().contains("connection reset") {
            debug!("HTTP connection error for {}: {}", remote_addr, e);
        }
    }
}

// ============================================================================
// PQC TLS Accept Loop with Full Fingerprinting (OpenSSL 3.5+)
// ============================================================================
// Combines post-quantum cryptography (ML-KEM) with TLS fingerprinting.
// Uses OpenSSL 3.5+ for PQC key exchange while maintaining ClientHello
// capture for JA3/JA4 fingerprint extraction.

/// Run PQC HTTP listener with custom TLS accept loop and full fingerprinting
///
/// This combines PQC (ML-KEM hybrid key exchange) with TLS-layer fingerprinting:
/// - Post-quantum resistant key exchange via OpenSSL 3.5+ ML-KEM
/// - Full JA3/JA4 fingerprint capture from ClientHello before handshake
/// - Early blocking of malicious fingerprints
/// - Unified security with both quantum resistance and bot detection
///
/// # Architecture
/// ```text
/// TcpListener
///    → Peek ClientHello (capture fingerprint)
///        → Early block if malicious fingerprint
///        → OpenSSL PQC TLS Handshake (ML-KEM)
///            → Inject fingerprint into request headers
///                → Hyper HTTP/1.1 service
///                    → Axum router with middleware stack
/// ```
#[cfg(feature = "pqc")]
#[expect(clippy::too_many_arguments)]
pub async fn run_http_listener_pqc_with_fingerprint(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    config: Arc<ProxyConfig>,
    pqc_provider: Arc<PqcTlsProvider>,
    shutdown_rx: watch::Receiver<()>,
    metrics: Arc<MetricsRegistry>,
    load_balancer: Arc<LoadBalancer>,
    sni_map: openssl_pqc::PqcSniMap,
    // The rustls listeners' resolver: connections that offer this server's
    // ECH are handed to rustls, which can decrypt them (OpenSSL 3.5 cannot).
    rustls_resolver: Arc<crate::tls::MultiDomainCertResolver>,
    // Shared with every other listener. Each of these built its own
    // `SecurityState` before, so a blocked IP, a rate-limit counter, an
    // observed fingerprint or a DB-synced blocklist entry existed only on
    // whichever listener happened to see it.
    security_state: SecurityState,
    // One limiter for the whole process, like `security_state`: a limiter per
    // listener gave a client a separate budget on every port and protocol.
    advanced_rate_limiter: Arc<AdvancedRateLimiter>,
    // Every reloaded configuration; the listener rebuilds its app from each.
    config_updates: watch::Receiver<Arc<ProxyConfig>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Read once here: `config` is moved into builders further down in
    // several of these functions.
    let proxy_trusted: Arc<[ipnet::IpNet]> = config.server.proxy_protocol_trusted.clone().into();
    let proxy_timeout = std::time::Duration::from_millis(config.server.proxy_protocol_timeout_ms);
    // The configuration a connection is accepted under: the latest reloaded
    // (its socket options, times, fingerprinting and 0-RTT), not the one
    // the listener started with
    let latest = config_updates.clone();
    let ech_updates = config_updates.clone();
    // SEC-002: with 0-RTT on, accepted through SSL_read_early_data and served
    // before the handshake completes, behind the same replay guard as the
    // rustls listener -- this one applied none. Made when 0-RTT is first on
    // and kept while it is, with what it has seen; a reload that turns 0-RTT
    // off turns it off here.
    let mut zero_rtt = config.tls.enable_0rtt.then(|| {
        crate::tls_acceptor::ZeroRttReplayGuard::from_config(
            &config.tls.zero_rtt_replay_protection,
            config.tls.zero_rtt_nonce_window_secs,
        )
    });
    let mut shutdown_rx = shutdown_rx;
    use openssl::ssl::SslContext;

    let port = addr.port();

    info!(
        "🔐🔍 Starting PQC HTTP listener with TLS-layer fingerprinting on {} (TCP)",
        addr
    );
    info!("🔍 Full JA3/JA4 fingerprinting enabled at TLS layer");
    info!("🛡️  PQC hybrid key exchange: ML-KEM via OpenSSL 3.5+");
    info!("📢 Will advertise Alt-Svc: h3=\":{}\"; ma=86400", port);

    // Create HTTP client for plain backend connections
    let fingerprint_extractor = Arc::new(FingerprintExtractor::new());
    let conn_metrics = metrics.clone();
    let tls_updates = config_updates.clone();
    let app = reloadable_app(
        &config,
        AppParts {
            port,
            metrics,
            load_balancer,
            security_state: security_state.clone(),
            rate_limiter: advanced_rate_limiter,
            fingerprint_extractor: fingerprint_extractor.clone(),
        },
        config_updates,
    );

    // ECH over TCP. OpenSSL 3.5 has no server-side ECH, so this listener
    // rejected every encrypted ClientHello: a browser reconnected without
    // ECH and sent the hostname in clear, while DNS advertised ECH and only
    // HTTP/3 (rustls) accepted it. A connection whose ClientHello offers
    // ECH goes to the rustls acceptor instead -- ECH, the same groups and
    // certificates, fingerprinting and 0-RTT guard -- which opens a held
    // config and answers any other with retry_configs.
    //
    // The route is current, not fixed at start-up: after every TLS reload
    // (`ech_config::reloads`) the config ids are read again and the rustls
    // acceptor's configurations rebuilt, so a key `ech-keygen` rotates in is
    // routed here as soon as the proxy notices it. A route read once at start
    // left a client using the newly published key on the OpenSSL path, which
    // cannot open ECH, until a restart.
    let ech_routes: Arc<arc_swap::ArcSwapOption<EchRoute>> =
        Arc::new(arc_swap::ArcSwapOption::from(
            current_ech_route(
                None,
                &config,
                &rustls_resolver,
                &fingerprint_extractor,
                &security_state,
            )?
            .map(Arc::new),
        ));
    {
        let (routes, resolver) = (Arc::clone(&ech_routes), Arc::clone(&rustls_resolver));
        let (extractor, state) = (fingerprint_extractor.clone(), security_state.clone());
        let mut reloads = crate::ech_config::reloads();
        let mut updates = ech_updates;
        let mut applied = rustls_tls_identity(&config);
        tokio::spawn(async move {
            let mut reloads_open = true;
            loop {
                // After a TLS reload, and after a reloaded configuration
                // that changes the rustls acceptor's TLS settings, which it
                // is built from as the rustls listeners are
                let config = tokio::select! {
                    changed = updates.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let config = updates.borrow_and_update().clone();
                        if rustls_tls_identity(&config) == applied {
                            continue;
                        }
                        config
                    }
                    changed = reloads.changed(), if reloads_open => {
                        if changed.is_err() {
                            reloads_open = false;
                            continue;
                        }
                        reloads.borrow_and_update();
                        updates.borrow().clone()
                    }
                };
                let previous = routes.load_full();
                match current_ech_route(previous.as_deref(), &config, &resolver, &extractor, &state)
                {
                    Ok(route) => {
                        routes.store(route.map(Arc::new));
                        applied = rustls_tls_identity(&config);
                    }
                    Err(e) => warn!(
                        "ECH over TCP: route not rebuilt after a TLS reload, keeping the previous one: {e}"
                    ),
                }
            }
        });
    }

    // Create OpenSSL PQC acceptor with SNI multi-domain support.
    // The `sni_map` was pre-built by the caller and is shared with the ACME
    // cert-update handler, so new certificates are hot-reloaded without restart.
    let cert_path_buf = std::path::Path::new(cert_path);
    let key_path_buf = std::path::Path::new(key_path);
    let ssl_acceptor = openssl_pqc::create_pqc_acceptor_with_sni(
        cert_path_buf,
        key_path_buf,
        &pqc_provider,
        sni_map.clone(),
    )
    .map_err(|e| format!("Failed to create PQC SSL acceptor: {}", e))?;

    // Get SSL context for creating new SSL instances
    let ssl_context: SslContext = ssl_acceptor.into_context();
    // The current context: a reloaded configuration that changes the TLS
    // settings swaps in a rebuilt one, and each connection takes whichever is
    // current when it arrives
    let ssl_context = Arc::new(arc_swap::ArcSwap::from_pointee(ssl_context));
    {
        let swap = Arc::clone(&ssl_context);
        spawn_pqc_tls_reload(
            PqcTlsReloads::of(tls_updates),
            &config,
            cert_path,
            key_path,
            Arc::clone(&pqc_provider),
            sni_map,
            move |acceptor| swap.store(Arc::new(acceptor.into_context())),
        );
    }

    // Get PQC status for logging
    let pqc_status = pqc_provider.status();
    let kem_info = if let Some(kem) = pqc_status.configured_kem {
        format!(
            "{} (Security Level {})",
            kem.openssl_name(),
            kem.security_level()
        )
    } else {
        "X25519MLKEM768 (default)".to_string()
    };

    // Bind TCP listener
    let listener = crate::inherited::tcp_listener(addr).await?;

    info!("✅ PQC TLS with fingerprinting configured");
    info!("🔒 OpenSSL version: {}", pqc_status.openssl_version);
    info!("🛡️  PQC KEM: {}", kem_info);
    info!(
        "🔒 Post-Quantum HTTPS reverse proxy ready on port {} (TCP)",
        port
    );
    info!("🔍 JA3/JA4 fingerprinting active at TLS layer");
    // SEC-A04: Hardcoded backend addresses removed from logs to prevent topology disclosure.

    // Accept loop with graceful shutdown
    loop {
        tokio::select! {
            accept_result = listener.accept() => {
                let (stream, remote_addr) = match accept_result {
                    Ok((stream, addr)) => (stream, crate::security::canonical_addr(addr)),
                    Err(e) => {
                        warn!("Failed to accept TCP connection: {}", e);
                        crate::conn_limits::after_accept_error(&e).await;
                        continue;
                    }
                };
                let Some(slot) = admit_connection(remote_addr, &security_state, &proxy_trusted)
                else {
                    continue;
                };

                // Nagle has to go on a client-facing socket. A proxy writes a
                // response and then waits, so a small write left buffered waits
                // out the peer's delayed-ACK timer -- 40 ms, on every response
                // whose last segment is short. `axum_server` covers the
                // listeners it owns via `NoDelayAcceptor`; this accept loop is
                // ours, so it has to do it here. Keep-alive probes go on with
                // it, so a peer that has gone is noticed.
                let current = Arc::clone(&latest.borrow());
                let times = ConnectionTimes::of(&current);
                crate::conn_limits::tune_client_socket(&stream, current.server.tcp_nodelay, times.idle);
                if current.tls.enable_0rtt && zero_rtt.is_none() {
                    zero_rtt = Some(crate::tls_acceptor::ZeroRttReplayGuard::from_config(
                        &current.tls.zero_rtt_replay_protection,
                        current.tls.zero_rtt_nonce_window_secs,
                    ));
                }

                // Clone resources for spawned task
                let ssl_ctx = ssl_context.load_full();
                let fp_extractor = fingerprint_extractor.clone();
                let sec_state = security_state.clone();
                let fp_config = current.fingerprint.clone();
                let router = app.clone();
                let conn_metrics_clone = conn_metrics.clone();
                let proxy_trusted = proxy_trusted.clone();
                let zero_rtt = zero_rtt.clone().filter(|_| current.tls.enable_0rtt);
                let conn_shutdown = shutdown_rx.clone();
                let ech_route = ech_routes.load_full().map(|route| EchRoute::clone(&route));

                tokio::spawn(async move {
                    // Held until the connection ends, and by a tunnel
                    // opened from it until the tunnel does
                    let activity = crate::conn_limits::Activity::holding(slot);
                    let mut stream = stream;
                    // PROXY header from a trusted load balancer, read in the
                    // connection's own task so a slow one cannot stall accept().
                    let remote_addr = match proxied_peer(&mut stream, remote_addr, &proxy_trusted, proxy_timeout).await {
                        Ok(Some(client)) => client,
                        Ok(None) => remote_addr,
                        Err(_) => return,
                    };
                    // Boxed: the handshake, its early-data decision and the
                    // served connection hold over 16 KiB across awaits, kept
                    // in an allocation of its own rather than in the task
                    Box::pin(handle_pqc_fingerprinted_connection(
                        stream,
                        remote_addr,
                        activity,
                        ech_route,
                        ssl_ctx,
                        fp_extractor,
                        sec_state,
                        fp_config,
                        router,
                        conn_metrics_clone,
                        zero_rtt,
                        times,
                        conn_shutdown,
                    ))
                    .await;
                });
            }

            _ = shutdown_rx.changed() => {
                info!("🛑 Received shutdown signal, stopping PQC HTTP listener");
                break;
            }
        }
    }

    info!("✅ PQC HTTP listener stopped gracefully");
    Ok(())
}

#[cfg(feature = "pqc")]
/// Capture what the OpenSSL PQC listener's handshake negotiated.
///
/// The rustls path builds the same facts in `HandshakeFacts::from_connection`;
/// this is the OpenSSL equivalent, reading the group through the FFI binding in
/// `pqc_tls::openssl_pqc::negotiated_group` rather than assuming it.
///
/// ECH is reported as `not-supported`: OpenSSL holds no ECH keys. Where the
/// node has ECH keys the PQC listener knows more and says so (see
/// [`openssl_ech_status`]).
fn pqc_handshake_facts(ssl: &openssl::ssl::SslRef) -> crate::tls_acceptor::HandshakeFacts {
    crate::tls_acceptor::HandshakeFacts {
        tls_version: Some(ssl.version_str().to_string()),
        cipher_suite: ssl.current_cipher().map(|c| c.name().to_string()),
        kex_group: crate::pqc_tls::openssl_pqc::negotiated_group(ssl),
        alpn: ssl
            .selected_alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
        ech: "not-supported",
        library: crate::tls_acceptor::TlsLibrary::OpenSsl,
        prepared: std::sync::OnceLock::default(),
    }
}

/// The ECH outcome of a connection the OpenSSL listener served itself.
///
/// With ECH keys on this node a ClientHello that offered ECH, sealed to one of
/// them or not, was handed to rustls before OpenSSL saw it: one served here
/// offered none, and `not-offered` says so. Without keys the listener cannot
/// tell, and `not-supported` says that instead. It used to say `not-supported`
/// either way, which a page read back to a visitor as this site having no ECH.
#[cfg(feature = "pqc")]
fn openssl_ech_status(ech_held: bool) -> &'static str {
    if ech_held {
        "not-offered"
    } else {
        "not-supported"
    }
}

/// The rustls acceptor the OpenSSL listener hands the ClientHellos it cannot
/// serve to (an ECH offer, a signature_algorithms_cert it would refuse, or a
/// delegated_credential offer for a certificate that allows delegation), the
/// config ids it holds ECH keys for (none on a node without keys), and the
/// certificates rustls serves.
#[cfg(feature = "pqc")]
#[derive(Clone)]
struct EchRoute {
    acceptor: Arc<FingerprintingTlsAcceptor>,
    config_ids: Arc<[u8]>,
    resolver: std::sync::Arc<crate::tls::MultiDomainCertResolver>,
}

/// The ECH route for the configs now on disk: none when there are none; else
/// `previous`'s acceptor with rebuilt configurations (its 0-RTT replay guard
/// and the rest of its state carry on), or a new acceptor when there was none.
#[cfg(feature = "pqc")]
fn current_ech_route(
    previous: Option<&EchRoute>,
    config: &Arc<ProxyConfig>,
    resolver: &std::sync::Arc<crate::tls::MultiDomainCertResolver>,
    fingerprint_extractor: &Arc<FingerprintExtractor>,
    security_state: &SecurityState,
) -> Result<Option<EchRoute>, Box<dyn std::error::Error + Send + Sync>> {
    // `pqc.provider = "openssl"`: OpenSSL serves every ClientHello
    if !config.pqc.provider.ech_to_rustls() {
        return Ok(None);
    }
    // Without ECH keys the route still takes what OpenSSL would refuse for
    // its signature_algorithms_cert; ECH offers then stay on OpenSSL
    let config_ids: Arc<[u8]> = if crate::ech_config::load().is_some() {
        crate::ech_config::config_ids().into()
    } else {
        Arc::from([])
    };
    if config_ids.is_empty() && previous.is_some_and(|r| !r.config_ids.is_empty()) {
        info!(
            "🔏 ECH over TCP: no ECH configs any more; ClientHellos offering ECH stay on OpenSSL"
        );
    }
    let acceptor = match previous {
        Some(route) => {
            let (main, http11_only) = fingerprinting_configs(config, resolver)?;
            route.acceptor.replace_configs(main, http11_only);
            Arc::clone(&route.acceptor)
        }
        None => Arc::new(build_fingerprinting_acceptor(
            config,
            resolver,
            fingerprint_extractor.clone(),
            security_state.clone(),
        )?),
    };
    if !config_ids.is_empty() && previous.map(|r| &*r.config_ids) != Some(&*config_ids) {
        info!(
            "🔏 ECH over TCP: ClientHellos offering ECH are served by rustls (config(s) {:02x?} held; any other answered with retry_configs)",
            config_ids
        );
    }
    Ok(Some(EchRoute {
        acceptor,
        config_ids,
        resolver: std::sync::Arc::clone(resolver),
    }))
}

/// How many bytes of `buf` (a peek of `n`) make the ClientHello whole: the
/// records it is in, as many as it spans (RFC 8446 section 5.1), at most the
/// buffer. `n` itself for something that is not a ClientHello's records.
pub(crate) fn client_hello_needs(buf: &[u8], n: usize) -> usize {
    if n == 0 {
        return n;
    }
    match crate::tls_acceptor::client_hello_records(&buf[..n]) {
        crate::tls_acceptor::HelloRecords::Needs(need) => need.min(buf.len()),
        _ => n,
    }
}

/// Peek the ClientHello's TLS record until it is whole (its length is in the
/// record header), the buffer is full, the peer closes, or `deadline`. None
/// when nothing came in time; otherwise the last peek's result.
///
/// The bytes are peeked, not read, so they stay for the TLS stack. A peek
/// returns at once while anything is queued, so the wait for the rest of a
/// record in flight is the kernel's: the receive low-water mark is set to what
/// the record needs (`crate::recv_low_water`) and the socket waited on until
/// it says readable, where this used to peek again every 2 ms (500 wake-ups a
/// second for each connection whose ClientHello trickled in). The mark is put
/// back to 1 before the TLS stack reads.
pub(crate) async fn peek_client_hello(
    stream: &TcpStream,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
) -> Option<std::io::Result<usize>> {
    let mut waited = false;
    let mut last = None;
    let result = loop {
        let n = match tokio::time::timeout_at(deadline, stream.peek(buf)).await {
            Err(_) => break last.map(Ok),
            Ok(Err(e)) => break Some(Err(e)),
            Ok(Ok(n)) => n,
        };
        let need = client_hello_needs(buf, n);
        // Whole, not a handshake record, or no more after the kernel said
        // there was (the peer closed or reset, which it reports as readable)
        if n >= need || (WAIT_IS_THE_KERNELS && last == Some(n)) {
            break Some(Ok(n));
        }
        last = Some(n);
        waited = true;
        match wait_for_record(stream, need, deadline).await {
            None => break Some(Ok(n)),
            Some(Err(e)) => break Some(Err(e)),
            Some(Ok(())) => {}
        }
    };
    #[cfg(unix)]
    if waited {
        let _ = crate::recv_low_water::set(stream, 1);
    }
    #[cfg(not(unix))]
    let _ = waited;
    result
}

/// Whether [`wait_for_record`] returns only when the kernel has more to say,
/// so a peek that finds nothing new after it means the peer is gone.
const WAIT_IS_THE_KERNELS: bool = cfg!(unix);

/// Wait until `need` bytes are queued on `stream`, the peer closes, or
/// `deadline` (None). The receive low-water mark makes it one wake-up.
#[cfg(unix)]
async fn wait_for_record(
    stream: &TcpStream,
    need: usize,
    deadline: tokio::time::Instant,
) -> Option<std::io::Result<()>> {
    // Forget the readiness the queued bytes gave, so the wait below is for the
    // kernel's next report: the record whole, or the peer gone. Before the
    // mark is set, not after: Linux reports readable when the mark is set on
    // a socket that already holds it (tcp_set_rcvlowat), and a report the
    // reactor took between the two was cleared here, leaving the wait for
    // one that never came while the rest of the record sat queued
    let _ = stream.try_io(tokio::io::Interest::READABLE, || {
        Err::<(), _>(std::io::ErrorKind::WouldBlock.into())
    });
    crate::recv_low_water::set(stream, need).ok()?;
    tokio::time::timeout_at(deadline, stream.readable())
        .await
        .ok()
}

/// Windows has no receive low-water mark for TCP: look again shortly. (The
/// proxy is built there, not deployed.)
#[cfg(not(unix))]
async fn wait_for_record(
    _stream: &TcpStream,
    _need: usize,
    deadline: tokio::time::Instant,
) -> Option<std::io::Result<()>> {
    let pause = std::time::Duration::from_millis(2);
    if tokio::time::Instant::now() + pause >= deadline {
        return None;
    }
    tokio::time::sleep(pause).await;
    Some(Ok(()))
}

// Every argument is a distinct per-connection dependency with no natural
// grouping; bundling them into a struct purely to satisfy the lint would add an
// indirection this accept path does not otherwise need.
#[cfg(feature = "pqc")]
#[expect(clippy::too_many_arguments)]
async fn handle_pqc_fingerprinted_connection<S>(
    stream: TcpStream,
    remote_addr: SocketAddr,
    activity: Arc<crate::conn_limits::Activity>,
    // Where a ClientHello OpenSSL cannot serve goes (an ECH offer, a
    // signature_algorithms_cert it would refuse); None with pqc.provider = "openssl"
    ech_route: Option<EchRoute>,
    ssl_context: Arc<openssl::ssl::SslContext>,
    fingerprint_extractor: Arc<FingerprintExtractor>,
    security_state: SecurityState,
    fingerprint_config: crate::config::FingerprintConfig,
    app: S,
    metrics: Arc<MetricsRegistry>,
    // Some when `tls.enable_0rtt`: the replay guard for ClientHellos that
    // offer early data.
    zero_rtt: Option<crate::tls_acceptor::ZeroRttReplayGuard>,
    times: ConnectionTimes,
    shutdown: watch::Receiver<()>,
) where
    S: tower::Service<Request<Body>, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    use openssl::ssl::Ssl;
    let (handshake_timeout, idle) = (times.handshake, times.idle);

    trace!("New TCP connection from {} (PQC mode)", remote_addr);
    let deadline = tokio::time::Instant::now() + handshake_timeout;

    // Peek at the ClientHello before TLS handshake: the whole record, which
    // a browser's (an ML-KEM key share, perhaps ECH) often spreads over two
    // TCP segments. The first segment alone missed extensions further on.
    let mut peek_buf = vec![0u8; 5 + 16 * 1024];
    let peeked = match peek_client_hello(&stream, &mut peek_buf, deadline).await {
        Some(r) => r,
        None => {
            debug!(
                "No ClientHello from {} within {:?}",
                remote_addr, handshake_timeout
            );
            return;
        }
    };
    let peek_len = peeked.as_ref().map(|n| *n).unwrap_or(0);

    // A ClientHello naming a passthrough route is relayed, not served
    let Some(stream) = passthrough::divert(stream, &peek_buf[..peek_len], remote_addr, idle).await
    else {
        return;
    };

    // A ClientHello offering ECH: rustls serves the connection (and
    // fingerprints it, once), whatever config it names. One sealed to a held
    // config is opened; one naming a config this server no longer holds (a
    // resolver still serving an old HTTPS record) or a GREASE one is answered
    // with retry_configs, which RFC 9849 section 7.1 requires of a server
    // configured with ECH and a real client reconnects with. Left on OpenSSL,
    // which cannot do ECH, a stale config got a bare rejection and the
    // client fell back to a cleartext ClientHello. A GREASE client ignores
    // the retry_configs (section 6.2), and costs no decryption: only the
    // config an offer names is tried.
    //
    // And a ClientHello whose signature_algorithms_cert lists no signature on
    // any certificate this server could answer it with: RFC 8446 section
    // 4.4.2.2 asks the server to send a chain of its choice, which rustls does
    // and OpenSSL refuses (handshake_failure), so one client got a handshake
    // or a refusal depending on the path it took.
    let ech_held = ech_route.as_ref().is_some_and(|r| !r.config_ids.is_empty());
    if let Some(route) = ech_route {
        let hello = &peek_buf[..peek_len];
        let ech =
            !route.config_ids.is_empty() && crate::ech_config::offered_config_id(hello).is_some();
        if ech
            || route.resolver.refused_for_cert_signatures(hello)
            || route.resolver.serves_delegated_credential(hello)
        {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            handle_fingerprinted_connection(
                stream,
                remote_addr,
                activity,
                route.acceptor,
                app,
                metrics,
                ConnectionTimes {
                    handshake: left,
                    idle,
                },
                shutdown,
            )
            .await;
            return;
        }
    }
    // Fingerprinting off: this listener serves for ECH alone, and judges no
    // ClientHello
    let capture = fingerprint_config.enabled && fingerprint_config.tls_layer_capture;
    let fingerprint_result = match peeked {
        Ok(n) if n > 0 && capture => {
            trace!("Peeked {} bytes of ClientHello from {}", n, remote_addr);
            fingerprint_extractor.process_client_hello(
                &peek_buf[..n],
                remote_addr.ip(),
                &security_state,
                &fingerprint_config,
            )
        }
        Ok(_) if !capture => crate::fingerprint::FingerprintResult {
            allowed: true,
            ja3_hash: None,
            ja4_hash: None,
            classification: None,
            client_name: None,
        },
        Ok(_) => {
            debug!("Empty peek from {}", remote_addr);
            crate::fingerprint::FingerprintResult {
                allowed: true,
                ja3_hash: None,
                ja4_hash: None,
                classification: None,
                client_name: None,
            }
        }
        Err(e) => {
            debug!("Failed to peek ClientHello from {}: {}", remote_addr, e);
            crate::fingerprint::FingerprintResult {
                allowed: true,
                ja3_hash: None,
                ja4_hash: None,
                classification: None,
                client_name: None,
            }
        }
    };

    // Check if connection should be blocked
    if !fingerprint_result.allowed {
        warn!(
            "Blocking PQC connection from {} due to fingerprint {:?}",
            remote_addr, fingerprint_result.ja3_hash
        );
        return;
    }

    // Log fingerprint info
    if let Some(ref ja3) = fingerprint_result.ja3_hash {
        let client = fingerprint_result
            .client_name
            .as_deref()
            .unwrap_or("unknown");
        debug!(
            "PQC TLS fingerprint from {}: JA3={}, JA4={:?}, client={}",
            remote_addr, ja3, fingerprint_result.ja4_hash, client
        );
    }

    // SEC-002: early data from a ClientHello (or ticket) the replay guard has
    // seen within the window, or cannot vouch for, is declined before any
    // handshake work; the handshake goes on without it.
    let early_data_accepted = match &zero_rtt {
        Some(guard) if peek_len > 0 => guard.accepts_early_data(&peek_buf[..peek_len]),
        _ => true,
    };

    // Create SSL instance and perform handshake
    let mut ssl = match Ssl::new(&ssl_context) {
        Ok(ssl) => ssl,
        Err(e) => {
            debug!("Failed to create SSL instance for {}: {}", remote_addr, e);
            return;
        }
    };
    if !early_data_accepted {
        // OpenSSL skips this connection's early data and completes the handshake
        if let Err(e) = ssl.set_max_early_data(0) {
            debug!("Declining early data from {}: {}", remote_addr, e);
            return;
        }
    }

    // Through SSL_read_early_data when 0-RTT is on: the stream is then served
    // as soon as the server's flight is out, early data first.
    let ssl_stream = match tokio::time::timeout_at(
        deadline,
        crate::early_data::OpensslStream::accept(
            ssl,
            stream,
            zero_rtt.is_some().then_some(handshake_timeout),
        ),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            metrics.handshake_failed();
            debug!("PQC TLS handshake failed for {}: {}", remote_addr, e);
            return;
        }
        Err(_) => {
            metrics.handshake_failed();
            debug!("PQC TLS handshake from {} timed out", remote_addr);
            return;
        }
    };

    // Detect HTTP protocol from ALPN negotiation (OpenSSL)
    let protocol = match ssl_stream.ssl().selected_alpn_protocol() {
        Some(b"h2") => ConnectionProtocol::Http2,
        _ => ConnectionProtocol::Http1,
    };
    // Counted open until this function returns, however it returns
    let _open = metrics.connections.connection_opened(protocol);
    let is_http1 = protocol == ConnectionProtocol::Http1;

    trace!(
        "PQC TLS connection from {} established (JA3={:?})",
        remote_addr,
        fingerprint_result.ja3_hash
    );

    // Extract fingerprint data for request injection
    let ja3_hash = fingerprint_result.ja3_hash.clone();
    let ja4_hash = fingerprint_result.ja4_hash.clone();
    let client_name = fingerprint_result.client_name.clone();
    let is_browser = fingerprint_result
        .classification
        .as_ref()
        .map(|c| matches!(c, crate::security::FingerprintClass::Browser))
        .unwrap_or(false);

    // Detect whether client presented a certificate (for per-route mTLS enforcement).
    let client_cert_present = ssl_stream.ssl().peer_certificate().is_some();

    let conn_info = crate::tls_acceptor::FingerprintedConnection {
        remote_addr,
        ja3_hash: ja3_hash.clone(),
        ja4_hash: ja4_hash.clone(),
        client_name: client_name.clone(),
        is_browser,
        handshake_done: ssl_stream.handshake_done(),
        client_cert_present,
        handshake: crate::tls_acceptor::HandshakeFacts {
            ech: openssl_ech_status(ech_held),
            ..pqc_handshake_facts(ssl_stream.ssl())
        },
    };
    metrics
        .tls
        .handshake_completed(true, conn_info.handshake.is_post_quantum());
    crate::pqc_policy::handshake_completed(
        conn_info.remote_addr.ip(),
        conn_info.handshake.kex_group.as_deref(),
        conn_info.handshake.is_post_quantum(),
    );

    // Create service that injects fingerprint headers
    let exchanges = Arc::clone(&activity);
    let service = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        let ci = conn_info.clone();
        let router = app.clone();
        let flight = exchanges.begin();
        req.extensions_mut()
            .insert(crate::conn_limits::ConnectionActivity(Arc::clone(
                &exchanges,
            )));

        async move {
            // Every connection-derived header, strip-then-set; see
            // FingerprintedConnection::apply_headers.
            ci.apply_headers(req.headers_mut(), is_http1);

            // Store connection info in extensions
            req.extensions_mut().insert(ci);
            req.extensions_mut().insert(ConnectInfo(remote_addr));

            // Convert and route
            let (parts, body) = req.into_parts();
            let body = Body::new(body);
            let req = Request::from_parts(parts, body);

            let response = router.oneshot(req).await;

            match response {
                Ok(res) => Ok::<_, std::convert::Infallible>(in_flight_until_sent(res, flight)),
                Err(infallible) => match infallible {},
            }
        }
    });

    // Serve HTTP/1.1 and HTTP/2 connections over PQC TLS (via ALPN negotiation)
    let io = TokioIo::new(ssl_stream);
    let auto_builder = connection_builder(idle);

    if let Err(e) = serve_until_shutdown(
        auto_builder.serve_connection_with_upgrades(io, service),
        shutdown,
        &activity,
        idle,
    )
    .await
    {
        if !e.to_string().contains("connection reset") {
            debug!("PQC HTTP connection error for {}: {}", remote_addr, e);
        }
    }
}

/// A place for one more client connection from `peer` under the connection
/// limits (`server.max_connections`, `security.max_connections_per_ip`), or
/// `None` when there is none: the connection is then closed unanswered.
///
/// The blocklist and the location rules are not applied here, as the QUIC
/// listener applies them before its handshake, and on purpose: a blocked or
/// geo-blocked visitor is answered with the error page that says why
/// (`RequestPolicy::error_page`), which takes a handshake. The QUIC refusal is
/// what sends a browser to TCP for that page, and an address that keeps
/// coming back after its 403s is banned at the firewall by fail2ban from the
/// access log.
fn admit_connection(
    peer: SocketAddr,
    security: &SecurityState,
    proxy_trusted: &[ipnet::IpNet],
) -> Option<crate::conn_limits::ConnectionSlot> {
    let ip = peer.ip();
    // A load balancer in front connects for all of its clients.
    let exempt = security.is_limit_exempt(&ip) || proxy_trusted.iter().any(|net| net.contains(&ip));
    let slot = crate::conn_limits::admit(ip, exempt);
    if slot.is_none() {
        debug!("Connection from {} refused: connection limit reached", peer);
    }
    slot
}

/// The HTTP/1.1 and HTTP/2 server for one client connection.
///
/// HTTP/2 flow control windows are 16 MB per stream and 64 MB per connection:
/// hyper's default (65535 bytes) caps a stream at about 8 Mbps at 60 ms RTT.
/// Both protocols get a timer, which hyper needs before it bounds anything:
/// a request's header must arrive within `idle`, and an HTTP/2 peer that
/// stops answering PING is dropped.
fn connection_builder(idle: std::time::Duration) -> AutoBuilder<TokioExecutor> {
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    connection_times(&mut builder, idle);
    builder
}

/// What every connection's HTTP is held to: a request head within `idle`
/// (between requests on a kept-alive HTTP/1.1 connection as well), and an
/// HTTP/2 peer that stops answering PINGs closed.
fn connection_times(builder: &mut AutoBuilder<TokioExecutor>, idle: std::time::Duration) {
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(idle);
    builder
        .http2()
        // RFC 8441: WebSockets over HTTP/2 (extended CONNECT)
        .enable_connect_protocol()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(H2_PING_INTERVAL))
        .keep_alive_timeout(H2_PING_TIMEOUT)
        .initial_stream_window_size(16 * 1024 * 1024u32)
        .initial_connection_window_size(64 * 1024 * 1024u32);
}

/// An `axum_server` handle that, when the process begins to shut down,
/// closes each connection once what it is doing is done, within the close
/// grace, as the other listeners' connections are.
fn shutdown_handle(mut shutdown: watch::Receiver<()>) -> axum_server::Handle<SocketAddr> {
    let handle = axum_server::Handle::new();
    let closing = handle.clone();
    tokio::spawn(async move {
        let _ = shutdown.changed().await;
        closing.graceful_shutdown(Some(CLOSE_GRACE));
    });
    handle
}

/// The two times a client connection is held to.
#[derive(Clone, Copy, Debug)]
struct ConnectionTimes {
    /// `tls.handshake_timeout_secs`, over the ClientHello peek and the handshake
    handshake: std::time::Duration,
    /// `server.max_idle_timeout_secs`: how long with nothing in flight
    idle: std::time::Duration,
}

impl ConnectionTimes {
    fn of(config: &ProxyConfig) -> Self {
        Self {
            handshake: std::time::Duration::from_secs(config.tls.handshake_timeout_secs),
            // The idle time QUIC connections are held to
            idle: std::time::Duration::from_secs(config.server.max_idle_timeout_secs.max(1)),
        }
    }
}

/// How often an HTTP/2 connection is pinged, and how long the answer may take.
const H2_PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(20);
const H2_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a connection asked to close, with nothing in flight, is given to
/// do so before it is dropped.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// `response`, with its body holding `flight`: the exchange stays in flight
/// until the body has been sent or dropped.
fn in_flight_until_sent(response: Response, flight: crate::conn_limits::InFlight) -> Response {
    use http_body_util::BodyExt as _;
    let (parts, body) = response.into_parts();
    let body = body.map_frame(move |frame| {
        let _held = &flight;
        frame
    });
    Response::from_parts(parts, Body::new(body))
}

/// Serve a connection until it ends -- and when the process begins to shut
/// down, have it finish what it is doing and close.
///
/// Stopping the accept loop is not enough. A browser's keep-alive or HTTP/2
/// connection stays open between requests, and each one is counted as active,
/// so the drain in `main` waited out its whole budget on connections that were
/// doing nothing: every restart refused new connections for 30s, the drain
/// timeout, plus startup. `graceful_shutdown` sends HTTP/2 GOAWAY and closes
/// HTTP/1.1 after the response in progress; requests already running finish.
async fn serve_until_shutdown<I, S, E, B>(
    conn: hyper_util::server::conn::auto::UpgradeableConnection<'_, I, S, E>,
    mut shutdown: watch::Receiver<()>,
    activity: &crate::conn_limits::Activity,
    idle: std::time::Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: hyper::service::Service<Request<hyper::body::Incoming>, Response = http::Response<B>> + Send,
    S::Future: Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    E: hyper_util::server::conn::auto::HttpServerConnExec<S::Future, B> + Send + Sync,
{
    tokio::pin!(conn);
    let mut relief = crate::memory_pressure::relief();
    // Until the process shuts down, or the connection has had nothing in
    // flight for `idle`, which is shorter while memory is short; and then a
    // connection with nothing in flight is closed at once.
    loop {
        let idle = crate::memory_pressure::idle_limit(idle);
        let wait = match activity.idle_for() {
            Some(quiet) if quiet >= idle => break,
            Some(quiet) => idle.saturating_sub(quiet),
            None => idle,
        };
        tokio::select! {
            result = conn.as_mut() => return result,
            _ = shutdown.changed() => {
                // A connection that has begun no exchange was opened to send
                // one: one accepted just before the shutdown, or still in its
                // handshake, had no chance to. It is given CLOSE_GRACE for its
                // first request, which is then answered before the close.
                if !activity.has_begun() {
                    tokio::select! {
                        result = conn.as_mut() => return result,
                        () = activity.first_exchange() => {}
                        () = tokio::time::sleep(CLOSE_GRACE) => {}
                    }
                }
                break;
            }
            () = tokio::time::sleep(wait) => {}
            () = crate::memory_pressure::idle_at_relief(&mut relief, activity) => {
                crate::memory_pressure::connection_shed();
                break;
            }
        }
    }
    // Asked to close: what is in flight finishes. A connection with nothing
    // in flight has only the close itself left to exchange, and a peer that
    // does not take part in it within the grace is dropped.
    conn.as_mut().graceful_shutdown();
    loop {
        tokio::select! {
            result = conn.as_mut() => return result,
            () = tokio::time::sleep(CLOSE_GRACE) => {
                if activity.idle_for().is_some() {
                    return Ok(());
                }
            }
        }
    }
}

/// The fields a request carries to its backend: the client's forwardable ones
/// ([`copy_forwardable_headers`]), the backend's `Host`, the forwarding fields
/// the proxy sets from the connection, the route's own and the request ID.
/// One definition for ordinary requests and WebSocket tunnels.
pub(crate) fn backend_request_headers(
    headers: &HeaderMap,
    host: &str,
    client_ip: std::net::IpAddr,
    port: u16,
    route: &crate::config::RouteConfig,
    request_id: Option<&(header::HeaderName, HeaderValue)>,
) -> HeaderMap {
    let mut h = HeaderMap::with_capacity(headers.len() + 8);
    copy_forwardable_headers(headers, &mut h);

    // Set correct host header for backend
    if let Ok(v) = HeaderValue::from_str(host) {
        h.insert(header::HOST, v);
    }

    // Add X-Forwarded headers
    if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
        h.insert("x-real-ip", v.clone());
        h.insert("x-forwarded-for", v);
    }
    h.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    h.insert("x-forwarded-port", HeaderValue::from(port));

    // Add route-specific headers
    for (key, value) in &route.add_headers {
        if let (Ok(name), Ok(val)) = (
            header::HeaderName::from_bytes(key.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            h.insert(name, val);
        }
    }
    if let Some((name, id)) = request_id {
        h.insert(name.clone(), id.clone());
    }

    // Forward client identity if configured
    if route.forward_client_identity {
        if let Some(ref header_name) = route.client_identity_header {
            if let (Ok(name), Ok(val)) = (
                header::HeaderName::from_bytes(header_name.as_bytes()),
                HeaderValue::from_str(&client_ip.to_string()),
            ) {
                h.insert(name, val);
            }
        }
    }

    // Mobile detection header
    if let Some(user_agent) = headers.get(header::USER_AGENT) {
        if let Ok(ua_str) = user_agent.to_str() {
            if is_mobile_user_agent(ua_str) {
                h.insert("x-mobile-request", HeaderValue::from_static("mobile"));
            }
        }
    }
    // A route that strips fields from its responses reads them whole
    crate::json_strip::prepare_backend_request(route, &mut h);
    h
}

/// Copy a client request's headers onto a backend request.
///
/// Every field but the hop-by-hop ones (RFC 9110 §7.6.1), pseudo-headers, the
/// proxy's internal early-data tag, the forwarding headers the proxy sets
/// from the connection itself -- which callers set after this, from what the
/// connection established -- and every other field a proxy or CDN uses to
/// tell an origin who the client is or what it asked for
/// ([`CLIENT_CLAIMED_FORWARDING`]). This proxy is the first hop: a client's
/// own `Forwarded: for=...;host=...`, `X-Forwarded-Host` or `True-Client-IP`
/// is the client's say-so, and an origin that trusts the hop in front of it
/// (Werkzeug's ProxyFix, Django's USE_X_FORWARDED_HOST, Rails, Spring) would
/// take it as ours. A route that wants one sent sets it with `add_headers`.
///
/// A repeated field is kept whole. There were three copies of this loop, for
/// TCP, TCP shadowing and HTTP/3, and all three used `insert`, which keeps only
/// the last value: `Accept: a` and `Accept: b` reached the backend as `b`, and
/// a cookie split across fields lost every crumb but the last on TCP. Cookie
/// fields are joined into one with `"; "` (RFC 9113 §8.2.3, RFC 9114 §4.2.1),
/// since the next hop may be HTTP/1.1 and a server that merges repeated
/// fields with `", "` would misparse them. A request dispatched as early data
/// carries `Early-Data: 1` (RFC 8470 §5.1), decided from the internal tag.
pub(crate) const CLIENT_CLAIMED_FORWARDING: [&str; 13] = [
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-server",
    "x-forwarded-prefix",
    "x-forwarded-path",
    "x-original-url",
    "x-rewrite-url",
    "x-original-host",
    "true-client-ip",
    "cf-connecting-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
];

pub(crate) fn copy_forwardable_headers(src: &http::HeaderMap, dst: &mut http::HeaderMap) {
    let mut cookie: Option<Vec<u8>> = None;
    for (name, value) in src {
        let n = name.as_str();
        if n.starts_with(':')
            || matches!(
                n,
                "host"
                    | "connection"
                    | "transfer-encoding"
                    | "upgrade"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "x-tls-early-data"
                    | "x-forwarded-for"
                    | "x-forwarded-proto"
                    | "x-forwarded-port"
                    | "x-real-ip"
            )
            || CLIENT_CLAIMED_FORWARDING.contains(&n)
        {
            continue;
        }
        if *name == header::COOKIE {
            let c = cookie.get_or_insert_with(Vec::new);
            if !c.is_empty() {
                c.extend_from_slice(b"; ");
            }
            c.extend_from_slice(value.as_bytes());
            continue;
        }
        dst.append(name.clone(), value.clone());
    }
    if let Some(v) = cookie.and_then(|c| HeaderValue::from_bytes(&c).ok()) {
        dst.insert(header::COOKIE, v);
    }
    if src
        .get("x-tls-early-data")
        .is_some_and(|v| v.as_bytes() == b"1")
    {
        dst.insert("early-data", HeaderValue::from_static("1"));
    }
}

struct CachedReplyMeta<'a> {
    headers: &'a HeaderMap,
    client_addr: SocketAddr,
    method: &'a Method,
    method_str: &'a str,
    path: &'a str,
    protocol_str: &'a str,
    referer: Option<&'a str>,
    user_agent: Option<&'a str>,
    host_str: &'a str,
    request_id: Option<&'a (header::HeaderName, HeaderValue)>,
}

fn finish_cached_response(
    state: &HttpListenerState,
    route: &crate::config::RouteConfig,
    mut resp: Response,
    meta: &CachedReplyMeta<'_>,
    elapsed: std::time::Duration,
) -> Response {
    // The entry may have been stored by another transport, as the
    // backend sent it: what the route does to a response's
    // headers is done to this one too.
    {
        let h = resp.headers_mut();
        for key in &route.remove_headers {
            if let Ok(name) = header::HeaderName::from_bytes(key.as_bytes()) {
                h.remove(&name);
            }
        }
        for (key, value) in &route.headers_override {
            if let (Ok(name), Ok(val)) = (
                header::HeaderName::from_bytes(key.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                h.insert(name, val);
            }
        }
        if route.stripe_compatibility {
            h.remove("cross-origin-embedder-policy");
            h.remove("cross-origin-opener-policy");
        }
        if let Some(server) = &state.server_header_value {
            h.insert(header::SERVER, server.clone());
        }
    }
    if let Some((name, id)) = meta.request_id {
        resp.headers_mut().insert(name.clone(), id.clone());
    }
    // The security layer leaves what the route decided alone, on
    // a stored response as on a new one.
    let owned = layers::RouteOwnedHeaders::of(route);
    if !owned.is_empty() {
        resp.extensions_mut().insert(owned);
    }
    let status = resp.status().as_u16();
    state
        .metrics
        .requests
        .request_end_full(status, elapsed, 0, 0, Some(meta.path));
    log_access(&AccessLogEntry {
        ja3: meta.headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
        ja4: meta.headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
        backend: Some("cache"),
        remote_addr: meta.client_addr,
        method: meta.method_str,
        path: meta.path,
        protocol: meta.protocol_str,
        status,
        body_size: if *meta.method == Method::HEAD {
            0
        } else {
            crate::access_logger::declared_body_size(resp.headers())
        },
        referer: meta.referer,
        user_agent: meta.user_agent,
        host: Some(meta.host_str),
        response_time_ms: elapsed.as_millis().try_into().unwrap_or(u64::MAX),
    });
    resp
}

fn try_serve_stale_on_error(
    state: &HttpListenerState,
    route: &crate::config::RouteConfig,
    cache_plan: Option<&crate::cache::CachePlan>,
    meta: &CachedReplyMeta<'_>,
    elapsed: std::time::Duration,
) -> Option<Response> {
    let stale = cache_plan.filter(|p| p.lookup).and_then(|p| {
        state
            .cache
            .lookup_stale_on_error(&p.key, *meta.method == Method::HEAD)
    })?;
    Some(finish_cached_response(state, route, stale, meta, elapsed))
}

/// Main proxy handler - routes requests to appropriate backends
async fn proxy_handler(
    State(state): State<Arc<HttpListenerState>>,
    RequestHost(host): RequestHost,
    ConnectInfo(client_addr): ConnectInfo<SocketAddr>,
    mut req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let conn_info = req
        .extensions()
        .get::<Arc<crate::tls_acceptor::FingerprintedConnection>>()
        .cloned();
    // `server.request_id_header`: resolved once, sent to the backend and echoed
    // on the response. `None` when the setting is empty.
    let request_id =
        crate::request_id::header_name(&state.config.server.request_id_header).map(|name| {
            let id = crate::request_id::resolve(&headers, &name);
            (name, id)
        });
    // The connection's real protocol, for the per-route HTTP/1.1 gate. Read here
    // rather than from `x-connection-protocol`: only two of the three TCP accept
    // loops injected that header, so the gate was inert on the third.
    let is_http11 = req.version() == http::Version::HTTP_11;
    // The protocol actually negotiated, for the access log. Every call site
    // below used to write a literal "HTTP/1.1", so h2 traffic was recorded as
    // h1 and the log could not tell the two apart.
    let protocol_str = crate::access_logger::protocol_name(req.version());
    // A WebSocket opening: an HTTP/1.1 GET with `Upgrade: websocket` (RFC
    // 6455), or an HTTP/2 extended CONNECT with `:protocol` websocket (RFC
    // 8441, offered with SETTINGS_ENABLE_CONNECT_PROTOCOL)
    let ws_extended_connect = req.method() == Method::CONNECT
        && req
            .extensions()
            .get::<hyper::ext::Protocol>()
            .is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"));
    let is_ws_upgrade = ws_extended_connect
        || (req.method() == Method::GET
            && headers
                .get("upgrade")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket")));
    let request_start = std::time::Instant::now();
    // A CONNECT this listener does not terminate (an extended CONNECT other
    // than WebSocket's, or a classic CONNECT: this is no forward proxy) is
    // answered at once, rather than its tunnel being read as a body
    if method == Method::CONNECT && !ws_extended_connect {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_IMPLEMENTED;
        return resp;
    }
    // In progress until this handler returns or is dropped
    let _in_progress = state.metrics.requests.request_start();
    // Strip port from host if present — the request's host includes the port
    // for non-standard ports (e.g. "tcp2.pqcrypta.com:4433"). All subsequent host
    // comparisons (tcp_only_hosts, route matching, etc.) expect bare hostnames.
    let host: String = crate::config::host_without_port(&host).to_string();
    // Routed and forwarded on the canonical path (dot segments, repeated
    // slashes, case); the WAF middleware has already seen the raw one
    let path = crate::path_canon::canonical_path(
        uri.path(),
        crate::path_canon::PathCanon::from(&state.config.server),
    )
    .into_owned();
    let method_str = method.to_string();
    let query = uri.query().map(|q| format!("?{}", q)).unwrap_or_default();
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let referer = headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let host_str = host.clone();

    debug!(
        "Incoming request: {} {} {} from {}",
        method, host, path, client_addr
    );

    // ── Conformance vhost — catalogue, session, report, badge ───────────────
    //
    // Handled in-process before route lookup, like the speedtest hosts below,
    // so no backend is required. Only ever on its own hostname: a request that
    // lands here by misrouting is served normally rather than being handed a
    // page about a suite the caller never asked for.
    if let Some(conf) = state.conformance.as_ref() {
        if conf.owns_host(&host_str) {
            if let Some(resp) = crate::conformance::http::route(
                conf,
                &method,
                &path,
                crate::security::canonical_addr(client_addr).ip(),
            ) {
                return resp;
            }
        }
    }

    // ── TCP-only speedtest hosts — true TCP-only speedtest (no Alt-Svc, no QUIC) ─
    // Handled in-process before route lookup so no backend is required.
    // Every host in tcp_only_hosts (each node lists its own: tcp, tcp2, tcp3).
    let is_native_tcp_speedtest = state.config.server.is_tcp_only_host(&host);
    if is_native_tcp_speedtest {
        // Echo the request's Origin when it is in the allowlist, so the TCP
        // speedtest works from any allowed front-end regardless of list order.
        // Fall back to the first allowed origin (then pqcrypta.com) when the
        // request has no Origin or it is not allowed.
        let cors_origin = speedtest_cors_origin(&state, &headers);

        // CORS preflight
        if method == Method::OPTIONS {
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::NO_CONTENT;
            let h = resp.headers_mut();
            h.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_str(&cors_origin)
                    .unwrap_or_else(|_| HeaderValue::from_static("https://pqcrypta.com")),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, OPTIONS"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("content-type"),
            );
            h.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("86400"),
            );
            return resp;
        }

        // Ping
        if method == Method::GET
            && (path == "/speedtest/tcp-ping" || path == "/speedtest/tcp-ping.php")
        {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX);
            let mut resp = axum::Json(serde_json::json!({ "ok": true, "ts": ts })).into_response();
            speedtest_cross_origin_headers(resp.headers_mut(), &cors_origin);
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, no-cache"),
            );
            return resp;
        }

        // Upload meter: what every request of one upload test delivered here
        // (see crate::speedtest_meter).
        if method == Method::GET && path == "/speedtest/tcp-upload-meter" {
            let snapshot = crate::speedtest_meter::test_id_from_query(uri.query())
                .and_then(|t| crate::speedtest_meter::snapshot(&t));
            let mut resp = match snapshot {
                Some(v) => axum::Json(v).into_response(),
                None => (
                    StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({ "error": "no_meter" })),
                )
                    .into_response(),
            };
            speedtest_cross_origin_headers(resp.headers_mut(), &cors_origin);
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, no-cache"),
            );
            return resp;
        }

        // Download — stream LCG-generated random bytes directly over TCP/H2
        if method == Method::GET && path == "/speedtest/tcp-download.php" {
            let bytes_requested: u64 = crate::speedtest::download_size(uri.query());
            let bytes_to_send: u64 =
                bytes_requested.clamp(65_536, crate::speedtest::MAX_DOWNLOAD_BYTES as u64);

            // A place under the client network's stream limit and the bytes
            // reserved from its hourly allowance (crate::speedtest_budget),
            // both held by the response body: charged as it is sent, the rest
            // given back if the client stops reading.
            let client = crate::security::canonical_addr(client_addr).ip();
            let refused = |body: serde_json::Value, retry_after: Option<u64>| {
                let mut resp = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
                if let Some(secs) = retry_after {
                    resp.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
                }
                speedtest_cross_origin_headers(resp.headers_mut(), &cors_origin);
                resp
            };
            let Some(slot) = crate::speedtest_budget::enter_stream(client) else {
                return refused(
                    serde_json::json!({
                        "error": "too_many_streams",
                        "max": crate::speedtest_budget::STREAMS_PER_NETWORK
                    }),
                    None,
                );
            };
            // The first block of the allowance, so a download it cannot
            // start is refused before any byte; the rest is drawn as the
            // bytes are sent.
            let allowance = match crate::speedtest_budget::reserve(
                client,
                crate::speedtest_budget::Direction::Download,
                bytes_to_send.min(crate::speedtest_budget::DRAW_BLOCK),
            ) {
                Ok(reservation) => reservation,
                Err(r) => {
                    let secs = r.retry_after.as_secs().max(1);
                    return refused(
                        serde_json::json!({"error": "budget_exhausted", "retry_after_secs": secs}),
                        Some(secs),
                    );
                }
            };

            // Pre-compute a 256 KiB pseudo-random chunk via LCG
            const CHUNK: usize = 256 * 1024;
            let mut lcg: u64 = 0xdead_beef_cafe_babe;
            let chunk_data: Vec<u8> = (0..CHUNK)
                .map(|_| {
                    lcg = lcg
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    u8::try_from(lcg >> 33 & 0xFF).unwrap_or(0)
                })
                .collect();
            let chunk_bytes = bytes::Bytes::from(chunk_data);

            let data_stream = futures_util::stream::unfold(
                (bytes_to_send, chunk_bytes, allowance, slot),
                move |(mut rem, chunk, mut allowance, slot)| async move {
                    if rem == 0 {
                        return None;
                    }
                    let n = usize::try_from(rem.min(CHUNK as u64)).unwrap_or(CHUNK);
                    // A download that spends the allowance ends there
                    allowance.draw(n as u64).ok()?;
                    let data = chunk.slice(..n);
                    rem -= n as u64;
                    Some((
                        Ok::<bytes::Bytes, std::io::Error>(data),
                        (rem, chunk, allowance, slot),
                    ))
                },
            );

            let mut resp = axum::response::Response::new(Body::from_stream(data_stream));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(v) = HeaderValue::from_str(&bytes_to_send.to_string()) {
                resp.headers_mut().insert(header::CONTENT_LENGTH, v);
            }
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, no-cache, must-revalidate"),
            );
            speedtest_cross_origin_headers(resp.headers_mut(), &cors_origin);
            resp.headers_mut()
                .insert("x-accel-buffering", HeaderValue::from_static("no"));
            info!(
                "[speedtest-dl/tcp] {} bytes → {}",
                bytes_to_send, client_addr
            );
            return resp;
        }

        // Upload POST is caught by the router before reaching proxy_handler;
        // all other paths on TCP-only speedtest hosts return 404.
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    // ─────────────────────────────────────────────────────────────────────────

    // Find matching route
    let route = state.config.find_route(Some(&host), &path, false);

    if let Some(route) = route {
        // Per-route secondary rate limit check.
        // The outer middleware checks rate limits before route resolution (route_name = None).
        // Routes listed in advanced_rate_limiting.route_limits get an additional targeted check
        // here, after route matching, using the route name as the limiter key.
        if let Some(limit) = state
            .config
            .advanced_rate_limiting
            .route_limit_for(route.name.as_deref(), &path)
        {
            // The connection's fingerprints, as the outer limiter has them:
            // a route keyed on ja3 or ja4 (`key_override`) counted by IP
            // without them
            let fingerprint = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from)
            };
            let route_ctx = build_context_from_request(
                client_addr.ip(),
                &headers,
                &path,
                method.as_str(),
                fingerprint("x-ja3-hash"),
                fingerprint("x-ja4-hash"),
                Some(limit.to_string()),
            );
            let verdict = state.rate_limiter.check(&route_ctx).await;
            let mut refused = match verdict {
                RateLimitResult::Allowed { .. } => None,
                RateLimitResult::Blocked { reason } => {
                    warn!(
                        "route limit {:?} refused {}: {}",
                        limit,
                        client_addr.ip(),
                        reason
                    );
                    Some((StatusCode::FORBIDDEN, "Forbidden").into_response())
                }
                RateLimitResult::Limited {
                    retry_after_ms,
                    limit,
                    ..
                } => {
                    let mut resp = (
                        StatusCode::TOO_MANY_REQUESTS,
                        "Rate limit exceeded for this endpoint",
                    )
                        .into_response();
                    let h = resp.headers_mut();
                    if let Ok(v) = HeaderValue::from_str(
                        &crate::rate_limiter::retry_after_secs(retry_after_ms).to_string(),
                    ) {
                        h.insert("retry-after", v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&limit.to_string()) {
                        h.insert("x-ratelimit-limit", v);
                    }
                    h.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
                    Some(resp)
                }
            };
            if let Some(resp) = refused.as_mut() {
                // The refusal CORS headers every other refusal carries, so a
                // page on an allowed origin reads the status rather than an
                // opaque CORS failure
                let cors = {
                    let sc = state.security.config.read();
                    crate::security::cors_refusal_headers(
                        &sc.refusal_cors_origins,
                        headers.get("origin").and_then(|v| v.to_str().ok()),
                    )
                };
                let h = resp.headers_mut();
                for (k, v) in cors {
                    if let Ok(v) = HeaderValue::from_str(&v) {
                        h.insert(k, v);
                    }
                }
            }
            if let Some(resp) = refused {
                return resp;
            }
        }

        // Handle redirect routes. Shared with the HTTP/3 path, which had no
        // redirect handling at all and answered 502 for these.
        if let Some((target, permanent)) = crate::route_gate::redirect_target(route, &path, &query)
        {
            if permanent {
                return Redirect::permanent(&target).into_response();
            }
            return Redirect::temporary(&target).into_response();
        }

        // Handle OPTIONS preflight for CORS
        if method == Method::OPTIONS {
            if let Some(ref cors) = route.cors {
                let req_origin = headers.get("origin").and_then(|v| v.to_str().ok());
                return handle_cors_preflight(cors, req_origin);
            }
        }

        // A WebSocket upgrade is always HTTP/1.1, so it bypasses the HTTP/1.1
        // gate below and later selects the tunnel path instead of a plain proxy.
        let ws_passthrough = is_ws_upgrade && route.supports_websocket;

        // Per-route gates: 0-RTT policy, the HTTP/1.1 restriction, internal-route
        // mTLS and HMAC proof-of-possession. Every one of these is the SAME
        // implementation the HTTP/3 path now runs — they used to live only here,
        // so a route protected by `mtls_required` or an `hmac_secret` was open
        // over HTTP/3. See `crate::route_gate`.
        {
            let path_and_query = uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or_else(|| uri.path());
            let gate_cx = crate::route_gate::GateContext {
                route,
                method: method.as_str(),
                path_and_query,
                path: &path,
                headers: &headers,
                verified_content_digest: req
                    .extensions()
                    .get::<crate::route_gate::VerifiedContentDigest>()
                    .map(|v| v.0.as_str()),
                client_ip: client_addr.ip(),
                is_http11,
                is_websocket_upgrade: is_ws_upgrade,
                is_http3: false,
                zero_rtt_safe_methods: &state.config.tls.zero_rtt_safe_methods,
                hmac_nonce_store: crate::route_gate::shared_nonce_store(),
            };
            if let crate::route_gate::GateOutcome::Refuse {
                status,
                headers: extra,
            } = crate::route_gate::evaluate(&gate_cx)
            {
                let mut resp = status.into_response();
                for (k, v) in extra {
                    if let Ok(val) = HeaderValue::from_str(&v) {
                        resp.headers_mut().insert(k, val);
                    }
                }
                return resp;
            }
        }

        // The response cache, behind the route's gates: a stored response
        // answers only a request the route itself would have let through.
        // (An upgrade is not an exchange a stored response can answer.)
        let cache_plan = state
            .cache
            .plan(&method, &headers, &host, &path, uri.query())
            .filter(|_| !is_ws_upgrade);
        let cached_meta = CachedReplyMeta {
            headers: &headers,
            client_addr,
            method: &method,
            method_str: &method_str,
            path: &path,
            protocol_str,
            referer: referer.as_deref(),
            user_agent: user_agent.as_deref(),
            host_str: &host_str,
            request_id: request_id.as_ref(),
        };
        // The fetch this request leads, when it is the first to miss: held
        // until its response is stored, so identical requests wait for it
        // rather than each going to the backend (ResponseCache::lookup).
        let _leading: Option<crate::cache::Leading> = if let Some(plan) =
            cache_plan.as_ref().filter(|plan| plan.lookup)
        {
            let (stored, leading) = state
                .cache
                .lookup_response(plan, &method, &path, &headers)
                .await;
            if let Some(resp) = stored {
                if resp
                    .extensions()
                    .get::<crate::cache::StaleWhileRevalidatePending>()
                    .is_some()
                {
                    crate::cache::spawn_stale_revalidation(crate::cache::StaleRevalidationJob {
                        cache: Arc::clone(&state.cache),
                        cache_key: plan.key.clone(),
                        credentialed: plan.credentialed,
                        method: method.clone(),
                        path_with_query: format!("{path}{query}"),
                        request_headers: headers.clone(),
                        host: host.clone(),
                        client_ip: client_addr.ip(),
                        listener_port: state.port,
                        route: route.clone(),
                        request_id: request_id.clone(),
                        config: Arc::clone(&state.config),
                        load_balancer: Arc::clone(&state.load_balancer),
                        security: Arc::clone(&state.security),
                        transport: crate::cache::RevalidationTransport::Http(Arc::clone(
                            &state.backend_client,
                        )),
                    });
                }
                let (client_tls, kex_group, post_quantum, ech, ja4) = match conn_info.as_ref() {
                    Some(ci) => (
                        true,
                        ci.handshake.kex_group.as_deref(),
                        ci.handshake
                            .kex_group
                            .as_ref()
                            .map(|_| ci.handshake.is_post_quantum()),
                        (!ci.handshake.ech.is_empty()).then_some(ci.handshake.ech),
                        ci.ja4_hash.as_deref(),
                    ),
                    None => (false, None, None, None, None),
                };
                state.metrics.tls.hndl_posture().record(
                    &crate::hndl_posture::RequestPostureInput {
                        client_tls,
                        kex_group,
                        post_quantum,
                        ech,
                        ja4,
                        configured_host: route.host.as_deref(),
                        configured_route: Some(
                            route.name.as_deref().unwrap_or(route.backend.as_str()),
                        ),
                        origin_configured_tls_mode: None,
                        origin_connected_leg: None,
                        enforced_refused: false,
                    },
                );
                return finish_cached_response(
                    &state,
                    route,
                    resp,
                    &cached_meta,
                    request_start.elapsed(),
                );
            }
            leading
        } else {
            None
        };

        // Track request timing for load balancer
        let request_start = std::time::Instant::now();

        // Check if backend is a pool first, then fall back to single backend
        let mut canary_cookie_to_set: Option<String> = None;
        // The place the pool gave this request: held to the end of a response
        // body, and given back at the head of an event stream, which can stay
        // open for as long as the client likes.
        let mut pool_slot: Option<crate::load_balancer::ConnectionSlot> = None;
        // The pool and what it chose by, for a member that cannot be reached:
        // the request goes on to another.
        let mut pool_choice: Option<(Arc<crate::load_balancer::BackendPool>, SelectionContext)> =
            None;
        let (mut backend_cfg, mut pool_server, pool_name, backend_timeout) =
            if let Some(pool) = state.load_balancer.get_pool(&route.backend) {
                let ctx = SelectionContext::for_request(
                    &pool,
                    &state.load_balancer.cookie_config,
                    &headers,
                    client_addr.ip(),
                    &path,
                    &host,
                    uri.query(),
                );

                // Select backend from pool
                let chosen = pool.select_queued(&ctx).await;
                pool_choice = Some((Arc::clone(&pool), ctx));
                match chosen {
                    Some(result) => {
                        let timeout = result.server.timeout;
                        canary_cookie_to_set = result.set_canary_cookie;
                        pool_slot = Some(result.slot);
                        (
                            std::borrow::Cow::Owned(result.server.backend_config()),
                            Some(result.server),
                            Some(route.backend.clone()),
                            timeout,
                        )
                    }
                    None => {
                        warn!(
                            "No healthy backends in pool '{}' for request {}",
                            route.backend, path
                        );
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "No healthy backends available",
                        )
                            .into_response();
                    }
                }
            } else if let Some(backend) = state.config.get_backend(&route.backend) {
                // Fall back to single backend (backward compatibility)
                // Check circuit breaker - if backend is unhealthy, reject early
                if !state.security.circuit_allows(&route.backend) {
                    warn!(
                        "Circuit breaker open for backend '{}', rejecting request",
                        route.backend
                    );
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Service temporarily unavailable",
                    )
                        .into_response();
                }

                (
                    std::borrow::Cow::Borrowed(backend),
                    None,
                    None,
                    Duration::from_millis(backend.timeout_ms),
                )
            } else {
                error!("Backend or pool not found: {}", route.backend);
                return (StatusCode::BAD_GATEWAY, "Backend not configured").into_response();
            };

        // A route may raise or lower the backend's timeout for its own traffic —
        // one slow endpoint (an LLM chat completion, a large PDF conversion)
        // should not force every other route on that backend to wait as long.
        // Applies to pool members too: the override is a property of the route,
        // not of whichever server the pool happened to pick.
        let timeout_for = |member_timeout: Duration| match route.timeout_override_ms {
            Some(ms) => Duration::from_millis(ms),
            None => member_timeout,
        };
        let mut backend_timeout = timeout_for(backend_timeout);

        // TLS to the backend by the one rule both transports use; see
        // `BackendConfig::wants_tls`.
        let backend_address = backend_cfg.address.as_str();
        let tls_mode = if backend_cfg.wants_tls() {
            TlsMode::Reencrypt
        } else {
            backend_cfg.tls_mode.clone()
        };
        // A passthrough backend is reached by SNI before TLS is terminated
        // (passthrough.rs); one named by an HTTP route is a configuration error
        if tls_mode == TlsMode::Passthrough {
            error!("Passthrough mode backend reached HTTP handler - this is a config error");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Invalid backend configuration",
            )
                .into_response();
        }

        debug!(
            "Proxying to backend: {}{}{} (TLS mode: {:?})",
            backend_address, path, query, tls_mode
        );

        // A WebSocket tunnel: the backend opened (its TLS settings, the
        // request's fields), then the client told yes and the two relayed.
        // Every path in this block returns.
        if ws_passthrough {
            let Some(on_upgrade) = req.extensions_mut().remove::<OnUpgrade>() else {
                error!(
                    "WebSocket request on route {:?} carries no upgrade",
                    route.name
                );
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let forwarded = backend_request_headers(
                &headers,
                &host,
                client_addr.ip(),
                state.port,
                &route,
                request_id.as_ref(),
            );
            let hold = crate::conn_limits::TunnelHold::of(req.extensions());
            return handle_websocket_tunnel(
                &backend_cfg,
                hold,
                forwarded,
                (!ws_extended_connect)
                    .then(|| headers.get(header::SEC_WEBSOCKET_KEY).cloned())
                    .flatten(),
                on_upgrade,
                &format!("{path}{query}"),
                &host,
                route.ws_idle_timeout_secs,
                ws_extended_connect,
            )
            .await;
        }

        // Build proxy request
        let mut proxy_req = Request::builder()
            .method(method.clone())
            .uri(format!("{path}{query}"));

        // The request's fields as the backend gets them
        if let Some(h) = proxy_req.headers_mut() {
            *h = backend_request_headers(
                &headers,
                &host,
                client_addr.ip(),
                state.port,
                &route,
                request_id.as_ref(),
            );
        }

        // Consume the request body now — WebSocket upgrades were handled above and always
        // returned early, so `req` was not moved in that branch.
        let verified_digest = req
            .extensions()
            .get::<crate::route_gate::VerifiedContentDigest>()
            .is_some();
        let body = req.into_body();
        // A signed route's body is read whole and held to the digests its
        // signature covered before any of it is forwarded
        // (security::signed_body), as over HTTP/3: the backend has it verified
        // and whole, or is never asked. Its memory is held while the request
        // lasts.
        let mut signed_body_memory = crate::body_budget::Reservation::new();
        let body = match crate::route_gate::expected_body_digest(route, &headers, verified_digest) {
            Some(digests) => {
                match crate::security::signed_body(
                    &state.security,
                    body,
                    &digests,
                    &mut signed_body_memory,
                )
                .await
                {
                    Ok(verified) => Body::from(verified),
                    Err(refusal) => return *refusal,
                }
            }
            None => body,
        };

        // Mirroring (route.shadow): the share of requests it names, decided
        // first, so only a request that is mirrored is read whole, and only
        // where a mirror has room to run (MAX_SHADOWS_IN_FLIGHT). Its body is
        // read as every buffered body is (security::whole_body), and a body
        // refused there is refused, not forwarded empty. The mirror and the
        // request share the one copy, counted in the body budget until both
        // are done with it.
        let shadow = route
            .shadow
            .as_ref()
            .filter(|s| !s.backend.is_empty() && rand::random_range(0..100u8) < s.percent.min(100))
            .and_then(|s| match state.config.get_backend(&s.backend) {
                Some(backend) => Some((s, backend)),
                None => {
                    warn!(
                        "Shadow backend '{}' not found in config for route {:?}",
                        s.backend, route.name
                    );
                    None
                }
            })
            .and_then(|(s, backend)| shadow_room().map(|room| (s, backend, room)));
        let (shadow, forward_body) = match shadow {
            Some((shadow_cfg, shadow_backend, room)) => {
                let mut memory = crate::body_budget::Reservation::new();
                match crate::security::whole_body(&state.security, body, &mut memory).await {
                    Ok(read) => {
                        let bytes = bytes::Bytes::from(read);
                        let held = ShadowHold {
                            _room: room,
                            memory: Arc::new(memory),
                        };
                        let forward = Body::new(HoldingBody {
                            body: Body::from(bytes.clone()),
                            _held: Arc::clone(&held.memory),
                        });
                        (Some((shadow_cfg, shadow_backend, held, bytes)), forward)
                    }
                    Err(refusal) => return *refusal,
                }
            }
            None => (None, body),
        };
        // The mirror's fields are the request's own, as the backend gets them
        let shadow_headers = shadow
            .as_ref()
            .and_then(|_| proxy_req.headers_ref().cloned());

        // Build and send request
        let proxy_request = match proxy_req.body(forward_body) {
            Ok(req) => req,
            Err(e) => {
                error!("Failed to build proxy request: {}", e);
                return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to build request")
                    .into_response();
            }
        };

        // Shadow mirroring: spawn fire-and-forget task concurrently with primary forward.
        // The client only receives the primary response; shadow response is logged + discarded.
        if let (Some((shadow_cfg, shadow_backend, held, bytes)), Some(fields)) =
            (shadow, shadow_headers)
        {
            spawn_shadow_request(
                shadow_cfg,
                ShadowRequest {
                    method: method.clone(),
                    uri: format!("{path}{query}"),
                    headers: fields,
                    body: bytes,
                },
                held,
                shadow_backend,
                state.backend_client.clone(),
            );
        }

        // Send request to backend (using appropriate client), bounded by the
        // per-backend/pool-server timeout so a hung backend can't hold the
        // connection open indefinitely.
        // Sent again where the backend's retry policy and the request allow
        // (BackendClient::send_with_retry); a timeout is the last attempt's.
        let mut sent = state
            .backend_client
            .send_or_hand_back(&backend_cfg, proxy_request, backend_timeout)
            .await;
        // A pool member that could not be reached was sent nothing of the
        // request: it leaves rotation (its health check puts it back) and the
        // request goes to another member, while the pool has one to offer.
        if let (Some((pool, ctx)), Some(pn)) = (&pool_choice, &pool_name) {
            for _ in 1..pool.member_count() {
                let (error, request) = match sent {
                    Err((crate::backend_client::SendError::Failed(error), Some(request))) => {
                        (error, request)
                    }
                    other => {
                        sent = other;
                        break;
                    }
                };
                if let Some(server) = &pool_server {
                    server.mark_unreachable();
                    state.load_balancer.record_completion(
                        pn,
                        server.as_ref(),
                        request_start.elapsed(),
                        false,
                    );
                }
                drop(pool_slot.take());
                let Some(next) = pool.select(ctx).filter(|next| {
                    pool_server
                        .as_ref()
                        .is_none_or(|failed| !Arc::ptr_eq(failed, &next.server))
                }) else {
                    sent = Err((crate::backend_client::SendError::Failed(error), None));
                    break;
                };
                warn!(
                    "Pool '{}': {} could not be reached ({:#}); sent to {}",
                    pn,
                    pool_server.as_ref().map_or("a member", |s| s.id.as_str()),
                    error,
                    next.server.id
                );
                backend_cfg = std::borrow::Cow::Owned(next.server.backend_config());
                backend_timeout = timeout_for(next.server.timeout);
                if next.set_canary_cookie.is_some() {
                    canary_cookie_to_set = next.set_canary_cookie;
                }
                pool_slot = Some(next.slot);
                pool_server = Some(next.server);
                sent = state
                    .backend_client
                    .send_or_hand_back(&backend_cfg, *request, backend_timeout)
                    .await;
            }
        }
        // A member that could not be reached and had no other to go to
        if let (Err((crate::backend_client::SendError::Failed(_), Some(_))), Some(server)) =
            (&sent, &pool_server)
        {
            server.mark_unreachable();
        }
        let result = match sent {
            Ok(sent) => Ok(Ok(sent)),
            Err((crate::backend_client::SendError::TimedOut(_), _)) => Err(()),
            Err((crate::backend_client::SendError::Failed(e), _)) => Ok(Err(e)),
        };

        {
            let (client_tls, kex_group, post_quantum, ech, ja4) = match conn_info.as_ref() {
                Some(ci) => (
                    true,
                    ci.handshake.kex_group.as_deref(),
                    ci.handshake
                        .kex_group
                        .as_ref()
                        .map(|_| ci.handshake.is_post_quantum()),
                    (!ci.handshake.ech.is_empty()).then_some(ci.handshake.ech),
                    ci.ja4_hash.as_deref(),
                ),
                None => (false, None, None, None, None),
            };
            let origin_connected_leg = result
                .as_ref()
                .ok()
                .and_then(|r| r.as_ref().ok())
                .and_then(|(_, lease)| lease.connection_facts())
                .map(|facts| crate::hndl_posture::OriginLegSecurity::from_upstream_facts(&facts));
            state
                .metrics
                .tls
                .hndl_posture()
                .record(&crate::hndl_posture::RequestPostureInput {
                    client_tls,
                    kex_group,
                    post_quantum,
                    ech,
                    ja4,
                    configured_host: route.host.as_deref(),
                    configured_route: Some(route.name.as_deref().unwrap_or(route.backend.as_str())),
                    origin_configured_tls_mode: Some(backend_cfg.tls_mode.clone()),
                    origin_connected_leg,
                    enforced_refused: false,
                });
        }

        match result {
            Err(_) => {
                let response_time = request_start.elapsed();

                // Record failure for circuit breaker
                state.security.record_backend_result(&route.backend, false);

                // Record failure for load balancer pool
                if let (Some(server), Some(ref pn)) = (&pool_server, &pool_name) {
                    state.load_balancer.record_completion(
                        pn,
                        server.as_ref(),
                        response_time,
                        false,
                    );
                }

                if let Some(resp) = try_serve_stale_on_error(
                    &state,
                    route,
                    cache_plan.as_ref(),
                    &cached_meta,
                    response_time,
                ) {
                    return resp;
                }

                warn!(
                    "Backend request to '{}' timed out after {}ms",
                    route.backend,
                    backend_timeout.as_millis()
                );

                // Record request metrics (skip error tracking for health check traffic)
                state.metrics.requests.request_end_full(
                    504,
                    request_start.elapsed(),
                    0,
                    0,
                    Some(&path),
                );

                let timeout_body = "Gateway Timeout";

                // Log backend timeout
                log_access(&AccessLogEntry {
                    ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
                    ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
                    backend: Some(route.backend.as_str()),
                    remote_addr: client_addr,
                    method: &method_str,
                    path: &path,
                    protocol: protocol_str,
                    status: 504,
                    body_size: timeout_body.len(),
                    referer: referer.as_deref(),
                    user_agent: user_agent.as_deref(),
                    host: Some(&host_str),
                    response_time_ms: request_start
                        .elapsed()
                        .as_millis()
                        .try_into()
                        .unwrap_or(u64::MAX),
                });

                (StatusCode::GATEWAY_TIMEOUT, timeout_body).into_response()
            }
            Ok(Ok((backend_response, lease))) => {
                let response_time = request_start.elapsed();

                // Record success for circuit breaker (single backend)
                state.security.record_backend_result(&route.backend, true);

                if backend_response.status().is_server_error() {
                    if let Some(resp) = try_serve_stale_on_error(
                        &state,
                        route,
                        cache_plan.as_ref(),
                        &cached_meta,
                        response_time,
                    ) {
                        if let (Some(server), Some(ref pn)) = (&pool_server, &pool_name) {
                            state.load_balancer.record_response(
                                pn,
                                server.as_ref(),
                                response_time,
                                backend_response.status().as_u16(),
                            );
                        }
                        drop((backend_response, lease));
                        return resp;
                    }
                }

                let (mut parts, incoming_body) = backend_response.into_parts();
                // The connection goes back to the pool when whoever reads this
                // body reaches its end.
                let incoming_body = crate::backend_client::ReleaseOnEnd::new(incoming_body, lease);

                crate::proxy::upgrade_backend_location(&mut parts.headers);

                // SSE / chunked-streaming fast path: skip buffering and pipe the body
                // directly to the client. Buffering an SSE stream would hold the entire
                // generation in memory and deliver it all at once when finished.
                let content_type = parts
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if content_type.contains("text/event-stream") {
                    // Release pool slot immediately — the streaming hyper connection keeps
                    // the underlying TCP socket open for as long as the body is live.
                    drop(pool_slot.take());
                    if let (Some(server), Some(ref pn)) = (&pool_server, &pool_name) {
                        state.load_balancer.record_response(
                            pn,
                            server.as_ref(),
                            response_time,
                            parts.status.as_u16(),
                        );
                    }
                    if let Some(ref cors) = route.cors {
                        let req_origin = headers.get("origin").and_then(|v| v.to_str().ok());
                        add_cors_headers(&mut parts.headers, cors, req_origin);
                    }
                    // Strip headers the route does not want forwarded, then
                    // its overrides, so an override can reinstate one
                    // deliberately (the two ran the other way round until
                    // 2026-10-11, against this comment); previously
                    // routes.remove_headers was parsed and never acted on, so a
                    // backend header listed there was still sent to the client.
                    for key in &route.remove_headers {
                        if let Ok(name) = header::HeaderName::from_bytes(key.as_bytes()) {
                            parts.headers.remove(&name);
                        }
                    }
                    for (key, value) in &route.headers_override {
                        if let (Ok(name), Ok(val)) = (
                            header::HeaderName::from_bytes(key.as_bytes()),
                            HeaderValue::from_str(value),
                        ) {
                            parts.headers.insert(name, val);
                        }
                    }
                    // Stripe compatibility, as on the buffered path below
                    if route.stripe_compatibility {
                        parts.headers.remove("cross-origin-embedder-policy");
                        parts.headers.remove("cross-origin-opener-policy");
                    }
                    // The security layer leaves what the route decided alone
                    let owned = layers::RouteOwnedHeaders::of(route);
                    if !owned.is_empty() {
                        parts.extensions.insert(owned);
                    }
                    route.apply_set_cookie_policy(&mut parts.headers);
                    parts.headers.remove("connection");
                    parts.headers.remove("transfer-encoding");
                    parts.headers.remove("upgrade");
                    if let Some((name, id)) = &request_id {
                        parts.headers.insert(name.clone(), id.clone());
                    }
                    if let Some(server) = &state.server_header_value {
                        parts.headers.insert(header::SERVER, server.clone());
                    }
                    // Remove content-length — SSE has no fixed length
                    parts.headers.remove("content-length");
                    let resp_status = parts.status.as_u16();
                    state.metrics.requests.request_end_full(
                        resp_status,
                        request_start.elapsed(),
                        0,
                        0,
                        Some(&path),
                    );
                    // This branch forwards the body without buffering it, so there is
                    // no length to log yet: the helper writes the line when the stream
                    // ends, or when the client disconnects mid-stream.
                    let body = logged_stream(
                        Body::new(incoming_body),
                        crate::access_logger::DeferredAccessLog {
                            ja3: headers
                                .get("x-ja3-hash")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            ja4: headers
                                .get("x-ja4-hash")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            backend: Some(route.backend.clone()),
                            remote_addr: client_addr,
                            method: method_str.clone(),
                            path: path.clone(),
                            protocol: protocol_str,
                            status: resp_status,
                            referer: referer.clone(),
                            user_agent: user_agent.clone(),
                            host: Some(host_str.clone()),
                            started: request_start,
                        },
                    );
                    return Response::from_parts(parts, body);
                }

                // Stream the body. Every response used to be buffered whole first,
                // capped at 100 MB, and a body over the cap — or a backend stream
                // that failed — became `unwrap_or_default()`: the backend's status
                // and headers with an EMPTY body. A 150 MB download arrived as a 200
                // with nothing in it. Buffering is kept only where a transformation
                // needs the whole document, and there a body that cannot be read is
                // a 502, never an empty 200. The live body holds the backend
                // connection open, so releasing the pool slot below does not cut it.
                let strip_json = crate::json_strip::applies(&route, &parts.headers);
                let body_source = if strip_json {
                    let read = axum::body::to_bytes(
                        Body::new(incoming_body),
                        crate::json_strip::MAX_BYTES,
                    )
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| {
                        crate::json_strip::strip(
                            bytes,
                            &route.strip_response_json_fields,
                            &mut parts.headers,
                        )
                        .map_err(|_| "its Content-Encoding does not decode".to_string())
                    });
                    match read {
                        Ok(bytes) => BodySource::Buffered(bytes),
                        Err(e) => {
                            warn!("Could not buffer {} for JSON field stripping: {}", path, e);
                            if let (Some(server), Some(ref pn)) = (&pool_server, &pool_name) {
                                state.load_balancer.record_completion(
                                    pn,
                                    server.as_ref(),
                                    response_time,
                                    false,
                                );
                            }
                            return (StatusCode::BAD_GATEWAY, "Bad Gateway").into_response();
                        }
                    }
                } else {
                    BodySource::Streamed(Body::new(HeldBody {
                        body: Body::new(incoming_body),
                        slot: pool_slot.take(),
                        on_failure: pool_server
                            .clone()
                            .zip(pool_name.clone())
                            .map(|(server, pool)| (Arc::clone(&state.load_balancer), pool, server)),
                    }))
                };

                // The response's outcome for the load balancer pool, at its
                // headers, as the SSE path does
                if let (Some(server), Some(ref pn)) = (&pool_server, &pool_name) {
                    state.load_balancer.record_response(
                        pn,
                        server.as_ref(),
                        response_time,
                        parts.status.as_u16(),
                    );
                }

                // Add CORS headers if configured
                if let Some(ref cors) = route.cors {
                    let req_origin = headers.get("origin").and_then(|v| v.to_str().ok());
                    add_cors_headers(&mut parts.headers, cors, req_origin);
                }

                // Add sticky session cookie if using pool with cookie affinity
                if let Some(server) = &pool_server {
                    if let Some(pool) = state.load_balancer.get_pool(&route.backend) {
                        if pool.affinity == crate::config::AffinityMode::Cookie {
                            let cookie = state
                                .load_balancer
                                .cookie_config
                                .generate_cookie(&server.id);
                            // Beside the backend's own cookies, not in
                            // place of them
                            if let Ok(val) = HeaderValue::from_str(&cookie) {
                                parts.headers.append(header::SET_COOKIE, val);
                            }
                        }
                    }
                }

                // Inject canary sticky cookie on first canary assignment
                if let Some(ref cookie_hdr) = canary_cookie_to_set {
                    if let Ok(val) = HeaderValue::from_str(cookie_hdr) {
                        parts.headers.append(header::SET_COOKIE, val);
                    }
                }

                // Strip headers the route does not want forwarded, then its
                // overrides (see above)
                for key in &route.remove_headers {
                    if let Ok(name) = header::HeaderName::from_bytes(key.as_bytes()) {
                        parts.headers.remove(&name);
                    }
                }
                for (key, value) in &route.headers_override {
                    if let (Ok(name), Ok(val)) = (
                        header::HeaderName::from_bytes(key.as_bytes()),
                        HeaderValue::from_str(value),
                    ) {
                        parts.headers.insert(name, val);
                    }
                }

                // The route's Set-Cookie policy (HttpOnly/Secure, Domain).
                route.apply_set_cookie_policy(&mut parts.headers);

                // Handle Stripe compatibility (remove COEP/COOP)
                if route.stripe_compatibility {
                    parts.headers.remove("cross-origin-embedder-policy");
                    parts.headers.remove("cross-origin-opener-policy");
                }
                // The security layer leaves what the route decided alone
                let owned = layers::RouteOwnedHeaders::of(route);
                if !owned.is_empty() {
                    parts.extensions.insert(owned);
                }

                // Strip hop-by-hop headers that must not be forwarded (RFC 9110 §7.6.1).
                // Apache sends `Connection: Upgrade` on HTTP/1.1 responses (suggesting
                // h2 upgrade), which hyper interprets as a protocol-upgrade response and
                // omits the HTTP body, causing clients to receive "Empty reply".
                // `transfer-encoding` is also hop-by-hop and is irrelevant after we've
                // already buffered the full body above.
                parts.headers.remove("connection");
                parts.headers.remove("transfer-encoding");
                parts.headers.remove("upgrade");

                // SEC-08: Version-agnostic Server header — do not disclose product name or
                // build version to clients. Attackers use Server headers to fingerprint
                // software and target known CVEs.
                if let Some(server) = &state.server_header_value {
                    parts.headers.insert(header::SERVER, server.clone());
                }
                if let Some((name, id)) = &request_id {
                    parts.headers.insert(name.clone(), id.clone());
                }

                // Build response from buffered body bytes.
                //
                // RFC 9110 §9.3.2: the headers on a HEAD response are the ones a
                // GET would have sent. These pages come off PHP-FPM chunked with
                // no Content-Length, and Apache correctly sends none on HEAD — but
                // `Body::from(Bytes::new())` reports an exact size of zero, so
                // hyper synthesised `content-length: 0` and every link checker,
                // uptime monitor, CDN probe and security scanner that uses HEAD
                // was told the page was empty.
                //
                // An empty *stream* has an unknown size hint, so hyper emits
                // whatever length headers the origin actually chose and nothing
                // more. Only applies when the origin sent no Content-Length; when
                // it did, that value is already correct and is passed through.
                let head_without_length =
                    method == Method::HEAD && !parts.headers.contains_key(header::CONTENT_LENGTH);
                let resp_status = parts.status.as_u16();

                // Record request metrics (skip error tracking for health check traffic)
                state.metrics.requests.request_end_full(
                    resp_status,
                    request_start.elapsed(),
                    0,
                    0,
                    Some(&path),
                );

                let response = match body_source {
                    BodySource::Streamed(_) if head_without_length => {
                        log_access(&AccessLogEntry {
                            ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
                            ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
                            backend: Some(route.backend.as_str()),
                            remote_addr: client_addr,
                            method: &method_str,
                            path: &path,
                            protocol: protocol_str,
                            status: resp_status,
                            body_size: 0,
                            referer: referer.as_deref(),
                            user_agent: user_agent.as_deref(),
                            host: Some(&host_str),
                            response_time_ms: request_start
                                .elapsed()
                                .as_millis()
                                .try_into()
                                .unwrap_or(u64::MAX),
                        });
                        Response::from_parts(
                            parts,
                            Body::from_stream(futures_util::stream::empty::<
                                Result<bytes::Bytes, std::io::Error>,
                            >()),
                        )
                    }
                    // The length is written to the access log when the stream ends.
                    BodySource::Streamed(body) => {
                        // Kept for the next request where the response allows
                        // it; a HEAD's has no body to keep.
                        let (parts, body) = match &cache_plan {
                            Some(plan) if method == Method::GET => state
                                .cache
                                .store_or_stream_for_listener(
                                    plan,
                                    request_id.as_ref().map(|(name, _)| name),
                                    parts,
                                    body,
                                    Some(&state.config.compression),
                                )
                                .await
                                .into_parts(),
                            _ => (parts, body),
                        };
                        Response::from_parts(
                            parts,
                            logged_stream(
                                body,
                                crate::access_logger::DeferredAccessLog {
                                    ja3: headers
                                        .get("x-ja3-hash")
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    ja4: headers
                                        .get("x-ja4-hash")
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    backend: Some(route.backend.clone()),
                                    remote_addr: client_addr,
                                    method: method_str.clone(),
                                    path: path.clone(),
                                    protocol: protocol_str,
                                    status: resp_status,
                                    referer: referer.clone(),
                                    user_agent: user_agent.clone(),
                                    host: Some(host_str.clone()),
                                    started: request_start,
                                },
                            ),
                        )
                    }
                    BodySource::Buffered(bytes) => {
                        log_access(&AccessLogEntry {
                            ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
                            ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
                            backend: Some(route.backend.as_str()),
                            remote_addr: client_addr,
                            method: &method_str,
                            path: &path,
                            protocol: protocol_str,
                            status: resp_status,
                            body_size: bytes.len(),
                            referer: referer.as_deref(),
                            user_agent: user_agent.as_deref(),
                            host: Some(&host_str),
                            response_time_ms: request_start
                                .elapsed()
                                .as_millis()
                                .try_into()
                                .unwrap_or(u64::MAX),
                        });
                        if head_without_length {
                            Response::from_parts(
                                parts,
                                Body::from_stream(futures_util::stream::empty::<
                                    Result<bytes::Bytes, std::io::Error>,
                                >()),
                            )
                        } else {
                            Response::from_parts(parts, Body::from(bytes))
                        }
                    }
                };

                response
            }
            Ok(Err(e)) => {
                let response_time = request_start.elapsed();

                // Record failure for circuit breaker
                state.security.record_backend_result(&route.backend, false);

                // Record failure for load balancer pool
                if let (Some(server), Some(ref pn)) = (&pool_server, &pool_name) {
                    state.load_balancer.record_completion(
                        pn,
                        server.as_ref(),
                        response_time,
                        false,
                    );
                }

                if let Some(resp) = try_serve_stale_on_error(
                    &state,
                    route,
                    cache_plan.as_ref(),
                    &cached_meta,
                    response_time,
                ) {
                    return resp;
                }

                error!("Backend request failed: {:#}", e);

                // Record request metrics (skip error tracking for health check traffic)
                state.metrics.requests.request_end_full(
                    502,
                    request_start.elapsed(),
                    0,
                    0,
                    Some(&path),
                );

                // The cause is in the log; the client is told only that the
                // gateway failed.
                let error_body = "Bad Gateway";

                // Log backend error
                log_access(&AccessLogEntry {
                    ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
                    ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
                    backend: Some(route.backend.as_str()),
                    remote_addr: client_addr,
                    method: &method_str,
                    path: &path,
                    protocol: protocol_str,
                    status: 502,
                    body_size: error_body.len(),
                    referer: referer.as_deref(),
                    user_agent: user_agent.as_deref(),
                    host: Some(&host_str),
                    response_time_ms: request_start
                        .elapsed()
                        .as_millis()
                        .try_into()
                        .unwrap_or(u64::MAX),
                });

                (StatusCode::BAD_GATEWAY, error_body).into_response()
            }
        }
    } else {
        // No route matched - return 404, an ordinary not-found. It was a
        // warning where this proxy serves the host, read as a gap in its
        // routes; what reached it were paths those hosts never serve (a
        // name server's DoH-only name and addresses, an MTA-STS host's root,
        // a scanner's /login on an address), 300 a day across the nodes. The
        // access log and the 404 count keep each one.
        debug!(
            "No route matched for {} {} (host served: {})",
            host,
            path,
            state.config.serves_host(&host)
        );

        // Record request metrics (skip error tracking for health check traffic)
        state
            .metrics
            .requests
            .request_end_full(404, request_start.elapsed(), 0, 0, Some(&path));

        // Log 404
        log_access(&AccessLogEntry {
            ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
            ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
            backend: route.map(|r| r.backend.as_str()),
            remote_addr: client_addr,
            method: &method_str,
            path: &path,
            protocol: protocol_str,
            status: 404,
            body_size: NO_ROUTE_BODY.len(),
            referer: referer.as_deref(),
            user_agent: user_agent.as_deref(),
            host: Some(&host_str),
            response_time_ms: request_start
                .elapsed()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
        });

        (StatusCode::NOT_FOUND, NO_ROUTE_BODY).into_response()
    }
}

/// How many mirrored requests may be in flight at once; past it a request
/// is not mirrored. Each holds its body, so their number bounds the memory
/// a slow or hung shadow backend can keep.
const MAX_SHADOWS_IN_FLIGHT: usize = 256;

static SHADOWS_IN_FLIGHT: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_SHADOWS_IN_FLIGHT)));

/// A place among the mirrors in flight, on every listener; None when
/// [`MAX_SHADOWS_IN_FLIGHT`] are, and the request is not mirrored.
pub(crate) fn shadow_room() -> Option<tokio::sync::OwnedSemaphorePermit> {
    let room = Arc::clone(&SHADOWS_IN_FLIGHT).try_acquire_owned().ok();
    if room.is_none() {
        debug!("Not mirrored: {MAX_SHADOWS_IN_FLIGHT} mirrors in flight");
    }
    room
}

/// What a mirror holds while it runs: its place among those in flight, and a
/// share of its body's place in the body budget, which the forwarded body
/// holds too.
struct ShadowHold {
    _room: tokio::sync::OwnedSemaphorePermit,
    memory: Arc<crate::body_budget::Reservation>,
}

/// A body that holds something (a body-budget share) until it is sent or
/// dropped.
struct HoldingBody<T> {
    body: Body,
    _held: T,
}

impl<T: Unpin + Send + 'static> hyper::body::Body for HoldingBody<T> {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// The request a mirror sends: the request's own, as its backend got it.
struct ShadowRequest {
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: bytes::Bytes,
}

/// Spawn a fire-and-forget shadow request to a secondary backend.
///
/// The spawned task runs independently of the caller; the client never sees the shadow
/// response. The whole exchange, the response's body included, is held to the shadow's
/// `timeout_ms`, and the body is read and let go piece by piece, never held. All
/// configurable values (timeout, marker header name/value, logging) come from
/// [`ShadowConfig`] — nothing is hardcoded.
fn spawn_shadow_request(
    shadow_cfg: &ShadowConfig,
    request: ShadowRequest,
    held: ShadowHold,
    shadow_backend: &BackendConfig,
    backend_client: Arc<BackendClient<Body>>,
) {
    let shadow_backend = shadow_backend.clone();
    let timeout_ms = shadow_cfg.timeout_ms;
    let log_responses = shadow_cfg.log_responses;
    let backend_name = shadow_cfg.backend.clone();
    let mut headers = request.headers;
    // Shadow marker header — configurable name and value
    if let (Ok(name), Ok(value)) = (
        header::HeaderName::from_bytes(shadow_cfg.shadow_header.as_bytes()),
        HeaderValue::from_str(&shadow_cfg.shadow_header_value),
    ) {
        headers.insert(name, value);
    }

    tokio::task::spawn(async move {
        let _held = held;
        let start = std::time::Instant::now();
        let mut builder = Request::builder()
            .method(request.method)
            .uri(request.uri.as_str());
        if let Some(h) = builder.headers_mut() {
            *h = headers;
        }
        let shadow_req = match builder.body(Body::from(request.body)) {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    "Shadow request build failed for backend '{}': {}",
                    backend_name, e
                );
                return;
            }
        };

        let exchange = async {
            let (resp, lease) = backend_client.send(&shadow_backend, shadow_req).await?;
            let status = resp.status();
            // Read to the end, and let go of, so the connection can be reused
            let mut body = resp.into_body();
            let whole = loop {
                match http_body_util::BodyExt::frame(&mut body).await {
                    None => break true,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break false,
                }
            };
            if whole {
                lease.release();
            }
            Ok::<_, anyhow::Error>(status)
        };
        match tokio::time::timeout(Duration::from_millis(timeout_ms), exchange).await {
            Ok(Ok(status)) => {
                if log_responses {
                    info!(
                        "Shadow → '{}' status={} latency={}ms",
                        backend_name,
                        status.as_u16(),
                        start.elapsed().as_millis()
                    );
                }
            }
            Ok(Err(e)) => {
                warn!("Shadow request to '{}' failed: {}", backend_name, e);
            }
            Err(_) => {
                warn!(
                    "Shadow request to '{}' timed out after {}ms",
                    backend_name, timeout_ms
                );
            }
        }
    });
}

/// Whether `host` (a Host with its port taken off) may be named in a
/// redirect: a host name, an IPv4 address, or a bracketed IPv6 address.
fn redirect_host_is_valid(host: &str) -> bool {
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<std::net::Ipv6Addr>().is_ok();
    }
    host.parse::<std::net::Ipv4Addr>().is_ok() || crate::host_names::is_host_name(host)
}

/// Run HTTP redirect server (port 80 → HTTPS) with ACME HTTP-01 challenge support
pub async fn run_http_redirect_server<S: std::hash::BuildHasher + Send + Sync + 'static>(
    port: u16,
    https_port: u16,
    acme_challenges: Option<
        Arc<
            parking_lot::RwLock<
                std::collections::HashMap<String, crate::acme::PendingChallenge, S>,
            >,
        >,
    >,
    // The configuration as last loaded or reloaded. Each request reads from
    // it: `http_redirect.redirect_to_https` (false: plain HTTP is refused, not
    // redirected; ACME challenges are answered either way),
    // `http_redirect.redirect_status` (301/302/307/308),
    // `http_redirect.allowed_domains` (AUD-02: a Host not listed gets 400
    // rather than a redirect an attacker named; empty disables the check) and
    // the path settings. Fixed at startup, a reload that added a domain left
    // its plain-HTTP visitors refused until a restart.
    config: tokio::sync::watch::Receiver<Arc<ProxyConfig>>,
    // `server.max_idle_timeout_secs`: how long a connection may have nothing
    // in flight, and how long its request head may take to arrive.
    idle: std::time::Duration,
    // Fires when the process begins to shut down.
    shutdown: watch::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // On the address every other listener binds (`server.bind_address`, as
    // `enable_ipv6` leaves it); this was `[::]` whatever the setting said
    let bind = config.borrow().server.effective_bind_address();
    // Loopback is outside the per-address limit while it is trusted
    // (`security.trust_loopback`, as last reloaded)
    let trusts_loopback = config.clone();
    let https_port_clone = https_port;

    let has_acme = acme_challenges.is_some();
    let lower = |domains: &[String]| -> Vec<String> {
        domains.iter().map(|d| d.to_ascii_lowercase()).collect()
    };

    let app = Router::new().fallback(move |RequestHost(host): RequestHost, uri: Uri| {
        let challenges = acme_challenges.clone();
        let (permitted, redirect_to_https, redirect_status, canon) = {
            let config = config.borrow();
            // The hosts a redirect may name: `allowed_domains`, or, when it
            // lists none, the hosts the routes serve. A Host no route serves
            // has nothing at the other end of the redirect
            let mut permitted = lower(&config.http_redirect.allowed_domains);
            // A route without a host serves every host: then any host may be
            // named, as long as it is a host (redirect_host_is_valid)
            let serves_any = config.routes.iter().any(|r| r.host.is_none());
            if permitted.is_empty() && !serves_any {
                permitted = config
                    .routes
                    .iter()
                    .filter_map(|r| r.host.as_deref())
                    .map(|h| crate::config::host_without_port(&h.to_ascii_lowercase()).to_string())
                    .collect();
                permitted.sort();
                permitted.dedup();
            }
            (
                permitted,
                config.http_redirect.redirect_to_https,
                StatusCode::from_u16(config.http_redirect.redirect_status)
                    .unwrap_or(StatusCode::PERMANENT_REDIRECT),
                crate::path_canon::PathCanon::from(&config.server),
            )
        };
        async move {
            let path = uri.path();

            // Serve ACME HTTP-01 challenges before redirecting
            if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
                if let Some(ref ch) = challenges {
                    if let Some(challenge) = ch.read().get(token) {
                        info!(
                            "Serving ACME challenge for token: {}...",
                            &token[..token.len().min(12)]
                        );
                        return (
                            axum::http::StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "text/plain")],
                            challenge.key_authorization.clone(),
                        )
                            .into_response();
                    }
                }
            }

            // AUD-02: Validate Host header against allowed domains before redirecting.
            // This prevents open-redirect attacks where an attacker sends
            //   GET / HTTP/1.1
            //   Host: evil.com
            // and the server responds with Location: https://evil.com/...
            // The name, without the port this request came to (the redirect
            // names the HTTPS port), and only a name or an address: never
            // userinfo, a path or anything else a Host can be made to carry
            let host_lower = host.to_ascii_lowercase();
            let host_name = crate::config::host_without_port(&host_lower).to_string();
            if !redirect_host_is_valid(&host_name) {
                debug!("HTTP redirect: refused a malformed Host: {}", host_lower);
                return axum::http::StatusCode::BAD_REQUEST.into_response();
            }
            if !permitted.is_empty() {
                // As a route matches its host: `*.example.com` covers the
                // apex and every name under it
                let named = |d: &String| match d.strip_prefix("*.") {
                    Some(apex) => host_name == apex || host_name.ends_with(&d[1..]),
                    None => d.as_str() == host_name,
                };
                if !permitted.iter().any(named) {
                    // At debug: scanners send an address or another name on
                    // port 80 all day, and each refusal was a warning
                    debug!(
                        "HTTP redirect: rejected request with unknown Host header: {} — \
                         not in allowed_domains list",
                        host_lower
                    );
                    return axum::http::StatusCode::BAD_REQUEST.into_response();
                }
            }

            // The path the HTTPS listener will route on: dot segments resolved,
            // slashes merged, and lowercased only where `normalize_paths` says
            // so. Lowercasing it unconditionally sent case-sensitive paths
            // (ERPNext's, on a node running normalize_paths = false) to a
            // different resource.
            let path = crate::path_canon::canonical_path(path, canon).into_owned();
            let query = uri.query().map(|q| format!("?{}", q)).unwrap_or_default();

            // Build HTTPS URL
            let https_url = if https_port_clone == 443 {
                format!("https://{}{}{}", host_name, path, query)
            } else {
                format!(
                    "https://{}:{}{}{}",
                    host_name, https_port_clone, path, query
                )
            };

            if !redirect_to_https {
                // The operator has turned the redirect off. Answering with a 301
                // anyway would make the setting meaningless, and quietly serving
                // the request over plain HTTP would be worse — so refuse.
                return (
                    StatusCode::BAD_REQUEST,
                    "This server does not serve plain HTTP. Use HTTPS.",
                )
                    .into_response();
            }

            match HeaderValue::from_str(&https_url) {
                Ok(location) => (redirect_status, [(header::LOCATION, location)]).into_response(),
                Err(_) => StatusCode::BAD_REQUEST.into_response(),
            }
        }
    });

    let addr: SocketAddr = format!("{bind}:{port}")
        .parse()
        .map_err(|e| format!("http_redirect on {bind}:{port}: {e}"))?;
    info!(
        "🔀 Starting HTTP→HTTPS redirect server on {} (ACME challenge support: {})",
        addr, has_acme
    );

    let listener = crate::inherited::tcp_listener(addr).await?;
    let exempt = move |ip: std::net::IpAddr| {
        ip.is_loopback() && trusts_loopback.borrow().security.trust_loopback
    };
    serve_plain(listener, app, idle, exempt, shutdown).await;
    Ok(())
}

/// Serve `app` over plain HTTP on `listener`, each connection held to what
/// every TLS listener's is: a place in `server.max_connections` and
/// `security.max_connections_per_ip`, keep-alive probes, the request head
/// within `idle`, closed after `idle` with nothing in flight, and at shutdown
/// closed once what it is doing is done (within the close grace).
///
/// TCP_NODELAY unconditionally, unlike the proxy listeners'
/// `server.tcp_nodelay`: this serves redirects and ACME challenges, so there
/// is never a stream for Nagle to coalesce and its only possible effect is a
/// delayed-ACK wait.
async fn serve_plain(
    listener: tokio::net::TcpListener,
    app: Router,
    idle: std::time::Duration,
    // Whether an address is outside the per-address connection limit
    exempt: impl Fn(std::net::IpAddr) -> bool,
    mut shutdown: watch::Receiver<()>,
) {
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    crate::conn_limits::after_accept_error(&e).await;
                    continue;
                }
            },
            _ = shutdown.changed() => return,
        };
        let Some(slot) = crate::conn_limits::admit(peer.ip(), exempt(peer.ip())) else {
            debug!("Connection from {} refused: connection limit reached", peer);
            continue;
        };
        crate::conn_limits::tune_client_socket(&stream, true, idle);
        let app = app.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let activity = crate::conn_limits::Activity::holding(slot);
            let exchanges = Arc::clone(&activity);
            let service =
                hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                    let router = app.clone();
                    let flight = exchanges.begin();
                    req.extensions_mut()
                        .insert(crate::conn_limits::ConnectionActivity(Arc::clone(
                            &exchanges,
                        )));
                    async move {
                        req.extensions_mut().insert(ConnectInfo(peer));
                        let (parts, body) = req.into_parts();
                        let response = router
                            .oneshot(Request::from_parts(parts, Body::new(body)))
                            .await;
                        match response {
                            Ok(res) => {
                                Ok::<_, std::convert::Infallible>(in_flight_until_sent(res, flight))
                            }
                            Err(infallible) => match infallible {},
                        }
                    }
                });
            let builder = connection_builder(idle);
            if let Err(e) = serve_until_shutdown(
                builder.serve_connection_with_upgrades(TokioIo::new(stream), service),
                shutdown,
                &activity,
                idle,
            )
            .await
            {
                debug!("Plain HTTP connection from {} ended: {}", peer, e);
            }
        });
    }
}

#[cfg(test)]
mod forwarding_tests {

    use super::copy_forwardable_headers;
    use http::{HeaderMap, HeaderValue};

    fn copied(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut src = HeaderMap::new();
        for (k, v) in pairs {
            src.append(*k, HeaderValue::from_static(v));
        }
        let mut dst = HeaderMap::new();
        copy_forwardable_headers(&src, &mut dst);
        dst
    }

    #[test]
    fn a_repeated_field_reaches_the_backend_whole() {
        let h = copied(&[("accept", "text/a"), ("accept", "text/b")]);
        let got: Vec<_> = h.get_all("accept").iter().collect();
        assert_eq!(got, ["text/a", "text/b"]);
    }

    #[test]
    fn cookie_crumbs_are_joined_into_one_field() {
        let h = copied(&[
            ("cookie", "one=1"),
            ("cookie", "two=2"),
            ("cookie", "three=3"),
        ]);
        assert_eq!(h.get_all("cookie").iter().count(), 1);
        assert_eq!(h.get("cookie").unwrap(), "one=1; two=2; three=3");
    }

    #[test]
    fn hop_by_hop_internal_and_forwarding_fields_are_not_copied() {
        let h = copied(&[
            ("connection", "keep-alive"),
            ("te", "trailers"),
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-port", "1"),
            ("x-real-ip", "6.6.6.6"),
            ("x-tls-early-data", "0"),
            ("user-agent", "t"),
        ]);
        assert_eq!(h.len(), 1, "only user-agent survives: {h:?}");
        assert!(h.get("early-data").is_none());
    }

    #[test]
    fn what_a_client_claims_about_the_forwarding_is_not_forwarded() {
        let mut pairs: Vec<(&'static str, &'static str)> = super::CLIENT_CLAIMED_FORWARDING
            .iter()
            .map(|n| (*n, "6.6.6.6"))
            .collect();
        pairs.push(("forwarded", "for=127.0.0.1;host=evil.example;proto=https"));
        pairs.push(("user-agent", "t"));
        let h = copied(&pairs);
        assert_eq!(h.len(), 1, "only user-agent survives: {h:?}");
    }

    #[test]
    fn a_request_dispatched_as_early_data_carries_early_data_1() {
        let h = copied(&[("x-tls-early-data", "1"), ("accept", "*/*")]);
        assert_eq!(h.get("early-data").unwrap(), "1");
        assert!(
            h.get("x-tls-early-data").is_none(),
            "the internal tag stays inside"
        );
    }
}

#[cfg(all(test, feature = "pqc"))]
mod pqc_reload_tests {
    use super::*;
    use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode, SslVersion};
    use std::os::unix::net::UnixStream;

    /// Whether a TLS 1.2-only client completes a handshake with `acceptor`.
    fn tls12_client_accepted(acceptor: &SslAcceptor) -> bool {
        let (server_end, client_end) = UnixStream::pair().expect("socket pair");
        let server_acceptor = acceptor.clone();
        let server = std::thread::spawn(move || server_acceptor.accept(server_end).is_ok());
        let mut connector = SslConnector::builder(SslMethod::tls_client()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        connector
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("max version");
        let client = connector
            .build()
            .configure()
            .expect("client config")
            .verify_hostname(false)
            .connect("reload.test", client_end)
            .is_ok();
        let server = server.join().expect("server thread");
        client && server
    }

    /// A client connecting by address sends no server name and verifies the
    /// certificate against the address. The OpenSSL listener gives it the
    /// certificate naming the address, not the acceptor's default; a name
    /// still gets its own.
    #[test]
    fn a_client_connecting_by_address_gets_the_certificate_naming_the_address() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut ders = Vec::new();
        for (name, names) in [
            ("primary.example", vec!["primary.example"]),
            ("ns.example", vec!["ns.example", "127.0.0.1"]),
        ] {
            let cert = rcgen::generate_simple_self_signed(
                names.into_iter().map(str::to_string).collect::<Vec<_>>(),
            )
            .expect("self-signed certificate");
            std::fs::write(dir.path().join(format!("{name}.crt")), cert.cert.pem()).expect("crt");
            std::fs::write(
                dir.path().join(format!("{name}.key")),
                cert.signing_key.serialize_pem(),
            )
            .expect("key");
            ders.push(cert.cert.der().to_vec());
        }
        let mut config = ProxyConfig::default();
        // Classical groups only: the test needs no ML-KEM openssl binary
        config.pqc.enabled = false;
        let provider =
            PqcTlsProvider::new(&config.pqc).with_tls_settings(&config.tls, config.client_auth());
        let sni_map = openssl_pqc::build_sni_map(dir.path(), &provider, &[]);
        let acceptor = openssl_pqc::create_pqc_acceptor_with_sni(
            &dir.path().join("primary.example.crt"),
            &dir.path().join("primary.example.key"),
            &provider,
            sni_map,
        )
        .expect("acceptor");

        // Each handshake trusts only the certificate it should get: the two
        // self-signed certificates share rcgen's subject name, and OpenSSL
        // finds a trusted certificate by subject
        // Each handshake trusts only the certificate it should get: the two
        // self-signed certificates share rcgen's subject name, and OpenSSL
        // finds a trusted certificate by subject. By address, the client
        // verifies 127.0.0.1 and sends `sni` as the server name if given (the
        // crate's connect() never sends an address, as RFC 6066 3 asks; a
        // GnuTLS client such as kdig does).
        let received = |sni: Option<&str>, by_address: bool, expected: &[u8]| {
            let (server_end, client_end) = UnixStream::pair().expect("socket pair");
            let server_acceptor = acceptor.clone();
            let server = std::thread::spawn(move || server_acceptor.accept(server_end).is_ok());
            let mut connector = SslConnector::builder(SslMethod::tls_client()).expect("connector");
            connector
                .cert_store_mut()
                .add_cert(openssl::x509::X509::from_der(expected).expect("der"))
                .expect("trust");
            connector.set_verify(SslVerifyMode::PEER);
            let mut client = connector.build().configure().expect("client config");
            let stream = if by_address {
                client.set_use_server_name_indication(false);
                client.set_verify_hostname(false);
                client
                    .param_mut()
                    .set_ip(std::net::IpAddr::from([127, 0, 0, 1]))
                    .expect("verify the address");
                if let Some(name) = sni {
                    client.set_hostname(name).expect("server name");
                }
                client.connect("127.0.0.1", client_end)
            } else {
                client.connect(sni.expect("a name"), client_end)
            }
            .expect("handshake verified");
            assert!(server.join().expect("server thread"));
            stream
                .ssl()
                .peer_certificate()
                .expect("a certificate")
                .to_der()
                .expect("der")
        };
        assert_eq!(received(None, true, &ders[1]), ders[1], "by address");
        for literal in ["127.0.0.1", "::1", "[::1]"] {
            assert_eq!(
                received(Some(literal), true, &ders[1]),
                ders[1],
                "by address, {literal} sent as the server name"
            );
        }
        assert_eq!(
            received(Some("primary.example"), false, &ders[0]),
            ders[0],
            "by name"
        );
        assert_eq!(
            received(Some("ns.example"), false, &ders[1]),
            ders[1],
            "by its own name"
        );

        // A name no certificate covers is refused, unrecognized_name, as the
        // rustls (QUIC) listeners refuse it, not given the default certificate
        let (server_end, client_end) = UnixStream::pair().expect("socket pair");
        let server_acceptor = acceptor.clone();
        let server = std::thread::spawn(move || server_acceptor.accept(server_end).is_ok());
        let mut connector = SslConnector::builder(SslMethod::tls_client()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        let refused = connector
            .build()
            .configure()
            .expect("client config")
            .verify_hostname(false)
            .connect("elsewhere.example", client_end);
        assert!(
            !server.join().expect("server thread"),
            "the handshake is refused"
        );
        let error = refused.expect_err("no certificate for elsewhere.example");
        assert!(
            format!("{error:?}").contains("unrecognized name"),
            "the alert names the reason: {error:?}"
        );
    }

    /// A certificate added to the certificates directory reaches the OpenSSL
    /// listener with the TLS reload that brings it to QUIC, with no restart and
    /// no change to the configuration: the SNI contexts are rebuilt from the
    /// directory. Only an ACME issuance or a changed `[pqc]`/`[tls]` rebuilt
    /// them, so a certificate put there by anything else (the delegated
    /// credentials test host's) was served over QUIC and not over TCP.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tls_reload_brings_a_new_certificate_to_the_openssl_listener() {
        let dir = tempfile::tempdir().expect("temp dir");
        let write = |name: &str| {
            let cert = rcgen::generate_simple_self_signed(vec![name.to_string()])
                .expect("self-signed certificate");
            std::fs::write(dir.path().join(format!("{name}.crt")), cert.cert.pem())
                .expect("write certificate");
            std::fs::write(
                dir.path().join(format!("{name}.key")),
                cert.signing_key.serialize_pem(),
            )
            .expect("write key");
        };
        write("first.test");
        let cert_path = dir.path().join("first.test.crt");
        let key_path = dir.path().join("first.test.key");

        let mut config = ProxyConfig::default();
        // Classical groups only: the test needs no ML-KEM openssl binary
        config.pqc.enabled = false;
        config.tls.cert_path = cert_path.clone();
        config.tls.key_path = key_path.clone();
        let provider = Arc::new(
            PqcTlsProvider::new(&config.pqc).with_tls_settings(&config.tls, config.client_auth()),
        );
        let sni_map =
            openssl_pqc::build_sni_map(dir.path(), &provider, &config.server.http11_only_hosts);
        assert_eq!(sni_map.read().len(), 1);

        let (_config_tx, config_rx) = watch::channel(Arc::new(config.clone()));
        let (reloads_tx, reloads_rx) = watch::channel(0u64);
        let (installed_tx, mut installed_rx) = tokio::sync::mpsc::unbounded_channel();
        spawn_pqc_tls_reload(
            PqcTlsReloads {
                config: config_rx,
                material: reloads_rx,
            },
            &config,
            cert_path.to_str().expect("utf-8 path"),
            key_path.to_str().expect("utf-8 path"),
            Arc::clone(&provider),
            sni_map.clone(),
            move |_acceptor| {
                let _ = installed_tx.send(());
            },
        );

        write("second.test");
        reloads_tx.send(1).expect("send");
        tokio::time::timeout(std::time::Duration::from_secs(30), installed_rx.recv())
            .await
            .expect("the TLS reload rebuilt the acceptor")
            .expect("install channel open");
        assert_eq!(
            sni_map.read().len(),
            2,
            "the certificate added before the reload has a context"
        );
    }

    /// A reloaded `[tls]` reaches the OpenSSL listener: allowing TLS 1.2 lets a
    /// 1.2-only client in that the startup acceptor (TLS 1.3 only) refused,
    /// with no restart. Before, `--watch-config` logged the reload and the
    /// acceptor kept its startup settings, `[pqc]` groups included.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reloaded_tls_settings_rebuild_the_openssl_acceptor() {
        let dir = tempfile::tempdir().expect("temp dir");
        let cert = rcgen::generate_simple_self_signed(vec!["reload.test".to_string()])
            .expect("self-signed certificate");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write certificate");
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key");

        let mut config = ProxyConfig::default();
        // Classical groups only: the test needs no ML-KEM openssl binary
        config.pqc.enabled = false;
        config.tls.min_version = "1.3".to_string();
        config.tls.cert_path = cert_path.clone();
        config.tls.key_path = key_path.clone();

        let provider = Arc::new(
            PqcTlsProvider::new(&config.pqc).with_tls_settings(&config.tls, config.client_auth()),
        );
        let sni_map =
            openssl_pqc::build_sni_map(dir.path(), &provider, &config.server.http11_only_hosts);
        let startup = openssl_pqc::create_pqc_acceptor_with_sni(
            &cert_path,
            &key_path,
            &provider,
            sni_map.clone(),
        )
        .expect("startup acceptor");
        let current = Arc::new(arc_swap::ArcSwap::from_pointee(startup));
        assert!(
            !tls12_client_accepted(&current.load()),
            "the startup acceptor is TLS 1.3 only"
        );

        let (tx, rx) = watch::channel(Arc::new(config.clone()));
        // No TLS reload in this test: its own channel, not the process's
        let (_reloads_tx, reloads_rx) = watch::channel(0u64);
        let (installed_tx, mut installed_rx) = tokio::sync::mpsc::unbounded_channel();
        let swap = Arc::clone(&current);
        spawn_pqc_tls_reload(
            PqcTlsReloads {
                config: rx,
                material: reloads_rx,
            },
            &config,
            cert_path.to_str().expect("utf-8 path"),
            key_path.to_str().expect("utf-8 path"),
            Arc::clone(&provider),
            sni_map,
            move |acceptor| {
                swap.store(Arc::new(acceptor));
                let _ = installed_tx.send(());
            },
        );

        // A reload that leaves the TLS settings alone rebuilds nothing
        let mut unrelated = config.clone();
        unrelated.server.max_connections += 1;
        tx.send(Arc::new(unrelated)).expect("send");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(500), installed_rx.recv())
                .await
                .is_err(),
            "nothing rebuilt for a reload outside [pqc], [tls] and http11_only_hosts"
        );

        // As main's reload handler does: the shared provider first, then the
        // configuration to the listeners
        let mut reloaded = config.clone();
        reloaded.tls.min_version = "1.2".to_string();
        provider.update_tls_settings(&reloaded.tls, reloaded.client_auth());
        tx.send(Arc::new(reloaded)).expect("send");

        tokio::time::timeout(std::time::Duration::from_secs(30), installed_rx.recv())
            .await
            .expect("the reload rebuilt the acceptor")
            .expect("install channel open");
        assert!(
            installed_rx.try_recv().is_err(),
            "one rebuild, for the one reload that changed the TLS settings"
        );
        assert!(
            tls12_client_accepted(&current.load()),
            "the rebuilt acceptor allows TLS 1.2"
        );
    }
}

#[cfg(all(test, feature = "pqc"))]
mod ech_status_tests {
    use super::openssl_ech_status;

    /// A node with ECH keys hands every ClientHello that offers ECH to rustls,
    /// so one OpenSSL serves offered none; a node without keys cannot tell.
    #[test]
    fn the_openssl_listener_says_not_offered_where_this_node_holds_ech_keys() {
        assert_eq!(openssl_ech_status(true), "not-offered");
        assert_eq!(openssl_ech_status(false), "not-supported");
    }
}

#[cfg(test)]
mod connection_lifetime_tests {
    use super::*;

    /// A hyper server for one side of an in-memory connection, answering
    /// every request 200; it returns as `serve_until_shutdown` does.
    async fn serve_one(
        server: tokio::io::DuplexStream,
        shutdown: watch::Receiver<()>,
        idle: Duration,
    ) {
        let activity = crate::conn_limits::Activity::new();
        let service = hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
            Ok::<_, Infallible>(Response::new(Body::empty()))
        });
        let builder = connection_builder(idle);
        let _ = serve_until_shutdown(
            builder.serve_connection_with_upgrades(TokioIo::new(server), service),
            shutdown,
            &activity,
            idle,
        )
        .await;
    }

    /// A client that connects and says nothing is closed once it has been
    /// idle for the idle time, and dropped if it does not take part.
    #[tokio::test]
    async fn a_connection_with_nothing_in_flight_is_closed_after_the_idle_time() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (_keep, shutdown) = watch::channel(());
        let idle = Duration::from_millis(300);
        let started = std::time::Instant::now();
        serve_one(server, shutdown, idle).await;
        let took = started.elapsed();
        assert!(took >= idle, "closed after {took:?}, before the idle time");
        assert!(
            took < idle + CLOSE_GRACE + Duration::from_secs(2),
            "held for {took:?}"
        );
        drop(client);
    }

    /// The plain-HTTP server answers a request, closes a connection that then
    /// says nothing for the idle time, and stops accepting at shutdown.
    #[tokio::test]
    async fn the_plain_http_server_answers_then_closes_an_idle_connection() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(|| async { "plain" });
        let idle = Duration::from_millis(400);
        let (stop, shutdown) = watch::channel(());
        let server = tokio::spawn(serve_plain(
            listener,
            app,
            idle,
            |ip: std::net::IpAddr| ip.is_loopback(),
            shutdown,
        ));

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut answer))
            .await
            .expect("the idle connection was closed")
            .unwrap();
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("plain"), "{answer}");
        assert!(
            started.elapsed() < idle + CLOSE_GRACE + Duration::from_secs(2),
            "held for {:?}",
            started.elapsed()
        );

        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the accept loop stops at shutdown")
            .unwrap();
    }

    /// A connection whose first request comes after the shutdown began, within
    /// the close grace, is answered before it is closed
    #[tokio::test]
    async fn the_first_request_of_a_connection_opened_before_shutdown_is_answered() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (stop, shutdown) = watch::channel(());
        let activity = crate::conn_limits::Activity::new();
        let serving = {
            let activity = activity.clone();
            tokio::spawn(async move {
                let marks = activity.clone();
                let service =
                    hyper::service::service_fn(move |_req: Request<hyper::body::Incoming>| {
                        let flight = marks.begin();
                        async move {
                            drop(flight);
                            Ok::<_, Infallible>(Response::new(Body::from("served")))
                        }
                    });
                let idle = Duration::from_secs(600);
                let _ = serve_until_shutdown(
                    connection_builder(idle)
                        .serve_connection_with_upgrades(TokioIo::new(server), service),
                    shutdown,
                    &activity,
                    idle,
                )
                .await;
            })
        };
        stop.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer)).await;
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("served"), "{answer}");
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("closed after the answer")
            .unwrap();
    }

    /// At shutdown an HTTP/2 peer that stops answering holds the connection
    /// for the close grace and no longer.
    #[tokio::test]
    async fn a_silent_http2_peer_does_not_hold_the_shutdown() {
        use tokio::io::AsyncWriteExt as _;
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        // The client preface and an empty SETTINGS frame, then silence: it
        // reads nothing the server sends and acknowledges no PING.
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        let (stop, shutdown) = watch::channel(());
        let serving = tokio::spawn(serve_one(server, shutdown, Duration::from_secs(600)));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!serving.is_finished(), "an open connection is served");
        let asked = std::time::Instant::now();
        stop.send(()).unwrap();
        tokio::time::timeout(CLOSE_GRACE + Duration::from_secs(3), serving)
            .await
            .expect("the connection was dropped within the close grace")
            .unwrap();
        assert!(asked.elapsed() < CLOSE_GRACE + Duration::from_secs(3));
        drop(client);
    }
}

#[cfg(all(test, unix))]
mod peek_tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    /// A ClientHello record of `len` body bytes: the header, then the body
    /// A handshake record of `len` bytes holding one whole ClientHello
    fn record(len: u16) -> Vec<u8> {
        let mut r = vec![22, 3, 1];
        r.extend_from_slice(&len.to_be_bytes());
        let body = len - 4;
        r.extend_from_slice(&[1, 0]);
        r.extend_from_slice(&body.to_be_bytes());
        r.extend(std::iter::repeat_n(1u8, usize::from(body)));
        r
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// A record that arrives in three pieces is peeked whole, once it is,
    /// and still there to read: the bytes are not taken off the socket
    #[tokio::test]
    async fn a_record_in_pieces_is_peeked_whole() {
        let (server, mut client) = pair().await;
        let hello = record(1800);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let sender = tokio::spawn(async move {
            for piece in [&hello[..3], &hello[3..900], &hello[900..]] {
                client.write_all(piece).await.unwrap();
                client.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            client
        });
        let mut buf = vec![0u8; 4096];
        let n = peek_client_hello(&server, &mut buf, deadline)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 1805);
        let mut again = vec![0u8; 4096];
        assert_eq!(server.peek(&mut again).await.unwrap(), 1805, "still queued");
        drop(sender.await.unwrap());
    }

    /// A peer that sends half a record and closes is answered when it closes,
    /// not at the deadline
    #[tokio::test]
    async fn a_peer_that_closes_mid_record_is_not_waited_for() {
        let (server, mut client) = pair().await;
        let hello = record(1800);
        client.write_all(&hello[..700]).await.unwrap();
        let closer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(client);
        });
        let started = tokio::time::Instant::now();
        let mut buf = vec![0u8; 4096];
        let n = peek_client_hello(&server, &mut buf, started + Duration::from_secs(10))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 700);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        closer.await.unwrap();
    }

    /// A record that stops arriving ends at the deadline with what came; a
    /// connection that sends nothing ends with nothing
    #[tokio::test]
    async fn a_stalled_record_ends_at_the_deadline() {
        let (server, mut client) = pair().await;
        let hello = record(1800);
        client.write_all(&hello[..400]).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        let mut buf = vec![0u8; 4096];
        let n = peek_client_hello(&server, &mut buf, deadline)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 400);
        assert!(tokio::time::Instant::now() >= deadline);

        let (quiet, _client) = pair().await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        assert!(peek_client_hello(&quiet, &mut buf, deadline)
            .await
            .is_none());
        drop(client);
    }

    #[test]
    fn what_a_client_hello_needs() {
        let r = record(300);
        assert_eq!(client_hello_needs(&r, 2), 5);
        assert_eq!(client_hello_needs(&r, 5), 305);
        assert_eq!(
            client_hello_needs(&r[..200], 200),
            200,
            "capped by the buffer"
        );
        assert_eq!(
            client_hello_needs(b"GET / HTTP/1.1", 14),
            14,
            "not a handshake"
        );
        assert_eq!(client_hello_needs(&r, r.len()), r.len(), "whole");
        // A hello whose first record holds its first bytes: the next record too
        let mut split = vec![22, 3, 1, 0, 4, 1, 0, 1, 0];
        let n = split.len();
        split.resize(64, 0);
        assert_eq!(client_hello_needs(&split, n), n + 5);
    }
}

/// A signed route over TCP, through the listener's whole app (its middleware
/// and the proxy handler), against a backend that records every connection it
/// is asked on: a body that is not the one signed is refused 400 and the
/// backend is never asked; the one signed, by sha-256 or sha-512, reaches it
/// whole.
#[cfg(test)]
mod signed_body_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A value made for this run alone: the route's secret, a request's
    /// nonce. Nothing fixed is signed with or accepted
    fn fresh() -> String {
        crate::secure_random::hex::<16>()
    }

    /// What the recording backend saw: one entry per connection, the bytes it
    /// sent (head and body)
    pub(super) type Seen = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    /// An HTTP/1.1 backend that counts the connections it accepts and keeps
    /// each request's bytes, then answers 200
    pub(super) async fn recording_backend() -> (SocketAddr, Arc<AtomicUsize>, Seen) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen: Seen = Arc::default();
        let (count, keep) = (Arc::clone(&connections), Arc::clone(&seen));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let keep = Arc::clone(&keep);
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let read =
                            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf));
                        let Ok(Ok(n)) = read.await else { break };
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                            let length = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if got.len() >= end + 4 + length {
                                break;
                            }
                        }
                    }
                    keep.lock().unwrap().push(got);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (addr, connections, seen)
    }

    /// The listener's app with one route to `backend`, signed with `secret`
    fn app(
        backend: SocketAddr,
        secret: &str,
    ) -> impl tower::Service<
        Request<Body>,
        Response = Response,
        Error = Infallible,
        Future = impl Future<Output = Result<Response, Infallible>> + Send + 'static,
    > + Clone {
        let mut config = ProxyConfig::default();
        config.security.geoip_db_path = None;
        config.security.geoip_asn_db_path = None;
        config.fingerprint.fingerprint_db_path = None;
        config.backends.insert(
            "recorder".into(),
            toml::from_str(&format!(
                "name = \"recorder\"\ntype = \"http1\"\naddress = \"{backend}\""
            ))
            .unwrap(),
        );
        config.routes = vec![toml::from_str(&format!(
            "name = \"signed\"\npath_prefix = \"/signed\"\nbackend = \"recorder\"\n\
             [security]\nhmac_secret = \"{secret}\""
        ))
        .unwrap()];
        let config = Arc::new(config);
        let parts = AppParts {
            port: 443,
            metrics: Arc::new(MetricsRegistry::new()),
            load_balancer: Arc::new(LoadBalancer::new(Arc::new(config.load_balancer.clone()))),
            security_state: SecurityState::new(&config),
            rate_limiter: Arc::new(AdvancedRateLimiter::new(
                config.advanced_rate_limiting.clone(),
            )),
            fingerprint_extractor: Arc::new(FingerprintExtractor::new()),
        };
        build_listener_app(&config, &parts)
    }

    /// A request on the signed route, signed with `secret` over
    /// `content_digest` and a nonce of its own, carrying `body`
    fn signed(secret: &str, content_digest: &str, body: &'static [u8]) -> Request<Body> {
        let nonce = fresh();
        let nonce = nonce.as_str();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let path = "/signed/transfer";
        let signature = crate::route_gate::route_request_signature(
            secret,
            "POST",
            path,
            &ts,
            nonce,
            content_digest,
        );
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .version(http::Version::HTTP_2)
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, body.len())
            .header("content-digest", content_digest)
            .header("x-request-timestamp", &ts)
            .header("x-request-nonce", nonce)
            .header("x-request-signature", signature)
            .body(Body::from(body))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
        request
    }

    fn digest(algorithm: &str, body: &[u8]) -> String {
        use base64::Engine;
        use sha2::Digest;
        let bytes = match algorithm {
            "sha-512" => sha2::Sha512::digest(body).to_vec(),
            _ => sha2::Sha256::digest(body).to_vec(),
        };
        format!(
            "{algorithm}=:{}:",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        )
    }

    #[tokio::test]
    async fn a_body_that_is_not_the_one_signed_never_reaches_the_backend() {
        let (backend, connections, seen) = recording_backend().await;
        let secret = fresh();
        let app = app(backend, &secret);
        let signed_for = br#"{"amount":10}"#;
        let sent = br#"{"amount":99}"#;
        for algorithm in ["sha-256", "sha-512"] {
            let refused = app
                .clone()
                .oneshot(signed(&secret, &digest(algorithm, signed_for), sent))
                .await
                .unwrap();
            assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{algorithm}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            connections.load(Ordering::SeqCst),
            0,
            "the backend was asked"
        );
        assert!(seen.lock().unwrap().is_empty());

        // The body signed, by either algorithm, is forwarded whole
        for algorithm in ["sha-256", "sha-512"] {
            let served = app
                .clone()
                .oneshot(signed(&secret, &digest(algorithm, sent), sent))
                .await
                .unwrap();
            assert_eq!(served.status(), StatusCode::OK, "{algorithm}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter().all(|request| request.ends_with(sent)),
            "the body whole"
        );
    }
}

#[cfg(test)]
mod canonical_route_tests {
    use super::signed_body_tests::recording_backend;
    use super::*;
    use std::sync::atomic::Ordering;

    /// An mTLS route at /admin and a site at /, both to `backend`, listed as
    /// a configuration lists them (the first of equal priority wins)
    fn app(
        backend: SocketAddr,
    ) -> impl tower::Service<
        Request<Body>,
        Response = Response,
        Error = Infallible,
        Future = impl Future<Output = Result<Response, Infallible>> + Send + 'static,
    > + Clone {
        let mut config = ProxyConfig::default();
        config.security.geoip_db_path = None;
        config.security.geoip_asn_db_path = None;
        config.fingerprint.fingerprint_db_path = None;
        config.backends.insert(
            "recorder".into(),
            toml::from_str(&format!(
                "name = \"recorder\"\ntype = \"http1\"\naddress = \"{backend}\""
            ))
            .unwrap(),
        );
        config.routes = vec![
            toml::from_str(
                "name = \"admin\"\npath_prefix = \"/admin\"\nbackend = \"recorder\"\n\
                 [security]\nmtls_required = true",
            )
            .unwrap(),
            toml::from_str("name = \"site\"\npath_prefix = \"/\"\nbackend = \"recorder\"").unwrap(),
        ];
        let config = Arc::new(config);
        let parts = AppParts {
            port: 443,
            metrics: Arc::new(MetricsRegistry::new()),
            load_balancer: Arc::new(LoadBalancer::new(Arc::new(config.load_balancer.clone()))),
            security_state: SecurityState::new(&config),
            rate_limiter: Arc::new(AdvancedRateLimiter::new(
                config.advanced_rate_limiting.clone(),
            )),
            fingerprint_extractor: Arc::new(FingerprintExtractor::new()),
        };
        build_listener_app(&config, &parts)
    }

    fn get(path: &str, client_cert: bool) -> Request<Body> {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .version(http::Version::HTTP_2)
            .header(header::HOST, "localhost");
        if client_cert {
            // What the accept loop sets for a handshake that presented one
            request = request.header("x-client-cert", "1");
        }
        let mut request = request.body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
        request
    }

    /// Every spelling of a guarded path is the guarded path: percent-encoded
    /// unreserved characters (RFC 3986 section 6.2.2.2) choose the route the
    /// origin serves, and the origin is sent that name
    #[tokio::test]
    async fn an_encoded_spelling_of_a_guarded_path_meets_its_guard() {
        use tower::ServiceExt;
        let (backend, connections, seen) = recording_backend().await;
        for spelling in [
            "/admin/",
            "/%61dmin/",
            "/%61%64%6D%69%6E/x",
            "//%61dmin/./x",
        ] {
            let answer = app(backend).oneshot(get(spelling, false)).await.unwrap();
            assert_eq!(
                answer.status(),
                StatusCode::UNAUTHORIZED,
                "{spelling} without a client certificate"
            );
        }
        assert_eq!(
            connections.load(Ordering::SeqCst),
            0,
            "nothing reached the origin"
        );

        let answer = app(backend).oneshot(get("/%61dmin/x", true)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let sent = seen.lock().unwrap().concat();
        assert!(
            String::from_utf8_lossy(&sent).starts_with("GET /admin/x "),
            "the origin is sent the canonical name"
        );
    }
}

#[cfg(test)]
mod redirect_host_tests {
    use super::redirect_host_is_valid;

    #[test]
    fn only_a_name_or_an_address_is_named_in_a_redirect() {
        for ok in [
            "pqcrypta.com",
            "www.pqcrypta.com",
            "192.0.2.1",
            "[2001:db8::1]",
        ] {
            assert!(redirect_host_is_valid(ok), "{ok}");
        }
        for bad in [
            "pqcrypta.com@evil.example",
            "evil.example/x",
            "a b",
            "",
            "[not-v6]",
            "192.0.2",
            "x\\y",
        ] {
            assert!(!redirect_host_is_valid(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod shadow_tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// A backend that sends what it was asked on `seen`, then answers with
    /// `answer`, or with nothing when it is None
    async fn backend(
        answer: Option<&'static [u8]>,
    ) -> (BackendConfig, tokio::sync::mpsc::Receiver<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, heard) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = vec![0u8; 4096];
            while !got.ends_with(b"payload") {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let _ = seen.send(got).await;
            match answer {
                Some(answer) => {
                    let _ = s.write_all(answer).await;
                }
                None => std::future::pending::<()>().await,
            }
        });
        let config = toml::from_str(&format!(
            "name = \"m\"\ntype = \"http1\"\naddress = \"{address}\"\n"
        ))
        .unwrap();
        (config, heard)
    }

    fn mirror(timeout_ms: u64) -> (ShadowConfig, ShadowRequest) {
        let config = ShadowConfig {
            backend: "m".into(),
            timeout_ms,
            log_responses: false,
            ..ShadowConfig::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", HeaderValue::from_static("r-1"));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("7"));
        let request = ShadowRequest {
            method: Method::POST,
            uri: "/orders".into(),
            headers,
            body: bytes::Bytes::from_static(b"payload"),
        };
        (config, request)
    }

    async fn released(memory: std::sync::Weak<crate::body_budget::Reservation>) -> bool {
        tokio::time::timeout(Duration::from_secs(5), async {
            while memory.upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    /// A mirror sends the request as its backend got it, with the marker,
    /// and lets go of its room and its body once answered, or once its time
    /// is up when no answer comes
    #[tokio::test]
    async fn a_mirror_sends_the_request_and_lets_go_when_done() {
        let client = Arc::new(BackendClient::new(
            Duration::from_secs(60),
            8,
            Duration::from_secs(5),
        ));
        for (answer, timeout_ms) in [
            (
                Some(&b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello"[..]),
                5_000,
            ),
            (None, 200),
        ] {
            let (backend_config, mut heard) = backend(answer).await;
            let (config, request) = mirror(timeout_ms);
            let memory = Arc::new(crate::body_budget::Reservation::new());
            let watch = Arc::downgrade(&memory);
            let held = ShadowHold {
                _room: shadow_room().unwrap(),
                memory,
            };
            spawn_shadow_request(&config, request, held, &backend_config, Arc::clone(&client));
            let sent = String::from_utf8(heard.recv().await.unwrap())
                .unwrap()
                .to_ascii_lowercase();
            assert!(sent.starts_with("post /orders "), "{sent}");
            assert!(sent.contains("x-request-id: r-1"), "{sent}");
            assert!(sent.contains("x-shadow-request: 1"), "{sent}");
            assert!(sent.ends_with("payload"), "{sent}");
            assert!(released(watch).await, "answered or timed out: let go");
        }
    }
}
