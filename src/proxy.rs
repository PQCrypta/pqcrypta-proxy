// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Backend proxy module
//!
//! Handles connections to backend servers:
//! - HTTP/1.1 and HTTP/2 via hyper
//! - Unix sockets via hyperlocal (for PHP-FPM)
//! - HTTP/3 via quinn/h3
//! - Raw TCP

use std::collections::HashMap;

use std::sync::Arc;
use std::time::Duration;

use crate::backend_client::BackendClient;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::HeaderMap;
use hyper::{Method, Request, StatusCode};
use tracing::{debug, warn};

use crate::config::{BackendConfig, ProxyConfig};
use crate::health::HealthMonitor;
use crate::otel;

/// Hop-by-hop headers, forbidden over HTTP/2 and HTTP/3 (RFC 9113 §8.2.2,
/// RFC 9114 §4.2). Was declared inline in each forwarding function.
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Response from backend proxy
#[derive(Debug)]
pub struct ProxyResponse {
    /// HTTP status code
    pub status: u16,
    /// Response headers.
    ///
    /// `HeaderMap` rather than `Vec<(String, String)>`: it already supports
    /// repeated names (`Set-Cookie`), which was the reason for the Vec, and it
    /// is what both hyper and the HTTP/3 sender speak — so carrying it avoids
    /// three String allocations per header in each direction.
    pub headers: HeaderMap,
    /// Response body.
    ///
    /// `Bytes`, not `Vec<u8>`: hyper hands the body over as `Bytes` already and
    /// the HTTP/3 sender takes `Bytes`, so an owned `Vec` in between meant
    /// copying the entire body once per response for no reason -- 1.23 GB/s of
    /// pure memcpy at 64 KB. Cloning this for the cache is now a refcount bump.
    pub body: Bytes,
}

/// A backend did not answer within its timeout. Carried inside the
/// `anyhow::Error` so callers can answer 504 rather than 502 without matching
/// on message text.
#[derive(Debug)]
pub struct BackendTimeout(pub Duration);

impl std::fmt::Display for BackendTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "backend did not respond within {}ms", self.0.as_millis())
    }
}

impl std::error::Error for BackendTimeout {}

/// A request that never reached its backend: its connection could not be
/// made, so nothing of it was written and another member of a pool may take
/// it whatever its method.
#[derive(Debug)]
pub struct BackendUnreached(pub anyhow::Error);

impl std::fmt::Display for BackendUnreached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "backend could not be reached: {:#}", self.0)
    }
}

impl std::error::Error for BackendUnreached {}

/// The connection a streamed backend response arrived on; release it once the
/// body has been read to its end.
pub type BackendLease = crate::backend_client::Lease<Full<Bytes>>;

/// Backend connection pool manager
pub struct BackendPool {
    /// Pooled HTTP/1.1 connections to the backends; see [`crate::backend_client`].
    client: BackendClient<Full<Bytes>>,
    /// Each backend's health, probed on its own interval once
    /// [`HealthMonitor::spawn`] has started it.
    health: Arc<HealthMonitor>,
}

/// The largest backend response body held whole for a caller.
///
/// [`BackendPool::proxy_http`] and [`BackendPool::proxy_http_full`] hold it
/// for a WebTransport request's answer (the API's largest, a Classic McEliece key
/// pair, is a few MiB) or a mirror's.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// A backend's response body, read whole by `deadline` and within
/// [`MAX_RESPONSE_BYTES`].
async fn read_response(
    body: crate::backend_client::BackendBody,
    deadline: tokio::time::Instant,
) -> anyhow::Result<Bytes> {
    let limited = http_body_util::Limited::new(body, MAX_RESPONSE_BYTES);
    match tokio::time::timeout_at(deadline, limited.collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(e)) => Err(anyhow::anyhow!("Failed to read response body: {}", e)),
        Err(_) => Err(anyhow::anyhow!(
            "The backend's response body did not arrive within its timeout"
        )),
    }
}

impl BackendPool {
    /// Create a new backend pool
    pub fn new(config: &ProxyConfig) -> Self {
        // connect_timeout comes from security.connection_timeout_secs, which
        // once bounded nothing: a backend that accepted TCP but never completed
        // the connection could hold a request until the much longer
        // per-backend response timeout expired.
        let pool_config = &config.connection_pool;
        let client = BackendClient::new(
            Duration::from_secs(pool_config.idle_timeout_secs),
            pool_config.max_idle_per_host,
            Duration::from_secs(config.security.connection_timeout_secs),
        );

        Self {
            client,
            health: Arc::new(HealthMonitor::default()),
        }
    }

    /// Proxy request to HTTP/1.1 or HTTP/2 backend
    pub async fn proxy_http(
        &self,
        backend: &BackendConfig,
        method: &str,
        path: &str,
        mut headers: HashMap<String, String>,
        body: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        // Inject W3C TraceContext + B3 headers so the backend can continue the trace
        otel::inject_current_context_into_map(&mut headers);

        debug!("Proxying to HTTP backend: {} {}", method, path);

        // Build request. Origin form: the connection is already to the backend.
        let method = method.parse::<Method>()?;
        let mut request_builder = Request::builder().method(method).uri(path);

        // Add headers
        for (key, value) in &headers {
            request_builder = request_builder.header(key, value);
        }

        // Add content-type if not specified
        if !headers.contains_key("content-type") && !headers.contains_key("Content-Type") {
            request_builder = request_builder.header("Content-Type", "application/octet-stream");
        }

        let request = request_builder
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|e| anyhow::anyhow!("Failed to build request: {}", e))?;

        // Send request with timeout: the backend's timeout is each
        // attempt's, and the whole exchange's, the body read included
        let timeout = Duration::from_millis(backend.timeout_ms);
        let deadline = tokio::time::Instant::now() + timeout;
        let (response, lease) = self
            .client
            .send_with_retry(backend, request, timeout)
            .await
            .map_err(|e| backend_error(e, "Backend request failed"))?;

        // Check status
        let status = response.status();
        if !status.is_success() {
            warn!("Backend returned error status: {}", status);
        }

        // Read response body
        let body_bytes = read_response(response.into_body(), deadline).await?;
        lease.release();

        debug!("Received {} bytes from HTTP backend", body_bytes.len());

        Ok(body_bytes.to_vec())
    }

    /// Proxy request to HTTP backend and return full response including headers
    pub async fn proxy_http_full(
        &self,
        backend: &BackendConfig,
        method: &str,
        path: &str,
        mut headers: HashMap<String, String>,
        body: &[u8],
    ) -> anyhow::Result<ProxyResponse> {
        // Inject W3C TraceContext + B3 headers so the backend can continue the trace
        otel::inject_current_context_into_map(&mut headers);

        debug!("Proxying to HTTP backend (full): {} {}", method, path);

        // Build request. Origin form: the connection is already to the backend.
        let method = method.parse::<Method>()?;
        let mut request_builder = Request::builder().method(method).uri(path);

        // Add headers
        for (key, value) in &headers {
            request_builder = request_builder.header(key, value);
        }

        // Add content-type if not specified
        if !headers.contains_key("content-type") && !headers.contains_key("Content-Type") {
            request_builder = request_builder.header("Content-Type", "application/octet-stream");
        }

        let request = request_builder
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|e| anyhow::anyhow!("Failed to build request: {}", e))?;

        // Send request with timeout: the backend's timeout is each
        // attempt's, and the whole exchange's, the body read included
        let timeout = Duration::from_millis(backend.timeout_ms);
        let deadline = tokio::time::Instant::now() + timeout;
        // A request that never reached the backend says so, as `proxy_stream`'s
        // does: a pool's caller may send it to another member
        let (response, lease) = match self
            .client
            .send_or_hand_back(backend, request, timeout)
            .await
        {
            Ok(sent) => sent,
            Err((crate::backend_client::SendError::Failed(e), Some(_))) => {
                return Err(anyhow::Error::new(BackendUnreached(e)));
            }
            Err((e, _)) => return Err(backend_error(e, "Backend request failed")),
        };

        // Extract status and headers (use Vec to preserve multiple headers with same name).
        // Strip HTTP/1.1 hop-by-hop headers — these are connection-specific and forbidden
        // in HTTP/2 and HTTP/3 (RFC 9113 §8.2.2, RFC 9114 §4.2). Forwarding them over
        // QUIC/HTTP3 causes ERR_QUIC_PROTOCOL_ERROR in browsers.
        let status = response.status().as_u16();
        let (parts, body_part) = response.into_parts();
        let mut response_headers = parts.headers;
        for name in HOP_BY_HOP {
            response_headers.remove(*name);
        }

        // Read response body
        let body_bytes = read_response(body_part, deadline).await?;
        lease.release();

        debug!(
            "Received {} bytes from HTTP backend (status {})",
            body_bytes.len(),
            status
        );

        Ok(ProxyResponse {
            status,
            headers: response_headers,
            body: body_bytes,
        })
    }

    /// Forward a request to a backend, carrying `HeaderMap` and `Bytes` through
    /// untouched.
    ///
    /// The older `proxy_http_stream` takes `HashMap<String, String>` headers and
    /// a `&[u8]` body, which forces the caller to dismantle a perfectly good
    /// `HeaderMap` into owned Strings, then forces this function to rebuild one —
    /// `Request::builder().header(k, v)` re-parses and re-validates every header
    /// name — and copies the body. The response then went the same way in
    /// reverse, three String allocations per header into a `Vec<(String, String)>`.
    /// Four conversions per request, all of them round trips to the same value.
    ///
    /// Here the caller's `HeaderMap` becomes the request's `HeaderMap` by move,
    /// the body is a `Bytes` clone (a refcount bump), and the response's
    /// `HeaderMap` is returned as-is with only the hop-by-hop entries removed.
    pub async fn proxy_stream(
        &self,
        backend: &BackendConfig,
        method: &Method,
        path: &str,
        mut headers: HeaderMap,
        body: Bytes,
    ) -> anyhow::Result<(
        StatusCode,
        HeaderMap,
        crate::backend_client::BackendBody,
        BackendLease,
    )> {
        otel::inject_current_context_into_headers(&mut headers);

        let mut request = Request::new(Full::new(body));
        *request.method_mut() = method.clone();
        *request.uri_mut() = http::Uri::try_from(path)
            .map_err(|e| anyhow::anyhow!("Invalid backend request path {path}: {e}"))?;
        *request.headers_mut() = headers;

        let timeout = Duration::from_millis(backend.timeout_ms);
        let (response, lease) = match self
            .client
            .send_or_hand_back(backend, request, timeout)
            .await
        {
            Ok(sent) => sent,
            Err((crate::backend_client::SendError::Failed(e), Some(_))) => {
                return Err(anyhow::Error::new(BackendUnreached(e)));
            }
            Err((e, _)) => return Err(backend_error(e, "Backend stream request failed")),
        };

        let status = response.status();
        let (parts, body_part) = response.into_parts();
        let mut response_headers = parts.headers;
        // Connection-specific headers are forbidden over HTTP/2 and HTTP/3
        // (RFC 9113 §8.2.2, RFC 9114 §4.2); forwarding them makes browsers fail
        // the response with a protocol error.
        for name in HOP_BY_HOP {
            response_headers.remove(*name);
        }

        Ok((status, response_headers, body_part, lease))
    }

    /// What the background probes last recorded for each backend; see
    /// [`crate::health`].
    #[must_use]
    pub const fn health(&self) -> &Arc<HealthMonitor> {
        &self.health
    }

    /// Speculatively warm an idle keep-alive connection for `backend` if its pool is cold.
    pub async fn prewarm(&self, backend: &BackendConfig) {
        self.client.prewarm(backend).await;
    }
}

/// A failed send as the pool reports it: a timeout as [`BackendTimeout`],
/// anything else under `context`.
fn backend_error(e: crate::backend_client::SendError, context: &str) -> anyhow::Error {
    match e {
        crate::backend_client::SendError::TimedOut(after) => {
            anyhow::Error::new(BackendTimeout(after))
        }
        crate::backend_client::SendError::Failed(e) => anyhow::anyhow!("{context}: {e}"),
    }
}

/// The proxy speaks plain HTTP to its backends, so a backend's own absolute
/// redirects (Apache's DirectorySlash and mod_speling) name `http://`, while
/// every client reached the proxy over TLS, where that redirect is mixed
/// content a browser refuses. Both listeners send it as `https://` (the scheme
/// compares without case, RFC 3986 §3.1).
pub(crate) fn upgrade_backend_location(headers: &mut HeaderMap) {
    let upgraded = headers
        .get(hyper::header::LOCATION)
        .and_then(|loc| loc.to_str().ok())
        .and_then(|loc| {
            loc.get(..7)
                .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
                .map(|_| &loc[7..])
        })
        .and_then(|rest| hyper::header::HeaderValue::from_str(&format!("https://{rest}")).ok());
    if let Some(location) = upgraded {
        headers.insert(hyper::header::LOCATION, location);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn location_after_upgrade(location: &str) -> String {
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::LOCATION,
            hyper::header::HeaderValue::from_str(location).unwrap(),
        );
        upgrade_backend_location(&mut headers);
        headers[hyper::header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn a_backend_redirect_to_plain_http_is_sent_as_https() {
        assert_eq!(
            location_after_upgrade("http://pqcrypta.com/http3-quic/"),
            "https://pqcrypta.com/http3-quic/"
        );
        assert_eq!(
            location_after_upgrade("HTTP://pqcrypta.com/Docs/"),
            "https://pqcrypta.com/Docs/"
        );
        assert_eq!(
            location_after_upgrade("https://pqcrypta.com/a"),
            "https://pqcrypta.com/a"
        );
        assert_eq!(location_after_upgrade("/relative/"), "/relative/");
        assert_eq!(location_after_upgrade("http:"), "http:");
        let mut none = HeaderMap::new();
        upgrade_backend_location(&mut none);
        assert!(none.is_empty());
    }

    #[test]
    fn a_timed_out_send_is_reported_as_a_backend_timeout() {
        let e = backend_error(
            crate::backend_client::SendError::TimedOut(Duration::from_millis(5)),
            "x",
        );
        assert!(e.is::<BackendTimeout>());
        let e = backend_error(
            crate::backend_client::SendError::Failed(anyhow::anyhow!("refused")),
            "Backend request failed",
        );
        assert_eq!(e.to_string(), "Backend request failed: refused");
    }
}
