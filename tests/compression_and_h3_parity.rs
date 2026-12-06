// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests verifying shared response cache, compression, backend
//! gzip re-encoding, RFC 9842 Compression Dictionary Transport across HTTP/3
//! and TCP, and RFC 9345 delegated credential selection.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, Method, StatusCode};
use bytes::{Buf as _, Bytes};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use pqcrypta_proxy::cache::{ResponseCache, ResponseCacheConfig};
use pqcrypta_proxy::compression::{
    decode_dcb, decode_dcz, format_available_dictionary, DCB_MAGIC, DCZ_MAGIC,
};
use pqcrypta_proxy::config::ProxyConfig;
use pqcrypta_proxy::http3_features::EarlyHintsState;
use pqcrypta_proxy::load_balancer::LoadBalancer;
use pqcrypta_proxy::metrics::MetricsRegistry;
use pqcrypta_proxy::quic_listener::QuicListener;
use pqcrypta_proxy::rate_limiter::AdvancedRateLimiter;
use pqcrypta_proxy::security::SecurityState;
use pqcrypta_proxy::tls::{build_pqc_provider, quic_client_config, TlsProvider};

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

struct MockCorpus {
    js_v1: Vec<u8>,
    js_v2: Vec<u8>,
    css_raw: Vec<u8>,
    css_gz: Vec<u8>,
    html_raw: Vec<u8>,
    html_gz: Vec<u8>,
    json_raw: Vec<u8>,
    js_v1_hits: Arc<AtomicUsize>,
    css_hits: Arc<AtomicUsize>,
}

impl MockCorpus {
    fn build(tag: &str) -> Self {
        let js_v1: Vec<u8> = (0..180)
            .fold(String::new(), |mut out, i| {
                let _ = writeln!(
                    out,
                    "export function scannerProbe_{tag}_{i}(host) {{ return {{ host, step: {i}, proto: 'h3' }}; }}"
                );
                out
            })
            .into_bytes();
        let js_v2: Vec<u8> = String::from_utf8(js_v1.clone())
            .unwrap()
            .replace(
                &format!("scannerProbe_{tag}_179"),
                &format!("scannerProbe_{tag}_179_v2"),
            )
            .into_bytes();
        let css_raw: Vec<u8> = (0..120)
            .fold(String::new(), |mut out, i| {
                let _ = writeln!(
                    out,
                    ".metric-{tag}-{i} {{ padding: 12px 16px; border: 1px solid #334155; }}"
                );
                out
            })
            .into_bytes();
        let html_raw: Vec<u8> = ("<!doctype html><html><body>".to_string()
            + &format!(
                "<section><h2>HTTP/3 Analyzer {tag}</h2><p>Measurement section.</p></section>"
            )
            .repeat(60)
            + "</body></html>")
            .into_bytes();
        let json_raw: Vec<u8> = ("{\"domains\":[".to_string()
            + &(0..80)
                .map(|i| format!("{{\"id\":{i},\"h3\":true,\"pqc\":true}}"))
                .collect::<Vec<_>>()
                .join(",")
            + "]}")
            .into_bytes();
        let css_gz = gzip_bytes(&css_raw);
        let html_gz = gzip_bytes(&html_raw);
        Self {
            js_v1,
            js_v2,
            css_raw,
            css_gz,
            html_raw,
            html_gz,
            json_raw,
            js_v1_hits: Arc::new(AtomicUsize::new(0)),
            css_hits: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn respond(&self, path: &str) -> (String, &[u8]) {
        match path {
            "/js/app.a1b2c3d4.js" => {
                self.js_v1_hits.fetch_add(1, Ordering::SeqCst);
                (
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nCache-Control: public, max-age=60\r\nETag: \"js-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        self.js_v1.len()
                    ),
                    &self.js_v1,
                )
            }
            "/js/app.99887766.js" => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nCache-Control: public, max-age=60\r\nETag: \"js-v2\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    self.js_v2.len()
                ),
                &self.js_v2,
            ),
            "/css/site.css" => {
                self.css_hits.fetch_add(1, Ordering::SeqCst);
                (
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Encoding: gzip\r\nCache-Control: public, max-age=60\r\nVary: Accept-Encoding\r\nETag: \"css-1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        self.css_gz.len()
                    ),
                    &self.css_gz,
                )
            }
            "/page.html" => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nCache-Control: no-store, no-cache\r\nVary: Accept-Encoding\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    self.html_gz.len()
                ),
                &self.html_gz,
            ),
            "/notransform.html" => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nCache-Control: no-store, no-transform\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    self.html_gz.len()
                ),
                &self.html_gz,
            ),
            "/stats" => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    self.json_raw.len()
                ),
                &self.json_raw,
            ),
            _ => (
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
                &[],
            ),
        }
    }
}

async fn start_mock_backend(tag: &str) -> (SocketAddr, Arc<MockCorpus>) {
    let corpus = Arc::new(MockCorpus::build(tag));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::clone(&corpus);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let served = Arc::clone(&served);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), sock.read(&mut tmp)).await
                    else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let first_line = String::from_utf8_lossy(&req_buf)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let (headers, body) = served.respond(path);
                let _ = sock.write_all(headers.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });
    (addr, corpus)
}

async fn start_test_h3(
    backend_addr: SocketAddr,
    cache: Arc<ResponseCache>,
) -> (
    h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    mpsc::Sender<()>,
    tempfile::TempDir,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("localhost.crt"), cert.cert.pem()).unwrap();
    std::fs::write(
        dir.path().join("localhost.key"),
        cert.signing_key.serialize_pem(),
    )
    .unwrap();

    let mut config = ProxyConfig::default();
    config.server.bind_address = "127.0.0.1".into();
    config.server.udp_port = 0;
    config.tls.cert_path = dir.path().join("localhost.crt");
    config.tls.key_path = dir.path().join("localhost.key");
    config.security.geoip_db_path = None;
    config.security.geoip_asn_db_path = None;
    config.fingerprint.fingerprint_db_path = None;
    config.fingerprint.enabled = false;
    config.advanced_rate_limiting.enabled = false;
    config.cache.enabled = true;
    config.compression.enabled = true;
    config.compression.min_size = 256;
    config.backends.insert(
        "mock".into(),
        toml::from_str(&format!(
            "name = \"mock\"\ntype = \"http1\"\naddress = \"{backend_addr}\"\n"
        ))
        .unwrap(),
    );
    config.routes =
        vec![toml::from_str("name = \"root\"\npath_prefix = \"/\"\nbackend = \"mock\"\n").unwrap()];
    let config = Arc::new(config);

    let tls = Arc::new(
        TlsProvider::new(
            &config.tls,
            &config.pqc,
            config.client_auth(),
            config.quic_applications(),
        )
        .unwrap(),
    );
    let (stop_tx, stop_rx) = mpsc::channel(1);
    let (_reload_tx, reload_rx) = mpsc::channel(4);
    let listener = QuicListener::new(
        Arc::clone(&config),
        tls,
        stop_rx,
        reload_rx,
        Arc::new(MetricsRegistry::new()),
        Arc::new(SecurityState::new(&config)),
        Arc::new(AdvancedRateLimiter::new(
            config.advanced_rate_limiting.clone(),
        )),
        Arc::new(LoadBalancer::new(Arc::new(config.load_balancer.clone()))),
        cache,
        Arc::new(EarlyHintsState::from_http3_config(&config.http3)),
    )
    .await
    .unwrap();
    let h3_addr = listener.local_addr().unwrap();
    tokio::spawn(listener.run());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client_tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(build_pqc_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quic_client_config(client_tls).unwrap(),
    )));
    let conn = endpoint
        .connect(h3_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, send) = h3::client::builder()
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    (send, stop_tx, dir)
}

async fn h3_request(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> (http::Response<()>, Vec<u8>) {
    let mut req = http::Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut stream = send.send_request(req.body(()).unwrap()).await.unwrap();
    stream.finish().await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    let mut out = Vec::new();
    while let Some(mut chunk) = tokio::time::timeout(Duration::from_secs(5), stream.recv_data())
        .await
        .unwrap()
        .unwrap()
    {
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            out.extend_from_slice(slice);
            chunk.advance(slice.len());
        }
    }
    (resp, out)
}

async fn h3_get(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    path: &str,
    headers: &[(&str, &str)],
) -> (http::Response<()>, Vec<u8>) {
    h3_request(send, Method::GET, path, headers).await
}

#[tokio::test]
async fn http3_uses_shared_cache_and_rfc9842_dictionaries() {
    let (addr, corpus) = start_mock_backend("dict").await;
    let cache = Arc::new(ResponseCache::new(ResponseCacheConfig {
        enabled: true,
        ..ResponseCacheConfig::default()
    }));
    let (mut send, stop_tx, _dir) = start_test_h3(addr, cache).await;

    // 1. Static JS over HTTP/3: MISS -> zstd + x-cache: MISS + Use-As-Dictionary
    let (r1, b1) = h3_get(
        &mut send,
        "/js/app.a1b2c3d4.js",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get("x-cache").unwrap(), "MISS");
    assert_eq!(r1.headers().get(header::CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(
        r1.headers().get("use-as-dictionary").unwrap(),
        "match=\"/js/app.*.js\""
    );
    let vary1 = r1.headers().get(header::VARY).unwrap().to_str().unwrap();
    assert!(
        vary1.contains("Accept-Encoding") && vary1.contains("Available-Dictionary"),
        "{vary1}"
    );
    assert!(b1.len() < corpus.js_v1.len());
    assert_eq!(zstd::decode_all(&b1[..]).unwrap(), corpus.js_v1);
    assert_eq!(corpus.js_v1_hits.load(Ordering::SeqCst), 1);

    // 2. Second request over HTTP/3: HIT + zstd without hitting backend again
    let (r2, b2) = h3_get(
        &mut send,
        "/js/app.a1b2c3d4.js",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers().get("x-cache").unwrap(), "HIT");
    assert_eq!(r2.headers().get(header::CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(zstd::decode_all(&b2[..]).unwrap(), corpus.js_v1);
    assert_eq!(corpus.js_v1_hits.load(Ordering::SeqCst), 1);

    // 3. Conditional If-None-Match over HTTP/3 returns 304 Not Modified with x-cache: HIT
    let (r_304, b_304) = h3_get(
        &mut send,
        "/js/app.a1b2c3d4.js",
        &[("if-none-match", "\"js-v1\"")],
    )
    .await;
    assert_eq!(r_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(r_304.headers().get("x-cache").unwrap(), "HIT");
    assert_eq!(b_304.len(), 0, "a 304 carries no body");

    // 3b. HEAD against the cached entry over HTTP/3 returns x-cache: HIT with no body
    let (r_head, b_head) = h3_request(
        &mut send,
        Method::HEAD,
        "/js/app.a1b2c3d4.js",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r_head.status(), StatusCode::OK);
    assert_eq!(r_head.headers().get("x-cache").unwrap(), "HIT");
    assert_eq!(
        r_head.headers().get(header::CONTENT_LENGTH).unwrap(),
        &corpus.js_v1.len().to_string()
    );
    assert!(b_head.is_empty(), "a HEAD carries no body");
    assert_eq!(corpus.js_v1_hits.load(Ordering::SeqCst), 1);

    // 4. RFC 9842 dcz over HTTP/3 for updated version using v1 SHA-256 dictionary
    let v1_hash: [u8; 32] = Sha256::digest(&corpus.js_v1).into();
    let avail = format_available_dictionary(&v1_hash);
    let (r3, b3) = h3_get(
        &mut send,
        "/js/app.99887766.js",
        &[
            ("accept-encoding", "gzip, deflate, br, zstd, dcb, dcz"),
            ("available-dictionary", &avail),
        ],
    )
    .await;
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(r3.headers().get("x-cache").unwrap(), "MISS");
    assert_eq!(r3.headers().get(header::CONTENT_ENCODING).unwrap(), "dcz");
    assert_eq!(&b3[..8], &DCZ_MAGIC);
    assert_eq!(&b3[8..40], &v1_hash);
    assert_eq!(decode_dcz(&b3, &corpus.js_v1).unwrap(), corpus.js_v2);

    // 5. Cached v2 served as dcb over HTTP/3 when client offers dcb without dcz
    let (r4, b4) = h3_get(
        &mut send,
        "/js/app.99887766.js",
        &[
            ("accept-encoding", "gzip, br, dcb"),
            ("available-dictionary", &avail),
        ],
    )
    .await;
    assert_eq!(r4.status(), StatusCode::OK);
    assert_eq!(r4.headers().get("x-cache").unwrap(), "HIT");
    assert_eq!(r4.headers().get(header::CONTENT_ENCODING).unwrap(), "dcb");
    assert_eq!(&b4[..4], &DCB_MAGIC);
    assert_eq!(&b4[4..36], &v1_hash);
    assert_eq!(decode_dcb(&b4, &corpus.js_v1).unwrap(), corpus.js_v2);

    drop(stop_tx);
}

#[tokio::test]
async fn http3_reencodes_backend_gzip_and_compresses_api_json() {
    let (addr, corpus) = start_mock_backend("reenc").await;
    let cache = Arc::new(ResponseCache::new(ResponseCacheConfig {
        enabled: true,
        ..ResponseCacheConfig::default()
    }));
    let (mut send, stop_tx, _dir) = start_test_h3(addr, cache).await;

    // Backend-gzipped cacheable CSS: re-encoded to zstd, cached, and advertised as dictionary
    let (r1, b1) = h3_get(
        &mut send,
        "/css/site.css",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r1.headers().get("x-cache").unwrap(), "MISS");
    assert_eq!(r1.headers().get(header::CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(
        r1.headers().get("use-as-dictionary").unwrap(),
        "match=\"/css/site.css\""
    );
    assert_eq!(zstd::decode_all(&b1[..]).unwrap(), corpus.css_raw);

    let (r2, b2) = h3_get(
        &mut send,
        "/css/site.css",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r2.headers().get("x-cache").unwrap(), "HIT");
    assert_eq!(r2.headers().get(header::CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(zstd::decode_all(&b2[..]).unwrap(), corpus.css_raw);
    assert_eq!(corpus.css_hits.load(Ordering::SeqCst), 1);

    // Backend-gzipped no-store HTML: re-encoded to zstd and br on HTTP/3
    let (r3, b3) = h3_get(
        &mut send,
        "/page.html",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r3.headers().get("x-cache").unwrap(), "MISS");
    assert_eq!(r3.headers().get(header::CONTENT_ENCODING).unwrap(), "zstd");
    assert_eq!(zstd::decode_all(&b3[..]).unwrap(), corpus.html_raw);

    let (r4, b4) = h3_get(&mut send, "/page.html", &[("accept-encoding", "gzip, br")]).await;
    assert_eq!(r4.headers().get(header::CONTENT_ENCODING).unwrap(), "br");
    let mut br_decoded = Vec::new();
    std::io::Read::read_to_end(
        &mut brotli::Decompressor::new(&b4[..], 4096),
        &mut br_decoded,
    )
    .unwrap();
    assert_eq!(br_decoded, corpus.html_raw);

    // Cache-Control: no-transform preserves backend gzip
    let (r5, _) = h3_get(
        &mut send,
        "/notransform.html",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r5.headers().get(header::CONTENT_ENCODING).unwrap(), "gzip");

    // Uncached API JSON compressed with zstd over HTTP/3
    let (r6, b6) = h3_get(
        &mut send,
        "/stats",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(r6.headers().get(header::CONTENT_ENCODING).unwrap(), "zstd");
    assert!(b6.len() < corpus.json_raw.len());
    assert_eq!(zstd::decode_all(&b6[..]).unwrap(), corpus.json_raw);

    drop(stop_tx);
}

/// The TCP listener's stack for the cross-listener test: the compression middleware on the process-wide
/// dictionary store, a cached script route and a backend-gzipped page.
/// The TCP listener's half: not in a `bench-null-middleware` build, whose
/// compression middleware does none of its work (it measures the plumbing
/// alone).
#[cfg(not(feature = "bench-null-middleware"))]
mod over_tcp {
    use super::*;

    use axum::body::Body;
    use axum::http::{HeaderValue, Request};
    use axum::middleware;
    use axum::response::Response;
    use axum::routing::get;
    use axum::Router;
    use pqcrypta_proxy::compression::{
        compression_middleware, CompressionConfig, CompressionState,
    };
    use tower::ServiceExt as _;

    fn tcp_app_for(corpus: &MockCorpus, shared_cache: Arc<ResponseCache>) -> Router {
        // TCP compression middleware backed by the process-wide shared dictionary store
        let tcp_comp = CompressionState::shared(CompressionConfig {
            min_size: 256,
            ..CompressionConfig::default()
        });
        let v1_tcp = corpus.js_v1.clone();
        let gz_html = corpus.html_gz.clone();
        let cache_for_tcp = shared_cache;
        Router::new()
            .route(
                "/js/app.a1b2c3d4.js",
                get(move || {
                    let body = v1_tcp.clone();
                    let cache = Arc::clone(&cache_for_tcp);
                    async move {
                        let mut resp = Response::new(Body::from(body));
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/javascript"),
                        );
                        resp.headers_mut().insert(
                            header::CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        let plan = cache
                            .plan(
                                &Method::GET,
                                &http::HeaderMap::new(),
                                "localhost",
                                "/js/app.a1b2c3d4.js",
                                None,
                            )
                            .unwrap();
                        let (parts, body) = resp.into_parts();
                        cache.store_or_stream(&plan, None, parts, body).await
                    }
                }),
            )
            .route(
                "/doc",
                get(move || {
                    let body = gz_html.clone();
                    async move {
                        let mut resp = Response::new(Body::from(body));
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("text/html; charset=utf-8"),
                        );
                        resp.headers_mut()
                            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                        resp
                    }
                }),
            )
            .layer(middleware::from_fn_with_state(
                tcp_comp,
                compression_middleware,
            ))
    }

    #[tokio::test]
    async fn tcp_and_http3_share_cache_and_dictionary_store() {
        let (addr, corpus) = start_mock_backend("cross").await;
        let shared_cache = Arc::new(ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            ..ResponseCacheConfig::default()
        }));
        let (mut h3_send, stop_tx, _dir) = start_test_h3(addr, Arc::clone(&shared_cache)).await;

        let tcp_app = tcp_app_for(&corpus, Arc::clone(&shared_cache));

        // 1. Fetch v1 over TCP: populates shared cache and shared RFC 9842 dictionary store
        let r_tcp = tcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/js/app.a1b2c3d4.js")
                    .header(header::HOST, "localhost")
                    .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tcp.headers().get("x-cache").unwrap(), "MISS");
        assert_eq!(
            r_tcp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "zstd"
        );
        assert_eq!(
            r_tcp.headers().get("use-as-dictionary").unwrap(),
            "match=\"/js/app.*.js\""
        );

        // 2. Fetch same URL over HTTP/3: served as HIT from the shared cache (0 backend hits)
        let (r_h3_hit, b_h3_hit) = h3_get(
            &mut h3_send,
            "/js/app.a1b2c3d4.js",
            &[("accept-encoding", "gzip, deflate, br, zstd")],
        )
        .await;
        assert_eq!(r_h3_hit.headers().get("x-cache").unwrap(), "HIT");
        assert_eq!(
            r_h3_hit.headers().get(header::CONTENT_ENCODING).unwrap(),
            "zstd"
        );
        assert_eq!(zstd::decode_all(&b_h3_hit[..]).unwrap(), corpus.js_v1);
        assert_eq!(corpus.js_v1_hits.load(Ordering::SeqCst), 0);

        // 3. Fetch v2 over HTTP/3 using the dictionary registered on TCP -> dcz
        let v1_hash: [u8; 32] = Sha256::digest(&corpus.js_v1).into();
        let avail = format_available_dictionary(&v1_hash);
        let (r_h3_dcz, b_h3_dcz) = h3_get(
            &mut h3_send,
            "/js/app.99887766.js",
            &[
                ("accept-encoding", "gzip, deflate, br, zstd, dcb, dcz"),
                ("available-dictionary", &avail),
            ],
        )
        .await;
        assert_eq!(
            r_h3_dcz.headers().get(header::CONTENT_ENCODING).unwrap(),
            "dcz"
        );
        assert_eq!(decode_dcz(&b_h3_dcz, &corpus.js_v1).unwrap(), corpus.js_v2);

        // 4. Backend-gzipped HTML re-encoded to zstd on TCP
        let r_doc = tcp_app
            .oneshot(
                Request::builder()
                    .uri("/doc")
                    .header(header::HOST, "localhost")
                    .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_doc.headers().get(header::CONTENT_ENCODING).unwrap(),
            "zstd"
        );
        let b_doc = axum::body::to_bytes(r_doc.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(zstd::decode_all(&b_doc[..]).unwrap(), corpus.html_raw);

        drop(stop_tx);
    }
}

fn build_dc_client_hello(host: &str, with_dc_ext: bool) -> Vec<u8> {
    let mut exts = Vec::new();
    let mut sni_entry = vec![0u8];
    sni_entry.extend_from_slice(&u16::try_from(host.len()).unwrap().to_be_bytes());
    sni_entry.extend_from_slice(host.as_bytes());
    let mut sni_data = u16::try_from(sni_entry.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    sni_data.extend_from_slice(&sni_entry);
    let mut push_ext = |kind: u16, data: &[u8]| {
        exts.extend_from_slice(&kind.to_be_bytes());
        exts.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        exts.extend_from_slice(data);
    };
    push_ext(0x0000, &sni_data);
    push_ext(0x000d, &[0x00, 0x02, 0x04, 0x03]);
    if with_dc_ext {
        push_ext(0x0022, &[0x00, 0x02, 0x04, 0x03]);
    }
    let mut body = vec![3, 3];
    body.extend_from_slice(&[1u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x02]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![1];
    hs.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![22, 3, 1];
    rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn delegated_credential_diversion_and_minting_follow_rfc9345() {
    let dir = tempfile::tempdir().unwrap();
    let make_cert = |name: &str, with_delegation: bool| {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        if with_delegation {
            params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 44363, 44],
                vec![0x05, 0x00],
            )];
        }
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(dir.path().join(format!("{name}.crt")), cert.pem()).unwrap();
        std::fs::write(dir.path().join(format!("{name}.key")), key.serialize_pem()).unwrap();
    };
    make_cert("dc.test", true);
    make_cert("plain.test", false);

    let resolver = pqcrypta_proxy::tls::MultiDomainCertResolver::new(dir.path()).unwrap();
    assert!(resolver.serves_delegated_credential(&build_dc_client_hello("dc.test", true)));
    assert!(!resolver.serves_delegated_credential(&build_dc_client_hello("dc.test", false)));
    assert!(!resolver.serves_delegated_credential(&build_dc_client_hello("plain.test", true)));
}
