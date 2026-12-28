//! A response the backend abandons part-way is reset, never finished.
//!
//! When the backend's body fails after the head and some of the body went
//! out, a FIN would tell the client the response is complete: one cut short
//! reads as one that ended (a body without Content-Length cannot be checked).
//! RFC 9114 section 4.1.1 has a server that abandons a response after partial
//! processing reset it with `H3_REQUEST_CANCELLED`, and that is what the client
//! must see, for an ordinary response and for an event stream alike.
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use pqcrypta_proxy::cache::{ResponseCache, ResponseCacheConfig};
use pqcrypta_proxy::config::ProxyConfig;
use pqcrypta_proxy::http3_features::EarlyHintsState;
use pqcrypta_proxy::load_balancer::LoadBalancer;
use pqcrypta_proxy::metrics::MetricsRegistry;
use pqcrypta_proxy::quic_listener::QuicListener;
use pqcrypta_proxy::rate_limiter::AdvancedRateLimiter;
use pqcrypta_proxy::security::SecurityState;
use pqcrypta_proxy::tls::{build_pqc_provider, quic_client_config, TlsProvider};

/// A backend that answers every request with a chunked response of the given
/// content type, sends one chunk, and closes without the last chunk: the body
/// fails part-way, as a backend that crashes mid-response.
async fn start_failing_backend(content_type: &'static str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut tmp = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), sock.read(&mut tmp)).await
                    else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&tmp[..n]);
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n"
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(b"5\r\nhello\r\n").await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                // Gone before the terminating chunk
                drop(sock);
            });
        }
    });
    addr
}

async fn start_test_h3(
    backend_addr: SocketAddr,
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
    // Streamed straight through: no cache to store into, nothing to compress
    config.cache.enabled = false;
    config.compression.enabled = false;
    config.backends.insert(
        "failing".into(),
        toml::from_str(&format!(
            "name = \"failing\"\ntype = \"http1\"\naddress = \"{backend_addr}\"\n"
        ))
        .unwrap(),
    );
    config.routes =
        vec![
            toml::from_str("name = \"root\"\npath_prefix = \"/\"\nbackend = \"failing\"\n")
                .unwrap(),
        ];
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
    let cache = Arc::new(ResponseCache::new(ResponseCacheConfig::default()));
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

/// What the client read of the response: its status, the bytes, and how the
/// stream ended (None: a FIN; Some: the error it ended with)
async fn read_to_end(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    path: &str,
) -> (u16, Vec<u8>, Option<String>) {
    let req = http::Request::builder()
        .uri(format!("https://localhost{path}"))
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    let mut body = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.recv_data())
            .await
            .expect("the stream ends within 5 s")
        {
            Ok(Some(mut chunk)) => {
                while chunk.has_remaining() {
                    let slice = chunk.chunk();
                    body.extend_from_slice(slice);
                    chunk.advance(slice.len());
                }
            }
            Ok(None) => return (resp.status().as_u16(), body, None),
            Err(e) => return (resp.status().as_u16(), body, Some(format!("{e:?} {e}"))),
        }
    }
}

#[tokio::test]
async fn a_response_the_backend_abandons_is_reset_with_request_cancelled() {
    for content_type in ["text/plain", "text/event-stream"] {
        let backend = start_failing_backend(content_type).await;
        let (mut send, _stop, _dir) = start_test_h3(backend).await;
        let (status, body, ended) = read_to_end(&mut send, "/stream").await;
        assert_eq!(status, 200, "{content_type}");
        assert_eq!(
            body, b"hello",
            "{content_type}: the part that was sent arrives"
        );
        let ended = ended.unwrap_or_else(|| {
            panic!("{content_type}: the stream ended with a FIN, as if the response were complete")
        });
        assert!(
            ended.contains("H3_REQUEST_CANCELLED")
                || ended.contains("0x10c")
                || ended.contains("268"),
            "{content_type}: reset with {ended}, not H3_REQUEST_CANCELLED"
        );
    }
}
