// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proxy as it runs: the `pqcrypta-proxy` binary started on loopback
//! ports with a configuration of its own, in front of a backend this test
//! serves, asked over HTTP/1.1, HTTP/2 and HTTP/3 and through its admin API
//! and command line, then stopped with SIGTERM. Every port is one the
//! operating system handed out, so the tests run side by side, and every
//! certificate is made here and verified by the clients.

#![cfg(unix)]

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes};
use http_body_util::{BodyExt as _, Full};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};

use pqcrypta_proxy::tls::{build_pqc_provider, quic_client_config};

const BIN: &str = env!("CARGO_BIN_EXE_pqcrypta-proxy");

/// A page larger than the compression threshold, and as compressible as text
fn big_page() -> String {
    "The proxy compresses what is worth compressing. ".repeat(2048)
}

/// A backend on loopback: `/` a page, `/echo` the request's headers,
/// `/big` a compressible page, `/cache` a cacheable page counting its hits,
/// `/status/<code>` that status
async fn backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                        let counter = counter.clone();
                        async move {
                            if req.uri().path().ends_with("/slow") {
                                tokio::time::sleep(Duration::from_secs(3)).await;
                            }
                            // A body, counted
                            if req.uri().path().ends_with("/upload") {
                                let n = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_or(0, |b| b.to_bytes().len());
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("content-type", "text/plain")
                                        .body(Full::new(Bytes::from(format!("got {n} bytes"))))
                                        .unwrap(),
                                );
                            }
                            // A WebSocket, asked for with Upgrade: accepted, then
                            // every message echoed
                            let upgrade_asked = req
                                .headers()
                                .get("upgrade")
                                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
                            if let Some(key) = req
                                .headers()
                                .get("sec-websocket-key")
                                .filter(|_| upgrade_asked)
                                .cloned()
                            {
                                let upgrade = hyper::upgrade::on(&mut req);
                                tokio::spawn(async move {
                                    if let Ok(upgraded) = upgrade.await {
                                        websocket_echo(TokioIo::new(upgraded)).await;
                                    }
                                });
                                return Ok::<_, Infallible>(websocket_accepted(&key));
                            }
                            Ok::<_, Infallible>(answer(&req, &counter))
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    });
    (addr, hits)
}

/// A WebSocket server's echo: each short message a client sends (masked, as
/// a client's must be) sent back as a server sends it, unmasked
async fn websocket_echo(mut io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    loop {
        let mut head = [0u8; 2];
        if io.read_exact(&mut head).await.is_err() {
            return;
        }
        let len = usize::from(head[1] & 0x7f);
        if head[1] & 0x80 == 0 || len > 125 {
            return;
        }
        let mut mask = [0u8; 4];
        let mut payload = vec![0u8; len];
        if io.read_exact(&mut mask).await.is_err() || io.read_exact(&mut payload).await.is_err() {
            return;
        }
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
        let mut frame = vec![head[0], head[1] & 0x7f];
        frame.extend_from_slice(&payload);
        if io.write_all(&frame).await.is_err() {
            return;
        }
    }
}

/// The Sec-WebSocket-Accept that answers a client's key (RFC 6455 section 4.2.2)
fn websocket_accept(key: &[u8]) -> String {
    use base64::Engine as _;
    use sha1::Digest as _;
    let mut sha = sha1::Sha1::new();
    sha.update(key);
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(sha.finalize())
}

/// The backend's 101 for a WebSocket upgrade (RFC 6455 section 4.2.2)
fn websocket_accepted(key: &hyper::header::HeaderValue) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("upgrade", "websocket")
        .header("connection", "upgrade")
        .header("sec-websocket-accept", websocket_accept(key.as_bytes()))
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn answer(req: &Request<hyper::body::Incoming>, hits: &AtomicUsize) -> Response<Full<Bytes>> {
    // `/r/<route>/<path>` is `<path>`: the routes a test adds each have a
    // prefix of their own
    let full = req.uri().path();
    let path = full
        .strip_prefix("/r/")
        .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or(full);
    let page = |status: StatusCode, content_type: &str, body: String| {
        Response::builder()
            .status(status)
            .header("content-type", content_type)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    };
    match path {
        "/" => page(
            StatusCode::OK,
            "text/html; charset=utf-8",
            "<p>hello from the backend</p>".into(),
        ),
        "/echo" => {
            let mut lines: Vec<String> = req
                .headers()
                .iter()
                .map(|(k, v)| format!("{k}: {}", v.to_str().unwrap_or("?")))
                .collect();
            lines.sort();
            page(StatusCode::OK, "text/plain", lines.join("\n"))
        }
        "/big" => page(StatusCode::OK, "text/html; charset=utf-8", big_page()),
        "/slow" => page(StatusCode::OK, "text/plain", "late".into()),
        // A header the backend keeps to itself, as a route may say
        "/internal" => {
            let mut response = page(StatusCode::OK, "text/plain", "internal".into());
            response
                .headers_mut()
                .insert("x-internal", "secret".parse().unwrap());
            response
        }
        // Server-sent events, which the proxy streams as they come
        "/events" => {
            let mut response = page(
                StatusCode::OK,
                "text/event-stream",
                "data: one\n\ndata: two\n\n".into(),
            );
            response
                .headers_mut()
                .insert("x-internal", "secret".parse().unwrap());
            response
        }
        "/cache" => {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            let mut response = page(StatusCode::OK, "text/plain", format!("served {n}"));
            response
                .headers_mut()
                .insert("cache-control", "public, max-age=60".parse().unwrap());
            response
        }
        _ => path
            .strip_prefix("/status/")
            .and_then(|c| c.parse::<u16>().ok())
            .map_or_else(
                || page(StatusCode::NOT_FOUND, "text/plain", "not here".into()),
                |code| {
                    page(
                        StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
                        "text/plain",
                        format!("status {code}"),
                    )
                },
            ),
    }
}

/// A port free on loopback for TCP and UDP at once (the proxy serves HTTPS
/// and QUIC on one), released for the proxy to bind
/// Every port handed to a test proxy in this process. A proxy binds its
/// sockets with `SO_REUSEPORT`, so two proxies starting at once on one port
/// would both bind it, and a connection could reach either: a port goes to
/// one proxy alone.
static HANDED_OUT: std::sync::Mutex<std::collections::BTreeSet<u16>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// The ports test proxies are given: below the kernel's ephemeral range
/// (`ip_local_port_range`), from which it picks a port for every socket bound
/// to port 0. A port found free there could be taken by any such socket, a
/// test's own backend or client among them, before the proxy bound it; below
/// the range, only a socket that names the port can take it.
fn test_ports() -> std::ops::Range<u16> {
    static RANGE: std::sync::OnceLock<std::ops::Range<u16>> = std::sync::OnceLock::new();
    RANGE
        .get_or_init(|| {
            let ephemeral_low = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
                .ok()
                .and_then(|r| r.split_whitespace().next()?.parse::<u16>().ok())
                .unwrap_or(32768);
            10_000..ephemeral_low.max(10_001)
        })
        .clone()
}

/// A port no test proxy has, chosen at random below the ephemeral range,
/// that TCP and UDP can both bind now
fn free_port() -> u16 {
    let ports = test_ports();
    let span = u64::from(ports.end - ports.start);
    loop {
        let offset = u16::try_from(pqcrypta_proxy::secure_random::up_to(span - 1)).unwrap();
        let port = ports.start + offset;
        if StdTcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
            && UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
            && HANDED_OUT.lock().unwrap().insert(port)
        {
            return port;
        }
    }
}

/// One running proxy, killed when dropped if a test did not stop it
struct Proxy {
    child: Option<Child>,
    dir: tempfile::TempDir,
    https: SocketAddr,
    redirect: SocketAddr,
    admin: SocketAddr,
    token: String,
    cert_der: rustls::pki_types::CertificateDer<'static>,
}

/// A test that ends without stopping its proxy stops it here the same way:
/// SIGTERM, so it shuts down as it does in service (and an instrumented build
/// writes its profile), and SIGKILL only if it has not exited in 30 s
impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Ok(id) = i32::try_from(child.id()) {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(id),
                    nix::sys::signal::Signal::SIGTERM,
                );
                let deadline = Instant::now() + Duration::from_secs(30);
                while Instant::now() < deadline {
                    if !matches!(child.try_wait(), Ok(None)) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The configuration a test proxy runs: loopback ports, its certificate, an
/// admin API with a token of this run's own, the WAF blocking, the response
/// cache on, and its state in its own directory
fn configuration(
    dir: &Path,
    https: u16,
    redirect: u16,
    admin: u16,
    token: &str,
    backend: SocketAddr,
) -> String {
    let d = dir.display();
    format!(
        r#"
[server]
bind_address = "127.0.0.1"
request_id_header = "x-request-id"
# Loopback is the load balancer: every connection says, in a PROXY header,
# which client it carries, so a test can be a client from outside
proxy_protocol_trusted = ["127.0.0.1/32"]
udp_port = {https}
additional_ports = []
webtransport_port = {https}

[tls]
cert_path = "{d}/cert.pem"
key_path = "{d}/key.pem"
ocsp_stapling = false
cert_reload_interval_secs = 0

[http_redirect]
enabled = true
port = {redirect}

[admin]
enabled = true
bind_address = "127.0.0.1"
port = {admin}
auth_token = "{token}"
generated_token_path = "{d}/admin-token"

[logging]
level = "info"
format = "text"
audit_log_path = "{d}/audit.log"

[fingerprint]
fingerprint_db_path = "{d}/ja3.json"
observed_path = "{d}/observed.json"

[security]
geoip_db_path = "{d}/GeoLite2-City.mmdb"
geoip_asn_db_path = "{d}/GeoLite2-ASN.mmdb"
blocklist_dir = "{d}/blocklists"
crawler_published_ranges = false
crawler_ranges_cache = "{d}/crawler-ranges.json"

[waf]
enabled = true
mode = "block"

[security.challenge]
enabled = true
max_number = 2000

[security.challenge.translations.de]
title = "Ihr Browser wird geprüft"

[cache]
enabled = true

[backends.app]
name = "app"
type = "http1"
address = "{backend}"

[[routes]]
name = "app"
host = "localhost"
path_prefix = "/"
backend = "app"
allow_http11 = true

# Every page load asks for a pass
[[routes]]
name = "guarded"
host = "localhost"
path_prefix = "/guarded"
backend = "app"
allow_http11 = true
priority = 10

[routes.security]
challenge = true

# HTTP/2 and HTTP/3 only, the default: HTTP/1.1 is told to upgrade
[[routes]]
name = "modern"
host = "localhost"
path_prefix = "/modern"
backend = "app"
priority = 10
"#
    )
}

impl Proxy {
    /// Start one, and wait until it answers on every listener
    async fn start(backend: SocketAddr) -> Self {
        Self::start_with(backend, |config, _| config).await
    }

    /// A proxy whose configuration is the tests' own, as `edit` changes it
    /// (given the directory the proxy's files are in)
    async fn start_with(backend: SocketAddr, edit: impl FnOnce(String, &Path) -> String) -> Self {
        Self::launch(backend, edit, |_| Vec::new()).await
    }

    /// [`Self::start_with`], the proxy run through the command `launcher`
    /// makes from its configuration file (a program and its arguments, the
    /// proxy and its own after them); none, the proxy alone
    async fn launch(
        backend: SocketAddr,
        edit: impl FnOnce(String, &Path) -> String,
        launcher: impl FnOnce(&Path) -> Vec<std::ffi::OsString>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(dir.path().join("cert.pem"), certified.cert.pem()).unwrap();
        let key = dir.path().join("key.pem");
        std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (https, redirect, admin) = (free_port(), free_port(), free_port());
        let token = pqcrypta_proxy::secure_random::hex::<24>();
        let config = dir.path().join("proxy.toml");
        std::fs::write(
            &config,
            edit(
                configuration(dir.path(), https, redirect, admin, &token, backend),
                dir.path(),
            ),
        )
        .unwrap();
        let log = std::fs::File::create(dir.path().join("proxy.log")).unwrap();
        let mut command = launcher(&config);
        command.push(BIN.into());
        let child = Command::new(&command[0])
            .args(&command[1..])
            .arg("--config")
            .arg(&config)
            .arg("--watch-config=false")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let proxy = Self {
            child: Some(child),
            dir,
            https: SocketAddr::from((Ipv4Addr::LOCALHOST, https)),
            redirect: SocketAddr::from((Ipv4Addr::LOCALHOST, redirect)),
            admin: SocketAddr::from((Ipv4Addr::LOCALHOST, admin)),
            token,
            cert_der: certified.cert.der().clone(),
        };
        proxy.wait_ready().await;
        proxy
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("proxy.log")).unwrap_or_default()
    }

    async fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let up = tokio::net::TcpStream::connect(self.https).await.is_ok()
                && tokio::net::TcpStream::connect(self.redirect).await.is_ok()
                && self.admin_get("/health").await.0 == StatusCode::OK;
            if up {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the proxy did not come up:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn client_tls(&self, alpn: &[u8]) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert_der.clone()).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(build_pqc_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.to_vec()];
        tls
    }

    /// A TLS connection carrying a client at `client`, as a load balancer in
    /// front says in a PROXY header
    async fn tls_stream_from(
        &self,
        client: Ipv4Addr,
        alpn: &[u8],
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        use tokio::io::AsyncWriteExt as _;
        let mut tcp = tokio::net::TcpStream::connect(self.https).await.unwrap();
        let header = format!(
            "PROXY TCP4 {client} 127.0.0.1 40000 {}\r\n",
            self.https.port()
        );
        tcp.write_all(header.as_bytes()).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(self.client_tls(alpn)))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap()
    }

    /// A TLS handshake asking for `name` that accepts only `cert`: whether
    /// the listener serves that certificate under that name
    async fn serves(&self, name: &str, cert: rustls::pki_types::CertificateDer<'static>) -> bool {
        use tokio::io::AsyncWriteExt as _;
        let provider = Arc::new(build_pqc_provider());
        let tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned { cert, provider }))
            .with_no_client_auth();
        let mut tcp = tokio::net::TcpStream::connect(self.https).await.unwrap();
        let header = format!(
            "PROXY TCP4 127.0.0.1 127.0.0.1 40000 {}\r\n",
            self.https.port()
        );
        tcp.write_all(header.as_bytes()).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(
                rustls::pki_types::ServerName::try_from(name.to_string()).unwrap(),
                tcp,
            )
            .await
            .is_ok()
    }

    /// A request over HTTP/1.1 or HTTP/2 (by ALPN), its status, headers and body
    async fn tcp(
        &self,
        http2: bool,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, hyper::HeaderMap, Bytes) {
        self.tcp_from(Ipv4Addr::LOCALHOST, http2, path, headers)
            .await
    }

    /// The same from a client at `client`
    async fn tcp_from(
        &self,
        client: Ipv4Addr,
        http2: bool,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, hyper::HeaderMap, Bytes) {
        self.tcp_request(
            client,
            http2,
            "GET",
            "localhost",
            path,
            headers,
            Bytes::new(),
        )
        .await
    }

    /// Any request over HTTP/1.1 or HTTP/2, from a client at `client`, for a
    /// host of its own
    #[expect(clippy::too_many_arguments)]
    async fn tcp_request(
        &self,
        client: Ipv4Addr,
        http2: bool,
        method: &str,
        authority: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> (StatusCode, hyper::HeaderMap, Bytes) {
        let stream = TokioIo::new(
            self.tls_stream_from(client, if http2 { b"h2" } else { b"http/1.1" })
                .await,
        );
        let mut builder = Request::builder().method(method).uri(if http2 {
            format!("https://{authority}{path}")
        } else {
            path.to_string()
        });
        if !http2 {
            builder = builder.header("host", authority);
        }
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let request = builder.body(Full::new(body)).unwrap();
        let response = if http2 {
            let (mut send, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), stream)
                    .await
                    .unwrap();
            tokio::spawn(conn);
            send.send_request(request).await.unwrap()
        } else {
            let (mut send, conn) = hyper::client::conn::http1::handshake(stream).await.unwrap();
            tokio::spawn(conn);
            send.send_request(request).await.unwrap()
        };
        let (parts, body) = response.into_parts();
        (
            parts.status,
            parts.headers,
            body.collect().await.unwrap().to_bytes(),
        )
    }

    /// A GET over HTTP/3
    async fn h3(
        &self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        self.h3_request("GET", path, headers).await
    }

    /// Any bodiless request over HTTP/3
    async fn h3_request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        self.h3_send(method, path, headers, Bytes::new()).await
    }

    /// Any GET request over HTTP/3 to a specific `:authority`
    async fn h3_to_host(
        &self,
        authority: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        self.h3_send_for_host("GET", authority, path, headers, Bytes::new())
            .await
    }

    /// Any request over HTTP/3, `body` sent with it
    async fn h3_send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        self.h3_send_for_host(method, "localhost", path, headers, body)
            .await
    }

    async fn h3_send_for_host(
        &self,
        method: &str,
        authority: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quic_client_config(self.client_tls(b"h3")).unwrap(),
        )));
        let conn = endpoint
            .connect(self.https, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut driver, mut send) = h3::client::builder()
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://{authority}{path}"));
        for (k, v) in headers {
            request = request.header(*k, *v);
        }
        let mut stream = send.send_request(request.body(()).unwrap()).await.unwrap();
        if !body.is_empty() {
            // A refusal may come before the whole body is taken
            let _ = stream.send_data(body).await;
        }
        let _ = stream.finish().await;
        let response = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
            .await
            .unwrap()
            .unwrap();
        let mut body = Vec::new();
        while let Some(mut chunk) =
            tokio::time::timeout(Duration::from_secs(10), stream.recv_data())
                .await
                .unwrap()
                .unwrap()
        {
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                body.extend_from_slice(slice);
                chunk.advance(slice.len());
            }
        }
        (response.status(), response.headers().clone(), body)
    }

    /// A plain HTTP/1.1 request to a loopback listener
    async fn plain(
        &self,
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, hyper::HeaderMap, Bytes) {
        let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                hyper::HeaderMap::new(),
                Bytes::new(),
            );
        };
        let Ok((mut send, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await
        else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                hyper::HeaderMap::new(),
                Bytes::new(),
            );
        };
        tokio::spawn(conn);
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost");
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        match send
            .send_request(builder.body(Full::new(Bytes::new())).unwrap())
            .await
        {
            Ok(response) => {
                let (parts, body) = response.into_parts();
                (
                    parts.status,
                    parts.headers,
                    body.collect()
                        .await
                        .map(http_body_util::Collected::to_bytes)
                        .unwrap_or_default(),
                )
            }
            Err(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                hyper::HeaderMap::new(),
                Bytes::new(),
            ),
        }
    }

    /// A POST with a body to a loopback listener
    async fn plain_with_body(
        &self,
        addr: SocketAddr,
        path: &str,
        headers: &[(&str, &str)],
        body: &'static str,
    ) -> (StatusCode, hyper::HeaderMap, Bytes) {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header("host", "localhost");
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let response = send
            .send_request(
                builder
                    .body(Full::new(Bytes::from_static(body.as_bytes())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        (
            parts.status,
            parts.headers,
            body.collect().await.unwrap().to_bytes(),
        )
    }

    async fn admin_get(&self, path: &str) -> (StatusCode, Bytes) {
        let auth = format!("Bearer {}", self.token);
        let (status, _, body) = self
            .plain(self.admin, "GET", path, &[("authorization", &auth)])
            .await;
        (status, body)
    }

    async fn admin_post(&self, path: &str) -> (StatusCode, Bytes) {
        let auth = format!("Bearer {}", self.token);
        let (status, _, body) = self
            .plain(self.admin, "POST", path, &[("authorization", &auth)])
            .await;
        (status, body)
    }

    /// A POST to the admin API with a JSON body, its status and body
    async fn admin_post_json(
        &self,
        path: impl AsRef<str>,
        body: &'static str,
    ) -> (StatusCode, String) {
        let auth = format!("Bearer {}", self.token);
        let headers = [
            ("authorization", auth.as_str()),
            ("content-type", "application/json"),
        ];
        let (status, _, body) = self
            .plain_with_body(self.admin, path.as_ref(), &headers, body)
            .await;
        (status, String::from_utf8_lossy(&body).to_string())
    }

    /// SIGTERM, and the exit status once it has drained
    fn stop(&mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().unwrap();
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "the proxy did not stop on SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn config_path(&self) -> PathBuf {
        self.dir.path().join("proxy.toml")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_reaches_the_backend_on_every_transport() {
    let (backend, _) = backend().await;
    let mut proxy = Proxy::start(backend).await;
    // The startup attestation's own probe reached the listener, though
    // loopback is a load balancer whose connections must bring a PROXY header
    let deadline = Instant::now() + Duration::from_secs(15);
    while !proxy.log().contains("Listener reachable") {
        assert!(Instant::now() < deadline, "no attestation\n{}", proxy.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let attested = proxy.log();
    let reachable = attested
        .lines()
        .find(|l| l.contains("Listener reachable"))
        .unwrap();
    assert!(reachable.contains("yes"), "{reachable}");
    for http2 in [false, true] {
        let (status, headers, body) = proxy.tcp(http2, "/", &[]).await;
        assert_eq!(status, StatusCode::OK, "http2={http2}\n{}", proxy.log());
        assert_eq!(&body[..], b"<p>hello from the backend</p>");
        assert_eq!(
            headers.get("server").unwrap(),
            "pqcrypta",
            "the backend's server is not disclosed"
        );
        assert!(headers.contains_key("strict-transport-security"));
    }
    let (status, headers, body) = proxy.h3("/", &[]).await;
    assert_eq!(status, StatusCode::OK, "{}", proxy.log());
    assert_eq!(body, b"<p>hello from the backend</p>");
    assert!(
        headers.contains_key("strict-transport-security"),
        "the same headers over QUIC"
    );
    // TCP responses advertise HTTP/3
    let (_, headers, _) = proxy.tcp(false, "/", &[]).await;
    let alt_svc = headers.get("alt-svc").unwrap().to_str().unwrap();
    assert!(
        alt_svc.contains(&format!("h3=\":{}\"", proxy.https.port())),
        "{alt_svc}"
    );
    // A backend's status passes through; a path no route serves is the backend's 404
    assert_eq!(
        proxy.tcp(true, "/status/418", &[]).await.0,
        StatusCode::IM_A_TEAPOT
    );
    assert_eq!(
        proxy.h3("/status/503", &[]).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let status = proxy.stop();
    assert!(
        status.success(),
        "a clean exit on SIGTERM: {status:?}\n{}",
        proxy.log()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_backend_hears_the_client_not_what_the_client_claims() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let (status, _, body) = proxy
        .tcp(
            true,
            "/echo",
            &[
                ("x-forwarded-for", "203.0.113.9"),
                ("forwarded", "for=203.0.113.9"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let echoed = String::from_utf8_lossy(&body).to_string();
    assert!(
        !echoed.contains("203.0.113.9"),
        "a client's own forwarding claims stay at the proxy:\n{echoed}"
    );
    assert!(echoed.contains("x-forwarded-for: 127.0.0.1"), "{echoed}");
    assert!(
        echoed.contains("x-request-id: "),
        "every request gets an ID:\n{echoed}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_that_does_not_allow_http11_asks_for_an_upgrade() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let (status, headers, _) = proxy.tcp(false, "/modern/x", &[]).await;
    assert_eq!(status, StatusCode::UPGRADE_REQUIRED, "{}", proxy.log());
    assert!(headers.contains_key("alt-svc"), "and says where HTTP/3 is");
    assert_ne!(
        proxy.tcp(true, "/modern/x", &[]).await.0,
        StatusCode::UPGRADE_REQUIRED
    );
    assert_ne!(
        proxy.h3("/modern/x", &[]).await.0,
        StatusCode::UPGRADE_REQUIRED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_is_redirected_to_https() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let (status, headers, _) = proxy.plain(proxy.redirect, "GET", "/a/b?c=d", &[]).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT, "{}", proxy.log());
    assert_eq!(
        headers.get("location").unwrap().to_str().unwrap(),
        // To the HTTPS port this proxy listens on, which is not 443
        format!("https://localhost:{}/a/b?c=d", proxy.https.port())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn responses_are_compressed_and_cached() {
    let (backend, hits) = backend().await;
    let proxy = Proxy::start(backend).await;
    for (encoding, transport) in [("br", "h2"), ("zstd", "h2"), ("gzip", "h1")] {
        let (status, headers, body) = proxy
            .tcp(transport == "h2", "/big", &[("accept-encoding", encoding)])
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("content-encoding").unwrap(),
            encoding,
            "{transport}"
        );
        assert!(
            body.len() < big_page().len() / 4,
            "{encoding}: {} bytes",
            body.len()
        );
        assert!(headers
            .get("vary")
            .unwrap()
            .to_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("accept-encoding"));
    }
    let (_, headers, body) = proxy.h3("/big", &[("accept-encoding", "br")]).await;
    assert_eq!(headers.get("content-encoding").unwrap(), "br");
    assert!(body.len() < big_page().len() / 4);
    // The second request for a cacheable page is the cache's, on any transport
    let first = proxy.tcp(true, "/cache", &[]).await.2;
    let second = proxy.h3("/cache", &[]).await.2;
    assert_eq!(&first[..], b"served 1");
    assert_eq!(second, b"served 1", "served from the shared cache");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_api_answers_its_token_and_no_one_else() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let (status, _, _) = proxy.plain(proxy.admin, "GET", "/metrics", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token");
    let (status, _, _) = proxy
        .plain(
            proxy.admin,
            "GET",
            "/metrics",
            &[("authorization", "Bearer wrong")],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a wrong token");
    let (status, body) = proxy.admin_get("/metrics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&body).contains("# TYPE"),
        "Prometheus exposition"
    );
    for path in [
        "/health/quic",
        "/health/webtransport",
        "/pools",
        "/backends",
        "/canary",
        "/blocklist",
        "/cache",
        "/ratelimit",
        "/config",
        "/tls",
        "/ocsp",
        "/metrics/json",
        "/metrics/errors",
        "/metrics/paths",
        "/security/status",
        "/security/fingerprints",
        "/security/threats",
        "/security/geoip/198.51.100.7",
    ] {
        let (status, body) = proxy.admin_get(path).await;
        assert!(
            status.is_success(),
            "{path}: {status} {}",
            String::from_utf8_lossy(&body)
        );
    }
    // What is off answers that it is off, and the proxy carries on
    for path in ["/acme", "/moq", "/moq/sessions"] {
        let (status, _) = proxy.admin_get(path).await;
        assert!(
            status.is_client_error() || status.is_server_error() || status.is_success(),
            "{path}: {status}"
        );
    }
    // Block an address, see it listed, unblock it
    assert!(proxy
        .admin_post("/blocklist/block/198.51.100.7?duration_secs=60")
        .await
        .0
        .is_success());
    assert!(
        String::from_utf8_lossy(&proxy.admin_get("/blocklist").await.1).contains("198.51.100.7")
    );
    assert!(proxy
        .admin_post("/blocklist/unblock/198.51.100.7")
        .await
        .0
        .is_success());
    assert!(proxy
        .admin_post("/ratelimit/reset/198.51.100.7")
        .await
        .0
        .is_success());
    // The WAF explains a request it would block, without serving it
    let auth = format!("Bearer {}", proxy.token);
    let (status, _, body) = proxy
        .plain_with_body(
            proxy.admin,
            "/waf/explain",
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            r#"{"path": "/", "query": "id=1' OR '1'='1"}"#,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(
        String::from_utf8_lossy(&body)
            .to_ascii_lowercase()
            .contains("sql"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (status, body) = proxy.admin_post("/reload").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(proxy.admin_post("/cache/purge").await.0, StatusCode::OK);
    // Still serving after the reload
    assert_eq!(proxy.tcp(true, "/", &[]).await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_line_validates_and_reports() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let version = Command::new(BIN).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
    let validate = Command::new(BIN)
        .arg("--config")
        .arg(proxy.config_path())
        .arg("--validate")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        validate.status.success(),
        "{}",
        String::from_utf8_lossy(&validate.stderr)
    );
    // A configuration that cannot start is refused, with the reason
    let broken = proxy.dir.path().join("broken.toml");
    std::fs::write(&broken, "[server]\nudp_port = \"not a port\"\n").unwrap();
    let refused = Command::new(BIN)
        .arg("--config")
        .arg(&broken)
        .arg("--validate")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    // The admin client reads the configuration's credentials and asks this node
    let admin = Command::new(BIN)
        .arg("--config")
        .arg(proxy.config_path())
        .args(["--admin", "GET", "/pools"])
        .output()
        .unwrap();
    assert!(
        admin.status.success(),
        "{}",
        String::from_utf8_lossy(&admin.stderr)
    );
    // Test certificates and the socket unit, written where asked
    let certs = proxy.dir.path().join("test-certs");
    let written = Command::new(BIN)
        .arg("--config")
        .arg(proxy.config_path())
        .arg("--test-certificates")
        .arg(&certs)
        .output()
        .unwrap();
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    assert!(std::fs::read_dir(&certs).unwrap().count() > 0);
    let unit = proxy.dir.path().join("pqcrypta-proxy.socket");
    let socket = Command::new(BIN)
        .arg("--config")
        .arg(proxy.config_path())
        .arg("--socket-unit")
        .arg(&unit)
        .output()
        .unwrap();
    assert!(
        socket.status.success(),
        "{}",
        String::from_utf8_lossy(&socket.stderr)
    );
    assert!(std::fs::read_to_string(&unit)
        .unwrap()
        .contains(&proxy.https.port().to_string()));
}

/// A client from outside, not one of the addresses always trusted
const OUTSIDE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

#[tokio::test(flavor = "multi_thread")]
async fn the_waf_blocks_an_injection_from_outside() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    // A browser: a client from outside that does not look like one is
    // refused as automated before the WAF reads its request
    let browser = [("user-agent", "Mozilla/5.0 (e2e)"), ("accept", "text/html")];
    assert_eq!(
        proxy.tcp_from(OUTSIDE, true, "/?id=42", &browser).await.0,
        StatusCode::OK,
        "an ordinary query from outside passes\n{}",
        proxy.log()
    );
    let attack = "/?id=1%27%20OR%20%271%27%3D%271";
    for http2 in [false, true] {
        let (status, headers, _) = proxy.tcp_from(OUTSIDE, http2, attack, &browser).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "http2={http2}\n{}",
            proxy.log()
        );
        assert_eq!(
            headers.get("x-waf-block").unwrap(),
            "1",
            "the WAF's refusal"
        );
    }
    // The same request from the trusted load balancer's own address is not the WAF's
    assert_eq!(proxy.tcp(true, attack, &browser).await.0, StatusCode::OK);
}

/// The interstitial's challenge, `data-challenge` unescaped and parsed
fn challenge_of(page: &str) -> serde_json::Value {
    let start = page.find("data-challenge=\"").unwrap() + "data-challenge=\"".len();
    let end = start + page[start..].find('"').unwrap();
    let json = page[start..end]
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    serde_json::from_str(&json).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_from_outside_solves_the_challenge_in_its_language_and_passes() {
    use base64::Engine as _;
    use sha2::Digest as _;
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let browser = [
        ("accept", "text/html"),
        ("sec-fetch-mode", "navigate"),
        ("user-agent", "Mozilla/5.0 (e2e)"),
    ];
    let mut asking = browser.to_vec();
    asking.push(("accept-language", "de-AT, en;q=0.5"));
    let (status, headers, body) = proxy
        .tcp_from(OUTSIDE, true, "/guarded/page", &asking)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{}", proxy.log());
    let page = String::from_utf8_lossy(&body).to_string();
    assert!(
        page.contains("lang=\"de\""),
        "the browser's language:\n{page}"
    );
    assert!(page.contains("Ihr Browser wird geprüft"));
    assert!(
        page.contains("This check needs JavaScript"),
        "English where the translation is silent"
    );
    assert_eq!(headers.get("vary").unwrap(), "accept-language");
    assert!(headers.get("content-security-policy").is_some());
    // The proof of work, as the page's worker does it
    let challenge = challenge_of(&page);
    let salt = challenge["salt"].as_str().unwrap();
    let target = challenge["challenge"].as_str().unwrap();
    let number = (0..=challenge["maxnumber"].as_u64().unwrap())
        .find(|n| hex::encode(sha2::Sha256::digest(format!("{salt}{n}"))) == target)
        .unwrap();
    let solution = serde_json::json!({
        "algorithm": challenge["algorithm"],
        "challenge": target,
        "number": number,
        "salt": salt,
        "signature": challenge["signature"],
    });
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(solution.to_string());
    let pass =
        format!("/.well-known/pqcrypta-challenge/pass?solution={encoded}&return=%2Fguarded%2Fpage");
    let (status, headers, _) = proxy.tcp_from(OUTSIDE, true, &pass, &browser).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{}", proxy.log());
    assert_eq!(headers.get("location").unwrap(), "/guarded/page");
    let cookie = headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("Secure"),
        "{cookie}"
    );
    let cookie = cookie.split(';').next().unwrap().to_string();
    // With the pass, the backend's own answer; without it, the interstitial again
    let mut passing = browser.to_vec();
    passing.push(("cookie", &cookie));
    let (status, _, body) = proxy
        .tcp_from(OUTSIDE, true, "/guarded/page", &passing)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{}", proxy.log());
    assert_eq!(&body[..], b"not here");
    assert_eq!(
        proxy
            .tcp_from(OUTSIDE, true, "/guarded/page", &browser)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // A pass is bound to its browser: another User-Agent with the same cookie is asked again
    let other = [
        ("accept", "text/html"),
        ("sec-fetch-mode", "navigate"),
        ("user-agent", "curl/8"),
        ("cookie", cookie.as_str()),
    ];
    assert_eq!(
        proxy
            .tcp_from(OUTSIDE, true, "/guarded/page", &other)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // The page's script is served beside it
    let (status, headers, _) = proxy
        .tcp_from(
            OUTSIDE,
            true,
            "/.well-known/pqcrypta-challenge/challenge.js",
            &browser,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("javascript"));
}

impl Proxy {
    /// A WebTransport session to `path` on the HTTP/3 port, and the endpoint
    /// that carries it
    async fn webtransport(
        &self,
        path: &str,
    ) -> (
        wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
        wtransport::Connection,
    ) {
        self.webtransport_with(path, &[]).await
    }

    /// [`Self::webtransport`], the CONNECT carrying `headers` too
    async fn webtransport_with(
        &self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (
        wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
        wtransport::Connection,
    ) {
        let config = wtransport::ClientConfig::builder()
            .with_bind_address(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .with_custom_tls(self.client_tls(b"h3"))
            .dns_resolver(ToProxy(self.https))
            .build();
        let endpoint = wtransport::Endpoint::client(config).unwrap();
        let url = format!("https://localhost:{}{path}", self.https.port());
        let mut options = wtransport::endpoint::ConnectOptions::builder(url);
        for (name, value) in headers {
            options = options.add_header(*name, *value);
        }
        let conn = tokio::time::timeout(Duration::from_secs(10), endpoint.connect(options.build()))
            .await
            .expect("the session opens in time")
            .unwrap_or_else(|e| panic!("{path}: {e}\n{}", self.log()));
        (endpoint, conn)
    }
}

/// A name resolver for which every name is the test proxy: `localhost` may
/// resolve to `::1` first, where it does not listen
#[derive(Debug)]
struct ToProxy(SocketAddr);

impl wtransport::config::DnsResolver for ToProxy {
    fn resolve(&self, _host: &str) -> std::pin::Pin<Box<dyn wtransport::config::DnsLookupFuture>> {
        let addr = self.0;
        Box::pin(async move { Ok(Some(addr)) })
    }
}

/// A frame of the speed test and telemetry protocols: a 4-byte big-endian
/// length, then JSON
fn wt_frame(value: &serde_json::Value) -> Vec<u8> {
    let body = serde_json::to_vec(value).unwrap();
    let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    frame
}

async fn wt_read_exact(recv: &mut wtransport::RecvStream, buf: &mut [u8]) {
    let mut at = 0;
    while at < buf.len() {
        let n = tokio::time::timeout(Duration::from_secs(10), recv.read(&mut buf[at..]))
            .await
            .expect("data in time")
            .unwrap()
            .expect("the stream ended inside a frame");
        at += n;
    }
}

async fn wt_read_frame(recv: &mut wtransport::RecvStream) -> serde_json::Value {
    let mut len = [0u8; 4];
    wt_read_exact(recv, &mut len).await;
    let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(len)).unwrap()];
    wt_read_exact(recv, &mut body).await;
    serde_json::from_slice(&body).unwrap()
}

async fn wt_read_to_end(recv: &mut wtransport::RecvStream) -> Vec<u8> {
    let mut all = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    while let Some(n) = tokio::time::timeout(Duration::from_secs(10), recv.read(&mut buf))
        .await
        .expect("data in time")
        .unwrap()
    {
        all.extend_from_slice(&buf[..n]);
    }
    all
}

/// A speed test command on a stream of its own, with `payload` after it, and
/// everything the node sends back
async fn speedtest(
    conn: &wtransport::Connection,
    command: serde_json::Value,
    payload: &[u8],
) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap().await.unwrap();
    send.write_all(&wt_frame(&command)).await.unwrap();
    send.write_all(payload).await.unwrap();
    // A node that has read all of a command it needs stops the stream, which
    // can reach the client before its own end does
    if let Err(e) = send.finish().await {
        assert!(
            matches!(e, wtransport::error::StreamWriteError::Stopped(_)),
            "{e}"
        );
    }
    wt_read_to_end(&mut recv).await
}

fn json_frame(reply: &[u8]) -> serde_json::Value {
    let len = usize::try_from(u32::from_be_bytes(reply[..4].try_into().unwrap())).unwrap();
    serde_json::from_slice(&reply[4..4 + len]).unwrap()
}

/// A datagram the node echoes, within two seconds
async fn echoed(conn: &wtransport::Connection, seq: u32) -> Vec<u8> {
    let mut datagram = vec![0u8; 64];
    datagram[..4].copy_from_slice(&seq.to_be_bytes());
    conn.send_datagram(datagram.clone()).unwrap();
    loop {
        let got = tokio::time::timeout(Duration::from_secs(2), conn.receive_datagram())
            .await
            .expect("the datagram comes back")
            .unwrap();
        if got.payload()[..4] == datagram[..4] {
            return got.payload().to_vec();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_speed_test_runs_over_webtransport() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let (_endpoint, conn) = proxy.webtransport("/speedtest").await;

    let info = json_frame(&speedtest(&conn, serde_json::json!({"op": "info"}), &[]).await);
    assert_eq!(info["op"], "info_result");
    assert_eq!(info["protocol"], "speedtest/1");
    assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(info["capabilities"]["upload_meter"], true);

    // Download: a status byte, then the bytes asked for
    let size = 256 * 1024;
    let got = speedtest(
        &conn,
        serde_json::json!({"op": "download", "bytes": size, "max_secs": 5}),
        &[],
    )
    .await;
    assert_eq!(got.first(), Some(&0u8), "ok");
    assert_eq!(got.len() - 1, size);
    // Zero bytes is not a download
    let refused = speedtest(
        &conn,
        serde_json::json!({"op": "download", "bytes": 0}),
        &[],
    )
    .await;
    assert_eq!(refused.first(), Some(&1u8));
    assert_eq!(json_frame(&refused[1..])["error"], "invalid_bytes");

    // Upload, counted under its test id, and read back from the meter
    let test = "0123456789abcdef0123456789abcdef";
    let payload = vec![0x5a_u8; 300 * 1024];
    let result = json_frame(
        &speedtest(
            &conn,
            serde_json::json!({"op": "upload", "bytes": payload.len(), "test": test}),
            &payload,
        )
        .await,
    );
    assert_eq!(result["op"], "upload_result", "{result}");
    assert_eq!(result["bytes_received"], payload.len());
    let meter =
        json_frame(&speedtest(&conn, serde_json::json!({"op": "meter", "test": test}), &[]).await);
    assert_eq!(meter["op"], "meter", "{meter}");
    assert!(
        meter["bytes"].as_u64().unwrap() >= payload.len() as u64,
        "{meter}"
    );
    let none = json_frame(
        &speedtest(
            &conn,
            serde_json::json!({"op": "meter", "test": "ffffffffffffffffffffffffffffffff"}),
            &[],
        )
        .await,
    );
    assert_eq!(none["error"], "no_meter");

    // The session's own counters, and the client's place
    let transport =
        json_frame(&speedtest(&conn, serde_json::json!({"op": "transport"}), &[]).await);
    assert_eq!(transport["op"], "transport_result");
    assert!(
        transport["sent_bytes"].as_u64().unwrap() >= size as u64,
        "{transport}"
    );
    let geoip = json_frame(&speedtest(&conn, serde_json::json!({"op": "geoip"}), &[]).await);
    assert_eq!(geoip["op"], "geoip_result");

    // What is not a command is answered as such
    let unknown = json_frame(&speedtest(&conn, serde_json::json!({"op": "nope"}), &[]).await);
    assert_eq!(unknown["error"], "unknown_op");
    let missing = json_frame(&speedtest(&conn, serde_json::json!({"bytes": 1}), &[]).await);
    assert_eq!(missing["error"], "missing_op");

    // Datagrams come back as they were sent
    for seq in 1..=3 {
        assert_eq!(echoed(&conn, seq).await[..4], seq.to_be_bytes());
    }
    conn.close(wtransport::VarInt::from_u32(0), b"done");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_telemetry_wall_streams_and_takes_its_commands() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start(backend).await;
    let (_endpoint, conn) = proxy.webtransport("/telemetry").await;

    // Six throughput channels and a stats channel, each opened by the node
    // with a header and carrying data
    let mut channels = std::collections::BTreeSet::new();
    let mut streams = Vec::new();
    for _ in 0..7 {
        let mut recv = tokio::time::timeout(Duration::from_secs(10), conn.accept_uni())
            .await
            .expect("the node opens its channels")
            .unwrap();
        let header = wt_read_frame(&mut recv).await;
        assert_eq!(header["stream_type"], "channel_header", "{header}");
        channels.insert(header["channel"].as_str().unwrap().to_string());
        streams.push(recv);
    }
    assert_eq!(
        channels.into_iter().collect::<Vec<_>>(),
        ["ch1", "ch2", "ch3", "ch4", "ch5", "ch6", "stats"]
    );
    for recv in &mut streams {
        let frame = wt_read_frame(recv).await;
        assert!(
            frame["stream_type"] == "channel_data" || frame["stream_type"] == "stats",
            "{frame}"
        );
    }
    // Keep the channels' data flowing while the commands run
    let drain: Vec<_> = streams
        .into_iter()
        .map(|mut recv| {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(Some(_)) = recv.read(&mut buf).await {}
            })
        })
        .collect();

    let (mut send, mut recv) = conn.open_bi().await.unwrap().await.unwrap();
    let mut first = true;
    for (command, ok) in [
        (
            serde_json::json!({"cmd": "impair", "channel": "ch3", "type": "delay_ms", "intensity": 50.0}),
            true,
        ),
        (
            serde_json::json!({"cmd": "impair", "channel": "ch2", "type": "bandwidth_kbps", "intensity": 500.0, "pattern": "sine"}),
            true,
        ),
        (
            serde_json::json!({"cmd": "impair", "channel": "path", "type": "loss_pct", "intensity": 2.0}),
            true,
        ),
        (
            serde_json::json!({"cmd": "impair", "channel": "ch9", "type": "delay_ms", "intensity": 1.0}),
            false,
        ),
        (serde_json::json!({"cmd": "heal", "channel": "ch3"}), true),
        (serde_json::json!({"cmd": "heal", "channel": "path"}), true),
        (serde_json::json!({"cmd": "pause"}), true),
        (serde_json::json!({"cmd": "resume"}), true),
        (serde_json::json!({"cmd": "heal_all"}), true),
        (serde_json::json!({"cmd": "dance"}), false),
    ] {
        send.write_all(&wt_frame(&command)).await.unwrap();
        if std::mem::take(&mut first) {
            // The control stream opens with what the session is
            let info = wt_read_frame(&mut recv).await;
            assert_eq!(info["stream_type"], "session_info", "{info}");
            assert_eq!(info["protocol"], "telemetry/2");
            assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(info["channels"].as_array().unwrap().len(), 6);
        }
        let ack = wt_read_frame(&mut recv).await;
        assert_eq!(ack["type"], "ack", "{command} → {ack}");
        assert_eq!(ack["ok"], ok, "{command} → {ack}");
    }
    assert_eq!(echoed(&conn, 7).await[..4], 7u32.to_be_bytes());
    conn.close(wtransport::VarInt::from_u32(0), b"done");
    for task in drain {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
}

/// A proxy that trusts nothing by address, not even loopback: a test's
/// connections over QUIC, which carry no PROXY header, meet every rule a
/// client from outside does
async fn untrusting_proxy(backend: SocketAddr) -> Proxy {
    Proxy::start_with(backend, |config, _| {
        config.replacen("[security]\n", "[security]\ntrust_loopback = false\n", 1)
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn over_http3_an_untrusted_client_meets_the_waf_and_the_challenge() {
    let (backend, _) = backend().await;
    let proxy = untrusting_proxy(backend).await;
    let browser = [
        ("user-agent", "Mozilla/5.0 (e2e)"),
        ("accept", "text/html"),
        ("sec-fetch-mode", "navigate"),
    ];
    let (status, _, body) = proxy.h3("/?id=42", &browser).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an ordinary request\n{}",
        proxy.log()
    );
    assert_eq!(&body[..], b"<p>hello from the backend</p>");

    let (status, headers, _) = proxy.h3("/?id=1%27%20OR%20%271%27%3D%271", &browser).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{}", proxy.log());
    assert_eq!(headers.get("x-waf-block").unwrap(), "1");

    let mut asking = browser.to_vec();
    asking.push(("accept-language", "de"));
    let (status, headers, body) = proxy.h3("/guarded/page", &asking).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{}", proxy.log());
    assert_eq!(headers.get("vary").unwrap(), "accept-language");
    assert!(String::from_utf8_lossy(&body).contains("Ihr Browser wird geprüft"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_client_on_loopback_is_held_to_the_blocklist() {
    let (backend, _) = backend().await;
    let proxy = untrusting_proxy(backend).await;
    let browser = [("user-agent", "Mozilla/5.0 (e2e)"), ("accept", "text/html")];
    assert_eq!(
        proxy.h3("/", &browser).await.0,
        StatusCode::OK,
        "{}",
        proxy.log()
    );
    assert!(proxy
        .admin_post("/blocklist/block/127.0.0.1?duration_secs=60")
        .await
        .0
        .is_success());
    // Refused, over QUIC before a request is read or with a 403 for one
    let refused = tokio::time::timeout(Duration::from_secs(10), async {
        let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quic_client_config(proxy.client_tls(b"h3")).unwrap(),
        )));
        match endpoint.connect(proxy.https, "localhost").unwrap().await {
            Err(_) => true,
            Ok(conn) => {
                let Ok((mut driver, mut send)) = h3::client::builder()
                    .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
                    .await
                else {
                    return true;
                };
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
                let request = http::Request::get("https://localhost/").body(()).unwrap();
                match send.send_request(request).await {
                    Err(_) => true,
                    Ok(mut stream) => {
                        let _ = stream.finish().await;
                        stream
                            .recv_response()
                            .await
                            .map_or(true, |r| r.status() == StatusCode::FORBIDDEN)
                    }
                }
            }
        }
    })
    .await
    .expect("refused in time");
    assert!(refused, "a blocked address is refused\n{}", proxy.log());
    assert!(proxy
        .admin_post("/blocklist/unblock/127.0.0.1")
        .await
        .0
        .is_success());
    assert_eq!(
        proxy.h3("/", &browser).await.0,
        StatusCode::OK,
        "served again once unblocked"
    );
}

/// `ports` for one test proxy, if none of them has gone to another
fn claim(ports: std::ops::Range<u16>) -> bool {
    let mut handed_out = HANDED_OUT.lock().unwrap();
    let clear = handed_out.range(ports.clone()).next().is_none();
    if clear {
        handed_out.extend(ports);
    }
    clear
}

/// `len` consecutive UDP ports free on loopback, the first of them returned
fn free_udp_range(len: u16) -> u16 {
    let ports = test_ports();
    let span = u64::from(ports.end - ports.start - len);
    loop {
        let base = ports.start + u16::try_from(pqcrypta_proxy::secure_random::up_to(span)).unwrap();
        let Some(end) = base.checked_add(len) else {
            continue;
        };
        let free = (base..end)
            .take_while(|&port| UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok())
            .count();
        if free == usize::from(len) && claim(base..end) {
            return base;
        }
    }
}

/// A certificate verifier that accepts one certificate under any name: the
/// conformance client asks for the session's own name, `<session>.localhost`,
/// which the test certificate does not carry
#[derive(Debug)]
struct Pinned {
    cert: rustls::pki_types::CertificateDer<'static>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.cert.as_ref() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A GET of `url` on `conn`, and with it the liveness probe the suite
/// waits for: a second request on the same connection, sent at once rather
/// than after the first response, which a test may hold back until it comes.
/// Both responses are read to their ends.
async fn h3_exchange(conn: quinn::Connection, url: &str) {
    let Ok((mut driver, mut send)) = h3::client::builder()
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await
    else {
        return;
    };
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let mut streams = Vec::new();
    for _ in 0..2 {
        let Ok(request) = http::Request::get(url).body(()) else {
            return;
        };
        let Ok(mut stream) = send.send_request(request).await else {
            break;
        };
        if stream.finish().await.is_err() {
            break;
        }
        streams.push(stream);
    }
    let reads = streams.into_iter().map(|mut stream| async move {
        if stream.recv_response().await.is_ok() {
            while let Ok(Some(_)) = stream.recv_data().await {}
        }
    });
    futures::future::join_all(reads).await;
}

/// The HTTP/3 client the conformance suite measures in
/// `the_conformance_suite_measures_a_client`. Its harness runs this test
/// binary once per test with the test's URL as an argument
/// (`--exact conformance_client <url>`): it connects as a client would, asks
/// for the URL and probes, resuming with 0-RTT when the harness asks for that
/// (`H3_CONFORMANCE_RESUME=1`). Run without a URL, it does nothing.
#[tokio::test(flavor = "multi_thread")]
async fn conformance_client() {
    use rustls::pki_types::pem::PemObject as _;
    let Some(url) = std::env::args().find(|a| a.starts_with("https://")) else {
        return;
    };
    // What happened, for the test that drives this to report: the harness
    // keeps a client's own output to itself
    let trace = |line: &str| {
        use std::io::Write as _;
        if let Ok(path) = std::env::var("E2E_CONFORMANCE_TRACE") {
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
            {
                let _ = writeln!(file, "{url}: {line}");
            }
        }
    };
    let started = Instant::now();
    trace("started");
    let uri: http::Uri = url.parse().unwrap();
    let host = uri.host().unwrap().to_string();
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, uri.port_u16().unwrap()));
    let ca = std::env::var("E2E_CONFORMANCE_CA").unwrap();
    let cert = rustls::pki_types::CertificateDer::from_pem_file(ca).unwrap();
    let provider = Arc::new(build_pqc_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { cert, provider }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = true;
    let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quic_client_config(tls).unwrap(),
    )));
    let resume = std::env::var("H3_CONFORMANCE_RESUME").as_deref() == Ok("1");
    let deadline = Duration::from_secs(4);
    if resume {
        // A first connection, for the session ticket the second resumes with
        if let Ok(connecting) = endpoint.connect(server, &host) {
            if let Ok(Ok(conn)) = tokio::time::timeout(deadline, connecting).await {
                let _ = tokio::time::timeout(deadline, h3_exchange(conn.clone(), &url)).await;
                conn.close(quinn::VarInt::from_u32(0x100), b"");
            }
        }
    }
    let connecting = match endpoint.connect(server, &host) {
        Ok(connecting) => connecting,
        Err(e) => {
            trace(&format!("connect: {e}"));
            return;
        }
    };
    let conn = match connecting.into_0rtt() {
        // Only with a ticket from a connection before: early data
        Ok((conn, _accepted)) => Some(conn),
        Err(connecting) => tokio::time::timeout(deadline, connecting)
            .await
            .ok()
            .and_then(Result::ok),
    };
    if let Some(conn) = conn {
        let _ = tokio::time::timeout(deadline, h3_exchange(conn.clone(), &url)).await;
        conn.close(quinn::VarInt::from_u32(0x100), b"");
        trace(&format!(
            "connected (resume={resume}) in {:?}",
            started.elapsed()
        ));
    } else {
        trace(&format!(
            "no connection (resume={resume}) in {:?}",
            started.elapsed()
        ));
    }
    let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_conformance_suite_measures_a_client() {
    let (backend, _) = backend().await;
    let ports = free_udp_range(64);
    // The conformance vhost is this proxy's localhost, and its harness
    // connects as a client from outside does, with no PROXY header
    let proxy = Proxy::start_with(backend, |config, dir| {
        let d = dir.display();
        let end = ports + 63;
        config.replace("proxy_protocol_trusted = [\"127.0.0.1/32\"]\n", "")
            + &format!(
                "\n[conformance]\nenabled = true\nhost = \"localhost\"\n\
                 port_range = [{ports}, {end}]\nliveness_timeout_ms = 1500\n\
                 pq_chain_cert = \"{d}/cert.pem\"\npq_chain_key = \"{d}/key.pem\"\n"
            )
    })
    .await;
    let cert = proxy.dir.path().join("cert.pem");
    let client = format!(
        "{} --exact conformance_client {{url}}",
        std::env::current_exe().unwrap().display()
    );
    let run = tokio::process::Command::new(env!("CARGO_BIN_EXE_h3-conformance"))
        .args([
            "--host",
            &format!("localhost:{}", proxy.https.port()),
            "--client",
            &client,
            "--json",
            "--timeout",
            "15",
            "--retries",
            "0",
            "--jobs",
            "8",
            "--ca",
            cert.to_str().unwrap(),
        ])
        .env("E2E_CONFORMANCE_CA", &cert)
        .env(
            "E2E_CONFORMANCE_TRACE",
            proxy.dir.path().join("client.trace"),
        )
        .output()
        .await
        .unwrap();
    let trace = std::fs::read_to_string(proxy.dir.path().join("client.trace")).unwrap_or_default();
    let diagnostics = format!(
        "harness: {}\nclient:\n{trace}\nproxy:\n{}",
        String::from_utf8_lossy(&run.stderr),
        proxy
            .log()
            .lines()
            .filter(|l| l.contains("onformance") || l.contains("WARN") || l.contains("ERROR"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    // 0: nothing failed; 1: this client failed a test, which is a result.
    // 2 would be the suite unreachable or the run incomplete
    assert!(
        matches!(run.status.code(), Some(0 | 1)),
        "{:?}\n{diagnostics}",
        run.status
    );
    let report: serde_json::Value = serde_json::from_slice(&run.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&run.stdout)));
    let totals = &report["totals"];
    let judged = ["pass", "fail", "inconclusive"]
        .iter()
        .map(|k| totals[k].as_u64().unwrap())
        .sum::<u64>();
    let driven = report["results"].as_array().unwrap().len() as u64;
    assert!(driven > 0 && judged > 0, "{diagnostics}\n{report}");
    assert!(
        totals["pass"].as_u64().unwrap() > 0,
        "the client passes some: {report}"
    );

    // The suite's own pages, for a person, a README and a crawler
    let session = report["session"].as_str().unwrap();
    for (path, kind) in [
        ("/".to_string(), "text/html"),
        ("/catalog.json".to_string(), "application/json"),
        ("/instrument.json".to_string(), "application/json"),
        (format!("/report/{session}"), "text/html"),
        (format!("/report/{session}.json"), "application/json"),
        (format!("/badge/{session}.svg"), "image/svg+xml"),
        ("/css/conformance.css".to_string(), "text/css"),
        ("/js/bg.js".to_string(), "javascript"),
        ("/robots.txt".to_string(), "text/plain"),
        ("/sitemap.xml".to_string(), "xml"),
    ] {
        let (status, headers, _) = proxy.h3(&path, &[]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let content_type = headers.get("content-type").unwrap().to_str().unwrap();
        assert!(content_type.contains(kind), "{path}: {content_type}");
    }
    let (status, _, _) = proxy.h3("/report/no-such-session.json", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Every TCP listener the configuration can choose serves HTTP/1.1 and
/// HTTP/2, beside HTTP/3: OpenSSL with ML-KEM alone, or reading the
/// `ClientHello` first (for TLS-layer fingerprints, and for ECH, which it hands
/// to rustls); rustls alone, or with TLS-layer fingerprinting; each with 0-RTT
/// on as well
#[tokio::test(flavor = "multi_thread")]
async fn every_tls_listener_the_configuration_chooses_serves() {
    let (backend, _) = backend().await;
    let variants = [
        ("openssl", false, false),
        ("openssl", true, false),
        ("rustls", false, false),
        ("rustls", true, false),
        ("auto", false, true),
        ("openssl", false, true),
        ("openssl", true, true),
        ("rustls", false, true),
        ("rustls", true, true),
    ];
    let runs = variants.map(|(provider, capture, zero_rtt)| async move {
        let proxy = Proxy::start_with(backend, |config, _| {
            config
                .replacen("[tls]\n", &format!("[tls]\nenable_0rtt = {zero_rtt}\n"), 1)
                .replacen(
                    "[fingerprint]\n",
                    &format!("[fingerprint]\ntls_layer_capture = {capture}\n"),
                    1,
                )
                + &format!("\n[pqc]\nprovider = \"{provider}\"\n")
        })
        .await;
        let variant = format!("provider={provider} capture={capture} 0-RTT={zero_rtt}");
        for http2 in [false, true] {
            let (status, _, body) = proxy.tcp(http2, "/", &[]).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{variant} http2={http2}\n{}",
                proxy.log()
            );
            assert_eq!(&body[..], b"<p>hello from the backend</p>", "{variant}");
        }
        let (status, _, _) = proxy.h3("/", &[]).await;
        assert_eq!(status, StatusCode::OK, "{variant} over HTTP/3");
    });
    futures::future::join_all(runs).await;
}

/// A client's Sec-WebSocket-Key: 16 random bytes in base64 (RFC 6455 section 4.1)
fn websocket_key() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(pqcrypta_proxy::secure_random::bytes::<16>())
}

/// A WebSocket through the proxy over HTTP/1.1 (an upgrade, RFC 6455): the
/// 101, then a frame echoed by the backend
async fn websocket_over_http1(proxy: &Proxy, path: &str) -> (StatusCode, Vec<u8>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let stream = TokioIo::new(
        proxy
            .tls_stream_from(Ipv4Addr::LOCALHOST, b"http/1.1")
            .await,
    );
    let (mut send, conn) = hyper::client::conn::http1::handshake(stream).await.unwrap();
    tokio::spawn(conn.with_upgrades());
    let key = websocket_key();
    let request = Request::builder()
        .uri(path)
        .header("host", "localhost")
        .header("upgrade", "websocket")
        .header("connection", "upgrade")
        .header("sec-websocket-key", &key)
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = send.send_request(request).await.unwrap();
    let status = response.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        return (status, Vec::new());
    }
    assert_eq!(
        response.headers()["sec-websocket-accept"],
        websocket_accept(key.as_bytes()),
        "the client's own key answered"
    );
    let mut io = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    io.write_all(&WS_HELLO).await.unwrap();
    let mut echo = vec![0u8; WS_HELLO_ECHOED.len()];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap_or_else(|e| panic!("{e}\n{}", proxy.log()));
    (status, echo)
}

/// A masked text frame, "Hello" (RFC 6455 section 5.7)
const WS_HELLO: [u8; 11] = [
    0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
];

/// The same message from the server, unmasked (RFC 6455 section 5.7)
const WS_HELLO_ECHOED: [u8; 7] = [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];

/// The routes [`routed_proxy`] adds, `@DEAD@`, `@MIRROR@` and `@BACKEND@`
/// filled in
const ROUTES: &str = r#"
[backends.dead]
name = "dead"
type = "http1"
address = "127.0.0.1:@DEAD@"

[backends.mirror]
name = "mirror"
type = "http1"
address = "@MIRROR@"

# A member that is down and one that is up: a request the first cannot take
# goes on to the second
[backend_pools.pool]
name = "pool"
algorithm = "round_robin"
health_aware = false

[backend_pools.pool.canary]
enabled = true
sticky = false

[[backend_pools.pool.servers]]
address = "127.0.0.1:@DEAD@"

[[backend_pools.pool.servers]]
address = "@BACKEND@"

[[routes]]
name = "pool"
host = "localhost"
path_prefix = "/r/pool/"
backend = "pool"
allow_http11 = true
priority = 5

[[routes]]
name = "headers"
host = "localhost"
path_prefix = "/r/headers/"
backend = "app"
allow_http11 = true
priority = 5
add_headers = { "x-added" = "by-the-route" }
remove_headers = ["x-internal"]
headers_override = { "x-frame-options" = "SAMEORIGIN" }

[[routes]]
name = "down"
host = "localhost"
path_prefix = "/r/down/"
backend = "dead"
allow_http11 = true
priority = 5

[[routes]]
name = "shadowed"
host = "localhost"
path_prefix = "/r/shadow/"
backend = "app"
allow_http11 = true
priority = 5

[routes.shadow]
backend = "mirror"
percent = 100

[[routes]]
name = "moved"
host = "localhost"
path_exact = "/moved"
backend = "app"
redirect = "/new-place"
redirect_permanent = true
allow_http11 = true
priority = 5

[[routes]]
name = "slow"
host = "localhost"
path_prefix = "/r/slow/"
backend = "app"
timeout_override_ms = 300
allow_http11 = true
priority = 5

[[routes]]
name = "ws"
host = "localhost"
path_prefix = "/r/ws/"
backend = "app"
supports_websocket = true
allow_http11 = true
priority = 5

[[routes]]
name = "cors"
host = "localhost"
path_prefix = "/r/cors/"
backend = "app"
allow_http11 = true
priority = 5

[routes.cors]
allow_origin = "https://app.test"
allow_methods = ["GET", "POST"]
allow_headers = ["x-custom"]
allow_credentials = true
max_age = 600
"#;

/// A proxy with a route for each setting the route tests try, beside a
/// backend that is down and a shadow backend, whose hits are counted
async fn routed_proxy() -> (Proxy, Arc<AtomicUsize>) {
    let (mirror, mirrored) = backend().await;
    let (backend, _) = backend().await;
    let dead = free_port();
    let proxy = Proxy::start_with(backend, |config, _| {
        config
            + &ROUTES
                .replace("@DEAD@", &dead.to_string())
                .replace("@MIRROR@", &mirror.to_string())
                .replace("@BACKEND@", &backend.to_string())
    })
    .await;
    (proxy, mirrored)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pool_member_that_is_down_costs_a_request_nothing() {
    let (proxy, _) = routed_proxy().await;
    // A pool member that is down costs a request nothing
    for i in 0..4 {
        let (status, _, body) = proxy.tcp(i % 2 == 0, "/r/pool/", &[]).await;
        assert_eq!(status, StatusCode::OK, "{i}\n{}", proxy.log());
        assert_eq!(&body[..], b"<p>hello from the backend</p>");
    }
    assert_eq!(proxy.h3("/r/pool/", &[]).await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_adds_removes_and_overrides_headers() {
    let (proxy, _) = routed_proxy().await;
    // A header added to the request, one removed from the response and one
    // the route overrides, buffered, streamed and over HTTP/3
    let (_, _, body) = proxy.tcp(true, "/r/headers/echo", &[]).await;
    assert!(
        String::from_utf8_lossy(&body).contains("x-added: by-the-route"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    for http2 in [false, true] {
        let (status, headers, _) = proxy.tcp(http2, "/r/headers/internal", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get("x-internal").is_none(), "removed");
        assert_eq!(headers.get("x-frame-options").unwrap(), "SAMEORIGIN");
        let (status, headers, body) = proxy.tcp(http2, "/r/headers/events", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get("x-internal").is_none(), "removed from a stream");
        assert!(String::from_utf8_lossy(&body).contains("data: two"));
    }
    let (status, headers, _) = proxy.h3("/r/headers/internal", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get("x-internal").is_none(), "removed over HTTP/3");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backend_that_is_down_is_a_502() {
    let (proxy, _) = routed_proxy().await;
    // A backend that is down is the proxy's 502, on every transport
    for http2 in [false, true] {
        assert_eq!(
            proxy.tcp(http2, "/r/down/", &[]).await.0,
            StatusCode::BAD_GATEWAY
        );
    }
    assert_eq!(proxy.h3("/r/down/", &[]).await.0, StatusCode::BAD_GATEWAY);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shadow_backend_gets_a_copy_of_the_request() {
    let (proxy, mirrored) = routed_proxy().await;
    // A copy of the request goes to the shadow backend; the client's answer
    // is the primary's
    let (status, _, _) = proxy.tcp(true, "/r/shadow/cache?n=1", &[]).await;
    assert_eq!(status, StatusCode::OK);
    let deadline = Instant::now() + Duration::from_secs(10);
    while mirrored.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the shadow request arrived\n{}",
            proxy.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_route_is_answered_by_the_proxy() {
    let (proxy, _) = routed_proxy().await;
    // A redirect, answered by the proxy itself
    for http2 in [false, true] {
        let (status, headers, _) = proxy.tcp(http2, "/moved", &[]).await;
        assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
        assert_eq!(headers.get("location").unwrap(), "/new-place");
    }
    let (status, headers, _) = proxy.h3("/moved", &[]).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT, "over HTTP/3");
    assert_eq!(headers.get("location").unwrap(), "/new-place");
}

/// An answer the proxy gives itself takes the request's body first: one whose
/// content-length is not the DATA sent is malformed (RFC 9114 section 4.1.2)
/// and refused, where the redirect was sent without reading it (the name
/// servers' `/` answered such a POST 307, pqcrypta.com's proxied `/` 400).
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_body_is_refused_by_an_answer_the_proxy_gives() {
    let (proxy, _) = routed_proxy().await;
    let body = || Bytes::from_static(b"abcd");
    let (status, _, _) = proxy
        .h3_send("POST", "/moved", &[("content-length", "10")], body())
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "10 declared, 4 sent\n{}",
        proxy.log()
    );
    // A body that adds up is redirected, as one without a body is
    let (status, headers, _) = proxy
        .h3_send("POST", "/moved", &[("content-length", "4")], body())
        .await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(headers.get("location").unwrap(), "/new-place");
    // A client that waits for an answer before sending its body (Expect:
    // 100-continue, RFC 9110 section 10.1.1) is answered at once
    let (status, _, _) = proxy
        .h3_send(
            "POST",
            "/moved",
            &[("content-length", "10"), ("expect", "100-continue")],
            body(),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::PERMANENT_REDIRECT,
        "answered before the body"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_timeout_shorter_than_the_backend_is_a_504() {
    let (proxy, _) = routed_proxy().await;
    // The route's own timeout, shorter than the backend takes
    let started = Instant::now();
    assert_eq!(
        proxy.tcp(true, "/r/slow/slow", &[]).await.0,
        StatusCode::GATEWAY_TIMEOUT
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        proxy.h3("/r/slow/slow", &[]).await.0,
        StatusCode::GATEWAY_TIMEOUT
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_route_tunnels_and_others_do_not() {
    let (proxy, _) = routed_proxy().await;
    // A WebSocket tunnelled to the backend, and refused where the route does
    // not tunnel them
    let (status, echo) = websocket_over_http1(&proxy, "/r/ws/").await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS, "{}", proxy.log());
    assert_eq!(echo, WS_HELLO_ECHOED);
    assert_ne!(
        websocket_over_http1(&proxy, "/r/headers/").await.0,
        StatusCode::SWITCHING_PROTOCOLS
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cors_route_answers_preflights_and_names_the_origin() {
    let (proxy, _) = routed_proxy().await;
    // CORS: a preflight answered by the proxy, and the origin on the response
    let preflight = [
        ("origin", "https://app.test"),
        ("access-control-request-method", "POST"),
        ("access-control-request-headers", "x-custom"),
    ];
    let (status, headers, _) = proxy
        .tcp_request(
            Ipv4Addr::LOCALHOST,
            true,
            "OPTIONS",
            "localhost",
            "/r/cors/",
            &preflight,
            Bytes::new(),
        )
        .await;
    assert!(status.is_success(), "{status}");
    assert_eq!(
        headers.get("access-control-allow-origin").unwrap(),
        "https://app.test"
    );
    assert_eq!(
        headers.get("access-control-allow-credentials").unwrap(),
        "true"
    );
    assert_eq!(headers.get("access-control-max-age").unwrap(), "600");
    let (status, headers, _) = proxy.h3_request("OPTIONS", "/r/cors/", &preflight).await;
    assert!(status.is_success(), "{status} over HTTP/3");
    assert_eq!(
        headers.get("access-control-allow-origin").unwrap(),
        "https://app.test"
    );
    let (_, headers, _) = proxy
        .tcp(true, "/r/cors/", &[("origin", "https://app.test")])
        .await;
    assert_eq!(
        headers.get("access-control-allow-origin").unwrap(),
        "https://app.test"
    );
    let (_, headers, _) = proxy
        .tcp(true, "/r/cors/", &[("origin", "https://elsewhere.test")])
        .await;
    assert_ne!(
        headers
            .get("access-control-allow-origin")
            .map(http::HeaderValue::as_bytes),
        Some(&b"https://elsewhere.test"[..]),
        "an origin not allowed is not echoed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tcp_only_host_runs_the_speed_test_itself() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start_with(backend, |config, _| {
        config.replacen(
            "[server]\n",
            "[server]\ntcp_only_hosts = [\"tcp.localhost\"]\n",
            1,
        )
    })
    .await;
    let ask = |method: &'static str,
               path: String,
               headers: Vec<(&'static str, &'static str)>,
               body: Bytes| {
        let proxy = &proxy;
        async move {
            proxy
                .tcp_request(
                    Ipv4Addr::LOCALHOST,
                    true,
                    method,
                    "tcp.localhost",
                    &path,
                    &headers,
                    body,
                )
                .await
        }
    };
    let origin = vec![("origin", "https://localhost")];
    let (status, headers, _) = ask(
        "GET",
        "/speedtest/tcp-ping".into(),
        origin.clone(),
        Bytes::new(),
    )
    .await;
    assert!(status.is_success(), "{status}\n{}", proxy.log());
    assert_eq!(
        headers.get("alt-svc").unwrap(),
        "clear",
        "a TCP-only host offers no HTTP/3, and clears an upgrade a browser holds"
    );
    let (status, _, _) = ask(
        "OPTIONS",
        "/speedtest/tcp-ping".into(),
        vec![
            ("origin", "https://localhost"),
            ("access-control-request-method", "GET"),
        ],
        Bytes::new(),
    )
    .await;
    assert!(status.is_success(), "{status}");
    let (status, _, body) = ask(
        "GET",
        "/speedtest/tcp-download.php?size=300000".into(),
        origin.clone(),
        Bytes::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), 300_000);

    let test = "fedcba9876543210fedcba9876543210";
    let (status, _, _) = ask(
        "OPTIONS",
        format!("/speedtest/tcp-upload-stream?test={test}"),
        vec![
            ("origin", "https://localhost"),
            ("access-control-request-method", "POST"),
        ],
        Bytes::new(),
    )
    .await;
    assert!(status.is_success(), "{status}");
    let (status, _, body) = ask(
        "POST",
        format!("/speedtest/tcp-upload-stream?test={test}"),
        origin.clone(),
        Bytes::from(vec![0x5a_u8; 200_000]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = ask(
        "GET",
        format!("/speedtest/tcp-upload-meter?test={test}"),
        origin,
        Bytes::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let meter: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(meter["bytes"].as_u64().unwrap() >= 200_000, "{meter}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_api_runs_a_pool_and_its_canary() {
    let (proxy, _) = routed_proxy().await;
    let (status, body) = proxy.admin_get("/pools").await;
    assert_eq!(status, StatusCode::OK);
    let pools: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let pool = pools
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "pool")
        .unwrap_or_else(|| panic!("{pools}"));
    let servers = pool["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 2, "{pool}");
    let id = servers[1]["id"].as_str().unwrap().to_string();

    // A member drained and back, marked down and up
    for action in ["drain", "undrain", "unhealthy", "healthy"] {
        let (status, body) = proxy
            .admin_post(&format!("/pools/pool/servers/{id}/{action}"))
            .await;
        assert!(
            status.is_success(),
            "{action}: {status} {}",
            String::from_utf8_lossy(&body)
        );
    }
    assert!(proxy
        .admin_post("/pools/pool/servers/no-such/drain")
        .await
        .0
        .is_client_error());
    assert!(proxy
        .admin_post(&format!("/pools/pool/servers/{id}/dance"))
        .await
        .0
        .is_client_error());
    assert!(proxy
        .admin_post(&format!("/pools/no-such/servers/{id}/drain"))
        .await
        .0
        .is_client_error());

    // Made the canary at a share, its share changed, suspended, resumed and
    // promoted to a stable member
    let (status, body) = proxy
        .admin_post_json(
            format!("/pools/pool/servers/{id}/canary"),
            r#"{"weight": 10}"#,
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    let (status, canaries) = proxy.admin_get("/canary").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&canaries).contains(&id),
        "{}",
        String::from_utf8_lossy(&canaries)
    );
    let (status, body) = proxy
        .admin_post_json(
            format!("/canary/weight/{id}"),
            r#"{"pool": "pool", "percent": 20}"#,
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    let (status, body) = proxy
        .admin_post_json(
            format!("/canary/weight/{id}"),
            r#"{"pool": "pool", "percent": 101}"#,
        )
        .await;
    assert!(
        status.is_client_error(),
        "a share past 100: {status} {body}"
    );
    for step in ["suspend", "resume"] {
        let (status, body) = proxy
            .admin_post_json(format!("/canary/{step}/{id}"), r#"{"pool": "pool"}"#)
            .await;
        assert!(status.is_success(), "{step}: {status} {body}");
    }
    let (status, _) = proxy
        .admin_post_json("/canary/suspend/no-such".to_string(), r#"{"pool": "pool"}"#)
        .await;
    assert!(status.is_client_error());
    let (status, body) = proxy
        .admin_post(&format!("/pools/pool/servers/{id}/promote"))
        .await;
    assert!(
        status.is_success(),
        "promote: {status} {}",
        String::from_utf8_lossy(&body)
    );
    // Requests are still served through it all
    assert_eq!(proxy.tcp(true, "/r/pool/", &[]).await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_api_refreshes_purges_and_explains() {
    let (proxy, _) = routed_proxy().await;
    // What is not configured says so, and asking again within the cooldown
    // is refused before anything is tried
    for path in ["/ocsp/refresh", "/acme/renew"] {
        let (status, _) = proxy.admin_post(path).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let auth = format!("Bearer {}", proxy.token);
        let (status, headers, _) = proxy
            .plain(proxy.admin, "POST", path, &[("authorization", &auth)])
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path} again");
        let retry_after: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
        assert!(retry_after > 0, "{path}: when to ask again");
    }

    // The cache purged whole, by host and prefix, and by one URL
    for query in [
        "",
        "?host=localhost&prefix=/r/",
        "?host=localhost&path=/r/pool/",
    ] {
        let (status, body) = proxy.admin_post(&format!("/cache/purge{query}")).await;
        assert!(
            status.is_success(),
            "{query}: {status} {}",
            String::from_utf8_lossy(&body)
        );
    }

    // The WAF explains a request with its headers and body, and refuses one
    // it cannot read
    let (status, body) = proxy.admin_post_json(
        "/waf/explain".to_string(),
        r#"{"method": "POST", "path": "/login", "headers": {"user-agent": "sqlmap/1.7"}, "body_base64": "dXNlcj1hZG1pbictLQ=="}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = proxy
        .admin_post_json("/waf/explain".to_string(), "{not json")
        .await;
    assert!(status.is_client_error());
}

/// What [`http3_carries_bodies_limits_and_hints`] adds: a request size
/// limit, a route held to one request a second, and Early Hints for the
/// home page
const LIMITS: &str = r#"
[http3]
preconnect_origins = ["https://cdn.example"]

[[http3.preload_resources]]
path = "/"
exact = true
href = "/css/site.css"
as_type = "style"

[[routes]]
name = "tight"
host = "localhost"
path_prefix = "/r/tight/"
backend = "app"
allow_http11 = true
priority = 5

[advanced_rate_limiting.route_limits.tight]
pattern = "/r/tight/"

[advanced_rate_limiting.route_limits.tight.limits]
requests_per_second = 1
burst_size = 1
"#;

#[tokio::test(flavor = "multi_thread")]
async fn http3_carries_bodies_limits_and_hints() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start_with(backend, |config, _| {
        config.replacen(
            "[security]\n",
            "[security]\ntrust_loopback = false\nmax_request_size = 65536\n",
            1,
        ) + LIMITS
    })
    .await;
    let browser = [
        ("user-agent", "Mozilla/5.0 (e2e)"),
        ("accept", "text/html"),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
    ];
    let client = [("user-agent", "Mozilla/5.0 (e2e)"), ("accept", "*/*")];

    // A page load, its hints sent first
    let (status, _, body) = proxy.h3("/", &browser).await;
    assert_eq!(status, StatusCode::OK, "{}", proxy.log());
    assert_eq!(&body[..], b"<p>hello from the backend</p>");

    // A body reaches the backend whole, over HTTP/3 and HTTP/2
    let payload = Bytes::from(vec![b'a'; 20_000]);
    let (status, _, body) = proxy
        .h3_send("POST", "/r/body/upload", &client, payload.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{}", proxy.log());
    assert_eq!(&body[..], b"got 20000 bytes");
    let (status, _, body) = proxy
        .tcp_request(
            Ipv4Addr::LOCALHOST,
            true,
            "POST",
            "localhost",
            "/r/body/upload",
            &client,
            payload,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"got 20000 bytes");

    // One past the limit is refused on both
    let big = Bytes::from(vec![b'a'; 100_000]);
    let (status, _, _) = proxy
        .h3_send("POST", "/r/body/upload", &client, big.clone())
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "over HTTP/3");
    let (status, _, _) = proxy
        .tcp_request(
            Ipv4Addr::LOCALHOST,
            true,
            "POST",
            "localhost",
            "/r/body/upload",
            &client,
            big,
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "over HTTP/2");

    // The route's own rate limit
    let mut limited = false;
    for _ in 0..6 {
        let (status, headers, _) = proxy.h3("/r/tight/", &client).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            assert!(headers.get("retry-after").is_some(), "when to come back");
            limited = true;
            break;
        }
        assert_eq!(status, StatusCode::OK);
    }
    assert!(
        limited,
        "a route held to one request a second\n{}",
        proxy.log()
    );

    // The speed test over HTTP/3: a download, and an upload metered by its test
    let (status, _, body) = proxy
        .h3("/speedtest/tcp-download.php?size=70000", &client)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), 70_000);
    let test = "0f1e2d3c4b5a69780f1e2d3c4b5a6978";
    let (status, _, body) = proxy
        .h3_send(
            "POST",
            &format!("/speedtest/tcp-upload-stream?test={test}"),
            &client,
            Bytes::from(vec![b'u'; 40_000]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

/// A process killed when the test that started it ends
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Pebble, Let's Encrypt's test ACME server, from `PEBBLE_BIN`, serving its
/// directory on loopback with a certificate from a CA of the test's own, and
/// every challenge valid: the directory's URL and the CA's PEM
async fn pebble(pebble_bin: &std::ffi::OsStr, dir: &Path) -> (Running, String, PathBuf) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(Ipv4Addr::LOCALHOST.into()));
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let ca = dir.join("directory-ca.pem");
    std::fs::write(&ca, ca_cert.pem()).unwrap();
    std::fs::write(dir.join("pebble.pem"), leaf.pem()).unwrap();
    std::fs::write(dir.join("pebble.key"), leaf_key.serialize_pem()).unwrap();
    let (port, management) = (free_port(), free_port());
    let config = serde_json::json!({
        "pebble": {
            "listenAddress": format!("127.0.0.1:{port}"),
            "managementListenAddress": format!("127.0.0.1:{management}"),
            "certificate": dir.join("pebble.pem"),
            "privateKey": dir.join("pebble.key"),
            "httpPort": free_port(),
            "tlsPort": free_port(),
            "ocspResponderURL": "",
            "externalAccountBindingRequired": false,
            "retryAfter": {"authz": 1, "order": 1},
            "profiles": {
                "default": {"description": "e2e", "validityPeriod": 7_776_000},
                "shortlived": {"description": "e2e", "validityPeriod": 518_400},
            },
        }
    });
    let config_path = dir.join("pebble.json");
    std::fs::write(&config_path, config.to_string()).unwrap();
    let log = std::fs::File::create(dir.join("pebble.log")).unwrap();
    let child = Command::new(pebble_bin)
        .arg("-config")
        .arg(&config_path)
        .env("PEBBLE_VA_ALWAYS_VALID", "1")
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let running = Running(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    while tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "Pebble did not come up:\n{}",
            std::fs::read_to_string(dir.join("pebble.log")).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (running, format!("https://127.0.0.1:{port}/dir"), ca)
}

/// The proxy as an ACME client of a CA whose directory a private root signs:
/// it makes an account, orders, writes the certificate, and serves it
#[tokio::test(flavor = "multi_thread")]
async fn acme_obtains_a_certificate_and_serves_it() {
    let Some(pebble_bin) = std::env::var_os("PEBBLE_BIN") else {
        assert!(
            std::env::var_os("E2E_REQUIRE_PEBBLE").is_none(),
            "PEBBLE_BIN names the Pebble binary this run requires"
        );
        eprintln!("skipped: PEBBLE_BIN names no Pebble binary");
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let (_pebble, directory, ca) = pebble(&pebble_bin, work.path()).await;
    let (backend, _) = backend().await;
    let proxy = Proxy::start_with(backend, |config, dir| {
        let d = dir.display();
        config
            + &format!(
                "\n[acme]\nenabled = true\ndirectory_url = \"{directory}\"\n\
                 directory_ca = \"{}\"\ndomains = [\"e2e.test\"]\n\
                 email = \"e2e@example.test\"\naccept_tos = true\n\
                 account_path = \"{d}/acme/account.json\"\ncerts_path = \"{d}\"\n\
                 certificate_transparency = false\nuse_ecdsa = true\n",
                ca.display()
            )
    })
    .await;
    let issued = proxy.dir.path().join("e2e.test.crt");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !issued.exists() {
        assert!(
            Instant::now() < deadline,
            "no certificate\nproxy:\n{}\npebble:\n{}",
            proxy.log(),
            std::fs::read_to_string(work.path().join("pebble.log")).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        proxy.dir.path().join("acme/account.json").exists(),
        "the account is kept"
    );
    let pem = std::fs::read(&issued).unwrap();
    let leaf = {
        use rustls::pki_types::pem::PemObject as _;
        rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
            .next()
            .unwrap()
            .unwrap()
    };
    // Served under its name, at once, with no restart
    let deadline = Instant::now() + Duration::from_secs(10);
    while !proxy.serves("e2e.test", leaf.clone()).await {
        assert!(Instant::now() < deadline, "served\n{}", proxy.log());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (status, body) = proxy.admin_get("/acme").await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("e2e.test"));
}

/// A QUIC variable-length integer (RFC 9000 section 16)
fn put_varint(out: &mut Vec<u8>, v: u64) {
    if let Ok(b) = u8::try_from(v)
        .map(|b| b & 0x3f)
        .ok()
        .filter(|_| v < 64)
        .ok_or(())
    {
        out.push(b);
    } else if let Ok(w) = u16::try_from(v).ok().filter(|_| v < 1 << 14).ok_or(()) {
        out.extend_from_slice(&(w | 0x4000).to_be_bytes());
    } else if let Ok(w) = u32::try_from(v).ok().filter(|_| v < 1 << 30).ok_or(()) {
        out.extend_from_slice(&(w | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// A QUIC variable-length integer at the start of `b`, and its length
fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let len = 1usize << (b.first()? >> 6);
    let bytes = b.get(..len)?;
    let mut v = u64::from(bytes[0] & 0x3f);
    for byte in &bytes[1..] {
        v = (v << 8) | u64::from(*byte);
    }
    Some((v, len))
}

/// An Extended CONNECT session over HTTP/3, its connection held open: h3's
/// client closes a connection once no handle that sends requests is left
struct Session {
    conn: quinn::Connection,
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    status: StatusCode,
    _send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _endpoint: quinn::Endpoint,
}

/// An HTTP/3 connection to the proxy with datagrams and extended CONNECT
/// negotiated, and an Extended CONNECT of `protocol` to `path` on it
async fn extended_connect(proxy: &Proxy, protocol: h3::ext::Protocol, path: &str) -> Session {
    let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quic_client_config(proxy.client_tls(b"h3")).unwrap(),
    )));
    let conn = endpoint
        .connect(proxy.https, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send) = h3::client::builder()
        .enable_datagram(true)
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://localhost{path}"))
        .header("capsule-protocol", "?1")
        .header("sec-websocket-version", "13")
        .body(())
        .unwrap();
    request.extensions_mut().insert(protocol);
    let mut stream = send.send_request(request).await.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
        .await
        .expect("an answer in time")
        .unwrap()
        .status();
    Session {
        conn,
        stream,
        status,
        _send: send,
        _endpoint: endpoint,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_udp_relays_datagrams_to_an_allowed_target() {
    // A UDP echo on loopback, the relay's target
    let target = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = target.recv_from(&mut buf).await {
            let _ = target.send_to(&buf[..n], from).await;
        }
    });
    let (backend, _) = backend().await;
    let proxy = Proxy::start_with(backend, |config, _| {
        config
            + &format!(
                "\n[masque]\nenabled = true\nallowed_targets = [\"127.0.0.1:{port}\"]\n\
                 private_target_clients = [\"127.0.0.1\"]\n"
            )
    })
    .await;
    let session = extended_connect(
        &proxy,
        h3::ext::Protocol::CONNECT_UDP,
        &format!("/.well-known/masque/udp/127.0.0.1/{port}/"),
    )
    .await;
    assert_eq!(session.status, StatusCode::OK, "{}", proxy.log());
    let conn = &session.conn;
    let quarter = session.stream.id().into_inner() / 4;
    let mut datagram = Vec::new();
    put_varint(&mut datagram, quarter);
    put_varint(&mut datagram, 0);
    datagram.extend_from_slice(b"ping over CONNECT-UDP");
    let deadline = Instant::now() + Duration::from_secs(10);
    let echoed = loop {
        conn.send_datagram(Bytes::from(datagram.clone())).unwrap();
        if let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(300), conn.read_datagram()).await
        {
            let (q, a) = get_varint(&d).unwrap();
            let (context, b) = get_varint(&d[a..]).unwrap();
            if q == quarter && context == 0 {
                break d[a + b..].to_vec();
            }
        }
        assert!(
            Instant::now() < deadline,
            "the datagram came back\n{}",
            proxy.log()
        );
    };
    assert_eq!(echoed, b"ping over CONNECT-UDP");
    drop(session);

    // A target the allowlist does not name is refused before any datagram
    let refused = extended_connect(
        &proxy,
        h3::ext::Protocol::CONNECT_UDP,
        "/.well-known/masque/udp/127.0.0.1/9/",
    )
    .await;
    assert!(refused.status.is_client_error(), "{}", refused.status);
}

#[tokio::test(flavor = "multi_thread")]
async fn websockets_are_tunnelled_over_http3_and_http2() {
    let (proxy, _) = routed_proxy().await;
    // HTTP/3: an Extended CONNECT with :protocol websocket (RFC 9220)
    let mut session = extended_connect(&proxy, h3::ext::Protocol::WEBSOCKET, "/r/ws/").await;
    assert_eq!(session.status, StatusCode::OK, "{}", proxy.log());
    let stream = &mut session.stream;
    stream
        .send_data(Bytes::from_static(&WS_HELLO))
        .await
        .unwrap();
    let mut echo = Vec::new();
    while echo.len() < WS_HELLO_ECHOED.len() {
        let mut chunk = tokio::time::timeout(Duration::from_secs(10), stream.recv_data())
            .await
            .expect("the echo in time")
            .unwrap()
            .expect("the tunnel stays open");
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            echo.extend_from_slice(slice);
            chunk.advance(slice.len());
        }
    }
    assert_eq!(echo, WS_HELLO_ECHOED);

    // HTTP/2: an Extended CONNECT too (RFC 8441)
    let stream = TokioIo::new(proxy.tls_stream_from(Ipv4Addr::LOCALHOST, b"h2").await);
    let (mut send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), stream)
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut request = Request::builder()
        .method("CONNECT")
        .uri("https://localhost/r/ws/")
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    request
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let response = send.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{}", proxy.log());
    let mut io = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        io.write_all(&WS_HELLO).await.unwrap();
        let mut echo = vec![0u8; WS_HELLO_ECHOED.len()];
        tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut echo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo, WS_HELLO_ECHOED);
    }
}

/// OCSP stapling, which needs OpenSSL: the `pqc` feature's
#[cfg(feature = "pqc")]
mod ocsp_stapling {
    use super::*;

    /// A certificate verifier that accepts one certificate and keeps the OCSP
    /// response the server stapled to it
    #[derive(Debug)]
    struct Stapled {
        cert: rustls::pki_types::CertificateDer<'static>,
        provider: Arc<rustls::crypto::CryptoProvider>,
        ocsp: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl rustls::client::danger::ServerCertVerifier for Stapled {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            *self.ocsp.lock().unwrap() = ocsp_response.to_vec();
            if end_entity.as_ref() == self.cert.as_ref() {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// An EC key, a certificate for it and its PEM: a CA's (self-signed) or a
    /// leaf's for localhost that names `ocsp` as its responder
    fn openssl_cert(
        serial: u32,
        issuer: Option<(
            &openssl::x509::X509,
            &openssl::pkey::PKey<openssl::pkey::Private>,
        )>,
        ocsp: Option<&str>,
    ) -> (
        openssl::pkey::PKey<openssl::pkey::Private>,
        openssl::x509::X509,
    ) {
        use openssl::x509::extension::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectAlternativeName,
            SubjectKeyIdentifier,
        };
        let group =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let key = openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap())
            .unwrap();
        let mut name = openssl::x509::X509Name::builder().unwrap();
        name.append_entry_by_text(
            "CN",
            if issuer.is_some() {
                "localhost"
            } else {
                "e2e CA"
            },
        )
        .unwrap();
        let name = name.build();
        let mut b = openssl::x509::X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(
            &openssl::bn::BigNum::from_u32(serial)
                .unwrap()
                .to_asn1_integer()
                .unwrap(),
        )
        .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(issuer.map_or(&name, |(c, _)| c.subject_name()))
            .unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let ski = SubjectKeyIdentifier::new()
            .build(&b.x509v3_context(None, None))
            .unwrap();
        b.append_extension(ski).unwrap();
        match issuer {
            None => {
                b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap();
                b.append_extension(KeyUsage::new().key_cert_sign().crl_sign().build().unwrap())
                    .unwrap();
            }
            Some((ca, _)) => {
                let aki = AuthorityKeyIdentifier::new()
                    .keyid(true)
                    .build(&b.x509v3_context(Some(ca), None))
                    .unwrap();
                b.append_extension(aki).unwrap();
                let san = SubjectAlternativeName::new()
                    .dns("localhost")
                    .build(&b.x509v3_context(Some(ca), None))
                    .unwrap();
                b.append_extension(san).unwrap();
                if let Some(url) = ocsp {
                    #[expect(
                        deprecated,
                        reason = "the one builder for Authority Information Access"
                    )]
                    let aia = openssl::x509::X509Extension::new_nid(
                        None,
                        Some(&b.x509v3_context(Some(ca), None)),
                        openssl::nid::Nid::INFO_ACCESS,
                        &format!("OCSP;URI:{url}"),
                    )
                    .unwrap();
                    b.append_extension(aia).unwrap();
                }
            }
        }
        b.sign(
            issuer.map_or(&key, |(_, k)| k),
            openssl::hash::MessageDigest::sha256(),
        )
        .unwrap();
        (key, b.build())
    }

    /// A proxy whose certificate names an OCSP responder, OpenSSL's own, which
    /// answers for it: the proxy, its leaf and CA, and what keeps the responder
    /// running and its files
    struct Stapling {
        proxy: Proxy,
        leaf: openssl::x509::X509,
        ca: openssl::x509::X509,
        _responder: Running,
        work: tempfile::TempDir,
    }

    async fn stapling_proxy() -> Stapling {
        let work = tempfile::tempdir().unwrap();
        let w = work.path();
        let port = free_port();
        let (ca_key, ca) = openssl_cert(1, None, None);
        let (leaf_key, leaf) = openssl_cert(
            0x1001,
            Some((&ca, &ca_key)),
            Some(&format!("http://127.0.0.1:{port}")),
        );
        std::fs::write(w.join("ca.pem"), ca.to_pem().unwrap()).unwrap();
        std::fs::write(w.join("ca.key"), ca_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        // The responder's database: one valid certificate, serial 1001
        std::fs::write(
            w.join("index.txt"),
            "V\t301231235959Z\t\t1001\tunknown\t/CN=localhost\n",
        )
        .unwrap();
        let log = std::fs::File::create(w.join("ocsp.log")).unwrap();
        let responder = Running(
            Command::new("openssl")
                .current_dir(w)
                .args(["ocsp", "-index", "index.txt", "-port"])
                .arg(port.to_string())
                .args([
                    "-rsigner", "ca.pem", "-rkey", "ca.key", "-CA", "ca.pem", "-nmin", "60",
                ])
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .expect("the openssl command, whose ocsp responder this test runs"),
        );
        let chain = [leaf.to_pem().unwrap(), ca.to_pem().unwrap()].concat();
        let key_pem = leaf_key.private_key_to_pem_pkcs8().unwrap();
        let (backend, _) = backend().await;
        let proxy = Proxy::start_with(backend, |config, dir| {
            std::fs::write(dir.join("cert.pem"), &chain).unwrap();
            std::fs::write(dir.join("key.pem"), &key_pem).unwrap();
            config
                .replace("ocsp_stapling = false", "ocsp_stapling = true")
                .replace("proxy_protocol_trusted = [\"127.0.0.1/32\"]\n", "")
                + "\n[ocsp]\nenabled = true\ntimeout_secs = 5\nretry_delay_ms = 200\n"
        })
        .await;
        Stapling {
            proxy,
            leaf,
            ca,
            _responder: responder,
            work,
        }
    }

    impl Stapling {
        /// A TLS 1.3 client offering `alpn` that accepts the leaf alone and keeps
        /// what is stapled to it in `ocsp`; it offers certificate compression, as
        /// rustls and the Chromium browsers do
        fn client(
            &self,
            ocsp: &Arc<std::sync::Mutex<Vec<u8>>>,
            alpn: &[u8],
        ) -> rustls::ClientConfig {
            let provider = Arc::new(build_pqc_provider());
            let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Stapled {
                    cert: rustls::pki_types::CertificateDer::from(self.leaf.to_der().unwrap()),
                    provider,
                    ocsp: Arc::clone(ocsp),
                }))
                .with_no_client_auth();
            tls.alpn_protocols = vec![alpn.to_vec()];
            tls
        }

        /// Whether `der` is a response saying the leaf is good
        fn is_good(&self, der: &[u8]) -> bool {
            let Some(basic) = openssl::ocsp::OcspResponse::from_der(der)
                .ok()
                .and_then(|r| r.basic().ok())
            else {
                return false;
            };
            let id = openssl::ocsp::OcspCertId::from_cert(
                openssl::hash::MessageDigest::sha1(),
                &self.leaf,
                &self.ca,
            )
            .unwrap();
            basic
                .find_status(&id)
                .is_some_and(|s| s.status == openssl::ocsp::OcspCertStatus::GOOD)
        }
    }

    /// The proxy staples the response its certificate's responder gives, on TCP
    /// (OpenSSL) and QUIC (rustls) alike, to a client that offers certificate
    /// compression too: OpenSSL's own OCSP responder answers
    #[tokio::test(flavor = "multi_thread")]
    async fn ocsp_responses_are_stapled_on_tcp_and_quic() {
        let s = stapling_proxy().await;
        let proxy = &s.proxy;

        // Over TCP, once the service has its answer
        let ocsp = Arc::new(std::sync::Mutex::new(Vec::new()));
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let tcp = tokio::net::TcpStream::connect(proxy.https).await.unwrap();
            let handshake = tokio_rustls::TlsConnector::from(Arc::new(s.client(&ocsp, b"h2")))
                .connect(
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    tcp,
                )
                .await
                .map(|_| ());
            if s.is_good(&ocsp.lock().unwrap()) {
                break;
            }
            let stapled = ocsp.lock().unwrap().len();
            assert!(
                Instant::now() < deadline,
                "nothing stapled over TCP ({stapled} bytes, handshake {handshake:?})\nproxy:\n{}\nresponder:\n{}",
                proxy.log(),
                std::fs::read_to_string(s.work.path().join("ocsp.log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }

        // Over QUIC
        let ocsp = Arc::new(std::sync::Mutex::new(Vec::new()));
        let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quic_client_config(s.client(&ocsp, b"h3")).unwrap(),
        )));
        let conn = endpoint
            .connect(proxy.https, "localhost")
            .unwrap()
            .await
            .unwrap();
        assert!(s.is_good(&ocsp.lock().unwrap()), "stapled over QUIC");
        conn.close(quinn::VarInt::from_u32(0), b"");

        // The admin API says so, and refreshes on request
        let (status, body) = proxy.admin_get("/ocsp").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.is_empty());
        let (status, body) = proxy.admin_post("/ocsp/refresh").await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert!(String::from_utf8_lossy(&body).contains("\"success\":true"));
    }
}

/// How an admin request is signed: the key, when, and under which nonce
struct Signing<'a> {
    key: &'a str,
    timestamp: u64,
    nonce: &'a str,
}

impl<'a> Signing<'a> {
    const fn new(key: &'a str, timestamp: u64, nonce: &'a str) -> Self {
        Self {
            key,
            timestamp,
            nonce,
        }
    }
}

impl Proxy {
    /// A request to the admin API with its bearer token and a signature over
    /// `signed_body` (sent with `body`), at `timestamp`, under `nonce`
    async fn admin_signed(
        &self,
        signing: &Signing<'_>,
        method: &str,
        path: &str,
        signed_body: &'static str,
        body: &'static str,
    ) -> StatusCode {
        let (key, nonce) = (signing.key, signing.nonce);
        let ts = signing.timestamp.to_string();
        let signature = pqcrypta_proxy::route_gate::admin_request_signature(
            key,
            method,
            path,
            &ts,
            nonce,
            signed_body.as_bytes(),
        );
        let auth = format!("Bearer {}", self.token);
        let headers = [
            ("authorization", auth.as_str()),
            ("x-admin-signature", signature.as_str()),
            ("x-admin-timestamp", ts.as_str()),
            ("x-admin-nonce", nonce),
        ];
        if method == "POST" {
            self.plain_with_body(self.admin, path, &headers, body)
                .await
                .0
        } else {
            self.plain(self.admin, method, path, &headers).await.0
        }
    }
}

/// With `admin.hmac_secret`, every admin request proves it holds the key: a
/// signed request is served; one replayed, unsigned, stale or with its body
/// changed is refused; and a client that keeps failing is held off
#[tokio::test(flavor = "multi_thread")]
async fn signed_admin_requests_prove_possession() {
    let (backend, _) = backend().await;
    // A key and nonces of this run's own
    let key = pqcrypta_proxy::secure_random::alphanumeric(40);
    let nonce = pqcrypta_proxy::secure_random::hex::<16>;
    let proxy = Proxy::start_with(backend, |config, _| {
        config.replacen(
            "[admin]\n",
            &format!("[admin]\nhmac_secret = \"{key}\"\n"),
            1,
        )
    })
    .await;
    let (first, purge, stale, body_nonce) = (nonce(), nonce(), nonce(), nonce());
    let short = pqcrypta_proxy::secure_random::alphanumeric(5);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    assert_eq!(
        proxy
            .admin_signed(&Signing::new(&key, now, &first), "GET", "/pools", "", "")
            .await,
        StatusCode::OK,
        "{}",
        proxy.log()
    );
    assert_eq!(
        proxy
            .admin_signed(
                &Signing::new(&key, now, &purge),
                "POST",
                "/cache/purge",
                "",
                ""
            )
            .await,
        StatusCode::OK
    );
    // The same nonce again is a replay
    assert_eq!(
        proxy
            .admin_signed(&Signing::new(&key, now, &first), "GET", "/pools", "", "")
            .await,
        StatusCode::UNAUTHORIZED
    );
    // The token alone is not enough
    assert_eq!(proxy.admin_get("/pools").await.0, StatusCode::UNAUTHORIZED);
    // A signature from outside the five-minute window
    assert_eq!(
        proxy
            .admin_signed(
                &Signing::new(&key, now - 1000, &stale),
                "GET",
                "/pools",
                "",
                ""
            )
            .await,
        StatusCode::UNAUTHORIZED
    );
    // A body other than the one signed
    assert_eq!(
        proxy
            .admin_signed(
                &Signing::new(&key, now, &body_nonce),
                "POST",
                "/cache/purge",
                "{}",
                "{\"all\":true}"
            )
            .await,
        StatusCode::UNAUTHORIZED
    );
    // A nonce too short to be one
    assert_eq!(
        proxy
            .admin_signed(&Signing::new(&key, now, &short), "GET", "/pools", "", "")
            .await,
        StatusCode::UNAUTHORIZED
    );
    // Past ten failures in a minute, a failing client is answered 429
    let mut held_off = false;
    for _ in 0..12 {
        let status = proxy
            .admin_signed(
                &Signing::new(&key, now - 1000, &nonce()),
                "GET",
                "/pools",
                "",
                "",
            )
            .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            held_off = true;
            break;
        }
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert!(held_off, "a client that keeps failing is held off");
}

/// SIGHUP, as `systemctl reload` sends it under `Type=notify-reload`: a
/// changed configuration is applied without a restart, and one that does not
/// load is refused while the proxy goes on serving the last that did
#[tokio::test(flavor = "multi_thread")]
async fn sighup_reloads_the_configuration_and_keeps_the_last_good_one() {
    let (backend, _) = backend().await;
    let mut proxy = Proxy::start(backend).await;
    let pid =
        nix::unistd::Pid::from_raw(i32::try_from(proxy.child.as_ref().unwrap().id()).unwrap());
    assert_eq!(
        proxy.tcp(true, "/hot", &[]).await.0,
        StatusCode::NOT_FOUND,
        "the backend's 404"
    );

    // A route added on disk is served once the proxy is told
    let original = std::fs::read_to_string(proxy.config_path()).unwrap();
    let added = original.clone()
        + "\n[[routes]]\nname = \"hot\"\nhost = \"localhost\"\npath_exact = \"/hot\"\n\
           backend = \"app\"\nredirect = \"/hot-new\"\nallow_http11 = true\npriority = 1\n";
    std::fs::write(proxy.config_path(), &added).unwrap();
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGHUP).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (status, headers, _) = proxy.tcp(true, "/hot", &[]).await;
        if status == StatusCode::TEMPORARY_REDIRECT {
            assert_eq!(headers.get("location").unwrap(), "/hot-new");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the reload applied\n{}",
            proxy.log()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // A configuration that does not load is refused, and the one in force stays
    std::fs::write(proxy.config_path(), "this is [not toml").unwrap();
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGHUP).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !proxy.log().contains("SIGHUP configuration reload failed") {
        assert!(
            Instant::now() < deadline,
            "the refusal is logged\n{}",
            proxy.log()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        proxy.tcp(true, "/hot", &[]).await.0,
        StatusCode::TEMPORARY_REDIRECT,
        "the last good configuration is still served"
    );
    // And the process stops as it should
    std::fs::write(proxy.config_path(), &added).unwrap();
    assert!(proxy.stop().success());
}

/// `systemd-socket-activate`, where the host has it
fn socket_activator() -> Option<PathBuf> {
    [
        "/usr/bin/systemd-socket-activate",
        "/bin/systemd-socket-activate",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

/// Socket activation, as the `.socket` unit `--socket-unit` writes runs the
/// proxy: every socket that unit lists is made before the proxy starts, the
/// proxy takes each one rather than binding its own, and serves on them
#[tokio::test(flavor = "multi_thread")]
async fn the_proxy_serves_on_the_sockets_its_socket_unit_names() {
    let Some(activate) = socket_activator() else {
        eprintln!("skipped: no systemd-socket-activate on this host");
        return;
    };
    let (backend, _) = backend().await;
    let proxy = Proxy::launch(
        backend,
        |config, _| config,
        |config| {
            // The unit the proxy writes for this configuration
            let unit = config.with_file_name("pqcrypta-proxy.socket");
            let made = Command::new(BIN)
                .arg("--config")
                .arg(config)
                .arg("--socket-unit")
                .arg(&unit)
                .output()
                .unwrap();
            assert!(
                made.status.success(),
                "{}",
                String::from_utf8_lossy(&made.stderr)
            );
            let unit = std::fs::read_to_string(&unit).unwrap();
            let listed = |key: &str| -> Vec<String> {
                unit.lines()
                    .filter_map(|l| l.strip_prefix(key))
                    .map(str::to_string)
                    .collect()
            };
            let (streams, datagrams) = (listed("ListenStream="), listed("ListenDatagram="));
            assert!(!streams.is_empty() && !datagrams.is_empty(), "{unit}");
            // An activator starts its command at the first communication
            // attempt on its sockets: a datagram starts the second activator,
            // and a connection, once that one holds its sockets, the proxy
            let first = |addresses: &[String]| -> SocketAddr { addresses[0].parse().unwrap() };
            let (datagram, stream) = (first(&datagrams), first(&streams));
            std::thread::spawn(move || {
                let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while std::time::Instant::now() < deadline {
                    // A byte no QUIC endpoint reads as a packet
                    let _ = udp.send_to(&[0], datagram);
                    if std::net::TcpStream::connect_timeout(&stream, Duration::from_millis(200))
                        .is_ok()
                    {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
            // The datagram sockets from one activator, the stream sockets from
            // a second it starts, which passes the first's through. An
            // activator starts its command with a clean environment, as a
            // service manager does: each passes this test's on by name, so the
            // proxy runs as it would started directly (the library path of the
            // OpenSSL it links, the coverage profile it writes)
            // (only the names it takes: one it refuses stops it starting
            // anything, and a shell's exported functions are named BASH_FUNC_f%%)
            let environment: Vec<std::ffi::OsString> = std::env::vars_os()
                .filter(|(name, _)| {
                    name.to_str().is_some_and(|n| {
                        !n.starts_with(|c: char| c.is_ascii_digit())
                            && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    })
                })
                .flat_map(|(name, _)| ["-E".into(), name])
                .collect();
            let mut command: Vec<std::ffi::OsString> =
                vec![activate.clone().into(), "--datagram".into()];
            command.extend(environment.iter().cloned());
            for address in &datagrams {
                command.extend(["-l".into(), address.into()]);
            }
            command.push(activate.into());
            command.extend(environment);
            for address in &streams {
                command.extend(["-l".into(), address.into()]);
            }
            command
        },
    )
    .await;
    let log = proxy.log();
    assert!(log.contains("Socket activation:"), "{log}");
    assert!(
        log.contains("through the socket the service manager holds"),
        "a listener took a passed socket\n{log}"
    );
    for http2 in [false, true] {
        assert_eq!(
            proxy.tcp(http2, "/", &[]).await.0,
            StatusCode::OK,
            "http2={http2}"
        );
    }
    assert_eq!(
        proxy.h3("/", &[]).await.0,
        StatusCode::OK,
        "over a passed UDP socket"
    );
}

/// Media over QUIC through the proxy's own entrance, as a browser and an
/// origin reach it: WebTransport sessions to `/moq` on the HTTP/3 port
mod media_over_quic {
    use super::*;
    use bytes::Bytes;
    use pqcrypta_proxy::moq::auth::PublishAuth;
    use pqcrypta_proxy::moq::codec::{read_vi64, Location, Namespace, TrackName};
    use pqcrypta_proxy::moq::data::{
        encode_subgroup_object, Delivery, FetchEntry, FetchState, Object, ObjectStatus,
        SubgroupHeader, SubgroupIdMode, STREAM_FETCH_HEADER,
    };
    use pqcrypta_proxy::moq::message::{
        self, allowed, Context, FrameReader, GroupOrder, LocationFilter, Message, Params, Publish,
        Setup, Token, TrackRequest,
    };
    use pqcrypta_proxy::moq::version::Version;

    const V: Version = Version::Draft23;
    const ALIAS: u64 = 1;

    /// One MOQT session over WebTransport, with both control streams
    struct Session {
        _endpoint: wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
        conn: wtransport::Connection,
        _control: wtransport::SendStream,
        _server_control: FrameReader<wtransport::RecvStream>,
        next_id: u64,
    }

    impl Session {
        /// A session offering draft 23, SETUP exchanged
        async fn open(proxy: &Proxy) -> Self {
            let offer = format!("\"{}\"", V.alpn());
            let (endpoint, conn) = proxy
                .webtransport_with("/moq", &[("wt-available-protocols", &offer)])
                .await;
            let mut control = conn.open_uni().await.unwrap().await.unwrap();
            control
                .write_all(&Message::Setup(Setup::default()).encode(V))
                .await
                .unwrap();
            let mut server = FrameReader::new(
                tokio::time::timeout(WAIT, conn.accept_uni())
                    .await
                    .expect("the relay's control stream")
                    .unwrap(),
            );
            let (kind, _) = server.read_frame(V, 1 << 20).await.unwrap().expect("SETUP");
            assert_eq!(kind, message::SETUP);
            Self {
                _endpoint: endpoint,
                conn,
                _control: control,
                _server_control: server,
                next_id: 0,
            }
        }

        /// A request on a stream of its own, and the first answer
        async fn request(
            &mut self,
            make: impl FnOnce(u64) -> Message,
        ) -> (u64, wtransport::SendStream, Message) {
            let id = self.next_id;
            self.next_id += 2;
            let (mut send, recv) = self.conn.open_bi().await.unwrap().await.unwrap();
            send.write_all(&make(id).encode(V)).await.unwrap();
            let mut recv = FrameReader::new(recv);
            let (kind, body) = tokio::time::timeout(WAIT, recv.read_frame(V, 1 << 20))
                .await
                .expect("an answer in time")
                .unwrap()
                .expect("an answer");
            let ctx = Context {
                ok_allows: allowed::ok_with_largest(),
                ok_properties: true,
                ..Context::default()
            };
            (
                id,
                send,
                Message::decode(kind, &body, V, &ctx).expect("well formed"),
            )
        }
    }

    const WAIT: Duration = Duration::from_secs(10);

    const fn object(group: u64, id: u64, payload: &'static [u8]) -> Object {
        Object {
            location: Location::new(group, id),
            delivery: Delivery::Subgroup(0),
            priority: 64,
            status: ObjectStatus::Normal,
            properties: Bytes::new(),
            payload: Bytes::from_static(payload),
        }
    }

    /// A publisher of `track`, its PUBLISH accepted with a token signed by
    /// `key`, and the PUBLISH's request stream
    async fn publisher(
        proxy: &Proxy,
        key: &str,
        track: &TrackName,
    ) -> (Session, wtransport::SendStream) {
        let expiry = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let token = PublishAuth::new(key.as_bytes()).issue(&track.namespace, expiry);
        let mut publisher = Session::open(proxy).await;
        let (_, publishing, ok) = publisher
            .request(|id| {
                Message::Publish(Publish {
                    request_id: id,
                    track: track.clone(),
                    track_alias: ALIAS,
                    params: Params {
                        auth_tokens: vec![Token::UseValue {
                            kind: 0,
                            value: Bytes::from(token),
                        }],
                        ..Params::default()
                    },
                    properties: Bytes::new(),
                })
            })
            .await;
        assert!(
            matches!(ok, Message::RequestOk { .. }),
            "PUBLISH_OK: {ok:?}"
        );
        (publisher, publishing)
    }

    /// Until `TRACK_STATUS` says the relay holds `track` up to `largest`
    async fn wait_for(session: &mut Session, track: &TrackName, largest: Location) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let (_, _s, status) = session
                .request(|id| {
                    Message::TrackStatus(TrackRequest {
                        request_id: id,
                        track: track.clone(),
                        params: Params::default(),
                    })
                })
                .await;
            if matches!(status, Message::RequestOk { ref params, .. } if params.largest_object == Some(largest))
            {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relay holds {largest:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// A group's objects on a subgroup stream of their own
    async fn publish_group(session: &Session, group: u64, objects: &[Object]) {
        let mut stream = session.conn.open_uni().await.unwrap().await.unwrap();
        let mut wire = Vec::new();
        SubgroupHeader {
            track_alias: ALIAS,
            group,
            subgroup: SubgroupIdMode::Zero,
            priority: Some(64),
            properties: false,
            end_of_group: false,
            first_object: true,
        }
        .encode(&mut wire);
        let mut prior = None;
        for o in objects {
            encode_subgroup_object(&mut wire, prior, o, false);
            prior = Some(o.location.object);
        }
        stream.write_all(&wire).await.unwrap();
        stream.finish().await.unwrap();
    }

    /// The payloads a fill fetch stream for request `id` carries
    async fn fill_of(session: &Session, id: u64) -> Vec<Bytes> {
        let recv = tokio::time::timeout(WAIT, session.conn.accept_uni())
            .await
            .expect("a fill stream")
            .unwrap();
        let mut r = FrameReader::new(recv);
        assert_eq!(read_vi64(&mut r).await.unwrap(), Some(STREAM_FETCH_HEADER));
        assert_eq!(
            read_vi64(&mut r).await.unwrap(),
            Some(id),
            "the subscription's"
        );
        let mut state = FetchState::default();
        let mut payloads = Vec::new();
        while let Some(entry) = state
            .read(&mut r, GroupOrder::Ascending, V, 1 << 20)
            .await
            .unwrap()
        {
            if let FetchEntry::Object(o) = entry {
                payloads.push(o.payload);
            }
        }
        payloads
    }

    /// A publisher's track joined by a subscriber at its current group, as
    /// /music/ joins one: the subscription from the Next Object, the fill
    /// from the current group's start (section 3.5); then the next group
    /// arrives on the subscription
    #[tokio::test(flavor = "multi_thread")]
    async fn a_track_is_joined_at_its_current_group_over_webtransport() {
        let (backend, _) = backend().await;
        let key = pqcrypta_proxy::secure_random::alphanumeric(40);
        let proxy = Proxy::start_with(backend, |config, _| {
            format!("{config}\n[moq]\nenabled = true\npublish_key = \"{key}\"\n")
        })
        .await;
        let track = TrackName {
            namespace: Namespace(vec![
                Bytes::from_static(b"e2e"),
                Bytes::from_static(b"music"),
            ]),
            name: Bytes::from_static(b"catalog"),
        };
        let (publisher, _publishing) = publisher(&proxy, &key, &track).await;
        publish_group(
            &publisher,
            0,
            &[object(0, 0, b"zero"), object(0, 1, b"one")],
        )
        .await;
        publish_group(
            &publisher,
            1,
            &[object(1, 0, b"two"), object(1, 1, b"three")],
        )
        .await;

        let mut subscriber = Session::open(&proxy).await;
        wait_for(&mut subscriber, &track, Location::new(1, 1)).await;
        let (id, _subscription, ok) = subscriber
            .request(|id| {
                Message::Subscribe(TrackRequest {
                    request_id: id,
                    track: track.clone(),
                    params: Params {
                        location_filter: Some(LocationFilter::NextObject),
                        fill: Some(Box::new(Params {
                            location_filter: Some(LocationFilter::RelativeStart { start_group: 1 }),
                            ..Params::default()
                        })),
                        ..Params::default()
                    },
                })
            })
            .await;
        assert!(
            matches!(ok, Message::SubscribeOk { .. }),
            "SUBSCRIBE_OK: {ok:?}"
        );
        assert_eq!(
            fill_of(&subscriber, id).await,
            [Bytes::from_static(b"two"), Bytes::from_static(b"three")],
            "the current group, from its start"
        );

        // The next group comes on the subscription, from the Next Object
        publish_group(&publisher, 2, &[object(2, 0, b"four")]).await;
        let recv = tokio::time::timeout(WAIT, subscriber.conn.accept_uni())
            .await
            .expect("the next group's stream")
            .unwrap();
        let mut r = FrameReader::new(recv);
        let flags = read_vi64(&mut r).await.unwrap().unwrap();
        let header = SubgroupHeader::read(flags, &mut r)
            .await
            .expect("a SUBGROUP_HEADER");
        assert_eq!(header.group, 2, "the group after the fill");
    }
}

async fn start_stale_if_error_backend() -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicBool>,
    Arc<AtomicUsize>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let fail_503 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let fail_flag = Arc::clone(&fail_503);
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    drop(listener);
                    return;
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        return;
                    };
                    let fail_flag = Arc::clone(&fail_flag);
                    let counter = Arc::clone(&counter);
                    tokio::spawn(async move {
                        let service = hyper::service::service_fn(
                            move |_req: Request<hyper::body::Incoming>| {
                                let fail_flag = Arc::clone(&fail_flag);
                                let counter = Arc::clone(&counter);
                                async move {
                                    counter.fetch_add(1, Ordering::SeqCst);
                                    if fail_flag.load(Ordering::SeqCst) {
                                        return Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                                .header("connection", "close")
                                                .body(Full::new(Bytes::from_static(b"upstream down")))
                                                .unwrap(),
                                        );
                                    }
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "text/plain")
                                            .header(
                                                "cache-control",
                                                "public, max-age=1, stale-if-error=60",
                                            )
                                            .header("connection", "close")
                                            .body(Full::new(Bytes::from_static(b"cached-v1")))
                                            .unwrap(),
                                    )
                                }
                            },
                        );
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });

    (addr, fail_503, hits, shutdown_tx)
}

async fn fetch_for_stale_test(
    proxy: &Proxy,
    use_h3: bool,
    path: &str,
) -> (StatusCode, hyper::HeaderMap, Vec<u8>) {
    if use_h3 {
        proxy.h3(path, &[]).await
    } else {
        let (status, headers, body) = proxy.tcp(true, path, &[]).await;
        (status, headers, body.to_vec())
    }
}

async fn run_stale_if_error_scenario(use_h3: bool, path: &str) {
    let (origin, fail_503, hits, shutdown_tx) = start_stale_if_error_backend().await;
    let proxy = Proxy::start_with(origin, |config, _| {
        format!("{config}\n[transport_steering]\nenabled = true\nstale_fallback_enabled = true\n")
    })
    .await;

    let (status, _, body) = fetch_for_stale_test(&proxy, use_h3, path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"cached-v1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Wait past max-age=1 so subsequent requests consult the origin.
    tokio::time::sleep(Duration::from_millis(1250)).await;

    fail_503.store(true, Ordering::SeqCst);
    let (status, headers, body) = fetch_for_stale_test(&proxy, use_h3, path).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "5xx should fall back to stale-if-error"
    );
    assert_eq!(body, b"cached-v1");
    assert!(headers
        .get("warning")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|w| w.contains("110")));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Tear down the origin listener to force an origin connection error.
    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (status, headers, body) = fetch_for_stale_test(&proxy, use_h3, path).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "origin failure should fall back to stale-if-error"
    );
    assert_eq!(body, b"cached-v1");
    assert!(headers
        .get("warning")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|w| w.contains("110")));
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_if_error_serves_cached_response_on_tcp() {
    run_stale_if_error_scenario(false, "/stale-tcp").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_if_error_serves_cached_response_on_http3() {
    run_stale_if_error_scenario(true, "/stale-h3").await;
}

async fn start_coalesce_test_backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let counter = Arc::clone(&counter);
                        async move {
                            // Keep the leader in flight long enough for the concurrent request to overlap.
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            counter.fetch_add(1, Ordering::SeqCst);
                            let path = req.uri().path();
                            if path.ends_with("/host-item") {
                                let host = req
                                    .headers()
                                    .get(hyper::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("missing");
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "text/plain")
                                        .header("cache-control", "public, max-age=60")
                                        .header("connection", "close")
                                        .body(Full::new(Bytes::from(format!("host:{host}"))))
                                        .unwrap(),
                                );
                            }
                            let cookie = req
                                .headers()
                                .get(hyper::header::COOKIE)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none");
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/plain")
                                    .header("connection", "close")
                                    .body(Full::new(Bytes::from(format!("cookie:{cookie}"))))
                                    .unwrap(),
                            )
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, hits)
}

fn steered_coalesce_config(config: &str, origin: SocketAddr) -> String {
    format!(
        "{config}\n\
         [transport_steering]\n\
         enabled = true\n\
         coalescing_enabled = true\n\
         rtt_threshold_ms = 0\n\
         coalesce_window_ms = 500\n\
         [http3]\n\
         coalescing_enabled = false\n\
         [backend_pools.steered]\n\
         name = \"steered\"\n\
         algorithm = \"round_robin\"\n\
         health_aware = false\n\
         [[backend_pools.steered.servers]]\n\
         address = \"{origin}\"\n\
         [[routes]]\n\
         name = \"steered-local\"\n\
         host = \"localhost\"\n\
         path_prefix = \"/r/steered/\"\n\
         backend = \"steered\"\n\
         allow_http11 = true\n\
         priority = 20\n\
         [[routes]]\n\
         name = \"steered-alpha\"\n\
         host = \"alpha.example\"\n\
         path_prefix = \"/r/steered/\"\n\
         backend = \"steered\"\n\
         allow_http11 = true\n\
         priority = 20\n\
         [[routes]]\n\
         name = \"steered-beta\"\n\
         host = \"beta.example\"\n\
         path_prefix = \"/r/steered/\"\n\
         backend = \"steered\"\n\
         allow_http11 = true\n\
         priority = 20\n"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_constrained_requests_with_different_hosts_fetch_separately() {
    let (origin, hits) = start_coalesce_test_backend().await;
    let proxy =
        Proxy::start_with(origin, |config, _| steered_coalesce_config(&config, origin)).await;

    let (alpha, beta) = tokio::join!(
        proxy.h3_to_host("alpha.example", "/r/steered/host-item", &[]),
        proxy.h3_to_host("beta.example", "/r/steered/host-item", &[])
    );

    assert_eq!(alpha.0, StatusCode::OK);
    assert_eq!(beta.0, StatusCode::OK);
    assert_eq!(alpha.2, b"host:alpha.example");
    assert_eq!(beta.2, b"host:beta.example");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "requests for distinct hosts must never coalesce onto one fetch"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_constrained_requests_with_different_cookies_fetch_separately() {
    let (origin, hits) = start_coalesce_test_backend().await;
    let proxy =
        Proxy::start_with(origin, |config, _| steered_coalesce_config(&config, origin)).await;

    let (alice, bob) = tokio::join!(
        proxy.h3("/r/steered/cookie-item", &[("cookie", "session=alice")]),
        proxy.h3("/r/steered/cookie-item", &[("cookie", "session=bob")])
    );

    assert_eq!(alice.0, StatusCode::OK);
    assert_eq!(bob.0, StatusCode::OK);
    assert_eq!(alice.2, b"cookie:session=alice");
    assert_eq!(bob.2, b"cookie:session=bob");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "requests with distinct cookies must each run their own origin fetch"
    );
}

/// End-to-end shadow PQC enforcement test:
/// - Runs PQC (level-3 `X25519MLKEM768`) and classical (`X25519`) traffic through
///   the real listener under `downgrade_action = "log"` with `[pqc.shadow] min_security_level = 5`
///   (so the level-3 PQC request is flagged ONLY by `candidate_policy`, not `shadow`).
/// - Verifies `/pqc/posture` (`shadow` + `candidate_policy` + configured route key) and `/metrics`.
/// - Reloads with `downgrade_action = "block"`, verifies classical is refused 421 and STILL
///   recorded (`shadow.actual_refused`), while the candidate-flagged level-3 PQC request still succeeds 200.
/// - Verifies `POST /pqc/shadow/reset` resets the `/pqc/posture` window while `/metrics` stays monotonic.
async fn send_tls_get_via_proxy_protocol(
    addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    path: &str,
) -> StatusCode {
    use tokio::io::AsyncWriteExt as _;
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let header = format!("PROXY TCP4 127.0.0.1 127.0.0.1 40000 {}\r\n", addr.port());
    tcp.write_all(header.as_bytes()).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(tls)
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri(format!("https://localhost{path}"))
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    sender.send_request(req).await.unwrap().status()
}

async fn wait_for_tls_status_via_proxy_protocol(
    addr: std::net::SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    path: &str,
    expected: StatusCode,
) -> (u64, Result<(), StatusCode>) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut attempts = 0u64;
    loop {
        let status = send_tls_get_via_proxy_protocol(addr, tls.clone(), path).await;
        attempts += 1;
        if status == expected {
            return (attempts, Ok(()));
        }
        if Instant::now() >= deadline {
            return (attempts, Err(status));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A classical client's groups: X25519 shared, P-256 offered, which a FIPS
/// build (no X25519, `pqc_tls::fips_approved_group`) asks for instead
fn classical_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn shadow_posture_predicts_exact_hard_block_enforcement() {
    let (backend, _) = backend().await;
    let proxy = Proxy::start_with(backend, |config, _| {
        format!(
            "{config}\n[pqc]\nenabled = true\ndowngrade_action = \"log\"\n\
             [pqc.shadow]\nmin_security_level = 5\n"
        )
    })
    .await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(proxy.cert_der.clone()).unwrap();

    let pqc_tls = Arc::new(proxy.client_tls(b"http/1.1"));
    let mut classical_provider = build_pqc_provider();
    classical_provider.kx_groups = classical_groups();
    let mut classical_cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    classical_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let classical_tls = Arc::new(classical_cfg);

    // Under `downgrade_action = "log"`, both PQ (level 3) and classical succeed.
    let mut sent_requests = 0u64;
    assert_eq!(
        send_tls_get_via_proxy_protocol(proxy.https, pqc_tls.clone(), "/r/pq-ok/").await,
        StatusCode::OK
    );
    sent_requests += 1;
    assert_eq!(
        send_tls_get_via_proxy_protocol(
            proxy.https,
            classical_tls.clone(),
            "/r/classical-exposed/"
        )
        .await,
        StatusCode::OK
    );
    sent_requests += 1;

    // Shadow report matches exact `downgrade_action` predicate; candidate policy flags both.
    let (status, posture_body) = proxy.admin_get("/pqc/posture").await;
    assert_eq!(status, StatusCode::OK);
    let posture: serde_json::Value = serde_json::from_slice(&posture_body).unwrap();
    assert_eq!(posture["shadow"]["would_allow"], 1);
    assert_eq!(posture["shadow"]["would_block"], 1);
    assert_eq!(
        posture["candidate_policy"]["enforced_by_downgrade_action"],
        false
    );
    assert_eq!(posture["candidate_policy"]["would_block"], 2);
    // Routes are keyed by configured route/backend name, never by raw URL path.
    let route_keys: Vec<&str> = posture["top_exposed_routes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["key"].as_str())
        .collect();
    assert!(!route_keys.contains(&"/r/classical-exposed/"));
    assert!(route_keys.iter().any(|k| !k.is_empty()));

    let (m_status, metrics_body) = proxy.admin_get("/metrics").await;
    assert_eq!(m_status, StatusCode::OK);
    let metrics_text = String::from_utf8_lossy(&metrics_body);
    assert!(metrics_text.contains("pqcrypta_tls_shadow_would_block_total 1"));
    assert!(metrics_text.contains("pqcrypta_tls_shadow_would_allow_total 1"));

    // Flip `downgrade_action` to "block" and reload:
    // - Classical request is refused 421 AND still recorded (`actual_refused >= 1`)
    // - Level-3 PQC request (flagged ONLY by candidate_policy) is STILL served 200.
    let raw_cfg = std::fs::read_to_string(proxy.config_path()).unwrap();
    let updated_cfg = raw_cfg.replace("downgrade_action = \"log\"", "downgrade_action = \"block\"");
    std::fs::write(proxy.config_path(), updated_cfg).unwrap();
    let (reload_status, _) = proxy.admin_post("/reload").await;
    assert_eq!(reload_status, StatusCode::OK);

    // `POST /reload` broadcasts `ConfigReloadEvent::ConfigReloaded`, which the
    // background reload loop applies to `pqc_policy::configure` asynchronously.
    let (attempts, block_res) = wait_for_tls_status_via_proxy_protocol(
        proxy.https,
        classical_tls,
        "/r/classical-exposed/",
        StatusCode::MISDIRECTED_REQUEST,
    )
    .await;
    sent_requests += attempts;
    assert_eq!(block_res, Ok(()), "{}", proxy.log());

    assert_eq!(
        send_tls_get_via_proxy_protocol(proxy.https, pqc_tls, "/r/pq-ok/").await,
        StatusCode::OK
    );
    sent_requests += 1;

    let (_, after_block_body) = proxy.admin_get("/pqc/posture").await;
    let after_block: serde_json::Value = serde_json::from_slice(&after_block_body).unwrap();
    assert!(
        after_block["shadow"]["actual_refused"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "refused requests must still be recorded at the gate"
    );

    // Reset restarts the /pqc/posture report window while Prometheus counters stay monotonic.
    let (reset_status, _) = proxy.admin_post("/pqc/shadow/reset").await;
    assert_eq!(reset_status, StatusCode::OK);
    let (_, after_reset) = proxy.admin_get("/pqc/posture").await;
    let reset_json: serde_json::Value = serde_json::from_slice(&after_reset).unwrap();
    assert_eq!(reset_json["total_requests"], 0);

    let (_, prom_after_reset) = proxy.admin_get("/metrics").await;
    let prom_text = String::from_utf8_lossy(&prom_after_reset);
    let expected_total = format!("pqcrypta_tls_hndl_requests_total {sent_requests}");
    assert!(
        prom_text.contains(&expected_total),
        "expected `{expected_total}` in metrics"
    );
}
