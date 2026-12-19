# Architecture

How the proxy is built: its request path and its modules. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Architecture

```
                    ┌──────────────────────────────────────────────────────────┐
                    │                      PQCrypta Proxy                      │
                    │                                                          │
  Client ──────────►│  Port 80  ─► HTTP Redirect Server ─► HTTPS (301/308)    │
  (Browser/App)     │                                                          │
                    │  Port 443 ─► TLS Termination ─► Reverse Proxy            │
                    │     │           │                                        │
                    │     │           ├─► HTTP/1.1, HTTP/2 (TCP)              │
                    │     │           ├─► HTTP/3 (QUIC/UDP)                   │
                    │     │           └─► WebTransport Sessions               │
                    │     │                                                    │
                    │     └─► TLS Passthrough ─► SNI Routing (no decrypt)     │
                    │                                                          │
                    │  ┌─────────────────────────────────────────────────────┐ │
                    │  │              Security Middleware Stack              │ │
                    │  │  JA3/JA4 → Rate Limit → GeoIP → Circuit Breaker   │ │
                    │  └─────────────────────────────────────────────────────┘ │
                    │                                                          │
                    │  ┌─────────────────────────────────────────────────────┐ │
                    │  │              HTTP/3 Features Middleware             │ │
                    │  │  Early Hints → Priority → Compression      │ │
                    │  └─────────────────────────────────────────────────────┘ │
                    │                                                          │
                    │  ┌─────────────────────────────────────────────────────┐ │
                    │  │                    Route Engine                      │ │
                    │  │  - Domain matching (api.example.com vs example.com) │ │
                    │  │  - Path matching (prefix, exact, regex)             │ │
                    │  │  - CORS handling                                     │ │
                    │  │  - Redirect rules                                    │ │
                    │  └─────────────────────────────────────────────────────┘ │
                    │                                                          │
                    │  ┌─────────────────────────────────────────────────────┐ │
                    │  │                   Load Balancer                      │ │
                    │  │  Algorithms: least_conn | round_robin | weighted    │ │
                    │  │              random | ip_hash | least_response_time │ │
                    │  │              uri_hash | url_param | header          │ │
                    │  │              first_available | power_of_two_choices │ │
                    │  │  Features: Session affinity, Health-aware routing   │ │
                    │  │           Slow start, Connection draining           │ │
                    │  └─────────────────────────────────────────────────────┘ │
                    │                                                          │
                    │  ┌─────────────────────────────────────────────────────┐ │
                    │  │                   Backend Pools                      │ │
                    │  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  │ │
                    │  │  │ TLS         │  │ TLS         │  │ TLS         │  │ │
                    │  │  │ Terminate   │  │ Re-encrypt  │  │ Passthrough │  │ │
                    │  │  │ (HTTP)      │  │ (HTTPS)     │  │ (SNI)       │  │ │
                    │  │  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  │ │
                    │  └─────────┼────────────────┼────────────────┼─────────┘ │
                    │            │                │                │           │
                    │            ▼                ▼                ▼           │
                    │      Pool: Apache     Pool: API       Pool: External    │
                    │   ┌────┬────┬────┐ ┌────┬────┬────┐  ┌────┬────┐       │
                    │   │ S1 │ S2 │ S3 │ │ S1 │ S2 │ S3 │  │ S1 │ S2 │       │
                    │   └────┴────┴────┘ └────┴────┴────┘  └────┴────┘       │
                    │                                                          │
                    │  Admin API (optional; loopback HTTP, 8081 by default)    │
                    │    /health, /metrics, /reload, /shutdown                 │
                    └──────────────────────────────────────────────────────────┘
```

## Module Structure

```
src/
├── main.rs                 # PQCrypta Proxy - QUIC/HTTP3/WebTransport Proxy with Hybrid PQC TLS
├── lib.rs                  # PQCrypta Proxy - QUIC/HTTP3/WebTransport Proxy with Hybrid PQC TLS
├── access_logger.rs        # Access Logger for PQCrypta Proxy
├── acme.rs                 # ACME (Automated Certificate Management Environment) Client
├── acme_dns.rs             # DNS-based ACME challenges
├── admin.rs                # Admin HTTP API for health, metrics, config reload, and graceful shutdown
├── admin_client.rs         # `--admin METHOD PATH`: a request to this node's admin API with its token, signed where hmac_secret is set
├── ai_signals.rs           # What the edge sees of an AI behind a request (User-Agent, prompt injection, a model's output), and the canary decoys
├── audit_logger.rs         # Structured audit logging for security-relevant events
├── backend_client.rs       # Connections to backends
├── backend_limits.rs       # How many requests each backend has in flight at once, for the whole process
├── bin/                    # The tools built beside the proxy: ech-check, ech-keygen, h3-conformance, h3-get
├── body_budget.rs          # The memory request bodies may occupy while the proxy holds them
├── body_pace.rs            # How long a request body may take to arrive: an allowance, and more for each byte that comes
├── bounded.rs              # Ceilings for the tables a request can add to
├── cache.rs                # HTTP response cache (RFC 9111)
├── cert_compression.rs     # RFC 8879 certificate compression policy
├── challenge.rs            # A proof-of-work challenge in place of a heuristic block ([security.challenge])
├── challenge/              # The challenge page's script, worker, stylesheet and icon, served by the proxy
├── client_hello.rs         # A peeked ClientHello's extensions, which route a TCP connection to the TLS stack that can serve it
├── compression.rs          # Response compression middleware
├── config.rs               # Configuration module with TOML parsing and hot-reload support
├── conformance/            # HTTP/3 and QUIC **client** conformance suite
├── conn_limits.rs          # What every listener holds a client connection to
├── connect_ip.rs           # MASQUE CONNECT-IP proxying (RFC 9484)
├── connect_udp.rs          # MASQUE CONNECT-UDP proxying (RFC 9298)
├── crawler_verify.rs       # Crawler and AI fetcher names checked against their operators' published ranges, DNS and SAIL documents
├── data_file.rs            # Data files the proxy reads at run time (the GeoLite2 databases, the JA3/JA4 fingerprint …
├── dns_wire.rs             # The DNS message format (RFC 1035 §4), as far as the proxy reads and writes it
├── doh.rs                  # DNS over HTTPS (RFC 8484) for the authoritative name server on this host
├── doq.rs                  # DNS over QUIC (RFC 9250) on the QUIC listener, beside HTTP/3
├── moq/                    # Media over QUIC relay (draft-ietf-moq-transport 23 and 22) and its upstream link: docs/MOQ.md
├── early_data.rs           # TLS 1.3 early data (0-RTT) on the TCP listeners
├── ech_config.rs           # Loads Encrypted Client Hello (ECH, draft-ietf-tls-esni-25) server configurations from disk
├── error_chain.rs          # An error with every cause under it, for log lines (a failed fetch says why)
├── fingerprint.rs          # TLS Fingerprinting Module
├── fingerprint_corpus.rs   # The observed TLS fingerprint corpus
├── fuzz_support.rs         # Mutation fuzzing for the parsers that read raw client bytes
├── fuzzing.rs              # Entry points for the coverage-guided fuzz targets in fuzz/ (built under cfg(fuzzing))
├── health.rs               # Backend health probes on each backend's interval; what the admin API reports
├── hndl_posture.rs         # End-to-end HNDL cryptographic posture tracker and shadow PQC enforcement simulator
├── host_names.rs           # Host names in security.pentest_bypass_ips and the [masque] client lists
├── http3_features.rs       # HTTP/3 Advanced Features Module
├── http_listener/          # HTTP/1.1 and HTTP/2 reverse proxy with TLS termination, re-encryption, and passthrough
├── inherited.rs            # Listening sockets the service manager opened for this process
├── json_strip.rs           # A route's strip_response_json_fields, applied to its JSON responses on every listener
├── load_balancer.rs        # Load balancer module for backend pool management
├── log_file.rs             # Size-based rotating file writer for the tracing subscriber
├── memory_pressure.rs      # The proxy's own memory, as its cgroup accounts it, and what the proxy gives up when that runs …
├── metrics.rs              # Prometheus metrics for the proxy
├── ocsp.rs                 # OCSP stapling (RFC 6960, RFC 6066 section 8, RFC 8446 section 4.4.2.1)
├── openssl_alloc.rs        # OpenSSL's memory, from the proxy's own allocator
├── otel.rs                 # OpenTelemetry distributed tracing integration
├── path_canon.rs           # The request path every listener routes and forwards on
├── path_loss.rs            # Real packet loss on one peer's path, at the socket
├── pqc_extended.rs         # Extended Post-Quantum Cryptography Support
├── pqc_policy.rs           # What a classical key exchange means to this server (pqc.downgrade_action)
├── pqc_tickets.rs          # ML-KEM-1024 protected TLS session tickets (tls.pqc_session_tickets)
├── pqc_tls.rs              # Post-Quantum Cryptography TLS Provider
├── provider_kx.rs          # Key-exchange groups the linked OpenSSL's providers carry and rustls does not
├── proxy.rs                # Backend proxy module
├── quic_listener/          # QUIC/HTTP3/WebTransport listener
├── quic_retry.rs           # QUIC address validation when handshake state piles up
├── rate_limiter.rs         # Advanced Multi-Dimensional Rate Limiting Module
├── recv_low_water.rs       # A socket's receive low-water mark (SO_RCVLOWAT)
├── request_encoding.rs     # A request body's content coding (RFC 9110 section 8.4), decoded here
├── request_id.rs           # Request IDs
├── request_target.rs       # The host a request names, resolved one way for every layer and transport
├── route_gate.rs           # Per-route request gates, applied identically on every transport
├── secret_source.rs        # Secret settings named by systemd credential or file rather than written in the configuration
├── secure_random.rs        # Keys, nonces and tokens, from AWS-LC's DRBG
├── security.rs             # Security middleware module
├── security_mesh.rs        # Authenticated QUIC mTLS security gossip mesh ([security_mesh])
├── service_notify.rs       # The service manager's notification protocol (sd_notify(3))
├── speedtest.rs            # Native speed test session handler for WebTransport connections on /speedtest
├── speedtest_budget.rs     # What one client may take of the speed test
├── speedtest_meter.rs      # Server-side meter for speed-test uploads, shared by every transport
├── staged_file.rs          # Files written beside their destination and renamed in place; private ones mode 0600 from creation
├── startup_verify.rs       # Startup verification of the cryptographic runtime
├── telemetry.rs            # WebTransport Telemetry Wall — native handler for the /telemetry path
├── test_certificate.rs     # Self-signed ECDSA and ML-DSA-87 certificates for testing (--test-certificates)
├── tls.rs                  # TLS configuration with Post-Quantum Cryptography (PQC) support
├── tls_acceptor.rs         # Custom TLS Acceptor with ClientHello Capture
├── traffic_shape.rs        # Requests by country and declared body size, exported for baselining
├── transport_steering.rs   # Opt-in QUIC transport-aware origin steering with weighted/canary guardrails ([transport_steering])
├── waf.rs                  # Web Application Firewall (WAF) module
├── waf_crs.rs              # The OWASP Core Rule Set beside the native WAF rules ([waf.crs])
├── web_bot_auth.rs         # Web Bot Auth (RFC 9421, draft-ietf-webbotauth-httpsig-protocol-01): each signature checked against its agent's published keys
├── webtransport_server.rs  # WebTransport sessions on every QUIC port: their admission (Origin, per-client and per-origin caps) and serving
├── ws_tunnel.rs            # WebSocket tunnels to a backend, for every transport a client may use
├── wt_flow.rs              # A WebTransport session's flow control and its CONNECT stream's capsules (draft 17)
├── wt_quic.rs              # WebTransport over QUIC (wq-vvv-01): the client indication, and a session that is the whole connection
└── wt_session.rs           # One WebTransport session, whichever listener accepted it
```
