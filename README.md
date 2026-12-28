# PQCrypta Proxy

**Production-ready HTTP/3/QUIC/WebTransport reverse proxy with hybrid Post-Quantum Cryptography (PQC) TLS support.**

[![CI](https://github.com/PQCrypta/pqcrypta-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/PQCrypta/pqcrypta-proxy/actions/workflows/ci.yml)
[![Dependencies](https://github.com/PQCrypta/pqcrypta-proxy/actions/workflows/cargo-deny.yml/badge.svg)](https://github.com/PQCrypta/pqcrypta-proxy/actions/workflows/cargo-deny.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/PQCrypta/pqcrypta-proxy/badge)](https://scorecard.dev/viewer/?uri=github.com/PQCrypta/pqcrypta-proxy)
[![CodeQL](https://github.com/PQCrypta/pqcrypta-proxy/actions/workflows/codeql.yml/badge.svg)](https://github.com/PQCrypta/pqcrypta-proxy/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16902/badge)](https://www.bestpractices.dev/projects/16902)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/16902/baseline)](https://www.bestpractices.dev/projects/16902)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)

## Highlights

- **Full-Featured Proxy**: Domain-based routing, custom header injection, per-route timeouts, security headers, CORS, redirects
- **Three TLS Modes**: Terminate, Re-encrypt, and Passthrough (SNI-based)
- **Modern Protocols**: HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebTransport
- **Post-Quantum Ready**: Hybrid PQC key exchange (X25519MLKEM768) via OpenSSL 3.5+ with native ML-KEM; RFC 8879 certificate compression to claw back the handshake bytes ML-KEM adds; ML-DSA-87 (FIPS 204) server certificates per SNI; PQC downgrade detection reading the negotiated group off the connection
- **Encrypted Client Hello**: Server-side ECH (RFC 9849) on TCP and QUIC, with rotating HPKE keys published in the DNS HTTPS record: a post-quantum X-Wing config first, so the inner ClientHello is not exposed to harvest-now-decrypt-later, and an X25519 one for the clients that implement only that
- **Zero Downtime**: Hot reload configuration and TLS certificates; environment-specific config overlay (`--env`)
- **ACME Automation**: Automatic Let's Encrypt certificate provisioning, renewal timed by the CA's renewal information (ARI, RFC 9773), IP address identifiers (RFC 8738) so a client connecting by address can authenticate it, and Certificate Transparency log submission
- **OCSP Stapling**: verified responses for every served certificate, stapled on every listener
- **Prometheus Metrics**: Comprehensive metrics for TLS, connections, requests, backends, and WAF blocks
- **WAF**: Pattern-based request inspection for injection and traversal attacks (SQLi, XSS, path traversal, NoSQLi, SSRF, CMDi, XXE, deserialization) in detect or block mode, and beside it the OWASP Core Rule Set itself, run in-process by a pure-Rust SecLang engine that passes every stage of CRS's own regression corpus ([`[waf.crs]`](docs/CONFIGURATION-GUIDE.md#waf-configuration)); false positives tuned by path and host — covers OWASP A01/A03/A08/A10 attack patterns; categories requiring architectural or supply-chain controls (A02, A04, A05, A06, A09) are handled at other layers. Scanner/reconnaissance probe paths (`.git`, `.env`, `.aws`, `wp-login.php`, terraform state, SSH keys, CI/CD files, etc.) are blocked at path level before pattern scanning, preventing automated scanner traffic from reaching backends and polluting error-rate metrics
- **Advanced Security**: JA3/JA4 fingerprinting on TCP *and* QUIC with replay and drift detection, circuit breaker, GeoIP blocking, DB-synced IP blocklists, WebTransport origin validation, 0-RTT replay protection, a proof-of-work challenge in place of a heuristic block
- **Structured Audit Logging**: Async JSON audit log for admin actions, auth failures, WAF blocks, IP blocks, rate limit hits, PQC downgrades, config reloads
- **Structured Access Logging**: Per-request JSON or text logs with latency, bytes, upstream, and client IP
- **Enterprise Load Balancing**: 11 algorithms, session affinity, health-aware routing, per-backend retry policies, per-backend circuit breaker overrides, canary / percentage traffic splitting with sticky assignment and auto-rollback, traffic shadowing / mirroring
- **Multi-Dimensional Rate Limiting**: Composite keys, JA3/JA4-based, JWT-verified, adaptive ML anomaly detection; optional Redis backend distributes counters across all proxy instances
- **Zero-Trust Primitives**: Per-route HMAC proof-of-possession (method, path+query, timestamp, a required nonce and the body's `Content-Digest` signed, the body held to it; each nonce accepted once), internal route mTLS auto-enforcement, zero-trust mode startup validation (includes admin HMAC requirement), admin proof-of-possession, `trusted_internal_cidrs` deprecation
- **OpenTelemetry Distributed Tracing**: W3C TraceContext + B3 propagation on all transports, OTLP HTTP/JSON export, configurable sampling, access-log trace-ID correlation

## Documentation

The README covers getting started. Everything else is in [`docs/`](docs/):

- [Features](docs/FEATURES.md): What the proxy does, feature by feature.
- [Security features](docs/SECURITY-FEATURES.md): The proxy's security controls: the WAF, rate limiting, authentication, TLS hardening and early data.
- [Configuration guide](docs/CONFIGURATION-GUIDE.md): Every section of the configuration file, with examples. The generated key-by-key reference is CONFIG.md.
- [Architecture](docs/ARCHITECTURE.md): How the proxy is built: its request path and its modules.
- [Post-quantum cryptography](docs/POST-QUANTUM.md): The proxy's post-quantum key exchange and certificates.
- [Certificates](docs/CERTIFICATES.md): ACME certificate automation and OCSP stapling.
- [Admin API](docs/ADMIN-API.md): The admin API's routes.
- [Tools](docs/TOOLS.md): The telemetry wall, the speed test, the examples and the pentest suite.
- [Observability](docs/OBSERVABILITY.md): Metrics and OpenTelemetry tracing.
- [Deployment](docs/DEPLOYMENT.md): Deploying the proxy and tuning it.
- [Configuration reference](docs/CONFIG.md): every key, its default and what it does.
- [Upstream](docs/UPSTREAM.md): What the vendored forks change, and where each change stands upstream.
- [Cryptography](docs/CRYPTOGRAPHY.md), [Secure design](docs/SECURE-DESIGN.md), [Assurance case](docs/ASSURANCE-CASE.md), [Media over QUIC](docs/MOQ.md), [Security policy](docs/SECURITY.md).

## Quick Start

### Prerequisites

- Rust: the toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml), which
  [rustup](https://rustup.rs/) installs on the first `cargo` command in the repository
- TLS certificates (Let's Encrypt recommended)

### Build

```bash
# Clone repository
git clone https://github.com/PQCrypta/pqcrypta-proxy.git
cd pqcrypta-proxy

# Build release binary
cargo build --release

# Copy example config and fill in real values (proxy-config.toml is gitignored)
cp config/example-config.toml /etc/pqcrypta/proxy-config.toml

# Validate configuration
./target/release/pqcrypta-proxy --config /etc/pqcrypta/proxy-config.toml --validate

# Run
./target/release/pqcrypta-proxy --config /etc/pqcrypta/proxy-config.toml
```

### Release binary

Each release attaches a Linux x86-64 binary, built by the release workflow
with OpenSSL linked in, and its signed SLSA build provenance:
`pqcrypta-proxy.sigstore.json` (the Sigstore bundle) and
`pqcrypta-proxy.intoto.jsonl` (its DSSE envelope with the signing
certificate). The signature is keyless: the certificate names the release
workflow and the commit it built, and the signature is entered in Sigstore's
public transparency log. Each release also attaches the binary's software
bill of materials, `pqcrypta-proxy.cdx.json` (CycloneDX 1.5, every crate it
was built from), attested against the binary's digest in the same way; its
tag `v<version>` is signed by the same workflow with
[gitsign](https://github.com/sigstore/gitsign) while the release is a draft;
a second runner rebuilds the binary from the tag and checks that it is the
same bytes; and only then is the release published. Releases up to v0.14.1
carry the binary alone, and up to v0.31.2 the binary and its provenance.
v0.32.0 carries its bill of materials too, but its tag is unsigned (the
signed tag came after the release was published, and an immutable release's
tag cannot change) and its rebuild did not match (the C code it compiles
embedded the time of the build); both are fixed from the next release.

```bash
gh release download --repo PQCrypta/pqcrypta-proxy --pattern 'pqcrypta-proxy*'

# Against GitHub's attestation store
gh attestation verify pqcrypta-proxy --repo PQCrypta/pqcrypta-proxy

# Or against the bundle that came with it
gh attestation verify pqcrypta-proxy --repo PQCrypta/pqcrypta-proxy \
  --bundle pqcrypta-proxy.sigstore.json

# Its bill of materials, attested against the same binary
gh attestation verify pqcrypta-proxy --repo PQCrypta/pqcrypta-proxy \
  --predicate-type https://cyclonedx.org/bom

# The tag, signed by the release workflow (git fetch --tags first)
gitsign verify-tag \
  --certificate-identity https://github.com/PQCrypta/pqcrypta-proxy/.github/workflows/release-please.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  v<version>

# Or with cosign
cosign verify-blob-attestation --new-bundle-format \
  --bundle pqcrypta-proxy.sigstore.json --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/PQCrypta/pqcrypta-proxy/\.github/workflows/release-please\.yml@refs/heads/main$' \
  pqcrypta-proxy
```


#### Reproducing a release

The binary is the same bytes wherever it is built from the same inputs: the
tag's sources and `Cargo.lock`, the toolchain `rust-toolchain.toml` pins,
OpenSSL as `.github/actions/setup-openssl-linux` builds it (the version and
digest it pins, `--prefix=$HOME/openssl-<version>`), on the Ubuntu release the
workflow names, with every `__DATE__` and `__TIME__` taken from
`SOURCE_DATE_EPOCH`: the commit's time for the proxy's own C dependencies
(mimalloc's among them), the OpenSSL tarball's for OpenSSL.

```bash
git clone --branch v<version> https://github.com/PQCrypta/pqcrypta-proxy && cd pqcrypta-proxy
# OpenSSL as the action builds it, then:
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" OPENSSL_STATIC=1 \
  OPENSSL_LIBS=ssl:crypto:brotlienc:brotlidec:brotlicommon:zstd:z \
  cargo build --release --locked
sha256sum target/release/pqcrypta-proxy   # the release's binary's digest
```

### Docker

Each release pushes its image to the GitHub Container Registry, tagged with
the release (`v<version>`) and `latest`, with signed build provenance attached
in the registry (images up to v0.14.1 were built and tested, not published):

```bash
docker pull ghcr.io/pqcrypta/pqcrypta-proxy:latest
gh attestation verify oci://ghcr.io/pqcrypta/pqcrypta-proxy:latest \
  --repo PQCrypta/pqcrypta-proxy
```

Or build it yourself:

```bash
# Build the image from the repository root (the Dockerfile is docker/'s; the
# commit names the build in --version)
docker build -f docker/Dockerfile \
  --build-arg PQCRYPTA_GIT_COMMIT="$(git rev-parse HEAD)" -t pqcrypta-proxy .

# Run it: the proxy runs unprivileged in the container, on 4433 (TCP and
# UDP). The image's health check asks the admin API on 8081, which is off
# unless the mounted configuration says `[admin] enabled = true` (port 8081 is
# its default); its listeners must use these ports
docker run -d -p 443:4433/tcp -p 443:4433/udp \
  -v /path/to/certs:/etc/pqcrypta/certs:ro \
  -v /path/to/config.toml:/etc/pqcrypta/config.toml:ro \
  pqcrypta-proxy
```

## Upgrading

Releases follow Semantic Versioning, and the latest is the supported one
([SECURITY.md](SECURITY.md#supported-versions-and-upgrades)). Before
upgrading, read the release notes: a change that needs anything of an operator
is marked **BREAKING CHANGES**, with what to do.

```bash
# The new binary loads this node's configuration and runs the start's checks
./pqcrypta-proxy.new --config /etc/pqcrypta/proxy-config.toml --validate \
  && install -m 0755 pqcrypta-proxy.new /usr/local/bin/pqcrypta-proxy \
  && systemctl restart pqcrypta-proxy
```

`scripts/deploy.sh` does the same on each node in turn, keeps the previous
binary as `.prev-<time>`, and puts it back if the new one does not come up
running its version. To roll back by hand, put the previous binary back and
restart.

## CLI Arguments

```
QUIC/HTTP/3/WebTransport reverse proxy with hybrid post-quantum TLS

Usage: pqcrypta-proxy [OPTIONS]

Options:
  -c, --config <CONFIG>                Configuration file path [env: PQCRYPTA_CONFIG=] [default: /etc/pqcrypta/config.toml]
      --udp-port <UDP_PORT>            Override UDP port for QUIC listener [env: PQCRYPTA_UDP_PORT=]
      --admin-port <ADMIN_PORT>        Override admin API port [env: PQCRYPTA_ADMIN_PORT=]
      --log-level <LOG_LEVEL>          Log level (trace, debug, info, warn, error). Unset falls back to `[logging] level` in the config file, then "info" [env: PQCRYPTA_LOG_LEVEL=]
      --json-logs [<JSON_LOGS>]        Enable JSON log format (`--json-logs`, or `--json-logs=false` to force text). Unset falls back to `[logging] format` in the config file, then text [env: PQCRYPTA_JSON_LOGS=] [possible values: true, false]
      --no-pqc                         Disable PQC hybrid key exchange
      --watch-config [<WATCH_CONFIG>]  Watch the configuration file and reload it when it changes (on unless `--watch-config=false`) [env: PQCRYPTA_WATCH_CONFIG=] [default: true] [possible values: true, false]
      --env <ENV>                      Environment name for per-env config overlay. When set, loads <config-dir>/<config-stem>.<env>.toml and merges it over the base config. Example: --env prod loads /etc/pqcrypta/config.prod.toml [env: PQCRYPTA_ENV=]
      --validate                       Run configuration validation only (don't start server)
      --socket-unit <FILE>             Write the systemd socket unit for this configuration's listeners (pqcrypta-proxy.socket) to FILE and exit: with it, the service manager holds the listening sockets across a restart. A file, not standard output, which the proxy's own log may share
      --test-certificates <DIR>        Write self-signed certificates for testing into DIR and exit: for each host the routes name and localhost, an ECDSA P-256 certificate and an ML-DSA-87 companion, in the certificate directory's layout. No client trusts them; a file already there is never replaced
      --merge-fingerprints <OUT>       Merge fingerprint corpora into one and write it here: observed.json of either version, or a published directory's full.json (`--from`)
      --from <FILE>                    A corpus or directory to merge (`--merge-fingerprints`); repeatable
      --admin <METHOD> <PATH>          Send one request to this node's admin API with the credentials its configuration's `[admin]` names, and no other section's (the token, and the HMAC proof of possession where `[admin] hmac_secret` is set), print the response body and exit, 1 unless it succeeded: `--admin POST /reload`
      --admin-body <JSON>              The JSON body of an `--admin` request
      --moq-token <PREFIX>             Print a Media over QUIC publish token for a Track Namespace prefix, in the serialized form of draft-ietf-moq-transport section 8.8 (`music-radio`; "" for every namespace), signed with `[moq] publish_key`, and exit
      --moq-token-days <DAYS>          Days a `--moq-token` is valid [default: 30]
  -h, --help                           Print help
  -V, --version                        Print version
```

The block is `pqcrypta-proxy --help` (a test holds it to that). An option on the command line wins over its environment variable, which wins over the configuration file's setting where there is one (`[logging] level` and `format` for `--log-level` and `--json-logs`), which wins over the built-in default.

`PQCRYPTA_ENV` (or `--env`) names the environment overlay merged over the configuration (see Environment Config Overlay). No setting is relaxed by it: backend certificates are verified in every environment.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

## Contributing

Contributions welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) first.
How the project is run and who decides is in [GOVERNANCE.md](GOVERNANCE.md),
where it is going in [ROADMAP.md](ROADMAP.md), and how everyone is expected to
behave in the [Code of Conduct](CODE_OF_CONDUCT.md).

Report a bug or ask for a feature in [GitHub Issues](https://github.com/PQCrypta/pqcrypta-proxy/issues), and ask questions in [Discussions](https://github.com/PQCrypta/pqcrypta-proxy/discussions). Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.
