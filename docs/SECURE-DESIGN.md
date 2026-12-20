# Secure design

How the proxy is built to be safe at the edge of a network: the principles
it follows, the mistakes a reverse proxy is known for and what counters each
one, and how that is checked. The cryptography is in
[CRYPTOGRAPHY.md](CRYPTOGRAPHY.md), operating guidance in
[SECURITY.md](SECURITY.md), and how to report a vulnerability in the
repository's [SECURITY.md](../SECURITY.md).

## Principles

- **Fail-safe defaults.** TLS 1.3 only, 0-RTT off, the admin API on loopback
  (startup is refused otherwise unless `require_loopback` is turned off), a
  MASQUE relay with no `allowed_targets` relays nothing, and a node whose PQC
  provider does not load refuses to start (`require_pqc_provider`). Secrets
  shorter than their minimum are refused at load.
- **Complete mediation.** Every listener (HTTP/1.1, HTTP/2, HTTP/3,
  WebTransport, Extended CONNECT) routes on the same canonical path and
  passes the same route gates, limits and policy; there is no transport a
  request can take around them.
- **Least privilege.** The packaged unit
  ([`pqcrypta-proxy.service`](../packaging/systemd/pqcrypta-proxy.service))
  runs it as its own user with one capability, `CAP_NET_BIND_SERVICE`, under
  `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`,
  `SystemCallFilter=@system-service` and a restricted set of address
  families. Secrets arrive as systemd credentials, decrypted for the service
  alone.
- **Separation of privilege.** The admin API takes a token and, when
  configured, requests signed with a separate HMAC key and a client
  certificate. A scraper gets a metrics token that reads the metrics and
  nothing else.
- **Economy of mechanism.** One canonical path builder, one forwarding-header
  policy and one rate limiter, shared by every listener, so a fix lands
  everywhere at once.
- **Open design.** The design and the code are public; what protects a
  deployment is its keys.
- **Validation that matches the start.** `--validate` runs the checks a start
  runs (key permissions, the PQC provider, the configuration, a CRS rule set
  that must load), so a configuration that passes is one that starts. It
  starts no background task and writes no state: the caches and status files
  belong to the proxy that runs, and a validation run as another account or
  with another umask must not rewrite them.

## Common errors and their countermeasures

| Class | Countermeasure | Where |
|-------|----------------|-------|
| Request smuggling, desync (CWE-444) | HTTP/1.1 is parsed by hyper (vendored), which answers 400 to a request that carries both `Content-Length` and `Transfer-Encoding` (RFC 9112 section 6.1), two different lengths, or a coding other than `chunked`; each request reaches a backend framed by the proxy's own client, with hop-by-hop headers removed. A request is sent again on a new connection only when it is idempotent. The WAF scores the same framing wherever headers reach it otherwise | `vendor/hyper/src/proto/h1/role.rs`, `proxy.rs`, `backend_client.rs`, `waf.rs` |
| Path confusion, route bypass (CWE-22, CWE-863) | One canonical path (dot segments resolved, percent-encoded unreserved characters decoded) is what every listener routes and forwards on | `path_canon.rs` |
| Spoofed client identity (CWE-348) | `X-Forwarded-For` is believed only from `trusted_proxies`; forwarding headers a client sends about itself are not passed to backends | `security.rs`, `http_listener/mod.rs`, `quic_listener/request.rs` |
| Resource exhaustion (CWE-400, CWE-770) | Every table keyed by a client's choice has a ceiling enforced where entries are made; request bodies have a size limit, a memory budget across all requests and a minimum arrival rate; connection limits in all and per address; QUIC's address validation and amplification limit | `bounded.rs`, `body_budget.rs`, `body_pace.rs`, `conn_limits.rs` |
| A panic on untrusted input (CWE-248) | Release builds abort on a panic, so every parser that reads a client's or a peer's bytes has a coverage-guided fuzz target, run under AddressSanitizer on each pull request that touches it and daily | `fuzz/`, `src/fuzzing.rs` |
| Memory safety (CWE-119, CWE-787) | Rust; `unsafe` is denied crate-wide and allowed only at a C or kernel boundary, each block with a `SAFETY` comment that clippy requires | `Cargo.toml` `[lints]` |
| Deadlock across `.await` (CWE-833) | Clippy refuses a lock guard held across an `.await`, the map shard guards included | `clippy.toml` |
| Replay (CWE-294) | 0-RTT is off by default; when on, a repeated ClientHello is refused and routes answer early data with 425. A signed request carries a timestamp and a nonce, each nonce accepted once | `early_data.rs`, `route_gate.rs` |
| Brute force, authentication bypass (CWE-307, CWE-287) | The admin token is compared in constant time; failing callers are locked out per address and globally with back-off, while a correct token always passes | `admin.rs` |
| Secrets in logs or source (CWE-532, CWE-798) | Secrets are read from systemd credentials or files, never logged; a generated admin token goes to a file only the proxy's user reads; gitleaks runs on every push and GitHub's secret scanning with push protection is on | `secret_source.rs`, `.github/workflows/secret-scan.yml` |
| Server-side request forgery, open relay (CWE-918) | Backends come from the configuration, and loopback and link-local backend addresses are refused; CONNECT-UDP and CONNECT-IP relay only to `allowed_targets`, for `allowed_clients` | `config.rs`, `connect_udp.rs`, `connect_ip.rs` |
| Regular-expression denial of service (CWE-1333) | Every pattern, the Core Rule Set's included, runs on the `regex` crate, whose matching time is linear in the input | `waf.rs`, `vendor/zentinel-modsec` |
| Command injection (CWE-78) | No input reaches a shell: the processes the proxy starts take their arguments as a list | |
| Weak or misused cryptography (CWE-327, CWE-338) | Library primitives only, TLS 1.3 by default, hybrid ML-KEM, keys and nonces from AWS-LC's generator | [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) |
| Vulnerable or tampered dependencies (CWE-1395) | cargo-deny (advisories, licences, sources, bans) and cargo-audit over every lockfile and over the vendored forks as their upstream releases, on each change and daily; Dependabot updates a week after release; GitHub Actions pinned by commit and checked by zizmor; releases with signed SLSA provenance, a signed SBOM and a signed tag, rebuilt independently to the same bytes | `deny.toml`, `.github/workflows/` |

## How it is checked

On every pull request and push to `main`, CI runs rustfmt, clippy (`all`,
`pedantic` and `nursery`, warnings as errors), the tests on Linux and macOS,
the integration tests, each vendored fork's own tests, cargo-deny and
cargo-audit (the forks included), CodeQL's security and quality queries,
zizmor over the workflows, the REUSE licensing check, the sign-off check,
line and branch coverage and the fuzz targets a change reaches.
ClusterFuzzLite runs every fuzz target for an hour each day, the dependency
audit runs daily, CodeQL weekly, and the OpenSSF Scorecard on every push.
`pentests/` holds the WAF regression corpus and the gate a deployment passes
before it takes traffic. [ASSURANCE-CASE.md](ASSURANCE-CASE.md) argues from
all of this that the security requirements are met.
