# Assurance case

Why PQCrypta Proxy can be relied on to meet its security requirements. The
case states the requirements, the threats and the trust boundaries they cross,
and argues from the design ([SECURE-DESIGN.md](SECURE-DESIGN.md)), the
cryptography ([CRYPTOGRAPHY.md](CRYPTOGRAPHY.md)) and the checks that run on
every change to the claim:

> **Deployed as documented, the proxy keeps the traffic it carries
> confidential and intact, applies the access policy configured for each
> route on every transport, and stays available to legitimate clients under
> hostile input.**

## Security requirements

What you can expect:

| # | Requirement |
|---|-------------|
| R1 | Client traffic is protected by TLS 1.3 with a hybrid post-quantum key exchange by default, and the server name by Encrypted Client Hello where the client supports it |
| R2 | Each route's policy (mTLS, signed requests, address and country rules, rate limits, WAF) is applied to every request on every transport: HTTP/1.1, HTTP/2, HTTP/3, WebTransport and Extended CONNECT |
| R3 | A backend receives a request on the canonical path the route was chosen on, without hop-by-hop headers or forwarding headers the client claimed about itself, and a signed body only after its digest is verified |
| R4 | Certificates are verified on every outbound TLS connection (backends, ACME, OCSP), and an OCSP response before it is stapled |
| R5 | No input from a client can exhaust memory, connections or time: every table, body and connection has a ceiling, enforced where it grows |
| R6 | The admin API is reachable only from loopback (or with a client certificate) and only with its credentials, and a failing caller is locked out |
| R7 | Secrets are never written to logs, and are read from systemd credentials or files the operator controls |
| R8 | A release can be verified: its binary and image carry signed SLSA provenance and an SBOM |

What you cannot expect:

- Protection on the backend link when a backend is configured as plain HTTP:
  use `tls_mode = "reencrypt"` where that link crosses an untrusted network.
- Post-quantum protection for a client that offers no ML-KEM group, unless
  `pqc.require_hybrid` refuses it.
- Absorption of a volumetric flood larger than the node's own links and CPU.
- The WAF to stop every attack on a vulnerable backend: it is a layer of
  defence, not a fix for the backend.
- Secrecy against anyone with root on the host: keys live in the process.
- Safety of a setting the operator explicitly weakens: `require_loopback =
  false` without mTLS, 0-RTT on routes that change state, a broad
  `trusted_proxies`.
- Exactness of GeoIP and fingerprint classifications.

## Threat model

**Assets:** the TLS private keys and the proxy's secrets; the confidentiality
and integrity of client traffic; the integrity of each routing and policy
decision; the availability of the proxy and its backends; the audit log.

**Trusted:** the operator (configuration, credentials, the host), the host's
kernel, and the libraries named in [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md).

| Actor | Can | Wants |
|-------|-----|-------|
| Internet client | Send any bytes over TCP and UDP to every listener, open many connections, spoof UDP source addresses, replay captured 0-RTT data | Reach a backend around its route's policy, crash or exhaust the proxy, use it as a relay or amplifier |
| On-path attacker | Observe, delay, modify or drop traffic between clients, the proxy and the services it calls; record traffic to decrypt later | Read or alter traffic, downgrade the key exchange, learn the server name |
| Compromised backend | Answer with any response | Poison the cache, reach other clients' traffic, crash the proxy |
| Local unprivileged user | Connect to loopback ports on the host | Use the admin API |
| Supply-chain attacker | Publish a malicious dependency version or action | Run code in the build or the binary |

## Trust boundaries and attack surface

```mermaid
flowchart LR
  subgraph Internet["Untrusted: the Internet"]
    C[Clients]
  end
  subgraph Host["Proxy host"]
    L["Listeners<br/>TCP 443 · UDP 443 QUIC<br/>4433 WebTransport · 80 redirect · DoQ"]
    P[Policy, WAF, routing]
    A["Admin API<br/>loopback, token / HMAC / mTLS"]
    K[("Keys and credentials<br/>files, systemd credentials")]
  end
  subgraph Backends["Trusted by configuration"]
    B[Backends]
  end
  subgraph Services["Outbound services"]
    S["ACME CA · OCSP responders<br/>DNS (DNS-01, TSIG) · Redis · OTLP"]
  end
  O[Operator] -->|configuration, credentials| K
  C -->|B1: every byte untrusted| L --> P -->|B2: canonical request| B
  O -->|B3: authenticated| A
  P -->|B4: TLS verified, bounded| S
```

| Boundary | Crossed by | Held by |
|----------|-----------|---------|
| B1 Internet → listeners | Every request, handshake, QUIC packet, WebTransport stream and datagram, DNS query | Parsers fuzzed under AddressSanitizer; ceilings on every table, body and connection; QUIC address validation; rate limits, the challenge, the WAF; route policy on every transport |
| B2 Proxy → backends | Each forwarded request; each response | The canonical path; hop-by-hop and client-claimed forwarding headers removed; signed bodies verified first; responses stored only when HTTP caching rules allow |
| B3 Host → admin API | Operator and tooling commands | Loopback (startup refused otherwise unless mTLS), a token compared in constant time, HMAC-signed requests with single-use nonces, lockout with back-off |
| B4 Proxy → outbound services | ACME orders, OCSP fetches, DNS updates, Redis, telemetry export | Certificate verification (no setting disables it), TSIG on DNS updates, size and time limits on what comes back |
| B5 Operator → proxy | Configuration and credentials | `--validate` runs the start's checks; unknown keys reported; unsafe settings refused; secret lengths enforced; key file permissions checked |
| B6 Source → release | The build | Pinned actions and toolchain, cargo-deny and cargo-audit, signed provenance and SBOM, no stored CI secrets |

## Argument

**The design applies secure design principles.** Fail-safe defaults,
complete mediation, least privilege, separation of privilege, economy of
mechanism and open design, each with where it is in the code:
[SECURE-DESIGN.md](SECURE-DESIGN.md#principles).

**The common weaknesses of a reverse proxy are countered.** Each kind, with
its CWE, its countermeasure and the module that holds it:
[SECURE-DESIGN.md](SECURE-DESIGN.md#common-errors-and-their-countermeasures).

**Inputs are checked against what is allowed, and refused otherwise.**

- HTTP is parsed by hyper and the `http` crate's grammar; a header that is
  not a valid name or value never reaches the proxy's code.
- The request path is reduced to one canonical form before any route is
  chosen; reserved characters stay encoded.
- Request bodies take only the content codings the proxy decodes, within a
  size, a memory budget and a minimum rate.
- A client's request ID is kept only when it is printable ASCII within its
  length, and replaced otherwise.
- WebTransport sessions are accepted only from the page's own origin or the
  route's `allowed_origins`; CONNECT-UDP and CONNECT-IP only to
  `allowed_targets`, for `allowed_clients`.
- Admin API bodies deserialize into typed requests that refuse unknown fields.
- The configuration is parsed into typed settings and validated as a whole
  before it is used, at start and at every reload.

**Hardening limits what a defect can become.**

- Release binaries are position-independent, with full RELRO (`BIND_NOW`)
  and a non-executable stack.
- A panic aborts the process rather than leaving it half-updated.
- `unsafe` is denied outside C and kernel boundaries.
- The packaged unit runs the proxy as its own user with one capability,
  inside systemd's sandbox
  ([SECURE-DESIGN.md](SECURE-DESIGN.md#principles)).

**The evidence is produced on every change** (CI, `.github/workflows/`):

- tests on Linux and macOS, and each vendored fork's own;
- clippy with warnings as errors, and CodeQL;
- zizmor over the workflows themselves;
- cargo-deny, and cargo-audit of every lockfile and of the forks as their
  upstream releases;
- REUSE licensing, line and branch coverage, and fuzzing of the parsers a
  change reaches.

Every day, ClusterFuzzLite fuzzes each parser for an hour and the dependency
audit runs again. Before each deployment, the regression gate in `pentests/`
replays the WAF corpus and opens WebTransport sessions on every node.

## Security reviews

| Date | Scope | Outcome |
|------|-------|---------|
| November 2026 | The whole source, module by module, against requirements R1–R7 and boundaries B1–B5: each module's inputs, limits and failure modes | Findings fixed in releases 0.7.0 to 0.17.0; those that affected released versions published as [advisories](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories) |
| November 2026 | A second full review of the source, and of the HTTP/3 and QUIC paths against their RFCs | Findings fixed in releases 0.26.0 to 0.27.x, advisories published likewise |
| December 2026 | The repository, its CI and release pipeline against B6 and the OpenSSF criteria | This case, the documents it cites, and the workflow and release changes they describe |

A full review is repeated at least once a year, and before a 1.0 release.

## Residual risks

The proxy has one maintainer today, so most changes are not reviewed by a
second person; the CI's checks and the reviews above stand in until a second
maintainer joins ([ROADMAP.md](../ROADMAP.md)). Test coverage is measured on
every change but is below the 80% the roadmap sets.
