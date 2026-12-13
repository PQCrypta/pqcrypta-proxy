# Security features

The proxy's security controls: the WAF, rate limiting, authentication, TLS hardening and early data. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Security

### One Enforcement Path

The WAF, blocklist, GeoIP check, rate limiters, header-size limit and per-route
policy are implemented once, in `SecurityState::evaluate`, and both transports
call it. It takes a transport-agnostic view of a request and returns a verdict;
only the rendering differs — axum builds a `Response`, the HTTP/3 handler builds
an `http::Response<()>`.

This matters because the HTTP/3 handler previously carried its own copy of the
checks, which omitted the WAF entirely: every rule was bypassable by connecting
over QUIC. Two implementations of one policy drift. When changing a rule, change
`evaluate` — a new decision variant will not compile until both renderers handle
it. Verify parity after any change:

```bash
# both must return 403
curl              "https://<host>/?id=1%20UNION%20SELECT%20pw%20FROM%20users"
curl --http3-only "https://<host>/?id=1%20UNION%20SELECT%20pw%20FROM%20users"
```

### TLS Fingerprint Classification

Fingerprints are computed on **every transport**. On TCP the listener peeks the socket
and parses the ClientHello itself; over QUIC the hello arrives inside encrypted Initial
CRYPTO frames, so the vendored rustls fork captures its wire bytes and the vendored noq
fork surfaces them through `HandshakeData`. Both feed the **same** extractor — two
parsers would mean one client classified differently depending on which port it reached,
and a blocklist entry gathered on one silently not applying on the other.

Because a QUIC client legitimately offers a different extension set (QUIC transport
parameters in, others out), the JA4 transport marker distinguishes them: `q` over QUIC,
`t` over TCP.

Blocking on the QUIC path happens *after* the handshake rather than before it. A QUIC
server cannot decline earlier — the hello is encrypted under keys derived during the
handshake it would be trying to avoid — but the block still lands before any HTTP/3
request is served.


Classification consults the operator database at `fingerprint.fingerprint_db_path`
first, then the built-in table. Entries are matched by **JA3, then JA4**.

The built-in table (`data/fingerprints/builtin.json`, in the operator
database's format) holds only fingerprints that were observed: each client run
against this proxy and its fingerprint read back (curl, GNU Wget, Python
requests, `openssl s_client`, nmap's ssl-enum-ciphers, and Chromium and Firefox
through Playwright, over TCP and QUIC), and browser JA4s from the observed
corpus that share those browsers' structure and carried one browser's
User-Agent on at least 97% of thousands of requests (Chrome, Firefox and Apple's
WebKit). Each entry's description says which. It names no crawler, since
crawlers are recognised by their operators' addresses (`crawler_verify`)
rather than by a fingerprint anyone can present, and condemns no fingerprint
as malicious: sqlmap's JA3 is the OpenSSL default client's, which every
Python and curl client shares, so that judgement is the operator's database's.

Prefer JA4 when adding a scanner. JA3 hashes the raw cipher/extension order, so a
tool that varies its cipher list between probes produces a different JA3 every
run — two runs of `nmap --script ssl-enum-ciphers` against this proxy produced two
disjoint sets of 19 JA3 hashes while their JA4 values were identical. An entry
whose `hash` field holds a JA4 string is matched the same way as a JA3 one.

Collect fingerprints rather than copying them from public lists — a wrong entry
silently blocks real visitors. The proxy logs one line per *new* fingerprint under
the `fingerprint_observed` target, so running a single named tool and reading that
window gives verified ground truth:

```bash
MARK=$(date -Is)
# run exactly one tool against the proxy, then:
journalctl -u pqcrypta-proxy --since "$MARK" | grep "New TLS fingerprint"
```

Addresses in `security.pentest_bypass_ips` are classified and logged but never
banned by fingerprint, so adding a scanner entry cannot ban the host your
authorised scans come from.

### Runtime Directories

The following directories must exist outside the web root before starting the proxy:

| Directory | Mode | Purpose |
|-----------|------|---------|
| `/var/lib/pqcrypta-proxy/blocklists/` | `0700`, owned by `pqcrypta` | Database-synced IP/fingerprint/country blocklists |
| `/var/lib/pqcrypta-proxy/fingerprints/` | `0700`, owned by `pqcrypta` | JA3/JA4 fingerprint database (`ja3.json`) |

```bash
# Create directories with correct ownership and permissions
install -d -m 0700 -o pqcrypta -g pqcrypta /var/lib/pqcrypta-proxy/blocklists
install -d -m 0700 -o pqcrypta -g pqcrypta /var/lib/pqcrypta-proxy/fingerprints
```

### SSRF Protection (Backend Address Validation)

Backend addresses are validated against dangerous IP ranges at config load time (F-01):

- **Link-local (`169.254.0.0/16`, `fe80::/10`)** — always rejected. These ranges host cloud
  metadata services (AWS IMDSv1/v2, GCP metadata server, Azure IMDS). Routing proxy traffic here
  would expose IAM credentials to attackers. This check cannot be disabled.
- **RFC1918 / loopback** — a warning is logged. To suppress it (e.g., in a private internal
  network where all RFC1918 backends are intentional):

```toml
[security]
# Explicitly acknowledge that RFC1918 backends are intentional and the SSRF
# risk has been assessed.  Link-local (169.254.0.0/16) is still rejected.
allow_internal_backends = true
```

### GeoIP Database Setup

The MaxMind GeoLite2 databases are **not included** in the repository (weekly updates would make
committed copies stale within days). Download them with the provided script:

```bash
# Register free at https://www.maxmind.com/en/geolite2/signup then:
export MAXMIND_ACCOUNT_ID=<your account ID>
export MAXMIND_LICENSE_KEY=<your license key>
scripts/download_geoip.sh
```

This writes `GeoLite2-City.mmdb` (the `geoip_db_path` database, which carries the country too)
and `GeoLite2-ASN.mmdb` (`geoip_asn_db_path`) to `/var/lib/pqcrypta-proxy/geoip/`, where the
defaults look (`GEOIP_DIR` overrides it). After that, `scripts/refresh_fingerprint_db.sh` keeps
them current: run weekly by a timer, as an account that owns the data directories, it calls
`geoipupdate` with `/etc/GeoIP.conf` handed over as a credential (`EditionIDs GeoLite2-City
GeoLite2-ASN`), validates each downloaded file, replaces the live one by rename only when it
changed, and sends it to the other proxy nodes, which check it against its checksum and format
before taking it; each proxy reloads a data file when it changes. It is the only scheduler
for `geoipupdate`; disable the Ubuntu package's own `geoipupdate.timer`.

A changed database reaches the running proxy by a reload (`systemctl reload pqcrypta-proxy`,
SIGHUP), not a restart: a reload compares each data file (both GeoLite2 databases, the JA3/JA4
database) with the one it loaded, by inode, size and modification time, and loads what changed,
and the speed test's readers do the same on their next lookup. The unit needs
`ExecReload=/bin/kill -HUP $MAINPID` for `systemctl reload`. The script restarted the proxy, on
every node, every week; each restart refused connections while the old process drained.

### Trusted Internal CIDRs (deprecated)

Only loopback (`127.0.0.0/8` / `::1`) is trusted by default (SEC-A05); RFC1918 ranges are
untrusted like any other source, so a forwarded-for header from them is not believed. For
internal clients that need trust, authenticate them: mTLS client certificates
(`tls.require_client_cert = true`, or per route under `[routes.security]`) bind trust to an
identity instead of an address.

`trusted_internal_cidrs` remains for compatibility and is **deprecated**: a configuration that
sets it is warned at every start to replace it with mTLS, and `zero_trust_mode` requires it to
be empty. Addresses it lists bypass the security checks:

```toml
[security]
# Deprecated: prefer mTLS. Default: empty (only loopback 127.x/::1 is trusted).
trusted_internal_cidrs = ["10.200.0.0/16"]
```

Loopback's own trust is a setting too. On a host where processes that are not the operator's
can reach loopback, `trust_loopback = false` holds a loopback client to the WAF, the rate
limits, the blocklists and the connection limits as it holds any other; `zero_trust_mode`
requires it.

```toml
[security]
trust_loopback = false   # default true
```

### GeoIP, ASN and Tor blocking

```toml
[security]
geoip_db_path = "/etc/pqcrypta/geoip/GeoLite2-City.mmdb"
geoip_asn_db_path = "/etc/pqcrypta/geoip/GeoLite2-ASN.mmdb"
blocked_countries = ["KP"]          # ISO 3166-1 alpha-2
allowed_countries = []              # non-empty: only these; an unlocated address passes
blocked_regions = []                # ISO 3166-2, e.g. "US-CA"
blocked_asns = []                   # autonomous system numbers
block_tor_exit_nodes = false        # fetch tor_exit_list_url every tor_exit_refresh_secs
geoip_block_duration_secs = 86400   # 0 = permanent
```

All of these are one check (`SecurityState::geo_block_reason`) that the
per-request evaluator and the HTTP/3 per-connection gate both call, so no rule
applies on one path and not the other. The Tor list is fetched in the
background and swapped in whole; a failed fetch keeps the previous list. The
speed test reads the same two database paths.

### Configuration reload

`--watch-config` (file edits), `POST /reload`, and SIGHUP (which also reopens
log files) all trigger the same reload, and every one of them loads the file
the way startup does: the `--env` overlay and the `--udp-port`,
`--admin-port` and `--no-pqc` overrides are applied again, so a reload never
quietly drops them.

What a reload applies:

- **TCP listeners** rebuild their routes, backend clients, headers,
  compression and middleware chain and swap them in atomically: the next request
  on any connection, including keep-alive connections already open, uses them,
  while a request in flight finishes on the configuration it started with.
- **HTTP/3 listeners** take the new configuration for every new connection,
  with a rebuilt backend pool and fingerprint settings. The **WebTransport
  server** and the **HTTP→HTTPS redirect server** follow it too (allowed
  origins, allowed domains, redirect status, path canonicalisation).
- **Security**: `[security]`, `[rate_limiting]`, `[advanced_rate_limiting]` and
  `[circuit_breaker]`; the per-route policy the security layer reads before
  routing; `security.blocked_ips` (addresses and CIDR ranges, added and lifted
  as listed, leaving operator and database blocks alone); the **WAF**, recompiled
  from `[waf]` when it changed — exclusions, threshold, mode, categories,
  custom patterns, `enabled` — with its counters carried over; the scanner-UA
  exemptions; the GeoIP and JA3 databases when their paths change; the crawler
  verifier; and the Tor exit refresher, which reads its settings each round.
- **Admin API credentials** — `auth_token`, `hmac_secret`, `metrics_token`, `allowed_ips` — on
  the next request, so a rotated token takes effect without a restart. A reload
  that removes `auth_token` keeps the previous one rather than switching
  authentication off.
- **Load balancer pools** (`[backend_pools]`) are added, rebuilt or dropped; a
  server whose settings did not change keeps its health, connections and canary
  state through a rebuild.
- **TLS and PQC settings** (`[tls]`, `[pqc]`, `server.http11_only_hosts`):
  the OpenSSL (TCP) listener rebuilds its acceptor and every per-SNI context
  from them and swaps them in, so the next handshake offers the new groups
  (an added `experimental_groups` entry, a changed `preferred_kem`), versions
  and client authentication; a handshake already under way finishes on the
  context it started with, and a rebuild that fails keeps the previous one and
  logs why. The rustls listeners take them through the TLS provider.
  Certificates, and Early Hints.

Settings bound when the process starts — listening addresses and ports, QUIC
transport parameters, the listener kinds (`pqc.enabled`,
`fingerprint.enabled`), the admin listener, and the process-wide `[logging]`,
`[otel]`, `[ocsp]`, `[acme]`, `[cache]`, `[conformance]` and `[load_balancer]`
services — are listed in `RESTART_BOUND_SETTINGS`. A reload that changes one
applies everything else and logs a warning naming each such setting, instead of
reporting success while it waits for a restart.

### PROXY protocol

```toml
[server]
proxy_protocol_trusted = ["10.0.0.0/8"]   # load balancers that send PROXY headers
proxy_protocol_timeout_ms = 3000
```

A connection from a trusted peer must open with a PROXY header, v1 or v2, and
the address it names becomes the client address for logging, rate limits, the
WAF and GeoIP; without one it is refused. Other peers are never parsed for a
header. v2 TLVs are validated and a CRC32C TLV verified. Separately,
`proxy_protocol = true` on a `[[passthrough_routes]]` entry sends a v2 header to
that backend.

### Access log format

```toml
[logging]
access_log = true
access_log_file = "/var/log/pqcrypta/access.log"
access_log_format = "combined"   # or "json", or a template:
# access_log_format = '$remote_addr [$time_local] "$request" $status $body_bytes_sent $request_time_ms $ja4 $backend'
```

Template variables: `remote_addr`, `time_local`, `time_iso8601`, `request`,
`method`, `path`, `protocol`, `status`, `body_bytes_sent`, `http_referer`,
`http_user_agent`, `host`, `request_time_ms`, `trace_id`, `ja3`, `ja4`,
`backend`. Client-supplied fields are sanitised against log injection; JSON
escapes them. A streamed response is logged when the stream ends, with the
bytes actually sent.

### Request validation

```toml
[security.validation]
enabled = true                   # default on
max_uri_length = 16384           # path + query, bytes -> 414
max_headers_count = 200          # header fields -> 431
max_header_name_length = 256     # bytes -> 431
max_header_value_length = 16384  # bytes, per value -> 431
allowed_methods = []             # empty accepts any method; otherwise -> 405
reject_null_bytes = true         # raw or %00 in path or query -> 400
```

Checked in `SecurityState::evaluate`, the one evaluator HTTP/1.1, HTTP/2 and
HTTP/3 all call, after the blocklist and header-size checks and before the WAF.
A request with no host is refused by routing, which matches on it.

### Refusals: CORS, geo-block page, exempt path

```toml
[security]
# Origins that may read the proxy's own 403/429 refusals cross-origin. Without
# CORS headers a refusal reaches the page as an opaque CORS error, so it cannot
# see the status and back off. One list for every transport and both limiters.
refusal_cors_origins = ["https://example.com"]      # default: none
# Where a geo-blocked request is redirected (302). Empty refuses with a plain 403.
geo_block_redirect_url = "https://example.com/error_pages/403.html"   # default: ""
# Exempt from IP, country and rate blocking, so a blocked visitor can load the
# page explaining the block. Must contain geo_block_redirect_url's path.
error_pages_path_prefix = "/error_pages/"           # default: "" (nothing exempt)
```

None of these name a site by default; each deployment names its own.

### Proof-of-work challenge

```toml
[security.challenge]
enabled = true          # default false
max_number = 100000     # a browser computes on average half this many SHA-256 digests
pass_ttl_secs = 3600    # how long a pass lets its browser through
# secret = { credential = "proxy-challenge" }   # shared by nodes that honour each other's passes

[[routes]]
name = "signup"
path_prefix = "/signup"
backend = "app"
[routes.security]
challenge = true        # every page load needs a pass, blocked or not
```

A block a heuristic made -- a request or connection rate over its limit, an
error rate, a TLS fingerprint seen too often -- is a guess, and refusing every
request until it lapses refuses the person behind the same NAT as the client
that tripped it. With the challenge on, a page load from such an address (a
navigation by `Sec-Fetch-Mode`, or a GET that accepts HTML) is answered with an
interstitial: the browser finds the number that solves an
[ALTCHA](https://altcha.org) proof of work, about a second of SHA-256 in a
worker, and the proxy hands it a pass, a `__Host-` cookie that lets that
browser through the heuristic blocks for `pass_ttl_secs`. Its other requests
are refused as before until it has the pass, and a block an operator or the
database made stands whatever a browser solves. A suspicious fingerprint over
its rate keeps its connection, so its page loads can reach the interstitial.

Nothing is stored when a challenge is issued: the expiry travels in the salt,
which the challenge hash covers, and the signature is an HMAC over the
challenge and the client's network (an IPv4 /24, an IPv6 /48), so a solution is
worth nothing from elsewhere. Each solution is spent once. The pass is an HMAC
over the network, a digest of the User-Agent and its expiry. The page, its
script and its worker are served by the proxy itself at
`/.well-known/pqcrypta-challenge/` with its icon, on every host and transport, under a
Content-Security-Policy that admits no inline code and nothing from elsewhere;
verified search-engine crawlers and `pentest_bypass_ips` are never asked.
`pqcrypta_challenges_total{outcome}` counts challenges issued and solutions
passed or failed, and each solution is an audit event (`challenge_passed`,
`challenge_failed`).

### JA3/JA4 Fingerprint Database

To enable fingerprint-based detection:

1. Download an open-source JA3 database (e.g., from [salesforce/ja3](https://github.com/salesforce/ja3))
   or create your own JSON file with the format:
   ```json
   [
     {"hash": "<md5>", "classification": "browser", "description": "Chrome 120"},
     {"hash": "<md5>", "classification": "malicious", "description": "Mirai scanner"}
   ]
   ```
   Valid classifications: `browser`, `bot`, `legitimate_bot`, `malicious`, `scanner`, `api_client`

2. Place the file at `/var/lib/pqcrypta-proxy/fingerprints/ja3.json`
   (or configure a custom path via `fingerprint.fingerprint_db_path`)

3. If the file is missing or malformed the proxy starts normally with an empty database
   and logs a warning.

4. **Enforcement** is controlled by two flags in `[fingerprint]`:
   - `block_malicious = true` *(default)* — automatically blocks and IP-bans connections whose
     JA3/JA4 hash is classified as `malicious` in the database.  Set to `false` for advisory-only
     logging while you build confidence in the database.
   - `block_scanners = false` *(default)* — set to `true` to also block `scanner` fingerprints.

### HTTP→HTTPS Redirect Host Validation

To prevent open-redirect abuse via a spoofed `Host` header, configure the allowed-domains list:

```toml
[http_redirect]
enabled = true
port = 80
# Only redirect requests whose Host header matches one of these domains.
# Requests with an unknown Host receive 400 Bad Request.
allowed_domains = ["example.com", "api.example.com", "www.example.com"]
```

Leave `allowed_domains = []` (empty, the default) to disable the check and allow any Host.

### Admin API Authentication

Every admin route but `/health` takes a credential: the configured `auth_token`,
a token the proxy generates at each start when none is configured (written to
`generated_token_path`, readable by the proxy's user alone, never logged, and
different after every restart), or the client certificate under
`require_mtls`; `hmac_secret` adds a signature to every request. The metrics
routes also take `metrics_token`, unsigned, which authorises nothing else: for
a scraper that cannot sign.
`allowed_ips` filters addresses before any of that and is not authentication.
The details are under [Admin API Authentication](#admin-api-authentication-1).

```toml
[admin]
enabled = true                 # off by default
bind_address = "127.0.0.1"
port = 8081                    # the default
allowed_ips = ["127.0.0.1", "::1"]
# At least 32 characters: openssl rand -base64 48
auth_token = "your-random-token-here"
# require_loopback = true  ← default: aborts startup when bind_address is non-loopback
```

**Loopback enforcement (`require_loopback`):** By default the proxy refuses to start when the
admin `bind_address` resolves to a non-loopback interface, because all admin traffic — including
the Bearer token — is plain HTTP. To intentionally expose the admin API on a non-loopback address
(e.g. behind a TLS-terminating SSH tunnel), set:

```toml
[admin]
bind_address = "0.0.0.0"
require_loopback = false  # explicitly acknowledge the risk
```

### Version-Controlled Configuration

**Never commit your production `config/proxy-config.toml` to version control** — it contains
secrets (auth token, ACME email), real infrastructure topology, and backend addresses.

Use `config/example-config.toml` as the template:

```bash
cp config/example-config.toml config/proxy-config.toml
# Fill in real values; proxy-config.toml is in .gitignore
```


## Security

### All Security Features

- [x] TLS 1.3 minimum by default (configurable via `min_version`; applies to both TCP/TLS via OpenSSL 3.5+ and QUIC/HTTP3 via rustls)
- [x] Full security headers (HSTS, COEP, COOP, CORP, etc.)
- [x] Server identity hidden (custom branding)
- [x] X-Forwarded-For header support
- [x] Rate limiting (per-IP token bucket with burst handling; multi-dimensional composite keys)
- [x] DoS protection (connection limits, body size limit, request validation, auto-blocking)
- [x] Request size limits (413/431 responses); chunked body size enforced (Transfer-Encoding bypass closed)
- [x] GeoIP blocking (MaxMind DB integration)
- [x] JA3/JA4 TLS fingerprinting (browser/bot/malware detection)
- [x] JA3/JA4 replay detection (one non-browser fingerprint from many client networks in a window)
- [x] JA3/JA4 drift detection (one client network rotating its fingerprint)
- [x] Circuit breaker (backend protection; per-backend failure threshold and half-open delay overrides)
- [x] Per-backend retry (configurable count, exponential backoff, retry-on conditions)
- [x] IP blocking (manual + auto with expiration; DB-synced blocklists)
- [x] Compression (Brotli, Zstd, Gzip, Deflate)
- [x] Early Hints (103) support
- [x] Priority Hints (RFC 9218)
- [x] Request Coalescing (dedupe identical requests)
- [x] PQC hybrid key exchange (X25519MLKEM768 — NIST FIPS 203)
- [x] PQC downgrade detection (block/log/allow when classical-only TLS negotiated)
- [x] 0-RTT replay protection (nonce store with strict/session/none modes; window configurable)
- [x] Background cleanup (auto-expire blocked IPs)
- [x] SSRF protection (link-local backend rejection, RFC1918 warning, WAF SSRF pattern set)
- [x] WAF (pattern-based injection and traversal detection: SQLi, XSS, path traversal, NoSQLi, SSRF, CMDi, XXE, deserialization; covers OWASP A01/A03/A08/A10; detect/block modes; custom patterns)
- [x] Structured audit logging (async JSON — admin actions, auth failures, WAF events, rate limits, PQC downgrades, config reloads, JA3 replay/drift)
- [x] Admin router tier split (public /health vs. authenticated /metrics, /reload, etc.)
- [x] Admin token auth (ephemeral if not configured; constant-time comparison; per-IP + global brute-force lockout with exponential back-off)
- [x] JWT rate limiting with HMAC-SHA256 signature verification (no unsigned sub claim trust)
- [x] Configurable JWT algorithms (default HS256; non-HMAC rejected — prevents algorithm-confusion attacks)
- [x] Exponential back-off on global auth cooldown (5 min base, up to 30 min)
- [x] ACME/OCSP endpoint rate limiting (/acme/renew 1-hour cooldown; /ocsp/refresh 5-min cooldown)
- [x] Certificate Transparency — new ACME certs submitted to CT logs after issuance
- [x] ACME domain path sanitization — RFC 1035 validation before any certs_path join
- [x] QUIC connection migration (configurable enable/disable via `enable_quic_migration`)
- [x] WebTransport per-origin session rate limiting (max sessions, streams, datagrams/sec)
- [x] Per-route security policy (mTLS, JA3 and JA4 allowlists, rate limit override, WAF mode, 0-RTT control)
- [x] Config conflict validation at startup and hot-reload (PQC+passthrough, 0-RTT without replay protection, mTLS without CA cert)
- [x] Environment config overlay (`--env <name>` merges `config.<name>.toml` over base)
- [x] Config schema versioning (warns on absent version; errors on future version)
- [x] Admin API non-loopback warning (WARN when bind_address is not loopback)
- [x] `[admin] require_mtls = true` serves the admin API over TLS 1.3 with a required client certificate (it used to be a hard startup error, because the listener had no TLS)
- [x] Backend topology not disclosed in logs (resolved host:port pairs removed from startup output)
- [x] Loopback-only trust for `is_trusted_ip()` (RFC1918 not trusted by default — closes XFF bypass)
- [x] Graceful shutdown drain polling (100 ms poll loop exits when connections reach zero — no fixed sleep)
- [x] OpenSSL binary path validation (must be absolute, pointing to a regular file)
- [x] Log injection prevention (newlines and control characters stripped from all user-controlled log fields)
- [x] Backend certificates always verified (`tls_skip_verify` refused; pin with `tls_cert`)
- [x] `unsafe_code = deny` crate-wide; only the modules at a C or kernel boundary (OpenSSL, mimalloc, inherited sockets, socket options) allow it, and `clippy::undocumented_unsafe_blocks = deny` makes every unsafe block and impl state why it is sound in a `SAFETY` comment
- [x] Panic prevention (no production-path unwrap(); ok_or/? throughout)
- [x] Memory exhaustion prevention: every table a client can add to (addresses, fingerprints, cookies, paths, replay nonces) has a ceiling enforced where entries are made, swept for room at most once every few seconds when full, so neither memory nor the work per request follows the number of distinct values clients send
- [x] ReDoS prevention (regex patterns size-limited)
- [x] [SECURITY.md](../SECURITY.md): private vulnerability reporting, and an advisory with each fix

### mTLS Configuration

Whether a client is asked for a certificate is decided once from the
configuration and applied on every listener — HTTP/1.1, HTTP/2 and HTTP/3,
whichever TLS stack serves them:

- **`require_client_cert = true`** — every client must present one; the
  handshake fails without it.
- **A route that needs one** — `internal = true`, or
  `[routes.security] mtls_required = true` on any route — with no global
  requirement: the listeners ask for a certificate, a client may still finish
  the handshake without one, and the route answers it `401`. Other routes are
  unaffected, and no client is asked when no route needs a certificate, so
  browsers are not shown a certificate picker for nothing.
- **Neither** — not asked.

Both of the first two need `ca_cert_path`; the proxy refuses to start without
it rather than accept any publicly issued certificate. The route gate reads
`x-client-cert`, which only the accept loop sets — any copy a client sends is
stripped on every listener.

```toml
[tls]
ca_cert_path = "/etc/pqcrypta/client-ca.pem"
require_client_cert = true          # every client, every route
# ...or leave it false and mark the routes that need one:

[[routes]]
name = "internal-api"
internal = true                     # mTLS by default; opt out with [routes.security] mtls_required = false
```

The admin API takes the same protection on its own listener. With
`require_mtls = true` it serves TLS 1.3 only, prefers the hybrid groups, and
requires a client certificate issued by `client_ca_path` (default:
`tls.ca_cert_path`); the certificate is then the credential, and `auth_token`
is still checked when set. Because the listener is encrypted and
authenticated, `require_loopback` no longer applies to it, and in
`zero_trust_mode` a required client certificate satisfies the admin
proof-of-possession requirement as `hmac_secret` does.

```toml
[admin]
enabled = true
bind_address = "10.0.0.5"           # reachable from the management network
port = 8081
require_mtls = true
client_ca_path = "/etc/pqcrypta/admin-ca.pem"
# tls_cert_path / tls_key_path default to [tls] cert_path / key_path
```

## Admin API Authentication

The admin API is off unless `[admin] enabled = true`. It listens on `127.0.0.1:8081` by
default and speaks plain HTTP, so it refuses to start on a non-loopback `bind_address` unless
`require_loopback = false` or `require_mtls` makes it TLS with client certificates. Every route
but `/health` passes, in order:

1. **The address filter** (`allowed_ips`): a request from an address not listed is refused 403.
   It decides who may try; it authenticates no one.
2. **A credential**, one of:
   - **The bearer token** (`auth_token`, at least 32 characters), compared in constant time. A
     correct token is never throttled.
   - **With no `auth_token` configured**, a 48-character token the proxy generates at each start
     and prints to standard error (not to the log, so a log pipeline does not carry it), with the
     `auth_token = "…"` line that would keep it. It changes at every restart, so anything that
     calls the API unattended needs `auth_token` set. There is no unauthenticated mode.
   - **Under mTLS** (`require_mtls = true` with `client_ca_path`; `tls_cert_path` and
     `tls_key_path` default to `[tls]`'s), the client certificate: a token is still checked when
     one is configured, and none is generated.
3. **Proof of possession** (optional, `hmac_secret`; in `zero_trust_mode`, this or mTLS is
   required): each request also carries
   `X-Admin-Signature`, the HMAC-SHA256 of `METHOD\nPATH_AND_QUERY\nTIMESTAMP\nNONCE\nBODY_SHA256`
   (the body's SHA-256 in hex, of no bytes when there is none, so a body cannot be changed either), with
   `X-Admin-Timestamp` (within ±300 s) and `X-Admin-Nonce` (each accepted once), so a token taken
   from one request cannot be replayed.

Startup refuses an `allowed_ips` that is not loopback-only when no `auth_token` is configured: a
token generated per start is not one a remote caller can hold across restarts.

```toml
[admin]
enabled = true
bind_address = "127.0.0.1"
port = 8081
auth_token = "your-strong-secret-token-at-least-32-chars"
allowed_ips = ["127.0.0.1", "::1"]
# hmac_secret = "…"            # optional: per-request signatures
# metrics_token = "…"          # optional: reads /metrics, /metrics/json, /metrics/errors, /metrics/paths alone, unsigned
# require_mtls = true          # optional: client certificates (tls_cert_path, tls_key_path, client_ca_path)
```

**Token requirements:**
- Minimum **32 characters** — the proxy rejects a shorter `auth_token`, `admin.hmac_secret`, `admin.metrics_token` or route `security.hmac_secret` at startup, and a `metrics_token` that is the `auth_token`. Generate one with `openssl rand -base64 48`.
- Token comparison uses constant-time equality to prevent timing side-channel attacks.

**Brute-force protection:**
- **Per-IP:** 10 failures per 60-second window triggers a `429 Too Many Requests` lockout for that IP.
- **Distributed (F-08):** 50 total failures across all IPs triggers a global cooldown of **5 minutes**
  (base). Each successive trigger doubles the cooldown (5 min → 10 min → 20 min → 30 min max).
  Resets to 0 on a successful authentication. This catches distributed attacks where each source IP
  stays below the per-IP threshold.
- **Endpoint cooldowns (F-14):** `/acme/renew` is limited to once per hour; `/ocsp/refresh` to once
  per 5 minutes to prevent inadvertent CA rate-limit exhaustion.

## JWT Rate Limiting

Per-subject JWT rate limiting verifies the token's HMAC-SHA256 signature before trusting the `sub` claim. Configure a shared signing secret that matches the upstream token issuer:

```toml
[advanced_rate_limiting]
jwt_secret = "your-hmac-sha256-secret-at-least-32-bytes"
jwt_algorithms = ["HS256"]

[advanced_rate_limiting.key_strategy]
order = ["jwt_subject", "source_ip"]
```

Without `jwt_secret`, the `jwt_subject` strategy is disabled and falls back to the next configured key strategy.

**Algorithm restriction (F-10):** By default only `HS256` is accepted. To allow additional HMAC variants:

```toml
[advanced_rate_limiting]
jwt_secret = "your-hmac-sha256-secret-at-least-32-bytes"
jwt_algorithms = ["HS256"]   # Only HS256/HS384/HS512 are valid; non-HMAC strings are rejected
```

## Backend TLS Verification

A backend's certificate is always verified: the native roots, plus `tls_cert`,
which is either the CA that issued the backend's certificate or the backend's
own certificate when it is self-signed (pinned as its trust anchor). There is
no way to turn verification off; a configuration that sets `tls_skip_verify`
is refused at load with that advice.

```toml
[backends.dev-backend]
name = "dev-backend"
type = "http1"
tls_mode = "reencrypt"
address = "localhost:8443"
tls_cert = "/etc/pqcrypta/dev-backend.crt"   # its self-signed certificate
```

## 0-RTT Early Data

0-RTT (TLS 1.3 early data) is **disabled by default**. When enabled it works on every listener, TCP and QUIC: session tickets allow early data, and a request that arrives in it is served **before the handshake completes**, its response leaving as 0.5-RTT data. Waiting for the handshake would answer at the moment a 1-RTT connection does, which is no saving at all.

```toml
[tls]
enable_0rtt = true
# Methods safe for 0-RTT forwarding (idempotent, no side effects)
zero_rtt_safe_methods = ["GET", "HEAD"]
# Early data a TCP ticket allows (QUIC tickets always carry 0xffffffff, RFC 9001 §4.6.1)
zero_rtt_max_early_data = 16384
# "strict": refuse a repeated ClientHello; "session": each ticket carries early data once
zero_rtt_replay_protection = "strict"
zero_rtt_nonce_window_secs = 60
```

**What counts as early.** A request is early when it is dispatched before the client's Finished has been verified. That is the property replay turns on: an attacker can re-send a recorded ClientHello and its early data, but never the Finished, so everything a replayed connection dispatches is early. On TCP the OpenSSL listeners read early data with `SSL_read_early_data` and the rustls listeners through a driver of their own (tokio-rustls completes a server handshake before returning); on QUIC each request stream reports whether it arrived in 0-RTT. Replay protection runs on the ClientHello before any handshake work, on both TCP stacks; OpenSSL adds its own single-use tickets when early data is on.

### Per-route enforcement (RFC 8470)

Every route has an `allow_0rtt` flag that defaults to `false`. When a request arrives as TLS 1.3 early data on a route where `allow_0rtt = false`, the proxy responds with **425 Too Early** and does not forward the request to the backend. This prevents replay attacks on non-idempotent operations (POST, PUT, DELETE, PATCH, etc.).

Routes that serve purely idempotent, replay-safe content can opt in explicitly:

```toml
[[routes]]
name = "static-assets"
host = "cdn.example.com"
path_prefix = "/static/"
backend = "cdn"
allow_0rtt = true   # safe: static files, no side effects
```

```toml
[[routes]]
name = "api"
host = "api.example.com"
path_prefix = "/"
backend = "api"
# allow_0rtt = false  ← default; early-data requests receive 425 Too Early
```

A request that is forwarded while early carries **`Early-Data: 1`** to the backend (RFC 8470 §5.1), so an origin that cannot tolerate replay can answer 425 itself.

The `x-tls-early-data` header used internally to propagate the early-data flag is stripped from all incoming requests before being set by the accept loop, and is removed from every outgoing backend request, so it cannot be forged by clients or leaked to backends.
