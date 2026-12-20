# Configuration guide

Every section of the configuration file, with examples. The generated key-by-key reference is CONFIG.md. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Configuration

### Minimal Configuration

```toml
# /etc/pqcrypta/proxy-config.toml

[server]
bind_address = "0.0.0.0"           # "[::]" for dual-stack; enable_ipv6 = false downgrades it to IPv4
udp_port = 443
additional_ports = [4433, 4434]
worker_threads = 0                  # 0 = one per CPU core; read before the Tokio runtime is built
max_concurrent_multipath_paths = 4  # multipath QUIC (RFC 10069); 1 = single-path, 0 = never negotiated

[tls]
cert_path = "/etc/letsencrypt/live/example.com/fullchain.pem"
key_path = "/etc/letsencrypt/live/example.com/privkey.pem"
ocsp_stapling = true                # must be true AND [ocsp].enabled for stapling to run
pqc_session_tickets = true          # without this, no TLS 1.3 tickets are issued at all
session_ticket_lifetime_secs = 43200
certificate_compression = "auto"    # RFC 8879; "auto" (default) or "off"; restart to apply

[http_redirect]
enabled = true
port = 80

# Backend: Apache on port 8080
[backends.apache]
name = "apache"
type = "http1"
address = "127.0.0.1:8080"
tls_mode = "terminate"

# Backend: Rust API on port 3003
[backends.api]
name = "api"
type = "http1"
address = "127.0.0.1:3003"
tls_mode = "terminate"

# Route: api.example.com → API backend
[[routes]]
name = "api-route"
host = "api.example.com"
path_prefix = "/"
backend = "api"
forward_client_identity = true
priority = 100

# Route: example.com → Apache backend
[[routes]]
name = "main-site"
host = "example.com"
path_prefix = "/"
backend = "apache"
forward_client_identity = true
priority = 100
```

### Security Configuration

```toml
[security]
dos_protection = true
blocked_ips = []
geoip_db_path = "/var/lib/pqcrypta-proxy/geoip/GeoLite2-City.mmdb"
blocked_countries = ["CN", "RU", "KP"]

# Rate limits live in [rate_limiting], not under [security]; the auto-block
# thresholds that react to them are [security] keys.
[rate_limiting]
requests_per_second = 100
burst_size = 200

[circuit_breaker]                   # top-level, not under [security]
failure_threshold = 5
success_threshold = 2
half_open_delay_secs = 30           # open -> half-open after this long
```

### Advanced Rate Limiting Configuration

The advanced rate limiter provides multi-dimensional rate limiting inspired by Cloudflare, Envoy, HAProxy, and ML research. It solves the corporate NAT problem where many users share one gateway IP.

```toml
# Basic layer: request rate and, separately, how fast an IP may OPEN connections.
# max_connections_per_ip caps concurrency; a client that opens and closes as fast
# as it can never trips a concurrency cap, which is what connection_rate_limit is for.
# A connection counts once (by its source port) however many requests it carries,
# so a page load multiplexed over one HTTP/2 or HTTP/3 connection is one connection.
[rate_limiting]
enabled = true
requests_per_second = 100
burst_size = 50
connection_rate_limit = true
connections_per_second = 50

[advanced_rate_limiting]
enabled = true
ipv6_subnet_bits = 64               # group /64 subnets so a single host cannot rotate addresses
trusted_proxies = ["10.0.0.10"]        # the proxies in front of this one; none by default

# Key resolution: a table, not a string. The first entry that can be derived
# from the request wins; `fallback` applies when none can.
[advanced_rate_limiting.key_strategy]
order = ["api_key", "jwt_subject", "ja3_fingerprint", "real_ip", "source_ip"]
fallback = "source_ip"
use_composite = false

[advanced_rate_limiting.global_limits]
requests_per_second = 10000
burst_size = 2000

[advanced_rate_limiting.global_limits.per_ip]
requests_per_second = 100
burst_size = 200
requests_per_minute = 1000
requests_per_hour = 10000

[advanced_rate_limiting.global_limits.per_fingerprint]
requests_per_second = 500
burst_size = 100

[advanced_rate_limiting.global_limits.per_api_key]
requests_per_second = 50
burst_size = 100

[advanced_rate_limiting.global_limits.per_composite]
requests_per_second = 200
burst_size = 50

# Adaptive anomaly detection
[advanced_rate_limiting.adaptive]
enabled = true
baseline_window_secs = 3600         # window used to profile normal traffic
sensitivity = 0.7                   # 0.0 = laxest, 1.0 = strictest; 0.7 == raw multiplier
auto_adjust = true                  # tighten each key's limits toward its own baseline
min_samples = 1000                  # samples required before adaptive limiting acts
std_dev_multiplier = 3.0            # requests > mean + N*stddev counts as an anomaly

# A per-route limit holds the paths its pattern matches (a prefix, or a regex
# starting with ^); without a pattern, the route its name names. Each carries
# its own [.limits] table.
[advanced_rate_limiting.route_limits.login]
pattern = "/api/method/login"

[advanced_rate_limiting.route_limits.login.limits]
requests_per_second = 2
burst_size = 5
requests_per_minute = 20
requests_per_hour = 100
```

**Key Features:**
- **Composite Keys**: Combine IP + JA3 fingerprint + path for fine-grained limiting
- **JA3/JA4 Fingerprinting**: Identify clients behind NAT by TLS handshake signature, on TCP and QUIC alike
- **JWT Subject Extraction**: Rate limit by authenticated user, not just IP
- **X-Forwarded-For Trust Chain**: `trusted_proxies` lists the hops whose XFF header is honoured when deriving the client IP. The list is empty by default: name only your own proxies, because any address on it can say where a request came from
- **IPv6 Subnet Grouping**: `ipv6_subnet_bits` groups /64 subnets to prevent per-host evasion
- **Adaptive Baseline**: each key's request rate, sampled once a second, as a mean and standard deviation that weigh older samples less (a sample `baseline_window_secs` old weighs 1/e), so the baseline follows traffic that changes; a rate beyond `std_dev_multiplier` standard deviations is anomalous. A reload that changes the limits applies to every key at once
- **Layered Limits**: Global → Route → Client hierarchy for defense in depth

#### Adaptive: `sensitivity` and `auto_adjust`

A request is anomalous once its rate exceeds `mean + k * stddev` for its key.
`std_dev_multiplier` is the raw `k`; **`sensitivity`** is the same control
expressed the way an operator thinks about it, and the two compose rather than
compete. The scale is **anchored at the default 0.7**, which yields exactly
`std_dev_multiplier` — so a deployment that leaves `sensitivity` alone behaves
identically to one that had never heard of it:

| `sensitivity` | effective `k` at the 3.0 default | effect |
|---|---|---|
| 0.0 | 10.0 | only gross outliers |
| 0.7 | 3.0 | the default, unchanged |
| 1.0 | 0.25 | floored — maximum sensitivity still needs a real deviation |

**`auto_adjust`** tightens each key's `requests_per_minute` and
`requests_per_hour` toward that key's own learned threshold. The configured
limits are necessarily sized for the busiest plausible caller, so without it
every quiet key carries the loudest key's headroom: an account that normally
makes 5 requests a minute may make 3,000 before anything objects, which is all
the room a credential-stuffing run needs.

Adjustment is **one-directional and bounded**. The configured limit is a ceiling
that is never exceeded and `burst_size` is the floor, so a nearly-idle key
cannot be tightened into limiting its own first legitimate burst. Nothing
happens at all until the key's baseline reaches `min_samples` — a new key is not
throttled for being new. The per-second token bucket is deliberately untouched:
its quota is fixed when the bucket is built, and per-second bursts are what
`burst_size` and the anomaly detector already answer.

### Distributed Rate Limiting (Redis)

By default all rate limit state lives in per-process memory (DashMap). Each proxy instance counts independently, so in a multi-instance deployment one client can consume their full quota on every node.

Enabling the Redis backend makes all per-key counters shared across every instance. The global token bucket stays in-process (one per node, for local DDoS protection); per-IP, per-fingerprint, per-API-key, and per-composite sliding windows move to Redis using atomic Lua scripts.

```toml
[advanced_rate_limiting.redis]
url                  = "unix:///run/redis/redis-server.sock"   # or redis://, rediss:// for a remote one
key_prefix           = "pqcp"          # Namespace prefix for all Redis keys
connect_timeout_ms   = 2000            # Abort connection attempt after 2 s
command_timeout_ms   = 50             # Per-command timeout; on timeout → silent local fallback
distribute_per_second = true           # Include per-second window in Redis (recommended)
```

**Per-key limit tunables** (all keys in `[advanced_rate_limiting.global_limits.*]`):

```toml
[advanced_rate_limiting.global_limits.per_api_key]
requests_per_second = 500
burst_size          = 250
requests_per_minute = 15000
requests_per_hour   = 250000

[advanced_rate_limiting.global_limits.per_composite]
requests_per_second = 200
burst_size          = 100
requests_per_minute = 6000
requests_per_hour   = 100000
```

**How it works (HTTP/1.1, HTTP/2 via TCP and HTTP/3 via QUIC):**

```
Request arrives on any path
  │
  ├─ [QUIC/HTTP3 only] Simple per-IP SecurityState governor + auto-block
  │   (fast in-process check; increments suspicious_patterns counter and
  │   auto-blocks repeat offenders — runs before the advanced limiter)
  │
  ├─ Advanced rate limiter (ALL paths: TCP HTTP/1.1 + HTTP/2 + QUIC HTTP/3)
  │     │
  │     ├─ Global token-bucket (IN-MEMORY — per-node DDoS protection)
  │     │
  │     ├─ Resolve key (IP / API key / JA3 / JWT / composite)
  │     │
  │     ├─ Redis available?
  │     │    YES → one atomic Lua check, on the Redis server's clock:
  │     │          token bucket     (per-second)
  │     │          rolling window   (per-minute, 12 buckets of 5 s)
  │     │          rolling window   (per-hour,   60 buckets of 1 min)
  │     │          ── no answer → counted on this node, sent to Redis when it returns ──
  │     │    NO  → local DashMap bucket (original behaviour)
  │     │
  │     └─ Adaptive anomaly detection (always local, per-node)
```

**Rolling windows**: the per-minute and per-hour limits sum every bucket the window overlaps, here and in Redis, so no span the length of the window holds more than the limit, including across a minute or hour boundary. A request gives its place back within one bucket of leaving the window (5 s for the minute, 1 min for the hour). A refused request is not counted, and a request is counted in all of a key's limits or in none.

**Graceful fallback**: if Redis is unreachable or a command exceeds `command_timeout_ms`, the request is counted once on this node, whose windows already hold what the client has used here. No error is returned to the client. After a failure Redis is left alone for 250 ms, growing to 5 s, so requests do not wait for it during an outage; then one request tries it. When Redis answers again, each key's next request adds what this node admitted in the meantime. A proxy that starts before Redis keeps trying to connect.

**Admin API** reports `redis_connected: true/false` in the rate limiter stats snapshot so you can verify the connection is live.

**Least privilege.** A Redis on the same host is best reached on its Unix socket alone (`port 0`, `unixsocket`, `unixsocketperm 770`), with the proxy's account in Redis's group: no other local process can then touch the counters. The proxy needs only these commands, its Lua script's included (Redis checks a script's commands against the caller's ACL), on its own `key_prefix` (`rate_limiter::REDIS_COMMANDS`; a test runs the limiter against a Redis held to exactly them):

```
user default reset on nopass ~pqcp:* +evalsha +eval +script|load +hdel +hgetall +hincrby +hmget +hset +pexpire +time
```

**No Redis = zero behaviour change.** The `[advanced_rate_limiting.redis]` section is optional. Omitting it leaves the proxy running exactly as before with in-memory limiting.

### WAF Configuration

```toml
[waf]
enabled = true
mode = "block"          # "detect" logs only; "block" returns 403
anomaly_threshold = 5   # score at which a request is blocked

# Detection categories
sqli = true             # SQL injection patterns
xss = true              # Cross-site scripting patterns
path_traversal = true   # Traversal and path confusion (../, ..;/, %2e%2e, overlong UTF-8)
nosqli = true           # NoSQL injection ($where, $gt, $regex, etc.)
ssrf = true            # SSRF (metadata IPs Critical; loopback spellings Info — no FP on prose)
cmd_injection = true    # OS command injection, ${IFS}, reverse shells
xxe = true              # XML external entity injection
deserialization = true  # Java/PHP/Python object injection, incl. byte signatures
jndi = true             # JNDI/Log4Shell, OGNL, SpEL expression injection
ssti = true             # Server-side template injection (Jinja, Twig, ERB)
file_inclusion = true   # php://, expect://, phar://, data:// stream wrappers
crlf_injection = true   # Response splitting (URL and headers only)
proto_pollution = true  # __proto__, constructor.prototype
graphql = false         # Schema introspection — off, legitimate for public schemas
request_anomaly = true  # Request smuggling, header injection, diagnostic methods
scanner_probe = true    # Reconnaissance probe paths (.git, .env, wp-login, …)
decoys = false          # Answer a refused secrets probe with a canary decoy (ai_signals.rs)
block_scanner_uas = true

# Inspection surface
scan_json_body = true         # Scan bodies, decoding JSON string escapes
max_body_scan_bytes = 0       # How much of a body is inspected: 0 = all of it (default)
scan_all_headers = true       # Every header except negotiation/cache/hints/credentials
max_header_scan_bytes = 8192  # Max bytes of any single header value
max_header_count = 80         # Header count above which a request is anomalous
max_decode_passes = 3         # Percent-decode passes before matching

custom_patterns = [
    "(?i)\\bmy-banned-keyword\\b",
]
```

**Anomaly scoring.** A rule match contributes its severity's score — Low 3,
Medium 5, High 8, Critical 10 — and the request is blocked once the total
reaches `anomaly_threshold`. At the default of 5 any single Medium-or-higher
rule blocks on its own, while two Low-severity signals must agree. Low is where
genuinely ambiguous patterns live: `localhost` in a URL parameter, a bare
`exec(`, a backtick pair. Raise the threshold to demand more corroboration,
lower it to act on single weak signals. A match below the threshold is still
counted in the per-rule metrics, so a rule can be evaluated before it is trusted
to block.

**The OWASP Core Rule Set (`[waf.crs]`).** Beside the native rules, the proxy
can run CRS itself: the rule set ModSecurity and Coraza run, executed by a
pure-Rust SecLang engine (`vendor/zentinel-modsec`, with libinjection behind
`@detectSQLi` and `@detectXSS`; `vendor/zentinel-modsec/VENDOR.md`). No C, no
module, no sidecar. A request's head runs CRS's phase 1 as it is read; phase 2,
where most of CRS's attack rules are, runs with the body, decoded as the native
rules decode it, or without one. A body the proxy holds only in part
(`max_body_scan_bytes`) is not given to CRS, which would refuse it as
unparsable; the native rules scan the part there is. CRS decides by its own
anomaly score, and its verdict joins the native one: a request the native rules
block stays blocked, and one CRS denies is blocked when `mode = "block"` and
the route's WAF mode blocks, and reported in `"detect"`. Either way it is named
`crs:<rule>+<rule>` by the CRS rules that scored it, counted per rule in the
WAF metrics, and shown by the admin explain endpoint.

```toml
[waf.crs]
enabled = true
mode = "detect"                         # "block" once the site's exclusions are written
entry = "/etc/pqcrypta/crs/main.conf"   # SecRuleEngine On, then Include crs-setup.conf, rules/*.conf, exclusions
```

The entry file is SecLang: paranoia level, anomaly thresholds, allowed methods
and the site's exclusions are CRS's own settings, made there. A configuration
whose rule set does not load is refused at `--validate` and at reload; a
reload keeps the loaded rule set when none of its files changed, and loads it
again when one did. With `--watch-config`, a change in the entry's directory
(an exclusion edited, the `rules` link renamed to a new release) is itself a
reload.
`tests/crs_regression.rs` measures both engines against CRS's own regression
suite (`scripts/crs-cases.py` turns its go-ftw tests into cases): on CRS
4.30, blocking at paranoia level 1, of the 2,290 level-1 attack cases aimed at
a request (the response-phase ones aside) the native rules block 18.7% and
CRS 97.9%. The engine itself is held to that corpus case by case:
`vendor/zentinel-modsec/tests/crs_conformance.rs` replays every stage of it as
go-ftw sends them, through the HTTP framing of Apache, its reference server,
and all 5,225 pass with none skipped (`vendor/zentinel-modsec/VENDOR.md`).
CRS runs each of its rules over every argument a body holds, so a body CRS
reads is inspected with its worker thread handed to the runtime's other tasks
from 16 KiB (the native rules alone, from 1 MiB), and the connections that
worker serves are not held while it reads.

**Rule identifiers.** Every rule has a stable identifier of the form
`PQW-<CATEGORY>-<NNN>`, and verdicts are reported as `category:identifier` —
`bad-bot-ua:PQW-BOT-001`, `sqli:PQW-SQLI-011`. Identifiers are stable across
pattern edits and across category toggles: switching a category off keeps its
rules' metric series in place rather than renumbering everything after them.

**Decoding.** Inputs are matched raw and in every decoded form: percent-decoding
is applied repeatedly to a fixpoint (`max_decode_passes`), plus form decoding
(`+` → space), HTML character references (`&#x3c;`), JSON string escapes
(`\u003c`), IIS-style `%uXXXX` escapes, and Unicode fullwidth folding
(`\uff1cscript\uff1e` → `<script>`). A rule that matches several decoded forms of the same input counts
once. Bodies are decoded lossily and are always inspected, whether or not they
are valid UTF-8; binary bodies are additionally matched against byte signatures
(Java serialisation header, Python pickle opcodes) that no textual decoding
could preserve.

**Transport parity.** The WAF runs identically over HTTP/1.1, HTTP/2, HTTP/3
and WebTransport. The TCP and QUIC/h3 handlers both call the one
`SecurityState::evaluate` (and `inspect_body` once the body is buffered), so
path, query, header and **body** inspection are the same on every transport; a
regression corpus is run over both `--transport auto` (h1/h2) and
`--transport h3` to prove that parity, not assume it. WebTransport stream and
datagram payloads are proxied to the same backends as HTTP requests, so they run
through the same `inspect_body` before reaching a backend — a WebTransport
session is not an uninspected path to `/encrypt` and friends.

**Compressed bodies.** A request body with a content coding (`gzip`, `deflate`,
`br`, `zstd`, or several applied in turn) is decoded at the proxy, held to
`security.max_request_size` and the body memory budget, scanned decoded, and
**forwarded decoded** without its `Content-Encoding`: what the WAF reads is
exactly what the backend receives, so bytes after a compressed stream cannot
reach a backend unread. A body that does not decode is refused 400, one that
decodes past the limit 413, and a coding the proxy cannot read 415 with the
codings it reads in `Accept-Encoding`. `waf.decode_compressed_body = false`
leaves coded bodies as they came. The raw compressed bytes are never
text-scanned (they trip binary-ish rules), only matched against the binary
deserialization signatures.

**Request anomalies.** `request_anomaly` covers what no regex can express:
conflicting `Content-Length` headers and `Content-Length` beside
`Transfer-Encoding` (request smuggling), transfer codings other than `chunked`,
control characters in header values, `TRACE`/`TRACK`/`DEBUG`, excessive header
counts, and a `Host` containing a path, space or userinfo marker. On HTTP/1.1
the first three never reach the WAF: the parser (the vendored hyper) answers
400 to a request with two different lengths, a coding other than `chunked`,
or both `Content-Length` and `Transfer-Encoding` (RFC 9112 section 6.1 lets a
server refuse it, and no conforming client sends both); the rules hold them
wherever headers reach the WAF otherwise.

**Per-path exclusions.** Tune a false positive without switching a category off
site-wide, on one site of the many a node may serve:

```toml
[[waf.exclusions]]
path = "^/regex/"          # regex matched against the request path
categories = ["xss"]       # whole categories to suppress

[[waf.exclusions]]
path = "^/api/graphql"
rules = ["PQW-NOSQL-001"]  # or individual rule identifiers

[[waf.exclusions]]
path = "^/encrypt$"
host = "^api\\.example\\.com$"   # only on this host (authority or Host, no port)
categories = ["sqli", "xss"]
```

An exclusion without `host` applies on every host. One whose `host` does not
compile applies nowhere.

With `args`, an exclusion is scoped to query arguments: its rules and
categories are lifted from those arguments' values alone, and the path, every
other argument, the headers and the body are still read by every rule. It is
for a search over attacks, where people look up `/etc/passwd` and `' OR 1=1`,
and the application matches the value with bound parameters and prints it
escaped, never opening, fetching or running it:

```toml
[[waf.exclusions]]
path = "^/bot-threat/events$"
host = "^api\\.example\\.com$"
args = ["q"]                     # this argument's value alone
categories = ["path-traversal", "sqli", "xss"]
```

The Core Rule Set's own exclusions do the same in SecLang
(`ctl:ruleRemoveTargetByTag=attack-lfi;ARGS:q`), in the file the CRS entry
includes.

**Metrics.** The Prometheus endpoint exports `pqcrypta_waf_requests_total`,
`pqcrypta_waf_allowed_total`, `pqcrypta_waf_blocked_total`,
`pqcrypta_waf_detected_total`, and `pqcrypta_waf_rule_hits_total` labelled by
`rule`, `category` and `severity`. Only rules that have actually matched are
emitted, so the series count tracks the traffic this node sees rather than the
full rule table.

`block_scanner_uas` matches against a built-in regex set covering common attack tools. It operates independently from path/payload pattern matching — a request can be blocked purely by its User-Agent even if the body is clean. Disable per-route via `waf_mode = "detect"` if you need to allow scanner tools from specific paths (e.g., an internal security tooling endpoint).

The scanner-UA check also matches the default `curl/N` and `Wget/N` User-Agents, which are the expected clients for artefacts a site publishes for programmatic access (install scripts, datasets, certificate chains). `scanner_ua_exempt_paths` in `[waf]` lists paths exempt from it altogether as regular expressions over the lowercased path; injection and path-traversal scanning still runs on them. The default covers only files that exist for tools by convention (`/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/.well-known/`); a site adds its own, and setting the key replaces the default, so list those too. An invalid pattern is refused at load.

```toml
[waf]
scanner_ua_exempt_paths = ['^/robots\.txt$', '^/sitemap\.xml$', '^/\.well-known/']
```

`programmatic_client_paths` in `[waf]` is the narrower list for downloads and APIs: on those paths curl, Wget, python-requests, python-urllib, Go, Java and a missing User-Agent pass, and attack tools, scrapers and headless browsers are still refused. `scanner_ua_exempt_paths` lifts every user-agent rule, which files read by every kind of crawler need (robots.txt, `/.well-known/`) and a download does not.

```toml
[waf]
programmatic_client_paths = ['^/downloads/', '^/api/dataset\.json$']
```

A verified crawler's own address skips the user-agent rules too: one inside a range its operator publishes (Google, Bing, Apple, DuckDuckGo, OpenAI, Perplexity, Anthropic, Mistral AI, Amazon, Ahrefs, Common Crawl; fetched every six hours), or proven by an earlier request that named the crawler and passed its DNS check. Search engines render pages in a headless browser from those addresses, and the renderer's User-Agent names no crawler (Bing's sends `HeadlessChrome/...`), so without this the beacons a rendered page fires were refused as a scraper's. Injection, traversal and the other attack rules still run on every request from them.

A client that wears a crawler's name but runs on the person's own machine is neither verified nor taken for a spoofer: no list its operator publishes covers the machines it runs on. Claude Code fetches with `Claude-User (claude-code/<version>; ...)` from wherever it runs, so that name from an address off Anthropic's list is unverifiable, and the request records no impersonation (`CLIENT_TOKENS` in `crawler_verify.rs`). The mark lifts only the address check of that one name; every other rule applies.

A crawler's name its operator refutes is a lie about who sends the request, and where the route's WAF blocks, the request is refused under the rule `ai-crawler-spoof:<family>`, logged and counted like any other WAF block (`refuse_refuted_crawler_names` in `[security]`, on by default). Refuted means the operator's own published list or DNS answers that the address is not theirs; a name that cannot be checked (a list not loaded, one that is not exhaustive, a client on the person's own machine) is never refused for it. In detect mode the name is recorded and the request let through.

A route can declare the same exemption instead: `skip_bot_blocking = true` on a `[[routes]]` entry turns off the scanner/bot User-Agent check for that route only, on both the TCP and HTTP/3 paths. Prefer it over adding hardcoded prefixes.

Two narrower flags admit scripts without admitting scanners. Both lift only the generic-client rules (curl, Wget, python-requests, python-urllib, Go, Java, and a missing or blank User-Agent); attack tools such as sqlmap and nikto, scrapers and headless browsers stay blocked whatever the request carries, where `skip_bot_blocking` lets them through too:

- `allow_credentialed_clients = true` admits those clients when the request carries `X-API-Key` or `Authorization: Bearer`. The backend must refuse an invalid credential even on endpoints that need none, or a made-up key becomes the way past the rules.
- `allow_programmatic_clients = true` admits them with or without a credential, for public endpoints documented for scripts: a published dataset, a scanner's timeline.

```toml
[[routes]]
name = "public-dataset"
host = "api.example.com"
path_prefix = "/dataset"
backend = "api"
allow_programmatic_clients = true
```

Route-level WAF override:
```toml
[[routes]]
name = "public-api"
host = "api.example.com"
path_prefix = "/"
backend = "api"

[routes.security]
waf_enabled = true
waf_mode = "block"   # override global mode for this route
```

Per-route policy is resolved before the security checks run, so all of it
applies on both transports. The WAF and rate limiter sit in front of routing, so
the security layer resolves the route itself through the same `find_route` the
proxy uses downstream — which is what makes `[routes.security]` and
`skip_bot_blocking` take effect at all.

### Audit Logging Configuration

```toml
[logging]
audit_log_enabled = true
audit_log_path = "/var/log/pqcrypta-proxy/audit.json"   # omit to write to stderr
```

Each audit event is one JSON line with `timestamp`, `level`, `category`, `event` and the event's own fields. Events: `admin_action`, `auth_failure`, `ip_blocked`, `rate_limit_hit`, `pqc_downgrade`, `waf_block`, `waf_detect`, `config_reload`, `tls_reload`, and `events_dropped` (how many events the queue could not hold). `rate_limit_hit` is written once per address in 10 seconds and `pqc_downgrade` once per address in 10 minutes. A text field is written to 1024 bytes. The file is created `0640` and reopened when a rotation renames or removes it.

### Per-Backend Retry Configuration

```toml
[backends.api]
name = "api"
type = "http1"
address = "127.0.0.1:3003"
retries = 2                                        # attempts after the first; default 2
retry_backoff_ms = 50                              # before the first retry; doubles each time
retry_on = ["connect-failure", "5xx", "timeout"]   # default: connect-failure
```

A request that was never written (its connection could not be made) is sent
again whatever its method: the backend did nothing. One that was written goes
again only when its method may be repeated (GET, HEAD, OPTIONS, TRACE, PUT,
DELETE; RFC 9110 section 9.2.2) and its body can be sent again: after a 5xx or a
timeout, where `retry_on` names them. Each attempt has the backend's (or the
route's) timeout. The same policy applies on TCP and HTTP/3.

### Per-Backend Circuit Breaker Override

```toml
[backends.critical-api]
name = "critical-api"
type = "http1"
address = "127.0.0.1:4000"

[backends.critical-api.circuit_breaker]
failure_threshold = 3        # trip after 3 failures (global default: 5)
half_open_delay_secs = 10    # half-open probe delay (global default: 30)
success_threshold = 1        # close after 1 success (global default: 2)
```

### Connection Pool Configuration

Controls the HTTP/1.1 connection pool used for requests to backends over TCP. All fields are optional — defaults are production-ready for moderate traffic.

```toml
[connection_pool]
idle_timeout_secs        = 90    # Close idle connections after 90 s
max_idle_per_host        = 10    # Keep up to 10 idle connections per backend
max_connections_per_host = 100   # Limit for backends that do not set their own max_connections.
                                 # NOT a ceiling over an explicit per-backend value — several
                                 # backends are deliberately configured above this figure.
acquire_timeout_ms       = 5000  # Fail the request if a connection can't be acquired in 5 s.
                                 # Unbounded waiting turns a backend stall into a proxy-wide stall.
```

Reducing `max_idle_per_host` lowers file-descriptor usage on backends with many idle periods. Increasing `max_connections_per_host` improves burst throughput at the cost of backend fd pressure.

### Environment Config Overlay

```bash
# Load base config, then merge /etc/pqcrypta/proxy-config.prod.toml on top
pqcrypta-proxy --config /etc/pqcrypta/proxy-config.toml --env prod

# Or via environment variable
PQCRYPTA_ENV=prod pqcrypta-proxy --config /etc/pqcrypta/proxy-config.toml
```

Overlay values win for all matching keys; unmatched keys from the base are kept. The overlay is re-applied on every reload (file watch, `POST /reload`, SIGHUP), as are the command-line overrides.

### Certificate Transparency Configuration

```toml
[acme]
enabled = true
certificate_transparency = true
# Empty (the default): one log per operator from the CT log list, the one
# whose temporal shard holds the certificate's expiry. A log takes only
# certificates expiring inside its shard (half a year), so a fixed list goes
# stale: the Xenon 2025H1 shard this example used to name now answers 404.
ct_logs = []
ct_log_list = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
```

### Conformance Suite Configuration

Off by default: it serves malformed protocol output on purpose. Each test owns
one UDP port in `port_range`, and startup refuses a range that overlaps
`server.udp_port` or `server.additional_ports`, or one too narrow for the
catalogue, rather than serving the tests that fit.

```toml
[conformance]
enabled = false                    # master switch
host = "conformance.pqcrypta.com"  # the vhost for the catalogue, reports and badge
port_range = [4460, 4600]          # inclusive; one UDP port per test
session_ttl_secs = 3600            # how long one client's verdicts are kept
max_sessions = 512                 # cap on concurrent sessions
liveness_timeout_ms = 5000         # wait for the probe that follows each anomaly

# The ML-DSA-87 chain t-cert-compression-pq serves, and its key. Verdicts on
# that port quote the chain's size as loaded from here, so replacing the file
# changes what they say.
pq_chain_cert = "/etc/pqcrypta/pqc-certs/conformance/fullchain.pem"
pq_chain_key  = "/etc/pqcrypta/pqc-certs/conformance/server.key"
```

A session has its own host name, `<session>.<host>` (the `sni` in `POST /session`'s
answer). A connection whose server name is a session's is filed under that session
from any address; one without (a test that ends before the server name is read)
under the address that started the session. The name needs a DNS name covering it
(`*.<host>`) and a wildcard certificate (`*.<host>` in `[acme] domains`, validated
by DNS challenge). `POST /session/<id>/address` files the caller's address under an
existing session too: a dual-stack host's tests that end before a server name is sent
then find the session over either family. `h3-conformance` adds its host's address in
each family the suite resolves to, and gives its client the session's name when the
suite serves it (checked by fetching the catalogue under that name), the suite's own
name otherwise, where only one session at a time can run from one address.

### WebTransport Rate Limiting Configuration

```toml
[server]
webtransport_max_sessions_per_origin = 4096   # max concurrent sessions per Origin header (every visitor of a page shares it)
webtransport_max_sessions_per_client = 64    # max concurrent sessions per client address (0: no limit)
webtransport_max_streams_per_session = 1000   # max concurrent streams per session
webtransport_max_datagrams_per_sec = 500      # datagram rate limit per session
```

### QUIC Connection Migration

```toml
[server]
enable_quic_migration = true   # default true; set false to disable client IP migration
```

### Per-Route Security Policy

```toml
[[routes]]
name = "secure-api"
host = "api.example.com"
path_prefix = "/"
backend = "api"

[routes.security]
mtls_required = true                          # require client certificate on this route (401; 421 over HTTP/3, retried over TCP)
allowed_ja4 = ["t13d1516h2_8daaf6152771_02713d6af862"]  # allowlist of known-good JA4 fingerprints
allowed_ja3 = ["0123456789abcdef0123456789abcdef"]      # and of JA3 hashes (both must match where both are set)
waf_enabled = true
waf_mode = "block"
enable_0rtt = false                           # deny 0-RTT early data on this route
```

### Load Balancer Configuration

```toml
# Global load balancer settings
[load_balancer]
enabled = true
default_algorithm = "least_connections"  # Options: least_connections, round_robin, weighted_round_robin, random, ip_hash, least_response_time, uri_hash, url_param:<name>, header:<name>, first_available, power_of_two_choices

# Session affinity (sticky sessions) settings
[load_balancer.session_affinity]
cookie_name = "PQCPROXY_BACKEND"
cookie_ttl_secs = 3600
cookie_secure = true
cookie_httponly = true
cookie_samesite = "lax"  # Options: strict, lax, none

# Request queue when all backends busy
[load_balancer.queue]
enabled = true
max_size = 1000
timeout_ms = 5000

# Slow start for recovering servers
[load_balancer.slow_start]
enabled = true
duration_secs = 30
initial_weight_percent = 10

# Connection draining for graceful removal
[load_balancer.connection_draining]
enabled = true
timeout_secs = 30

# Backend pool with multiple servers
[backend_pools.api]
name = "api"
algorithm = "least_connections"
health_aware = true
affinity = "cookie"  # Options: none, cookie, ip_hash, header
health_check_path = "/health"
health_check_interval_secs = 10

# Primary server
[[backend_pools.api.servers]]
address = "127.0.0.1:3003"
weight = 100
priority = 1
max_connections = 100
timeout_ms = 30000     # Bounds the forwarded request; on expiry the client gets 504 Gateway Timeout
tls_mode = "terminate"

# Secondary server
[[backend_pools.api.servers]]
address = "127.0.0.1:3004"
weight = 100
priority = 1
max_connections = 100

# Failover server (only used when primary/secondary unavailable)
[[backend_pools.api.servers]]
address = "10.0.0.5:3003"
weight = 50
priority = 2  # Lower priority = failover only
max_connections = 50
```

**Route to Pool**: Routes can reference either single backends or backend pools:

```toml
# Route using a backend pool
[[routes]]
name = "api-route"
host = "api.example.com"
path_prefix = "/"
backend = "api"  # References backend_pools.api
priority = 100
```

### Canary / Percentage Traffic Splitting

Canary routing lets you ship a new server version to a small percentage of traffic while stable servers handle the rest. The configuration lives in a `[backend_pools.NAME.canary]` subsection placed **before** the first `[[NAME.servers]]` entry. Canary routing is active on **all transport protocols**: HTTP/1.1, HTTP/2, and HTTP/3/QUIC.

```toml
[backend_pools.api-pool]
name = "api-pool"
algorithm = "weighted_round_robin"

# Pool-level canary settings — place before [[servers]] entries
[backend_pools.api-pool.canary]
enabled                = true               # activate canary routing
sticky                 = true               # keep each client on the same canary
sticky_cookie_name     = "PQCPROXY_CANARY"  # cookie set on first canary assignment
sticky_cookie_ttl_secs = 3600              # sticky assignment lifetime (seconds)
sticky_header          = "X-Canary-Group"  # optional: pre-assign group via request header
auto_rollback          = true              # suspend canary on high error rate
rollback_error_rate    = 0.05             # error rate threshold (5 %)
rollback_window_secs   = 60              # sliding window length (seconds)
rollback_min_requests  = 10             # minimum requests before rollback can trigger
rollback_min_errors    = 3              # minimum errors before rollback can trigger
rollback_compare_stable = true          # roll back only when the canary fails more than the stable servers
rollback_ignored_statuses = []          # 5xx statuses that are not the canary's errors, e.g. [501]
ramp_percent           = [5, 25, 50]       # a rollout's steps (admin API `canary` without a weight)
ramp_step_secs         = 120               # each step lasts at least this long
ramp_min_requests      = 10                # and until the canary has answered this many in it
auto_promote           = true              # promote when the last step holds; the replaced members drain
cohort                 = "ip"              # each client keeps its side: "random" (default), "ip", "header:<name>"

# Canary server — mark with canary = true, set canary_weight_percent
[[backend_pools.api-pool.servers]]
address               = "127.0.0.1:3005"
canary                = true             # designate as canary
canary_weight_percent = 5                # route 5 % of new traffic here
weight                = 100
priority              = 1
max_connections       = 100
timeout_ms            = 30000
tls_mode              = "terminate"

# Stable server — receives remaining 95 % of traffic
[[backend_pools.api-pool.servers]]
address = "127.0.0.1:3003"
weight  = 100
priority = 1
max_connections = 100
timeout_ms = 30000
tls_mode = "terminate"
```

**How it works:**
1. A request arrives. If it carries a `PQCPROXY_CANARY` cookie matching a live canary server, it is routed there (sticky assignment).
2. Otherwise, each canary with a free place takes its own `canary_weight_percent` of new requests (5 and 50 send 5 % to one, 50 % to the other and 45 % to the stable servers; shares over 100 % divide all the traffic). The request gets a `Set-Cookie` header for future stickiness.
3. If `auto_rollback = true`, the canary is suspended and all traffic falls back to stable servers when, within the rolling window, it has served `rollback_min_requests`, had `rollback_min_errors` errors, and its error rate exceeds `rollback_error_rate` and the stable servers' rate by more than that. An error is a failed backend exchange, a 5xx response or a response body that fails part-way.

**Rollouts.** A member becomes the canary at run time, a configured stable one included, through `POST /pools/{pool}/servers/{id}/canary`: with `{"weight": n}` it takes that share; with no body it steps through `ramp_percent`, each step held for `ramp_step_secs` and until it has answered `ramp_min_requests`. A rollback ends the rollout; at the last step the canary is promoted (`auto_promote`) or waits for `POST /pools/{pool}/servers/{id}/promote`. Promotion makes it a stable member and drains the members it was compared with, the version it replaces. So a blue/green deployment is two members, one running: start the new version on the other's address, make it the canary, and stop the old one when the rollout is promoted (or the new one when it is rolled back). A rollout outlives a config reload that keeps its canary.

**Live admin control** (all endpoints require Bearer token auth):

```
GET  /canary                     — every pool's canaries and its rollout
POST /canary/suspend/:server_id  — suspend a canary immediately
                                   body: {"pool": "api"}
POST /canary/resume/:server_id   — re-enable a suspended canary (resets error window)
                                   body: {"pool": "api"}
POST /canary/weight/:server_id   — adjust weight at runtime
                                   body: {"pool": "api", "percent": 10}
POST /pools/:pool/servers/:id/canary   — make a member the canary: {"weight": n}, or no body for the ramp
POST /pools/:pool/servers/:id/promote  — promote the canary; the members it replaces drain
```

Example:
```bash
pqcrypta-proxy --config /etc/pqcrypta/proxy-config.toml --admin GET /canary
# {"pools":[{"pool":"api-pool","canary_enabled":true,...,"ramp_percent":[5,25,50],
#   "servers":[{"id":"127.0.0.1:3005","canary_weight_percent":25,"suspended":false,
#   "error_rate":0.0,"window_requests":41,"window_errors":0,...}],
#   "rollout":{"server":"127.0.0.1:3005","outcome":"ramping","step":2,"steps":[5,25,50],...}}]}
```

### Traffic Shadowing / Mirroring

Add a `[routes.shadow]` subsection to any route to mirror traffic to a secondary backend. The client only receives the primary response; the shadow response is logged and discarded. All values are configurable — nothing is hardcoded. Shadow mirroring is active on **all transport protocols**: HTTP/1.1, HTTP/2, and HTTP/3/QUIC.

```toml
[[routes]]
name    = "api-route"
host    = "api.example.com"
backend = "api-stable"

# Mirror 10 % of traffic to a canary instance for dark testing
[routes.shadow]
backend             = "api-canary"      # Must be a key in [backends.*]
percent             = 10                # 0–100 % of requests to mirror (default 100)
timeout_ms          = 5000              # Abandon shadow after this many ms (default 5000)
shadow_header       = "X-Shadow-Request"   # Header injected on shadow requests (default)
shadow_header_value = "1"              # Value for that header (default "1")
log_responses       = true             # Log shadow status + latency at INFO (default true)
```

**How it works:**

1. Request arrives → body is buffered (only when shadow is configured).
2. A `tokio::task::spawn` fires the shadow copy asynchronously — the primary forward proceeds in parallel.
3. The primary response is returned to the client immediately; the spawned task runs independently.
4. The shadow backend receives an identical request with the configurable marker header appended so it can distinguish mirror traffic.
5. Shadow errors, timeouts, and 5xx responses are logged as warnings but never affect the client.

**Activating on the running config:**

1. Add a `[backends.api-canary]` entry pointing at the canary instance (e.g. `127.0.0.1:3004`).
2. Add the `[routes.shadow]` block to the desired route in `/etc/pqcrypta/proxy-config.toml`.
3. Reload config: `curl -s -X POST http://127.0.0.1:8081/reload -H "Authorization: Bearer $TOKEN"`.

### Response Cache Configuration

The proxy includes an RFC 9111-compliant HTTP response cache. It is **disabled by default** — add a `[cache]` section to opt in. The cache stores raw backend response bodies (pre-compression); all outer middleware layers (security headers, Alt-Svc, Brotli/gzip) run on every served response, including cache hits.

**What is cached**: GET and HEAD responses with a cacheable status code (200, 203, 204, 206, 300, 301, 410) that carry `Cache-Control: public` or no `Cache-Control` directive. Responses with `Cache-Control: no-store`, `private`, `no-cache`, or `Vary: *` are never stored. Responses that set cookies are skipped by default.

**Conditional request support**: ETag / `If-None-Match` (strong and weak) and `Last-Modified` / `If-Modified-Since` — the cache returns `304 Not Modified` and avoids body transfer when content is unchanged.

```toml
[cache]
enabled              = true    # default false — must opt in
max_size_mb          = 128     # total cache size cap in MiB
default_ttl_secs     = 60      # TTL when backend sends no Cache-Control max-age
max_body_size_bytes  = 2097152 # responses larger than ~2 MiB are forwarded but not stored
no_cache_set_cookie  = true    # skip caching responses that set cookies

# Path prefixes that bypass the cache entirely
excluded_paths = ["/api/", "/ws", "/stream", "/auth", "/admin"]

# Exact hostnames (or subdomain suffixes) whose responses are never cached.
# Use this for API subdomains whose backends omit Cache-Control: no-store.
excluded_hosts = ["api.example.com"]
```

The cache layer is placed as the innermost Axum layer so security headers and compression always apply regardless of whether the response came from the cache or the backend.

### TLS Modes

#### 1. TLS Terminate (Default)
Decrypt TLS at proxy, plain HTTP to backend.

```toml
[backends.apache]
name = "apache"
type = "http1"
address = "127.0.0.1:8080"
tls_mode = "terminate"  # Default - can be omitted
```

#### 2. TLS Re-encrypt
Decrypt at proxy, re-encrypt to backend via HTTPS.

```toml
[backends.internal-api]
name = "internal-api"
type = "http1"
address = "internal.example.com:443"
tls_mode = "reencrypt"
tls_cert = "/path/to/ca.pem"           # Optional: private CA, or the backend's own self-signed cert
tls_client_cert = "/path/to/client.pem" # Optional: mTLS client cert
tls_client_key = "/path/to/client.key"  # Optional: mTLS client key
tls_sni = "internal.example.com"        # Optional: custom SNI
```

#### 3. TLS Passthrough (SNI Routing)
A connection whose ClientHello names a passthrough route is relayed to its
backend still encrypted, by the HTTPS listener that accepted it, on the same
port: after the connection limits and the block list, with the whole
ClientHello peeked within `tls.handshake_timeout_secs` (a post-quantum
ClientHello spans more than one segment). The backend receives the ClientHello
as the client sent it. A relay ends when either side does, after
`server.max_idle_timeout_secs` with nothing moving either way, or at shutdown;
open relays are counted in `pqcrypta_connections_open_by_protocol`. Routes are
taken again on every reload.

```toml
[[passthrough_routes]]
name = "external-service"
sni = "external.example.com"    # Supports wildcards: *.example.com
backend = "10.0.0.5:443"
proxy_protocol = false          # Optional: PROXY protocol v2
timeout_ms = 30000
```

### Security Headers

```toml
[headers]
hsts = "max-age=63072000; includeSubDomains; preload"
x_frame_options = "DENY"
x_content_type_options = "nosniff"
referrer_policy = "strict-origin-when-cross-origin"
permissions_policy = "camera=(), microphone=(), geolocation=()"
cross_origin_opener_policy = "same-origin"
cross_origin_embedder_policy = "require-corp"
cross_origin_resource_policy = "same-origin"

# Custom branding headers
x_quantum_resistant = "ML-KEM-1024, ML-DSA-87, X25519MLKEM768"
x_security_level = "Post-Quantum Ready"
```

This set is applied by the same rules on HTTP/1.1, HTTP/2 and HTTP/3, and on
cache hits as well as origin responses: one `ResponseHeaderSet`, which the TCP
listener applies in an Axum layer and the HTTP/3 listener in
`apply_response_policy_headers`. Most headers replace whatever the backend
sent. The origin's own value wins for three cross-origin policies
(`Cross-Origin-Opener-Policy`, `-Embedder-Policy`, `-Resource-Policy`) and for
`content_security_policy`. The configured value is used only when the backend
sent none, so a page can make itself cross-origin isolated, and a CSP carrying
per-request script nonces passes untouched.

A route's own decisions stand over all of it, on every transport. Its
`headers_override` values replace the backend's value and the global one,
whatever the header (an `x-frame-options` override included). The headers in
its `remove_headers` stay removed, and `stripe_compatibility` sends no COOP or
COEP at all. A header the route removes and also overrides goes out with the
override.

HTTP/3 forwards the backend's response headers as HTTP/1.1 and HTTP/2 do, every
one but the hop-by-hop headers. It used to forward only an allowlist. That
dropped any header not on it, such as a page's cross-origin policies, `Link`,
`Retry-After` and `WWW-Authenticate`. It also added the security headers on top
of the backend's and the route's instead of replacing them, so a route with its
own policies (Grafana) answered over HTTP/3 with two contradictory values of
each, which a browser treats as none.

Every value is optional: **an empty string omits that header** on every
transport. `accept_ch`, `nel`, `report_to`, `reporting_endpoints` and `priority`
are empty unless set (`reporting_endpoints`, the W3C Reporting API's named
endpoints, is sent only where the backend sent none, so a page's own wins; keep
`report_to` beside it while `nel` is set, as browsers read NEL's group from it),
and the Outlook add-in exception (`addin_hosts`, `addin_path_prefix`,
`addin_csp`) is off unless all three are configured. `server_timing_enabled`
adds a `Server-Timing` metric whose description is `server_timing_desc`. The set
is validated once at startup; a value that is not a legal header value is
logged and omitted.

`headers_override` on a route takes literal header names
(`cross-origin-embedder-policy`), not the snake_case keys of this section. The
proxy refuses to load a route that spells a managed header the `[headers]` way,
because that sends a header of the literal name, which no browser reads, while the
real policy stays in force.

### Pay only for what you enable

The TCP middleware chain is assembled once at startup, and a layer whose
feature is off is **left out**, not skipped per request: response cache,
security headers (when every value is empty and Server-Timing is off), Alt-Svc
(when nothing is advertised and `tcp_only_hosts` is empty), compression, the
HTTP/3-features layer (priority hints off), the advanced
rate limiter, and trace-context extraction (when OTel is off and INFO spans are
filtered out). The startup log names every layer left out. The security
evaluator always runs; it carries the request-size, header-size and blocklist
enforcement that has no switch of its own. The chain is not rebuilt on a hot
reload, so enabling one of these needs a restart.

### Response Compression

```toml
[compression]
enabled = true          # default
min_size = 1024         # bytes; smaller responses are sent as-is
brotli_quality = 4
zstd_level = 3
gzip_level = 6
compress_types = ["text/html", "text/css", "application/json"]   # exact MIME type; charset etc. ignored
```

Applies to HTTP/1.1 and HTTP/2 responses. Before this section existed the
compression settings were fixed in code and could not be changed or turned off.

The coding is the one the client weighs highest in `Accept-Encoding`, and
among codings it weighs the same (browsers weigh them all the same) the
proxy's preference: brotli, zstd, gzip, deflate. `q=0` refuses a coding
however it is spelled, and `*` stands for those not named. Not compressed:
a response the origin marked `Cache-Control: no-transform`, and the response
to a request that carries credentials (a cookie, `Authorization`) and that
the browser says another site made (`Sec-Fetch-Site: cross-site`). That page
chooses part of what such a response reflects and can see its length, which,
compressed, tells it how much of a guess matched a secret beside it (BREACH).

### CORS Configuration

```toml
[[routes]]
name = "api-cors"
host = "api.example.com"
path_prefix = "/"
backend = "api"

[routes.cors]
allow_origin = "https://example.com"   # must be a specific origin when allow_credentials = true
allow_methods = ["GET", "POST", "PUT", "DELETE", "OPTIONS"]
allow_headers = ["Content-Type", "Authorization", "X-API-Key"]
allow_credentials = true
max_age = 86400
```

### Backend cookies

```toml
[[routes]]
name = "app"
path_prefix = "/app"
backend = "app"
enforce_cookie_security = true   # add HttpOnly and Secure where the backend omitted them
set_cookie_domain = "example.com" # add Domain where the backend omitted it
```

Both apply to every backend `Set-Cookie` on HTTP/1.1, HTTP/2 and HTTP/3,
streamed (SSE) or buffered, and attributes are matched by name, so a cookie
*named* `securetoken` is not mistaken for one carrying `Secure`.

> **Configuration validation** rejects `allow_origin = "*"` combined with `allow_credentials = true` at startup (RFC 6454 / CORS spec). All modern browsers refuse this combination; the proxy enforces it at load time rather than producing confusing runtime failures. Use a specific origin string when credentials are required.

See [config/example-config.toml](../config/example-config.toml) for full documentation.
