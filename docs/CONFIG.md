# PQCrypta Proxy Configuration Reference

Complete reference for all configuration options in PQCrypta Proxy.

Every default stated here is the code's: `tests/docs.rs` holds each one to
[`config-defaults.json`](config-defaults.json), which a test holds equal to
`ProxyConfig::default()`, so a default that changes in the code fails the
build until this reference says so too.

---

## Table of Contents

- [Server Configuration](#server-configuration)
- [MASQUE / CONNECT-UDP](#masque--connect-udp-rfc-9298)
- [DNS over HTTPS](#dns-over-https)
- [DNS over QUIC](#dns-over-quic)
- [WebTransport over QUIC](#webtransport-over-quic)
- [Media over QUIC](#media-over-quic)
- [HTTP/3 Advanced Features](#http3-advanced-features)
- [TLS Configuration](#tls-configuration)
- [ACME](#acme)
- [HTTP Redirect](#http-redirect)
- [Security Headers](#security-headers)
- [Post-Quantum Cryptography](#post-quantum-cryptography)
- [Admin API](#admin-api)
- [Logging](#logging)
- [Basic Rate Limiting](#basic-rate-limiting)
- [Advanced Rate Limiting](#advanced-rate-limiting)
- [Security Settings](#security-settings)
- [TLS Fingerprint Detection](#tls-fingerprint-detection)
- [Circuit Breaker](#circuit-breaker)
- [Connection Pool](#connection-pool)
- [Load Balancer](#load-balancer)
- [Backend Pools](#backend-pools)
- [Single Backends](#single-backends)
- [TLS Passthrough Routes](#tls-passthrough-routes)
- [Routes](#routes)

---

## Server Configuration

```toml
[server]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `bind_address` | string | `"0.0.0.0"` | IP address to bind QUIC/UDP listener |
| `udp_port` | u16 | `443` | Primary UDP port for QUIC/HTTP3/WebTransport |
| `additional_ports` | array[u16] | `[4433, 4434]` | Further ports served over TCP and QUIC, and advertised in Alt-Svc |
| `max_connections` | u32 | `10000` | Maximum concurrent client connections across every listener (TCP, QUIC, WebTransport); a connection past it is refused. `0` = no limit |
| `max_streams_per_connection` | u32 | `1000` | Maximum concurrent streams per connection |
| `keepalive_interval_secs` | u64 | `15` | How often the QUIC listener sends a keep-alive PING, in seconds, so a NAT keeps the path of a connection with a session or tunnel open; an idle connection is still closed after `max_idle_timeout_secs` |
| `max_idle_timeout_secs` | u64 | `120` | How long a connection may be idle, in seconds: the QUIC idle timeout; the time a TCP or HTTP/3 connection may have no exchange, session or tunnel in flight before it is closed (HTTP/3 with GOAWAY first); and how long a request's header block may take to arrive, on both |
| `enable_ipv6` | bool | `true` | Enable IPv6 dual-stack binding |
| `worker_threads` | usize | `0` | Worker threads (0 = auto-detect based on CPU cores) |
| `enable_quic_migration` | bool | `true` | Enable QUIC connection migration (RFC 9000 §9) |
| `redirect_hosts` | array[string] | `[]` | Hosts a route's `redirect` may name by absolute `https://` URL; empty: relative paths only |
| `enable_ack_frequency` | bool | `true` | Enable the QUIC ACK Frequency extension (draft-ietf-quic-ack-frequency) — fewer, batched ACKs on high-throughput connections |
| `ack_eliciting_threshold` | u64 | `1` | Ack-eliciting QUIC packets accepted before an ACK-only packet is sent (1 = every other packet, RFC 9000). Below it, owed ACKs ride on outgoing packets when `ack_piggyback` is on; 0 acknowledges every packet immediately |
| `ack_piggyback` | bool | `true` | Carry owed QUIC ACKs on any packet already being sent, so a response acknowledges the request it answers rather than the ACK waiting out `max_ack_delay` (25 ms) |
| `enable_quic_retry` | bool | `false` | Use QUIC Retry (RFC 9000 §8.1.2): a client's address proved before its handshake, at one round trip; off, the 3× anti-amplification limit alone (§8.1) |
| `quic_retry_policy` | string | `"adaptive"` | Which clients a Retry is asked of, where `enable_quic_retry` is on: `"adaptive"` only while handshakes from unvalidated addresses in flight reach `quic_retry_unvalidated_limit` or, from one client network, `quic_retry_unvalidated_per_ip`; a client whose NEW_TOKEN token (§8.1.3) is refused (another address, expired, or presented before); `"always"` every client without a valid token. A client presenting an unused one is never asked |
| `quic_retry_unvalidated_limit` | u32 | `256` | Handshakes from unvalidated addresses in flight on the proxy before every new client without a token is asked for a Retry (adaptive) |
| `quic_retry_unvalidated_per_ip` | u32 | `8` | The same from one client network (an IPv4 address, an IPv6 /64); addresses exempt from the connection limits are held to the total alone |
| `quic_send_coalescing` | bool | `true` | The QUIC connection driver yields past the runtime's next I/O poll before transmitting, so responses that finish together leave in one transmit (measured 2.08 → ~1.3 datagrams per request at 100 connections) |

---

## MASQUE / CONNECT-UDP (RFC 9298)

```toml
[masque]
```

UDP proxying over HTTP/3 Extended CONNECT. The proxy accepts requests with
`:protocol = connect-udp` and relays UDP datagrams between the client and a
target `host:port`, with UDP payloads carried as HTTP Datagrams (RFC 9297).

**Disabled by default.** An open UDP relay can be abused for amplification,
scanning, and exfiltration, so a target MUST match `allowed_targets` before a
session is established. A CONNECT-UDP request is also held to the rules every
other request meets (the blocklist, the location rules, the rate limits and
the WAF) and is written to the access log.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Master switch for CONNECT-UDP |
| `allowed_targets` | array[string] | `[]` | Permitted targets as `host:port`; `host`/`port` may be `*`. Empty = deny all |
| `session_idle_timeout_secs` | u64 | `60` | Close a session after no datagrams in either direction for this long |
| `max_sessions_per_connection` | usize | `8` | Maximum concurrent CONNECT-UDP sessions per QUIC connection |
| `allowed_clients` | array[string] | `[]` | Clients a session is relayed for: addresses, CIDR networks, or host names (resolved through `security.host_resolver`, as in `pentest_bypass_ips`). Empty = any client |
| `private_target_clients` | array[string] | `[]` | Clients a session is relayed for when its target is on this host or a private network (loopback, RFC 1918, link-local, unique local), written as `allowed_clients` is. Empty = no client: such a target is relayed for nobody, whatever `allowed_targets` lists |

---

## DNS over HTTPS

```toml
[doh]
```

DNS over HTTPS (RFC 8484) for an authoritative name server on the same host.
The proxy runs a gateway on a loopback address. A backend of type `http1`
points at that address, and routes send DoH requests there like any other
request. The gateway then gets HTTP/2, HTTP/3, post-quantum key exchange, ECH,
rate limits and the access log from the proxy, and asks the name server over
TCP (RFC 7766).

The gateway accepts GET and HEAD with the base64url `dns` parameter, and POST
with an `application/dns-message` body. It returns the name server's answer
with `Cache-Control: max-age` set from the answer's TTLs (RFC 8484 §5.1).
When the query carries the EDNS Padding option, the answer is padded to a
multiple of 468 octets (RFC 7830, RFC 8467 §4.1). Only standard queries reach
the name server. Zone transfers and every other opcode are answered with
REFUSED and Extended DNS Error 21, "Not Supported" (RFC 8914).

**Disabled by default.** Changes take effect on restart.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Run the gateway |
| `listen` | string | `"127.0.0.1:8053"` | Gateway address, `ip:port`. Must be loopback: the gateway applies no limits of its own, so a client must reach it only through a route |
| `upstream` | string | `"127.0.0.1:53"` | The name server, `ip:port`, asked over TCP |
| `path` | string | `"/dns-query"` | The URI template path, `{path}{?dns}` |
| `timeout_ms` | u64 | `3000` | Time allowed for the name server's answer; past it the client gets 504 |

A route for it (see the example config):

```toml
[backends.doh]
name = "doh"
type = "http1"
address = "127.0.0.1:8053"

[[routes]]
name = "doh"
host = "ns1.example.com"
path_exact = "/dns-query"
backend = "doh"
allow_http11 = true        # RFC 8484 recommends HTTP/2 but does not require it
skip_bot_blocking = true   # DNS clients, not browsers: user-agent rules do not apply
priority = 1

[routes.security]
waf_enabled = false        # base64url DNS messages are not form input
```

Also add `path` to `[cache] excluded_paths`: an authoritative answer must come
from the zone as it stands, not from a cached copy.

---

## DNS over QUIC

```toml
[doq]
```

DNS over QUIC (RFC 9250) on the QUIC listener. A client that offers `doq` in
ALPN on the port HTTP/3 answers gets a DNS connection instead of an HTTP/3
one. This serves the same name server as the DNS over HTTPS gateway, through
the same checks, for a client whose path carries UDP 443 but not 853 (where
the name server answers DoQ itself). The protocol is chosen by ALPN, never by
port: `doq` is in the listener's ALPN list only while `[doq]` is on.

Each query arrives on its own bidirectional stream with Message ID 0. A
malformed stream, or a unidirectional stream from the client, ends the
connection with DOQ_PROTOCOL_ERROR. A query over the per-address rate limits
has its stream reset with DOQ_EXCESSIVE_LOAD. In 0-RTT data, only standard
queries are forwarded; anything else is answered REFUSED with Extended DNS
Error 26, "Too Early" (RFC 9250 §4.5). Where `pqc.downgrade_action` is
`block`, every query on a connection whose key exchange was classical is
answered REFUSED with Extended DNS Error 18, "Prohibited", and nothing is
asked of the name server. Connections are counted under the `doq` protocol in
`/metrics`, apart from HTTP/3.

**Disabled by default.** Changes take effect on restart.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Serve DNS over QUIC on the QUIC listener |
| `upstream` | string | `"127.0.0.1:53"` | The name server, `ip:port`, asked over TCP |
| `timeout_ms` | u64 | `3000` | Time allowed for the name server's answer; past it the client gets SERVFAIL with Extended DNS Error 22 |

---

## WebTransport over QUIC

```toml
[server]
webtransport_over_quic = true
```

WebTransport over QUIC (draft-vvv-webtransport-quic-02) on the QUIC listener,
on every port: a client that offers `wq-vvv-01` in ALPN gets a connection that
is one WebTransport session, with no HTTP/3 on it. Chosen by ALPN like DNS
over QUIC and MOQT, so it needs no port of its own.

Once the handshake completes, the client sends a client indication on its
first unidirectional stream (stream 2) and ends it: fields of a 16-bit key, a
16-bit length and the value, 65,535 bytes at most, `Origin` (0x0000) and
`Path` (0x0001) among them. Nothing else on the connection is read before it
has arrived, within `max_idle_timeout_secs`. A key the draft does not define
is ignored, and a key sent twice ends the connection. The session's host is
the TLS server name. A connection that closes before sending one (a client
only asking whether the ALPN is spoken) is no refusal and is logged at debug;
one that sends none in time is refused 408, and one whose first
unidirectional stream is not its indication, or that resets it, 400.

The session is then admitted as a WebTransport session over HTTP/3 is, in the
same order: `pqc.downgrade_action`, the rate limiters and the security layer,
the WebTransport route's own rate limit and gates, `webtransport_allowed_origins`
and the per-client and per-origin session caps, and a WebTransport route or a
path the proxy serves itself (`/speedtest`, `/telemetry`). Its streams and
datagrams are the connection's own, with no stream header or session prefix,
served as every session is. A stream reset or STOP_SENDING carries the
application's code as the QUIC error code.

The draft defines no error codes and no response. A session that is refused
is closed with CONNECTION_CLOSE, its application error code the HTTP status
the HTTP/3 entrance answers the same refusal with (400 for a malformed client
indication, 403, 404, 421, 429), and its reason phrase says why. A session
whose handler finishes is closed with code 0. Sessions are counted under
`webtransport` in `/metrics`, and logged with `wq-vvv-01` as the protocol.

**Enabled by default.** Changes take effect on restart.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `webtransport_over_quic` | bool | `true` | Offer `wq-vvv-01` in the QUIC listener's ALPN list and serve WebTransport over QUIC sessions |

---

## Media over QUIC

```toml
[moq]
```

A Media over QUIC relay (draft-ietf-moq-transport): publishers send tracks to
it and subscribers receive them, with one cache per track and one upstream
subscription per track however many subscribers it has. The versions it
speaks are the newest two drafts, currently `moqt-23` and `moqt-22`; a session
uses the newest one the client also offers. See [MOQ.md](MOQ.md) for the
protocol, entrances and interoperability.

There are three entrances, all chosen by protocol negotiation, never by port:

- **Native QUIC:** a client offering a MOQT ALPN on the QUIC listener's port.
  It may name `path` (or one of `extra_paths`) in its SETUP PATH option and a
  host in AUTHORITY.
- **WebTransport on the HTTP/3 port:** an extended CONNECT to `path` whose
  `WT-Available-Protocols` lists a MOQT version. The answer's `WT-Protocol`
  names the version chosen; a request that offers none is refused with 400.
- **WebTransport on `webtransport_port`** (4433), in the same way: the same
  QUIC listener serves that port.

Where `pqc.downgrade_action` is `block`, a native MOQT connection whose key
exchange was classical is closed UNAUTHORIZED before the session starts (over
WebTransport, the CONNECT is answered 421).

Subscribing is open, held to the per-address rate limits. Publishing (PUBLISH,
PUBLISH_NAMESPACE) needs an authorization token for the namespace. Tokens are
signed with `publish_key` and issued with `pqcrypta-proxy --moq-token`. With
no key, nobody can publish.

**Disabled by default.** Changes take effect on restart. On shutdown, every
session is sent GOAWAY and given `goaway_timeout_ms` to move.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Run the relay |
| `path` | string | `"/moq"` | The WebTransport path, and the PATH a native QUIC client may name |
| `extra_paths` | list | `[""]` | Further PATH values a native QUIC client may name; `""` is the authority's root |
| `authorities` | list | `[]` | Host names a native QUIC client may name in AUTHORITY; empty accepts any well-formed authority |
| `upstream` | string | `""` | An upstream relay, `moqt://host[:port]/path`, asked over native QUIC for every namespace no local publisher advertises; `""` for none |
| `publish_key` | string? | `null` | The key publish tokens are signed with (HMAC-SHA-384), a secret: see [Secrets](#secrets) |
| `cache_mb` | usize | `256` | The object cache across every track, in MiB; the oldest objects go first |
| `max_object_kb` | usize | `4096` | The largest object the relay accepts, in KiB; a larger one has its stream stopped with EXCESSIVE_LOAD |
| `max_tracks` | usize | `100000` | Tracks held at once; unused tracks are dropped first |
| `rendezvous_max_ms` | u64 | `30000` | The longest a SUBSCRIBE waits for a publisher (its RENDEZVOUS_TIMEOUT is capped at this) |
| `fill_timeout_ms` | u64 | `5000` | The longest a FETCH waits for objects from upstream (its FILL_TIMEOUT is capped at this) |
| `pause_after_ms` | u64 | `30000` | How long an upstream subscription a publisher started paused (one the relay's own SUBSCRIBE_TRACKS asked for) stays resumed after the last subscriber here stops; it is then paused with REQUEST_UPDATE |
| `goaway_timeout_ms` | u64 | `10000` | The timeout GOAWAY states when the proxy drains |
| `max_request_updates` | u64 | `16` | MAX_REQUEST_UPDATES sent in SETUP |
| `max_filter_ranges` | u64 | `64` | MAX_FILTER_RANGES sent in SETUP |
| `max_auth_token_cache` | u64 | `4096` | MAX_AUTH_TOKEN_CACHE_SIZE sent in SETUP, in bytes |
| `max_control_message` | u64 | `65535` | MAX_CONTROL_MESSAGE_SIZE sent in SETUP (draft 23); at least 65535 |
| `allowed_origins` | list | `[]` | Further origins whose pages may open a WebTransport session at `path`. A page on the origin the request names always may, `"*"` admits any, and a client with no Origin (not a browser) is not asked; others get 403 (draft-ietf-webtrans-http3-17 section 3.2) |
| `open_namespace` | list | `[]` | A namespace prefix, one entry per field (e.g. `["moq-conformance"]`), under which anyone may PUBLISH a track without a token, for end-to-end tests; held to small limits (4 tracks a session, 64 across the relay, 1 KiB objects, 64 a track). See [MOQ.md](MOQ.md#the-open-namespace) |

```toml
[moq]
enabled = true
publish_key = { credential = "moq-publish-key" }
```

---

## HTTP/3 Advanced Features

```toml
[http3]
```

Optional HTTP/3 optimizations layered on the QUIC listener. All settings
hot-reload at runtime — editing this section applies on the next request with no
restart. The proxy advertises **QUIC v1 (RFC 9000) only** in Version Negotiation;
it does not offer the obsolete `draft-29..34` versions.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `early_hints_enabled` | bool | `true` | Send `103 Early Hints` (for `GET`/`HEAD`) when preconnect/preload rules match |
| `priority_hints_enabled` | bool | `true` | Honour RFC 9218 Extensible Priorities |
| `coalescing_enabled` | bool | `true` | Deduplicate identical in-flight requests |
| `preconnect_origins` | array[string] | `[]` | Origins added to every 103 response as `<origin>; rel=preconnect` (global, all hosts) |
| `coalescing_max_wait_ms` | u64 | `100` | Max time a coalesced request waits for the in-flight leader |
| `coalescing_max_subscribers` | usize | `100` | Max requests coalesced onto one leader |
| `coalescing_methods` | array[string] | `["GET","HEAD"]` | Methods eligible for coalescing |
| `coalescing_exclude_paths` | array[string] | `["/api/","/ws","/stream"]` | Path prefixes never coalesced |

### Preload Resources (103 Early Hints)

Each `[[http3.preload_resources]]` entry adds a `Link: …; rel=preload` header to
the 103 response for matching requests. A 103 goes only with a page load
(`Sec-Fetch-Dest: document` or `iframe`, or, from a client without Fetch
Metadata, an `Accept` that asks for `text/html`), never with the page's own
stylesheet, script or image fetches, so `path = "/"` does not repeat a page's
hints on every request it makes.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `host` | string | optional | Hostname this rule applies to. Omit = all hosts |
| `path` | string | required | Path prefix that triggers the preload (`/` matches every page) |
| `href` | string | required | Resource URL to preload |
| `rel` | string | optional | `preload` (default), `modulepreload`, `preconnect`, `dns-prefetch` or `prerender` |
| `as_type` | string | for `preload` | `as=` attribute: `style`, `script`, `font`, `image`, … |
| `crossorigin` | string | optional | `crossorigin` attribute value (e.g. `anonymous`) |
| `exact` | bool | optional | Match `path` exactly instead of as a prefix (default `false`) |
| `version_file` | path | optional | Absolute path of the file whose mtime is the href's `?v=` cache-buster (`preload` and `modulepreload` only) |

> **Note:** a browser only *uses* a preload whose `href` byte-matches the URL in
> the page HTML — including any `?v=` cache-buster. For a page that versions an
> asset by its modification time (PHP `filemtime`), give the file as
> `version_file` and leave `?v=` out of `href`: the proxy adds `v=<mtime>`, and
> looks at the file again at most every 5 seconds, so the hint follows every
> edit. A pinned `?v=` goes stale with the next one, and the browser then fetches
> the file twice. If the file cannot be read, that hint is not sent.

```toml
[[http3.preload_resources]]
host = "example.com"
path = "/"
exact = true
href = "/css/style.css"
version_file = "/var/www/example/css/style.css"
as_type = "style"
```

---

## TLS Configuration

```toml
[tls]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `cert_path` | path | `"/etc/pqcrypta/cert.pem"` | Path to TLS certificate chain (PEM format) |
| `key_path` | path | `"/etc/pqcrypta/key.pem"` | Path to TLS private key (PEM format) |
| `ca_cert_path` | path? | `null` | The CA that issues client certificates (mTLS). Required whenever a listener asks for one (`require_client_cert`, a route with `mtls_required` or `internal`): client certificates are verified against it and nothing else |
| `require_client_cert` | bool | `false` | Require client certificates (mTLS mode) |
| `min_version` | string | `"1.3"` | Minimum TLS version. Options: `"1.2"`, `"1.3"` |
| `ocsp_stapling` | bool | `true` | Staple verified OCSP responses (with `[ocsp].enabled`); see the README's OCSP section |
| `cert_reload_interval_secs` | u64 | `3600` | How often the certificates and ECH configs on disk are checked for a change (0 = disabled). A change is a file created, replaced, removed or written in place. A pair is served once its key is the certificate's key; a domain whose files do not load keeps the certificate it is serving |
| `enable_0rtt` | bool | `false` | Enable 0-RTT early data on TCP and QUIC; early requests are served before the handshake completes and gated per route (425 Too Early). **WARNING**: early data can be replayed |
| `zero_rtt_max_early_data` | u32 | `16384` | Early data a TCP session ticket allows when `enable_0rtt` is on (QUIC tickets always carry 0xffffffff) |
| `zero_rtt_replay_protection` | string | `"strict"` | `strict`: refuse a repeated ClientHello; `session`: each ticket carries early data once (RFC 8446 §8.1); `none` |
| `zero_rtt_nonce_window_secs` | u64 | `60` | How long a ClientHello or ticket is remembered for replay protection |
| `pqc_session_tickets` | bool | `false` | Issue TLS 1.3 session tickets sealed under ML-KEM-1024 (each ticket its own encapsulation, AES-256-GCM); off, the proxy issues no stateless tickets |
| `session_ticket_lifetime_secs` | u32 | `43200` | Ticket key lifetime, and the lifetime hint sent to clients: 1 to 604800 (RFC 8446 §4.6.1). A key seals tickets only within it (none while a rotation fails) and opens them only while they are valid |
| `handshake_timeout_secs` | u64 | `10` | Seconds a TCP client has to complete its TLS handshake, ClientHello included |

---

## ACME

```toml
[acme]
```

Certificates from an ACME CA (RFC 8555), each domain its own pair in
`certs_path`, renewed when the CA's renewal information says (ARI, RFC 9773)
and served at once by every listener. README's
[ACME Certificate Automation](CERTIFICATES.md#acme-certificate-automation) tells
how it runs.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Obtain and renew certificates |
| `directory_url` | string | `"https://acme-v02.api.letsencrypt.org/directory"` | The CA's ACME directory |
| `directory_ca` | path? | `null` | PEM certificates the ACME server's own TLS certificate is verified against, in place of the system's roots: a private or internally hosted CA (step-ca, Pebble) |
| `email` | string? | `null` | The account's contact address |
| `domains` | array[string] | `[]` | One certificate each; a wildcard (`*.example.com`) is validated by DNS |
| `ip_addresses` | map[string, array[IP]] | `{}` | Addresses a domain's certificate names beside it (RFC 8738), keyed by a domain in `domains` |
| `ip_profile` | string | `"shortlived"` | The CA's profile for a certificate that names addresses |
| `account_path` | path | `"/etc/pqcrypta/acme/account.json"` | Where the account's key and URL are kept |
| `certs_path` | path | `"/etc/pqcrypta/certs"` | Where `{domain}.crt` and `{domain}.key` are written |
| `renewal_days` | u32 | `30` | Without ARI: renew this long before expiry, or a third of the lifetime before if that is less |
| `check_interval_hours` | u32 | `12` | How often the certificates are checked, sooner when a renewal falls due |
| `staging` | bool | `false` | Let's Encrypt's staging directory in place of `directory_url` |
| `accept_tos` | bool | `true` | Agree to the CA's terms of service when the account is made |
| `challenge_type` | string | `"http-01"` | `http-01` (answered on the HTTP port) or `dns-01` (through `[acme.dns_update]`) |
| `http_port` | u16 | `80` | The port HTTP-01 challenges are answered on |
| `eab_kid` | string? | `null` | External Account Binding key ID (ZeroSSL; optional for Let's Encrypt) |
| `eab_hmac_key` | secret? | `null` | Its HMAC key ([Secrets](#secrets)) |
| `key_size` | u32 | `2048` | RSA key size, when `use_ecdsa` is false |
| `use_ecdsa` | bool | `false` | ECDSA keys in place of RSA |
| `ecdsa_curve` | string | `"P-384"` | `P-384` or `P-256` |
| `certificate_transparency` | bool | `true` | Submit each new certificate to CT logs |
| `ct_logs` | array[string] | `[]` | The logs to submit to; empty, chosen from `ct_log_list` |
| `ct_log_list` | string | `"https://www.gstatic.com/ct/log_list/v3/log_list.json"` | The live CT log list |

Where DNS-01 records are written, for `challenge_type = "dns-01"` and every
wildcard domain; absent, there is no DNS-01:

```toml
[acme.dns_update]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `server` | string | required | The server that takes the UPDATE (RFC 2136): the primary, or a secondary that forwards it |
| `key_name` | string | required | The TSIG key's name, as that server knows it |
| `algorithm` | string | `"hmac-sha256"` | `hmac-sha256` or `hmac-sha512` (RFC 8945) |
| `secret_file` | path | required | The key's secret, base64, readable by the proxy alone |
| `propagation_timeout_secs` | u64 | `120` | How long every authoritative server has to serve the record before the order is given up |
| `ttl` | u32 | `60` | The record's TTL |

---

## HTTP Redirect

```toml
[http_redirect]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable HTTP redirect server on port 80 |
| `port` | u16 | `80` | HTTP port to listen on |
| `redirect_to_https` | bool | `true` | Redirect plain HTTP requests to HTTPS; false refuses them (ACME challenges are answered either way) |
| `redirect_status` | u16 | `308` | The redirect's status: 301, 302, 307 or 308. 307 and 308 keep the method and body; 301 and 302 let a client turn a POST into a GET |
| `allowed_domains` | array[string] | `[]` | The hosts a redirect may name; a request for any other gets 400 rather than a redirect to a host it chose. Empty: any |

---

## Security Headers

```toml
[headers]
```

All responses automatically include these security headers. The `Server` header is always replaced with `PQCProxy v0.1.0`.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `hsts` | string | `"max-age=63072000; includeSubDomains; preload"` | HTTP Strict Transport Security header |
| `x_frame_options` | string | `"DENY"` | Prevent clickjacking. Options: `"DENY"`, `"SAMEORIGIN"` |
| `x_content_type_options` | string | `"nosniff"` | Prevent MIME-type sniffing |
| `referrer_policy` | string | `"strict-origin-when-cross-origin"` | Control referrer information |
| `permissions_policy` | string | `"camera=(), microphone=(), geolocation=(), fullscreen=(self), payment=()"` | Disable browser features |
| `cross_origin_opener_policy` | string | `"same-origin"` | COOP header. Options: `"same-origin"`, `"same-origin-allow-popups"`, `"unsafe-none"` |
| `cross_origin_embedder_policy` | string | `"require-corp"` | COEP header. Options: `"require-corp"`, `"credentialless"`, `"unsafe-none"` |
| `cross_origin_resource_policy` | string | `"same-origin"` | CORP header. Options: `"same-origin"`, `"same-site"`, `"cross-origin"` |
| `x_permitted_cross_domain_policies` | string | `"none"` | Flash/PDF cross-domain policy |
| `x_download_options` | string | `"noopen"` | IE download options |
| `x_dns_prefetch_control` | string | `"off"` | DNS prefetch control |
| `x_quantum_resistant` | string | `"ML-KEM-1024, ML-DSA-87, X25519MLKEM768"` | Custom PQC branding header |
| `x_security_level` | string | `"Post-Quantum Ready"` | Custom security level header |

---

## Post-Quantum Cryptography

```toml
[pqc]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable PQC hybrid key exchange |
| `required` | bool | `false` | Refuse to start unless an in-memory TLS 1.3 handshake against the proxy's own provider negotiates a post-quantum hybrid at startup; a handshake that cannot be completed counts as a failure |
| `provider` | string | `"auto"` | The TLS library that terminates TCP: `"auto"`, `"rustls"` or `"openssl"` (see [PQC Providers](#pqc-providers)); any other value is refused at load |
| `preferred_kem` | string | `"X25519MLKEM768"` | Preferred KEM algorithm |
| `fallback_to_classical` | bool | `true` | Offer the classical groups (P-384, P-256, X25519, one tuple, on every listener) alongside the hybrid PQC groups, so a client without ML-KEM can connect; never under `require_hybrid`. What happens when PQC itself is unavailable is `require_pqc_provider` |
| `require_pqc_provider` | bool | `true` | Refuse to start when `enabled` is true but the PQC provider cannot be used, instead of degrading to a classical-only listener |
| `min_security_level` | u8 | `3` | Minimum NIST security level (1-5) |
| `additional_kems` | array[string] | `["SecP256r1MLKEM768", "SecP384r1MLKEM1024"]` | Additional KEMs to enable |
| `experimental_groups` | array[string] | `[]` | Provider groups with no IANA codepoint (OQS: `frodo976shake`, `p384_frodo976shake`, ...), offered over TCP and QUIC after standard ML-KEM and before the classical fallback; hybrids only under `require_hybrid`, on both |
| `offer_every_group` | bool | `false` | Offer every TLS 1.3 group the loaded OpenSSL providers state in their `TLS-GROUP` capability, on TCP and QUIC: each IANA ML-KEM group of every level from `min_security_level`, every other provider KEM and its hybrids (`experimental_groups` lead that tuple), and every classical group (X448, P-521, brainpool TLS 1.3, RFC 7919 FFDHE, curveSM2 after P-384, P-256, X25519), in the same tuples of comparable strength; `require_hybrid` and `fallback_to_classical` apply as to the configured offer. Requires the `pqc` feature |
| `enable_signatures` | bool | `true` | Serve ML-DSA (FIPS 204) certificate keys: ML-DSA-87 with the PQDSA signer (scheme 0x0906, the `pqc-signatures` build feature), ML-DSA-65 and -44 through the TLS library. False refuses a key of any of the three on every listener (QUIC, and TCP over rustls or OpenSSL), so a host configured with one stops serving rather than falling back; a default certificate that is refused leaves the listener serving the other hosts |
| `downgrade_action` | string | `"log"` | What a connection whose key exchange is classical gets while `enabled` is true: `"allow"` (served), `"log"` (served, recorded in the audit log), `"block"` (refused in its own protocol's terms: every HTTP request on it answered 421, a WebTransport over QUIC session closed with code 421, every DNS over QUIC query answered REFUSED with Extended DNS Error 18, Prohibited, a MOQT session closed UNAUTHORIZED). Any other value is refused at load |
| `log_downgrades` | bool | `true` | Record classical handshakes in the audit log under `"log"` and `"block"`, once per address in 10 minutes |
| `require_hybrid` | bool | `false` | Offer hybrid groups only (classical + PQC): no pure ML-KEM, no non-hybrid experimental group and no classical fallback, on every listener. A client with neither a hybrid nor PQC support fails the handshake |
| `verify_provider` | bool | `true` | Verify PQC provider at startup |
| `check_key_permissions` | bool | `true` | Check TLS key file permissions |
| `strict_key_permissions` | bool | `false` | Fail if key permissions are too permissive |

```toml
[pqc.shadow]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable end-to-end HNDL posture telemetry and shadow PQC enforcement simulation |
| `require_pq_kem` | bool | `true` | Require a post-quantum (hybrid or pure ML-KEM) key exchange in shadow simulation |
| `require_ech` | bool | `false` | Require Encrypted Client Hello (`accepted`) in shadow simulation |
| `min_security_level` | u8 | `3` | Minimum NIST PQC security level (`1`, `3`, or `5`) required in shadow simulation |
| `require_origin_tls` | bool | `false` | Require TLS re-encryption/passthrough or trusted loopback origin transport |
| `max_breakage_percent` | f64 | `5.0` | Maximum projected breakage percentage considered safe to promote to `downgrade_action = "block"` |

### PQC KEM Algorithms

| Algorithm | Security Level | Type | Description |
|-----------|---------------|------|-------------|
| `X25519MLKEM768` | 3 | Hybrid | X25519 + ML-KEM-768 (IETF standard, recommended) |
| `SecP256r1MLKEM768` | 3 | Hybrid | P-256 + ML-KEM-768 (NIST curve) |
| `SecP384r1MLKEM1024` | 5 | Hybrid | P-384 + ML-KEM-1024 (high security) |
| `X448MLKEM1024` | 5 | Hybrid | X448 + ML-KEM-1024 (maximum security) |
| `MLKEM512` | 1 | Pure PQC | ML-KEM-512 (smallest, fastest) |
| `MLKEM768` | 3 | Pure PQC | ML-KEM-768 (balanced) |
| `MLKEM1024` | 5 | Pure PQC | ML-KEM-1024 (maximum security) |

### PQC Providers

QUIC is served by rustls under every value: it is the proxy's only QUIC TLS stack.
Both libraries offer every ML-KEM group above and `experimental_groups` (rustls
runs a loaded OpenSSL provider's KEM through `provider_kx`), and under
`offer_every_group` every group the providers carry: rustls runs the
key-agreement groups it does not implement (X448, P-521, brainpool TLS 1.3,
FFDHE, curveSM2) through the same providers' `EVP_PKEY` derivation, with
OpenSSL's encodings.

| Provider | TCP served by | ECH over TCP | When to choose it |
|----------|---------------|--------------|-------------------|
| `auto` | OpenSSL; a ClientHello offering ECH, or one whose `signature_algorithms_cert` OpenSSL would refuse, is handed to rustls | Yes | The default: each connection gets the library that can serve what it offers |
| `rustls` | rustls (aws-lc-rs) | Yes | One memory-safe TLS stack on every transport, no C TLS library on any connection |
| `openssl` | OpenSSL, every ClientHello | No (QUIC only) | OpenSSL's own handshake for every TCP client; refused at startup when its post-quantum key exchange is not usable |

A ClientHello whose `signature_algorithms_cert` lists no signature on any certificate the server could answer it with is owed a chain of the server's choice (RFC 8446 section 4.4.2.2); rustls sends one, OpenSSL refuses the handshake, so under `auto` such a hello goes to rustls and gets the same answer on either path.

Each request's `x-tls-library` header names the library that completed its handshake.

---

## Secrets

Every secret setting -- `[admin] auth_token`, `hmac_secret` and `metrics_token`, `[routes.security] hmac_secret`, `[advanced_rate_limiting] jwt_secret`, `[security.challenge] secret`, `[acme] eab_hmac_key`, `[moq] publish_key` -- takes a string, or a table that says where the value is, so the configuration itself holds none and can be kept or tracked as it is:

```toml
[admin]
auth_token  = { credential = "admin-token" }        # a systemd credential
hmac_secret = { file = "/etc/pqcrypta/admin-hmac" }  # a file
```

`credential` names a file of the service's credentials directory (`$CREDENTIALS_DIRECTORY`). With systemd, encrypt each secret at rest and give it to the service alone:

```sh
systemd-creds encrypt --name=admin-token --with-key=auto - /etc/credstore.encrypted/admin-token < token
```

```ini
# /etc/systemd/system/pqcrypta-proxy.service.d/credentials.conf
[Service]
LoadCredentialEncrypted=admin-token
LoadCredentialEncrypted=admin-hmac
```

`--with-key=auto` seals to the TPM2 and the host key where the machine has a TPM2, and to the host key otherwise; systemd decrypts it into the service's private credentials directory when the service starts. A value is read at start and at every reload, less one trailing newline; a secret that cannot be read, or is empty, refuses the configuration. A command run outside the service (`--admin`, `--validate`) reads the same names from its own `$CREDENTIALS_DIRECTORY`, from `PQCRYPTA_CREDENTIALS_DIRECTORY`, or, run as root while the service runs, from the service's own `/run/credentials/pqcrypta-proxy.service`. `--admin` reads only `[admin]` and `--moq-token` only `[moq]`, so a unit that runs one is given that section's credentials and no other; `--validate` reads every section, and needs every credential.

## Admin API

```toml
[admin]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Run the admin API |
| `bind_address` | string | `"127.0.0.1"` | Admin API bind address; a non-loopback one is refused unless `require_loopback = false` or `require_mtls` |
| `port` | u16 | `8081` | Admin API port |
| `require_loopback` | bool | `true` | Refuse to start when `bind_address` is not loopback (the API is plain HTTP without `require_mtls`) |
| `require_mtls` | bool | `false` | TLS with client certificates: the certificate is the credential (a configured `auth_token` is still checked) |
| `client_ca_path` | path? | `null` | CA that admin client certificates must chain to (`require_mtls`) |
| `tls_cert_path` | path? | `null` | The admin listener's certificate under `require_mtls`; defaults to `[tls]`'s |
| `tls_key_path` | path? | `null` | The admin listener's key under `require_mtls`; defaults to `[tls]`'s |
| `auth_token` | string? | `null` | Bearer token, at least 32 characters. Unset (and no mTLS): a 48-character token is generated at each start and written to `generated_token_path`, readable by the proxy's user alone; it is never logged |
| `generated_token_path` | path | `"/var/lib/pqcrypta-proxy/state/admin-token"` | Where a generated token is written (mode 0600) |
| `allowed_ips` | array[string] | `["127.0.0.1", "::1"]` | Addresses that may reach the API at all (a filter, not authentication); one that is not loopback-only needs `auth_token` |
| `hmac_secret` | string? | `null` | Per-request proof of possession: `X-Admin-Signature` (HMAC-SHA256 of method, path and query, timestamp, nonce and the SHA-256 of the body) with `X-Admin-Timestamp` (±300 s) and `X-Admin-Nonce` (each accepted once) |
| `metrics_token` | string? | `null` | A bearer token that reads the metrics alone (`GET`/`HEAD` of `/metrics`, `/metrics/json`, `/metrics/errors`, `/metrics/paths`), unsigned, for a scraper that cannot sign (Prometheus's `authorization.credentials_file`); it authorises nothing else. At least 32 characters, and not `auth_token` |

### Admin API Endpoints

The [Admin API](ADMIN-API.md#admin-api) tables list every route with its method; a test
(`tests/docs.rs`) holds them to the router, so they are the one list kept.

---

## Logging

```toml
[logging]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `level` | string | `"info"` | Log level. Options: `"trace"`, `"debug"`, `"info"`, `"warn"`, `"error"` |
| `format` | string | `"json"` | Log format. Options: `"json"`, `"text"` |
| `file` | path? | `null` | Log file path (null = stdout) |
| `access_log` | bool | `true` | Enable access logs |
| `access_log_file` | path? | `null` | Access log file path |
| `audit_log_enabled` | bool | `true` | Write the audit log: admin actions and refused admin requests, WAF verdicts, address blocks, rate-limit refusals, classical handshakes, configuration and TLS reloads |
| `audit_log_path` | path? | `null` | Audit log file, one JSON line an event (null = stderr). Created `0640`; reopened after a rotation |

---

## Basic Rate Limiting

```toml
[rate_limiting]
```

Simple per-IP rate limiting. For advanced features, use `[advanced_rate_limiting]`.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable basic rate limiting |
| `requests_per_second` | u32 | `100` | Requests per second per IP |
| `burst_size` | u32 | `50` | Burst size for token bucket |
| `connection_rate_limit` | bool | `true` | Enable connection rate limiting |
| `connections_per_second` | u32 | `50` | New connections per second per IP |

---

## Advanced Rate Limiting

```toml
[advanced_rate_limiting]
```

Multi-dimensional rate limiting with composite keys, JA3/JA4 fingerprinting, and adaptive baselines (each key's own request rate, as time-decayed statistics).

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable advanced rate limiting (overrides basic) |
| `ipv6_subnet_bits` | u8 | `64` | IPv6 subnet grouping (64 = /64 subnets as single client) |
| `trusted_proxies` | array[string] | `[]` | The proxies in front of this one, whose X-Forwarded-For is believed. Any address listed can say where a request came from |
| `jwt_secret` | string | `null` | HMAC secret that verifies a JWT's signature before its `sub` claim keys a `jwt_subject` limit; unset, no JWT is trusted. At least the hash size of every allowed algorithm (RFC 7518 §3.2): 32 bytes for HS256, 48 for HS384, 64 for HS512, or the configuration is refused at load |
| `jwt_algorithms` | array[string] | `["HS256"]` | The JWT algorithms accepted: HMAC only (`HS256`, `HS384`, `HS512`); any other name is refused at load |

### Key Resolution Strategy

```toml
[advanced_rate_limiting.key_strategy]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `order` | array[string] | `["api_key", "jwt_subject", "ja3_fingerprint", "real_ip", "source_ip"]` | Priority order for key resolution (first found wins) |
| `fallback` | string | `"source_ip"` | Fallback key type if none found |
| `use_composite` | bool | `false` | Enable composite keys (combine multiple keys) |

**Key Types**: `source_ip`, `real_ip`, `api_key`, `jwt_subject`, `ja3_fingerprint`, `ja4_fingerprint`, `header:NAME`, `cookie:NAME`, `query_param:NAME`, `path`, `method`, `asn`

A key the client cannot choose (`source_ip`, `real_ip`, and a `jwt_subject`
whose token verified) is one bucket. Any other key is counted beside the
bucket of the network the request came from, and that bucket is checked
first: a request with a new `api_key` value every time is still one address,
held to `per_ip`. A value the client writes itself (`api_key`, `header:`,
`cookie:`, `query_param:`, `path`) is not verified here, so it never earns a
budget: such a request is also counted in the bucket it would have without
that value (the first other key in `order` that applies, a fingerprint for
instance), and the tightest of them holds it. A TLS fingerprint names a client
build that all of its users share, so a fingerprint bucket is kept per network. With Redis, the
buckets of keys the client cannot choose are shared between instances;
buckets keyed on a value the client wrote are kept on each instance.

### Headers for Key Extraction

```toml
[advanced_rate_limiting.headers]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `api_key` | string | `"X-API-Key"` | Header name for API key extraction |
| `user_id` | string | `"X-User-ID"` | Header name for user ID |
| `tenant_id` | string | `"X-Tenant-ID"` | Header name for tenant/org ID |
| `real_ip` | string | `"X-Real-IP"` | Header name for real IP |

### Global Limits

```toml
[advanced_rate_limiting.global_limits]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `requests_per_second` | u32 | `100000` | Global requests per second (DDoS protection) |
| `burst_size` | u32 | `50000` | Global burst size |

### Per-IP Limits

```toml
[advanced_rate_limiting.global_limits.per_ip]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `requests_per_second` | u32 | `1000` | Per-IP requests per second |
| `burst_size` | u32 | `500` | Per-IP burst size |
| `requests_per_minute` | u32? | `30000` | Per-IP requests per minute (sliding window) |
| `requests_per_hour` | u32? | `500000` | Per-IP requests per hour (sliding window) |

### Per-Fingerprint Limits

```toml
[advanced_rate_limiting.global_limits.per_fingerprint]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `requests_per_second` | u32 | `100` | Per-fingerprint requests per second |
| `burst_size` | u32 | `50` | Per-fingerprint burst size |
| `requests_per_minute` | u32? | `3000` | Per-fingerprint requests per minute |
| `requests_per_hour` | u32? | `50000` | Per-fingerprint requests per hour |

### Fingerprint-Based Limiting

```toml
[advanced_rate_limiting.fingerprint_limiting]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable JA3/JA4 fingerprint-based limiting |
| `prefer_over_ip` | bool | `false` | Use fingerprint as primary key (NAT scenarios) |
| `blocked_fingerprints` | array[string] | `[]` | Block known malicious fingerprints |
| `trusted_fingerprints` | map[string, PerKeyLimits] | `{}` | Higher limits for known good fingerprints |

#### Unknown Fingerprint Limits

```toml
[advanced_rate_limiting.fingerprint_limiting.unknown_limits]
```

More restrictive limits for unrecognized TLS fingerprints.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `requests_per_second` | u32 | `50` | Unknown fingerprint requests per second |
| `burst_size` | u32 | `25` | Unknown fingerprint burst size |
| `requests_per_minute` | u32? | `1500` | Unknown fingerprint per minute limit |
| `requests_per_hour` | u32? | `25000` | Unknown fingerprint per hour limit |

### Adaptive Rate Limiting

```toml
[advanced_rate_limiting.adaptive]
```

ML-inspired anomaly detection that learns normal traffic patterns.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Enable adaptive rate limiting |
| `baseline_window_secs` | u64 | `3600` | How long the baseline remembers: a sample this old weighs 1/e of a new one |
| `sensitivity` | f64 | `0.7` | Anomaly detection sensitivity (0.0-1.0) |
| `auto_adjust` | bool | `false` | Auto-adjust limits based on traffic |
| `min_samples` | u64 | `1000` | Samples (at most one a second while the key is active) before the baseline is used |
| `std_dev_multiplier` | f64 | `3.0` | Standard deviations for anomaly threshold |

### Per-Route Rate Limits

```toml
[advanced_rate_limiting.route_limits.NAME]
```

A limit applies to every request whose path its `pattern` matches, whatever
route serves it (where several patterns match, the longest); a limit with no
`pattern` applies to every request of the route `NAME` names, and a
configuration whose `NAME` is then no route's is refused. Each limit counts its
requests apart from the global limits and from every other limit.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `pattern` | string? | `null` | The paths the limit applies to: a prefix (`/api/login`), or a regular expression when it starts with `^` (`^/api/v[0-9]+/login$`), compiled at load and refused there if it is not one |
| `key_override` | string? | `null` | Override key resolution for this route |
| `exempt_keys` | array[string] | `[]` | Addresses or verified JWT subjects exempt from rate limiting. A value a client writes or can imitate earns no exemption, and such a `key_override` with `exempt_keys` is refused at load |

```toml
[advanced_rate_limiting.route_limits.NAME.limits]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `requests_per_second` | u32 | `100` | Route-specific requests per second |
| `burst_size` | u32 | `50` | Route-specific burst size |
| `requests_per_minute` | u32? | `null` | Route-specific per minute limit |
| `requests_per_hour` | u32? | `null` | Route-specific per hour limit |

### Composite Keys

```toml
[[advanced_rate_limiting.composite_keys]]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `name` | string | required | Name for logging/metrics |
| `keys` | array[string] | required | Keys to combine (e.g., `["header:X-Tenant-ID", "jwt_subject"]`) |
| `routes` | array[string] | `[]` | Routes this applies to (empty = all) |

```toml
[advanced_rate_limiting.composite_keys.limits]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `requests_per_second` | u32 | `100` | Composite key requests per second |
| `burst_size` | u32 | `50` | Composite key burst size |
| `requests_per_minute` | u32? | `null` | Composite key per minute limit |
| `requests_per_hour` | u32? | `null` | Composite key per hour limit |

---

## Security Settings

```toml
[security]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `max_request_size` | usize | `10485760` | Maximum request body size in bytes (10MB) |
| `max_buffered_body_bytes` | usize | `0` | The memory all request bodies together may occupy while the proxy holds them, on every transport; a request whose body would take the process past it is answered 503 with `Retry-After`. `0` = four bodies of `max_request_size`, and at least 256 MiB |
| `body_timeout_secs` | u64 | `20` | How long a request body may take to arrive before it has earned more: the allowance it starts with, extended one second for every `body_min_rate` bytes received (as Apache's mod_reqtimeout `body=20,MinRate=500`). A body that falls behind is answered 408 and what it held is let go, on TCP and HTTP/3. `0` = no limit |
| `body_min_rate` | u64 | `500` | The rate, in bytes a second, that earns a request body more time (`body_timeout_secs`) |
| `max_header_size` | usize | `65536` | Maximum header size in bytes (64KB) |
| `connection_timeout_secs` | u64 | `30` | Connection timeout in seconds |
| `dos_protection` | bool | `true` | Enable DoS protection |
| `blocked_ips` | array[string] | `[]` | Manually blocked IP addresses |
| `allowed_ips` | array[string] | `[]` | IP whitelist (empty = allow all) |
| `geoip_db_path` | path? | `"/var/lib/pqcrypta-proxy/geoip/GeoLite2-City.mmdb"` | MaxMind GeoIP (City) database path |
| `geoip_asn_db_path` | path? | `"/var/lib/pqcrypta-proxy/geoip/GeoLite2-ASN.mmdb"` | MaxMind GeoIP ASN database path |
| `blocked_countries` | array[string] | `[]` | Blocked country codes (ISO 3166-1 alpha-2, e.g., `["CN", "RU", "KP"]`) |
| `max_connections_per_ip` | u32 | `100` | Maximum concurrent client connections from one client (an IPv4 address, or the /64 an IPv6 address is in), on every listener including the conformance suite's, and maximum requests in flight from one address. Trusted addresses, `pentest_bypass_ips` and `proxy_protocol_trusted` peers are outside the connection count. `0` = no connection limit |
| `auto_block_threshold` | u32 | `10` | Suspicious patterns before auto-block |
| `auto_block_duration_secs` | u64 | `300` | Auto-block duration (5 minutes) |
| `error_4xx_threshold` | u32 | `100` | 4xx errors before checking rate |
| `min_requests_for_error_check` | u64 | `200` | Minimum requests before error rate check |
| `error_rate_threshold` | f64 | `0.7` | Error rate threshold (70%) to trigger suspicious |
| `error_window_secs` | u64 | `60` | Error tracking sliding window (1 minute) |
| `blocklist_dir` | path | `"/var/lib/pqcrypta-proxy/blocklists"` | Where a database sync writes `blocked_ips.json` (a JSON array of `{"ip", "expires_at"}`, an address or a CIDR, `expires_at` RFC 3339 or null); read every minute |
| `crawler_published_ranges` | bool | `true` | Verify crawlers against the address ranges their operators publish (Google, Bing, DuckDuckGo, Apple, OpenAI, Perplexity, Anthropic, Mistral AI, Amazon, Common Crawl, Ahrefs), fetched every six hours; off, by reverse DNS alone, which cannot verify DuckDuckBot |
| `refuse_refuted_crawler_names` | bool | `true` | Refuse a request whose AI crawler name its operator's published list or DNS refutes (rule `ai-crawler-spoof:<family>`), where the route's WAF blocks; never a pentest source, nor a client on the person's own machine (Claude Code) |
| `crawler_ranges_cache` | path | `"/var/lib/pqcrypta-proxy/state/crawler-ranges.json"` | Where the published ranges are cached between refreshes and restarts, in a directory the proxy's account writes, with when each operator's list was last fetched whole (`fetched`); `scripts/detect_bots_from_logs.sh` reads the default path |
| `blocklist_files` | array[path] | `[]` | Further lists in the same format, read with `blocked_ips.json`: another source's, such as a fleet's shared bans. The proxy holds their union; an entry first named this round takes its list's expiry, one named by two lists the later; a ban no list names any more is released; a list that exists but does not read or parse releases nothing that round; a missing list names nothing |
| `shared_egress_file` | path | `null` | Networks many people share at once (privacy relays' and VPNs' egress): a JSON array of `{"net": "<CIDR>", "what": "<name>"}`, such as a fleet keeps beside its bans, read with the synced blocklists. An address inside one is spared the proxy's own automatic blocks (rate and connection limits, the WAF, a suspicious fingerprint, a peer's mesh block for one of those): its requests are still refused one by one and limited, and a synced fingerprint ban still refuses a tool from it. An operator's, a configured, a geo and a synced block stand. An unreadable file keeps the networks last read. |
| `shared_egress_status_file` | path | `null` | Where the proxy writes what it holds of `shared_egress_file`, as JSON, each time that changes: the networks parsed, the entries skipped, the SHA-256 of the bytes read, the file's modification time, when it was read, and the last read that failed since. A fleet compares it with the list it put, so a node holding an older list is seen; `GET /security/status` says the same. |
| `trust_loopback` | bool | `true` | A client on loopback (127.0.0.0/8, `::1`) is trusted: outside the WAF, the rate limits, the blocklists and the per-address connection limit, as the host's own health checks and tools need. `false` holds it to every rule a client from outside meets, for a host where processes that are not the operator's can reach loopback. Reloadable |
| `trusted_internal_cidrs` | array[CIDR] | `[]` | Further ranges trusted as loopback is. Private ranges (RFC 1918, ULA) are trusted only when listed. Deprecated in favour of client certificates (`tls.require_client_cert`): a warning at startup names it while it is set |
| `zero_trust_mode` | bool | `false` | Refuse a configuration that trusts anything by address or reaches a backend in plaintext: every backend and pool server `tls_mode = "reencrypt"` or `"passthrough"`, `trusted_internal_cidrs` empty, `trust_loopback = false`, `tls.require_client_cert = true`, and an admin API that needs `admin.hmac_secret` or `admin.require_mtls`. Checked at startup and on every reload |
| `pentest_bypass_ips` | array[string] | `[]` | Authorised test sources: inspected by the WAF but never rate-limited or auto-banned. An entry is an address or a host name standing for the addresses it resolves to |
| `host_resolver` | socket address? | `null` | A validating resolver, reached over TCP, for the host names in `pentest_bypass_ips`. Only an answer it authenticates (AD bit) counts, refreshed every minute; without one, a name matches nothing |

### Proof-of-Work Challenge

```toml
[security.challenge]
```

A page load (a navigation, or a GET that accepts HTML) from an address a heuristic blocked -- request rate, error rate, a fingerprint seen too often -- gets an interstitial instead of a 403: the browser finds the number that solves an [ALTCHA](https://altcha.org) proof of work (about a second of SHA-256) and is given a pass, a `__Host-` cookie bound to its network and User-Agent, that lets it through those blocks. Other requests from the address are refused as before; a block an operator or the database made stands. A route with `[routes.security] challenge = true` asks every page load for a pass. The page, its script and worker are served by the proxy at `/.well-known/pqcrypta-challenge/`, under a policy that admits no inline code.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Off: a heuristic block refuses every request |
| `max_number` | u64 | `100000` | The challenge's range; a browser computes on average half this many SHA-256 digests |
| `pass_ttl_secs` | u64 | `3600` | How long a pass lets its browser through |
| `secret` | string? | `null` | The key challenges and passes are signed with, shared by nodes that honour each other's passes (at least 32 characters). Unset: the process's own, so passes lapse on restart |
| `translations` | table | `{}` | The interstitial in other languages, one table per BCP 47 language tag; each message it leaves out is English's. The browser's `Accept-Language` chooses by weight and order (a region takes its language, a language its region's), English when it asks for none of them; the page carries the language in `lang` and `dir`, and the response `Vary: Accept-Language`. Keys: `dir` (`ltr` or `rtl`), `title`, `explanation`, `working`, `progress` (`{percent}`), `done` (`{seconds}`), `no_script`, `could_not_start`, `did_not_finish`, `could_not_run`; each at most 1000 bytes. Ready translations, and the English template, are in [challenge-translations/](challenge-translations/) |

```toml
[security.challenge.translations.de]
title = "Ihr Browser wird geprüft"
explanation = "Der Datenverkehr aus Ihrem Netz wirkte automatisiert, daher bittet diese Seite Ihren Browser um etwa eine Sekunde Rechenarbeit, bevor es weitergeht. Nichts wird installiert oder gespeichert."
progress = "Wird geprüft… {percent} %"
done = "Fertig nach {seconds} s. Weiter…"
```

---

## TLS Fingerprint Detection

```toml
[fingerprint]
```

JA3/JA4 TLS fingerprint detection for identifying browsers, bots, and malware.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable TLS fingerprint detection |
| `malicious_block_duration_secs` | u64 | `3600` | Block duration for malicious fingerprints (1 hour) |
| `suspicious_block_duration_secs` | u64 | `300` | Block duration for suspicious fingerprints (5 minutes) |
| `suspicious_rate_threshold` | u64 | `100` | Request count to trigger suspicious rate check |
| `suspicious_rate_window_secs` | u64 | `60` | Time window for suspicious rate detection (1 minute) |
| `cache_max_age_secs` | u64 | `3600` | Fingerprint cache max age (1 hour) |
| `replay_detection` | bool | `true` | Flag one fingerprint that is not a browser's or a known crawler's arriving from many client networks (IPv4 /24, IPv6 /48) at once |
| `replay_window_secs` | u64 | `60` | Replay window |
| `replay_min_networks` | usize | `50` | Client networks within the window that flag a fingerprint |
| `replay_action` | string | `"log"` | `"log"` (warn and audit once a window) or `"block"` (also block each address for `suspicious_block_duration_secs`) |
| `drift_detection` | bool | `true` | Flag a client network presenting a different JA4 on most of its connections (a client rotating its fingerprint; a browser keeps one per transport) |
| `drift_window_secs` | u64 | `300` | Drift window |
| `drift_threshold` | f64 | `0.7` | Distinct fingerprints per connection that flag a network (more than 0, at most 1) |
| `drift_min_connections` | u32 | `12` | Connections from the network within the window before it is judged |
| `drift_action` | string | `"log"` | As `replay_action` |

---

## Circuit Breaker

```toml
[circuit_breaker]
```

Protects backends from cascading failures with automatic recovery.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable circuit breaker |
| `half_open_delay_secs` | u64 | `30` | Time before Open → Half-Open transition |
| `half_open_max_requests` | u32 | `3` | Max test requests in Half-Open state |
| `failure_threshold` | u32 | `5` | Failures to open the circuit |
| `success_threshold` | u32 | `2` | Successes to close from Half-Open |
| `stale_counter_cleanup_secs` | u64 | `300` | Stale counter cleanup interval (5 minutes) |

**Circuit States**:
- **Closed**: Normal operation, requests pass through
- **Open**: All requests fail fast (503), no backend requests
- **Half-Open**: Limited test requests to check backend recovery

---

## Connection Pool

```toml
[connection_pool]
```

HTTP connection pool settings for backend connections.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `idle_timeout_secs` | u64 | `90` | Idle connection timeout (seconds); a backend that announces a shorter keep-alive (`Keep-Alive: timeout=N`, which each pooled request asks for) has its connections reused for N less one second at most |
| `max_idle_per_host` | usize | `10` | Maximum idle connections per host |
| `max_connections_per_host` | usize | `100` | Requests in flight to a backend that sets no `max_connections` of its own; a request holds its place until its response body has been sent on, on every transport |
| `acquire_timeout_ms` | u64 | `5000` | Connection acquire timeout (5 seconds) |

---

## Load Balancer

```toml
[load_balancer]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable load balancing |
| `default_algorithm` | string | `"least_connections"` | Default algorithm for all pools |

**Algorithms**:
- `least_connections` - Routes to server with fewest active connections (default)
- `round_robin` - Simple rotation through servers
- `weighted_round_robin` - nginx-style smooth weighted distribution
- `random` - Random server selection
- `ip_hash` - Consistent hashing by client IP
- `least_response_time` - Routes to fastest responding server (EMA tracking)
- `uri_hash` - Affinity by request path, query string excluded (HAProxy `uri`)
- `url_param:<name>` - Affinity by one query parameter (HAProxy `url_param`); round-robin for a request without it
- `header:<name>` - Affinity by one request header (HAProxy `hdr(<name>)`); round-robin for a request without it
- `first_available` - Fills servers in declared order up to each one's `max_connections` (HAProxy `first`); a server with no limit is last
- `power_of_two_choices` - Two servers sampled at random, the less loaded per unit of weight taken (Envoy's default)

### Session Affinity

```toml
[load_balancer.session_affinity]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Enable session affinity globally |
| `cookie_name` | string | `"PQCPROXY_BACKEND"` | Cookie name for session tracking |
| `cookie_ttl_secs` | u64 | `3600` | Cookie TTL (0 = session cookie) |
| `cookie_secure` | bool | `true` | Use secure cookies (HTTPS only) |
| `cookie_httponly` | bool | `true` | Use HttpOnly cookies |
| `cookie_samesite` | string | `"lax"` | SameSite attribute. Options: `"strict"`, `"lax"`, `"none"` |

### Request Queue

```toml
[load_balancer.queue]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable request queuing when backends saturated |
| `max_size` | usize | `1000` | Maximum queue size per pool |
| `timeout_ms` | u64 | `5000` | Queue timeout (5 seconds) |

### Slow Start

```toml
[load_balancer.slow_start]
```

Gradually increases traffic to recovering backends.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable slow start |
| `duration_secs` | u64 | `30` | Duration for gradual traffic increase |
| `initial_weight_percent` | u32 | `10` | Initial weight percentage (1-100) |

### Connection Draining

```toml
[load_balancer.connection_draining]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `true` | Enable connection draining |
| `timeout_secs` | u64 | `30` | Max time to wait for connections to drain |

---

## Backend Pools

```toml
[backend_pools.POOL_NAME]
```

Backend pools group multiple servers for load balancing.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `name` | string | required | Pool name (used in routes as `backend = "name"`) |
| `algorithm` | string | `"least_connections"` | Load balancing algorithm (overrides global) |
| `health_aware` | bool | `true` | Skip unhealthy backends |
| `affinity` | string | `"none"` | Session stickiness. Options: `"none"`, `"cookie"`, `"ip_hash"`, `"header"` |
| `affinity_header` | string? | `null` | Header name when `affinity = "header"` |
| `queue_max_size` | usize? | `null` | Pool-specific queue size (overrides global) |
| `queue_timeout_ms` | u64? | `null` | Pool-specific queue timeout (overrides global) |
| `health_check_path` | string? | `null` | Path each server is asked, a GET over its own transport, healthy on a 2xx; without one, a server is healthy when it accepts a TCP connection |
| `health_check_interval_secs` | u64 | `10` | How often each server is asked, the first time as soon as the pool is built (so a member that is not running is known before requests go to it); a probe has half of it to answer, from 1 to 10 s. A server that fails is out of rotation until it answers again, then ramps up |

A member a request cannot reach (its connection refused or never made, so nothing of the request was sent) leaves rotation at once, without waiting for its breaker or its next health check, and the request goes to another member of the pool, whatever its method. Its health check puts it back when it answers.

### Pool Canary

```toml
[backend_pools.POOL_NAME.canary]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Route a share of new requests to the members that are canaries |
| `sticky` | bool | `true` | Keep a client on its canary with a cookie |
| `sticky_cookie_name` | string | `"PQCPROXY_CANARY"` | That cookie's name |
| `sticky_cookie_ttl_secs` | u64 | `3600` | Its Max-Age |
| `sticky_header` | string? | `null` | A request carrying this header goes to a canary |
| `auto_rollback` | bool | `false` | Suspend a canary whose error rate passes `rollback_error_rate` |
| `rollback_error_rate` | f64 | `0.05` | The threshold, more than 0 and at most 1 |
| `rollback_window_secs` | u64 | `60` | The rolling window the rate is measured over (more than 0) |
| `rollback_min_requests` | u64 | `10` | Requests in the window before a rollback can happen |
| `rollback_min_errors` | u64 | `3` | Errors in the window before a rollback can happen |
| `rollback_compare_stable` | bool | `true` | Roll back only when the canary's rate is above the stable members' by more than `rollback_error_rate` |
| `rollback_ignored_statuses` | [u16] | `[]` | 5xx statuses that are not the canary's errors |
| `ramp_percent` | [u8] | `[]` | A rollout's weights, ascending from 1 to 100: a member made a canary through the admin API without a weight steps through them |
| `ramp_step_secs` | u64 | `120` | How long each step lasts at least |
| `ramp_min_requests` | u64 | `10` | Requests the canary answers in a step before the rollout moves on |
| `auto_promote` | bool | `false` | Promote the canary when it has held the last step (needs `ramp_percent`): it becomes a stable member and the members it replaces drain. Otherwise it waits for `promote` |
| `cohort` | string | `"random"` | Who goes to the canary: `"random"` (each new request by chance), `"ip"` (each client by its address) or `"header:<name>"` (each by that header; by chance without it). A cohort gives the canary its share of the clients exactly, however few: a client met for the first time goes to the canary while the canary holds fewer than its share of the clients met, this one counted and rounded up, so the first client a rollout meets is the canary's and a 10% canary serves one client in ten. Each keeps its side while the weight holds and moves to the canary at most once as the weight rises, so state an instance holds for a client (a bound session's keys) changes hands once per rollout. Each rollout keeps its own book of clients (up to about a million; past that a new client is placed by a hash of its key) |

A member marked `canary = true` in a pool whose canary is not enabled is refused: it would take no requests.

The admin API's `POST /pools/{pool}/servers/{id}/canary` makes a member the canary at run time (`{"weight": n}` for a fixed share, no body for the ramp) and `POST /pools/{pool}/servers/{id}/promote` promotes it; `GET /canary` shows each pool's canaries and its rollout (`ramping`, `awaiting_promotion`, `promoted`, `rolled_back` or `ended`). A rollout outlives a config reload that keeps its canary.

### Pool Servers

```toml
[[backend_pools.POOL_NAME.servers]]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `address` | string | required | Server address (host:port) |
| `weight` | u32 | `100` | Weight for weighted algorithms (1-1000) |
| `priority` | u32 | `1` | Priority for failover (lower = higher priority) |
| `max_connections` | u32 | `100` | Maximum connections to this server |
| `timeout_ms` | u64 | `30000` | Request timeout (30 seconds) |
| `tls_mode` | string | `"terminate"` | TLS mode. Options: `"terminate"`, `"reencrypt"`, `"passthrough"` |
| `tls_cert` | path? | `null` | CA certificate for backend verification |
| `tls_skip_verify` | bool | `false` | Refused when true: the certificate is always verified; pin a self-signed backend or private CA with `tls_cert` |
| `tls_sni` | string? | `null` | Custom SNI hostname for TLS handshake |
| `cb_failure_threshold` | u32? | `null` | Consecutive failures that open this member's breaker (5 when unset) |
| `cb_success_threshold` | u32? | `null` | Consecutive successes of half-open trials that close it (3 when unset) |
| `cb_half_open_delay_secs` | u64? | `null` | How long an open breaker waits before a trial request (30 s when unset) |
| `canary` | bool | `false` | This member is a canary from the start (the pool's canary must be enabled) |
| `canary_weight_percent` | u8 | `0` | The share of new requests it takes as a canary, at most 100 |
| `disable_pooling` | bool | `false` | A connection per request, as for single backends |
| `retries` | u8? | `null` | Attempts after the first, as for single backends (2 when unset) |
| `retry_backoff_ms` | u64? | `null` | Before the first retry, doubled before each after it (50 ms when unset) |
| `retry_on` | [string]? | `null` | When a request goes to this member again (a connection that could not be made, when unset): `connect-failure`, `timeout`, `5xx`. One that still cannot reach it goes on to another member |

---

## Single Backends

```toml
[backends.BACKEND_NAME]
```

Single backend definitions (use backend pools for load balancing).

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `name` | string | required | Backend name (used in routes) |
| `type` | string | required | How requests reach it: `"http1"` (HTTP/1.1 over TCP, or TLS with `tls`/`tls_mode = "reencrypt"`; connections pooled), `"http2"` (one multiplexed connection: TLS with ALPN `h2`, or cleartext h2c with prior knowledge), `"http3"` (one QUIC connection, ALPN `h3`, always TLS), `"unix"` (HTTP/1.1 over a Unix socket; `address` is its path), `"tcp"` (raw bytes: only for WebTransport routes, whose streams it carries) |
| `address` | string | required | Backend address (e.g., `"127.0.0.1:8080"` or `"unix:/run/php-fpm.sock"`) |
| `tls_mode` | string | `"terminate"` | TLS mode. Options: `"terminate"`, `"reencrypt"`, `"passthrough"` |
| `tls` | bool | `false` | Legacy: Enable TLS (use `tls_mode` instead) |
| `tls_cert` | path? | `null` | CA certificate for backend verification |
| `tls_client_cert` | path? | `null` | Client certificate for mTLS |
| `tls_client_key` | path? | `null` | Client key for mTLS |
| `tls_skip_verify` | bool | `false` | Refused when true, as for backends |
| `tls_sni` | string? | `null` | Custom SNI hostname |
| `timeout_ms` | u64 | `30000` | Connection timeout (30 seconds) |
| `max_connections` | u32 | `100` | Requests in flight to this backend at once, for the whole process and every transport; a request holds its place until its response body has been sent on, and one that cannot have a place within `connection_pool.acquire_timeout_ms` is refused |
| `health_check` | string? | `null` | Path this backend is asked in the background, a GET over the transport its requests take, healthy on a 2xx (a `tcp` backend is connected to); the admin API's `/backends` and `pqcrypta_backend_up` report the last answer. Without one the backend is reported up |
| `health_check_interval_secs` | u64 | `30` | How often `health_check` is asked, under whatever configuration is current; a probe has half of it to answer, from 1 to 10 s |
| `retries` | u8? | `null` | Attempts after the first (2 when unset) |
| `retry_backoff_ms` | u64? | `null` | Before the first retry, doubled before each after it (50 ms when unset) |
| `retry_on` | [string]? | `null` | When a request goes again (`connect-failure` when unset): `connect-failure` (nothing was sent, whatever the method), `timeout` and `5xx` (only a method that may be repeated, its body replayable); any other name is refused |
| `circuit_breaker` | table? | `null` | `failure_threshold`, `half_open_delay_secs`, `success_threshold` in place of `[circuit_breaker]`'s |
| `disable_pooling` | bool | `false` | A connection per request rather than kept-alive ones |

### TLS Modes Explained

1. **`terminate`** (default): TLS terminates at proxy, plain HTTP to backend
   ```
   Client ←(HTTPS)→ Proxy ←(HTTP)→ Backend
   ```

2. **`reencrypt`**: TLS terminates at proxy, re-encrypts to backend
   ```
   Client ←(HTTPS)→ Proxy ←(HTTPS)→ Backend
   ```

3. **`passthrough`**: No TLS termination, SNI-based routing (use `[[passthrough_routes]]`)
   ```
   Client ←(HTTPS)→ Proxy ←(HTTPS)→ Backend (same TLS session)
   ```

---

## TLS Passthrough Routes

```toml
[[passthrough_routes]]
```

SNI-based routing without TLS termination.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `name` | string? | `null` | Route name for logging |
| `sni` | string | required | SNI hostname pattern (supports wildcards: `*.example.com`) |
| `backend` | string | required | Backend address (host:port) |
| `proxy_protocol` | bool | `false` | Enable PROXY protocol v2 for client IP preservation |
| `timeout_ms` | u64 | `30000` | Connection timeout |

---

## Routes

```toml
[[routes]]
```

Route configuration for request matching and forwarding.

### Basic Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `name` | string? | `null` | Route name for logging/metrics |
| `host` | string? | `null` | Host pattern (supports wildcards: `*.example.com`) |
| `backend` | string | `""` | Backend or pool name to route to |
| `priority` | i32 | `100` | Priority (lower = higher priority) |

### Path Matching (use one)

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `path_prefix` | string? | `null` | Match if path starts with value (e.g., `/api` matches `/api/v1`) |
| `path_exact` | string? | `null` | Match only the exact path (e.g., `/health` won't match `/health/db`) |
| `path_regex` | string? | `null` | Regex pattern for complex matching (e.g., `^/v[0-9]+/.*`) |

### Header Manipulation

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `add_headers` | map[string, string] | `{}` | Headers to add to backend request |
| `remove_headers` | array[string] | `[]` | Backend response headers not forwarded to the client, on every transport, a cached or streamed response included (the response, not the backend request) |
| `headers_override` | map[string, string] | `{}` | Override global security headers for this route |
| `forward_client_identity` | bool | `false` | Forward client identity header |
| `client_identity_header` | string? | `null` | Client identity header name |

### WebTransport

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `webtransport` | bool | `false` | Enable WebTransport for this route |
| `supports_websocket` | bool | `false` | Tunnel WebSockets on this route: an HTTP/1.1 upgrade (RFC 6455), an HTTP/2 extended CONNECT (RFC 8441) or an HTTP/3 one (RFC 9220), each opened to the backend as an HTTP/1.1 upgrade with the backend's TLS settings and the request's fields, within its `timeout_ms`; the backend's `Sec-WebSocket-Accept` is verified and the subprotocol and extensions it agreed to are passed to the client |
| `ws_idle_timeout_secs` | u64 | `300` | Close a WebSocket tunnel when nothing has moved either way for this long (0: never) |
| `stream_to_method` | string? | `null` | The HTTP method a WebTransport stream's or datagram's payload is forwarded to the backend with: `POST` (when unset), `PUT` or `PATCH`; any other value is refused when the configuration loads |

### Redirects

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `redirect` | string? | `null` | Where the route redirects: a path on this host, starting with `/`, or an `https://` URL on a host `server.redirect_hosts` names (a name server's root sent to the site's page about it); any other absolute URL is refused at load, so a route cannot become an open redirect. The request's path below the route's prefix and its query are joined under the target, never in place of its host |
| `redirect_permanent` | bool | `false` | 308 Permanent Redirect when true, 307 Temporary Redirect otherwise, on every transport; both keep the request's method and body |

### Special Modes

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `allow_http11` | bool | `false` | Allow HTTP/1.1 for this route (for search bots) |
| `skip_bot_blocking` | bool | `false` | Skip bot protection for this route: every User-Agent rule, attack tools included |
| `allow_credentialed_clients` | bool | `false` | Let curl, Wget, python-requests, python-urllib, Go, Java and empty User-Agents through when the request carries `X-API-Key` or `Authorization: Bearer`; scanners, scrapers and headless browsers stay blocked |
| `allow_programmatic_clients` | bool | `false` | The same clients with or without a credential, for public endpoints documented for scripts; scanners, scrapers and headless browsers stay blocked |
| `stripe_compatibility` | bool | `false` | Remove COEP/COOP headers (for Stripe.js) |
| `timeout_override_ms` | u64? | `null` | The backend timeout for this route's requests, in place of the backend's `timeout_ms`, over TCP and HTTP/3 alike, pool members included |

### CORS Configuration

```toml
[routes.cors]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `allow_origin` | string? | `null` | Allowed origin (e.g., `"https://example.com"`) |
| `allow_methods` | array[string] | `[]` | Allowed HTTP methods |
| `allow_headers` | array[string] | `[]` | Allowed request headers |
| `allow_credentials` | bool | `false` | Allow credentials (cookies, auth headers) |
| `max_age` | u64 | `0` | Preflight cache max age (seconds) |

---

## Environment Variables

Seven command-line options can be given by environment variable instead; the
configuration file itself is read only from the file (and its `--env`
overlay).

| Variable | Option | Description |
|----------|--------|-------------|
| `PQCRYPTA_CONFIG` | `--config` | Configuration file path |
| `PQCRYPTA_UDP_PORT` | `--udp-port` | Override the QUIC listener's UDP port |
| `PQCRYPTA_ADMIN_PORT` | `--admin-port` | Override the admin API's port |
| `PQCRYPTA_LOG_LEVEL` | `--log-level` | Log level; unset, `[logging] level`, then `info` |
| `PQCRYPTA_JSON_LOGS` | `--json-logs` | JSON logs (`true`/`false`); unset, `[logging] format`, then text |
| `PQCRYPTA_WATCH_CONFIG` | `--watch-config` | Reload when the file changes (default `true`) |
| `PQCRYPTA_ENV` | `--env` | The overlay `<config-stem>.<env>.toml` merged over the file |

`PQCRYPTA_CREDENTIALS_DIRECTORY` is where a command run outside the service
(`--admin`, a script) finds the credentials a secret setting names, when it has
no `$CREDENTIALS_DIRECTORY` of its own (see [Secrets](#secrets)).
`PQCRYPTA_GIT_COMMIT` names the commit in `--version` at build time.

---

## CLI Arguments

The options are `pqcrypta-proxy --help`, printed whole in the README's
[CLI Arguments](../README.md#cli-arguments), which `tests/docs.rs` holds to the
binary. An option on the command line wins over its environment variable
(`PQCRYPTA_*`, named there), which wins over the file's setting where there is
one (`[logging] level` and `format`), which wins over the built-in default.

---

## Transport Steering

```toml
[transport_steering]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Master opt-in switch for QUIC transport-aware steering |
| `pacing_enabled` | bool | `false` | Enable transport-aware pacing hints for constrained links |
| `coalescing_enabled` | bool | `false` | Enable safe-GET/HEAD request coalescing on constrained links |
| `stale_fallback_enabled` | bool | `false` | Serve stale responses strictly within origin RFC 5861 `stale-while-revalidate` / `stale-if-error` grants |
| `rtt_threshold_ms` | u64 | `150` | Smoothed RTT threshold (ms) at or above which a path is classified as constrained |
| `loss_threshold_bps` | u32 | `200` | Packet loss threshold in basis points (`200` = 2.00%) for constrained classification |
| `cwnd_threshold_bytes` | u64 | `16384` | Congestion window threshold (bytes) at or below which a path is constrained |
| `coalesce_window_ms` | u64 | `15` | Coalescing join window (ms) for identical safe requests |
| `max_pacing_bps` | u64 | `0` | Optional bytes/sec pacing ceiling for constrained links (`0` = unlimited) |

---

## Security Mesh

```toml
[security_mesh]
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Enable the authenticated QUIC security gossip mesh (restart required on change) |
| `node_id` | string | `"edge-1"` | Unique identifier for this node (`origin_node`) |
| `bind_addr` | string | `"127.0.0.1:9443"` | Local UDP socket address for the mesh mTLS QUIC listener (restart required) |
| `peers` | array[string] | `[]` | Explicit list of peer `ip:port` socket addresses (restart required) |
| `ca_cert_path` | string | `null` | Dedicated mesh CA certificate path (separate from `[tls]`, restart required) |
| `cert_path` | string | `null` | Dedicated mesh node certificate path (separate from `[tls]`, restart required) |
| `key_path` | string | `null` | Dedicated mesh node private key path (separate from `[tls]`, restart required) |
| `server_name` | string | `"mesh.pqcrypta.internal"` | Expected TLS server name when dialing peers over mTLS QUIC |
| `signing_key_path` | string | `null` | Path to this node's PKCS#8 ML-DSA-65 envelope signing key (restart required) |
| `peer_public_keys` | object | `{}` | Map of `node_id` to hex-encoded ML-DSA-65 public key for envelope verification |
| `max_clock_skew_secs` | u64 | `10` | Maximum allowed clock skew in seconds for incoming envelopes |
| `max_remote_ttl_secs` | u64 | `300` | Maximum lifetime in seconds for any remote IP block |
| `max_updates_per_peer_per_sec` | u32 | `100` | Per-peer envelope rate budget per 1-second window |
| `sync_interval_ms` | u64 | `250` | Batch flush interval in milliseconds |

---

## See Also

---

- [example-config.toml](../config/example-config.toml) - Complete example with all options
- [SECURITY.md](SECURITY.md) - Security hardening guide
- [README.md](../README.md) - Quick start guide
