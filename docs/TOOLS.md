# Tools

The telemetry wall, the speed test, the examples and the pentest suite. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Telemetry Wall

The Telemetry Wall is a native WebTransport handler at `/telemetry` (default `wss://api.pqcrypta.com:4433/telemetry`) that streams real-time transport-layer data without any backend involvement.

### What it demonstrates

QUIC's key advantage over TCP is that stream-level impairment on one stream does **not** affect other streams. The Telemetry Wall makes this concrete: impair channel `ch3` and watch channels `ch1`, `ch2`, `ch4`, `ch5`, `ch6` continue uninterrupted. The equivalent on HTTP/2 or WebSocket over TCP would stall all streams.

### Session structure

| Stream | Type | Rate | Content |
|--------|------|------|---------|
| `ch1`–`ch6` | Server uni-streams | 20 Hz | Throughput frames (~32 KB virtual per frame ≈ 5 Mbps per channel) |
| Stats | Server uni-stream | 10 Hz | RTT, CWND, CPU %, memory %, uptime |
| Control | Bidi-stream | Client-driven | Impairment and heal commands |
| Datagrams | — | Echo | RTT and packet-loss measurement |

Session idle timeout: 5 minutes. Hard cap: 60 minutes.

### Wire protocol

All stream frames use a 4-byte big-endian length prefix followed by JSON:

```
[u32 BE length][JSON bytes]
```

**Channel header** (first frame on each uni-stream):
```json
{"stream_type":"channel_header","channel":"ch1","rate_hz":20}
```

**Throughput frame**:
```json
{"t":1234567.890,"seq":42,"channel":"ch1","bytes_total":1048576,"impaired":false,"impairment":null}
```

**Stats frame**:
```json
{"t":1234567.890,"rtt_ms":23.5,"cwnd_bytes":1250000,"cpu_pct":8.3,"mem_pct":42.1,"uptime_s":86400}
```

### Impairment commands (client → server on control bidi-stream)

```json
{"cmd":"impair","channel":"ch3","type":"delay_ms","intensity":200.0,
 "pattern":"burst","burst_freq_s":5.0,"burst_dur_ms":500.0,"duration_s":30.0}

{"cmd":"heal","channel":"ch3"}
{"cmd":"heal_all"}
```

**Impairment types**: `delay_ms`, `loss_pct`, `bandwidth_kbps`, `jitter_ms`, `disconnect`

**Patterns**: `constant`, `burst` (periodic spike), `random`

Server acknowledges each command:
```json
{"type":"ack","cmd":"impair","channel":"ch3","ok":true}
```

---

## Speed Test

The speed test handler at `/speedtest` (`wss://api.pqcrypta.com:4433/speedtest`) provides a side-by-side QUIC vs TCP throughput comparison from the same server.

### How the QUIC vs TCP comparison works

The proxy has two config options that together enable independent TCP and QUIC measurements in the browser:

- `tcp_only_hosts` in `[server]`: listed hostnames get `Alt-Svc: clear`, evicting any cached QUIC upgrade so the browser stays on TCP/TLS. A request for one that still arrives over HTTP/3 — coalesced onto a connection made for another name on the same address — is answered `421 Misdirected Request` (RFC 9110 §15.5.20), which browsers retry on a new connection; it was a 404, which failed a TCP speed test's request outright.
- `http11_only_hosts` in `[server]`: listed hostnames suppress the `h2` ALPN token, forcing HTTP/1.1. The browser then opens one TCP connection per `fetch()` stream instead of coalescing onto an HTTP/2 pipe — giving each parallel speed test stream its own TCP flow.

The QUIC path uses WebTransport streams natively; the TCP path uses HTTP/1.1 connections to the same backend. Both paths hit the same server, measuring the protocol itself rather than network distance.

### Upload meter

A browser uploads over several streams or connections at once and stops them at its time limit, so neither one stream's own figures nor what the page handed to its send buffer describe the upload. Each upload names its test with a 128-bit id (`"test"` in the WebTransport command, `?test=` on `POST /speedtest/tcp-upload-stream` over TCP or HTTP/3), and every stream carrying that id adds what it receives to one meter in the proxy process: bytes per 50 ms bucket, counted on arrival. The client reads it with the `meter` op on its WebTransport session, or `GET /speedtest/tcp-upload-meter?test=ID` on a TCP-only host, while the test runs and after it, and computes one rate over the whole test from what the server received. Meters last three minutes and are capped overall and per client address.

### What one client may take

The speed test moves as much data as a link carries and its route analysis starts probe processes, so each client network (an IPv4 address, an IPv6 /64) is held to, over WebTransport and TCP alike: as many test streams at once as the page's largest QUIC upload pool runs (32 WebTransport sessions of four streams, since a browser keeps about 128 KB in flight per session) and eight control streams beside it, a limit the node's `info` answer gives so the page fits its pool under it; an hourly allowance of 16 GiB down and 8 GiB up, drawn on as the bytes move, 16 MiB at a time, so transfers side by side hold only what they are about to move and cannot overdraw it; one upload of at most 500 MB and two minutes; one route analysis at a time, 30 s apart, with at most four on the server at once (each probe process is killed at its time limit). A refusal is `429` over TCP, or an error frame over WebTransport (`too_many_streams`, `budget_exhausted`, `busy`), with when to try again.

### Latency over TCP

Every response on a TCP-only speed-test host carries `Timing-Allow-Origin` for the allowed front ends, so the page can read the full Resource Timing entry: `responseStart − requestStart` is one round trip plus the handler's time, without the browser's fetch and scheduling overhead around it.

### Operations (JSON over length-prefixed frames)

| Operation | Client sends | Server sends |
|-----------|-------------|--------------|
| `download` | `{"op":"download","bytes":N}` | 1-byte status + N raw bytes |
| `upload` | `{"op":"upload","bytes":N,"test":ID}` + N raw bytes | `{"bytes_received":M,"duration_ms":D,"throughput_mbps":T}`; with `test`, counted on that test's meter |
| `meter` | `{"op":"meter","test":ID}` | The test's meter: `bucket_ms`, `buckets` (bytes per bucket from the first byte), `bytes`, `span_ms`, `streams`, `open` |
| `info` | `{"op":"info"}` | Server capabilities JSON |
| `geoip` | `{"op":"geoip"}` | Client IP, city, country, ASN |
| `traceroute` | `{"op":"traceroute"}` | Stream of hop frames with per-hop GeoIP, then `{"type":"done"}` |

**Datagram echo**: any datagram ≥ 8 bytes is echoed immediately. Client embeds a send timestamp in the payload to compute RTT and count loss.

### Limits

| Parameter | Value |
|-----------|-------|
| Max download | 1 GB per stream or request, on every transport (client time-limits it) |
| Max upload | 500 MB |
| Download chunk | 256 KB (keeps QUIC send buffer full) |
| Session idle timeout | 5 minutes |
| Session hard cap | 30 minutes |
| Sessions per client address | 64 (`webtransport_max_sessions_per_client`); the page's upload opens up to 32, since a browser holds about 128 KB in flight per WebTransport session |
| Sessions per origin | 4096 (`webtransport_max_sessions_per_origin`): every visitor of a page shares its origin, so this bounds the site, not a visitor |

---

## Examples

### `speedtest-probe` — the speed test from the command line

```bash
cargo run --release --example speedtest-probe -- https://api.pqcrypta.com:4433/speedtest --origin https://pqcrypta.com
```

Datagram round trips, a time-bounded download over parallel streams and an upload read back from the node's meter, without a browser's limits in the way: what the node and the path can carry, to check a page's figures against.

### `masque-client` — a MASQUE (RFC 9298) reference client

```bash
cargo run --example masque-client -- <relay:port> <target:port> <name>
cargo run --example masque-client -- pqcrypta.com:443 1.1.1.1:53 example.com
```

Opens an HTTP/3 connection, sends an Extended CONNECT with `:protocol = connect-udp`,
and relays one DNS query to the target resolver as an HTTP Datagram. Written to be read:
it is the shortest complete demonstration of the CONNECT-UDP flow, including the
quarter-stream-ID framing that RFC 9297 uses to bind a connection-global datagram back to
its request stream.

Three things it gets right that are easy to get wrong:

1. **The CONNECT stream is not finished.** The stream *is* the session; closing the send
   side tells the relay to tear the UDP socket down, and datagrams then vanish silently
   with a 200 OK already in hand.
2. **Both `SETTINGS_H3_DATAGRAM` and `SETTINGS_ENABLE_CONNECT_PROTOCOL` are negotiated.**
   Separate settings; without the second, `:protocol` is not legal on the request.
3. **Inbound datagrams are filtered by quarter stream ID.** Every datagram on the
   connection reaches every reader.

A standalone copy that builds against upstream `quinn`/`h3` rather than the vendored noq
forks is published at <https://pqcrypta.com/masque/>, for people who want the client
without the proxy.

## Pentest Suite

The `pentests/` directory contains 32 automated black-box attack scripts across 12 phases, used to continuously validate pqcrypta-proxy's security posture. No source access is required — all scripts target the public HTTP surface.

### Quick start

```bash
cd pqcrypta-proxy/pentests
cp config.demo.sh config.sh
vi config.sh   # set TARGET and API_TARGET at minimum

./preflight.sh             # check required tools
./run_all.sh               # all 32 scripts
./run_all.sh --skip-slow   # skip TLS deep-scan and resilience/chaos
./run_all.sh --local        # tighter timing thresholds (LAN / same datacenter)
./run_all.sh --phase 5     # single phase
```

### Phase map

| Phase | Scripts | Attack category |
|-------|---------|-----------------|
| 1 | 14 | Reconnaissance & information disclosure |
| 2 | 01, 12 | WAF bypass & advanced evasion |
| 3 | 02, 03 | Bot detection bypass, header injection |
| 4 | 07, 06, 13 | HTTP smuggling (1.1/2/3/WebTransport), TLS/SSL, WebSocket |
| 5 | 08, 09, 05, 10, 11, 04 | SSRF, cache poisoning, API auth, crypto fuzzing, timing oracles, rate limiting |
| 6 | 15, 19, 20 | Auth hardening, session security, MFA bypass, access control |
| 7 | 16, 17, 23 | Business logic, race conditions, CSP, client-side JS |
| 8 | 21, 22, 18 | Supply chain, cloud/infra, resilience & chaos |
| 9 | 24 | Data privacy & PII exposure |
| 10 | 25, 26, 27 | Container/K8s runtime, CI/CD pipeline, database & storage |
| 11 | 28 | AI / LLM attack surface (prompt injection, context bleed) |
| 12 | 29, 30, 31, 32 | XXE, SSTI, file upload, gRPC/Protobuf |

### Protocol coverage

| Protocol | Coverage |
|----------|----------|
| HTTP/1.1 | CL.TE and TE.CL smuggling via raw `nc`, all WAF / auth / API tests |
| HTTP/2 | TE rejection (RFC 9113 §8.2.2), Rapid Reset (CVE-2023-44487), all API tests |
| HTTP/3 / QUIC | `curl --http3` with Alt-Svc fallback detection; WAF and rate-limit tests |
| WebTransport | TCP probe on `QUIC_PORT`, HTTP/3 QUIC framing |
| WebSocket | RFC 6455 upgrade, auth bypass, token-in-query-string, RFC 8441 H2 WS |

### Pentest bypass IP

Add your test runner IP to `pentest_bypass_ips` in `[security]` to skip rate-limiting and auto-block **without disabling the WAF**:

```toml
[security]
# Remove after the engagement ends.
pentest_bypass_ips = ["YOUR.RUNNER.IP.HERE"]
```

A runner whose address changes (a home connection) can be listed by host name instead. The name stands for the addresses it resolves to, and DNS carries each change. Names resolve only through `host_resolver`, a validating resolver reached over TCP. Only an answer it authenticates counts, because a forged answer would exempt the forger:

```toml
[security]
pentest_bypass_ips = ["runner.example.com"]
host_resolver = "127.0.0.1:53"
```

Effect: rate limiting and auto-block are disabled for listed IPs (preventing mid-run lockout), but the WAF still executes — attack payloads still return 403, confirming WAF detection is working. Script 04 (rate limiting) needs a non-bypassed IP to test the limiter itself.

### Output

Each run writes to `results/run_YYYYMMDD_HHMMSS/`:

```
results/run_20260522_153000/
├── MASTER_REPORT.txt     # full concatenated output
├── SUMMARY.tsv           # machine-readable: phase<TAB>script<TAB>name<TAB>status<TAB>findings<TAB>warns<TAB>duration_s
├── 01_waf_bypass.txt
├── 07_advanced_smuggling.txt
└── ...
```

| Exit code | Meaning |
|-----------|---------|
| `0` | All scripts passed — no findings, no warnings |
| `1` | At least one `[WARN]` or `[VULN]` finding |
| `2` | One or more scripts failed with an execution error |
| `3` | Preflight check failed or `scope_guard.sh` refused the target |

### Timing oracle methodology (script 11)

50 samples per test group, `python3 statistics.mean` + `pstdev` per group, alert threshold 3σ above baseline mean. Minimum floor: 15 ms remote, 3 ms with `--local`. Tests: API key oracle, admin login timing, decrypt padding oracle, WAF timing side-channel.

### Required tools

`bash 5.0+`, `curl`, `python3`, `openssl`, `nc`, `dig`, `jq`. Optional: `hey` (race conditions), `websocat` (WebSocket), `grpcurl` (gRPC), `testssl.sh` (TLS deep-scan), `nikto` (web scan).

---
