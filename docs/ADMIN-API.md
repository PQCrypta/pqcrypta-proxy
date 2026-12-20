# Admin API

The admin API's routes. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Admin API

### Endpoints

**Public (no authentication required):**

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Liveness only, `{"status":"healthy"}`: safe for load-balancer probes, and says nothing about the node (the version, traffic and backends are the authenticated `/metrics`, `/metrics/json` and `/backends`) |

**Protected** (by the configured admin authentication: the bearer token or, under `require_mtls`,
the client certificate; with `hmac_secret`, a signed request; `GET` of the three
`/metrics` routes also with `metrics_token`, unsigned — see
[Admin API Authentication](SECURITY-FEATURES.md#admin-api-authentication-1)):

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/metrics` | GET | Prometheus metrics (comprehensive) |
| `/metrics/json` | GET | JSON metrics snapshot |
| `/metrics/errors` | GET | Per-endpoint error counts and recent failure log. Filter with `?type=client` (4xx) or `?type=server` (5xx) |
| `/metrics/paths` | GET | Multipath QUIC (RFC 10069) path events since the process started: paths established, abandoned and discarded beyond each connection's first, and the 32 most recent, each with that path's RTT, congestion window and MTU, or its final loss or reason; a peer is named as `this host` or by its address family, never by its address |
| `/reload` | POST | Reload configuration — audit logged |
| `/shutdown` | POST | Graceful shutdown — audit logged |
| `/config` | GET | Read-only config view |
| `/backends` | GET | Each backend's health as the background probes last found it: up or down, the answer (`HTTP 200`, or why it failed) and when it was asked |
| `/tls` | GET | TLS certificate info |
| `/ocsp` | GET | OCSP stapling status |
| `/ocsp/refresh` | POST | Force OCSP response refresh *(5-min cooldown)* |
| `/acme` | GET | ACME certificate status |
| `/acme/renew` | POST | Force certificate renewal *(1-hour cooldown)* |
| `/ratelimit` | GET | Rate limiter status and statistics |
| `/ratelimit/reset/{key}` | POST | Clear a client's rate-limit buckets; `key` is a whole key (`SourceIp:203.0.113.7`) or its value |
| `/blocklist` | GET | Blocked addresses and networks, with reason, and the synced fingerprint bans (a JA4, from an address, a network or everywhere) |
| `/blocklist/block/{ip}` | POST | Block an address on every listener — audit logged |
| `/blocklist/unblock/{ip}` | POST | Lift a block on every listener — audit logged |
| `/security/status` | GET | Which protections are on and what they have loaded, the shared egress networks included (`shared_egress`: the file, the networks parsed and skipped, the SHA-256 of the bytes read, the file's modification time, when it was read, and a failed read since) |
| `/security/geoip/{ip}` | GET | What the GeoIP and ASN databases say about an address, and whether a location rule blocks it |
| `/security/fingerprints` | GET | Observed fingerprints, one per JA4, most recently seen first (`?limit=N`) |
| `/security/threats` | GET | What is being refused, and why |
| `/security/mesh` | GET | Authenticated QUIC security mesh status, mTLS peer count, and replay/rate counters |
| `/security/mesh/peers/{node_id}/drop` | POST | Drop and drain every active remote block and JA4 ban originating from a peer |
| `/waf/explain` | POST | Every WAF rule a request matches and what enforcement would do, without counting it |
| `/health/quic` | GET | QUIC listener health — port, migration status, active connections |
| `/health/webtransport` | GET | WebTransport health — active sessions, allowed origins, limits |
| `/canary` | GET | Canary servers, their weights and state |
| `/canary/suspend/{server_id}` | POST | Take a canary out of rotation: `{"pool": "<pool>"}` |
| `/canary/resume/{server_id}` | POST | Put a suspended canary back: `{"pool": "<pool>"}` |
| `/canary/weight/{server_id}` | POST | Set a canary's share of traffic: `{"pool": "<pool>", "percent": n}` |
| `/pools` | GET | Load-balancer pools: servers, load, circuit breakers, draining |
| `/pools/{pool}/servers/{server_id}/canary` | POST | Make one server the pool's canary: `{"weight": n}` (as `application/json`) for a fixed share, or no body for the pool's ramp |
| `/pools/{pool}/servers/{server_id}/{action}` | POST | `drain`, `undrain`, `healthy`, `unhealthy` or `promote` for one server |
| `/cache` | GET | Response cache statistics |
| `/cache/purge` | POST | Purge the response cache: everything, one host and path prefix (`?host=&prefix=`), or one URL (`?host=&path=`) |
| `/moq` | GET | Media over QUIC relay: versions, sessions, tracks, cache, counters (404 where `[moq]` is off) |
| `/moq/sessions` | GET | MoQ sessions open now: peer, transport, version, the peer's MOQT_IMPLEMENTATION, path |
| `/moq/tracks` | GET | Tracks the relay holds: Largest Object, publishers, subscribers, cached bytes |
| `/moq/namespaces` | GET | Namespaces publishers advertise (serialized form, draft-ietf-moq-transport section 8.8) |
| `/transport/steering` | GET | Opt-in QUIC transport-aware steering status, guardrail skips, and RFC 5861 stale counters |
| `/pqc/posture` | GET | End-to-end HNDL exposure posture, configured vs connected origin telemetry, and shadow PQC enforcement report |
| `/pqc/shadow/reset` | POST | Restart the `/pqc/posture` report window (`since_unix`) while leaving `/metrics` counters monotonic |

### Example

```bash
# Health check (the one route that needs no credential)
curl http://127.0.0.1:8081/health

# Prometheus metrics
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/metrics

# Reload configuration
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/reload

# Reload TLS certificates only
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/reload -d '{"tls_only":true}'
```
