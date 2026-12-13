# Observability

Metrics and OpenTelemetry tracing. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Metrics

### Latency Percentiles (p50 / p95 / p99)

Latency percentiles are computed from a **double-buffered 5-minute sliding window** rather than a cumulative histogram. The active buffer accumulates request durations; every 2.5 minutes the buffers rotate, so reported percentiles always reflect the last 2.5–5 minutes of live traffic. Historical outliers from startup or past load spikes do not pollute current readings.

Percentiles are interpolated using **Prometheus-style linear interpolation** within each bucket. The histogram uses 19 buckets with boundaries chosen to match SLO thresholds: 1, 5, 10, 25, 50, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 2500, 5000, 10000, 30000 ms, and +Inf. This avoids the step-function snapping seen with coarse bucket boundaries (a p99 of 1001 ms reported as 2500 ms).

### Traffic, Challenges and Certificates

Beside the request, connection, TLS, rate-limit and WAF families, `/metrics`
(and `/metrics/json`) carries:

| Metric | Type | What it counts |
|--------|------|----------------|
| `pqcrypta_requests_by_country_total{country}` | counter | Requests judged, by the client's country in the GeoIP database (`ZZ` where it has none); a country appears once it has a request |
| `pqcrypta_request_body_bytes` | histogram | Request bodies by declared size (`Content-Length`), in power-of-four buckets from 256 B to 64 MiB |
| `pqcrypta_challenges_total{outcome}` | counter | Proof-of-work challenges `issued`, and solutions `passed` or `failed` |
| `pqcrypta_certificate_not_after_seconds{domain,kind}` | gauge | When each served certificate expires, the primary and the ML-DSA companion |

The first two are what a baseline of the traffic needs to see a change no
per-request rule does: one country's share rising far above its usual share for
that hour of the week, or bodies far larger than usual. The last is what an
alert on a renewal that has not happened reads.

### Health Checks and the Metrics

Every request the proxy serves counts in its metrics and its latency
histogram. `x-health-check-bypass` is a header only the proxy may set
(`PROXY_ONLY_HEADERS`, with `x-webtransport-proxy`): one a client sends is
stripped on every listener before anything reads it. It used to keep requests
out of these figures for anyone who sent it, and to walk a scanner past the
bad-bot rules. A synthetic check that must not count reaches its backend
directly, not through the proxy.

### WAF Blocked Requests

A request the WAF refuses (its own rules or CRS, in block mode) is answered
`403` with `x-waf-block: 1`, on every transport, so whatever reads the
responses -- a backend's middleware, a monitor -- can tell a refusal for what
the request carried from a failure. A refusal of the address itself (the
blocklist, its location, a rate limit) carries no such header.

## OpenTelemetry Distributed Tracing

PQCrypta Proxy supports end-to-end distributed tracing via the OpenTelemetry SDK. When enabled, every HTTP request creates a span that is stitched into the incoming trace (if one is present) and propagated to upstream backends.

### Propagation Formats

| Format | Headers | Notes |
|--------|---------|-------|
| W3C Trace Context (W3C Recommendation) | `traceparent`, `tracestate` | Extracted first; highest priority |
| B3 Multi-header | `x-b3-traceid`, `x-b3-spanid`, `x-b3-sampled` | Fallback extract; always injected |
| B3 Single-header | `b3` | `{traceId}-{spanId}-{flag}` compact form; also injected |

Both W3C and B3 formats are injected into every upstream request so Jaeger, Zipkin, Tempo, and W3C-compatible backends can all correlate traces from a single proxy deployment.

### Transport Coverage

Trace context extraction and injection is active on **all four transports**:
- **HTTP/1.1 + HTTP/2** — axum `trace_context_middleware` extracts from `HeaderMap` before the first handler runs
- **HTTP/3 / QUIC** — extracted from the incoming H3 header map before any routing
- **WebTransport** — same QUIC path; context propagated into backend requests
- **Backend requests** — `inject_current_context_into_map()` stamps both formats into every proxied request

### Configuration

```toml
[otel]
# Enable distributed tracing (disabled by default)
enabled = true

# Service name reported in spans and to the collector
service_name = "pqcrypta-proxy"

# OTLP HTTP/JSON endpoint — works with Jaeger, Grafana Tempo,
# OpenTelemetry Collector, Honeycomb, Lightstep, etc.
otlp_endpoint = "http://localhost:4318"

# Sampling ratio: 1.0 = always, 0.0 = never, 0.1 = 10% of root spans
# Uses ParentBased(TraceIdRatioBased) — child spans inherit parent decision
sample_ratio = 1.0

# Who may name the trace a request continues (addresses or CIDR ranges):
# the proxy's own tracing peers, such as a load balancer in front of it.
# A request from anywhere else begins a trace of the proxy's own, sampled by
# sample_ratio, and keeps the traceparent/B3 context it sent as a span link,
# so a client cannot choose trace IDs or mark every request sampled.
trusted_parents = []

# Optional resource attributes added to every exported span
# [otel.resource_attributes]
# deployment.environment = "production"
# host.name = "proxy-1"
```

### Access Log Correlation

When tracing is active, every access-log line includes a `trace_id=<hex>` field so log entries can be looked up directly in Jaeger or Tempo:

```
203.0.113.42 - - [02/Mar/2026:14:23:01 +0000] "GET /api/v1/users HTTP/3" 200 1542 "-" "curl/8.5.0" host="api.pqcrypta.com" time=18ms trace_id=4bf92f3577b34da6a3ce929d0e0e4736
```

### Span Export

Spans are batched and exported asynchronously via OTLP HTTP/JSON (no protobuf dependency — uses the existing `reqwest` client). The global tracer provider is a NOOP until `init_otel()` is called after config loads, so startup spans are silently dropped; all request-handling spans are fully exported. On graceful shutdown, the batch queue is flushed before the process exits.
