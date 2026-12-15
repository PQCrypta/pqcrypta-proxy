#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Self-contained reproducible benchmark for [transport_steering] (#421):
# 1. Builds pqcrypta-proxy and starts both an ephemeral local HTTP origin
#    and the proxy itself.
# 2. Measures TTFB (curl time_starttransfer), proxy CPU time per request
#    (/proc/<pid>/stat), and origin connections with steering OFF.
# 3. Reloads the proxy via /reload with [transport_steering] enabled and
#    re-runs constrained (delayed) and unconstrained workloads.
# 4. Prints a side-by-side comparison.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

REQUESTS="${REQUESTS:-200}"
PROXY_PORT="${PROXY_PORT:-18443}"
ADMIN_PORT="${ADMIN_PORT:-18081}"
ORIGIN_PORT="${ORIGIN_PORT:-18080}"
CONSTRAINED_DELAY_MS="${CONSTRAINED_DELAY_MS:-180}"
ADMIN_TOKEN="bench-token-0123456789abcdef"

if [[ ! -x "$ROOT_DIR/target/release/pqcrypta-proxy" ]]; then
  echo "Building release pqcrypta-proxy..."
  cargo build --release --bin pqcrypta-proxy
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "$PROXY_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "${ORIGIN_PID:-}" ]]; then
    kill "$ORIGIN_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Generate self-signed cert for local proxy
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TMP_DIR/key.pem" -out "$TMP_DIR/cert.pem" \
  -days 1 -subj "/CN=localhost" >/dev/null 2>&1

# Start a minimal local HTTP origin
python3 - <<PY "$ORIGIN_PORT" >/dev/null 2>&1 &
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Cache-Control", "public, max-age=1, stale-while-revalidate=30")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *args): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
ORIGIN_PID=$!

write_cfg() {
  local steering_enabled="$1"
  cat > "$TMP_DIR/proxy.toml" <<EOF
version = 1

[server]
bind_address = "127.0.0.1"
https_port = $PROXY_PORT
udp_port = $PROXY_PORT
http_port = 0

[tls]
cert_path = "$TMP_DIR/cert.pem"
key_path = "$TMP_DIR/key.pem"

[admin]
enabled = true
bind_address = "127.0.0.1"
port = $ADMIN_PORT
auth_token = "$ADMIN_TOKEN"

[backends.origin]
address = "127.0.0.1:$ORIGIN_PORT"
tls_mode = "terminate"

[[routes]]
name = "bench"
path_prefix = "/"
backend = "origin"

[transport_steering]
enabled = $steering_enabled
pacing_enabled = $steering_enabled
coalescing_enabled = $steering_enabled
stale_fallback_enabled = $steering_enabled
rtt_threshold_ms = 150
EOF
}

write_cfg "false"
"$ROOT_DIR/target/release/pqcrypta-proxy" --config "$TMP_DIR/proxy.toml" >"$TMP_DIR/proxy.log" 2>&1 &
PROXY_PID=$!

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:$ADMIN_PORT/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

cpu_ticks() {
  awk '{print $14 + $15}' "/proc/$PROXY_PID/stat" 2>/dev/null || echo 0
}

run_phase() {
  local label="$1"
  local extra_delay_ms="$2"
  local lat_file="$TMP_DIR/${label}.lat"
  : > "$lat_file"

  local c0 c1 ticks_per_sec
  c0="$(cpu_ticks)"
  ticks_per_sec="$(getconf CLK_TCK 2>/dev/null || echo 100)"

  for _ in $(seq 1 "$REQUESTS"); do
    if (( extra_delay_ms > 0 )); then
      sleep "0.$(printf '%03d' "$extra_delay_ms")"
    fi
    curl -k -s -o /dev/null -w '%{time_starttransfer}\n' "https://127.0.0.1:$PROXY_PORT/" >> "$lat_file" || true
  done

  c1="$(cpu_ticks)"
  sort -n "$lat_file" -o "$lat_file"
  local total p50 p95 p99 cpu_ms_per_req origin_conns
  total="$(wc -l < "$lat_file" | tr -d ' ')"
  p50="$(sed -n "$(( total * 50 / 100 + 1 ))p" "$lat_file")"
  p95="$(sed -n "$(( total * 95 / 100 + 1 ))p" "$lat_file")"
  p99="$(sed -n "$(( total * 99 / 100 + 1 ))p" "$lat_file")"
  cpu_ms_per_req="$(awk -v d="$((c1 - c0))" -v hz="$ticks_per_sec" -v n="$total" \
    'BEGIN { if (n>0) printf "%.3f", (d * 1000.0 / hz) / n; else print "0" }')"
  origin_conns="$(curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "http://127.0.0.1:$ADMIN_PORT/metrics" \
    | awk '/^pqcrypta_pool_connections_total/{print $2}' | head -n1 || echo "0")"

  printf "%-28s reqs=%s p50_s=%s p95_s=%s p99_s=%s cpu_ms_req=%s origin_conns=%s\n" \
    "$label" "$total" "${p50:-0}" "${p95:-0}" "${p99:-0}" "$cpu_ms_per_req" "${origin_conns:-0}"
}

echo "=== Transport Steering Reproducible Benchmark (OFF vs ON) ==="
run_phase "off_unconstrained" 0
run_phase "off_constrained_shim" "$CONSTRAINED_DELAY_MS"

write_cfg "true"
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" "http://127.0.0.1:$ADMIN_PORT/reload" >/dev/null
run_phase "on_unconstrained" 0
run_phase "on_constrained_shim" "$CONSTRAINED_DELAY_MS"
