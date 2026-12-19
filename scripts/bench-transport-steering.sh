#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Self-contained reproducible benchmark for [transport_steering] (#421):
# 1. Requires Linux network namespaces (`ip netns`) + `tc netem` so ONLY the
#    client link is shaped (leaving the proxy's origin leg unshaped).
# 2. Builds pqcrypta-proxy and h3-get and starts both an ephemeral local HTTP
#    origin and the proxy itself.
# 3. Measures client-reported HTTP/3 TTFB (`h3-get --ttfb`), proxy CPU time per
#    request (`/proc/<pid>/stat`), and origin connections with steering OFF.
# 4. Shapes the isolated client veth link with `tc netem` (delay + loss),
#    reloads the proxy via /reload with [transport_steering] enabled, and
#    prints a side-by-side comparison.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

REQUESTS="${REQUESTS:-200}"
PROXY_PORT="${PROXY_PORT:-18443}"
ADMIN_PORT="${ADMIN_PORT:-18081}"
ORIGIN_PORT="${ORIGIN_PORT:-18080}"
CONSTRAINED_DELAY_MS="${CONSTRAINED_DELAY_MS:-180}"
CONSTRAINED_LOSS_PCT="${CONSTRAINED_LOSS_PCT:-2}"
ADMIN_TOKEN="bench-token-0123456789abcdef"

NETNS="pqcrypta-bench-$$"
VETH_HOST="veth-p-$$"
VETH_NS="veth-c-$$"
PROXY_NETNS_IP="10.200.99.1"
CLIENT_NETNS_IP="10.200.99.2"

if ! command -v ip >/dev/null 2>&1 || ! command -v tc >/dev/null 2>&1; then
  echo "ERROR: 'ip' (iproute2) and 'tc' (netem) are required to run this benchmark." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  ip netns del "$NETNS" >/dev/null 2>&1 || true
  ip link del "$VETH_HOST" >/dev/null 2>&1 || true
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "$PROXY_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "${ORIGIN_PID:-}" ]]; then
    kill "$ORIGIN_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Set up isolated client netns + veth pair; fail immediately without shaping fallback.
if ! ip netns add "$NETNS" 2>/dev/null; then
  echo "ERROR: 'ip netns add' failed (requires CAP_NET_ADMIN / root); refusing unshaped fallback." >&2
  exit 1
fi
ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
ip link set "$VETH_NS" netns "$NETNS"
ip addr add "${PROXY_NETNS_IP}/24" dev "$VETH_HOST"
ip link set "$VETH_HOST" up
ip netns exec "$NETNS" ip link set lo up
ip netns exec "$NETNS" ip addr add "${CLIENT_NETNS_IP}/24" dev "$VETH_NS"
ip netns exec "$NETNS" ip link set "$VETH_NS" up
ip netns exec "$NETNS" ip route add default via "$PROXY_NETNS_IP"

if [[ ! -x "$ROOT_DIR/target/release/pqcrypta-proxy" || ! -x "$ROOT_DIR/target/release/h3-get" ]]; then
  echo "Building release pqcrypta-proxy and h3-get..."
  cargo build --release --bin pqcrypta-proxy --bin h3-get
fi

# Generate self-signed cert valid for both 127.0.0.1 and PROXY_NETNS_IP
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TMP_DIR/key.pem" -out "$TMP_DIR/cert.pem" \
  -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:${PROXY_NETNS_IP}" >/dev/null 2>&1

# Start a minimal local HTTP origin on loopback (never shaped by client netns tc netem)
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
bind_address = "0.0.0.0"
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

shape_client_link() {
  local mode="$1"
  if [[ "$mode" == "constrained" ]]; then
    if ! ip netns exec "$NETNS" tc qdisc replace dev "$VETH_NS" root netem delay "${CONSTRAINED_DELAY_MS}ms" loss "${CONSTRAINED_LOSS_PCT}%"; then
      echo "ERROR: failed to apply tc netem on client netns veth $VETH_NS" >&2
      exit 1
    fi
  else
    ip netns exec "$NETNS" tc qdisc del dev "$VETH_NS" root >/dev/null 2>&1 || true
  fi
}

run_phase() {
  local label="$1"
  local mode="$2"
  local lat_file="$TMP_DIR/${label}.lat"
  : > "$lat_file"

  shape_client_link "$mode"

  local c0 c1 ticks_per_sec
  c0="$(cpu_ticks)"
  ticks_per_sec="$(getconf CLK_TCK 2>/dev/null || echo 100)"

  for _ in $(seq 1 "$REQUESTS"); do
    local out ttfb_ms
    out="$(H3_GET_CA_CERT="$TMP_DIR/cert.pem" ip netns exec "$NETNS" "$ROOT_DIR/target/release/h3-get" --ttfb "https://${PROXY_NETNS_IP}:${PROXY_PORT}/" 10 2>/dev/null || true)"
    ttfb_ms="$(printf '%s\n' "$out" | sed -n 's/.*ttfb_ms=\([0-9.]*\).*/\1/p' | head -n1)"
    if [[ -n "$ttfb_ms" ]]; then
      printf '%s\n' "$ttfb_ms" >> "$lat_file"
    fi
  done

  shape_client_link "unconstrained"

  c1="$(cpu_ticks)"
  sort -n "$lat_file" -o "$lat_file"
  local total p50 p95 p99 cpu_ms_per_req origin_conns
  total="$(wc -l < "$lat_file" | tr -d ' ')"
  if [[ "$total" -eq 0 ]]; then
    echo "ERROR: phase '$label' completed zero HTTP/3 requests" >&2
    exit 1
  fi
  p50="$(sed -n "$(( total * 50 / 100 + 1 ))p" "$lat_file")"
  p95="$(sed -n "$(( total * 95 / 100 + 1 ))p" "$lat_file")"
  p99="$(sed -n "$(( total * 99 / 100 + 1 ))p" "$lat_file")"
  cpu_ms_per_req="$(awk -v d="$((c1 - c0))" -v hz="$ticks_per_sec" -v n="$total" \
    'BEGIN { if (n>0) printf "%.3f", (d * 1000.0 / hz) / n; else print "0" }')"
  origin_conns="$(curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "http://127.0.0.1:$ADMIN_PORT/metrics" \
    | awk '/^pqcrypta_pool_connections_total/{print $2}' | head -n1 || echo "0")"

  printf "%-28s reqs=%s p50_ttfb_ms=%s p95_ttfb_ms=%s p99_ttfb_ms=%s cpu_ms_req=%s origin_conns=%s\n" \
    "$label" "$total" "${p50:-0}" "${p95:-0}" "${p99:-0}" "$cpu_ms_per_req" "${origin_conns:-0}"
}

echo "=== Transport Steering HTTP/3 Benchmark (OFF vs ON, isolated client netns + tc netem) ==="
run_phase "off_h3_unconstrained" "unconstrained"
run_phase "off_h3_constrained_netem" "constrained"

write_cfg "true"
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" "http://127.0.0.1:$ADMIN_PORT/reload" >/dev/null
run_phase "on_h3_unconstrained" "unconstrained"
run_phase "on_h3_constrained_netem" "constrained"
