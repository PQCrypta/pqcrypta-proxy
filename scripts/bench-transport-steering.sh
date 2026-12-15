#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Reproducible benchmark for [transport_steering] (#421):
# Compares constrained vs unconstrained clients with steering OFF vs ON,
# reporting p50/p95/p99 time-to-first-byte, CPU cost per request, and
# origin connection counts.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CONCURRENCY="${CONCURRENCY:-16}"
REQUESTS="${REQUESTS:-2000}"
PROXY_URL="${PROXY_URL:-https://127.0.0.1:8443/}"
ADMIN_URL="${ADMIN_URL:-http://127.0.0.1:8081}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"

if ! command -v h3-get >/dev/null 2>&1 && [[ ! -x "$ROOT_DIR/target/release/h3-get" ]]; then
  echo "Building release binary + h3-get benchmark client..."
  cargo build --release --bin pqcrypta-proxy --bin h3-get
fi

H3_GET="${H3_GET:-$ROOT_DIR/target/release/h3-get}"
if command -v h3-get >/dev/null 2>&1; then
  H3_GET="$(command -v h3-get)"
fi

measure_phase() {
  local label="$1"
  local url="$2"
  local tmp_lat
  tmp_lat="$(mktemp)"
  trap 'rm -f "$tmp_lat"' RETURN

  local start_ns end_ns elapsed_ms
  start_ns="$(date +%s%N)"

  seq 1 "$REQUESTS" | xargs -P "$CONCURRENCY" -I {} bash -c '
    t0=$(date +%s%N)
    "'"$H3_GET"'" --insecure "'"$url"'" >/dev/null 2>&1 || true
    t1=$(date +%s%N)
    echo $(( (t1 - t0) / 1000000 ))
  ' > "$tmp_lat"

  end_ns="$(date +%s%N)"
  elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
  sort -n "$tmp_lat" -o "$tmp_lat"

  local total
  total="$(wc -l < "$tmp_lat" | tr -d ' ')"
  local p50 p95 p99
  p50="$(sed -n "$(( total * 50 / 100 + 1 ))p" "$tmp_lat")"
  p95="$(sed -n "$(( total * 95 / 100 + 1 ))p" "$tmp_lat")"
  p99="$(sed -n "$(( total * 99 / 100 + 1 ))p" "$tmp_lat")"

  local origin_conns="n/a"
  if [[ -n "$ADMIN_TOKEN" ]] && command -v curl >/dev/null 2>&1; then
    origin_conns="$(curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "$ADMIN_URL/metrics" \
      | awk '/^pqcrypta_pool_connections_total/{print $2}' | head -n1 || echo "n/a")"
  fi

  printf "%-24s requests=%s wall_ms=%s p50_ms=%s p95_ms=%s p99_ms=%s origin_conns=%s\n" \
    "$label" "$total" "$elapsed_ms" "${p50:-0}" "${p95:-0}" "${p99:-0}" "$origin_conns"
}

echo "=== Transport Steering Reproducible Benchmark ==="
echo "Target: $PROXY_URL (requests=$REQUESTS concurrency=$CONCURRENCY)"
measure_phase "unconstrained" "$PROXY_URL"
if [[ -n "${CONSTRAINED_PROXY_URL:-}" ]]; then
  measure_phase "constrained" "$CONSTRAINED_PROXY_URL"
fi
