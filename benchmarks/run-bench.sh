#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# HAProxy vs pqcrypta-proxy — HTTP/1.1, HTTP/2, HTTP/3.
#
# One proxy runs at a time, pinned to cores 2-5. The generator is pinned to 6-11
# and the backend to 0-1, so nothing under test ever shares a core with the thing
# measuring it. Each cell is run REPS times and the median reported, because a
# single run of anything network-shaped is noise.
set -uo pipefail

# Shared guards — see benchlib.sh. Each exists because its absence produced a
# confident wrong number that was believed for a while.
# shellcheck source=/root/bench/benchlib.sh
. /root/bench/benchlib.sh
bench_guard_init

# HAProxy re-pins itself from cpu-map, so the config has to match the layout.
HAPROXY_CFG=${HAPROXY_CFG:-/root/bench/conf/haproxy.cfg}

# Both proxies get the same descriptor limit, and it is the one production runs
# under (the systemd unit sets LimitNOFILE=65535). The first pass inherited the
# shell default of 1024, which caps a proxy near 500 concurrent connections
# because every client connection costs one descriptor and its backend
# connection costs another — so that pass measured a ulimit, not a proxy.
export LD_LIBRARY_PATH=/opt/h3bench/lib
H2LOAD=/opt/h3bench/bin/h2load
OUT=/root/bench/out

# Output path. Defaults to a timestamped name so no two runs share a file:
# a fixed name is truncated by the next run, and anything copying it in the
# meantime saves a partial file over the good one. Pass RESULTS explicitly to
# put it where you want it.
RESULTS=${RESULTS:-$OUT/results-$(date +%Y%m%d_%H%M%S).csv}
mkdir -p "$OUT/raw"

REPS=${REPS:-3}
DUR=${DUR:-$BENCH_DUR}
WU_PAD=${WU:-$BENCH_WARMUP}

start_proxy() {  # $1 = haproxy|pqc
  stop_proxies
  if [ "$1" = haproxy ]; then
    setsid taskset -c "$BENCH_PROXY_CPUS" haproxy -f "$HAPROXY_CFG" -db </dev/null >>"$OUT/haproxy.log" 2>&1 9>&- &
  else
    setsid taskset -c "$BENCH_PROXY_CPUS" /root/bench/pqcrypta-proxy --config /root/bench/conf/pqc-bench.toml </dev/null >>"$OUT/pqc.log" 2>&1 9>&- &
  fi
  sleep 5
  local pid
  pid=$(ss -lntupH 2>/dev/null | grep -E ":1844[34]" | grep -oP 'pid=\K[0-9]+' | head -1)
  [ -n "$pid" ] || { echo "FATAL: no proxy listening after start" >&2; exit 1; }
  bench_assert_pinning "$pid" "$BENCH_PROXY_CPUS" || exit 1
}

stop_proxies() {
  local pids p
  pids=$(ss -lntupH 2>/dev/null | grep -E ":1844[3-5]" | grep -oP 'pid=\K[0-9]+' | sort -u)
  for p in $pids; do
    tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -qE "bench/conf/pqc-bench|bench/conf/haproxy" && kill "$p" 2>/dev/null
  done
  sleep 2
}

# One measurement. Echoes: reqs_per_sec bytes_per_sec p50 p95 p99 ok fail
one_run() {  # $1=port $2=alpn $3=path $4=conns $5=streams
  local port=$1 alpn=$2 path=$3 conns=$4 streams=$5
  local extra=()
  [ "$alpn" = "http/1.1" ] && extra=(--h1)
  [ "$alpn" = "h2" ]  && extra=(--alpn-list=h2)
  [ "$alpn" = "h3" ]  && extra=(--alpn-list=h3)

  # THREADS: h2load defaults to -t 1. Pinned to six cores it used one, and over
  # HTTP/3 that single core hit 99% against HAProxy while the server idled --
  # so the h3 column was measuring the generator, not the proxy. h2load requires
  # threads <= clients, so clamp to conns for the low-concurrency cells.
  local threads=${GEN_THREADS:-6}
  [ "$threads" -gt "$conns" ] && threads=$conns

  taskset -c "$BENCH_GEN_CPUS" timeout $((DUR + WU_PAD + 40)) "$H2LOAD" "${extra[@]}" \
      -c "$conns" -m "$streams" -t "$threads" --duration="$DUR" --warm-up-time="${WU:-$BENCH_WARMUP}" \
      "https://bench.local:${port}${path}" 2>/dev/null
}

# h2load prints counts with trailing commas ("6734 succeeded,"), which is why the
# first version of this reported ok=0 on every run. Strip punctuation first.
parse() {  # stdin = h2load output
  awk '
    /^finished in/       { rps=$4; bps=$6 }
    /^requests:/         { gsub(/,/,""); for(i=1;i<=NF;i++){ if($i=="succeeded") ok=$(i-1); if($i=="failed") fail=$(i-1) } }
    /^status codes:/     { gsub(/,/,""); for(i=1;i<=NF;i++) if($i=="2xx") ok2xx=$(i-1) }
    /^time for request:/ { lat_mean=$(NF-2); lat_max=$4 }
    END { printf "%s %s %s %s %s %s\n",
            (rps==""?"0":rps), (bps==""?"0":bps),
            (ok==""?"0":ok), (fail==""?"0":fail),
            (lat_mean==""?"-":lat_mean), (ok2xx==""?"0":ok2xx) }
  '
}

echo "proxy,protocol,body,conns,streams,rep,req_per_s,throughput,succeeded,failed,mean_latency,http_2xx" > "$RESULTS"

for proxy in haproxy pqc; do
  port=18443; [ "$proxy" = pqc ] && port=18444
  echo "### $proxy on :$port"
  start_proxy "$proxy"

  for alpn in "http/1.1" h2 h3; do
    for body in empty 1k 64k; do
      for conns in 10 100; do
        streams=1
        [ "$alpn" != "http/1.1" ] && streams=10
        for rep in $(seq 1 "$REPS"); do
          raw="$OUT/raw/${proxy}_${alpn//\//-}_${body}_c${conns}_r${rep}.txt"
          one_run "$port" "$alpn" "/$body" "$conns" "$streams" > "$raw"
          read -r rps bps ok fail lat ok2xx < <(parse < "$raw")
          echo "$proxy,$alpn,$body,$conns,$streams,$rep,$rps,$bps,$ok,$fail,$lat,$ok2xx" >> "$RESULTS"
          printf "  %-7s %-8s %-5s c=%-4s r%s  %11s req/s  %10s  lat=%-9s 2xx=%-8s fail=%s\n" \
            "$proxy" "$alpn" "$body" "$conns" "$rep" "$rps" "$bps" "$lat" "$ok2xx" "$fail"
        done
      done
    done
  done
  stop_proxies
done

echo
# Row count, asserted rather than assumed. A short file means the run died, or
# something truncated it — analysing one silently produces a plausible table from
# half the data. chmod is not a guard here: this runs as root, and root ignores
# the permission bits.
expected=$((2 * 3 * 3 * 2 * REPS))
got=$(( $(grep -c . "$RESULTS") - 1 ))
if [ "$got" -ne "$expected" ]; then
    echo "FATAL: $RESULTS has $got rows, expected $expected" >&2
    echo "       the run did not finish, or the file was overwritten" >&2
    exit 1
fi
echo "rows: $got (as expected)"

# A hint to anyone reading, not a guard — see above.
chmod 444 "$RESULTS" 2>/dev/null
echo "=== raw CSV at $RESULTS ==="
