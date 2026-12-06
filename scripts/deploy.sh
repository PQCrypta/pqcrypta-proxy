#!/bin/bash

# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Install a pqcrypta-proxy binary on one or more nodes, one at a time.
#
# Usage:
#   scripts/deploy.sh [--gate] BINARY NODE...
#
#   BINARY  a release build (`cargo build --release --bin pqcrypta-proxy`, on a
#           build host whose glibc is no newer than the oldest node's); this
#           script builds nothing
#   NODE    `local`, or an ssh destination (a host alias, user@host)
#   --gate  run pentests/regression/postdeploy_gate.sh once every node is done;
#           its WebTransport step runs the speedtest-probe, wt-sessions,
#           wq-probe and moq-probe examples built from the same commit, from
#           BINARY's directory
#           (`cargo build --release --examples`), or PROBE_DIR
#
# Environment: PQCRYPTA_CONFIG (default /etc/pqcrypta/proxy-config.toml) and
# PQCRYPTA_USER (default pqcrypta), the service's configuration and account on
# every node; OPENSSL_CHANGE, the path of the libssl a binary that moves to
# another OpenSSL loads (see below).
#
# On each node, in turn: the binary is copied beside the live one; it must
# load the libssl the live binary loads (as the node's loader resolves it),
# or the one OPENSSL_CHANGE names, so a build linked against another OpenSSL
# than the fleet runs is never installed by accident; it is run with
# `--validate` as the service account, in the service's own environment (the
# unit's Environment=, nothing of the deploying shell's), against that node's
# configuration, which loads it and runs the startup security checks as a
# real start would, so a binary that would not start never replaces one that
# does; the live binary is
# kept as `.prev-<UTC time>`; the new one is installed and the service
# restarted; and the node must be active and running this binary's version
# within 90 s, or the previous binary is put back. The first node that fails
# stops the run. With the socket unit (`pqcrypta-proxy --socket-unit`) the
# restart refuses no connection.
set -euo pipefail

GATE=0
if [ "${1:-}" = --gate ]; then
    GATE=1
    shift
fi
BIN=${1:?usage: scripts/deploy.sh [--gate] BINARY NODE...}
shift
[ $# -gt 0 ] || { echo "usage: scripts/deploy.sh [--gate] BINARY NODE..." >&2; exit 2; }
[ -x "$BIN" ] || { echo "$BIN is not an executable" >&2; exit 2; }
CONFIG=${PQCRYPTA_CONFIG:-/etc/pqcrypta/proxy-config.toml}
RUN_AS=${PQCRYPTA_USER:-pqcrypta}
VERSION=$("$BIN" --version)
case "$VERSION" in
*"measurement build"*)
    echo "$BIN is a measurement build ($VERSION): not deployed" >&2
    exit 2
    ;;
esac
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
echo "Installing $VERSION from $BIN"

# What runs on each node: $1 the staged binary, $2 the configuration, $3 the
# service account, $4 the version expected, $5 the backup suffix, $6 the
# libssl a change of OpenSSL is to load (empty: none)
read -r -d '' STEP <<'EOF' || true
set -eu
new=$1 config=$2 run_as=$3 want=$4 stamp=$5 openssl_change=$6
live=/usr/local/bin/pqcrypta-proxy
libssl() { ldd "$1" 2>/dev/null | awk '$1 ~ /^libssl\.so/ { print $3; exit }'; }
have=$(libssl "$live") got=$(libssl "$new")
if [ "$got" != "$have" ] && [ "$got" != "$openssl_change" ]; then
    echo "  $new loads ${got:-no libssl}, the live binary ${have:-no libssl}: not installed"
    echo "  (a change of OpenSSL is deployed with OPENSSL_CHANGE=${got:-?})"
    rm -f "$new"; exit 5
fi
# The unit's environment as systemd states it, in the syntax Environment= takes
env=$(systemctl show pqcrypta-proxy -p Environment --value)
if ! systemd-run --quiet --wait --pipe --collect -p User="$run_as" -p "Environment=$env" \
    "$new" --config "$config" --validate >/tmp/pqcrypta-proxy-validate.log 2>&1; then
    echo "  validation failed:"; tail -5 /tmp/pqcrypta-proxy-validate.log; rm -f "$new"; exit 3
fi
cp -p "$live" "$live.prev-$stamp"
install -m 0755 "$new" "$live" && rm -f "$new"
systemctl restart pqcrypta-proxy
for _ in $(seq 1 45); do
    if systemctl is-active -q pqcrypta-proxy && [ "$("$live" --version)" = "$want" ]; then
        sleep 3
        if systemctl is-active -q pqcrypta-proxy; then
            echo "  active: $want (previous kept as $live.prev-$stamp)"; exit 0
        fi
    fi
    sleep 2
done
echo "  not active with $want: putting $live.prev-$stamp back"
install -m 0755 "$live.prev-$stamp" "$live"
systemctl restart pqcrypta-proxy
exit 4
EOF

for node in "$@"; do
    echo "== $node"
    staged=/usr/local/bin/pqcrypta-proxy.new
    if [ "$node" = local ]; then
        install -m 0755 "$BIN" "$staged"
        bash -c "$STEP" step "$staged" "$CONFIG" "$RUN_AS" "$VERSION" "$STAMP" "${OPENSSL_CHANGE:-}"
    else
        scp -q "$BIN" "$node:$staged"
        # The step on the node's shell's standard input, its arguments set
        # first, quoted for that shell: the command line ssh sends is only
        # `bash -s`, with nothing of this side's in it
        args=$(printf '%q ' "$staged" "$CONFIG" "$RUN_AS" "$VERSION" "$STAMP" "${OPENSSL_CHANGE:-}")
        ssh "$node" 'bash -s' <<<"set -- $args
$STEP"
    fi
done

if [ "$GATE" -eq 1 ]; then
    PROBE_DIR=${PROBE_DIR:-$(cd "$(dirname "$BIN")" && pwd)} \
        "$(dirname "$0")/../pentests/regression/postdeploy_gate.sh"
fi
