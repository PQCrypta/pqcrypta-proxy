#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# delegated-credential-cert.sh — The certificate this proxy delegates from
# (RFC 9345), for a host that serves delegated credentials to test against.
#
# The proxy mints delegated credentials only under a certificate with the
# DelegationUsage extension (1.3.6.1.4.1.44363.44) and the digitalSignature
# key usage (src/tls.rs, `delegation_validity`); clients refuse them under any
# other. No public CA issues that extension, so this issues the certificate
# from a private CA kept in CA_DIR, for DC_NAME, into the certificates
# directory the SNI resolver reads, and has the proxy reload it. The proxy
# then mints the credentials itself (ML-DSA-87, ML-DSA-65 and ECDSA P-256,
# each valid for a day and replaced every six hours) with delegated keys that
# never touch disk, and serves them to a client that offers the
# delegated_credential extension over QUIC.
#
# Renews the certificate when fewer than DC_RENEW_DAYS days of it remain, or
# when it was issued by another CA; otherwise changes nothing. Run by
# delegated-credential-cert.timer.
#
# Setup:
#   1. cp delegated-credential-cert.sh /usr/local/bin/pqcrypta-delegated-credential-cert
#   2. chmod +x /usr/local/bin/pqcrypta-delegated-credential-cert
#   3. cp delegated-credential-cert.service delegated-credential-cert.timer /etc/systemd/system/
#   4. systemctl enable --now delegated-credential-cert.timer
#
# The unit runs it as the proxy's account (pqcrypta), whose certificate
# directory it writes; the CA is the unit's state directory.
#
# DC_NAME must resolve to this host; delegated-credential.conformance.pqcrypta.com
# does through the conformance wildcard.

set -euo pipefail

DC_NAME=${DC_NAME:-delegated-credential.conformance.pqcrypta.com}
PROXY_CONFIG=${PROXY_CONFIG:-/etc/pqcrypta/proxy-config.toml}
PROXY_BIN="${PROXY_BIN:-/usr/local/bin/pqcrypta-proxy}"
# The unit's state directory (StateDirectory=pqcrypta-delegation-ca), or CA_DIR
CA_DIR=${CA_DIR:-${STATE_DIRECTORY:-/var/lib/pqcrypta-delegation-ca}}
DC_LEAF_DAYS=${DC_LEAF_DAYS:-90}
DC_RENEW_DAYS=${DC_RENEW_DAYS:-30}
CA_DAYS=${CA_DAYS:-1825}

log() { echo "$(date -u +%FT%TZ) delegated-credential-cert: $*"; }

# The directory the SNI resolver reads (that of [tls] cert_path).
CERTS_DIR=$(python3 -I - "$PROXY_CONFIG" <<'EOF'
import os, sys, tomllib
print(os.path.dirname(tomllib.load(open(sys.argv[1], 'rb'))['tls']['cert_path']))
EOF
)

# The OpenSSL the proxy runs: the libssl its binary loads (by its DT_RPATH,
# the loader's configuration, or the system's), and the openssl of that build
# beside it, run against that library -- not whichever `openssl` PATH finds,
# which need not match. A libssl with no openssl beside it (the system's own)
# leaves PATH's. OPENSSL and OPENSSL_LIB override both.
PROXY_BIN=${PROXY_BIN:-/usr/local/bin/pqcrypta-proxy}
libssl=$(ldd "$PROXY_BIN" 2>/dev/null | awk '$1 ~ /^libssl\.so/ && $3 ~ /^\// { print $3; exit }')
build=$(dirname "$(dirname "${libssl:-/nonexistent/lib/libssl}")")
if [[ -z ${OPENSSL:-} && -x $build/bin/openssl ]]; then
    OPENSSL=$build/bin/openssl
    OPENSSL_LIB=${OPENSSL_LIB:-$(dirname "$libssl")}
fi
OPENSSL=${OPENSSL:-openssl}
OPENSSL_LIB=${OPENSSL_LIB:-}
ossl() { LD_LIBRARY_PATH=$OPENSSL_LIB "$OPENSSL" "$@"; }
log "$(ossl version) ($OPENSSL), for $PROXY_BIN, which loads ${libssl:-no libssl ldd could name}"
CERT="$CERTS_DIR/$DC_NAME.crt"
KEY="$CERTS_DIR/$DC_NAME.key"

umask 077
install -d -m 700 "$CA_DIR"

# The private CA: ECDSA P-384, signing nothing but this certificate.
if [[ ! -s "$CA_DIR/ca.key" || ! -s "$CA_DIR/ca.crt" ]] \
    || ! ossl x509 -checkend $((DC_LEAF_DAYS * 86400)) -noout -in "$CA_DIR/ca.crt" >/dev/null; then
    log "Creating the delegation CA in $CA_DIR"
    ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$CA_DIR/ca.key.new"
    ossl req -x509 -new -key "$CA_DIR/ca.key.new" -sha384 -days "$CA_DAYS" \
        -subj "/O=PQ Crypta/CN=PQ Crypta Delegated Credentials Test CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" \
        -out "$CA_DIR/ca.crt.new"
    mv "$CA_DIR/ca.key.new" "$CA_DIR/ca.key"
    mv "$CA_DIR/ca.crt.new" "$CA_DIR/ca.crt"
fi

if [[ -s "$CERT" && -s "$KEY" ]] \
    && ossl x509 -checkend $((DC_RENEW_DAYS * 86400)) -noout -in "$CERT" >/dev/null \
    && ossl verify -CAfile "$CA_DIR/ca.crt" "$CERT" >/dev/null 2>&1; then
    log "$CERT is valid until $(ossl x509 -enddate -noout -in "$CERT" | cut -d= -f2); nothing to do"
    exit 0
fi

log "Issuing $DC_NAME, valid for $DC_LEAF_DAYS days"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat >"$work/ext.cnf" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$DC_NAME
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
# DelegationUsage ::= NULL (RFC 9345 section 4.2)
1.3.6.1.4.1.44363.44 = DER:05:00
EOF
ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/leaf.key"
ossl req -new -key "$work/leaf.key" -subj "/CN=$DC_NAME" -out "$work/leaf.csr"
ossl x509 -req -in "$work/leaf.csr" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" \
    -CAcreateserial -sha384 -days "$DC_LEAF_DAYS" -extfile "$work/ext.cnf" -out "$work/leaf.crt"
cat "$work/leaf.crt" "$CA_DIR/ca.crt" >"$work/chain.crt"

# Written as the certificate directory's owner: the directory is the proxy's
# (its ACME client renews there), and each directory has one writer. Run as
# that owner (the unit's User=, the proxy's account, with the CA in its own
# StateDirectory), this is a plain write: switching to the account it already
# is would take CAP_SETGID, which the unit does not have (setresgid: EPERM).
# Run as root, the content crosses to the owner on stdin, so the account
# needs nothing of ours. Any other account cannot write there at all.
owner=$(stat -c %u "$CERTS_DIR")
group=$(stat -c %g "$CERTS_DIR")
as_owner() {
    if [ "$owner" = "$(id -u)" ]; then
        "$@"
    elif [ "$(id -u)" = 0 ]; then
        setpriv --reuid="$owner" --regid="$group" --clear-groups "$@"
    else
        log "$CERTS_DIR belongs to uid $owner; run as it or as root"
        return 1
    fi
}
# put MODE SOURCE TARGET: the file at TARGET, made with MODE, from SOURCE
put() {
    as_owner sh -c $'umask 077 && cat > "$2.new" && chmod "$1" "$2.new" && mv -f "$2.new" "$2"' \
        sh "$1" "$3" <"$2"
}
# The key before the certificate: the resolver loads a domain by its .crt.
put 600 "$work/leaf.key" "$KEY"
put 644 "$work/chain.crt" "$CERT"
log "Wrote $CERT and $KEY"

# [admin] enabled, and the poller interval.
read -r admin_enabled poll_secs < <(python3 -I - "$PROXY_CONFIG" <<'EOF'
import sys, tomllib
c = tomllib.load(open(sys.argv[1], 'rb'))
print('yes' if c.get('admin', {}).get('enabled') else 'no',
      c.get('tls', {}).get('cert_reload_interval_secs', 300))
EOF
)
if [[ "$admin_enabled" == "yes" ]]; then
    # Sent by the proxy itself with the node's admin credentials (the token,
    # and the signature where [admin] hmac_secret is set), which never reach
    # a command line.
    reply=$("$PROXY_BIN" --config "$PROXY_CONFIG" --admin POST /reload --admin-body '{"tls_only": true}' 2>&1)
    if ! grep -q '"success":true' <<<"$reply"; then
        log "ERROR: the proxy did not reload its TLS material: $reply"
        exit 1
    fi
    log "Proxy reloaded its TLS material"
else
    log "Admin API off: the proxy's reload poller takes the certificate within ${poll_secs}s"
fi
