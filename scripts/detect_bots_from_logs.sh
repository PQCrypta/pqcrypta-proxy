#!/bin/bash

# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Bot Detection from Proxy Access Logs
# Processes ALL unprocessed log entries and adds detected bots to database
# Tracks its position in the log (inode and offset) to avoid reprocessing, and
# finishes the rotated log before the new one.
#
# Run every 5 minutes by pqcrypta-www-bot-detect.timer (pqcrypta-configs): as
# the web server's account, reading the access log through the group
# pqcrypta-log, with its position in the unit's state directory, its working
# files in the unit's runtime directory, the proxy's crawler cache handed over
# as a credential, and what it says on stdout (the unit appends it to
# /var/log/pqcrypta/bot_detection.log).
#
# SEC-A01: All SQL executed via parameterised psql -v variables (:'name' quoted literals)
#          rather than string interpolation, preventing SQL injection through attacker-
#          controlled request paths in the access log.
# SEC-A09: Runs as pqcrypta_user (least-privilege) instead of the postgres superuser.

ACCESS_LOG="/var/log/pqcrypta-proxy/access.log"
# Which of its 200s were decoys (edge_probes.py)
AUDIT_LOG="/var/log/pqcrypta-proxy/audit.log"
HERE=$(dirname "$(readlink -f "$0")")
DB_NAME="pqcrypta"
DB_USER="pqcrypta_user"
DB_HOST="localhost"
STATE_FILE="${STATE_DIRECTORY:-/var/lib/pqcrypta-bot-detect}/position"
# The unit's runtime directory (RuntimeDirectory=pqcrypta-bot-detect): the
# \copy below names it literally
TEMP_DIR="/run/pqcrypta-bot-detect"

mkdir -p "$(dirname "${STATE_FILE}")" "${TEMP_DIR}"

TS=$(date '+%Y-%m-%d %H:%M:%S')
log() { echo "[${TS}] $1"; }

# The unit's systemd credentials (LoadCredentialEncrypted=DB_PASS and
# BOT_THREAT_INGEST_KEY): sealed at rest, decrypted by systemd for this run
# into $CREDENTIALS_DIRECTORY, which only this run's account reads
CREDENTIALS="${CREDENTIALS_DIRECTORY:-/nonexistent}"
PGPASSWORD=""
if [ -s "${CREDENTIALS}/DB_PASS" ]; then
    PGPASSWORD=$(<"${CREDENTIALS}/DB_PASS")
fi
export PGPASSWORD

# Verified crawlers: the address ranges their operators publish (Google, Bing,
# DuckDuckGo, Apple, OpenAI, ...), fetched and cached by the proxy
# (src/crawler_verify.rs). A crawler follows links; a link to a honeypot path,
# or to a page that 404s, is not an attack. Both passes below banned Googlebot
# and Bingbot for exactly that, for 72 hours on every site behind the proxy,
# and the 403s the ban produced counted as fresh probes, renewing it.
# The unit hands the cache over as a credential: the proxy's state directory
# is its account's alone
CRAWLER_RANGES="${CREDENTIALS_DIRECTORY:-/var/lib/pqcrypta-proxy/state}/crawler-ranges.json"

# split_verified_crawlers IN OUT VERIFIED: copy the TSV lines of IN (address in
# the first field) to OUT unless the address is a verified crawler's; write
# those addresses, once each, to VERIFIED. Without the cache nothing is split.
split_verified_crawlers() {
    python3 -c '
import ipaddress, json, sys
src, out, verified = sys.argv[1:4]
try:
    families = json.load(open(sys.argv[4]))["families"]
    nets = [ipaddress.ip_network(n) for v in families.values() for n in v]
except Exception:
    nets = []
seen, crawlers = {}, set()
with open(src) as f, open(out, "w") as o:
    for line in f:
        ip = line.split("\t", 1)[0].strip()
        if ip not in seen:
            try:
                addr = ipaddress.ip_address(ip)
                seen[ip] = any(addr in n for n in nets if n.version == addr.version)
            except ValueError:
                seen[ip] = False
        if seen[ip]:
            crawlers.add(ip)
        else:
            o.write(line)
with open(verified, "w") as v:
    v.writelines(ip + "\n" for ip in sorted(crawlers))
' "$1" "$2" "$3" "${CRAWLER_RANGES}"
}

# Our own servers: RISK_OWN_ADDRESSES (addresses, CIDR blocks or host names,
# comma-separated), the list the API's risk engine treats as ours, from
# /etc/pqcrypta/own-addresses.env, which the API's unit reads too. Their
# requests are our own tooling -- health checks, conformance runs, an operator
# checking that /.git is refused -- not evidence: on 2026-10-09 such a check
# from the mail host banned that server's IPv6 address on every site for seven
# days. A name stands for the addresses it resolves to now (the unit resolves
# through the validating scanner resolver), as in the API.
OWN_ADDRESSES=$(sed -n 's/^RISK_OWN_ADDRESSES=//p' /etc/pqcrypta/own-addresses.env 2>/dev/null \
    | tail -n 1 | tr -d "\"' ")
# The list as addresses and CIDR blocks only, its host names resolved once:
# what the filter and the lift query below compare against (PostgreSQL's inet
# takes no name, and the query failed on the one entry that was a name)
OWN_NETS=$(python3 -c '
import ipaddress, socket, sys
nets = []
for entry in filter(None, sys.argv[1].split(",")):
    try:
        nets.append(str(ipaddress.ip_network(entry, strict=False)))
    except ValueError:
        try:
            for info in socket.getaddrinfo(entry, None, proto=socket.IPPROTO_TCP):
                nets.append(str(ipaddress.ip_network(info[4][0].split("%", 1)[0])))
        except OSError as e:
            print(f"own address {entry} does not resolve ({e}); not exempt this run", file=sys.stderr)
print(",".join(dict.fromkeys(nets)))
' "${OWN_ADDRESSES}")

# drop_own_addresses IN OUT: copy the TSV lines of IN (address in the first
# field) to OUT unless the address is in one of OWN_NETS.
drop_own_addresses() {
    python3 -c '
import ipaddress, sys
src, out, own = sys.argv[1:4]
nets = [ipaddress.ip_network(entry) for entry in filter(None, own.split(","))]
seen = {}
with open(src) as f, open(out, "w") as o:
    for line in f:
        ip = line.split("\t", 1)[0].strip()
        if ip not in seen:
            try:
                addr = ipaddress.ip_address(ip)
                seen[ip] = any(addr in n for n in nets if n.version == addr.version)
            except ValueError:
                seen[ip] = False
        if not seen[ip]:
            o.write(line)
' "$1" "$2" "${OWN_NETS}"
}

# Suspicious path patterns
PATTERNS='wp-admin|wp-login|wp-content|wp-includes|\.git|\.env|\.sql|\.bak|\.old|backup|admin\.php|phpmyadmin|xmlrpc\.php|eval-stdin|shell|config\.php|\.zip|\.tar|\.gz|setup\.php|install\.php|filemanager|wp_filemanager|rip\.php|c99|r57|wso|alfa|filesman|webshell|\.htaccess|\.htpasswd|passwd|shadow|boot\.ini|win\.ini|phpinfo|adminer|\.svn|\.hg|\.DS_Store|Thumbs\.db|\.idea|\.vscode|node_modules|vendor/|composer\.(json|lock)|package\.json|\.npmrc|id_rsa|id_dsa|\.pem|\.key|credentials|secrets|token'

[ ! -f "${ACCESS_LOG}" ] && { log "Access log not found"; exit 0; }

# Where the last run stopped: the log's inode and the offset in it
LAST_INODE="" LAST_BYTE=0
[ -f "${STATE_FILE}" ] && read -r LAST_INODE LAST_BYTE < "${STATE_FILE}"
LAST_BYTE=${LAST_BYTE:-0}

CURRENT_INODE=$(stat -c%i "${ACCESS_LOG}" 2>/dev/null || echo "")
CURRENT_SIZE=$(stat -c%s "${ACCESS_LOG}" 2>/dev/null || echo "0")

# Nothing is read before the database answers: what this run cannot record,
# the next one reads again
if ! psql -h "${DB_HOST}" -U "${DB_USER}" -d "${DB_NAME}" -q -t -A -c 'SELECT 1' >/dev/null; then
    log "The database does not answer; the log is read from the same place next run"
    exit 1
fi

# read_probes LOG START END: the refused requests between two offsets, added to
# all_probes.tsv (edge_probes.py); prints where the last whole line ended
read_probes() {
    "${HERE}/edge_probes.py" "$1" "$2" "$3" "${TEMP_DIR}/all_probes.tsv" "${AUDIT_LOG}.1" "${AUDIT_LOG}"
}
: > "${TEMP_DIR}/all_probes.tsv"

if [ -n "${LAST_INODE}" ] && [ "${LAST_INODE}" != "${CURRENT_INODE}" ]; then
    # Rotated since the last run: the rest of the rotated log first (if it is
    # the file the last run read), then the new one from its start
    if [ "$(stat -c%i "${ACCESS_LOG}.1" 2>/dev/null)" = "${LAST_INODE}" ]; then
        read_probes "${ACCESS_LOG}.1" "${LAST_BYTE}" "$(stat -c%s "${ACCESS_LOG}.1")" >/dev/null \
            || { log "access.log.1 could not be read"; exit 1; }
        log "Log rotated: finished access.log.1 from byte ${LAST_BYTE}"
    fi
    LAST_BYTE=0
elif [ "${CURRENT_SIZE}" -lt "${LAST_BYTE}" ]; then
    # Truncated in place
    LAST_BYTE=0
fi

BYTES_TO_PROCESS=$((CURRENT_SIZE - LAST_BYTE))
log "Processing ${BYTES_TO_PROCESS} bytes (from byte ${LAST_BYTE} to ${CURRENT_SIZE})"

# ---------------------------------------------------------------------------
# Honeypot feed: a probe the proxy's WAF refuses never reaches the API's own
# traps. Every refused request, those answered with a decoy included, is
# matched against the honeypot_endpoints catalog and recorded in
# honeypot_interactions (dashboard intelligence) and security_blocklist
# (persistent enforcement), skipping whitelisted addresses. Each row carries
# the request's own time: a hit is recorded when it happened, not when this
# run read it, up to five minutes later.
# ---------------------------------------------------------------------------
READ_TO=$(read_probes "${ACCESS_LOG}" "${LAST_BYTE}" "${CURRENT_SIZE}") \
    || { log "The access log could not be read"; exit 1; }

if [ "${READ_TO}" -eq "${LAST_BYTE}" ] && [ ! -s "${TEMP_DIR}/all_probes.tsv" ]; then
    printf '%s %s\n' "${CURRENT_INODE}" "${READ_TO}" > "${STATE_FILE}"
    log "No new data to process"
    exit 0
fi

# What PostgreSQL refused: said, and the run fails, so a feed that stopped
# writing is not read as a quiet day
REFUSED=0
refused() {
    REFUSED=$((REFUSED + 1))
    log "NOT RECORDED: $1"
}

# Our own servers' requests are neither probes nor suspicious, and a honeypot
# ban already on one is lifted.
drop_own_addresses "${TEMP_DIR}/all_probes.tsv" "${TEMP_DIR}/foreign_probes.tsv" \
    || cp "${TEMP_DIR}/all_probes.tsv" "${TEMP_DIR}/foreign_probes.tsv"
if [ -n "${OWN_NETS}" ]; then
    OWN_LIFTED=$(psql -h "${DB_HOST}" -U "${DB_USER}" -d "${DB_NAME}" -q -t -A -v "nets={${OWN_NETS}}" << 'ENDSQL' || echo "0"
WITH lifted AS (
    UPDATE security_blocklist SET is_active = false
    WHERE is_active AND block_type = 'honeypot_trigger'
      AND ip_address <<= ANY (:'nets'::inet[])
    RETURNING 1
)
SELECT COUNT(*) FROM lifted;
ENDSQL
)
    OWN_LIFTED=$(printf '%s' "${OWN_LIFTED}" | tr -dc '0-9')
    [ -n "${OWN_LIFTED}" ] && [ "${OWN_LIFTED}" -gt 0 ] && \
        log "Lifted ${OWN_LIFTED} honeypot ban(s) on our own servers"
fi

# Verified crawlers' requests are neither probes nor suspicious
split_verified_crawlers "${TEMP_DIR}/foreign_probes.tsv" "${TEMP_DIR}/probes.tsv" "${TEMP_DIR}/crawlers.txt" \
    || cp "${TEMP_DIR}/foreign_probes.tsv" "${TEMP_DIR}/probes.tsv"

# ...and a ban already on one is lifted: it was earned by following links.
# Only the automatic edge bans; an operator's own block stands.
if [ -s "${TEMP_DIR}/crawlers.txt" ]; then
    CRAWLER_IPS="{$(paste -sd, "${TEMP_DIR}/crawlers.txt")}"
    LIFTED=$(psql -h "${DB_HOST}" -U "${DB_USER}" -d "${DB_NAME}" -q -t -A -v "ips=${CRAWLER_IPS}" << 'ENDSQL' || echo "0"
WITH honeypot AS (
    UPDATE security_blocklist SET is_active = false
    WHERE ip_address = ANY (:'ips'::inet[]) AND is_active AND block_type = 'honeypot_trigger'
    RETURNING 1
), proxy AS (
    UPDATE bot_blocklist SET is_active = false, updated_at = NOW()
    WHERE ip_address = ANY (:'ips'::inet[]) AND is_active AND detection_source = 'proxy'
    RETURNING 1
)
SELECT (SELECT COUNT(*) FROM honeypot) + (SELECT COUNT(*) FROM proxy);
ENDSQL
)
    LIFTED=$(printf '%s' "${LIFTED}" | tr -dc '0-9')
    [ -n "${LIFTED}" ] && [ "${LIFTED}" -gt 0 ] && \
        log "Lifted ${LIFTED} ban(s) on verified crawlers: $(paste -sd' ' "${TEMP_DIR}/crawlers.txt")"
fi

# Suspicious paths, among failed requests only: a page that answered is no
# evidence, and the pattern list holds words (token, backup, shell, secrets)
# that this site's own documentation URLs contain. This grepped the whole log
# line, user agent and referer included, whatever the status.
awk -F'\t' '{ print $1 "\t" $3 }' "${TEMP_DIR}/probes.tsv" \
    | grep -iE "^[^	]*	.*(${PATTERNS})" > "${TEMP_DIR}/suspicious.txt" 2>/dev/null || true

SUSPICIOUS_COUNT=$(wc -l < "${TEMP_DIR}/suspicious.txt" 2>/dev/null || echo "0")
log "Found ${SUSPICIOUS_COUNT} suspicious entries"

PROBE_LINES=$(wc -l < "${TEMP_DIR}/probes.tsv" 2>/dev/null || echo "0")
if [ "${PROBE_LINES}" -gt 0 ]; then
    # NOTE: \copy performs no psql variable interpolation, so the TSV path is
    # the literal TEMP_DIR value (constant defined at the top of this script)
    HONEYPOT_HITS=$(psql -h "${DB_HOST}" -U "${DB_USER}" -d "${DB_NAME}" -q -t -A -v ON_ERROR_STOP=1 << 'ENDSQL'
CREATE TEMP TABLE edge_probes (ip text, method text, path text, qs text, ua text, host text, at text);
\copy edge_probes FROM '/run/pqcrypta-bot-detect/probes.tsv' WITH (FORMAT text)

WITH matched AS (
    -- Exact-path matches count on every host (/.env, /wp-config.php are never
    -- legitimate anywhere). Trailing-slash PREFIX entries (/images/, /css/,
    -- /api/v1/, ...) describe directories that exist for real on the web
    -- hosts, so those only count against the API hosts where any such
    -- request is a probe by definition.
    SELECT p.ip, p.method, p.path, p.qs, p.ua, p.host, p.at,
           h.endpoint_path, h.threat_level, h.category, h.attack_vector
    FROM edge_probes p
    CROSS JOIN LATERAL (
        SELECT endpoint_path, threat_level, category, attack_vector
        FROM honeypot_endpoints
        WHERE is_active = true
          AND (p.path = endpoint_path
               OR (p.host ~ '^api[0-9]*\.pqcrypta\.com$'
                   AND p.path LIKE endpoint_path || '%'
                   AND endpoint_path LIKE '%/'))
        -- The most specific entry, as the API matches: the path itself, then
        -- the deepest directory
        ORDER BY (p.path = endpoint_path) DESC, length(endpoint_path) DESC
        LIMIT 1
    ) h
    WHERE NOT EXISTS (
        SELECT 1 FROM security_whitelist w
        WHERE w.is_active = true
          AND (w.ip_address = p.ip::inet
               OR (w.ip_range IS NOT NULL AND w.ip_range >>= p.ip::inet))
    )
    -- A trap the API answered it recorded itself (api_trap), with the path as
    -- asked for, and banned where that is due: not a second hit
    AND NOT EXISTS (
        SELECT 1 FROM honeypot_interactions a
        WHERE a.honeypot_type = 'api_trap'
          AND a.ip_address = p.ip::inet
          AND a.interaction_data ->> 'path' = p.path
          AND a.created_at BETWEEN to_timestamp(p.at, 'DD/Mon/YYYY:HH24:MI:SS TZHTZM')::timestamp - interval '2 seconds'
                               AND to_timestamp(p.at, 'DD/Mon/YYYY:HH24:MI:SS TZHTZM')::timestamp + interval '3 seconds'
    )
),
logged AS (
    INSERT INTO honeypot_interactions
        (ip_address, endpoint, threat_level, category, attack_vector, user_agent,
         request_method, query_params, target_domain, detection_confidence,
         honeypot_type, created_at)
    SELECT ip::inet, endpoint_path, threat_level, category, attack_vector,
           NULLIF(ua, '-'), method, NULLIF(qs, ''), NULLIF(host, ''),
           CASE threat_level WHEN 'critical' THEN 0.95 WHEN 'high' THEN 0.85
                             WHEN 'medium' THEN 0.70 ELSE 0.50 END,
           -- The request's time, in this session's zone, as the column holds it
           'edge_waf', to_timestamp(at, 'DD/Mon/YYYY:HH24:MI:SS TZHTZM')::timestamp
    FROM matched
    RETURNING 1
),
blocked AS (
    -- Only critical/high probes escalate to a persistent block; medium/low
    -- hits are logged for intelligence but a stray 404 must never block a
    -- real user
    INSERT INTO security_blocklist
        (ip_address, risk_level, block_type, reason, confidence_score,
         expires_at, created_at, evidence, is_active)
    SELECT DISTINCT ON (ip) ip::inet, threat_level, 'honeypot_trigger',
           'Honeypot triggered (edge): ' || endpoint_path || ' (' || attack_vector || ')',
           1.0,
           NOW() + (CASE threat_level WHEN 'critical' THEN 168
                                      ELSE 72 END || ' hours')::interval,
           NOW(), '{}'::jsonb, true
    FROM matched
    WHERE threat_level IN ('critical', 'high')
      -- Generic login and dashboard routes (/login, /dashboard, /portal,
      -- /saml/login, ...) exist for real on many sites: on a web host a hit is
      -- logged, not banned. A person who mistyped one was locked out of every
      -- site for three days; a scanner trips the never-legitimate paths too.
      AND (category <> 'admin_panels' OR host ~ '^api[0-9]*\.pqcrypta\.com$')
    ORDER BY ip, CASE threat_level WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                   WHEN 'medium' THEN 2 ELSE 3 END
    ON CONFLICT (ip_address) DO UPDATE
    SET blocked_requests = COALESCE(security_blocklist.blocked_requests, 0) + 1,
        last_seen = NOW(),
        -- An operator's exemption stands, and their release stands for a day
        is_active = (security_blocklist.whitelist_override IS NOT TRUE
                     AND (security_blocklist.unblocked_at IS NULL
                          OR security_blocklist.unblocked_at < NOW() - INTERVAL '24 hours')),
        expires_at = CASE
            WHEN security_blocklist.expires_at IS NULL THEN NULL
            ELSE GREATEST(security_blocklist.expires_at, EXCLUDED.expires_at)
        END
    RETURNING 1
)
SELECT COUNT(*) FROM logged;
ENDSQL
) || refused "the honeypot feed's hits and bans (${PROBE_LINES} refused requests read)"
    HONEYPOT_HITS=$(printf '%s' "${HONEYPOT_HITS}" | tr -dc '0-9')
    [ -n "${HONEYPOT_HITS}" ] && [ "${HONEYPOT_HITS}" -gt 0 ] && \
        log "Honeypot feed: recorded ${HONEYPOT_HITS} probe(s) refused at the edge"

    # -----------------------------------------------------------------------
    # bot_ip_tracking feed: the threat dashboard's stats / top-threats /
    # patterns / clients / threat-actors / countries panels all read
    # bot_ip_tracking, which was historically fed by parse_nginx_logs.php from
    # the (now dead) nginx access log. Live traffic is on the proxy, so those
    # panels went stale. Replay the malicious subset of proxy probes through
    # /bot-threat/log-request, which does GeoIP+ASN enrichment and threat
    # scoring server-side (crawler-safe: it only scores real attack patterns
    # and never auto-blocks). Capped per run so the cron stays quick.
    # -----------------------------------------------------------------------
    if [ -s "${CREDENTIALS}/BOT_THREAT_INGEST_KEY" ]; then
        INGEST_COUNT=$(python3 - <<'PYEOF' || echo 0
import os, re, sys, json, urllib.request
from datetime import datetime

TSV = "/run/pqcrypta-bot-detect/probes.tsv"
# Read here, from the credential: never in an environment or on a command line
with open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "BOT_THREAT_INGEST_KEY"), encoding="utf-8") as f:
    KEY = f.read().removesuffix("\n")
URL = "http://127.0.0.1:3003/bot-threat/log-request"
# Only replay requests that look like probing/attacks — keeps bot_ip_tracking
# threat-focused instead of logging every benign 404.
PAT = re.compile(r"wp-admin|wp-login|wp-content|wp-includes|xmlrpc|\.env|\.git|\.sql|\.bak|"
                 r"config\.php|phpmyadmin|adminer|shell|backup|\.aws|\.ssh|setup\.php|"
                 r"install\.php|/admin|/manager|actuator|jolokia|eval-stdin|/\.\.|passwd|"
                 r"union.*select|/vendor/|composer\.|\.htaccess|id_rsa|/cgi-bin|/boaform", re.I)

sent = failed = 0
cap = 300
try:
    with open(TSV, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if sent >= cap:
                break
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 6:
                continue
            ip, method, path, qs, ua, host = parts[:6]
            if not PAT.search(path):
                continue
            # The request's own time (19/Dec/2026:06:08:50 -0600): a hit is
            # recorded when it happened, not when this run read it
            try:
                observed = datetime.strptime(parts[6], "%d/%b/%Y:%H:%M:%S %z").isoformat() if len(parts) > 6 else None
            except ValueError:
                observed = None
            payload = json.dumps({
                "ip_address": ip,
                "user_agent": ua or "-",
                "request_path": path[:500],
                "request_method": method or "GET",
                "query_string": (qs or None),
                "referer": None,
                "target_domain": host or "",
                "observed_at": observed,
            }).encode()
            req = urllib.request.Request(URL, data=payload, method="POST", headers={
                "Content-Type": "application/json",
                "X-API-Key": KEY,
                "Host": "api.pqcrypta.com",
            })
            try:
                urllib.request.urlopen(req, timeout=5).read()
                sent += 1
            except OSError:
                failed += 1
except FileNotFoundError:
    pass
if failed:
    print(f"bot_ip_tracking feed: {failed} probe(s) the API did not take", file=sys.stderr)
print(sent)
PYEOF
)
        INGEST_COUNT=$(printf '%s' "${INGEST_COUNT}" | tr -dc '0-9')
        [ -n "${INGEST_COUNT}" ] && [ "${INGEST_COUNT}" -gt 0 ] && \
            log "bot_ip_tracking feed: ingested ${INGEST_COUNT} probe(s) via log-request"
    fi
fi

# SEC-A01: Sanitize SAMPLE_PATH to a strict whitelist before using it as a
# psql variable.  Only printable ASCII characters that are safe in URL paths
# are kept; everything else is replaced with '_'.  This is a defence-in-depth
# layer on top of psql's :'var' quoted-literal parameterisation.
sanitize_path() {
    local raw="$1"
    # Keep only: alphanumeric, / . - _ ~ % + = & ? # @
    # Truncate to 200 chars, replace disallowed chars with _
    printf '%s' "${raw}" | tr -dc 'A-Za-z0-9/._~%+=&?#@:-' | cut -c1-200
}

if [ "${SUSPICIOUS_COUNT}" -gt 0 ]; then
    # Extract unique IPs with counts
    # IPv4 and IPv6 sources alike: an IPv4-only filter let every IPv6 scanner
    # through
    cut -f1 "${TEMP_DIR}/suspicious.txt" | \
        grep -E '^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-fA-F:]*:[0-9a-fA-F:.]+)$' | \
        sort | uniq -c | sort -rn > "${TEMP_DIR}/ip_counts.txt"

    # Process each IP
    while read -r count ip; do
        [ -z "$ip" ] && continue

        # Get sample path for this IP — sanitized before any SQL context
        RAW_PATH=$(awk -F'\t' -v ip="${ip}" '$1 == ip { print $2; exit }' "${TEMP_DIR}/suspicious.txt")
        SAMPLE_PATH=$(sanitize_path "${RAW_PATH:-/unknown}")
        [ -z "${SAMPLE_PATH}" ] && SAMPLE_PATH="/unknown"

        # SEC-A01: Use psql :'variable' quoted literals for SAMPLE_PATH (string)
        # and :count::int cast for the integer — no raw shell expansion in SQL.
        # SEC-A09: Connect as pqcrypta_user, not the postgres superuser.
        psql -h "${DB_HOST}" -U "${DB_USER}" -d "${DB_NAME}" -q \
            -v "ip=${ip}" \
            -v "path=${SAMPLE_PATH}" \
            -v "count=${count}" \
            -v ON_ERROR_STOP=1 << 'ENDSQL' || refused "the detection of ${ip}"
INSERT INTO proxy_detections (ip_address, path, method, detection_type, blocked, request_count, timestamp)
VALUES (:'ip', :'path', 'GET', 'suspicious_path', true, :count::int, NOW());
ENDSQL

        # If 5+ suspicious requests, add to blocklist
        if [ "${count}" -ge 5 ]; then
            THREAT_LEVEL="medium"
            [ "${count}" -ge 20 ] && THREAT_LEVEL="high"
            [ "${count}" -ge 50 ] && THREAT_LEVEL="critical"

            REASON="Proxy: ${count} suspicious requests"

            psql -h "${DB_HOST}" -U "${DB_USER}" -d "${DB_NAME}" -q \
                -v "ip=${ip}" \
                -v "reason=${REASON}" \
                -v "threat=${THREAT_LEVEL}" \
                -v "count=${count}" \
                -v ON_ERROR_STOP=1 << 'ENDSQL' || refused "the block of ${ip}"
INSERT INTO bot_blocklist (ip_address, reason, detection_source, threat_level, request_count, expires_at)
VALUES (:'ip', :'reason', 'proxy', :'threat', :count::int, NOW() + INTERVAL '24 hours')
ON CONFLICT (ip_address) DO UPDATE
SET request_count = bot_blocklist.request_count + :count::int,
    last_seen_at = NOW(),
    threat_level = CASE
        WHEN bot_blocklist.request_count + :count::int >= 50 THEN 'critical'
        WHEN bot_blocklist.request_count + :count::int >= 20 THEN 'high'
        ELSE bot_blocklist.threat_level
    END,
    expires_at = NOW() + INTERVAL '24 hours',
    updated_at = NOW();
ENDSQL
            log "Blocked ${ip} (${count} suspicious requests, threat: ${THREAT_LEVEL})"
        fi
    done < "${TEMP_DIR}/ip_counts.txt"

    UNIQUE_IPS=$(wc -l < "${TEMP_DIR}/ip_counts.txt")
    BLOCKED_IPS=$(awk '$1 >= 5 {count++} END {print count+0}' "${TEMP_DIR}/ip_counts.txt")
    log "Processed ${UNIQUE_IPS} unique IPs, blocked ${BLOCKED_IPS}"
fi

# Where this run stopped: the end of the last whole line it read
printf '%s %s\n' "${CURRENT_INODE}" "${READ_TO}" > "${STATE_FILE}"

# Cleanup
rm -f "${TEMP_DIR}/suspicious.txt" "${TEMP_DIR}/ip_counts.txt" "${TEMP_DIR}/all_probes.tsv" "${TEMP_DIR}/crawlers.txt"

[ "${REFUSED}" -eq 0 ] || { log "${REFUSED} write(s) refused"; exit 1; }
log "Bot detection complete"
