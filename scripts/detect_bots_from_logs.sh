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
: > "${TEMP_DIR}/new_lines.txt"

if [ -n "${LAST_INODE}" ] && [ "${LAST_INODE}" != "${CURRENT_INODE}" ]; then
    # Rotated since the last run: the rest of the rotated log first (if it is
    # the file the last run read), then the new one from its start
    if [ "$(stat -c%i "${ACCESS_LOG}.1" 2>/dev/null)" = "${LAST_INODE}" ]; then
        tail -c "+$((LAST_BYTE + 1))" "${ACCESS_LOG}.1" >> "${TEMP_DIR}/new_lines.txt" 2>/dev/null || true
        log "Log rotated: finished access.log.1 from byte ${LAST_BYTE}"
    fi
    LAST_BYTE=0
elif [ "${CURRENT_SIZE}" -lt "${LAST_BYTE}" ]; then
    # Truncated in place
    LAST_BYTE=0
fi

BYTES_TO_PROCESS=$((CURRENT_SIZE - LAST_BYTE))
if [ "${BYTES_TO_PROCESS}" -le 0 ] && [ ! -s "${TEMP_DIR}/new_lines.txt" ]; then
    printf '%s %s\n' "${CURRENT_INODE}" "${CURRENT_SIZE}" > "${STATE_FILE}"
    log "No new data to process"
    exit 0
fi

log "Processing ${BYTES_TO_PROCESS} bytes (from byte ${LAST_BYTE} to ${CURRENT_SIZE})"

# Extract new data once; both the suspicious-pattern pass and the honeypot
# feed below consume the same slice
tail -c "+$((LAST_BYTE + 1))" "${ACCESS_LOG}" >> "${TEMP_DIR}/new_lines.txt" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Honeypot feed: the proxy WAF blocks scanner probes at the edge, so they never
# reach the API's honeypot middleware anymore. Match every new request against
# the honeypot_endpoints catalog and record hits in honeypot_interactions
# (dashboard intelligence) + security_blocklist (persistent enforcement),
# skipping whitelisted IPs.
# ---------------------------------------------------------------------------
# Parse combined log format into TAB-separated: ip method path query ua host
# at, the last the request's own time as the log line has it
# (19/Dec/2026:00:42:27 -0600): a hit is recorded when it happened, not when
# this run read it, up to five minutes later
awk '
BEGIN { FS = "\"" }
{
    n = split($1, pre, " ");
    ip = pre[1];
    if (ip !~ /^([0-9]{1,3}\.){3}[0-9]{1,3}$/ && ip !~ /^[0-9a-fA-F:]+$/) next;
    if (ip == "127.0.0.1" || ip == "::1") next;
    at = substr(pre[4], 2) " " substr(pre[5], 1, length(pre[5]) - 1);
    if (at !~ /^[0-9][0-9]\/[A-Z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9] [-+][0-9][0-9][0-9][0-9]$/) next;

    split($2, req, " ");
    method = req[1]; path = req[2];
    if (method !~ /^[A-Z]+$/ || path !~ /^\//) next;

    qs = "";
    qpos = index(path, "?");
    if (qpos > 0) { qs = substr(path, qpos + 1); path = substr(path, 1, qpos - 1); }

    # Paths every legitimate crawler/browser requests blindly — a 404 on these
    # is normal traffic, not a probe, even though they sit in the honeypot catalog
    if (path == "/robots.txt" || path == "/favicon.ico" || path == "/sitemap.xml") next;

    # Only failed requests are probe candidates — a 2xx/3xx means the path
    # legitimately exists on that host (e.g. /images/... on the main site)
    split($3, st, " ");
    status = st[1] + 0;
    if (status < 400) next;

    ua = (NF >= 6) ? $6 : "";
    # The Host the proxy wrote: at its place at the end of the line, before
    # time=. The logger writes a quote inside a field as \x22, so the fields
    # before it are read as fields.
    host = "";
    if (match($0, / host="[^"]*" time=[0-9]+ms/)) {
        host = substr($0, RSTART + 7);
        host = substr(host, 1, index(host, "\"") - 1);
    }

    # Cut to length first, then escaped for COPY text format, so a cut never
    # falls inside an escape
    path = substr(path, 1, 500); qs = substr(qs, 1, 500); ua = substr(ua, 1, 500); host = substr(host, 1, 255);
    gsub(/\\/, "\\\\", path); gsub(/\\/, "\\\\", qs); gsub(/\\/, "\\\\", ua); gsub(/\\/, "\\\\", host);
    gsub(/\t/, " ", path); gsub(/\t/, " ", qs); gsub(/\t/, " ", ua); gsub(/\t/, " ", host);

    print ip "\t" method "\t" path "\t" qs "\t" ua "\t" host "\t" at;
}' "${TEMP_DIR}/new_lines.txt" > "${TEMP_DIR}/all_probes.tsv" 2>/dev/null || true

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
    HONEYPOT_HITS=$(psql -h "${DB_HOST}" -U "${DB_USER}" -d "${DB_NAME}" -q -t -A << 'ENDSQL' || echo "0"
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
        LIMIT 1
    ) h
    WHERE NOT EXISTS (
        SELECT 1 FROM security_whitelist w
        WHERE w.is_active = true
          AND (w.ip_address = p.ip::inet
               OR (w.ip_range IS NOT NULL AND w.ip_range >>= p.ip::inet))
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
)
    HONEYPOT_HITS=$(printf '%s' "${HONEYPOT_HITS}" | tr -dc '0-9')
    [ -n "${HONEYPOT_HITS}" ] && [ "${HONEYPOT_HITS}" -gt 0 ] && \
        log "Honeypot feed: recorded ${HONEYPOT_HITS} edge-blocked probe(s)"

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
import os, re, json, urllib.request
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

sent = 0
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
                "request_method": (method or "GET")[:10],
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
            except Exception:
                pass
except FileNotFoundError:
    pass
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
            << 'ENDSQL' 2>/dev/null || true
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
                << 'ENDSQL' 2>/dev/null || true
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

# Where this run stopped
printf '%s %s\n' "${CURRENT_INODE}" "${CURRENT_SIZE}" > "${STATE_FILE}"

# Cleanup
rm -f "${TEMP_DIR}/suspicious.txt" "${TEMP_DIR}/ip_counts.txt" "${TEMP_DIR}/all_probes.tsv" "${TEMP_DIR}/crawlers.txt"

log "Bot detection complete"
