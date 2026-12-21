#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""The refused requests of a slice of the proxy's access log, as rows.

    edge_probes.py ACCESS_LOG START END OUT [AUDIT_LOG ...]

Reads the bytes START..END of ACCESS_LOG, whole lines only, and appends to OUT
one row in PostgreSQL's COPY text format for each request the edge or a site
refused: address, method, path, query string, User-Agent, host and the
request's own time as the log has it. Prints the offset it read to: the end of
the last whole line, where the next run starts, so a line still being written
is read once, whole, and none is read twice.

A request is refused when its status is 4xx or 5xx, or when it was answered
with a decoy (`[waf] decoys`): the WAF refused it, and the file it got instead
is a 200. The audit logs name each decoy served (`canary_issued`) by address,
path and time. A 2xx or 3xx that is no decoy is a page that exists.
"""

import json
import re
import sys
from datetime import datetime, timezone

# Asked for by every browser and crawler without being linked: a site without
# them is refusing nobody
CONVENTIONAL = {"/robots.txt", "/favicon.ico", "/sitemap.xml"}

LINE = re.compile(
    r'^(?P<ip>[0-9A-Fa-f:.]+) \S+ \S+ \[(?P<at>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>/\S*)(?: [^"]*)?" (?P<status>\d{3}) \S+'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)
# The proxy writes a quote inside a field as \x22, so the last host= before
# time= is the one it wrote, not one a client put in its User-Agent
HOST = re.compile(r' host="([^"]*)" time=\d+ms')
AT = "%d/%b/%Y:%H:%M:%S %z"


def decoys_served(paths):
    """(address, path lowercased, second) of every decoy the audit logs name."""
    served = set()
    for path in paths:
        try:
            log = open(path, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            continue
        with log:
            for line in log:
                if '"canary_issued"' not in line:
                    continue
                try:
                    event = json.loads(line)
                    if event["event"] != "canary_issued":
                        continue
                    at = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
                    served.add((event["ip"], event["path"].lower(), int(at.timestamp())))
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
    return served


def copy_field(value, limit):
    """`value` cut to `limit` characters, then escaped for COPY's text format:
    a cut never falls inside an escape. PostgreSQL's text holds no NUL."""
    value = value[:limit].replace("\0", "")
    for raw, escaped in (("\\", "\\\\"), ("\t", " "), ("\n", " "), ("\r", " ")):
        value = value.replace(raw, escaped)
    return value


def probe(line, decoys):
    """The row of one access-log line, or None where nothing was refused."""
    m = LINE.match(line)
    if m is None or m["ip"] in ("127.0.0.1", "::1"):
        return None
    try:
        at = datetime.strptime(m["at"], AT)
    except ValueError:
        return None
    path, _, query = m["target"].partition("?")
    if path in CONVENTIONAL:
        return None
    if int(m["status"]) < 400:
        # The access log keeps the second the request came in, the audit log
        # the fraction: the decoy's second is the request's, or the one after
        second = int(at.astimezone(timezone.utc).timestamp())
        key = (m["ip"], path.lower())
        if (*key, second) not in decoys and (*key, second + 1) not in decoys:
            return None
    hosts = HOST.findall(line)
    return "\t".join(
        (
            m["ip"],
            m["method"],
            copy_field(path, 500),
            copy_field(query, 500),
            copy_field(m["ua"] or "", 500),
            copy_field(hosts[-1] if hosts else "", 255),
            m["at"],
        )
    )


def main(argv):
    access_log, start, end, out, *audit_logs = argv
    start, end = int(start), int(end)
    with open(access_log, "rb") as log:
        log.seek(start)
        data = log.read(max(end - start, 0))
    whole = data.rfind(b"\n") + 1
    decoys = decoys_served(audit_logs)
    with open(out, "a", encoding="utf-8") as rows:
        # split, not splitlines: only \n ends a log line
        for line in data[:whole].decode("utf-8", errors="replace").split("\n"):
            row = probe(line, decoys)
            if row is not None:
                rows.write(row + "\n")
    print(start + whole)


if __name__ == "__main__":
    main(sys.argv[1:])
