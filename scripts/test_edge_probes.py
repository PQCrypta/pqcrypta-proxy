# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""python3 -m unittest discover -s scripts"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import edge_probes


def line(target, status, ip="198.51.100.7", at="20/Dec/2026:00:52:14 -0600", ua="curl/8", host="pqcrypta.com"):
    return f'{ip} - - [{at}] "GET {target} HTTP/2.0" {status} 0 "-" "{ua}" host="{host}" time=0ms'


def issued(path, ip="198.51.100.7", at="2026-12-20T06:52:14.655989Z"):
    return json.dumps({"event": "canary_issued", "ip": ip, "path": path, "timestamp": at, "token": "t"})


class Probes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)

    def read(self, access, audit="", start=0, end=None):
        """The rows of an access log, and the offset it was read to."""
        log, out, audit_log = (self.root / n for n in ("access.log", "out.tsv", "audit.log"))
        data = access if isinstance(access, bytes) else access.encode()
        log.write_bytes(data)
        audit_log.write_text(audit)
        out.write_text("")
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            edge_probes.main(
                [str(log), str(start), str(len(data) if end is None else end), str(out),
                 str(self.root / "absent.log"), str(audit_log)]
            )
        return [r.split("\t") for r in out.read_text().splitlines()], int(printed.getvalue())

    def test_a_refused_request_is_a_row(self):
        rows, _ = self.read(line("/.env?a=1", 403) + "\n")
        self.assertEqual(
            rows,
            [["198.51.100.7", "GET", "/.env", "a=1", "curl/8", "pqcrypta.com", "20/Dec/2026:00:52:14 -0600"]],
        )

    def test_a_page_that_exists_is_not(self):
        self.assertEqual(self.read(line("/images/x.png", 200) + "\n" + line("/docs", 301) + "\n")[0], [])

    def test_a_decoy_is_a_refused_request(self):
        rows, _ = self.read(line("/.env", 200) + "\n", issued("/.env") + "\n")
        self.assertEqual([r[2] for r in rows], ["/.env"])

    def test_a_decoy_is_matched_by_address_path_and_second(self):
        access = line("/.env", 200) + "\n"
        for other in (
            issued("/.env", ip="198.51.100.8"),
            issued("/.env.local"),
            issued("/.env", at="2026-12-20T06:52:19.000000Z"),
        ):
            self.assertEqual(self.read(access, other + "\n")[0], [], other)
        # The audit log holds the path lowercased, and may cross the second
        self.assertEqual(len(self.read(line("/.ENV", 200) + "\n", issued("/.env") + "\n")[0]), 1)
        self.assertEqual(
            len(self.read(access, issued("/.env", at="2026-12-20T06:52:15.001000Z") + "\n")[0]), 1
        )

    def test_what_every_client_asks_for_is_no_probe(self):
        access = "".join(line(p, 404) + "\n" for p in ("/robots.txt", "/favicon.ico", "/sitemap.xml"))
        self.assertEqual(self.read(access)[0], [])

    def test_a_line_still_being_written_waits_for_the_next_run(self):
        first, second = line("/.env", 403) + "\n", line("/.git/config", 403) + "\n"
        rows, read_to = self.read(first + second[:40])
        self.assertEqual(([r[2] for r in rows], read_to), (["/.env"], len(first)))
        rows, read_to = self.read(first + second, start=read_to)
        self.assertEqual(([r[2] for r in rows], read_to), (["/.git/config"], len(first + second)))

    def test_nothing_past_the_end_is_read(self):
        first = line("/.env", 403) + "\n"
        rows, read_to = self.read(first + line("/.git/config", 403) + "\n", end=len(first))
        self.assertEqual((len(rows), read_to), (1, len(first)))

    def test_what_copy_would_refuse_is_made_safe(self):
        # An invalid byte, a backslash and a tab in one request, beside another
        bad = line("/.env\\N", 403, ua="a\tb").encode() + b"\n"
        bad = bad.replace(b"curl", b"curl").replace(b"/.env", b"/.env\xff\x00")
        rows, _ = self.read(bad + line("/.git/config", 403).encode() + b"\n")
        self.assertEqual([r[2] for r in rows], ["/.env�\\\\N", "/.git/config"])
        self.assertEqual(rows[0][4], "a b")

    def test_a_cut_never_falls_inside_an_escape(self):
        rows, _ = self.read(line("/" + "\\" * 600, 403) + "\n")
        self.assertEqual(rows[0][2], "/" + "\\\\" * 499)

    def test_our_own_loopback_and_malformed_lines_are_skipped(self):
        access = line("/.env", 403, ip="127.0.0.1") + "\nnot a log line\n" + line("/.env", 403, at="now") + "\n"
        self.assertEqual(self.read(access)[0], [])

    def test_the_host_is_the_one_the_proxy_wrote(self):
        rows, _ = self.read(line("/.env", 403, ua=r"x host=\x22a.example\x22", host="pqpdf.com") + "\n")
        self.assertEqual(rows[0][5], "pqpdf.com")


if __name__ == "__main__":
    unittest.main()
