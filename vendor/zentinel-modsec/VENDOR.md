# zentinel-modsec, vendored

A pure-Rust SecLang engine that runs the OWASP Core Rule Set.

Base: <https://github.com/zentinelproxy/zentinel-modsec> at `c399283`
(2026-11-21, "chore: release 0.9.0 (#101)"), version 0.9.0. Moved there from
`8ba8099` (0.6.0) on 2026-11-21 by a three-way merge, which brought upstream's
libinjection port for `@detectSQLi` (#89), `ctl:ruleRemoveByTag` and
`ctl:ruleRemoveTargetByTag` with tags prepared at load (#67, #100),
`UNIQUE_ID` (#67), operand macros without a regex (#93), borrowed rule
targets (#94, #98), metadata collected only when a rule intervenes (#92), and
the `skipAfter` fix that left paranoia level 3 unblocked (#97, 0.8.1).

The changes from that commit:
- **`@detectXSS`** calls libinjection itself, through
  `barbacane-libinjection` 0.1.3 (a memory-safe port of the C library),
  in place of this crate's approximation of it (`src/libinjection/xss.rs`).
  `@detectSQLi` is upstream's port of libinjection 4.0.2.
- **`Transaction::remove_rules_by_id`**: `ctl:ruleRemoveById` for the
  embedding application, which excludes rules per request from what it knows
  and the rules do not. The proxy lifts CRS's scanner detection (913) where it
  lifts its own user-agent rules: its own monitoring's addresses, crawler
  paths, routes that serve tools.
- **Regular-expression `ctl` targets**
  (`ctl:ruleRemoveTargetById=921130;ARGS:/protocol$/`, and by tag), as Coraza
  accepts them; upstream refuses them. The site's CRS exclusions use them.
- **Request bodies as ModSecurity reads them**: an XML body fills the XML
  collection (what `XML:/*` and `XML://@*` read), not ARGS; `REQUEST_BODY`
  holds the raw body after the URLENCODED or JSON processor or when
  `ctl:forceRequestBodyVariable=On` (CRS's 901340 sets it for a body no
  processor parses), not an XML or multipart one (upstream fills it always);
  `REQBODY_PROCESSOR` is known from the request's head, so phase 1 reads it
  (901340 decides there), and is present, empty, when no processor applies.
  XML element names in ARGS_NAMES and raw XML in REQUEST_BODY were what CRS's
  944 tests (a payload in an element's name) failed on: 30 false positives.
- **Key-selection regexes** (`ARGS:/^user/`, `!REQUEST_COOKIES:/__utm/`,
  the targets of `ctl:ruleRemoveTarget*`; `src/variables/key_regex.rs`):
  compiled once as the rule is read and shared, matched as ModSecurity v3
  matches them (bytes, PCRE without UTF: ASCII letters fold, nothing else
  does). They were looked up and cloned per resolved value, and a cloned
  `regex::Regex` starts with an empty cache pool. Rule exclusions (`!TARGET`)
  are parsed with the rule (`TargetExclusion`). Offered upstream as #102.
- **The multipart processor** (`src/variables/multipart.rs`) is
  libmodsecurity v3's: the boundary checked in the Content-Type, the body
  read as bytes line by line, part headers and Content-Disposition parsed as
  strictly (quoting, `filename*`, duplicates, folding), and the flags
  behind `MULTIPART_STRICT_ERROR` and the other `MULTIPART_*` variables,
  with `FILES_SIZES` and `FILES_COMBINED_SIZE`. Two departures: an empty
  boundary is an error, and the file limit is never reached, since v3
  checks it only when writing uploads to disk, which this engine never does.
- **URL decoding as ModSecurity's** (`t:urlDecode`, `t:urlDecodeUni`): on
  bytes, non-strict (an invalid escape kept), and `+` to a space, as v2's
  `urldecode_nonstrict_inplace_ex` / `urldecode_uni_nonstrict_inplace_ex`
  and v3's `url_decode_uni.cc` do; `%uXXXX` through code page 20127 of
  ModSecurity's `unicode.mapping` (its recommended `SecUnicodeMapFile`),
  else the low byte, as ModSecurity: `%u2019` is `'` (`src/transformations/unicode_map.rs`).
- **The path variables as libmodsecurity v3's `processURI` sets them**:
  `REQUEST_URI`, `REQUEST_FILENAME` and `REQUEST_BASENAME` are `%XX`-decoded
  (`uri_decode`: `+` and invalid escapes kept), `REQUEST_URI_RAW`,
  `REQUEST_LINE` and `QUERY_STRING` are not, as CRS's path rules expect.
- **Bytes that are not UTF-8 kept as themselves** (`src/bytes.rs`): each
  becomes one private-use character (U+F780..U+F7FF) instead of U+FFFD, in
  every decoder, which `@validateUtf8Encoding` and `@validateByteRange`
  read as the bytes they are; a NUL is valid UTF-8, as in ModSecurity.
- **`multiMatch`**: the operator at every transformation stage, as
  ModSecurity runs it.
- **Braced byte escapes** (`\x{e2}`) in `@rx` are bytes, as in PCRE without
  UTF mode (CRS 4.31 writes its byte escapes braced).
- **Macros expand any variable** (`%{ARGS._method}`, `%{REQUEST_METHOD}`),
  as libmodsecurity does: upstream's `operand_macro` with a `Member` case for
  any other collection, and a bare name read as the variable before TX.
- **`t:normalizePath`, `t:normalizePathWin` and `t:escapeSeqDecode`** ported
  from libmodsecurity v3 (`normalise_path.cc`, `escape_seq_decode.cc`).
- **`Transaction::set_response_status`**, for an embedding application that
  runs the response phases.
- **Rule messages** (`Transaction::messages`, `RuleMessage::log_line`): each
  matched rule's `msg` and `logdata` with their macros expanded at the match,
  `nolog` honoured, in ModSecurity's log form and escaping (`log_escape`);
  `Transaction::request_body_error` gives `REQBODY_ERROR_MSG`.
- **md-5, sha1, sha2 0.11**, the RustCrypto release the proxy builds with,
  in place of 0.10: one copy of each in the build.
- **`benches/`** removed, with the bench targets, their feature and
  `criterion`: they compared against libmodsecurity through FFI and were this
  crate's only `unsafe` code. `memchr`, which only upstream's own multipart
  splitter used, is gone with it.

`tests/crs_conformance.rs` gates the engine on CRS's own regression corpus
(CRS 30cb436): all 5225 stages pass here, none skipped, every expectation
in them (rule IDs, log text, status); upstream's gate is 4,969
and checks rule IDs only. The test drives each stage as go-ftw sends it (or its raw
`encoded_request`), through what Apache, the corpus's reference server,
makes of it (requests it refuses with 400, RFC 9112 framing, repeated fields
merged, HTTP/0.9 simple requests), and answers it as the corpus's backend
(albedo) does, so the response rules are measured too. The proxy's CI runs this crate's tests and that
gate (`zentinel-modsec fork tests`).

To move to a newer upstream commit, merge it, three ways: in a clone of
upstream, commit this directory (without this file) onto its base commit
above, merge the newer commit into it and resolve the conflicts keeping every
change listed above, then copy the result back here, drop `benches/` again,
and rerun this crate's tests (the conformance gate among them) and
`tests/crs_regression.rs` in the proxy.
