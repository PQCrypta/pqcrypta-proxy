# Upstream

What the forks under `vendor/` change, and where each change stands with its upstream project. Part of the pqcrypta-proxy documentation; the [README](../README.md) lists the rest. The [roadmap](../ROADMAP.md) commits to returning these changes and dropping each fork once its upstream release has them; this page is the list that work follows. Each fork's own notes say how it is merged onto a newer upstream (`vendor/noq/VENDORED.md`, `vendor/wtransport/VENDORED.md`, `vendor/zentinel-modsec/VENDOR.md`).

Status of each change, as of 2026-12-28:

- **merged**: upstream has it; the fork's copy goes at the next merge onto upstream.
- **upstream fixed**: upstream fixed the same problem its own way; compared at the next merge.
- **proposed**: an open upstream issue or pull request covers it.
- **not proposed**: no upstream issue or pull request yet.
- **local**: specific to this proxy.

## noq ([n0-computer/noq](https://github.com/n0-computer/noq))

Base: `main` at 8c7e447c (2026-12-16).

| Change | Status |
|---|---|
| A connection that closed in the Initial space is not handshake-confirmed | merged: [#931](https://github.com/n0-computer/noq/pull/931) (after the base) |
| The initial window leaves in one burst before the first RTT sample (RFC 9002 section 7.7) | merged: [#922](https://github.com/n0-computer/noq/pull/922) |
| CONNECTION_CLOSE for a ClientHello rejected on its second Initial | upstream fixed: [#892](https://github.com/n0-computer/noq/issues/892); the fork also sends it again for each Initial the client repeats |
| RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset) | proposed: [#843](https://github.com/n0-computer/noq/pull/843); the fork carries a port onto its stream state |
| ACK-carrying packets without an allocation each; owed ACKs ride on outgoing packets | proposed: [#879](https://github.com/n0-computer/noq/issues/879) |
| The rustls session is told the packet number space of each CRYPTO frame | proposed in quinn: [quinn-rs/quinn#3128](https://github.com/quinn-rs/quinn/pull/3128) |
| The QUIC Initial cipher suite is taken from rustls | proposed in quinn: [quinn-rs/quinn#3134](https://github.com/quinn-rs/quinn/pull/3134) |
| QUIC version 2 (RFC 9369), offered beside version 1 | not proposed |
| RFC 10069 multipath rules: frames above the path limit or without the extension, a lowered MAX_PATH_ID, PATH_ABANDON for an unused path, path status received before use, `disable_active_migration`, NEW_TOKEN for up to four addresses | not proposed |
| The address-validation token log accepts every unexpired token | not proposed |
| `Incoming::validation_token_refused` | not proposed |
| A client that rejects the server's handshake sends CONNECTION_CLOSE | not proposed |
| 1-RTT frames sent as 0.5-RTT data behind the Handshake flight; no stall after a HelloRetryRequest | not proposed |
| ECN given up where UDP GRO is on | not proposed |
| NEW_TOKEN for a client's new address after it migrates | not proposed |
| BBRv3 told when the sender runs dry (`Controller::on_app_limited`) | not proposed |
| `RecvStream::reset_final_size`, `Connection::is_settled` | not proposed |
| Unknown transport parameters kept and readable | not proposed |
| Event streams end with their connection; `PathId::get`; a seeded test pair | not proposed |
| The ClientHello and the ECH outcome readable off a connection; hooks for the conformance suite | local |

## h3 ([hyperium/h3](https://github.com/hyperium/h3))

Base: the 0.0.8 release (22c1aa3). Upstream `main` has moved on since, its QPACK decoder among the parts that changed, so each change below is compared with `main` before it is proposed.

| Change | Status |
|---|---|
| A stateful QPACK decoder (dynamic table); a blocked field section waits instead of failing the connection | not proposed |
| Peer violations answered with the error codes RFC 9114 and RFC 9204 name: a push stream from a client, CANCEL_PUSH, truncated frames, a body that does not add up to its Content-Length, the peer's QPACK decoder stream read | not proposed |
| Limits on field-section size and on buffered frames (H3_EXCESSIVE_LOAD) | not proposed |
| The connection's GREASE frame goes ahead of the response rather than last on the stream | not proposed |
| A client holds responses to its own SETTINGS_MAX_FIELD_SECTION_SIZE | not proposed |
| WebTransport draft 17: any `:protocol` token, SETTINGS_WT_ENABLED and the flow-control settings, the client's SETTINGS and when they arrived, one accept for requests and WebTransport streams | not proposed |

## h3-noq

h3's QUIC transport for noq, a port of h3-quinn, with `RecvStream::into_inner_or_pending`. No upstream yet: not proposed.

## rustls ([rustls/rustls](https://github.com/rustls/rustls))

Base: the 0.23.49 release.

| Change | Status |
|---|---|
| Server-side Encrypted Client Hello (RFC 9849): config IDs, current configs in `retry_configs`, the HelloRetryRequest confirmation, ClientHelloInner checks (sections 5.1 and 7.1), offers naming an unknown config reported, the client's chosen HPKE suite | proposed: [#1980](https://github.com/rustls/rustls/issues/1980) |
| A client's `obfuscated_ticket_age` stated in whole seconds | proposed: [#3436](https://github.com/rustls/rustls/issues/3436) |
| SecP384r1MLKEM1024 | merged (upstream's own by 0.23.49) |
| Delegated credentials (RFC 9345), client and server | not proposed |
| A QUIC Initial cipher suite named apart from the handshake's (`quic_initial`) | not proposed |
| A HelloRetryRequest cookie on resumption (`hello_retry_on_resumption`) | not proposed |
| ML-KEM-512 hybrids; curveSM2MLKEM768 and SM2 | not proposed |

## wtransport ([BiagioFesta/wtransport](https://github.com/BiagioFesta/wtransport))

Base: `master` at b16674e (0.7.2 and its driver fix).

| Change | Status |
|---|---|
| A race in `close_reason()` | merged: [#297](https://github.com/BiagioFesta/wtransport/pull/297) |
| A rejected request ends both halves of its stream | not proposed |
| `SessionRequest::reject_with(status)`, `misdirected_request()` (421) and `quic_connection()` | not proposed |
| Configs whose TLS suites leave out AES-128-GCM, with the QUIC Initial suite named apart | not proposed |
| QUIC from noq instead of quinn | local |

## hyper ([hyperium/hyper](https://github.com/hyperium/hyper))

Base: the 1.12.0 release.

| Change | Status |
|---|---|
| An HTTP/2 server sends 1xx interim responses (`ext::InformationalSender`; 103 Early Hints) | proposed: [#2426](https://github.com/hyperium/hyper/issues/2426) discusses server-side Early Hints |
| HTTP/1: 400 for a request with both Content-Length and Transfer-Encoding (RFC 9112 section 6.1), and for a line ended by a bare LF (section 2.2) | not proposed |

## n0-qlog ([n0-computer/n0-qlog](https://github.com/n0-computer/n0-qlog))

Base: the 0.2.0 release.

| Change | Status |
|---|---|
| humantime, unmaintained (RUSTSEC-2026-0542), replaced with jiff | proposed: [#19](https://github.com/n0-computer/n0-qlog/pull/19) |

## zentinel-modsec ([zentinelproxy/zentinel-modsec](https://github.com/zentinelproxy/zentinel-modsec))

Base: `main` at 8ba8099. `vendor/zentinel-modsec/VENDOR.md` lists each change; all are not proposed yet. Among them: libinjection behind `@detectSQLi` and `@detectXSS`; `ctl:ruleRemoveById`, `ctl:ruleRemoveByTag` and `ctl:ruleRemoveTargetByTag`; XML and multipart bodies, URL decoding and the path variables as ModSecurity reads them; bytes that are not UTF-8 kept as themselves; `multiMatch`; `SecArgumentsLimit`; and `ctl:auditEngine`.

## The proxy's own code that others could use

| What | Where |
|---|---|
| The HTTP/3 and QUIC conformance suite: 60 tests any client can be run against, with the evidence for each verdict | `src/conformance`, the `h3-conformance` driver |
| Post-quantum HPKE for ECH (X-Wing, ML-KEM-768 and ML-KEM-1024) | `vendor/pqcrypta-hpke-pq` |
| TLS 1.3 session tickets that each carry their own ML-KEM-1024 encapsulation | `src/pqc_tickets.rs` |
