# noq (vendored fork)

Upstream: [n0-computer/noq](https://github.com/n0-computer/noq), `main` at
8c7e447c (2026-12-16; the workspace says 1.7.0), with
this proxy's changes merged in. Kept: the `noq`, `noq-proto` and `noq-udp`
crates, the workspace manifest and the licences. Not kept: upstream's book,
CI, benches, fuzzing and perf tools (the workspace's `members` name the three
crates only).

The proxy aliases it as `quinn` / `quinn_proto`, and `vendor/h3-noq` and
`vendor/wtransport` run on it. The workspace manifest patches rustls to
`../rustls-fixed/rustls` so `cargo test --manifest-path vendor/noq/Cargo.toml`
builds the fork against the rustls it is written for; Cargo ignores that patch
when the proxy builds noq as a dependency.

## What is this fork's own

- QUIC version 2 (RFC 9369), with v1 and v2 both offered.
- What the proxy reads off a connection: the ClientHello as sent and whether
  ECH was accepted (rustls-fixed's additions), for fingerprinting.
- Hooks the HTTP/3 conformance suite drives: an unknown frame type once the
  handshake is established, an invalid transport parameter, a PATH_CHALLENGE
  probe, the peer's per-stream limit (`SendStream::peer_max_data`), 0-RTT
  counted per connection.
- `RecvStream::reset_final_size` (and the proto handle's `final_size`): the
  final size a peer's RESET_STREAM gave, kept when the reset is read, so an
  application flow control that counts a stream's data (WebTransport's
  session limit, draft-ietf-webtrans-http3 section 5.4) counts what the peer
  counted.
- `Connection::is_settled`: nothing queued or unacknowledged, so a stream-level
  signal (a STOP_SENDING) reaches the peer before a close.
- A client that rejects the server's handshake says so with CONNECTION_CLOSE.
- A server that rejects a ClientHello spanning two Initial packets (a hybrid
  post-quantum key share makes most ClientHellos this size) says so with
  CONNECTION_CLOSE too, on the path the connection began on, within the
  anti-amplification limit, and again for each Initial the client sends
  again there while the Initial keys exist (the first close was lost).
  Upstream fixed n0-computer/noq#892 its own way (b9ef07ce, 2026-12-04, in
  the base), sending the close once: at the next merge, keep only the repeat.
- A handshake is confirmed once both the Initial and the Handshake keys are
  gone. A connection that closed in the Initial space never had Handshake
  keys, so it no longer counts as confirmed, and does not take probing or
  migrating packets; n0-computer/noq#920, fixed upstream by our #931
  (merged 2026-12-17, after the base): upstream's copy replaces this one at
  the next merge.
- RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset): the
  `reset_stream_at` transport parameter (on by default), the frame both ways,
  and `SendStream::reset_at`. This is a port of n0-computer/noq#843 onto this
  fork's stream state, which differs from that PR's base in three places:
  - reset streams leave the pending queue;
  - `StreamAffinity`;
  - `stream_recv_freed`.

  A stream reset this way sends and retransmits its data below the reliable
  size, and is freed once both that data and the reset are acknowledged. A
  STOP_SENDING for it abandons the reliable data with a RESET_STREAM.
- 1-RTT frames sent as 0.5-RTT data right behind the server's Handshake flight
  (an HTTP/3 server's SETTINGS arrive with the handshake), and no stall after a
  HelloRetryRequest.
- Owed ACKs ride on packets that leave anyway; a lone request is acknowledged
  at once; runs of PADDING decoded in one step; transmits coalesced.
- ECN given up where UDP GRO is on.
- A NEW_TOKEN for a client's new address after it migrates.
- A server that has not validated an address sends it no byte past three
  times what it received (RFC 9000 section 8.1), a probe timeout's included
  (RFC 9002 section 6.2.2.1): a datagram starts only where the smallest it may
  be fits what is left of the budget (an ack-eliciting Initial's 1200 bytes,
  else a packet's room) and no larger than that, and its padding stops at its
  size (RFC 9000 section 8.2.1). Upstream allowed a full MTU wherever any
  budget was left (quinn-rs/quinn#1082), up to one datagram past the limit.
  A probe timeout probes only where the budget holds a whole probe's datagram
  (1200 bytes), checked when the timer is armed and again when it fires: the
  timer can be armed while a transmit is still being built, before it is
  counted. A server that can no longer send one stops probing the address
  until the client is heard from, where it kept sending what little was left,
  a datagram at a time. `server_sends_no_byte_past_three_times_what_it_received`
  and `server_probes_an_unvalidated_address_only_where_a_probe_fits` hold it.
- Before the first RTT sample, the pacer's burst may be the initial window
  (RFC 9002 section 7.7), so a two-datagram post-quantum ClientHello and a
  server's first flight are not split by the initial RTT. Upstream since our
  n0-computer/noq#922 (merged 2026-12-08, in the base). (The handshake
  snapshot test counts one more server packet than upstream for this: the
  NEW_CONNECTION_IDs leave as 0.5-RTT data instead of waiting for
  HANDSHAKE_DONE's packet.)
- BBRv3 told when the sender runs dry (`Controller::on_app_limited`), so a flow
  of small packets is not read as the path's bandwidth.
- Event streams that end with their connection; `PathId::get`; a seeded test
  pair.
- An Initial whose Retry token differs from the connection's is logged at
  debug, not warn: the packet is the peer's (or a spoofer's) to send, one line
  each.
- `Incoming::validation_token_refused`: the Initial carried a NEW_TOKEN token
  this server issued that does not validate (another address, expired, or
  presented before). It still proceeds as if it had none (RFC 9000 section
  8.1.3); the proxy, which asks for a Retry only under load, asks such a
  client for one, since a token presented again is likely a replayed Initial.
- The transport parameter reader keeps the parameters it does not know
  (`TransportParameters::unknown`, `UnknownTransportParameters`: identifier,
  length and the value when it is one varint, the first 16 inline so the struct
  stays `Copy`, the rest counted) where upstream skips them, read with
  `Connection::peer_unknown_transport_parameters`. The protocol still ignores
  them (RFC 9000 section 7.4.2); the conformance suite's multipath test names a
  client that offers multipath only under a draft's provisional codepoint, which
  a server following RFC 10069 does not negotiate. The platform's scanner fork
  carries the same change.

- The address-validation token log (`BloomTokenLog`) starts its two periods
  one lifetime before the expiry of the token that resets it, so every
  unexpired token falls in one of them. Upstream starts them at that expiry:
  a token issued earlier and presented later was refused "too far in past",
  and so, by `validation_token_refused`, sent a Retry it had no need of; after
  a restart the first token presented decided which.

- RFC 10069 (multipath) where upstream follows the drafts less closely, each
  with a test in `tests/multipath.rs` or `token.rs`:
  - every multipath frame naming a path ID above the announced limit, or above
    2^32-1, closes the connection with PROTOCOL_VIOLATION, as does any of them
    where the extension was not negotiated (sections 2 and 4);
  - a MAX_PATH_ID below the peer's initial_max_path_id does too (section 4.6);
  - a PATH_ABANDON for a path ID not used yet is answered with one, its
    connection IDs are retired, the ID is never used and the peer is allowed
    one more (section 3.4); a new path takes the smallest unused ID;
  - a path's status received before the path is in use is kept for it, and an
    outdated one is no longer reported as an event (section 4.3);
  - a client opens no path to the handshake address of a server that sent
    disable_active_migration: `PathError::ActiveMigrationDisabled`
    (section 2.2);
  - a NEW_TOKEN token holds up to four addresses validated on the connection
    (section 3.1.3). One for a single address is written as before, so tokens
    issued before an upgrade stay valid.
- `multipath_cid_rotation` counts the rounds that completed: this fork's
  acknowledgements leave earlier than upstream's, so one more does.

- `crypto::Session::read_handshake` is told the packet number space the
  `CRYPTO` data came in (`SpaceId`, now public), and the rustls session reads
  it with `read_hs_in_space`: a handshake message split across two spaces
  ends the handshake (RFC 9001 section 4.1.3), which rustls checks since
  0.23.47 only when told the space. As quinn-rs/quinn#3128 (open on
  2026-12-21) does, with its test; upstream noq still calls `read_hs`.
- `QuicClientConfig` and `QuicServerConfig` take the Initial suite from rustls
  (`check_quic`, `quic_initial_suite`), `TryFrom` returns rustls's error, and
  `with_initial()` and `NoInitialCipherSuite` are gone, as in
  quinn-rs/quinn#3134 (open on 2026-12-21): since rustls 0.23.48 a config whose
  provider lacks AES-128-GCM fails at its first connection, where a server's
  `start_session` unwrapped it. The proxy's configs name the Initial suite
  apart from the handshake's (`quic_initial`, the rustls fork's), so AES-128
  protects Initial packets and is never agreed (`src/tls.rs`). A server config
  with a `max_early_data_size` QUIC prohibits fails at conversion.
- `aws-lc-rs` is used wherever both it and `ring` are enabled (upstream gave
  `ring` the tie; quinn 6f67fa789 made the same change on 2026-12-18): `ring`'s
  provider has no post-quantum key exchange, and rustls 0.23.48 deprecates it
  for that. The proxy builds noq-proto without `ring`, and CI tests the crates
  with the proxy's features.
- With the aws-lc-rs provider's X25519MLKEM768 key share first, a ClientHello
  takes two datagrams. Tests that counted one count the datagrams (as quinn's
  do); those that test what a server decides per `Incoming`, or reads off the
  first datagram (`Incoming::decrypt`, best effort), use a client whose
  ClientHello fits one (X25519 only).

## Updating it

The fork was taken at upstream 5cf07f4 (1.1.0 and four commits) on 2026-07-24
and moved onto 2f3ba68 on 2026-11-11, then onto 8c7e447c on 2026-12-16, by a
three-way merge rather than a patch
replay: the fork's changes came in through merged pull requests, so
`git format-patch` over this repository's history skips the merges and
reorders what was developed in parallel. In a clone of upstream:

1. Branch at the base this copy was merged onto (8c7e447c now) and commit this
   directory's three crates and manifest over it.
2. `git merge` upstream's newer `main` (or release tag) into that branch; each
   conflicting region comes up once.
3. Where the fork carries a backport of an upstream change (BBRv3 pacing,
   #785, was one), take upstream's version and re-apply only what is the
   fork's own on top.
4. Copy the three crates and the manifest back here, run noq's own tests
   (`cargo test --manifest-path vendor/noq/Cargo.toml -p noq-proto -p noq --lib`)
   and update this file's base.
