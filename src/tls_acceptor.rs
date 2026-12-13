// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Custom TLS Acceptor with ClientHello Capture
//!
//! Wraps the standard TLS acceptor to capture ClientHello bytes for JA3/JA4 fingerprinting
//! before the TLS handshake completes.
//!
//! # Integration
//! This module is fully integrated into the HTTP listener via `run_http_listener_with_fingerprint`.
//! The custom TLS accept loop uses `FingerprintingTlsAcceptor` to:
//! - Capture ClientHello bytes before TLS handshake
//! - Extract JA3/JA4 fingerprints
//! - Block malicious clients early (before wasting handshake resources)
//! - Inject fingerprint data into request headers
//!
//! # Usage
//! ```ignore
//! let acceptor = FingerprintingTlsAcceptor::new(config, extractor, security, fp_config);
//! let stream = acceptor.accept(tcp_stream, remote_addr).await?;
//! // stream.conn_info contains JA3/JA4 fingerprints
//! ```

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::extract::connect_info::Connected;
use pin_project_lite::pin_project;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tracing::{debug, trace, warn};

use crate::config::FingerprintConfig;
use crate::fingerprint::{FingerprintExtractor, FingerprintResult};
use crate::security::SecurityState;

/// Maximum size to peek for ClientHello (typically < 1KB but can be up to 16KB with extensions)
const MAX_CLIENT_HELLO_SIZE: usize = 4096;

/// Digests seen within a window, in two generations: the current one takes
/// new digests and the previous one is kept until the current one is a window
/// old, so a digest is remembered for at least a window and at most two. A
/// lookup and an insert cost the same however many digests are held, and
/// nothing scans the table: it was swept in full before every lookup, a pass
/// over everything a window had recorded for each new ClientHello. Each
/// generation holds at most `cap` digests; a full store cannot tell a new
/// digest from one it had no room to remember, and says so.
#[derive(Debug)]
struct Generations {
    inner: parking_lot::Mutex<GenerationState>,
    window: std::time::Duration,
    cap: usize,
}

#[derive(Debug)]
struct GenerationState {
    current: std::collections::HashSet<[u8; 32]>,
    previous: std::collections::HashSet<[u8; 32]>,
    started: Instant,
}

/// What a store knows of a digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// Not seen within the window: recorded now
    New,
    /// Seen within the window
    Again,
    /// Not recorded, the store being full: it may have been seen
    Unknown,
}

impl Generations {
    fn new(window: std::time::Duration, cap: usize) -> Self {
        Self {
            inner: parking_lot::Mutex::new(GenerationState {
                current: std::collections::HashSet::new(),
                previous: std::collections::HashSet::new(),
                started: Instant::now(),
            }),
            window,
            cap: cap.max(1),
        }
    }

    fn check(&self, digest: [u8; 32]) -> Seen {
        self.check_at(digest, Instant::now())
    }

    /// As [`check`](Self::check), at `now`.
    fn check_at(&self, digest: [u8; 32], now: Instant) -> Seen {
        let mut g = self.inner.lock();
        let age = now.saturating_duration_since(g.started);
        if age >= self.window {
            if age >= self.window * 2 {
                g.previous.clear();
                g.current.clear();
            } else {
                g.previous = std::mem::take(&mut g.current);
            }
            g.started = now;
        }
        if g.current.contains(&digest) || g.previous.contains(&digest) {
            return Seen::Again;
        }
        if g.current.len() >= self.cap {
            return Seen::Unknown;
        }
        g.current.insert(digest);
        Seen::New
    }
}

/// Digests a 0-RTT store holds per generation: at a 60 s window, 4,000
/// ClientHellos offering early data a second, every second.
const ZERO_RTT_DIGESTS: usize = 1 << 18;

/// Request nonces an HMAC store holds per generation.
const HMAC_NONCES: usize = 1 << 18;

/// 0-RTT replay protection: the ClientHellos (or tickets) that offered early
/// data within the window, as SHA-256 digests.
#[derive(Debug)]
pub struct ZeroRttNonceStore {
    seen: Generations,
}

impl ZeroRttNonceStore {
    /// A store remembering each digest for at least `window_secs`.
    pub fn new(window_secs: u64) -> Self {
        Self::with_capacity(window_secs, ZERO_RTT_DIGESTS)
    }

    fn with_capacity(window_secs: u64, cap: usize) -> Self {
        Self {
            seen: Generations::new(std::time::Duration::from_secs(window_secs), cap),
        }
    }

    /// The digest of a ClientHello's first 64 bytes, which take in its random.
    fn nonce_from_client_hello(data: &[u8]) -> [u8; 32] {
        // The digest is the nonce: no zeroed buffer stands in for it first
        Sha256::digest(&data[..data.len().min(64)]).into()
    }

    /// Whether `client_hello` was seen within the window, recording it if not.
    pub fn check(&self, client_hello: &[u8]) -> Seen {
        self.check_digest(Self::nonce_from_client_hello(client_hello))
    }

    /// As [`check`](Self::check), for a key already reduced to a digest.
    pub fn check_digest(&self, nonce: [u8; 32]) -> Seen {
        self.seen.check(nonce)
    }
}

/// What the TLS records at the start of a connection hold of its ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HelloRecords<'a> {
    /// The whole ClientHello handshake message, its header and its body, out
    /// of as many handshake records as it took (RFC 8446 section 5.1 lets a
    /// handshake message span records): borrowed where it is in one
    Whole(std::borrow::Cow<'a, [u8]>),
    /// Not all of it yet: the bytes the records begun so far need
    Needs(usize),
    /// Not a handshake record, a handshake message that is not a ClientHello,
    /// or one spread over more records than any client sends
    Not,
}

/// The most records one ClientHello is read from: more is no client's hello
const HELLO_RECORDS_MAX: usize = 32;

/// The ClientHello at the start of `data`, reassembled from its records.
pub(crate) fn client_hello_records(data: &[u8]) -> HelloRecords<'_> {
    let mut at = 0usize;
    let mut joined: Vec<u8> = Vec::new();
    for record in 0..HELLO_RECORDS_MAX {
        let Some(header) = data.get(at..at + 5) else {
            return HelloRecords::Needs(at + 5);
        };
        if header[0] != 22 {
            return HelloRecords::Not;
        }
        let end = at + 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
        let Some(payload) = data.get(at + 5..end) else {
            return HelloRecords::Needs(end);
        };
        if record > 0 {
            joined.extend_from_slice(payload);
        }
        let have: &[u8] = if record == 0 { payload } else { &joined };
        if have.len() >= 4 {
            if have[0] != 1 {
                return HelloRecords::Not;
            }
            let message = 4
                + ((usize::from(have[1]) << 16)
                    | (usize::from(have[2]) << 8)
                    | usize::from(have[3]));
            if have.len() >= message {
                return if record == 0 {
                    HelloRecords::Whole(std::borrow::Cow::Borrowed(&payload[..message]))
                } else {
                    joined.truncate(message);
                    HelloRecords::Whole(std::borrow::Cow::Owned(joined))
                };
            }
        }
        if record == 0 {
            joined.extend_from_slice(payload);
        }
        at = end;
    }
    HelloRecords::Not
}

/// Whether `data` holds a whole ClientHello: one TLS handshake record, whole,
/// carrying the whole ClientHello message (RFC 8446 section 5.1 lets a
/// handshake message span records; such a hello is not whole here).
pub(crate) fn client_hello_is_whole(data: &[u8]) -> bool {
    if data.len() < 9 || data[0] != 22 || data[5] != 1 {
        return false;
    }
    let record = usize::from(u16::from_be_bytes([data[3], data[4]]));
    let message = (usize::from(data[6]) << 16) | (usize::from(data[7]) << 8) | usize::from(data[8]);
    data.len() >= 5 + record && 4 + message <= record
}

/// The body of extension `ext_type` in a raw ClientHello record.
///
/// `data` holds the record and handshake headers. `None` if the extension is
/// absent, the record is not a ClientHello, or the extensions block is not all
/// in `data` or not well formed.
pub fn client_hello_extension(data: &[u8], ext_type: u16) -> Option<&[u8]> {
    // A handshake record (22) whose message is a ClientHello (1): the TLS
    // record header (5 bytes) and the handshake header (4 bytes).
    if data.first() != Some(&22) || data.get(5) != Some(&1) {
        return None;
    }
    let ch = data.get(9..)?;
    // legacy_version (2) + random (32)
    let mut off = 34usize;
    let session_id_len = *ch.get(off)? as usize;
    off += 1 + session_id_len;
    let cipher_len = u16::from_be_bytes([*ch.get(off)?, *ch.get(off + 1)?]) as usize;
    off += 2 + cipher_len;
    let compression_len = *ch.get(off)? as usize;
    off += 1 + compression_len;
    let ext_total = u16::from_be_bytes([*ch.get(off)?, *ch.get(off + 1)?]) as usize;
    off += 2;
    let ext_end = off.checked_add(ext_total)?;
    if ext_end > ch.len() {
        return None;
    }
    while off + 4 <= ext_end {
        let ty = u16::from_be_bytes([ch[off], ch[off + 1]]);
        let len = u16::from_be_bytes([ch[off + 2], ch[off + 3]]) as usize;
        off += 4;
        // An extension that runs past the extensions block is a malformed
        // ClientHello, which the handshake refuses: it has no extensions to read.
        let end = off.checked_add(len).filter(|&end| end <= ext_end)?;
        if ty == ext_type {
            return ch.get(off..end);
        }
        off = end;
    }
    None
}

/// The name a ClientHello asks for (RFC 6066 `server_name`), as the handshake
/// reads it.
///
/// What the TLS stack answers for is what everything that decides before it
/// (passthrough routing, the HTTP/1.1-only acceptor) reads too.
///
/// The rules are rustls's (`ServerNamePayload::read`), which serves the
/// handshake: the `server_name_list` fills the extension exactly; a
/// `host_name` is non-empty; a second `host_name` refuses the handshake, and so
/// is no name here; a name type other than `host_name` ends the list, since
/// its encoding is unknown; a `host_name` that is not a DNS name (an IP
/// address, a NUL, a space) is no name; and the name is lowercased. Two readers
/// used to do this apart, the acceptor's and the passthrough router's, and each
/// took names from a malformed extension the other read differently.
pub fn client_hello_server_name(data: &[u8]) -> Option<String> {
    let ext = client_hello_extension(data, 0x0000)?;
    let len = usize::from(u16::from_be_bytes([*ext.first()?, *ext.get(1)?]));
    let mut list = ext.get(2..)?;
    if len == 0 || list.len() != len {
        return None;
    }
    let mut found: Option<Option<String>> = None;
    while let Some((&name_type, rest)) = list.split_first() {
        if name_type != 0 {
            break;
        }
        let n = usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?]));
        let name = rest.get(2..2 + n).filter(|name| !name.is_empty())?;
        if found.is_some() {
            return None;
        }
        found = Some(match rustls::pki_types::ServerName::try_from(name) {
            Ok(rustls::pki_types::ServerName::DnsName(dns)) => {
                Some(dns.as_ref().to_ascii_lowercase())
            }
            _ => None,
        });
        list = &rest[2 + n..];
    }
    found.flatten()
}

/// What the handshake reads from `data`, for checking
/// [`client_hello_server_name`] against it.
#[cfg(any(test, fuzzing))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HandshakeReads {
    /// `data` is not one TLS record holding exactly one ClientHello that
    /// rustls accepts.
    NoClientHello,
    /// A ClientHello naming this server (lowercased), or naming none.
    ServerName(Option<String>),
}

/// rustls's own parse of `data`: the server name the handshake reads.
#[cfg(any(test, fuzzing))]
pub(crate) fn handshake_server_name(data: &[u8]) -> HandshakeReads {
    let byte = |i: usize| data.get(i).copied().map(usize::from);
    let (Some(r0), Some(r1), Some(m0), Some(m1), Some(m2)) =
        (byte(3), byte(4), byte(6), byte(7), byte(8))
    else {
        return HandshakeReads::NoClientHello;
    };
    let (record, message) = ((r0 << 8) | r1, (m0 << 16) | (m1 << 8) | m2);
    if data.len() != 5 + record || record != 4 + message {
        return HandshakeReads::NoClientHello;
    }
    let mut acceptor = rustls::server::Acceptor::default();
    let mut rest = data;
    while !rest.is_empty() {
        match acceptor.read_tls(&mut rest) {
            Ok(0) | Err(_) => return HandshakeReads::NoClientHello,
            Ok(_) => {}
        }
    }
    match acceptor.accept() {
        Ok(Some(accepted)) => {
            HandshakeReads::ServerName(accepted.client_hello().server_name().map(str::to_owned))
        }
        _ => HandshakeReads::NoClientHello,
    }
}

/// The first PSK identity -- the session ticket being resumed -- in a
/// ClientHello's `pre_shared_key` extension (RFC 8446 §4.2.11).
pub fn client_hello_psk_identity(data: &[u8]) -> Option<&[u8]> {
    let ext = client_hello_extension(data, 0x0029)?;
    // identities<7..2^16-1>, each identity<1..2^16-1> + obfuscated_ticket_age.
    let len = u16::from_be_bytes([*ext.get(2)?, *ext.get(3)?]) as usize;
    ext.get(4..4 + len).filter(|id| !id.is_empty())
}

/// SEC-002: `tls.zero_rtt_replay_protection`, applied to a ClientHello that
/// offers early data before its handshake starts, on every TCP listener that
/// accepts early data.
#[derive(Clone)]
pub struct ZeroRttReplayGuard {
    mode: ZeroRttReplayMode,
    store: Option<Arc<ZeroRttNonceStore>>,
    /// Last time a full store was reported, in s since the Unix epoch
    full_said: Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZeroRttReplayMode {
    Strict,
    Session,
    Off,
}

impl ZeroRttReplayGuard {
    pub fn from_config(mode: &str, window_secs: u64) -> Self {
        let mode = match mode {
            "none" => ZeroRttReplayMode::Off,
            "session" => ZeroRttReplayMode::Session,
            // "strict", and anything unrecognised: the safe reading.
            _ => ZeroRttReplayMode::Strict,
        };
        Self {
            mode,
            store: (mode != ZeroRttReplayMode::Off)
                .then(|| Arc::new(ZeroRttNonceStore::new(window_secs))),
            full_said: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// What the store knows of `client_hello`, when it offers early data:
    /// under "strict" the ClientHello itself, under "session" the ticket it
    /// resumes, so each ticket carries early data once. `None` when it offers
    /// none, or the guard is off.
    fn seen(&self, client_hello: &[u8]) -> Option<Seen> {
        let store = self.store.as_ref()?;
        if !FingerprintingTlsAcceptor::client_hello_has_early_data_extension(client_hello) {
            return None;
        }
        Some(match (self.mode, client_hello_psk_identity(client_hello)) {
            (ZeroRttReplayMode::Session, Some(ticket)) => {
                store.check_digest(Sha256::digest(ticket).into())
            }
            _ => store.check(client_hello),
        })
    }

    /// Whether this connection may have its early data accepted. Not when the
    /// ClientHello (or ticket) offered early data within the window, nor when
    /// the store is too full to tell: the server then declines the early data
    /// and the handshake goes on without it (RFC 8446 section 8), so a replay
    /// gains nothing and a client is never refused for a full store.
    pub fn accepts_early_data(&self, client_hello: &[u8]) -> bool {
        // What was not read whole cannot be vouched for: the early_data
        // extension, or the ticket that identifies a replay, may be in the
        // part not read. Declined, the handshake goes on without early data.
        if self.store.is_some() && !client_hello_is_whole(client_hello) {
            debug!("0-RTT: a ClientHello not read whole; early data declined");
            return false;
        }
        match self.seen(client_hello) {
            None | Some(Seen::New) => true,
            Some(Seen::Again) => {
                debug!("0-RTT: a ClientHello offering early data seen within the window; early data declined");
                false
            }
            Some(Seen::Unknown) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let said = self.full_said.load(std::sync::atomic::Ordering::Relaxed);
                if now.saturating_sub(said) >= 60
                    && self
                        .full_said
                        .compare_exchange(
                            said,
                            now,
                            std::sync::atomic::Ordering::Relaxed,
                            std::sync::atomic::Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    warn!("0-RTT: the replay store is full; early data declined until it has room");
                }
                false
            }
        }
    }
}

/// Per-request nonce store for HMAC proof-of-possession replay protection.
///
/// Clients include a unique `X-Request-Nonce` (or `X-Admin-Nonce`) whose value
/// is incorporated into the HMAC signature. The server records SHA-256 digests
/// of seen nonces and rejects duplicates within the retention window; a store
/// too full to tell rejects the request too.
#[derive(Debug)]
pub struct HmacNonceStore {
    seen: Generations,
}

impl HmacNonceStore {
    /// The store for signatures whose timestamp is accepted up to `skew_secs`
    /// either side of this server's clock. Such a signature can be presented
    /// for twice that span -- from the moment its timestamp first falls inside
    /// the window to the moment it leaves -- so each nonce is held at least
    /// that long: one generation is the whole span.
    pub fn for_timestamp_skew(skew_secs: u64) -> Self {
        Self {
            seen: Generations::new(
                std::time::Duration::from_secs(skew_secs.saturating_mul(2)),
                HMAC_NONCES,
            ),
        }
    }

    /// Returns `true` if this nonce was seen within the window, or cannot be
    /// told from one (the store is full); `false` if it is new and recorded.
    pub fn check_and_insert(&self, nonce: &str) -> bool {
        self.seen.check(Self::digest(nonce)) != Seen::New
    }

    /// As [`check_and_insert`](Self::check_and_insert), at `now`.
    #[cfg(test)]
    pub fn check_and_insert_at(&self, nonce: &str, now: Instant) -> bool {
        self.seen.check_at(Self::digest(nonce), now) != Seen::New
    }

    /// Record a pre-hashed nonce digest (e.g. from federated mesh gossip)
    /// without revealing the raw nonce value across peers.
    pub fn insert_digest(&self, digest: [u8; 32]) -> bool {
        self.seen.check(digest) != Seen::New
    }

    /// SHA-256 digest of a raw nonce string for federated deduplication.
    #[must_use]
    pub fn digest(nonce: &str) -> [u8; 32] {
        Sha256::digest(nonce.as_bytes()).into()
    }
}

/// `config` with early data declined: the configuration a connection whose
/// early data the replay guard will not vouch for completes its handshake on.
pub fn without_early_data(config: &Arc<rustls::ServerConfig>) -> Arc<rustls::ServerConfig> {
    let mut declined = rustls::ServerConfig::clone(config);
    declined.max_early_data_size = 0;
    Arc::new(declined)
}

/// Connection info with fingerprint data
#[derive(Clone, Debug)]
pub struct FingerprintedConnection {
    pub remote_addr: SocketAddr,
    pub ja3_hash: Option<String>,
    pub ja4_hash: Option<String>,
    pub client_name: Option<String>,
    pub is_browser: bool,
    /// SEC-002: whether this connection's handshake has completed. A request
    /// dispatched before it has is early data (see [`crate::early_data`]), and
    /// the route gate answers 425 unless the route and method allow 0-RTT.
    /// [`HandshakeDone::completed`](crate::early_data::HandshakeDone::completed)
    /// on every connection that cannot carry early data.
    ///
    /// This was a flag set when the ClientHello *offered* early data, which
    /// marked every request on the connection, including those sent after the
    /// handshake, and said nothing about whether any early data was accepted.
    pub handshake_done: crate::early_data::HandshakeDone,
    /// True when the client presented a valid certificate during the TLS handshake.
    /// Used by per-route internal mTLS enforcement: routes with `internal = true`
    /// default to requiring a client certificate.
    pub client_cert_present: bool,
    /// What the handshake actually negotiated, captured once when it completes.
    ///
    /// Read back out by the Handshake Mirror (`/handshake/`), which reports a
    /// visitor their own connection. Every field here is already known to the
    /// TLS layer and thrown away today; none of it is derived from anything the
    /// client can assert in a request.
    pub handshake: HandshakeFacts,
}

/// Headers only this proxy may put on a request to a backend. A client's copy
/// is removed on every listener and nothing sets them on client traffic.
///
/// `x-webtransport-proxy` marks requests the WebTransport server forwards on
/// behalf of its sessions, and the API skipped authentication, its WAF and its
/// rate limits for any request carrying it on the crypto routes. It reached
/// the API from any client that sent it: `POST /keys/generate` answered 200
/// without an API key.
///
/// `x-health-check-bypass` marks the health-check cron's requests, which go
/// straight to the API on localhost and never through here. From a client it
/// kept that client's failures out of the API's and the proxy's error figures
/// and let it skip the threat-intel refresh.
pub const PROXY_ONLY_HEADERS: [&str; 2] = ["x-webtransport-proxy", "x-health-check-bypass"];

impl FingerprintedConnection {
    /// Every header a TCP listener derives from the connection rather than
    /// takes from the client, besides the handshake set in
    /// [`HandshakeFacts::HEADER_NAMES`]. The HTTP/3 path strips the same eight.
    pub const DERIVED_HEADERS: [&'static str; 8] = [
        "x-ja3-hash",
        "x-ja4-hash",
        "x-client-name",
        "x-client-type",
        "x-client-cert",
        "x-tls-early-data",
        "x-connection-protocol",
        "x-pqc-enabled",
    ];

    /// Replace every connection-derived header the client sent with what this
    /// connection established: strip all of them, then set the ones that apply.
    ///
    /// One implementation for every TCP listener. It was written out per
    /// listener and the copies disagreed -- only one set `x-pqc-enabled`, and
    /// neither stripped `x-ja3-hash` or `x-ja4-hash` when the fingerprinter had
    /// no hash, so a client could supply its own to a route's JA3 allowlist --
    /// while the two listeners served through `axum_server` had none at all,
    /// so a client there could send `x-client-cert: 1` to an internal route.
    pub fn apply_headers(&self, headers: &mut http::HeaderMap, is_http1: bool) {
        use http::HeaderValue;

        // Most requests carry no `x-` header at all; look before hashing eight
        // names for removal.
        if headers.keys().any(|k| k.as_str().starts_with("x-")) {
            for name in Self::DERIVED_HEADERS.iter().chain(&PROXY_ONLY_HEADERS) {
                headers.remove(*name);
            }
        }
        self.handshake.inject_headers(headers);

        let mut set = |name: &'static str, value: Option<&str>| {
            if let Some(v) = value.and_then(|v| HeaderValue::from_str(v).ok()) {
                headers.insert(name, v);
            }
        };
        set("x-ja3-hash", self.ja3_hash.as_deref());
        set("x-ja4-hash", self.ja4_hash.as_deref());
        set("x-client-name", self.client_name.as_deref());
        set("x-client-type", self.is_browser.then_some("browser"));
        // SEC-002: the route gate answers 425 on routes that do not allow
        // 0-RTT. Read as each request is dispatched: early until the
        // handshake completes, and never after.
        set(
            "x-tls-early-data",
            (!self.handshake_done.is_done()).then_some("1"),
        );
        // Per-route mTLS enforcement reads this.
        set("x-client-cert", self.client_cert_present.then_some("1"));
        // Per-route allow_http11 enforcement reads this.
        set("x-connection-protocol", is_http1.then_some("h1"));
        // Whether *this handshake* was post-quantum, not whether the listener
        // supports it.
        let pqc = self.handshake.is_post_quantum();
        set("x-pqc-enabled", Some(if pqc { "true" } else { "false" }));
    }
}

/// The TLS library a handshake ran in: OpenSSL on the TCP listeners that
/// offer its post-quantum groups, rustls everywhere else, QUIC included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsLibrary {
    /// The vendored rustls
    #[default]
    Rustls,
    /// The OpenSSL the process loaded
    OpenSsl,
}

impl TlsLibrary {
    /// Its name and version, as `x-tls-library` reports it:
    /// `OpenSSL 4.0.3`, `rustls 0.23.46`.
    pub fn named(self) -> Option<&'static str> {
        match self {
            Self::OpenSsl => openssl_named(),
            Self::Rustls => {
                static RUSTLS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
                    format!("rustls {}", env!("PQCRYPTA_RUSTLS_VERSION"))
                });
                (!env!("PQCRYPTA_RUSTLS_VERSION").is_empty()).then(|| RUSTLS.as_str())
            }
        }
    }
}

/// The OpenSSL this process loaded, by its name and version alone, asked of
/// the library once; none in a build without OpenSSL.
pub fn openssl_named() -> Option<&'static str> {
    static OPENSSL: std::sync::LazyLock<Option<String>> =
        std::sync::LazyLock::new(crate::startup_verify::openssl_version_string);
    OPENSSL.as_deref()
}

/// The negotiated properties of one completed TLS handshake.
///
/// Deliberately `String`/`&'static str` rather than the rustls types: this is
/// cloned per connection and handed to header injection, and the rustls enums
/// would only be `format!`-ed there instead.
#[derive(Clone, Debug, Default)]
pub struct HandshakeFacts {
    /// e.g. `TLSv1_3`.
    pub tls_version: Option<String>,
    /// e.g. `TLS13_AES_256_GCM_SHA384`.
    pub cipher_suite: Option<String>,
    /// The negotiated key exchange group, e.g. `X25519MLKEM768` for a hybrid
    /// post-quantum handshake or `X25519` for a classical one. This is the
    /// field that says whether a visitor is actually PQC-protected.
    pub kex_group: Option<String>,
    /// The ALPN protocol the connection settled on, e.g. `h2`.
    pub alpn: Option<String>,
    /// Encrypted Client Hello outcome: `not-offered`, `rejected`, or `accepted`.
    pub ech: &'static str,
    /// The library the handshake ran in.
    pub library: TlsLibrary,
    /// The five header values, built on first use. A connection's handshake
    /// does not change, so validating and copying these strings on every
    /// request — five `HeaderValue::from_str` allocations and five
    /// name parses each time — was work done once per request for an answer
    /// fixed per connection. Filled after the fields above are final: every
    /// constructor finishes them before the facts are shared.
    pub(crate) prepared: std::sync::OnceLock<[Option<http::HeaderValue>; 7]>,
}

impl HandshakeFacts {
    /// Whether the negotiated group carries ML-KEM.
    ///
    /// One definition for everything that reports it: `x-pqc-enabled` on
    /// every transport and the handshake counters the monitor shows.
    ///
    /// An ML-KEM group, or one of the providers' key-encapsulation groups
    /// (`pqc.experimental_groups`: HQC, FrodoKEM, and their hybrids), which
    /// are post-quantum KEMs by what they are. Those were counted classical:
    /// each handshake that agreed one was a classical downgrade in the audit
    /// log and the metrics, `x-pqc-enabled: false`, and refused under
    /// `downgrade_action = "block"`.
    pub fn is_post_quantum(&self) -> bool {
        let Some(group) = self.kex_group.as_deref() else {
            return false;
        };
        if crate::pqc_tls::PqcKemAlgorithm::from_str(group).is_some() {
            return true;
        }
        #[cfg(feature = "pqc")]
        if crate::provider_kx::is_kem_named(group) {
            return true;
        }
        false
    }

    /// The headers [`inject_headers`](Self::inject_headers) owns.
    ///
    /// Named in one place because they have to be stripped and set as a set:
    /// removing six of seven would leave the seventh forgeable.
    /// `x-tls-library` is the library this handshake ran in; `x-openssl-version`
    /// the OpenSSL the process loaded, whichever listener answered, so a
    /// backend can describe the TCP stack from a request that came over QUIC.
    pub const HEADER_NAMES: [&'static str; 7] = [
        "x-tls-version",
        "x-tls-cipher",
        "x-tls-group",
        "x-tls-alpn",
        "x-tls-ech",
        "x-tls-library",
        "x-openssl-version",
    ];

    /// Replace any client-supplied handshake headers with what this connection
    /// actually negotiated.
    ///
    /// Strip-then-set, matching the SEC-002 handling of `x-tls-early-data`: the
    /// Handshake Mirror reports these back to the visitor as fact, so a client
    /// that sends its own `x-tls-group: X25519MLKEM768` must not be able to
    /// make the page claim a post-quantum handshake that never happened.
    ///
    /// A field the listener could not determine is left absent rather than
    /// filled with a placeholder — "unknown" and "we didn't look" are different
    /// answers and the mirror renders them differently.
    pub fn inject_headers(&self, headers: &mut http::HeaderMap) {
        const NAMES: [http::HeaderName; 7] = [
            http::HeaderName::from_static(HandshakeFacts::HEADER_NAMES[0]),
            http::HeaderName::from_static(HandshakeFacts::HEADER_NAMES[1]),
            http::HeaderName::from_static(HandshakeFacts::HEADER_NAMES[2]),
            http::HeaderName::from_static(HandshakeFacts::HEADER_NAMES[3]),
            http::HeaderName::from_static(HandshakeFacts::HEADER_NAMES[4]),
            http::HeaderName::from_static(HandshakeFacts::HEADER_NAMES[5]),
            http::HeaderName::from_static(HandshakeFacts::HEADER_NAMES[6]),
        ];
        let values = self.prepared.get_or_init(|| {
            let v = |s: Option<&str>| s.and_then(|s| http::HeaderValue::from_str(s).ok());
            [
                v(self.tls_version.as_deref()),
                v(self.cipher_suite.as_deref()),
                v(self.kex_group.as_deref()),
                v(self.alpn.as_deref()),
                v(Some(self.ech)),
                v(self.library.named()),
                v(openssl_named()),
            ]
        });
        // `insert` replaces every value the client sent under the name, so
        // strip-then-set is one operation; a field we could not determine is
        // removed instead.
        for (name, value) in NAMES.iter().zip(values) {
            match value {
                Some(v) => {
                    headers.insert(name.clone(), v.clone());
                }
                None => {
                    headers.remove(name);
                }
            }
        }
    }

    /// Capture from a completed server-side handshake.
    pub(crate) fn from_connection(conn: &rustls::ServerConnection) -> Self {
        Self {
            tls_version: conn.protocol_version().map(|v| format!("{v:?}")),
            cipher_suite: conn
                .negotiated_cipher_suite()
                .map(|s| format!("{:?}", s.suite())),
            kex_group: conn
                .negotiated_key_exchange_group()
                .map(|g| crate::tls::group_name(g.name())),
            alpn: conn
                .alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).into_owned()),
            ech: match conn.ech_acceptance() {
                rustls::server::EchAcceptance::NotOffered => "not-offered",
                rustls::server::EchAcceptance::Rejected => "rejected",
                rustls::server::EchAcceptance::UnknownConfig => "unknown-config",
                rustls::server::EchAcceptance::Accepted => "accepted",
            },
            library: TlsLibrary::Rustls,
            prepared: std::sync::OnceLock::default(),
        }
    }
}

impl Connected<&FingerprintedTlsStream<ServerTlsStream>> for FingerprintedConnection {
    fn connect_info(target: &FingerprintedTlsStream<ServerTlsStream>) -> Self {
        target.conn_info.clone()
    }
}

/// The server side of a rustls connection on the fingerprinting listener:
/// tokio-rustls's stream, or [`EarlyRustls`](crate::early_data::EarlyRustls)
/// when 0-RTT is enabled.
pub enum ServerTlsStream {
    Rustls(TlsStream<TcpStream>),
    Early(crate::early_data::EarlyRustls<TcpStream>),
}

impl ServerTlsStream {
    pub fn connection(&self) -> &rustls::ServerConnection {
        match self {
            Self::Rustls(s) => s.get_ref().1,
            Self::Early(s) => s.connection(),
        }
    }

    pub fn handshake_done(&self) -> crate::early_data::HandshakeDone {
        match self {
            Self::Rustls(_) => crate::early_data::HandshakeDone::completed(),
            Self::Early(s) => s.handshake_done(),
        }
    }
}

impl AsyncRead for ServerTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(s) => Pin::new(s).poll_read(cx, buf),
            Self::Early(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(s) => Pin::new(s).poll_write(cx, buf),
            Self::Early(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    // Forwarded for the reason given on `FingerprintedTlsStream`'s.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Early(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Rustls(s) => s.is_write_vectored(),
            Self::Early(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(s) => Pin::new(s).poll_flush(cx),
            Self::Early(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(s) => Pin::new(s).poll_shutdown(cx),
            Self::Early(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pin_project! {
    /// TLS stream wrapper that includes fingerprint information
    pub struct FingerprintedTlsStream<S> {
        #[pin]
        inner: S,
        pub conn_info: FingerprintedConnection,
    }
}

impl<S> FingerprintedTlsStream<S> {
    pub fn new(inner: S, conn_info: FingerprintedConnection) -> Self {
        Self { inner, conn_info }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead> AsyncRead for FingerprintedTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.project().inner.poll_read(cx, buf)
    }
}

impl<S: AsyncWrite> AsyncWrite for FingerprintedTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    // Both of these must be forwarded, not left to the trait defaults.
    // `AsyncWrite::poll_write_vectored` defaults to writing only the first
    // buffer and `is_write_vectored` defaults to `false`, so a wrapper that
    // omits them tells hyper the transport cannot do vectored I/O. hyper then
    // writes an HTTP/2 HEADERS frame and its DATA frame as two separate
    // segments instead of one, and with Nagle enabled on the accepted socket
    // the small second write is held until the peer's delayed-ACK timer fires:
    // a flat 40 ms added to every response on the fingerprinting path.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

/// TLS acceptor that captures ClientHello for fingerprinting
pub struct FingerprintingTlsAcceptor {
    /// The TLS configuration, which carries the ECH configs: swapped for a
    /// rebuilt one when the TLS material reloads ([`Self::replace_configs`]),
    /// so a rotated ECH key is accepted without a restart, while the replay
    /// guard and the rest of this acceptor's state carry on.
    tls_acceptor: arc_swap::ArcSwap<tokio_rustls::TlsAcceptor>,
    fingerprint_extractor: Arc<FingerprintExtractor>,
    security_state: SecurityState,
    fingerprint_config: FingerprintConfig,
    /// SEC-002: whether 0-RTT is enabled. Handshakes then run on
    /// [`EarlyRustls`](crate::early_data::EarlyRustls), which serves early data
    /// before the handshake completes; otherwise on tokio-rustls, unchanged.
    zero_rtt_enabled: bool,
    /// `tls.zero_rtt_replay_protection`.
    zero_rtt_replay: ZeroRttReplayGuard,
    /// `tls.handshake_timeout_secs`: with 0-RTT on, also how long closing a
    /// connection waits for its handshake to finish.
    handshake_timeout: std::time::Duration,
    /// HTTP/1.1-only TLS acceptor used when the SNI matches http11_only_hosts.
    /// Advertises only "http/1.1" in ALPN so browsers open independent TCP
    /// connections per fetch() stream instead of coalescing into one HTTP/2 pipe.
    http11_only_tls_acceptor: Option<arc_swap::ArcSwap<tokio_rustls::TlsAcceptor>>,
    /// Hostnames for which only HTTP/1.1 ALPN is advertised (no h2).
    http11_only_hosts: Vec<String>,
}

impl FingerprintingTlsAcceptor {
    pub fn new(
        config: Arc<rustls::ServerConfig>,
        fingerprint_extractor: Arc<FingerprintExtractor>,
        security_state: SecurityState,
        fingerprint_config: FingerprintConfig,
        zero_rtt_enabled: bool,
    ) -> Self {
        Self {
            tls_acceptor: arc_swap::ArcSwap::from_pointee(tokio_rustls::TlsAcceptor::from(config)),
            fingerprint_extractor,
            security_state,
            fingerprint_config,
            zero_rtt_enabled,
            zero_rtt_replay: ZeroRttReplayGuard::from_config("strict", 60),
            handshake_timeout: std::time::Duration::from_secs(10),
            http11_only_tls_acceptor: None,
            http11_only_hosts: Vec::new(),
        }
    }

    /// Configure HTTP/1.1-only ALPN for the given hostnames.
    ///
    /// When a ClientHello SNI matches one of `hosts`, the acceptor uses
    /// `config` (which must advertise only "http/1.1") instead of the default
    /// TLS config.  This prevents HTTP/2 connection coalescing so parallel
    /// `fetch()` streams open independent TCP connections.
    #[must_use]
    pub fn with_http11_only_acceptor(
        mut self,
        config: Arc<rustls::ServerConfig>,
        hosts: Vec<String>,
    ) -> Self {
        self.http11_only_tls_acceptor = Some(arc_swap::ArcSwap::from_pointee(
            tokio_rustls::TlsAcceptor::from(config),
        ));
        self.http11_only_hosts = hosts;
        self
    }

    /// Serve new connections from rebuilt TLS configurations (the default one
    /// and, when this acceptor has one, the HTTP/1.1-only one). Connections
    /// already accepted keep theirs.
    pub fn replace_configs(
        &self,
        config: Arc<rustls::ServerConfig>,
        http11_only: Option<Arc<rustls::ServerConfig>>,
    ) {
        self.tls_acceptor
            .store(Arc::new(tokio_rustls::TlsAcceptor::from(config)));
        if let (Some(slot), Some(config)) = (&self.http11_only_tls_acceptor, http11_only) {
            slot.store(Arc::new(tokio_rustls::TlsAcceptor::from(config)));
        }
    }

    /// Configure 0-RTT replay protection mode and nonce window.
    ///
    /// Call this after `new()` when the TLS config has non-default 0-RTT settings.
    #[must_use]
    pub fn with_zero_rtt_protection(mut self, mode: &str, window_secs: u64) -> Self {
        self.zero_rtt_replay = ZeroRttReplayGuard::from_config(mode, window_secs);
        self
    }

    /// `tls.handshake_timeout_secs`.
    #[must_use]
    pub fn with_handshake_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// SEC-002: Scan a raw ClientHello record for the TLS 1.3 `early_data`
    /// extension (type 0x002a, RFC 8446 §4.2.10).  Returns true if the client
    /// offered early data, regardless of whether the server will accept it.
    pub fn client_hello_has_early_data_extension(data: &[u8]) -> bool {
        client_hello_extension(data, 0x002a).is_some()
    }

    /// Accept a TLS connection with fingerprint capture
    pub async fn accept(
        &self,
        stream: TcpStream,
        remote_addr: SocketAddr,
    ) -> io::Result<Option<FingerprintedTlsStream<ServerTlsStream>>> {
        // Peek at the ClientHello before TLS handshake
        let mut peek_buf = vec![0u8; MAX_CLIENT_HELLO_SIZE];
        // The whole record, as the fingerprinting listeners read it: a single
        // peek returns what has arrived, and a ClientHello split across
        // segments (a post-quantum key share is enough) was fingerprinted and
        // checked for early data on its first part alone
        let deadline = tokio::time::Instant::now() + self.handshake_timeout;
        let peek_result = crate::http_listener::peek_client_hello(&stream, &mut peek_buf, deadline)
            .await
            .unwrap_or(Ok(0));
        // Save peeked length for use after the match (peek_result is consumed there)
        let peek_len = peek_result.as_ref().map(|n| *n).unwrap_or(0);

        let fingerprint_result = match peek_result {
            Ok(n) if n > 0 => {
                trace!("Peeked {} bytes of ClientHello from {}", n, remote_addr);
                self.fingerprint_extractor.process_client_hello(
                    &peek_buf[..n],
                    remote_addr.ip(),
                    &self.security_state,
                    &self.fingerprint_config,
                )
            }
            Ok(_) => {
                debug!("Empty peek from {}", remote_addr);
                FingerprintResult {
                    allowed: true,
                    ja3_hash: None,
                    ja4_hash: None,
                    classification: None,
                    client_name: None,
                }
            }
            Err(e) => {
                debug!("Failed to peek ClientHello from {}: {}", remote_addr, e);
                FingerprintResult {
                    allowed: true,
                    ja3_hash: None,
                    ja4_hash: None,
                    classification: None,
                    client_name: None,
                }
            }
        };

        // Check if connection should be blocked
        if !fingerprint_result.allowed {
            warn!(
                "Blocking connection from {} due to fingerprint {:?}",
                remote_addr, fingerprint_result.ja3_hash
            );
            return Ok(None);
        }

        // SEC-002 / STEP 10: 0-RTT replay protection, before any handshake
        // work, where early data can be accepted at all: a ClientHello (or,
        // under "session", ticket) seen within the window, or one the store is
        // too full to vouch for, has its early data declined and the handshake
        // goes on without it.
        // The guard decides even when no early_data extension was seen: it
        // may sit in the part of a ClientHello not read whole
        let early_data_accepted = !self.zero_rtt_enabled
            || self
                .zero_rtt_replay
                .accepts_early_data(&peek_buf[..peek_len]);

        // Log fingerprint info
        if let Some(ref ja3) = fingerprint_result.ja3_hash {
            let client = fingerprint_result
                .client_name
                .as_deref()
                .unwrap_or("unknown");
            debug!(
                "TLS fingerprint from {}: JA3={}, JA4={:?}, client={}",
                remote_addr, ja3, fingerprint_result.ja4_hash, client
            );
        }

        // Select TLS acceptor based on SNI: use the HTTP/1.1-only acceptor when
        // the client is connecting to a host that must not use HTTP/2.  This
        // prevents the browser from coalescing all parallel fetch() streams onto
        // a single HTTP/2 TCP connection (which would stall all streams together).
        let sni = client_hello_server_name(&peek_buf[..peek_len]);
        let use_http11_only = sni
            .as_deref()
            .map(|name| {
                self.http11_only_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(name))
            })
            .unwrap_or(false);

        // Perform TLS handshake
        let acceptor = match (use_http11_only, &self.http11_only_tls_acceptor) {
            (true, Some(h11_acceptor)) => {
                trace!(
                    "Using HTTP/1.1-only TLS config for SNI {:?} from {}",
                    sni,
                    remote_addr
                );
                h11_acceptor.load_full()
            }
            _ => self.tls_acceptor.load_full(),
        };
        let tls_stream = if self.zero_rtt_enabled {
            crate::early_data::EarlyRustls::accept(
                if early_data_accepted {
                    Arc::clone(acceptor.config())
                } else {
                    without_early_data(acceptor.config())
                },
                stream,
                self.handshake_timeout,
            )
            .await
            .map(ServerTlsStream::Early)
        } else {
            acceptor.accept(stream).await.map(ServerTlsStream::Rustls)
        }
        .map_err(|e| {
            debug!("TLS handshake failed for {}: {}", remote_addr, e);
            io::Error::new(io::ErrorKind::ConnectionAborted, e)
        })?;

        // Detect whether client presented a certificate (for per-route mTLS enforcement).
        let client_cert_present = tls_stream
            .connection()
            .peer_certificates()
            .map(|certs| !certs.is_empty())
            .unwrap_or(false);

        // Create connection info
        let is_browser = fingerprint_result
            .classification
            .as_ref()
            .map(|c| matches!(c, crate::security::FingerprintClass::Browser))
            .unwrap_or(false);

        let handshake = HandshakeFacts::from_connection(tls_stream.connection());

        let conn_info = FingerprintedConnection {
            remote_addr,
            ja3_hash: fingerprint_result.ja3_hash,
            ja4_hash: fingerprint_result.ja4_hash,
            client_name: fingerprint_result.client_name,
            is_browser,
            handshake_done: tls_stream.handshake_done(),
            client_cert_present,
            handshake,
        };

        Ok(Some(FingerprintedTlsStream::new(tls_stream, conn_info)))
    }
}

/// Extension trait for extracting fingerprint info from requests
pub trait FingerprintExt {
    fn ja3_hash(&self) -> Option<&str>;
    fn ja4_hash(&self) -> Option<&str>;
    fn client_name(&self) -> Option<&str>;
    fn is_browser(&self) -> bool;
}

impl FingerprintExt for FingerprintedConnection {
    fn ja3_hash(&self) -> Option<&str> {
        self.ja3_hash.as_deref()
    }

    fn ja4_hash(&self) -> Option<&str> {
        self.ja4_hash.as_deref()
    }

    fn client_name(&self) -> Option<&str> {
        self.client_name.as_deref()
    }

    fn is_browser(&self) -> bool {
        self.is_browser
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `x-tls-library` names the library the handshake ran in and
    /// `x-openssl-version` the OpenSSL the process loaded; a client's own
    /// copies of either are replaced, never passed on.
    #[test]
    fn the_tls_library_headers_are_set_and_not_forgeable() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-tls-library", "OpenSSL 9.9.9".parse().unwrap());
        headers.insert("x-openssl-version", "forged".parse().unwrap());
        let facts = HandshakeFacts {
            library: TlsLibrary::Rustls,
            ech: "not-offered",
            ..HandshakeFacts::default()
        };
        facts.inject_headers(&mut headers);
        let library = headers.get("x-tls-library").unwrap().to_str().unwrap();
        assert!(library.starts_with("rustls 0."), "{library}");
        assert_eq!(headers.get_all("x-tls-library").iter().count(), 1);
        match openssl_named() {
            Some(v) => {
                assert!(v.starts_with("OpenSSL "), "{v}");
                assert_eq!(headers.get("x-openssl-version").unwrap(), v);
                let openssl = HandshakeFacts {
                    library: TlsLibrary::OpenSsl,
                    ech: "not-supported",
                    ..HandshakeFacts::default()
                };
                let mut h = http::HeaderMap::new();
                openssl.inject_headers(&mut h);
                assert_eq!(h.get("x-tls-library").unwrap(), v);
            }
            None => assert!(
                headers.get("x-openssl-version").is_none(),
                "no OpenSSL, no header"
            ),
        }
    }

    /// Every reader of raw ClientHello bytes here runs before the handshake,
    /// on bytes any client chooses; with panic = "abort" a panic in one ends
    /// the process. See crate::fuzz_support.
    #[test]
    fn client_hello_readers_never_panic() {
        let record = client_hello(
            7,
            &[
                (0, b"\x00\x0e\x00\x00\x0bexample.com".to_vec()),
                (16, b"\x00\x03\x02h2".to_vec()),
                (42, Vec::new()),
                (41, psk(b"ticket-bytes")),
            ],
        );
        let store = ZeroRttNonceStore::new(60);
        let strict = ZeroRttReplayGuard::from_config("strict", 60);
        let session = ZeroRttReplayGuard::from_config("session", 60);
        crate::fuzz_support::fuzz_bytes(&record, 200_000, |m| {
            let _ = client_hello_extension(m, 41);
            let _ = client_hello_extension(m, 0);
            let _ = client_hello_psk_identity(m);
            let _ = client_hello_server_name(m);
            let _ = FingerprintingTlsAcceptor::client_hello_has_early_data_extension(m);
            let _ = store.check(m);
            let _ = !strict.accepts_early_data(m);
            let _ = !session.accepts_early_data(m);
        });
    }

    /// Build a minimal TLS 1.3 ClientHello with optional extensions.
    /// Used by SEC-002 tests.
    fn build_client_hello(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext_bytes: Vec<u8> = Vec::new();
        for (ext_type, ext_data) in extensions {
            ext_bytes.extend_from_slice(&ext_type.to_be_bytes());
            ext_bytes.extend_from_slice(
                &u16::try_from(ext_data.len())
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            );
            ext_bytes.extend_from_slice(ext_data);
        }
        let ext_len = u16::try_from(ext_bytes.len()).unwrap_or(u16::MAX);

        // ClientHello body
        let mut ch: Vec<u8> = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // legacy version
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0x00); // session ID length = 0
        ch.extend_from_slice(&[0x00, 0x02]); // cipher suites length = 2
        ch.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch.push(0x01); // compression methods length = 1
        ch.push(0x00); // null compression
        ch.extend_from_slice(&ext_len.to_be_bytes());
        ch.extend_from_slice(&ext_bytes);

        // Handshake header: type=0x01 (ClientHello) + 3-byte length
        let ch_len = u32::try_from(ch.len()).unwrap_or(u32::MAX);
        let mut hs: Vec<u8> = vec![
            0x01,
            ((ch_len >> 16) & 0xff) as u8,
            ((ch_len >> 8) & 0xff) as u8,
            (ch_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&ch);

        // TLS record header: content type 0x16, version 0x0301, 2-byte length
        let hs_len = u16::try_from(hs.len()).unwrap_or(u16::MAX);
        let mut record: Vec<u8> = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&hs_len.to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn test_early_data_extension_detected() {
        // ClientHello with early_data extension (0x002a, empty payload)
        let ch = build_client_hello(&[(0x002a, &[])]);
        assert!(
            FingerprintingTlsAcceptor::client_hello_has_early_data_extension(&ch),
            "early_data extension 0x002a must be detected"
        );
    }

    #[test]
    fn test_early_data_extension_absent() {
        // ClientHello with SNI extension only
        let sni_ext = {
            let name = b"example.com";
            let mut v = Vec::new();
            let list_len = u16::try_from(name.len() + 3).unwrap_or(u16::MAX);
            v.extend_from_slice(&list_len.to_be_bytes()); // list length
            v.push(0x00); // host_name type
            v.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_be_bytes());
            v.extend_from_slice(name);
            v
        };
        let ch = build_client_hello(&[(0x0000, &sni_ext)]);
        assert!(
            !FingerprintingTlsAcceptor::client_hello_has_early_data_extension(&ch),
            "early_data extension must not be detected when absent"
        );
    }

    #[test]
    fn test_early_data_extension_empty_input() {
        assert!(
            !FingerprintingTlsAcceptor::client_hello_has_early_data_extension(&[]),
            "empty input must not panic and must return false"
        );
        assert!(
            !FingerprintingTlsAcceptor::client_hello_has_early_data_extension(&[0u8; 4]),
            "truncated input must return false"
        );
    }

    /// The full set of connection-derived headers the listeners must strip
    /// before asserting their own values.
    ///
    /// `x-client-type` and `x-client-name` are the two that were missed: unlike
    /// the rest they are inserted only when the fingerprinter has something to
    /// say, so a conditional insert with no strip let a caller assert them.
    /// curl sending `x-client-type: browser` reached the backend as a browser.
    #[test]
    fn connection_derived_headers_are_all_strippable() {
        for name in [
            "x-ja3-hash",
            "x-ja4-hash",
            "x-client-name",
            "x-client-type",
            "x-client-cert",
            "x-tls-early-data",
            "x-connection-protocol",
            "x-pqc-enabled",
        ] {
            assert!(
                http::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "{name} must be a valid header name for the strip lists to work"
            );
        }

        // The handshake set is stripped wholesale by inject_headers; the rest
        // are stripped explicitly at each listener's injection site.
        assert_eq!(HandshakeFacts::HEADER_NAMES.len(), 7);
    }

    /// A client's `x-webtransport-proxy` never reaches a backend: the API
    /// skipped authentication for any request carrying it.
    #[test]
    fn proxy_only_headers_are_removed_from_client_requests() {
        let conn = FingerprintedConnection {
            remote_addr: "198.51.100.7:40000".parse().unwrap(),
            ja3_hash: None,
            ja4_hash: None,
            client_name: None,
            is_browser: false,
            handshake_done: crate::early_data::HandshakeDone::completed(),
            client_cert_present: false,
            handshake: HandshakeFacts {
                tls_version: Some("TLSv1_3".to_string()),
                cipher_suite: None,
                kex_group: None,
                alpn: Some("h2".to_string()),
                ech: "not-offered",
                library: TlsLibrary::Rustls,
                prepared: std::sync::OnceLock::default(),
            },
        };
        let mut headers = http::HeaderMap::new();
        headers.insert("x-webtransport-proxy", "pqcrypta-proxy".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        conn.apply_headers(&mut headers, false);
        assert!(headers.get("x-webtransport-proxy").is_none());
        assert!(headers.get("content-type").is_some());
    }

    #[test]
    fn inject_headers_overwrites_client_supplied_values() {
        // The whole point of strip-then-set: a caller that asserts its own
        // handshake must not be believed. The Handshake Mirror renders these as
        // fact, and a forged x-tls-group would make it claim a post-quantum
        // connection that never happened.
        let facts = HandshakeFacts {
            tls_version: Some("TLSv1_3".to_string()),
            cipher_suite: Some("TLS13_AES_256_GCM_SHA384".to_string()),
            kex_group: Some("secp384r1".to_string()),
            alpn: Some("h2".to_string()),
            ech: "not-offered",
            library: TlsLibrary::Rustls,
            prepared: std::sync::OnceLock::default(),
        };

        let mut headers = http::HeaderMap::new();
        headers.insert("x-tls-group", "X25519MLKEM768".parse().unwrap());
        headers.insert("x-tls-ech", "accepted".parse().unwrap());
        headers.insert("x-tls-version", "TLSv9_9".parse().unwrap());

        facts.inject_headers(&mut headers);

        assert_eq!(headers.get("x-tls-group").unwrap(), "secp384r1");
        assert_eq!(headers.get("x-tls-ech").unwrap(), "not-offered");
        assert_eq!(headers.get("x-tls-version").unwrap(), "TLSv1_3");
        // Exactly one value each, not the client's appended to ours.
        assert_eq!(headers.get_all("x-tls-group").iter().count(), 1);
    }

    #[test]
    fn inject_headers_removes_forged_values_it_cannot_replace() {
        // The QUIC path cannot observe cipher suite or group. A field we have no
        // value for must come out absent, never left holding whatever the client
        // sent — that is the difference between "not observable" and a lie.
        let facts = HandshakeFacts {
            tls_version: Some("TLSv1_3".to_string()),
            cipher_suite: None,
            kex_group: None,
            alpn: Some("h3".to_string()),
            ech: "unknown",
            library: TlsLibrary::Rustls,
            prepared: std::sync::OnceLock::default(),
        };

        let mut headers = http::HeaderMap::new();
        headers.insert("x-tls-group", "X25519MLKEM768".parse().unwrap());
        headers.insert("x-tls-cipher", "TLS13_AES_256_GCM_SHA384".parse().unwrap());

        facts.inject_headers(&mut headers);

        assert!(headers.get("x-tls-group").is_none());
        assert!(headers.get("x-tls-cipher").is_none());
        assert_eq!(headers.get("x-tls-alpn").unwrap(), "h3");
    }

    /// A ClientHello record with the given extensions (type, body).
    fn client_hello(random: u8, exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[random; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        let mut ext = Vec::new();
        for (ty, b) in exts {
            ext.extend_from_slice(&ty.to_be_bytes());
            ext.extend_from_slice(&u16::try_from(b.len()).unwrap().to_be_bytes());
            ext.extend_from_slice(b);
        }
        body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x01, 0x00];
        hs.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// A signature_algorithms extension (ecdsa_secp256r1_sha256,
    /// rsa_pss_rsae_sha256): rustls takes no ClientHello without one.
    fn sigalgs() -> (u16, Vec<u8>) {
        (13, b"\x00\x04\x04\x03\x08\x04".to_vec())
    }

    /// A server_name extension body: `names` as `(name_type, name)` entries,
    /// its list length as given or as the entries need.
    fn sni_body(names: &[(u8, &[u8])], list_len: Option<u16>) -> Vec<u8> {
        let mut list = Vec::new();
        for (ty, name) in names {
            list.push(*ty);
            list.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
            list.extend_from_slice(name);
        }
        let len = list_len.unwrap_or_else(|| u16::try_from(list.len()).unwrap());
        let mut body = len.to_be_bytes().to_vec();
        body.extend_from_slice(&list);
        body
    }

    /// What the proxy reads as SNI before the handshake is what the handshake
    /// reads, in every case RFC 6066 and rustls define.
    #[test]
    fn the_sni_read_before_the_handshake_is_the_handshakes() {
        let cases: Vec<(Vec<u8>, Option<&str>)> = vec![
            (sni_body(&[(0, b"example.com")], None), Some("example.com")),
            (
                sni_body(&[(0, b"Api.PQCrypta.COM")], None),
                Some("api.pqcrypta.com"),
            ),
            // An IP address is no name (RFC 6066 permits none)
            (sni_body(&[(0, b"192.0.2.1")], None), None),
            // An unknown name type ends the list: its encoding is unknown
            (
                sni_body(&[(0, b"example.com"), (7, b"x")], None),
                Some("example.com"),
            ),
        ];
        for (i, (body, want)) in cases.iter().enumerate() {
            let record = client_hello(9, &[(0, body.clone()), sigalgs()]);
            assert_eq!(
                client_hello_server_name(&record).as_deref(),
                *want,
                "case {i}"
            );
            assert_eq!(
                handshake_server_name(&record),
                HandshakeReads::ServerName(want.map(str::to_owned)),
                "case {i}: rustls reads the same"
            );
        }
        // Malformed: rustls refuses these handshakes, and nothing is read
        // from them before it either
        for body in [
            sni_body(&[(0, b"exa\0mple.com")], None),
            sni_body(&[(0, b"exa mple.com")], None),
            sni_body(&[(0, b"example.com"), (0, b"other.example")], None),
            sni_body(&[(0, b"example.com")], Some(4)),
            sni_body(&[(0, b"example.com")], Some(40)),
            sni_body(&[(0, b"")], None),
            sni_body(&[], None),
        ] {
            let record = client_hello(9, &[(0, body.clone()), sigalgs()]);
            assert_eq!(client_hello_server_name(&record), None, "{body:?}");
            assert_eq!(
                handshake_server_name(&record),
                HandshakeReads::NoClientHello,
                "{body:?}"
            );
        }
        // The input the fuzzer found the two old readers disagreeing on: a
        // server_name extension running past the extensions block
        let found = include_bytes!("../fuzz/seeds/client_hello/sni-extension-overrun");
        assert_eq!(client_hello_server_name(found), None);
    }

    /// Mutations of a ClientHello: wherever rustls takes one as a ClientHello,
    /// the proxy reads the server name it reads.
    #[test]
    fn mutated_client_hellos_name_the_server_the_handshake_names() {
        let record = client_hello(
            7,
            &[
                (0, sni_body(&[(0, b"example.com")], None)),
                (16, b"\x00\x03\x02h2".to_vec()),
                (43, b"\x02\x03\x04".to_vec()),
                sigalgs(),
            ],
        );
        // and one OpenSSL sent (ML-KEM key share, SNI, ALPN)
        let openssl = include_bytes!("../fuzz/seeds/client_hello/openssl-mlkem-sni-alpn.bin");
        for seed in [record.as_slice(), openssl.as_slice()] {
            let HandshakeReads::ServerName(Some(named)) = handshake_server_name(seed) else {
                panic!("rustls takes the seed as a ClientHello naming a server");
            };
            assert_eq!(client_hello_server_name(seed), Some(named));
            let compared = std::cell::Cell::new(0usize);
            crate::fuzz_support::fuzz_bytes(seed, 100_000, |m| {
                if let HandshakeReads::ServerName(theirs) = handshake_server_name(m) {
                    compared.set(compared.get() + 1);
                    assert_eq!(client_hello_server_name(m), theirs, "{m:02x?}");
                }
            });
            assert!(
                compared.get() > 1_000,
                "{} mutations compared",
                compared.get()
            );
        }
    }

    /// A pre_shared_key extension body naming one ticket.
    fn psk(ticket: &[u8]) -> Vec<u8> {
        let mut ids = u16::try_from(ticket.len()).unwrap().to_be_bytes().to_vec();
        ids.extend_from_slice(ticket);
        ids.extend_from_slice(&[0, 0, 0, 1]); // obfuscated_ticket_age
        let mut b = u16::try_from(ids.len()).unwrap().to_be_bytes().to_vec();
        b.extend_from_slice(&ids);
        b.extend_from_slice(&[0x00, 0x21, 0x20]); // binders, contents irrelevant here
        b.extend_from_slice(&[0u8; 32]);
        b
    }

    fn early_hello(random: u8, ticket: &[u8]) -> Vec<u8> {
        client_hello(random, &[(0x002a, vec![]), (0x0029, psk(ticket))])
    }

    #[test]
    fn extensions_and_the_resumed_ticket_are_read_from_a_client_hello() {
        let ch = early_hello(7, b"ticket-one");
        assert!(FingerprintingTlsAcceptor::client_hello_has_early_data_extension(&ch));
        assert_eq!(client_hello_psk_identity(&ch), Some(&b"ticket-one"[..]));
        let plain = client_hello(7, &[(0x0000, vec![0, 0])]);
        assert!(!FingerprintingTlsAcceptor::client_hello_has_early_data_extension(&plain));
        assert_eq!(client_hello_psk_identity(&plain), None);
        // Cut short, the extensions block is not all there: nothing is claimed.
        assert_eq!(client_hello_psk_identity(&ch[..ch.len() - 10]), None);
    }

    /// A provider's key-encapsulation group (pqc.experimental_groups) is
    /// post-quantum by what it is, named as OpenSSL names it or as rustls
    /// does; a classical group is not
    #[cfg(feature = "pqc")]
    #[test]
    fn a_provider_kem_is_post_quantum() {
        let facts = |group: &str| HandshakeFacts {
            kex_group: Some(group.to_string()),
            ..HandshakeFacts::default()
        };
        assert!(!facts("secp384r1").is_post_quantum());
        assert!(!facts("X25519").is_post_quantum());
        assert!(facts("X25519MLKEM768").is_post_quantum());
        for kem in crate::provider_kx::provider_groups()
            .iter()
            .filter(|g| g.kem)
        {
            assert!(facts(&kem.name).is_post_quantum(), "{}", kem.name);
            // As the rustls and QUIC listeners name it: the provider's
            // name where rustls does not know the group, its own where it does
            let group = rustls::NamedGroup::from(kem.id);
            let rustls_name = crate::tls::group_name(group);
            if matches!(group, rustls::NamedGroup::Unknown(_)) {
                assert_eq!(rustls_name, kem.name);
            }
            assert!(facts(&rustls_name).is_post_quantum(), "{rustls_name}");
        }
    }

    /// A ClientHello split over records is reassembled, one record at a time
    /// as it arrives; the bytes still needed are said until it is whole
    #[test]
    fn a_hello_split_over_records_is_reassembled() {
        let hello: Vec<u8> = {
            let body: Vec<u8> = (0..300u16).map(|n| n.to_le_bytes()[0]).collect();
            let mut m = vec![1, 0, 1, 44];
            m.extend_from_slice(&body);
            m
        };
        let record = |payload: &[u8]| {
            let mut r = vec![22, 3, 1];
            r.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
            r.extend_from_slice(payload);
            r
        };
        // One record: borrowed
        let one = record(&hello);
        assert_eq!(
            client_hello_records(&one),
            HelloRecords::Whole(hello.as_slice().into())
        );
        // The header alone in the first record, the rest in two more
        let mut split = record(&hello[..4]);
        split.extend(record(&hello[4..100]));
        split.extend(record(&hello[100..]));
        assert_eq!(
            client_hello_records(&split),
            HelloRecords::Whole(hello.into())
        );
        let second_ends = 9 + 5 + 96;
        // The second record's header not yet whole, then its body
        assert_eq!(client_hello_records(&split[..12]), HelloRecords::Needs(14));
        assert_eq!(
            client_hello_records(&split[..14]),
            HelloRecords::Needs(second_ends)
        );
        assert_eq!(
            client_hello_records(&split[..second_ends]),
            HelloRecords::Needs(second_ends + 5)
        );
        // Not a hello
        assert_eq!(
            client_hello_records(&record(&[2, 0, 0, 0])),
            HelloRecords::Not
        );
        assert_eq!(
            client_hello_records(&[23, 3, 3, 0, 1, 0]),
            HelloRecords::Not
        );
    }

    #[test]
    fn a_client_hello_not_read_whole_has_its_early_data_declined() {
        let ch = early_hello(4, b"t");
        assert!(client_hello_is_whole(&ch));
        for cut in [0, 5, 9, ch.len() / 2, ch.len() - 1] {
            assert!(!client_hello_is_whole(&ch[..cut]), "cut at {cut}");
        }
        for mode in ["strict", "session"] {
            let guard = ZeroRttReplayGuard::from_config(mode, 60);
            // The early_data extension is in the part not read
            assert!(
                !guard.accepts_early_data(&ch[..ch.len() - 20]),
                "{mode}: a hello cut short is not vouched for"
            );
            assert!(guard.accepts_early_data(&ch), "{mode}: the whole hello is");
        }
        // With no replay store nothing is checked, as before
        let off = ZeroRttReplayGuard::from_config("none", 60);
        assert!(off.accepts_early_data(&ch[..10]));
    }

    #[test]
    fn strict_refuses_a_repeated_client_hello() {
        let guard = ZeroRttReplayGuard::from_config("strict", 60);
        assert!(guard.accepts_early_data(&early_hello(1, b"t")));
        assert!(
            !guard.accepts_early_data(&early_hello(1, b"t")),
            "the same ClientHello again"
        );
        assert!(
            guard.accepts_early_data(&early_hello(2, b"t")),
            "a new random is a new ClientHello"
        );
    }

    #[test]
    fn session_declines_early_data_on_a_ticket_used_twice() {
        let guard = ZeroRttReplayGuard::from_config("session", 60);
        assert!(guard.accepts_early_data(&early_hello(1, b"ticket-a")));
        assert!(
            !guard.accepts_early_data(&early_hello(2, b"ticket-a")),
            "a different ClientHello resuming the same ticket"
        );
        assert!(guard.accepts_early_data(&early_hello(3, b"ticket-b")));
    }

    #[test]
    fn only_client_hellos_offering_early_data_are_tracked() {
        let guard = ZeroRttReplayGuard::from_config("strict", 60);
        let plain = client_hello(9, &[(0x0029, psk(b"t"))]);
        assert!(guard.accepts_early_data(&plain));
        assert!(
            guard.accepts_early_data(&plain),
            "a resumption without early data can repeat"
        );
        let off = ZeroRttReplayGuard::from_config("none", 60);
        assert!(off.accepts_early_data(&early_hello(1, b"t")));
        assert!(off.accepts_early_data(&early_hello(1, b"t")));
    }

    /// A store remembers a digest for at least a window, across a rotation.
    #[test]
    fn a_digest_is_remembered_across_a_rotation() {
        let window = std::time::Duration::from_secs(60);
        let g = Generations::new(window, 8);
        let start = Instant::now();
        let at = |secs: u64| start + std::time::Duration::from_secs(secs);
        assert_eq!(g.check_at([1; 32], at(0)), Seen::New);
        assert_eq!(g.check_at([1; 32], at(59)), Seen::Again, "in the window");
        // A window on: the current generation becomes the previous one
        assert_eq!(
            g.check_at([1; 32], at(70)),
            Seen::Again,
            "in the previous generation"
        );
        assert_eq!(g.check_at([2; 32], at(70)), Seen::New);
        // Two windows after the last rotation, both generations are gone
        assert_eq!(g.check_at([1; 32], at(70 + 120)), Seen::New, "forgotten");
    }

    /// A full store records nothing more and says it cannot tell.
    #[test]
    fn a_full_store_cannot_tell() {
        let g = Generations::new(std::time::Duration::from_secs(60), 2);
        assert_eq!(g.check([1; 32]), Seen::New);
        assert_eq!(g.check([2; 32]), Seen::New);
        assert_eq!(g.check([3; 32]), Seen::Unknown);
        assert_eq!(
            g.check([1; 32]),
            Seen::Again,
            "what it holds it still knows"
        );
    }

    /// Early data a full store cannot vouch for is declined, as a replay's is.
    #[test]
    fn a_full_store_declines_early_data() {
        let guard = ZeroRttReplayGuard {
            mode: ZeroRttReplayMode::Strict,
            store: Some(Arc::new(ZeroRttNonceStore::with_capacity(60, 1))),
            full_said: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        assert!(guard.accepts_early_data(&early_hello(1, b"t")));
        assert!(!guard.accepts_early_data(&early_hello(2, b"t")));
    }

    /// A configuration with early data declined is the same one otherwise.
    #[test]
    fn declining_early_data_changes_only_that() {
        let mut config =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::build_pqc_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        config.max_early_data_size = 16384;
        config.alpn_protocols = vec![b"h2".to_vec()];
        let declined = without_early_data(&Arc::new(config));
        assert_eq!(declined.max_early_data_size, 0);
        assert_eq!(declined.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn test_fingerprinted_connection() {
        let conn = FingerprintedConnection {
            remote_addr: "127.0.0.1:12345".parse().unwrap(),
            ja3_hash: Some("abc123".to_string()),
            ja4_hash: Some("t13d0102h2_def456_ghi789".to_string()),
            client_name: Some("Chrome".to_string()),
            is_browser: true,
            handshake_done: crate::early_data::HandshakeDone::completed(),
            client_cert_present: false,
            handshake: HandshakeFacts::default(),
        };

        assert_eq!(conn.ja3_hash(), Some("abc123"));
        assert!(conn.is_browser());
    }
}
