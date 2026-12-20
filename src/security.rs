// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Security middleware module
//!
//! Provides comprehensive security features:
//! - Rate limiting (per-IP, per-route, sliding window)
//! - DoS protection with automatic IP blocking
//! - Request validation (size limits, header validation)
//! - IP blocking (manual and automatic)
//! - JA3/JA4 TLS fingerprinting for bot detection
//! - Circuit breaker for backend protection
//! - GeoIP blocking (optional feature)
//!
//! # GeoIP
//! GeoIP blocking is an optional feature requiring MaxMind database integration
//! (enable with `--features geoip`). Active JA3/JA4 fingerprinting lives in `fingerprint.rs`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dashmap::DashMap;

// ALT_SVC_HEADER constant removed — P3-fix: header now built dynamically from
// config ports and stored in SecurityState::alt_svc_header.

/// Maximum number of tracked IPs to prevent memory exhaustion DoS
/// When exceeded, oldest entries are evicted
const MAX_TRACKED_IPS: usize = 100_000;

/// How often a full per-address table may be swept for room where a new
/// address arrives. The periodic cleanup (once a minute) enforced the ceiling
/// alone, so a table grew by the addresses arriving in a minute first: from an
/// IPv6 network, a new address a request.
const FULL_SWEEP_GAP: Duration = Duration::from_secs(5);

/// How long after the process starts the connection-rate limit waits before
/// it counts ([`SecurityState::with_startup_grace`]): long enough for the
/// listeners to take what queued while it started.
pub const STARTUP_GRACE: Duration = Duration::from_secs(10);

/// The ceilings of the tables a new address or fingerprint adds to, enforced
/// where entries are made ([`crate::bounded::Ceiling`]).
struct Ceilings {
    rate_limiters: crate::bounded::Ceiling,
    overflow_limiters: crate::bounded::Ceiling,
    requests: crate::bounded::Ceiling,
    connections: crate::bounded::Ceiling,
    fingerprints: crate::bounded::Ceiling,
}

type IpRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// Fallback corpus ceiling, used only if the configured value is zero.
///
/// The real limit is `security.max_tracked_fingerprints`. This was a hardcoded
/// 50,000 until 2026-09-17, by which time the corpus was sitting at exactly
/// that number: it had been evicting its long tail for an unknown period, and
/// the long tail is what a fingerprint directory is for.
const FALLBACK_MAX_JA3_FINGERPRINTS: usize = 250_000;

/// Distinct User-Agents retained per fingerprint.
///
/// Three is enough to name a client and to notice when one fingerprint is worn
/// by several very different agents (which is itself a finding). More would
/// just be a place for a UA-randomising client to write into.
const MAX_UA_PER_FINGERPRINT: usize = 3;

/// Longest User-Agent stored. Anything longer is truncated rather than dropped.
const MAX_UA_LEN: usize = 180;

/// Check if an IP is within the loopback range, trusted unless
/// `security.trust_loopback` is false.
///
/// SEC-A05: Only loopback addresses (127.0.0.0/8 and ::1) are trusted
/// without being listed.  RFC1918 private ranges are NOT implicitly trusted because an attacker
/// with LAN access could spoof any private-range address and bypass rate limiting
/// and IP blocking.  Operators who need to trust specific RFC1918 ranges (e.g. a
/// known internal load-balancer) must enumerate those CIDRs explicitly in the
/// `security.trusted_internal_cidrs` config list.
fn is_trusted_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            // Loopback only (127.0.0.0/8)
            v4.is_loopback()
        }
        IpAddr::V6(v6) => {
            // Loopback (::1)
            v6.is_loopback() ||
            // IPv4-mapped loopback (::ffff:127.0.0.1)
            v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false)
        }
    }
}

/// Canonicalize a peer socket address: unwrap IPv4-mapped IPv6
/// (`::ffff:a.b.c.d` → `a.b.c.d`), preserving the port.
///
/// The listeners bind `[::]` (dual-stack), so IPv4 clients arrive as
/// IPv4-mapped IPv6 addresses. Every IP comparison downstream — blocklists,
/// pentest bypass, fail2ban log parsing, X-Forwarded-For, backend API key
/// whitelists — expects the plain IPv4 form, so normalize once at the
/// accept boundary instead of at each consumer.
pub fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
            None => addr,
        },
        IpAddr::V4(_) => addr,
    }
}

/// Check if a CIDR block (IpNet) contains the given IP address.
/// Handles IPv4/IPv6 matching; mismatched address families return false.
fn cidr_contains_ip(net: &IpNet, addr: &IpAddr) -> bool {
    match (net, addr) {
        (IpNet::V4(n), IpAddr::V4(a)) => {
            let prefix = u32::from(n.prefix_len());
            if prefix == 0 {
                return true;
            }
            let mask: u32 = u32::MAX.wrapping_shl(32 - prefix);
            u32::from(n.addr()) & mask == u32::from(*a) & mask
        }
        (IpNet::V6(n), IpAddr::V6(a)) => {
            let prefix = u32::from(n.prefix_len());
            if prefix == 0 {
                return true;
            }
            let mask: u128 = u128::MAX.wrapping_shl(128 - prefix);
            u128::from(n.addr()) & mask == u128::from(*a) & mask
        }
        _ => false,
    }
}

/// Add Alt-Svc header to a response for HTTP/3 advertisement.
/// P3-fix: header value is now passed in from SecurityState::alt_svc_header
/// (built from config ports) rather than a hardcoded constant.
fn add_alt_svc(response: &mut Response, header: &str) {
    // Empty when the node advertises no HTTP/3: send no header, not an empty one.
    if header.is_empty() {
        return;
    }
    if let Ok(value) = HeaderValue::from_str(header) {
        response.headers_mut().insert("alt-svc", value);
    }
}
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use parking_lot::RwLock;
use tracing::{debug, error, info, warn};

use crate::access_logger::{log_access, AccessLogEntry};
use crate::audit_logger::AuditLogger;
use crate::config::{CircuitBreakerConfig, ProxyConfig, RateLimitConfig, SecurityConfig};
use crate::crawler_verify::{CrawlerVerdict, CrawlerVerifier};
use crate::waf::{WafEngine, WafRequest, WafVerdict};

/// Entry in a JA3/JA4 fingerprint database JSON file.
/// Expected format: [{hash, classification, description}]
#[derive(serde::Deserialize, Clone, Debug)]
struct Ja3DbEntry {
    hash: String,
    classification: String,
}

/// JA3/JA4 fingerprint database loaded from a JSON file at startup.
/// Classification is advisory-only and never causes automatic blocking.
#[derive(Clone, Default, Debug)]
pub struct Ja3Database {
    entries: std::collections::HashMap<String, FingerprintClass>,
}

impl Ja3Database {
    /// Load fingerprints from a JSON file.
    /// Returns an error if the file cannot be read or the JSON is malformed.
    pub fn load_from_file(path: &std::path::Path) -> Result<Self, std::io::Error> {
        let content = std::fs::read_to_string(path)?;
        let raw: Vec<Ja3DbEntry> = serde_json::from_str(&content)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let mut entries = std::collections::HashMap::new();
        for entry in raw {
            let class = match entry.classification.as_str() {
                "browser" => FingerprintClass::Browser,
                "bot" | "legitimate_bot" => FingerprintClass::LegitimateBot,
                "malicious" => FingerprintClass::Malicious,
                "scanner" => FingerprintClass::Scanner,
                "api_client" => FingerprintClass::ApiClient,
                _ => FingerprintClass::Suspicious,
            };
            entries.insert(entry.hash.to_lowercase(), class);
        }
        Ok(Self { entries })
    }

    /// Classify a JA3/JA4 hash.
    /// Returns `Suspicious` for hashes not present in the database.
    pub fn classify(&self, hash: &str) -> FingerprintClass {
        self.entries
            .get(&hash.to_lowercase())
            .cloned()
            .unwrap_or(FingerprintClass::Suspicious)
    }

    /// Classify a client from both of its fingerprints, preferring whichever
    /// the database actually knows.
    ///
    /// JA3 alone is not sufficient for tools that vary their cipher list
    /// between probes: nmap's ssl-enum-ciphers produced a completely different
    /// JA3 on every run against this proxy while its JA4 stayed identical,
    /// because JA4 sorts and summarises where JA3 hashes the raw order. A
    /// database keyed only on JA3 therefore cannot recognise a scanner it has
    /// already met — which is why entries for such tools have to be JA4.
    pub fn classify_pair(&self, ja3: &str, ja4: Option<&str>) -> FingerprintClass {
        if let Some(class) = self.entries.get(&ja3.to_lowercase()) {
            return class.clone();
        }
        if let Some(ja4) = ja4 {
            if let Some(class) = self.entries.get(&ja4.to_lowercase()) {
                return class.clone();
            }
        }
        FingerprintClass::Suspicious
    }

    /// Number of entries in the database.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the database contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The rate an address's requests are held to.
///
/// `[rate_limiting]`'s, or a route's `security.rate_limit_override`. A bucket
/// is kept for each address
/// and rate, so a route with its own rate is limited at that rate, and a
/// reload that changes a rate starts buckets at the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RateQuota {
    per_second: u32,
    burst: u32,
}

impl RateQuota {
    pub fn of(config: &RateLimitConfig) -> Self {
        Self {
            per_second: config.requests_per_second.max(1),
            burst: config.burst_size.max(1),
        }
    }

    fn limiter(self) -> IpRateLimiter {
        let rps = NonZeroU32::new(self.per_second).unwrap_or(NonZeroU32::MIN);
        let burst = NonZeroU32::new(self.burst).unwrap_or(NonZeroU32::MIN);
        RateLimiter::direct(Quota::per_second(rps).allow_burst(burst))
    }

    /// How long a bucket at this rate goes unused before it is full again,
    /// so dropping it loses nothing: the burst at the rate, and a second.
    fn idle(self) -> Duration {
        let refill = u64::from(self.burst).div_ceil(u64::from(self.per_second));
        Duration::from_secs(refill.clamp(1, 3600) + 1)
    }
}

/// Security state shared across all requests
#[derive(Clone)]
pub struct SecurityState {
    /// Per-IP rate limiters with last-access timestamp for LRU eviction (AUD-07).
    /// Tuple: (limiter, last_access_time).  The timestamp is updated on every
    /// call to get_ip_rate_limiter so that least-recently-used entries are
    /// evicted first when the map exceeds MAX_TRACKED_IPS.
    pub ip_rate_limiters: Arc<DashMap<(IpAddr, RateQuota), (Arc<IpRateLimiter>, Instant)>>,
    /// Per-IP connection counters
    pub ip_connections: Arc<DashMap<IpAddr, u32>>,
    /// Where `ip_rate_limiters` is full of live limiters: one limiter per
    /// client network (an IPv6 /64), so addresses that did not fit are still
    /// limited and a network moving through its addresses gains nothing, and
    /// past that one for every address left over
    overflow_limiters: Arc<DashMap<(IpAddr, RateQuota), (Arc<IpRateLimiter>, Instant)>>,
    /// Past both tables: one bucket for each rate the configuration names
    overflow_limiter: Arc<DashMap<RateQuota, Arc<IpRateLimiter>>>,
    /// The per-address tables' ceilings
    ceilings: Arc<Ceilings>,
    /// Blocked IPs with expiration time
    pub blocked_ips: Arc<DashMap<IpAddr, BlockedIpInfo>>,
    /// Ephemeral IP blocks received from authenticated security mesh peers, keyed
    /// separately per `(IpAddr, origin_node)` so remote blocks never shorten or
    /// overwrite local durable blocks or each other's blocks, and can be drained
    /// per `origin_node`.
    pub remote_blocked_ips: Arc<DashMap<IpAddr, HashMap<String, BlockedIpInfo>>>,
    /// Total cap across `remote_blocked_ips` entries.
    remote_block_total_cap: Arc<crate::bounded::Ceiling>,
    /// Per-origin cap across `remote_blocked_ips` entries.
    remote_block_origin_caps: Arc<DashMap<String, crate::bounded::Ceiling>>,
    /// O(1) tracked total number of entries in `remote_blocked_ips`.
    remote_block_total_count: Arc<std::sync::atomic::AtomicUsize>,
    /// O(1) tracked per-origin entry counts in `remote_blocked_ips`.
    remote_block_origin_counts: Arc<DashMap<String, usize>>,
    /// Request count per IP for adaptive blocking
    pub request_counts: Arc<DashMap<IpAddr, RequestCounter>>,
    /// New-connection timestamps per IP, for `rate_limiting.connection_rate_limit`.
    /// Separate from `ip_connections`, which caps how many connections an IP may
    /// hold at once: this caps how fast it may open them.
    pub connection_rates: Arc<DashMap<IpAddr, ConnectionRateWindow>>,
    /// Until when the connection-rate limit does not count
    /// ([`Self::with_startup_grace`]); unset, it always counts
    pub connection_rate_grace: Arc<std::sync::OnceLock<Instant>>,
    /// JA3 fingerprint cache (fingerprint -> classification), for the
    /// request path; bounded, as a cache is (`max_tracked_fingerprints`)
    pub ja3_cache: Arc<DashMap<String, TlsFingerprint>>,
    /// Every distinct fingerprint seen, one record per JA4, never evicted:
    /// what `observed.json` and /ja4/ hold ([`crate::fingerprint_corpus`])
    pub corpus: Arc<crate::fingerprint_corpus::Corpus>,
    /// Circuit breaker states per backend
    pub circuit_breakers: Arc<DashMap<String, CircuitBreakerState>>,
    /// Configuration
    pub config: Arc<RwLock<SecurityConfig>>,
    /// Shared metrics registry (for recording gate-level PQC posture refusals)
    pub metrics: Option<Arc<crate::metrics::MetricsRegistry>>,
    /// Rate limit configuration
    pub rate_config: Arc<RwLock<RateLimitConfig>>,
    /// Snapshot of the routing table, used only to resolve a request's route
    /// before the security checks run.
    ///
    /// The WAF and rate limiter sit in front of routing, so without this they
    /// cannot see per-route policy — which is why routes.skip_bot_blocking and
    /// the whole [routes.security] block did nothing. Snapshotting matches how
    /// rate_config and the security config are already held here; matching uses
    /// ProxyConfig::find_route so the route chosen is the same one the proxy
    /// will use downstream.
    ///
    /// Swapped on every config reload. It was a snapshot taken at startup, so
    /// a reload rerouted requests while the security layer kept judging them
    /// by the old routes' policy (waf_enabled, waf_mode, skip_bot_blocking,
    /// allow_credentialed_clients, allow_programmatic_clients, allowed_ja3,
    /// rate-limit overrides).
    pub route_index: Arc<arc_swap::ArcSwap<ProxyConfig>>,
    /// Circuit breaker configuration
    pub circuit_breaker_config: Arc<RwLock<CircuitBreakerConfig>>,
    /// GeoIP database (optional); reloaded when a reload changes its path or
    /// finds either database file changed.
    #[cfg(feature = "geoip")]
    pub geoip_db: Arc<arc_swap::ArcSwapOption<GeoIpDb>>,
    /// Current Tor exit addresses (`security.block_tor_exit_nodes`), swapped
    /// whole on each refresh.
    pub tor_exits: Arc<arc_swap::ArcSwap<std::collections::HashSet<IpAddr>>>,
    /// Networks many people share at once (`security.shared_egress_file`)
    /// and where they came from, swapped whole when the file is read again.
    pub shared_egress: Arc<arc_swap::ArcSwap<SharedEgress>>,
    /// The status last written to `security.shared_egress_status_file`.
    shared_egress_written: Arc<parking_lot::Mutex<Option<String>>>,
    /// JA3/JA4 fingerprint database (advisory-only, never blocks); reloaded
    /// when a reload changes its path or finds the file changed.
    pub ja3_db: Arc<arc_swap::ArcSwap<Ja3Database>>,
    /// The identity of each data file as last loaded (GeoIP City and ASN,
    /// JA3/JA4), which a reload compares with the files now on disk; see
    /// [`crate::data_file`].
    data_stamps: Arc<parking_lot::Mutex<DataStamps>>,
    /// WAF engine (None if WAF disabled). Read it with [`Self::waf`].
    ///
    /// Rebuilt from `[waf]` on every config reload that changes it. It was
    /// built once at startup, so a reload logged "Configuration hot-reloaded"
    /// while every `[waf]` edit -- exclusions, threshold, mode, categories,
    /// custom patterns, even `enabled` -- waited for the next restart.
    pub waf_engine: Arc<arc_swap::ArcSwapOption<WafEngine>>,
    /// `waf.scanner_ua_exempt_paths`, compiled at startup and on every reload.
    ///
    /// The bad-bot user-agent rules return 403 to curl, wget, python-requests,
    /// Go's HTTP client and an empty UA alike. That is a reasonable default for
    /// pages and leaves crawling untouched, but it is the wrong answer for paths
    /// whose purpose is programmatic access. Invisible from the server itself:
    /// loopback and the bypass IPs pass, so verify from a node with no bypass.
    pub scanner_ua_exempt: Arc<arc_swap::ArcSwap<regex::RegexSet>>,
    /// `waf.programmatic_client_paths`, compiled at startup and on every
    /// reload: paths where the generic-client user-agent rules are lifted and
    /// the scanner, scraper and headless-browser rules are not.
    pub programmatic_client_paths: Arc<arc_swap::ArcSwap<regex::RegexSet>>,
    /// Structured audit logger, when one is configured.
    ///
    /// `AuditLogger` has carried `log_waf_block`/`log_waf_detect` — and the
    /// README has documented `waf_block`/`waf_detect` event categories — since
    /// audit logging was added, but nothing ever called them: the WAF verdict
    /// reached `warn!` and stopped there, so the one security control most
    /// worth an audit trail produced none.
    pub audit_logger: Option<Arc<AuditLogger>>,
    /// Issues and checks proof-of-work challenges and their passes
    /// (`[security.challenge]`, see challenge.rs)
    pub challenger: Arc<crate::challenge::Challenger>,
    /// Requests by country and declared body size (traffic_shape.rs)
    pub traffic: Arc<crate::traffic_shape::TrafficShape>,
    /// CIDR ranges from database-synced blocklist files.
    /// P2-fix: single-IP parsing previously ignored subnet notation; CIDRs now stored
    /// separately and checked in is_blocked() via cidr_contains_ip().
    pub blocked_cidrs: Arc<RwLock<Vec<(IpNet, BlockedIpInfo)>>>,
    /// Synced bans on a client fingerprint, by JA4: the network each bans it
    /// from (`None`: every address) and its expiry. A list entry with `ja4`
    /// and `ip` bans that tool from that address or network alone (a shared
    /// egress, whose other users are not refused); one with `ja4` alone bans
    /// it everywhere (a scanner's tool, followed across addresses).
    pub synced_ja4: Arc<DashMap<String, Vec<(Option<IpNet>, Option<Instant>)>>>,
    /// Alt-Svc header value for the proxy's own refusals, derived from the
    /// configured ports and `alt_svc_ports` at startup and on every reload.
    /// P3-fix: previously a hardcoded constant listing ports 443/4433/4434.
    pub alt_svc_header: Arc<arc_swap::ArcSwap<String>>,
    /// Forward-confirmed reverse-DNS cache for search-engine crawlers.
    ///
    /// A rendering crawler fetches a document and all its subresources at once,
    /// which the connection-rate limiter reads as a flood and answers with a
    /// 300s ban — that is what reduced Google to ~110 requests/day and made
    /// Search Console report 403 on healthy URLs. Verified crawlers are exempted
    /// from the rate limiters here, the same way pentest_bypass_ips are, and for
    /// the same reason: the limiter is aimed at abuse, not at these clients.
    /// Rebuilt when a reload switches `crawler_published_ranges`.
    pub crawler_verifier: Arc<arc_swap::ArcSwap<CrawlerVerifier>>,
    /// Web Bot Auth: signed agents' key directories (web_bot_auth.rs)
    bot_auth: Arc<crate::web_bot_auth::Verifier>,
    /// When each address was last recorded with each standing AI signal (a
    /// spoofed crawler's name, a signed agent's outcome): said once an hour,
    /// not on every request of a session
    ai_sightings: Arc<DashMap<(IpAddr, String), Instant>>,
}

/// How often one address is recorded with one standing AI signal.
const AI_SIGHTING_INTERVAL: Duration = Duration::from_secs(3600);

/// The facts an audit record carries about a request (`audit_logger::
/// RequestFacts`), its AI signals (ai_signals.rs) among them.
fn request_facts(view: &SecurityRequestView<'_>) -> crate::audit_logger::RequestFacts {
    let header = |name: &str| {
        view.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    let ua = header("user-agent");
    crate::audit_logger::RequestFacts {
        method: view.method.to_string(),
        host: view
            .authority
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| header("host"))
            .to_string(),
        ua: ua.to_string(),
        ai: crate::ai_signals::assess(view.path, view.query, ua, header("referer"), view.body),
    }
}

/// Information about a blocked IP
#[derive(Clone, Debug)]
pub struct BlockedIpInfo {
    /// When the IP was blocked
    pub blocked_at: Instant,
    /// When the block expires (None = permanent)
    pub expires_at: Option<Instant>,
    /// Reason for blocking
    pub reason: BlockReason,
    /// Number of times this IP has been blocked
    pub block_count: u32,
}

/// Reason for IP block
#[derive(Clone, Debug)]
pub enum BlockReason {
    /// Blocked by an operator through the admin API
    Manual,
    /// Listed in `security.blocked_ips`: added and lifted as the config says,
    /// at startup and on every reload
    Configured,
    /// Rate limit exceeded
    RateLimitExceeded,
    /// Too many connections
    ConnectionLimitExceeded,
    /// Suspicious TLS fingerprint
    SuspiciousFingerprint,
    /// Too many 4xx errors
    TooManyErrors,
    /// GeoIP blocked country
    GeoBlocked,
    /// Synced from database blocklist
    DatabaseSync,
}

/// The shared egress networks held (`security.shared_egress_file`), and
/// where they came from: what a fleet compares with the list it put.
#[derive(Clone, Debug, Default)]
pub struct SharedEgress {
    /// Each network and what it is
    pub nets: Vec<(IpNet, Arc<str>)>,
    /// The file the networks were read from
    pub file: Option<std::path::PathBuf>,
    /// Entries of that file that did not parse
    pub skipped: usize,
    /// SHA-256 of the bytes read, in hex
    pub sha256: Option<String>,
    /// The file's modification time when it was read
    pub file_modified: Option<std::time::SystemTime>,
    /// Its length then: with the time, what says it has not changed
    file_len: u64,
    /// When it was read
    pub loaded_at: Option<std::time::SystemTime>,
    /// The last read that failed since (the networks held are the earlier
    /// read's), and why
    pub failed: Option<(std::time::SystemTime, String)>,
}

impl SharedEgress {
    /// What is held, as `GET /security/status` and the status file say it.
    #[must_use]
    pub fn status(&self) -> serde_json::Value {
        let at = |t: Option<std::time::SystemTime>| {
            t.and_then(|t| jiff::Timestamp::try_from(t).ok())
                .map(|t| t.to_string())
        };
        serde_json::json!({
            "file": self.file.as_ref().map(|p| p.display().to_string()),
            "networks": self.nets.len(),
            "skipped": self.skipped,
            "sha256": self.sha256,
            "file_modified": at(self.file_modified),
            "loaded_at": at(self.loaded_at),
            "failed_at": at(self.failed.as_ref().map(|(t, _)| *t)),
            "failure": self.failed.as_ref().map(|(_, why)| why),
        })
    }
}

impl BlockReason {
    /// A block the proxy decides on its own (a limit, its WAF, a
    /// fingerprint), not an operator's, the configuration's, a geo rule's or
    /// a synced list's: one a shared egress address is spared
    /// (`security.shared_egress_file`).
    #[must_use]
    pub const fn is_automatic(&self) -> bool {
        matches!(
            self,
            Self::RateLimitExceeded
                | Self::ConnectionLimitExceeded
                | Self::SuspiciousFingerprint
                | Self::TooManyErrors
        )
    }
}

/// Entry from the database-synced blocklist JSON file
#[derive(serde::Deserialize)]
struct BlocklistEntry {
    /// An address or a CIDR; absent in a fingerprint ban that holds
    /// everywhere
    #[serde(default)]
    ip: Option<String>,
    /// A JA4: the entry bans that client fingerprint, from `ip` alone when
    /// it is given
    #[serde(default)]
    ja4: Option<String>,
    expires_at: Option<String>,
}

/// Whether `s` is a JA4 fingerprint as the proxy writes one: the readable
/// part (transport, version, SNI, counts, ALPN) and two 12-digit hashes.
fn is_ja4(s: &str) -> bool {
    let mut parts = s.split('_');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let hex12 = |h: &str| {
        h.len() == 12
            && h.bytes()
                .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
    };
    a.len() == 10
        && matches!(a.as_bytes()[0], b't' | b'q' | b'd')
        && a.bytes()
            .all(|x| x.is_ascii_digit() || x.is_ascii_lowercase())
        && hex12(b)
        && hex12(c)
}

/// The later of two expiries, where `None` is never.
fn later(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    Some(a?.max(b?))
}

/// The entries of one synced blocklist file, or `None` when it cannot be
/// trusted this round: unreadable, over the size cap, or not a list.
/// A shared egress list read: its networks, the entries skipped (a network
/// that does not parse) and the SHA-256 of its bytes, in hex.
type SharedEgressRead = (Vec<(IpNet, Arc<str>)>, usize, String);

/// A shared egress list, `[{"net": "<CIDR>", "what": "<name>"}]`, or why
/// not, where the file cannot be read or is not such a list. A name is kept
/// to 200 printable characters.
fn read_shared_egress_file(path: &std::path::Path) -> Result<SharedEgressRead, String> {
    use sha2::{Digest, Sha256};
    #[derive(serde::Deserialize)]
    struct Entry {
        net: String,
        what: String,
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let list: Vec<Entry> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let total = list.len();
    let nets: Vec<(IpNet, Arc<str>)> = list
        .into_iter()
        .filter_map(|e| {
            let net = e.net.trim().parse::<IpNet>().ok()?.trunc();
            let what: String = e
                .what
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            Some((net, Arc::from(what)))
        })
        .collect();
    let skipped = total - nets.len();
    Ok((nets, skipped, hex::encode(Sha256::digest(&bytes))))
}

fn read_blocklist_file(path: &std::path::Path) -> Option<Vec<BlocklistEntry>> {
    // SR-07: a world- or group-writable list lets another local user add
    // blocks (a denial of service) or clear them (a bypass): said loudly, as
    // the operator has to fix the mode (0640)
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.mode();
            if mode & 0o002 != 0 {
                warn!(
                    "SR-07: Blocklist file {} is world-writable (mode {:o}). \
                     This allows any local user to tamper with the blocklist. \
                     Run: chmod 640 {}",
                    path.display(),
                    mode & 0o777,
                    path.display(),
                );
            } else if mode & 0o020 != 0 {
                warn!(
                    "SR-07: Blocklist file {} is group-writable (mode {:o}). \
                     Restrict to mode 640 to prevent unauthorised modification.",
                    path.display(),
                    mode & 0o777,
                );
            }
        }
    }
    // SEC-05: a size cap before reading, so an unexpectedly large file cannot
    // exhaust memory
    const MAX_BLOCKLIST_BYTES: u64 = 10 * 1024 * 1024; // 10 MB
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_BLOCKLIST_BYTES => {
            warn!(
                "SEC-05: Blocklist file {} exceeds {} bytes ({} bytes) — skipping reload \
                 to prevent memory exhaustion. Reduce file size and retry.",
                path.display(),
                MAX_BLOCKLIST_BYTES,
                meta.len()
            );
            return None;
        }
        _ => {}
    }
    match std::fs::read_to_string(path) {
        Ok(content) => match serde_json::from_str::<Vec<BlocklistEntry>>(&content) {
            Ok(entries) => Some(entries),
            Err(e) => {
                warn!(
                    "Blocklist file {} is not a list of entries: {}",
                    path.display(),
                    e
                );
                None
            }
        },
        Err(e) => {
            debug!("Could not read blocklist file {}: {}", path.display(), e);
            None
        }
    }
}

/// Outcome of the transport-independent security evaluation.
///
/// Rendering differs between transports — axum builds a `Response`, the HTTP/3
/// handler builds an `http::Response<()>` and writes it to a stream — but the
/// decision itself must not. Returning a verdict rather than a response is what
/// lets both paths share one implementation of the rules.
#[derive(Debug, Clone)]
pub enum SecurityDecision {
    /// No rule matched; continue processing.
    Allow,
    /// Source IP is on the blocklist.
    Blocked(BlockedIpInfo),
    /// Source IP resolves to a blocked country.
    GeoBlocked,
    /// Request rate or connection rate exceeded; `limit` is the figure that applied.
    ///
    /// `kind` says which of the two fired. They are separate controls with separate
    /// thresholds, and the variant used to report only the number — so a caller seeing
    /// `limit: 10` against a config declaring `requests_per_second = 200` had no way to
    /// know it was looking at the connection limiter. The startup attestation reported
    /// "rate limiting enforced" for either, which was true but conflated two controls
    /// and would have hidden one of them failing while the other worked.
    RateLimited {
        limit: u32,
        retry_after_secs: u64,
        kind: RateLimitKind,
    },
    /// Route names a JA3 or JA4 allowlist this client is not on.
    FingerprintRejected,
    /// Header block exceeds `security.max_header_size`.
    HeadersTooLarge { max: usize },
    /// Refused by `[security.validation]`: status and the reason for the log.
    InvalidRequest { status: u16, reason: String },
    /// WAF matched in block mode. `rule` identifies which.
    WafBlock { rule: String },
    /// A page load that needs a challenge pass: the interstitial, carrying
    /// a challenge for this client's network (see challenge.rs).
    Challenge { page: String },
    /// One of the challenge's own resources (its script, worker or style).
    ChallengeAsset {
        content_type: &'static str,
        body: &'static str,
    },
    /// A solved challenge: the pass to set and where to send the browser.
    ChallengePassed { cookie: String, location: String },
    /// A solution that was not accepted, and why.
    ChallengeFailed { reason: crate::challenge::Refusal },
    /// A refused secrets probe answered with a decoy file, or a decoy's
    /// canary link answered (ai_signals.rs): a 200 with this body.
    Decoy {
        content_type: &'static str,
        body: String,
    },
}

/// What the challenge makes of one request ([`SecurityState::challenge_verdict`]).
enum ChallengeVerdict {
    /// The browser holds a pass
    Pass,
    /// A page load without one: the interstitial
    Ask(String),
}

/// Which rate control refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitKind {
    /// New connections per second from one source.
    Connection,
    /// Requests per second from one source.
    Request,
}

impl RateLimitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection rate",
            Self::Request => "request rate",
        }
    }
}

/// A request reduced to what the security rules actually need.
///
/// Deliberately transport-agnostic: no axum, no h3, no body ownership. Anything
/// that cannot be expressed here does not belong in a shared rule.
#[derive(Clone, Copy)]
pub struct SecurityRequestView<'a> {
    pub ip: IpAddr,
    /// Source port of the connection carrying the request. Every request
    /// multiplexed on one HTTP/2 or HTTP/3 connection shares it, which is how
    /// [`SecurityState::connection_rate_exceeded`] counts connections rather
    /// than requests. `None` where there is no connection to name.
    pub peer_port: Option<u16>,
    pub method: &'a str,
    /// Lowercased path
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    /// Body bytes when already buffered, for WAF body inspection. None means
    /// the caller has not buffered a body — not that the body is empty.
    pub body: Option<&'a [u8]>,
    /// The protocol the request arrived over (CRS reads it)
    pub version: Option<http::Version>,
    /// The request's authority: its Host over HTTP/2 and HTTP/3, for CRS
    pub authority: Option<&'a str>,
    /// The path as the client sent it, not lowercased: what a Web Bot Auth
    /// signature covers as `@path` (`None` falls back to `path`)
    pub raw_path: Option<&'a str>,
}

/// Whether `host` is the conformance suite's own vhost.
///
/// That host is answered in-process before route lookup, so it has no route
/// entry and cannot carry `skip_bot_blocking` the way an ordinary route can —
/// but it is the one host on this proxy whose entire purpose is non-browser
/// traffic. Its documented workflow is curl, its CI driver shells out to curl,
/// and the thing under test is an HTTP/3 *client library*, so the bad-bot
/// user-agent rules were rejecting exactly the traffic the service exists for.
///
/// This was invisible from the server itself: loopback and our own egress are
/// already bypassed, so every check run from here passed while every real
/// visitor got 403.
///
/// Takes the host rather than reading it from the request, because the two
/// callers resolve it differently and only they can do it correctly — HTTP/2
/// and HTTP/3 carry no `Host` header, only an `:authority` that hyper surfaces
/// through the URI.
pub fn is_conformance_host(config: &ProxyConfig, host: Option<&str>) -> bool {
    let conf = &config.conformance;
    conf.enabled
        && host
            .is_some_and(|h| crate::config::host_without_port(h).eq_ignore_ascii_case(&conf.host))
}

/// Whether a request is let past the generic-client user-agent rules (curl,
/// Wget, python-requests and kin; never a scanner's): its route admits
/// programmatic clients outright, or admits credentialed ones and the request
/// carries a credential.
fn generic_client_allowed(policy: &RequestPolicy, headers: &axum::http::HeaderMap) -> bool {
    policy.programmatic_clients
        || (policy.credentialed_clients && crate::waf::carries_credential(headers))
}

/// Per-route security settings resolved for a single request.
///
/// Flattened out of `RouteConfig` and `RouteSecurityPolicy` so the middleware
/// does not hold a borrow on the route table while it works.
#[derive(Clone, Debug, Default)]
pub struct RequestPolicy {
    /// Route opts out of scanner/bot user-agent blocking
    pub skip_bot_blocking: bool,
    /// Route lets credentialed programmatic clients past the generic-client
    /// user-agent rules (`RouteConfig::allow_credentialed_clients`)
    pub credentialed_clients: bool,
    /// Route lets programmatic clients past those rules with or without a
    /// credential (`RouteConfig::allow_programmatic_clients`)
    pub programmatic_clients: bool,
    /// Only these JA3 hashes may reach this route
    pub allowed_ja3: Option<Vec<String>>,
    /// Only these JA4 fingerprints may reach this route
    pub allowed_ja4: Option<Vec<String>>,
    /// Per-route WAF on/off, overriding waf.enabled
    pub waf_enabled: Option<bool>,
    /// Per-route WAF mode ("block" | "detect"), overriding waf.mode
    pub waf_mode: Option<String>,
    /// Per-route rate limits, overriding `[rate_limiting]`
    pub rate_limit_override: Option<RateLimitConfig>,
    /// A GET or HEAD for one of the error pages
    /// (`security.error_pages_path_prefix`): served to an address on the
    /// blocklist or refused by location too, since those refusals send the
    /// visitor here. Every other rule applies to it as to any request.
    pub error_page: bool,
    /// Every page load on the route needs a challenge pass
    /// (`[routes.security] challenge`)
    pub challenge: bool,
}

/// The policy a request for `host` (lowercase, no port) and canonical `path`
/// is judged by: its route's, where one matches. Both transports resolve it
/// here, from the host and path they route on.
pub fn request_policy(
    routes: &ProxyConfig,
    host: Option<&str>,
    path: &str,
    method: &hyper::Method,
) -> RequestPolicy {
    route_request_policy(
        routes,
        host,
        path,
        method,
        routes.find_route(host, path, false),
    )
}

/// The policy of a request served by `route`, which its caller has resolved.
///
/// An extended CONNECT is matched among the routes that serve its protocol (a
/// WebTransport route, say), and is judged by that route's policy, as an
/// ordinary request is by the route it matches.
pub fn route_request_policy(
    routes: &ProxyConfig,
    host: Option<&str>,
    path: &str,
    method: &hyper::Method,
    route: Option<&crate::config::RouteConfig>,
) -> RequestPolicy {
    // The conformance vhost has no route entry: its flag is OR'd in.
    let on_conformance_host = is_conformance_host(routes, host);
    let prefix = &routes.security.error_pages_path_prefix;
    let error_page = !prefix.is_empty()
        && path.starts_with(prefix.as_str())
        && matches!(*method, hyper::Method::GET | hyper::Method::HEAD);
    let mut policy = route
        .map(|r| RequestPolicy {
            skip_bot_blocking: r.skip_bot_blocking,
            credentialed_clients: r.allow_credentialed_clients,
            programmatic_clients: r.allow_programmatic_clients,
            allowed_ja3: r.security.as_ref().and_then(|s| s.allowed_ja3.clone()),
            allowed_ja4: r.security.as_ref().and_then(|s| s.allowed_ja4.clone()),
            waf_enabled: r.security.as_ref().and_then(|s| s.waf_enabled),
            waf_mode: r.security.as_ref().and_then(|s| s.waf_mode.clone()),
            rate_limit_override: r
                .security
                .as_ref()
                .and_then(|s| s.rate_limit_override.clone()),
            error_page: false,
            challenge: r
                .security
                .as_ref()
                .and_then(|s| s.challenge)
                .unwrap_or(false),
        })
        .unwrap_or_default();
    policy.skip_bot_blocking |= on_conformance_host;
    policy.error_page = error_page;
    policy
}

/// One-second sliding window of new connections from a single IP.
#[derive(Clone, Debug)]
pub struct ConnectionRateWindow {
    /// Start of the current one-second window
    pub window_start: Instant,
    /// Connections seen from this IP within the window
    pub count: u32,
    /// Source ports already counted in this window, so the further requests
    /// of a connection do not count it again. Bounded: once the count is past
    /// the limit nothing more needs remembering.
    pub ports: Vec<u16>,
}

/// Request counter for adaptive rate limiting
#[derive(Clone, Debug, Default)]
pub struct RequestCounter {
    /// Total requests in current window
    pub total_requests: u64,
    /// 4xx error count
    pub error_4xx: u32,
    /// 5xx error count
    pub error_5xx: u32,
    /// Window start time
    pub window_start: Option<Instant>,
    /// Suspicious request patterns detected
    pub suspicious_patterns: u32,
}

/// TLS fingerprint classification
#[derive(Clone, Debug)]
pub struct TlsFingerprint {
    /// JA3 hash
    pub ja3_hash: String,
    /// JA4 hash (if available)
    pub ja4_hash: Option<String>,
    /// JA4_r, the JA4 inputs before hashing: with it a stored JA4 can be
    /// checked or recomputed, which the hash alone never allows.
    pub ja4_raw: Option<String>,
    /// The pre-hash JA3 input:
    /// `version,ciphers,extensions,curves,point_formats`.
    ///
    /// The extractor has always computed this and thrown it away, keeping only
    /// the MD5. Without it a JA3 is undecodable — which is why the public
    /// directory could show nothing at all for 160 of its 179 entries. Keeping
    /// it costs ~200 bytes per distinct fingerprint and makes them readable.
    pub ja3_string: String,
    /// Classification (browser, bot, scanner, etc.)
    pub classification: FingerprintClass,
    /// Which transport carried the ClientHello: 't' (TCP) or 'q' (QUIC).
    pub transport: char,
    /// First seen timestamp
    pub first_seen: Instant,
    /// Most recent sighting. Drives eviction and the "last seen" the directory
    /// reports; `first_seen` alone cannot distinguish a fingerprint seen once a
    /// year ago from one arriving continuously.
    pub last_seen: Instant,
    /// Request count with this fingerprint
    pub request_count: u64,
    /// User-Agents seen on requests carrying this fingerprint, with counts.
    ///
    /// The fingerprint is computed at the TLS layer, where no HTTP request
    /// exists yet — which is why the corpus could say what connected but never
    /// what it called itself, and why almost everything in the public directory
    /// read "unclassified". The HTTP layer has both, so it reports back here.
    ///
    /// Bounded at `MAX_UA_PER_FINGERPRINT`: a client that randomises its
    /// User-Agent must not be able to grow this without limit.
    pub user_agents: HashMap<String, u64>,
}

/// One observed fingerprint, in a form that survives a restart.
///
/// Separate from [`TlsFingerprint`] because that holds `Instant`s, which are
/// monotonic-clock readings with no meaning across processes. Timestamps here
/// are Unix seconds, derived at flush time.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ObservedFingerprint {
    pub ja3_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4_raw: Option<String>,
    #[serde(default)]
    pub ja3_string: String,
    pub classification: String,
    #[serde(default = "default_transport")]
    pub transport: char,
    pub first_seen: u64,
    pub last_seen: u64,
    pub request_count: u64,
    #[serde(default)]
    pub user_agents: HashMap<String, u64>,
}

fn default_transport() -> char {
    't'
}

impl SecurityState {
    /// Write the observed-fingerprint corpus to disk ([`crate::fingerprint_corpus`]).
    pub fn flush_observed_fingerprints(&self, path: &std::path::Path) -> std::io::Result<usize> {
        self.corpus.flush(path)
    }

    /// Record the User-Agent a request carrying this fingerprint presented.
    ///
    /// Called from the HTTP layer, which is the only place both facts exist at
    /// once: the fingerprint comes off the TLS handshake, the User-Agent off the
    /// request that followed it. Correlating them is what turns a corpus of
    /// opaque hashes into named clients — it is how public JA4 databases are
    /// built, and without it the directory could only ever say "unclassified".
    ///
    /// A no-op when the fingerprint is unknown or the header is absent, and
    /// cheap in the common case: one `DashMap` lookup and a counter bump on an
    /// entry that already exists.
    pub fn note_user_agent(&self, ja3_hash: &str, user_agent: &str) {
        if ja3_hash.is_empty() || user_agent.is_empty() {
            return;
        }

        let Some(mut entry) = self.ja3_cache.get_mut(ja3_hash) else {
            return;
        };

        let ua: String = user_agent.chars().take(MAX_UA_LEN).collect();
        // The corpus record this connection's fingerprint is kept under
        self.corpus.note_user_agent(
            &crate::fingerprint_corpus::key_of(ja3_hash, entry.ja4_hash.as_deref()),
            &ua,
        );

        if let Some(count) = entry.user_agents.get_mut(&ua) {
            *count = count.saturating_add(1);
            return;
        }

        // New agent for this fingerprint. Evict the least-seen if full, so a
        // client rotating its User-Agent cannot push out the one real name.
        if entry.user_agents.len() >= MAX_UA_PER_FINGERPRINT {
            if let Some(weakest) = entry
                .user_agents
                .iter()
                .min_by_key(|(_, c)| **c)
                .map(|(k, _)| k.clone())
            {
                // Only displace an agent seen less often than once; a
                // one-off should not evict an established name.
                if entry.user_agents.get(&weakest).copied().unwrap_or(0) > 1 {
                    return;
                }
                entry.user_agents.remove(&weakest);
            }
        }

        entry.user_agents.insert(ua, 1);
    }

    /// Reload the corpus written by a previous run, of either version
    /// ([`crate::fingerprint_corpus`]).
    ///
    /// Counts and first-seen dates are the point: without this, every restart
    /// resets the corpus to "nothing has ever been seen", and a proxy that
    /// restarts on config reload would never accumulate one at all.
    ///
    /// A missing or corrupt file is not an error — first boot is the normal
    /// case, and a bad file must not stop the proxy starting.
    pub fn load_observed_fingerprints(&self, path: &std::path::Path) -> usize {
        match self.corpus.load(path) {
            Ok(n) => {
                let rebuilt = self.corpus.rebuild_missing_raw();
                if rebuilt > 0 {
                    info!("Rebuilt and proved the JA4_r of {rebuilt} observed fingerprints");
                }
                n
            }
            Err(e) => {
                if path.exists() {
                    warn!("Observed fingerprint corpus is unreadable ({e}) — starting empty");
                }
                0
            }
        }
    }
}

/// Fingerprint classification
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FingerprintClass {
    /// Known browser fingerprint
    Browser,
    /// Known bot/crawler (legitimate)
    LegitimateBot,
    /// Suspicious/unknown fingerprint
    Suspicious,
    /// Known malicious fingerprint
    Malicious,
    /// Known scanner/security tool
    Scanner,
    /// API client (curl, etc.)
    ApiClient,
}

/// Circuit breaker state for backend protection
#[derive(Clone, Debug)]
pub struct CircuitBreakerState {
    /// Current state
    pub state: CircuitState,
    /// Failure count in current window
    pub failure_count: u32,
    /// Success count since last failure
    pub success_count: u32,
    /// Last state change
    pub last_state_change: Instant,
    /// Half-open test requests allowed
    pub half_open_requests: u32,
}

/// Circuit breaker states
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CircuitState {
    /// Normal operation
    Closed,
    /// Failures detected, allowing limited requests
    HalfOpen,
    /// Too many failures, rejecting all requests
    Open,
}

impl Default for CircuitBreakerState {
    fn default() -> Self {
        Self {
            state: CircuitState::Closed,
            failure_count: 0,
            success_count: 0,
            last_state_change: Instant::now(),
            half_open_requests: 0,
        }
    }
}

impl SecurityState {
    /// Create new security state from configuration
    pub fn new(config: &ProxyConfig) -> Self {
        let security_config = Arc::new(RwLock::new(config.security.clone()));
        let tor_exits = Arc::new(arc_swap::ArcSwap::from_pointee(HashSet::new()));
        // Always running: it reads `block_tor_exit_nodes`, the list URL and the
        // interval from the live config each round, so a reload can switch it
        // on, off or elsewhere. It was spawned only when enabled at startup,
        // with the URL and interval it started with.
        if !crate::config::validating() {
            spawn_tor_exit_refresh(tor_exits.clone(), security_config.clone());
        }

        let max_fingerprints = if config.security.max_tracked_fingerprints == 0 {
            FALLBACK_MAX_JA3_FINGERPRINTS
        } else {
            config.security.max_tracked_fingerprints
        };
        let state = Self {
            ip_rate_limiters: Arc::new(DashMap::new()),
            ip_connections: Arc::new(DashMap::new()),
            overflow_limiters: Arc::new(DashMap::new()),
            overflow_limiter: Arc::new(DashMap::new()),
            ceilings: Arc::new(Ceilings {
                rate_limiters: crate::bounded::Ceiling::new(MAX_TRACKED_IPS, FULL_SWEEP_GAP),
                overflow_limiters: crate::bounded::Ceiling::new(MAX_TRACKED_IPS, FULL_SWEEP_GAP),
                requests: crate::bounded::Ceiling::new(MAX_TRACKED_IPS, FULL_SWEEP_GAP),
                connections: crate::bounded::Ceiling::new(MAX_TRACKED_IPS, FULL_SWEEP_GAP),
                fingerprints: crate::bounded::Ceiling::new(max_fingerprints, FULL_SWEEP_GAP),
            }),
            connection_rates: Arc::new(DashMap::new()),
            connection_rate_grace: Arc::new(std::sync::OnceLock::new()),
            blocked_ips: Arc::new(DashMap::new()),
            request_counts: Arc::new(DashMap::new()),
            ja3_cache: Arc::new(DashMap::new()),
            corpus: Arc::new(crate::fingerprint_corpus::Corpus::default()),
            crawler_verifier: Arc::new(arc_swap::ArcSwap::from_pointee(build_crawler_verifier(
                config.security.crawler_published_ranges,
                &config.security.crawler_ranges_cache,
            ))),
            bot_auth: crate::web_bot_auth::Verifier::new(),
            ai_sightings: Arc::new(DashMap::new()),
            circuit_breakers: Arc::new(DashMap::new()),
            config: security_config,
            rate_config: Arc::new(RwLock::new(config.rate_limiting.clone())),
            route_index: Arc::new(arc_swap::ArcSwap::from_pointee(config.clone())),
            circuit_breaker_config: Arc::new(RwLock::new(config.circuit_breaker.clone())),
            #[cfg(feature = "geoip")]
            geoip_db: Arc::new(arc_swap::ArcSwapOption::new(load_geoip(&config.security))),
            tor_exits,
            shared_egress: Arc::new(arc_swap::ArcSwap::from_pointee(SharedEgress::default())),
            shared_egress_written: Arc::new(parking_lot::Mutex::new(None)),
            ja3_db: Arc::new(arc_swap::ArcSwap::from_pointee(load_ja3_db(
                config.fingerprint.fingerprint_db_path.as_deref(),
            ))),
            data_stamps: Arc::new(parking_lot::Mutex::new(DataStamps::of(config))),
            waf_engine: Arc::new(arc_swap::ArcSwapOption::new(
                config
                    .waf
                    .enabled
                    .then(|| Arc::new(WafEngine::new(&config.waf))),
            )),
            scanner_ua_exempt: Arc::new(arc_swap::ArcSwap::from_pointee(compile_path_set(
                "waf.scanner_ua_exempt_paths",
                &config.waf.scanner_ua_exempt_paths,
            ))),
            programmatic_client_paths: Arc::new(arc_swap::ArcSwap::from_pointee(compile_path_set(
                "waf.programmatic_client_paths",
                &config.waf.programmatic_client_paths,
            ))),
            audit_logger: None,
            metrics: None,
            challenger: Arc::new(crate::challenge::Challenger::new()),
            traffic: Arc::new(crate::traffic_shape::TrafficShape::new()),
            blocked_cidrs: Arc::new(RwLock::new(Vec::new())),
            remote_blocked_ips: Arc::new(DashMap::new()),
            remote_block_total_cap: Arc::new(crate::bounded::Ceiling::new(
                65_536,
                Duration::from_secs(30),
            )),
            remote_block_origin_caps: Arc::new(DashMap::new()),
            remote_block_total_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            remote_block_origin_counts: Arc::new(DashMap::new()),
            synced_ja4: Arc::new(DashMap::new()),
            alt_svc_header: Arc::new(arc_swap::ArcSwap::from_pointee(refusal_alt_svc(config))),
        };
        state.apply_configured_blocks(&config.security.blocked_ips);

        // Spawn background cleanup task
        // A validation run starts none: they reload lists and write state
        if !crate::config::validating() {
            state.spawn_cleanup_task();
            state.spawn_host_names_task();
        }

        state
    }

    /// The WAF engine in force, `None` when the WAF is disabled. Load it once
    /// per request: a reload may swap it, and one request is judged by one
    /// engine.
    pub fn waf(&self) -> Option<Arc<WafEngine>> {
        self.waf_engine.load_full()
    }

    /// `security.blocked_ips`, addresses and CIDR ranges, as permanent
    /// `Configured` blocks. Entries no longer listed are lifted; blocks of any
    /// other kind are left alone. At startup only single addresses were read --
    /// a CIDR in this list was silently ignored -- and never again after.
    fn apply_configured_blocks(&self, listed: &[String]) {
        let mut ips = HashSet::new();
        let mut nets = Vec::new();
        for entry in listed {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                ips.insert(ip);
            } else if let Ok(net) = entry.parse::<IpNet>() {
                nets.push(net);
            } else {
                warn!("security.blocked_ips: {entry:?} is neither an address nor a CIDR range, ignored");
            }
        }
        let configured = || BlockedIpInfo {
            blocked_at: Instant::now(),
            expires_at: None,
            reason: BlockReason::Configured,
            block_count: 1,
        };
        self.blocked_ips
            .retain(|ip, info| !matches!(info.reason, BlockReason::Configured) || ips.contains(ip));
        for ip in ips {
            if !self
                .blocked_ips
                .get(&ip)
                .is_some_and(|i| matches!(i.reason, BlockReason::Configured))
            {
                self.blocked_ips.insert(ip, configured());
            }
        }
        let mut cidrs = self.blocked_cidrs.write();
        cidrs.retain(|(net, info)| {
            !matches!(info.reason, BlockReason::Configured) || nets.contains(net)
        });
        for net in nets {
            if !cidrs
                .iter()
                .any(|(n, i)| *n == net && matches!(i.reason, BlockReason::Configured))
            {
                cidrs.push((net, configured()));
            }
        }
    }

    /// Whether `ip` is outside the per-address connection limit: a trusted
    /// address, or one of `pentest_bypass_ips` (the operator's own hosts,
    /// which probe and test in bursts).
    pub fn is_limit_exempt(&self, ip: &IpAddr) -> bool {
        self.is_trusted(ip)
            || crate::config::ip_list_contains(&self.config.read().pentest_bypass_ips, ip)
    }

    /// Whether `ip` bypasses the security checks: loopback, unless
    /// `security.trust_loopback` is false, and the ranges listed in
    /// `security.trusted_internal_cidrs`.
    ///
    /// SEC-A05: RFC1918 private ranges are NOT implicitly trusted — they must
    /// be listed to receive bypass treatment, making the trust decision
    /// explicit and auditable.
    pub fn is_trusted(&self, ip: &IpAddr) -> bool {
        let config = self.config.read();
        if config.trust_loopback && is_trusted_ip(ip) {
            return true;
        }
        // DEPRECATED: trusted_internal_cidrs is deprecated in favour of mTLS
        // client certificate verification (tls.require_client_cert = true).
        // A startup warning is emitted in main.rs when any CIDRs are configured.
        // IP-based trust will be removed in a future release.
        for cidr in &config.trusted_internal_cidrs {
            if cidr_contains_ip(cidr, ip) {
                return true;
            }
        }
        false
    }

    /// Spawn a background task that periodically cleans up expired entries
    /// and reloads blocklists from database sync
    fn spawn_cleanup_task(&self) {
        let state = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_mins(1));
            loop {
                interval.tick().await;
                // Reload blocklists from database sync files
                state.reload_blocklist_from_files();
                // Cleanup expired entries
                state.cleanup();
                debug!("Security state cleanup and blocklist reload completed");
            }
        });
    }

    /// Keep the host names in `pentest_bypass_ips`, and those other lists have
    /// asked for (`host_names::watch`), resolved (see host_names.rs),
    /// from the configuration as it stands at each round, so a reload that
    /// adds or drops one takes effect within a REFRESH.
    fn spawn_host_names_task(&self) {
        let config = self.config.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(crate::host_names::REFRESH);
            let mut warned = false;
            loop {
                interval.tick().await;
                let (resolver, names) = {
                    let c = config.read();
                    let mut names: Vec<String> = c
                        .pentest_bypass_ips
                        .iter()
                        .filter(|e| e.trim().parse::<IpAddr>().is_err())
                        .filter(|e| crate::host_names::is_host_name(e))
                        .cloned()
                        .collect();
                    names.extend(crate::host_names::watched());
                    (c.host_resolver, names)
                };
                crate::host_names::retain(&names);
                match resolver {
                    Some(resolver) if !names.is_empty() => {
                        crate::host_names::refresh(resolver, &names).await;
                    }
                    None if !names.is_empty() && !warned => {
                        warn!(
                            "host names are listed ({names:?}), but no \
                             security.host_resolver is set: they match nothing"
                        );
                        warned = true;
                    }
                    _ => {}
                }
            }
        });
    }

    /// Apply a reloaded configuration to everything the security layer holds.
    ///
    /// `[security]`, `[rate_limiting]` and `[circuit_breaker]` are read per
    /// request; the routing snapshot, the refusal Alt-Svc and the configured
    /// blocks are replaced; the WAF is recompiled when `[waf]` changed, keeping
    /// its counters; the GeoIP and JA3 databases are reopened when their paths
    /// changed, and the crawler verifier rebuilt when it was switched. The Tor
    /// refresher reads the live config itself. Until 2026-10-09 only the first
    /// two were applied and the rest silently waited for a restart.
    pub fn apply_reloaded_config(&self, config: &ProxyConfig) {
        let previous = self.route_index.load_full();
        *self.config.write() = config.security.clone();
        *self.rate_config.write() = config.rate_limiting.clone();
        self.keep_configured_rates(config);
        *self.circuit_breaker_config.write() = config.circuit_breaker.clone();
        self.route_index.store(Arc::new(config.clone()));
        self.alt_svc_header.store(Arc::new(refusal_alt_svc(config)));
        self.apply_configured_blocks(&config.security.blocked_ips);

        let current = self.waf();
        let waf_unchanged = match current.as_deref() {
            Some(engine) => {
                config.waf.enabled
                    && crate::config::same_settings(engine.config(), &config.waf)
                    && engine.crs_current()
            }
            None => !config.waf.enabled,
        };
        if !waf_unchanged {
            let rebuilt = config.waf.enabled.then(|| {
                Arc::new(match current.as_deref() {
                    Some(engine) => WafEngine::with_counters_from(&config.waf, engine),
                    None => WafEngine::new(&config.waf),
                })
            });
            info!(
                "WAF {} from the reloaded [waf]",
                if rebuilt.is_some() {
                    "rebuilt"
                } else {
                    "disabled"
                }
            );
            self.waf_engine.store(rebuilt);
        }
        if previous.waf.scanner_ua_exempt_paths != config.waf.scanner_ua_exempt_paths {
            self.scanner_ua_exempt.store(Arc::new(compile_path_set(
                "waf.scanner_ua_exempt_paths",
                &config.waf.scanner_ua_exempt_paths,
            )));
        }
        if previous.waf.programmatic_client_paths != config.waf.programmatic_client_paths {
            self.programmatic_client_paths
                .store(Arc::new(compile_path_set(
                    "waf.programmatic_client_paths",
                    &config.waf.programmatic_client_paths,
                )));
        }

        // The data files: reloaded when the path changed, and when the file at
        // the same path did (the weekly refresh replaces them in place and
        // sends SIGHUP rather than restarting the proxy).
        let now = DataStamps::of(config);
        let mut loaded = self.data_stamps.lock();
        #[cfg(feature = "geoip")]
        if previous.security.geoip_db_path != config.security.geoip_db_path
            || previous.security.geoip_asn_db_path != config.security.geoip_asn_db_path
            || loaded.geoip_city != now.geoip_city
            || loaded.geoip_asn != now.geoip_asn
        {
            self.geoip_db.store(load_geoip(&config.security));
            info!("GeoIP databases reloaded");
        }
        if previous.fingerprint.fingerprint_db_path != config.fingerprint.fingerprint_db_path
            || loaded.ja3 != now.ja3
        {
            self.ja3_db.store(Arc::new(load_ja3_db(
                config.fingerprint.fingerprint_db_path.as_deref(),
            )));
            info!("JA3/JA4 fingerprint database reloaded");
        }
        *loaded = now;
        drop(loaded);
        if previous.security.crawler_published_ranges != config.security.crawler_published_ranges
            || previous.security.crawler_ranges_cache != config.security.crawler_ranges_cache
        {
            self.crawler_verifier.store(Arc::new(build_crawler_verifier(
                config.security.crawler_published_ranges,
                &config.security.crawler_ranges_cache,
            )));
        }
    }

    /// Why `ip` is refused by location or network, if it is: blocked or
    /// not-allowed country, blocked region, blocked AS, or a Tor exit. One
    /// function, so the per-request evaluator and the HTTP/3 per-connection
    /// gate apply the same policy.
    pub fn geo_block_reason(&self, ip: &IpAddr) -> Option<String> {
        let c = self.config.read();
        if c.block_tor_exit_nodes && self.tor_exits.load().contains(ip) {
            return Some("Tor exit node".to_string());
        }
        #[cfg(feature = "geoip")]
        if let Some(db) = self.geoip_db.load_full() {
            if !c.blocked_asns.is_empty() {
                if let Some(asn) = db.asn(*ip) {
                    if c.blocked_asns.contains(&asn) {
                        return Some(format!("AS{asn}"));
                    }
                }
            }
            let wants_location = !c.blocked_countries.is_empty()
                || !c.allowed_countries.is_empty()
                || !c.blocked_regions.is_empty();
            if wants_location {
                if let Some(loc) = db.lookup(*ip) {
                    if let Some(ref cc) = loc.country_code {
                        if c.blocked_countries
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(cc))
                        {
                            return Some(format!("country {cc}"));
                        }
                        if !c.allowed_countries.is_empty()
                            && !c
                                .allowed_countries
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(cc))
                        {
                            return Some(format!("country {cc} not allowed"));
                        }
                    }
                    if let Some(region) = loc
                        .regions
                        .iter()
                        .find(|r| c.blocked_regions.iter().any(|b| b.eq_ignore_ascii_case(r)))
                    {
                        return Some(format!("region {region}"));
                    }
                }
            }
        }
        None
    }

    /// Everything the proxy knows about where `ip` is, for `GET /security/geoip/:ip`.
    pub fn geo_report(&self, ip: &IpAddr) -> serde_json::Value {
        #[cfg(feature = "geoip")]
        let (location, asn) = match self.geoip_db.load_full() {
            Some(db) => (db.lookup(*ip), db.asn(*ip)),
            None => (None, None),
        };
        #[cfg(feature = "geoip")]
        let location = location.map(|l| {
            serde_json::json!({
                "country_code": l.country_code,
                "country": l.country_name,
                "regions": l.regions,
                "city": l.city,
                "continent": l.continent,
            })
        });
        #[cfg(not(feature = "geoip"))]
        let (location, asn): (Option<serde_json::Value>, Option<u32>) = (None, None);
        serde_json::json!({
            "ip": ip.to_string(),
            "location": location,
            "asn": asn,
            "tor_exit": self.tor_exits.load().contains(ip),
            "blocked_by_geo_policy": self.geo_block_reason(ip),
            "blocklisted": self.is_blocked(ip).map(|b| format!("{:?}", b.reason)),
        })
    }

    /// Which geo data sources are loaded, for `GET /security/status`.
    pub fn geo_sources(&self) -> (bool, bool, usize) {
        #[cfg(feature = "geoip")]
        let (city, asn) = self
            .geoip_db
            .load_full()
            .map_or((false, false), |db| (true, db.has_asn()));
        #[cfg(not(feature = "geoip"))]
        let (city, asn) = (false, false);
        (city, asn, self.tor_exits.load().len())
    }

    /// Whether `ip` is refused by location or network ([`Self::geo_block_reason`]).
    pub fn is_geo_blocked(&self, ip: &IpAddr) -> bool {
        self.geo_block_reason(ip).is_some()
    }

    /// Block `ip` for a location rule (`reason`, from [`Self::geo_block_reason`])
    /// for `geoip_block_duration_secs`, in one log line that names the rule.
    /// Both transports block through here: the QUIC listener blocked for good
    /// whatever the setting said, and logged the decision twice.
    ///
    /// `geoip_block_duration_secs = 0` means the block never expires. TOML has
    /// no null, and the field carries a serde default, so omitting it cannot
    /// express "permanent" — zero is the only value available to say it. It
    /// also had to stop meaning what it used to: `Some(0)` became
    /// `Instant::now() + 0`, a block that had already expired before it was
    /// written, so an operator asking for the strongest setting got no block
    /// at all.
    pub fn geo_block(&self, ip: IpAddr, reason: &str) {
        let duration = self
            .config
            .read()
            .geoip_block_duration_secs
            .filter(|secs| *secs > 0)
            .map(Duration::from_secs);
        self.block_ip_because(ip, BlockReason::GeoBlocked, duration, Some(reason));
    }

    /// Get or create rate limiter for an IP.
    ///
    /// AUD-07: The last-access timestamp is updated on every call so that the
    /// cleanup task can perform LRU eviction rather than arbitrary eviction.
    /// The bucket for `ip` at `[rate_limiting]`'s rate.
    pub fn get_ip_rate_limiter(&self, ip: IpAddr) -> Arc<IpRateLimiter> {
        let quota = RateQuota::of(&self.rate_config.read());
        self.rate_limiter_at(ip, quota)
    }

    /// The bucket for `ip` at `quota`.
    pub fn rate_limiter_at(&self, ip: IpAddr, quota: RateQuota) -> Arc<IpRateLimiter> {
        if let Some(mut entry) = self.ip_rate_limiters.get_mut(&(ip, quota)) {
            // Update last-access time for LRU eviction
            entry.1 = Instant::now();
            return entry.0.clone();
        }
        if self
            .ceilings
            .rate_limiters
            .admits(self.ip_rate_limiters.len(), || {
                self.ip_rate_limiters
                    .retain(|(_, q), (_, used)| used.elapsed() < q.idle());
                self.ip_rate_limiters.len()
            })
        {
            return self
                .ip_rate_limiters
                .entry((ip, quota))
                .or_insert_with(|| (Arc::new(quota.limiter()), Instant::now()))
                .0
                .clone();
        }
        // The table is full of live limiters: the address's network's
        let network = (crate::conn_limits::client_network(ip), quota);
        if let Some(mut entry) = self.overflow_limiters.get_mut(&network) {
            entry.1 = Instant::now();
            return entry.0.clone();
        }
        if self
            .ceilings
            .overflow_limiters
            .admits(self.overflow_limiters.len(), || {
                self.overflow_limiters
                    .retain(|(_, q), (_, used)| used.elapsed() < q.idle());
                self.overflow_limiters.len()
            })
        {
            return self
                .overflow_limiters
                .entry(network)
                .or_insert_with(|| (Arc::new(quota.limiter()), Instant::now()))
                .0
                .clone();
        }
        Arc::clone(
            &self
                .overflow_limiter
                .entry(quota)
                .or_insert_with(|| Arc::new(quota.limiter())),
        )
    }

    /// Only the buckets at a rate the configuration names: those at a rate
    /// a reload replaced are dropped, not left to count at it
    fn keep_configured_rates(&self, config: &ProxyConfig) {
        let mut rates = std::collections::HashSet::from([RateQuota::of(&config.rate_limiting)]);
        rates.extend(
            config
                .routes
                .iter()
                .filter_map(|r| r.security.as_ref()?.rate_limit_override.as_ref())
                .map(RateQuota::of),
        );
        self.ip_rate_limiters.retain(|(_, q), _| rates.contains(q));
        self.overflow_limiters.retain(|(_, q), _| rates.contains(q));
        self.overflow_limiter.retain(|q, _| rates.contains(q));
    }

    /// The request counter for `ip`, made where the table has room: a table
    /// full of live counters makes none, and the request goes uncounted for
    /// blocking (its rate is still limited, [`Self::get_ip_rate_limiter`]).
    fn request_counter(
        &self,
        ip: IpAddr,
    ) -> Option<dashmap::mapref::one::RefMut<'_, IpAddr, RequestCounter>> {
        if let Some(counter) = self.request_counts.get_mut(&ip) {
            return Some(counter);
        }
        let stale = Duration::from_secs(
            self.circuit_breaker_config
                .read()
                .stale_counter_cleanup_secs,
        );
        self.ceilings
            .requests
            .admits(self.request_counts.len(), || {
                self.request_counts
                    .retain(|_, counter| counter.window_start.is_some_and(|s| s.elapsed() < stale));
                self.request_counts.len()
            })
            .then(|| self.request_counts.entry(ip).or_default())
    }

    /// Whether a fingerprint not yet in the JA3 cache may be added: a full
    /// cache gives up its least recently seen tenth at most once a
    /// [`FULL_SWEEP_GAP`], and a fingerprint that still finds it full is
    /// classified without being cached (the corpus keeps its own record).
    pub fn admit_fingerprint(&self) -> bool {
        self.ceilings.fingerprints.admits(self.ja3_cache.len(), || {
            let keep = self.ceilings.fingerprints.cap() / 10 * 9;
            let mut seen: Vec<(Instant, String)> = self
                .ja3_cache
                .iter()
                .map(|e| (e.value().last_seen, e.key().clone()))
                .collect();
            if seen.len() > keep {
                let cut = seen.len() - keep;
                seen.select_nth_unstable_by_key(cut - 1, |(at, _)| *at);
                for (_, key) in seen.drain(..cut) {
                    self.ja3_cache.remove(&key);
                }
            }
            self.ja3_cache.len()
        })
    }

    /// Check if an IP is blocked (single-IP list or CIDR range).
    /// Whether a request that arrives inside an established session (a
    /// WebTransport stream or datagram) may go on: its address not blocked,
    /// and within the address's request rate when the rate limit is on, as
    /// a request over TCP or HTTP/3 is. A session opened before a block does
    /// not outlive it. A `pentest_bypass_ips` address is not rate-limited.
    pub fn admits_session_request(&self, ip: IpAddr) -> bool {
        if self.is_blocked(&ip).is_some() {
            return false;
        }
        let exempt = crate::config::ip_list_contains(&self.config.read().pentest_bypass_ips, &ip);
        let limited = self.rate_config.read().enabled && !exempt;
        !(limited && self.get_ip_rate_limiter(ip).check().is_err())
    }

    pub fn is_blocked(&self, ip: &IpAddr) -> Option<BlockedIpInfo> {
        // 1. Single-IP block list
        if let Some(info) = self.blocked_ips.get(ip) {
            if let Some(expires) = info.expires_at {
                if Instant::now() > expires {
                    drop(info);
                    self.blocked_ips.remove(ip);
                    // Fall through to CIDR check in case the IP also matches a range.
                } else {
                    return Some(info.clone());
                }
            } else {
                return Some(info.clone());
            }
        }

        // 2. P2-fix: CIDR range block list (skips expired entries inline).
        let cidrs = self.blocked_cidrs.read();
        for (net, info) in cidrs.iter() {
            if let Some(expires) = info.expires_at {
                if Instant::now() > expires {
                    continue; // expired entry — evicted during next cleanup()
                }
            }
            if cidr_contains_ip(net, ip) {
                return Some(info.clone());
            }
        }

        // 3. Ephemeral remote mesh blocks (isolated from local durable blocks)
        if let Some(mut origins) = self.remote_blocked_ips.get_mut(ip) {
            let now = Instant::now();
            let expired_origins: Vec<String> = origins
                .iter()
                .filter(|(_, info)| info.expires_at.is_some_and(|exp| now > exp))
                .map(|(k, _)| k.clone())
                .collect();
            for origin in &expired_origins {
                origins.remove(origin);
            }
            let best = origins
                .values()
                .max_by(|a, b| match (a.expires_at, b.expires_at) {
                    (None, None) => std::cmp::Ordering::Equal,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (Some(ea), Some(eb)) => ea.cmp(&eb),
                })
                .cloned();
            let empty = origins.is_empty();
            drop(origins);
            for origin in expired_origins {
                self.decrement_remote_block_count(&origin, 1);
            }
            if empty {
                self.remote_blocked_ips.remove_if(ip, |_, m| m.is_empty());
            }
            if let Some(info) = best {
                return Some(info);
            }
        }

        None
    }

    /// Take a request's place in its address's in-flight count
    /// (`security.max_connections_per_ip`), on any transport: the guard gives
    /// it back when the request is done, however it ends. `Ok(None)` with
    /// `dos_protection` off.
    ///
    /// An address over the limit is refused and blocked for
    /// `auto_block_duration_secs`. A verified crawler is refused and not
    /// blocked: a rendering burst must not cost it a blackout. An address in
    /// `pentest_bypass_ips` is counted and never refused.
    pub fn enter_request(
        &self,
        ip: IpAddr,
        user_agent: Option<&str>,
    ) -> Result<Option<InFlight>, TooManyInFlight> {
        let (dos_protection, limit, block_secs, bypass) = {
            let config = self.config.read();
            (
                config.dos_protection,
                config.max_connections_per_ip,
                config.auto_block_duration_secs,
                crate::config::ip_list_contains(&config.pentest_bypass_ips, &ip),
            )
        };
        if !dos_protection {
            return Ok(None);
        }
        let (slot, in_flight) = InFlight::enter(&self.ip_connections, ip);
        if bypass {
            debug!("Pentest bypass IP {} — skipping rate-limit/auto-block", ip);
            return Ok(Some(slot));
        }
        if in_flight <= limit {
            return Ok(Some(slot));
        }
        drop(slot);
        // A crawler verified, one whose verification is still running, or an
        // address a crawler operator publishes (its renderers), as the other
        // automatic blocks exempt them: a crawler's first burst is not abuse
        let verifier = self.crawler_verifier.load_full();
        let crawler = matches!(
            verifier.classify(ip, user_agent),
            CrawlerVerdict::Verified | CrawlerVerdict::Pending
        ) || verifier.verified_address(ip);
        if !crawler {
            self.block_ip(
                ip,
                BlockReason::ConnectionLimitExceeded,
                Some(Duration::from_secs(block_secs)),
            );
        }
        warn!(
            "Too many requests in flight from {}: {} (limit {})",
            ip, in_flight, limit
        );
        Err(TooManyInFlight { in_flight, limit })
    }

    /// Block an IP address
    pub fn block_ip(&self, ip: IpAddr, reason: BlockReason, duration: Option<Duration>) {
        self.block_ip_because(ip, reason, duration, None);
    }

    /// [`Self::block_ip`] with what the decision rested on (`country CN`), said
    /// in the one line the block is logged in. A geo block was two warnings,
    /// the rule's and the block's, and only the first named the country.
    pub fn block_ip_because(
        &self,
        ip: IpAddr,
        reason: BlockReason,
        duration: Option<Duration>,
        detail: Option<&str>,
    ) {
        // Never block trusted IPs (loopback, or operator-configured trusted_internal_cidrs)
        if self.is_trusted(&ip) {
            debug!(
                "Skipping block for trusted IP {} (reason: {:?})",
                ip, reason
            );
            return;
        }
        // A shared egress address is many people's at once: the proxy's own
        // decision would refuse everyone behind it
        if reason.is_automatic() {
            if let Some(what) = self.shared_egress_of(ip) {
                debug!(
                    "Not blocking {} ({:?}): a shared egress, {}",
                    ip, reason, what
                );
                return;
            }
        }

        // One instant for the block's start and its end: taken twice, the
        // end came from the earlier reading, so a stored block spanned a few
        // nanoseconds less than it was asked for, and the same decision made
        // again was never covered by it (one address blocked 10 times in
        // 3 s, each a warning, an audit record and a later end, 2026-12-17)
        let now = Instant::now();
        let expires_at = duration.map(|d| now + d);

        // An address blocked now, by a block imposed for at least as long, is
        // not blocked again: the connections it had in flight when the block
        // began each reach the check that blocked it, and each was a new
        // block, a new warning and a new audit record (78 for one address in
        // ten seconds, 2026-12-12) of one decision. The block refuses it
        // until it ends either way.
        if let Some(current) = self.blocked_ips.get(&ip) {
            let covered = match (current.expires_at, duration) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(ends), Some(asked)) => {
                    ends > now && ends.saturating_duration_since(current.blocked_at) >= asked
                }
            };
            if covered {
                debug!(
                    "{} is blocked already, until no earlier (reason now: {:?})",
                    ip, reason
                );
                return;
            }
        }

        let block_count = self
            .blocked_ips
            .get(&ip)
            .map(|info| info.block_count + 1)
            .unwrap_or(1);

        let line = format!(
            "Blocked IP {} for {} (reason: {:?}{}, block count: {})",
            ip,
            duration
                .map(|d| format!("{:?}", d))
                .unwrap_or_else(|| "permanent".to_string()),
            reason,
            detail.map(|d| format!(", {d}")).unwrap_or_default(),
            block_count
        );
        // The startup probes' own address, blocked as the rate-limit probe
        // means it to be: the banner reports it, the audit log marks it, and
        // the block is forgotten once measured (startup_verify)
        if crate::startup_verify::is_probe_source(&ip.to_string()) {
            debug!("startup probe: {line}");
        } else {
            warn!("{line}");
        }

        if let Some(audit) = &self.audit_logger {
            audit.log(crate::audit_logger::AuditEvent::IpBlocked {
                ip: ip.to_string(),
                reason: format!("{reason:?}"),
                duration_secs: duration.map(|d| d.as_secs()),
            });
        }

        let reason_str = format!("{reason:?}");
        self.blocked_ips.insert(
            ip,
            BlockedIpInfo {
                blocked_at: now,
                expires_at,
                reason,
                block_count,
            },
        );
        crate::security_mesh::notify_ip_block(ip, &reason_str, duration, detail);
    }

    fn increment_remote_block_count(&self, origin_node: &str) {
        self.remote_block_total_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *self
            .remote_block_origin_counts
            .entry(origin_node.to_string())
            .or_insert(0) += 1;
    }

    fn decrement_remote_block_count(&self, origin_node: &str, count: usize) {
        if count == 0 {
            return;
        }
        let _ = self.remote_block_total_count.try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |cur| Some(cur.saturating_sub(count)),
        );
        if let Some(mut entry) = self.remote_block_origin_counts.get_mut(origin_node) {
            *entry = entry.saturating_sub(count);
        }
    }

    fn decrement_remote_block_counts_for_map(&self, origins: HashMap<String, BlockedIpInfo>) {
        for (origin, _) in origins {
            self.decrement_remote_block_count(&origin, 1);
        }
    }

    /// Sweep expired entries from `remote_blocked_ips` and return the number removed.
    pub fn sweep_expired_remote_blocks(&self) -> usize {
        let now = Instant::now();
        let mut removed = 0usize;
        let mut empty_ips = Vec::new();
        let mut removed_origins = Vec::new();
        for mut entry in self.remote_blocked_ips.iter_mut() {
            let expired: Vec<String> = entry
                .value()
                .iter()
                .filter(|(_, info)| info.expires_at.is_some_and(|exp| now > exp))
                .map(|(k, _)| k.clone())
                .collect();
            for origin in expired {
                if entry.value_mut().remove(&origin).is_some() {
                    removed += 1;
                    removed_origins.push(origin);
                }
            }
            if entry.value().is_empty() {
                empty_ips.push(*entry.key());
            }
        }
        for origin in removed_origins {
            self.decrement_remote_block_count(&origin, 1);
        }
        for ip in empty_ips {
            self.remote_blocked_ips
                .remove_if(&ip, |_, origins| origins.is_empty());
        }
        removed
    }

    #[inline]
    fn remote_block_counts(&self, origin_node: &str) -> (usize, usize) {
        let total = self
            .remote_block_total_count
            .load(std::sync::atomic::Ordering::Relaxed);
        let for_origin = self
            .remote_block_origin_counts
            .get(origin_node)
            .map_or(0, |c| *c);
        (total, for_origin)
    }

    /// Apply an ephemeral block received from an authenticated peer in the
    /// security mesh without touching local blocks or re-broadcasting.
    ///
    /// Bounded per origin and in total via [`crate::bounded::Ceiling`] with
    /// expired-entry sweeping; separate peers blocking the same IP keep their
    /// own entries (and never shorten another peer's block).
    pub fn block_ip_from_mesh(
        &self,
        ip: IpAddr,
        origin_node: &str,
        reason: BlockReason,
        duration: Duration,
    ) -> bool {
        if self.is_limit_exempt(&ip) {
            return false;
        }
        // A peer's automatic block of a shared egress address is not held
        // here either (a peer that knows the networks does not send one)
        if reason.is_automatic() && self.shared_egress_of(ip).is_some() {
            return false;
        }
        let now = Instant::now();
        let new_expiry = now + duration;

        // If this origin already holds an entry for `ip`, update only if the new
        // expiry is later (never shorten), without consuming new capacity.
        if let Some(mut origins) = self.remote_blocked_ips.get_mut(&ip) {
            if let Some(existing) = origins.get_mut(origin_node) {
                if existing.expires_at.is_none_or(|exp| new_expiry > exp) {
                    existing.expires_at = Some(new_expiry);
                    existing.reason = reason;
                }
                existing.block_count = existing.block_count.saturating_add(1);
                return true;
            }
        }

        // Enforce per-origin and total Ceiling caps, sweeping expired entries first.
        let (total_len, origin_len) = self.remote_block_counts(origin_node);
        let origin_cap = self
            .remote_block_origin_caps
            .entry(origin_node.to_string())
            .or_insert_with(|| crate::bounded::Ceiling::new(8_192, Duration::from_secs(30)));
        if !self.remote_block_total_cap.admits(total_len, || {
            self.sweep_expired_remote_blocks();
            self.remote_block_counts(origin_node).0
        }) || !origin_cap.admits(origin_len, || {
            self.sweep_expired_remote_blocks();
            self.remote_block_counts(origin_node).1
        }) {
            return false;
        }
        drop(origin_cap);

        let mut origins = self.remote_blocked_ips.entry(ip).or_default();
        let inserted = origins
            .insert(
                origin_node.to_string(),
                BlockedIpInfo {
                    blocked_at: now,
                    expires_at: Some(new_expiry),
                    reason,
                    block_count: 1,
                },
            )
            .is_none();
        drop(origins);
        if inserted {
            self.increment_remote_block_count(origin_node);
        }
        true
    }

    /// Remove an IP applied by `origin_node` without touching local blocks or other peers.
    pub fn unblock_ip_from_mesh(&self, ip: &IpAddr, origin_node: &str) -> usize {
        let Some(mut origins) = self.remote_blocked_ips.get_mut(ip) else {
            return 0;
        };
        let removed = usize::from(origins.remove(origin_node).is_some());
        let empty = origins.is_empty();
        drop(origins);
        if removed > 0 {
            self.decrement_remote_block_count(origin_node, removed);
        }
        if empty {
            self.remote_blocked_ips
                .remove_if(ip, |_, map| map.is_empty());
        }
        removed
    }

    /// Drain every active remote block originating from `origin_node`.
    pub fn drop_peer_blocks_from_mesh(&self, origin_node: &str) -> usize {
        let ips: Vec<IpAddr> = self
            .remote_blocked_ips
            .iter()
            .filter(|e| e.value().contains_key(origin_node))
            .map(|e| *e.key())
            .collect();
        let mut removed = 0usize;
        for ip in ips {
            removed += self.unblock_ip_from_mesh(&ip, origin_node);
        }
        removed
    }

    /// Remove an IP from the in-memory blocklist, including any CIDR entry that
    /// covers it. Returns the number of entries dropped.
    ///
    /// This is the operator escape hatch behind `POST /blocklist/unblock/:ip`.
    /// Clearing the database row alone is not enough for an IP that is already
    /// blocked in memory: the row stops being synced, but the running proxy keeps
    /// the entry until it expires. Removing it here takes effect immediately.
    pub fn unblock_ip(&self, ip: IpAddr) -> usize {
        let mut removed = 0;
        if self.blocked_ips.remove(&ip).is_some() {
            removed += 1;
        }
        if let Some((_, origins)) = self.remote_blocked_ips.remove(&ip) {
            self.decrement_remote_block_counts_for_map(origins);
            removed += 1;
        }
        let mut cidrs = self.blocked_cidrs.write();
        let before = cidrs.len();
        cidrs.retain(|(net, _)| !cidr_contains_ip(net, &ip));
        removed += before - cidrs.len();
        if removed > 0 {
            info!("Unblocked IP {} ({} entry/entries removed)", ip, removed);
            crate::security_mesh::notify_ip_unblock(ip);
        }
        removed
    }

    /// Forget everything kept about exactly `ip`: its block (not a range
    /// that contains it, which `unblock_ip` also lifts), counters and rate
    /// buckets. What the startup probes leave behind, on their own TEST-NET
    /// addresses, once they have measured the controls.
    pub fn forget(&self, ip: IpAddr) {
        self.blocked_ips.remove(&ip);
        self.ip_rate_limiters.retain(|(at, _), _| *at != ip);
        self.ip_connections.remove(&ip);
        self.request_counts.remove(&ip);
        self.connection_rates.remove(&ip);
    }

    /// The synced fingerprint ban that refuses `ja4` from `ip`, if one does.
    pub fn ja4_ban(&self, ip: IpAddr, ja4: &str) -> Option<BlockedIpInfo> {
        let bans = self.synced_ja4.get(ja4)?;
        let now = Instant::now();
        bans.iter()
            .find(|(net, expires)| {
                expires.is_none_or(|at| at > now) && net.is_none_or(|net| net.contains(&ip))
            })
            .map(|(_, expires)| BlockedIpInfo {
                blocked_at: now,
                expires_at: *expires,
                reason: BlockReason::DatabaseSync,
                block_count: 1,
            })
    }

    /// The synced fingerprint bans in force, for the admin API: each JA4 and
    /// where it is banned from (`*`: everywhere).
    pub fn fingerprint_ban_snapshot(&self) -> Vec<(String, String)> {
        let now = Instant::now();
        let mut out: Vec<(String, String)> = self
            .synced_ja4
            .iter()
            .flat_map(|e| {
                let ja4 = e.key().clone();
                e.value()
                    .iter()
                    .filter(|(_, expires)| expires.is_none_or(|at| at > now))
                    .map(|(net, _)| {
                        (
                            ja4.clone(),
                            net.map_or_else(|| "*".to_string(), |n| n.to_string()),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        out.sort();
        out
    }

    /// Snapshot of currently blocked IPs and CIDRs, for the admin API.
    pub fn blocklist_snapshot(&self) -> (Vec<(IpAddr, String)>, Vec<(IpNet, String)>) {
        let ips = self
            .blocked_ips
            .iter()
            .map(|e| (*e.key(), format!("{:?}", e.value().reason)))
            .collect();
        let cidrs = self
            .blocked_cidrs
            .read()
            .iter()
            .map(|(n, i)| (*n, format!("{:?}", i.reason)))
            .collect();
        (ips, cidrs)
    }

    /// Reload the synced blocklists: `blocked_ips.json` in
    /// `security.blocklist_dir` (the database's list), and each of
    /// `security.blocklist_files` (another source's, such as a fleet's shared
    /// bans).
    ///
    /// Every list is a JSON array of `{"ip", "expires_at"}`, an address or a
    /// CIDR. Their union is the set of `DatabaseSync` blocks: an entry is added,
    /// an entry already held takes the list's expiry (a ban the source extended
    /// is extended here), and a `DatabaseSync` block no list names any more is
    /// released. A list that exists but cannot be read or parsed leaves every
    /// block as it is this round, so a torn or unreadable file never releases a
    /// ban; a list that does not exist names nothing.
    pub fn reload_blocklist_from_files(&self) {
        self.reload_shared_egress();
        let (main, extra) = {
            let c = self.config.read();
            (
                c.blocklist_dir.join("blocked_ips.json"),
                c.blocklist_files.clone(),
            )
        };
        let mut entries = Vec::new();
        let mut any = false;
        for path in std::iter::once(&main).chain(extra.iter()) {
            if !path.exists() {
                continue;
            }
            any = true;
            match read_blocklist_file(path) {
                Some(list) => entries.extend(list),
                None => {
                    // Added, never released, until every list reads again
                    self.apply_blocklist(entries, false);
                    return;
                }
            }
        }
        if any {
            self.apply_blocklist(entries, true);
        }
    }

    /// Read `security.shared_egress_file` into the shared egress networks: a
    /// file that cannot be read or parsed keeps those last read, and none
    /// configured or none on disk holds none.
    fn reload_shared_egress(&self) {
        let (path, status_file) = {
            let c = self.config.read();
            (
                c.shared_egress_file.clone(),
                c.shared_egress_status_file.clone(),
            )
        };
        let held = self.shared_egress.load_full();
        let meta = path.as_ref().and_then(|p| std::fs::metadata(p).ok());
        match (path, meta) {
            (Some(path), Some(meta)) => {
                let modified = meta.modified().ok();
                // The file as it was read last: nothing to read again
                let unchanged = held.file.as_ref() == Some(&path)
                    && held.file_modified == modified
                    && held.file_len == meta.len()
                    && held.failed.is_none()
                    && held.loaded_at.is_some();
                if !unchanged {
                    let now = std::time::SystemTime::now();
                    match read_shared_egress_file(&path) {
                        Ok((nets, skipped, sha256)) => {
                            info!(
                                "Shared egress networks: {} from {} ({} skipped, sha256 {})",
                                nets.len(),
                                path.display(),
                                skipped,
                                sha256.get(..16).unwrap_or(&sha256)
                            );
                            self.shared_egress.store(Arc::new(SharedEgress {
                                nets,
                                file: Some(path),
                                skipped,
                                sha256: Some(sha256),
                                file_modified: modified,
                                file_len: meta.len(),
                                loaded_at: Some(now),
                                failed: None,
                            }));
                        }
                        Err(why) => {
                            warn!(
                                "Shared egress networks {} unreadable ({}): those last read are kept",
                                path.display(),
                                why
                            );
                            let mut kept = (*held).clone();
                            kept.failed = Some((now, why));
                            self.shared_egress.store(Arc::new(kept));
                        }
                    }
                }
            }
            // None configured, or none on disk: none held
            (path, _) => {
                if held.file != path || !held.nets.is_empty() || held.loaded_at.is_some() {
                    self.shared_egress.store(Arc::new(SharedEgress {
                        file: path,
                        ..SharedEgress::default()
                    }));
                }
            }
        }
        self.write_shared_egress_status(status_file.as_deref());
    }

    /// Write what is held of the shared egress networks to `path` where it
    /// has changed since last written, or the file is gone (atomically: a
    /// reader never sees half of it).
    fn write_shared_egress_status(&self, path: Option<&std::path::Path>) {
        let Some(path) = path else {
            return;
        };
        let status = self.shared_egress.load().status().to_string();
        let mut written = self.shared_egress_written.lock();
        if written.as_deref() == Some(status.as_str()) && path.exists() {
            return;
        }
        let tmp = path.with_extension("json.tmp");
        // Read by others (a fleet's endpoint): its mode is said, not the
        // umask's
        match std::fs::write(&tmp, format!("{status}\n"))
            .and_then(|()| crate::crawler_verify::readable_by_all(&tmp))
            .and_then(|()| std::fs::rename(&tmp, path))
        {
            Ok(()) => *written = Some(status),
            Err(e) => warn!("Shared egress status {} not written: {}", path.display(), e),
        }
    }

    /// The shared egress `ip` is in (`security.shared_egress_file`), if any.
    pub fn shared_egress_of(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.shared_egress
            .load()
            .nets
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, what)| Arc::clone(what))
    }

    /// Hold `entries` as `DatabaseSync` blocks; with `reconcile`, release the
    /// `DatabaseSync` blocks they do not name.
    fn apply_blocklist(&self, entries: Vec<BlocklistEntry>, reconcile: bool) {
        let mut loaded = 0;
        let mut present_ips: HashSet<IpAddr> = HashSet::new();
        let mut present_nets: HashSet<IpNet> = HashSet::new();
        let mut fingerprints: HashMap<String, Vec<(Option<IpNet>, Option<Instant>)>> =
            HashMap::new();
        for entry in entries {
            // Calculate expiration from the expires_at field (shared logic)
            let expires_at = entry.expires_at.as_ref().and_then(|exp| {
                exp.parse::<jiff::Timestamp>().ok().and_then(|exp| {
                    let left = exp.duration_since(jiff::Timestamp::now());
                    if left.is_positive() {
                        let duration = Duration::try_from(left).unwrap_or(Duration::from_hours(1));
                        Some(Instant::now() + duration)
                    } else {
                        None // Already expired
                    }
                })
            });
            // Skip entries that are already expired
            if entry.expires_at.is_some() && expires_at.is_none() {
                continue;
            }
            if let Some(ja4) = entry.ja4.as_deref() {
                let ja4 = ja4.trim().to_ascii_lowercase();
                let net = match entry.ip.as_deref() {
                    None => None,
                    Some(ip) if ip.contains('/') => match ip.parse::<IpNet>() {
                        Ok(net) => Some(net),
                        Err(_) => continue,
                    },
                    Some(ip) => match ip.parse::<IpAddr>() {
                        Ok(ip) => Some(IpNet::from(ip)),
                        Err(_) => continue,
                    },
                };
                if is_ja4(&ja4) {
                    fingerprints.entry(ja4).or_default().push((net, expires_at));
                }
                continue;
            }
            let Some(entry_ip) = entry.ip.as_deref() else {
                continue;
            };
            let block_info = BlockedIpInfo {
                blocked_at: Instant::now(),
                expires_at,
                reason: BlockReason::DatabaseSync,
                block_count: 1,
            };
            // An entry held from an earlier round takes this round's expiry
            // when the lists first name it (a source extended or shortened
            // the ban); named again by another list, the later expiry holds
            let merge = |held: &mut BlockedIpInfo, again: bool| {
                if matches!(held.reason, BlockReason::DatabaseSync) {
                    held.expires_at = if again {
                        later(held.expires_at, expires_at)
                    } else {
                        expires_at
                    };
                }
            };
            if entry_ip.contains('/') {
                // A CIDR entry blocks its whole subnet
                if let Ok(net) = entry_ip.parse::<IpNet>() {
                    let again = !present_nets.insert(net);
                    let mut cidrs = self.blocked_cidrs.write();
                    match cidrs.iter_mut().find(|(n, _)| n == &net) {
                        Some((_, held)) => merge(held, again),
                        None => {
                            cidrs.push((net, block_info));
                            loaded += 1;
                        }
                    }
                }
            } else if let Ok(ip) = entry_ip.parse::<IpAddr>() {
                // Recorded as present before anything else, or the reconcile
                // below would drop the very entries this sync reaffirmed
                let again = !present_ips.insert(ip);
                match self.blocked_ips.get_mut(&ip) {
                    Some(mut held) => merge(held.value_mut(), again),
                    None => {
                        self.blocked_ips.insert(ip, block_info);
                        loaded += 1;
                    }
                }
            }
        }
        if loaded > 0 {
            info!(
                "Loaded {} blocked IPs/CIDRs from the synced blocklists",
                loaded
            );
        }
        // Fingerprint bans are the lists' alone: held as the lists give them
        // (added to, while a list does not read)
        if !reconcile {
            for (ja4, bans) in fingerprints {
                self.synced_ja4.entry(ja4).or_default().extend(bans);
            }
            return;
        }
        self.synced_ja4
            .retain(|ja4, _| fingerprints.contains_key(ja4));
        for (ja4, bans) in fingerprints {
            self.synced_ja4.insert(ja4, bans);
        }
        // Reconcile: drop synced blocks no list names any more. Without this
        // the reload only ever ADDED, so clearing a row in security_blocklist
        // (or clicking unblock in the threat dashboard) left the live block in
        // place until it expired or the proxy restarted. Only DatabaseSync
        // entries are touched: blocks the proxy raised itself (rate limits,
        // WAF, config `Manual`) are not managed by the lists and must survive.
        // Reconcile remote mesh blocks with durable store sync: the durable store wins.
        // Any IP present in the store supersedes ephemeral remote entries, and any
        // DatabaseSync IP dropped during reconcile is also evicted from remote_blocked_ips.
        for ip in &present_ips {
            if let Some((_, origins)) = self.remote_blocked_ips.remove(ip) {
                self.decrement_remote_block_counts_for_map(origins);
            }
        }
        let mut dropped = 0;
        let mut evicted_ips = Vec::new();
        self.blocked_ips.retain(|ip, info| {
            let stale =
                matches!(info.reason, BlockReason::DatabaseSync) && !present_ips.contains(ip);
            if stale {
                dropped += 1;
                evicted_ips.push(*ip);
            }
            !stale
        });
        for ip in evicted_ips {
            if let Some((_, origins)) = self.remote_blocked_ips.remove(&ip) {
                self.decrement_remote_block_counts_for_map(origins);
            }
        }
        {
            let mut cidrs = self.blocked_cidrs.write();
            cidrs.retain(|(net, info)| {
                let stale =
                    matches!(info.reason, BlockReason::DatabaseSync) && !present_nets.contains(net);
                if stale {
                    dropped += 1;
                }
                !stale
            });
        }
        if dropped > 0 {
            info!(
                "Released {} blocked IPs/CIDRs no longer present in the synced blocklists",
                dropped
            );
        }
    }

    /// Increment connection count for IP
    /// The WAF invocation, in one place.
    ///
    /// Called by [`Self::evaluate`] for headers/path/query and by
    /// [`Self::inspect_body`] once a body has been buffered. Keeping it a
    /// single function is the point: the header pass and the body pass used to
    /// build their own `WafRequest`, which is how the two drifted apart on
    /// skip_bot_ua handling.
    /// Attach an audit logger.
    ///
    /// A builder rather than a `new` parameter so the five existing
    /// construction sites — and any future one that has no logger to hand —
    /// stay unchanged.
    #[must_use]
    pub fn with_audit_logger(mut self, logger: Arc<AuditLogger>) -> Self {
        self.audit_logger = Some(logger);
        self
    }

    fn run_waf(
        &self,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
        is_pentest: bool,
    ) -> SecurityDecision {
        match self.waf().filter(|_| policy.waf_enabled != Some(false)) {
            Some(waf) => self.act_on(
                self.refuted_name(&waf, view, policy, is_pentest)
                    .unwrap_or_else(|| waf.inspect(&self.waf_request(view, policy, is_pentest))),
                view,
                is_pentest,
            ),
            None => {
                self.note_identity(view, "allowed");
                SecurityDecision::Allow
            }
        }
    }

    /// [`Self::run_waf`] over a request's head (see [`Self::evaluate_head`]).
    fn run_waf_head(
        &self,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
        is_pentest: bool,
    ) -> (SecurityDecision, Option<PendingWaf>) {
        let Some(waf) = self.waf().filter(|_| policy.waf_enabled != Some(false)) else {
            self.note_identity(view, "allowed");
            return (SecurityDecision::Allow, None);
        };
        // A name its operator refutes needs no body to decide on
        if let Some(verdict) = self.refuted_name(&waf, view, policy, is_pentest) {
            return (self.act_on(verdict, view, is_pentest), None);
        }
        let waf_req = self.waf_request(view, policy, is_pentest);
        match waf.inspect_head(&waf_req) {
            crate::waf::HeadVerdict::Decided(verdict) => {
                (self.act_on(verdict, view, is_pentest), None)
            }
            crate::waf::HeadVerdict::Pending(head) => (
                SecurityDecision::Allow,
                Some(PendingWaf {
                    engine: waf,
                    head: Some(head),
                    is_pentest,
                    ip: view.ip,
                    path: view.path.into(),
                    ja4: view
                        .headers
                        .get("x-ja4-hash")
                        .and_then(|v| v.to_str().ok())
                        .map(Into::into),
                    facts: self.facts(view),
                    audit: self.audit_logger.clone(),
                }),
            ),
        }
    }

    /// The WAF's view of a request under `policy`.
    fn waf_request<'a>(
        &self,
        view: &SecurityRequestView<'a>,
        policy: &'a RequestPolicy,
        is_pentest: bool,
    ) -> WafRequest<'a> {
        // `x-health-check-bypass: 1` used to skip these rules for anyone
        // who sent it -- a scanner could add the header and walk past every
        // bad-bot user-agent rule. Our own checks come from the addresses
        // in pentest_bypass_ips, which `is_pentest` covers.
        let skip_bot_ua = self.scanner_ua_exempt.load().is_match(view.path)
            || policy.skip_bot_blocking
            // pentest_bypass_ips covers the authorized red-team host plus this
            // server's own egress and loopback. Those addresses run curl-driven
            // self-checks that carry no browser User-Agent, so without this the
            // bad-bot-UA rules 403'd our own monitoring — the bypass list only
            // suppressed the auto-block counter below, never the Block verdict.
            || is_pentest
            // A crawler operator's own address (a published range, or proven
            // by a request that named the crawler): search engines render
            // pages in headless browsers whose User-Agent names no crawler.
            // Only these identity rules are skipped; attack inspection is not.
            || self.crawler_verifier.load_full().verified_address(view.ip);

        WafRequest {
            method: view.method,
            path: view.path,
            query: view.query,
            headers: view.headers,
            body: view.body,
            skip_bot_ua_check: skip_bot_ua,
            generic_client_allowed: generic_client_allowed(policy, view.headers)
                || self.programmatic_client_paths.load().is_match(view.path),
            mode_override: policy.waf_mode.as_deref(),
            version: view.version,
            authority: view.authority,
        }
    }

    /// The WAF's verdict on a request whose AI crawler name its operator's own
    /// published list or DNS refutes (`ai-crawler-spoof:<family>`): the
    /// request lies about who sends it, so it is refused under that rule as
    /// any other WAF block is, logged, audited and counted, and answered with
    /// a decoy where it asked for a secrets file. `None` where the name is
    /// not refuted, where the route's WAF only detects (the name is then
    /// recorded and the request let through), for a pentest source, or with
    /// `refuse_refuted_crawler_names` off. A client on the person's own
    /// machine has no refuted name: its claim is unverifiable
    /// (crawler_verify `CLIENT_TOKENS`).
    fn refuted_name(
        &self,
        waf: &WafEngine,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
        is_pentest: bool,
    ) -> Option<WafVerdict> {
        if is_pentest || !self.config.read().refuse_refuted_crawler_names {
            return None;
        }
        let block_mode = policy
            .waf_mode
            .as_deref()
            .map_or_else(|| waf.config().mode == "block", |m| m == "block");
        if !block_mode {
            return None;
        }
        let rule = self
            .identity_signals(view)
            .into_iter()
            .find(|s| s.starts_with("ai-crawler-spoof:"))?;
        Some(WafVerdict::Block {
            rule,
            severity: crate::waf::Severity::High,
            score: waf.config().anomaly_threshold.max(1),
            matched: 1,
            location: "header:user-agent".to_string(),
            audit: true,
        })
    }

    /// Log, audit and count a WAF verdict, and turn it into the request's
    /// decision. A block raises the source's suspicious-pattern count, which
    /// blocks it at `auto_block_threshold`, unless it is a pentest source.
    fn act_on(
        &self,
        verdict: WafVerdict,
        view: &SecurityRequestView<'_>,
        is_pentest: bool,
    ) -> SecurityDecision {
        let ja4 = view.headers.get("x-ja4-hash").and_then(|v| v.to_str().ok());
        let facts = self.facts(view);
        // A request the WAF lets through that carries an attack aimed at a
        // model (a prompt injection) or wears a name not its own, recorded on
        // its own; a refused one's record is its WAF verdict, which carries
        // the same signals. A name worn is a standing signal: once an hour.
        if matches!(verdict, WafVerdict::Allow) && !is_pentest {
            let attacks: Vec<&String> = facts
                .ai
                .iter()
                .filter(|s| crate::ai_signals::is_attack_signal(s))
                .collect();
            let standing = |s: &str| s.starts_with("ai-crawler-spoof:");
            let record = attacks.iter().any(|s| !standing(s))
                || attacks
                    .iter()
                    .filter(|s| standing(s))
                    // Each marked as seen: no short circuit
                    .filter(|s| self.first_sighting(view.ip, s))
                    .count()
                    > 0;
            if record {
                if let Some(audit) = &self.audit_logger {
                    audit.log(crate::audit_logger::AuditEvent::AiSignal {
                        ip: view.ip.to_string(),
                        path: view.path.to_string(),
                        ja4: ja4.map(str::to_string),
                        facts: facts.clone(),
                        detail: Some(serde_json::json!({ "outcome": "allowed" })),
                    });
                }
            }
        }
        // A refused request for a secrets file, answered with a decoy
        let decoy = match &verdict {
            WafVerdict::Block { .. } if !is_pentest && self.decoys_on() => {
                crate::ai_signals::decoy_kind(view.path)
            }
            _ => None,
        };
        let decoy_facts = decoy.map(|_| facts.clone());
        report_waf_verdict(
            &verdict,
            view.ip,
            view.path,
            ja4,
            facts,
            self.audit_logger.as_ref(),
        );
        let WafVerdict::Block { rule, .. } = verdict else {
            return SecurityDecision::Allow;
        };
        let decided = match (decoy, decoy_facts) {
            (Some(kind), Some(facts)) => {
                let token = crate::ai_signals::issue_token();
                let host = if facts.host.is_empty() {
                    "localhost"
                } else {
                    facts.host.as_str()
                };
                let (content_type, body) = crate::ai_signals::render_decoy(kind, host, &token);
                info!(
                    "decoy {} served to {} for {} (canary {})",
                    kind.as_str(),
                    view.ip,
                    view.path,
                    token
                );
                if let Some(audit) = &self.audit_logger {
                    audit.log(crate::audit_logger::AuditEvent::CanaryIssued {
                        ip: view.ip.to_string(),
                        path: view.path.to_string(),
                        kind: kind.as_str().to_string(),
                        token,
                        ja4: ja4.map(str::to_string),
                        facts,
                        detail: Some(
                            serde_json::json!({ "link": crate::ai_signals::LINK_COMPOSED }),
                        ),
                    });
                }
                SecurityDecision::Decoy { content_type, body }
            }
            _ => SecurityDecision::WafBlock { rule },
        };
        if !is_pentest {
            let (auto_block_threshold, auto_block_duration_secs) = {
                let c = self.config.read();
                (c.auto_block_threshold, c.auto_block_duration_secs)
            };
            if let Some(mut counter) = self.request_counter(view.ip) {
                counter.suspicious_patterns += 1;
                if counter.suspicious_patterns >= auto_block_threshold {
                    drop(counter);
                    self.block_ip(
                        view.ip,
                        BlockReason::TooManyErrors,
                        Some(Duration::from_secs(auto_block_duration_secs)),
                    );
                }
            }
        }
        decided
    }

    /// Whether refused secrets probes are answered with decoys (`[waf] decoys`).
    fn decoys_on(&self) -> bool {
        self.waf().is_some_and(|waf| waf.config().decoys)
    }

    /// Whether `signal` is the first for `ip` this hour: a standing signal
    /// is recorded once an hour, not on each request.
    fn first_sighting(&self, ip: IpAddr, signal: &str) -> bool {
        let key = (ip, signal.to_string());
        let now = Instant::now();
        match self.ai_sightings.get(&key).map(|at| *at) {
            Some(at) if now.duration_since(at) < AI_SIGHTING_INTERVAL => false,
            _ => {
                if self.ai_sightings.len() > MAX_TRACKED_IPS {
                    self.ai_sightings
                        .retain(|_, at| now.duration_since(*at) < AI_SIGHTING_INTERVAL);
                }
                self.ai_sightings.insert(key, now);
                true
            }
        }
    }

    /// Record a standing AI signal for a request, once an hour per address.
    fn record_ai_sighting(
        &self,
        view: &SecurityRequestView<'_>,
        signal: String,
        detail: Option<serde_json::Value>,
    ) {
        if !self.first_sighting(view.ip, &signal) {
            return;
        }
        info!("AI signal {} from {} at {}", signal, view.ip, view.path);
        if let Some(audit) = &self.audit_logger {
            let mut facts = request_facts(view);
            facts.ai = vec![signal];
            audit.log(crate::audit_logger::AuditEvent::AiSignal {
                ip: view.ip.to_string(),
                path: view.path.to_string(),
                ja4: view
                    .headers
                    .get("x-ja4-hash")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
                facts,
                detail,
            });
        }
    }

    /// The edge's AI checks that come before any refusal: a decoy's token
    /// coming back (recorded whatever then happens to the request, a blocked
    /// address's above all: following the link is what proves a model read
    /// the decoy), and a signed agent's signature, checked. The decision
    /// when the request is a canary link that is still to be answered.
    fn ai_checks(&self, view: &SecurityRequestView<'_>) -> Option<SecurityDecision> {
        let mut answer = None;
        if let Some((token, how)) =
            crate::ai_signals::tripped_token(view.path, view.query, view.headers, view.body)
        {
            warn!(
                "canary {} tripped by {} ({}) at {}",
                token, view.ip, how, view.path
            );
            if let Some(audit) = &self.audit_logger {
                audit.log(crate::audit_logger::AuditEvent::CanaryTripped {
                    ip: view.ip.to_string(),
                    path: view.path.to_string(),
                    token,
                    how: how.to_string(),
                    ja4: view
                        .headers
                        .get("x-ja4-hash")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                    facts: request_facts(view),
                });
            }
            if how == "link" && self.decoys_on() && self.is_blocked(&view.ip).is_none() {
                let (content_type, body) = crate::ai_signals::canary_link_answer();
                answer = Some(SecurityDecision::Decoy { content_type, body });
            }
        }
        // Web Bot Auth, over the request as it was sent: its path before
        // lowercasing, its authority as the client gave it (normalized there)
        let authority = view.authority.unwrap_or_else(|| {
            view.headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        });
        let parts = crate::web_bot_auth::RequestParts {
            method: view.method,
            scheme: "https",
            authority,
            path: view.raw_path.unwrap_or(view.path),
            query: Some(view.query).filter(|q| !q.is_empty()),
            headers: view.headers,
        };
        for parsed in crate::web_bot_auth::parse(&parts) {
            match parsed {
                Err(unreadable) => {
                    self.record_ai_sighting(
                        view,
                        unreadable.signal(),
                        serde_json::to_value(&unreadable.detail).ok(),
                    );
                }
                Ok(req) => {
                    let probe = format!("bot-auth:{}", req.identity);
                    if self.first_sighting(view.ip, &probe) {
                        let audit = self.audit_logger.clone();
                        let (ip, path) = (view.ip.to_string(), view.path.to_string());
                        let ja4 = view
                            .headers
                            .get("x-ja4-hash")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let mut facts = request_facts(view);
                        self.bot_auth.check(
                            req,
                            Box::new(move |signal, detail| {
                                info!("Web Bot Auth {} for {} at {}", signal, ip, path);
                                if let Some(audit) = audit {
                                    facts.ai = vec![signal];
                                    audit.log(crate::audit_logger::AuditEvent::AiSignal {
                                        ip,
                                        path,
                                        ja4,
                                        facts,
                                        detail: serde_json::to_value(&detail).ok(),
                                    });
                                }
                            }),
                        );
                    }
                }
            }
        }
        answer
    }

    /// The identity a request that names an AI crawler has at the edge: its
    /// operator's published addresses or DNS confirm the name
    /// (`crawler-verified:<family>`) or refute it (`ai-crawler-spoof:<family>`);
    /// a name that cannot be checked now gives neither.
    fn identity_signals(&self, view: &SecurityRequestView<'_>) -> Vec<String> {
        let ua = view
            .headers
            .get(hyper::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let families: Vec<String> = crate::ai_signals::ua_signals(ua)
            .into_iter()
            .filter_map(|s| s.strip_prefix("ua-ai-crawler:").map(str::to_string))
            .collect();
        if families.is_empty() {
            return Vec::new();
        }
        let prefix = match self
            .crawler_verifier
            .load_full()
            .classify(view.ip, Some(ua))
        {
            CrawlerVerdict::Verified => "crawler-verified",
            CrawlerVerdict::Rejected => "ai-crawler-spoof",
            _ => return Vec::new(),
        };
        families
            .into_iter()
            .map(|family| format!("{prefix}:{family}"))
            .collect()
    }

    /// A request's facts for a WAF record: [`request_facts`] with its
    /// identity at the edge, so a refused request's record says whose name
    /// it wore and whether that was so.
    fn facts(&self, view: &SecurityRequestView<'_>) -> crate::audit_logger::RequestFacts {
        let mut facts = request_facts(view);
        for signal in self.identity_signals(view) {
            if !facts.ai.contains(&signal) {
                facts.ai.push(signal);
            }
        }
        facts
    }

    /// An AI crawler's name worn from an address not its operator's, on a
    /// request no WAF verdict records (refused before the WAF, or with no
    /// WAF on its route): recorded on its own, once an hour, with what
    /// became of the request.
    fn note_identity(&self, view: &SecurityRequestView<'_>, outcome: &'static str) {
        for signal in self
            .identity_signals(view)
            .into_iter()
            .filter(|s| s.starts_with("ai-crawler-spoof:"))
        {
            self.record_ai_sighting(
                view,
                signal,
                Some(serde_json::json!({ "outcome": outcome })),
            );
        }
    }

    /// The WAF's verdict on a request whose head [`Self::evaluate_head`]
    /// left pending, now that its body (`view.body`) is in hand: the body is
    /// read and added to what the head scored. A long body
    /// ([`WafEngine::body_scan_is_long`]) is read with the worker handed to the
    /// runtime's other tasks (see [`Self::inspect_body`]).
    pub fn inspect_rest(
        &self,
        mut pending: PendingWaf,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
    ) -> SecurityDecision {
        let Some(head) = pending.head.take() else {
            return SecurityDecision::Allow;
        };
        let (engine, is_pentest) = (Arc::clone(&pending.engine), pending.is_pentest);
        let req = self.waf_request(view, policy, is_pentest);
        let long = view
            .body
            .is_some_and(|body| engine.body_scan_is_long(body.len()));
        let verdict = if long && on_multi_thread_runtime() {
            tokio::task::block_in_place(|| engine.inspect_rest(head, &req))
        } else {
            engine.inspect_rest(head, &req)
        };
        self.act_on(verdict, view, is_pentest)
    }

    /// The WAF's verdict on a request whose head was left pending and whose
    /// body is not read (it had none, or the route reads none): the head's
    /// assessment as it stands, counted and logged once.
    pub fn finish_waf(
        &self,
        pending: PendingWaf,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
    ) -> SecurityDecision {
        let without_body = SecurityRequestView {
            body: None,
            ..*view
        };
        self.inspect_rest(pending, &without_body, policy)
    }

    /// WAF inspection for a request whose body has been buffered.
    ///
    /// Only the WAF runs: the rate limiters and blocklist already saw this
    /// request during [`Self::evaluate`], and charging them twice for one
    /// request would halve every configured limit.
    ///
    /// The WAF reads a whole body: a long one
    /// ([`WafEngine::body_scan_is_long`]: over [`LONG_BODY_SCAN`](crate::waf::LONG_BODY_SCAN), or less
    /// where CRS reads it) is read with its worker thread handed over to the
    /// runtime's other tasks for the length of it, so the connections that
    /// worker serves are not held while it reads.
    pub fn inspect_body(
        &self,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
        is_pentest: bool,
    ) -> SecurityDecision {
        let long = view.body.is_some_and(|body| {
            self.waf()
                .is_some_and(|waf| waf.body_scan_is_long(body.len()))
        });
        if long && on_multi_thread_runtime() {
            tokio::task::block_in_place(|| self.run_waf(view, policy, is_pentest))
        } else {
            self.run_waf(view, policy, is_pentest)
        }
    }

    /// Run every transport-independent security rule against a request.
    ///
    /// This is the single implementation of the proxy's request-security policy.
    /// It exists because there used to be two — the HTTP/3 handler carried its
    /// own copy, which silently omitted the WAF entirely, so every rule could be
    /// bypassed by connecting over QUIC. Two copies of a policy drift; this one
    /// cannot, because both transports call it.
    ///
    /// Returns a verdict rather than a response so each transport can render it
    /// in its own type. Side effects that belong to the rules themselves (adding
    /// an IP to the blocklist, incrementing the suspicious-pattern counter) do
    /// happen here — they are part of the decision, not part of the rendering.
    pub fn evaluate(
        &self,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
    ) -> SecurityDecision {
        match self.checks_before_waf(view, policy) {
            Err(decided) => {
                if !matches!(decided, SecurityDecision::Allow) {
                    self.note_identity(view, "refused");
                }
                decided
            }
            Ok(is_pentest) => self.run_waf(view, policy, is_pentest),
        }
    }

    /// [`Self::evaluate`] for a request whose body is still to come: the WAF
    /// reads its head now, and what it made of it is returned to be completed
    /// with the body ([`Self::inspect_rest`]) or without one
    /// ([`Self::finish_waf`]). The request is assessed, counted and logged
    /// once, with its head and body scored together.
    pub fn evaluate_head(
        &self,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
    ) -> (SecurityDecision, Option<PendingWaf>) {
        match self.checks_before_waf(view, policy) {
            Err(decided) => {
                if !matches!(decided, SecurityDecision::Allow) {
                    self.note_identity(view, "refused");
                }
                (decided, None)
            }
            Ok(is_pentest) => self.run_waf_head(view, policy, is_pentest),
        }
    }

    /// The answer to a request for one of the challenge's resources or its
    /// pass address, when the challenge is on; `None` for any other request.
    fn challenge_endpoint(&self, view: &SecurityRequestView<'_>) -> Option<SecurityDecision> {
        use crate::challenge::{Endpoint, Refusal, Solution};
        let endpoint = Endpoint::of(view.path)?;
        if !matches!(view.method, "GET" | "HEAD") {
            return None;
        }
        let config = self.config.read().challenge.clone();
        if !config.enabled {
            return None;
        }
        if let Some((content_type, body)) = endpoint.asset() {
            return Some(SecurityDecision::ChallengeAsset { content_type, body });
        }
        let now = crate::challenge::now();
        let outcome = Solution::from_query(view.query)
            .ok_or(Refusal::Malformed)
            .and_then(|(solution, back)| {
                self.challenger
                    .redeem(&config, &solution, view.ip, now)
                    .map(|()| back)
            });
        let ip = view.ip.to_string();
        Some(match outcome {
            Ok(location) => {
                info!("challenge solved by {ip}");
                if let Some(audit) = &self.audit_logger {
                    audit.log(crate::audit_logger::AuditEvent::ChallengePassed { ip });
                }
                let pass = self.challenger.pass(&config, view.ip, view.headers, now);
                SecurityDecision::ChallengePassed {
                    cookie: crate::challenge::pass_cookie(&pass, &config),
                    location,
                }
            }
            Err(reason) => {
                warn!("challenge solution from {ip} refused: {reason}");
                if let Some(audit) = &self.audit_logger {
                    audit.log(crate::audit_logger::AuditEvent::ChallengeFailed {
                        ip,
                        reason: reason.to_string(),
                    });
                }
                SecurityDecision::ChallengeFailed { reason }
            }
        })
    }

    /// Count the request by country and declared body (traffic_shape.rs).
    fn note_traffic(&self, view: &SecurityRequestView<'_>) {
        #[cfg(feature = "geoip")]
        if let Some(db) = self.geoip_db.load_full() {
            self.traffic.note_country(db.country(view.ip));
        }
        if let Some(bytes) = view
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&n| n > 0)
        {
            self.traffic.note_body(bytes);
        }
    }

    /// What the challenge makes of a request: through on a pass, the
    /// interstitial for a page load without one, `None` when the challenge
    /// is off or the request is not a page load.
    fn challenge_verdict(&self, view: &SecurityRequestView<'_>) -> Option<ChallengeVerdict> {
        let config = self.config.read().challenge.clone();
        if !config.enabled {
            return None;
        }
        let now = crate::challenge::now();
        if self
            .challenger
            .has_pass(&config, view.ip, view.headers, now)
        {
            return Some(ChallengeVerdict::Pass);
        }
        if !crate::challenge::is_navigation(view.method, view.headers) {
            return None;
        }
        let issued = self.challenger.issue(&config, view.ip, now);
        let language = view
            .headers
            .get(http::header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok());
        let translation = crate::challenge::negotiate(language, &config.translations);
        Some(ChallengeVerdict::Ask(crate::challenge::page(
            &issued,
            translation,
        )))
    }

    /// Every rule of [`Self::evaluate`] but the WAF: `Err` with the decision
    /// when one of them decides the request (a trusted source is allowed
    /// here, before the WAF), else `Ok` with whether the source is one of
    /// `pentest_bypass_ips`.
    fn checks_before_waf(
        &self,
        view: &SecurityRequestView<'_>,
        policy: &RequestPolicy,
    ) -> Result<bool, SecurityDecision> {
        let ip = view.ip;

        // The challenge's own resources and pass address, to anyone, a
        // blocked address above all: solving it is how a page load from one
        // gets through.
        if let Some(decided) = self.challenge_endpoint(view) {
            return Err(decided);
        }

        // Trusted sources skip everything, as they do on both paths today.
        if self.is_trusted(&ip) {
            return Err(SecurityDecision::Allow);
        }
        self.note_traffic(view);

        // A decoy's token coming back, and a signed agent's signature: both
        // recorded before anything below can refuse the request
        if let Some(answer) = self.ai_checks(view) {
            return Err(answer);
        }

        let (auto_block_threshold, auto_block_duration_secs, max_header_size, dos_protection) = {
            let c = self.config.read();
            (
                c.auto_block_threshold,
                c.auto_block_duration_secs,
                c.max_header_size,
                c.dos_protection,
            )
        };

        // Pentest sources are inspected but never rate-limited or auto-banned:
        // they send attack payloads by design and must get a 403 without being
        // banned mid-run.
        let is_pentest = {
            let c = self.config.read();
            crate::config::ip_list_contains(&c.pentest_bypass_ips, &ip)
        };

        // Search-engine crawlers, verified by their operators' published address
        // ranges or, failing those, forward-confirmed reverse DNS.
        //
        // Verified  -> exempt from the rate limiters entirely. A render burst is
        //              normal crawler behaviour, not abuse.
        // Pending   -> the DNS check has not returned yet. Still rate-limited
        //              (a 429 is retryable and crawlers honour it), but never
        //              auto-banned, so an unproven claim cannot cost a genuine
        //              crawler a 300s blackout on a burst it will never repeat.
        // Rejected  -> a spoofed User-Agent: ordinary traffic to the limiters,
        //              and refused where the WAF blocks
        //              (`refuse_refuted_crawler_names`, Self::refuted_name).
        //
        // WAF, GeoIP and the blocklist all still apply: this exempts a client
        // from volumetric limits only, never from attack inspection.
        let crawler = self.crawler_verifier.load_full().classify(
            ip,
            view.headers
                .get(hyper::header::USER_AGENT)
                .and_then(|v| v.to_str().ok()),
        );
        let is_verified_crawler = crawler == CrawlerVerdict::Verified;
        let skip_auto_block = is_verified_crawler || crawler == CrawlerVerdict::Pending;
        // An AI crawler's name from an address that is not its operator's is
        // recorded with the request's WAF verdict (`Self::facts`), or on its
        // own where no verdict will be (`Self::note_identity`)

        // 1. Blocklist
        //
        // A pentest source must not be denied by an *automatic* block: the
        // contract above is that it gets inspected and refused per-request, never
        // banned mid-run. Without this, any auto-ban already on the list (or one
        // added by a path that predates the bypass) locked the address out for
        // the whole block duration despite the bypass. A deliberate operator
        // block still stands — Manual, DatabaseSync and GeoBlocked are decisions,
        // not heuristics.
        //
        // An error page is what these two refusals send a visitor to, so it is
        // served to a blocked address as well (`RequestPolicy::error_page`).
        if let Some(info) = self.is_blocked(&ip).filter(|_| !policy.error_page) {
            let automatic = matches!(
                info.reason,
                BlockReason::RateLimitExceeded
                    | BlockReason::ConnectionLimitExceeded
                    | BlockReason::TooManyErrors
                    | BlockReason::SuspiciousFingerprint
            );
            if !(automatic && is_pentest) {
                // A block a heuristic made is a guess: with the challenge on, a
                // page load gets the interstitial instead, and a browser that
                // solved it gets through. An operator's or the database's block
                // stands whatever the browser has solved.
                match automatic.then(|| self.challenge_verdict(view)).flatten() {
                    Some(ChallengeVerdict::Pass) => {}
                    Some(ChallengeVerdict::Ask(page)) => {
                        return Err(SecurityDecision::Challenge { page });
                    }
                    None => return Err(SecurityDecision::Blocked(info)),
                }
            }
        }

        // 1b. Synced fingerprint bans (a fleet's: `blocklist_files`). They name
        // a tool, which others may use too, so neither a verified crawler (its
        // claimed name or its operator's address) nor an authorised test
        // source is refused by one.
        if !policy.error_page && !is_pentest && !is_verified_crawler {
            if let Some(ja4) = view.headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()) {
                if let Some(info) = self.ja4_ban(ip, ja4) {
                    if !self.crawler_verifier.load_full().verified_address(ip) {
                        return Err(SecurityDecision::Blocked(info));
                    }
                }
            }
        }

        // A route that asks every page load for a pass. A verified search
        // engine is not asked: it cannot solve one, and an index is the point
        // of most pages such a route guards.
        if policy.challenge && !is_pentest && !is_verified_crawler {
            if let Some(ChallengeVerdict::Ask(page)) = self.challenge_verdict(view) {
                return Err(SecurityDecision::Challenge { page });
            }
        }

        // 2. Per-route JA3 allowlist. A request with no captured fingerprint
        // cannot satisfy the list, so it is refused: an allowlist that fails
        // open is not an allowlist.
        if let Some(ref allowed) = policy.allowed_ja3 {
            let presented = view.headers.get("x-ja3-hash").and_then(|v| v.to_str().ok());
            if !presented.is_some_and(|h| allowed.iter().any(|a| a == h)) {
                warn!(
                    "JA3 allowlist rejected {} on {} (fingerprint: {})",
                    ip,
                    view.path,
                    presented.unwrap_or("none captured")
                );
                return Err(SecurityDecision::FingerprintRejected);
            }
        }
        if let Some(ref allowed) = policy.allowed_ja4 {
            let presented = view.headers.get("x-ja4-hash").and_then(|v| v.to_str().ok());
            if !presented.is_some_and(|h| allowed.iter().any(|a| a == h)) {
                warn!(
                    "JA4 allowlist rejected {} on {} (fingerprint: {})",
                    ip,
                    view.path,
                    presented.unwrap_or("none captured")
                );
                return Err(SecurityDecision::FingerprintRejected);
            }
        }

        // 3. Location and network: country, region, AS, Tor exit.
        if let Some(reason) = self.geo_block_reason(&ip).filter(|_| !policy.error_page) {
            self.geo_block(ip, &reason);
            return Err(SecurityDecision::GeoBlocked);
        }

        // 4. Rate limits — per-route override where the route names one.
        let (rate_enabled, rate_rps, rate_quota, conn_rate_enabled, conn_rate_per_sec) = {
            let rc = self.rate_config.read();
            let over = policy.rate_limit_override.as_ref();
            (
                over.map_or(rc.enabled, |o| o.enabled),
                over.map_or(rc.requests_per_second, |o| o.requests_per_second),
                RateQuota::of(over.unwrap_or(&rc)),
                over.map_or(rc.connection_rate_limit, |o| o.connection_rate_limit),
                over.map_or(rc.connections_per_second, |o| o.connections_per_second),
            )
        };

        if !is_pentest && !is_verified_crawler {
            // `enabled` is the section's master switch, so it has to gate the
            // connection limiter too. It did not: `connection_rate_limit`
            // defaults to true at 10 conn/s, so `[rate_limiting] enabled = false`
            // turned off request rate limiting and left connection rate limiting
            // running — and that limiter blocks for 300s on the first offence.
            // An operator who disabled the section still had clients banned by it.
            // Invisible over loopback, where is_trusted() short-circuits all of
            // this; found by benchmarking from a non-loopback address, where a
            // load generator with the whole section disabled was banned inside a
            // second and every subsequent request answered 403.
            if rate_enabled
                && conn_rate_enabled
                && self.connection_rate_exceeded(ip, view.peer_port, conn_rate_per_sec)
            {
                if crate::startup_verify::is_probe_source(&ip.to_string()) {
                    debug!(
                        "startup probe: connection rate limit exceeded for {} ({} conn/s)",
                        ip, conn_rate_per_sec
                    );
                } else {
                    warn!(
                        "Connection rate limit exceeded for {} ({} conn/s)",
                        ip, conn_rate_per_sec
                    );
                }
                // This block fires on the first offence, with no counter to
                // cross first — which is exactly how a single Search Console
                // live test used to earn Google a 300s ban.
                if !skip_auto_block {
                    self.block_ip(
                        ip,
                        BlockReason::RateLimitExceeded,
                        Some(Duration::from_secs(auto_block_duration_secs)),
                    );
                }
                return Err(SecurityDecision::RateLimited {
                    limit: conn_rate_per_sec,
                    retry_after_secs: 1,
                    kind: RateLimitKind::Connection,
                });
            }

            if rate_enabled && self.rate_limiter_at(ip, rate_quota).check().is_err() {
                warn!("Rate limit exceeded for {}", ip);
                if let Some(mut counter) = self.request_counter(ip) {
                    counter.suspicious_patterns += 1;
                    if counter.suspicious_patterns >= auto_block_threshold && !skip_auto_block {
                        drop(counter);
                        self.block_ip(
                            ip,
                            BlockReason::RateLimitExceeded,
                            Some(Duration::from_secs(auto_block_duration_secs)),
                        );
                    }
                }
                return Err(SecurityDecision::RateLimited {
                    limit: rate_rps,
                    retry_after_secs: 1,
                    kind: RateLimitKind::Request,
                });
            }
        }

        let _ = dos_protection; // concurrency counters stay with the transports

        // 5. Header size
        let header_size: usize = view
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum();
        if header_size > max_header_size {
            warn!("Headers too large from {}: {} bytes", ip, header_size);
            return Err(SecurityDecision::HeadersTooLarge {
                max: max_header_size,
            });
        }

        // 5b. Request hygiene ([security.validation]).
        let invalid =
            self.config
                .read()
                .validation
                .check(view.method, view.path, view.query, view.headers);
        if let Some((status, reason)) = invalid {
            warn!("Invalid request from {}: {}", ip, reason);
            return Err(SecurityDecision::InvalidRequest { status, reason });
        }

        Ok(is_pentest)
    }

    /// Record the connection a request from `ip` arrived on, and report
    /// whether `ip` has opened more than `connections_per_second` connections
    /// in the current one-second window.
    ///
    /// `max_connections_per_ip` already caps concurrency, but an attacker that
    /// opens and closes connections as fast as it can never trips it, so the
    /// connection rate needs its own bound.
    ///
    /// This runs per request (from `evaluate`), so a connection is recognised
    /// by its source port: the first request on it counts, the rest do not.
    /// It used to count every request, which made it a requests-per-second
    /// limit with a 300 s ban on the first offence. One HTTP/2 or HTTP/3
    /// connection loading a page with 50 subresources crossed it, and real
    /// visitors were locked out of /encryption/ mid-load. `peer_port: None`
    /// counts every call, as before.
    /// Hold the connection-rate limit off for `grace` from now.
    ///
    /// For the process's start: the connections that queued while it started
    /// (the service manager holds the listening sockets across a restart,
    /// crate::inherited) reach it together, so one client's are many in its
    /// first second. They say nothing about the client, and the limit bans on
    /// its first offence. The request-rate limits and the per-address
    /// connection limits apply throughout.
    #[must_use]
    pub fn with_startup_grace(self, grace: Duration) -> Self {
        let _ = self.connection_rate_grace.set(Instant::now() + grace);
        self
    }

    /// Attach the shared metrics registry so gate-level refusals (e.g. 421)
    /// record directly into HNDL posture telemetry.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::metrics::MetricsRegistry>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// How much longer the startup grace holds the connection-rate limit
    /// off; none once it counts.
    pub fn connection_rate_grace_remaining(&self) -> Option<Duration> {
        self.connection_rate_grace
            .get()
            .and_then(|until| until.checked_duration_since(Instant::now()))
            .filter(|left| !left.is_zero())
    }

    pub fn connection_rate_exceeded(
        &self,
        ip: IpAddr,
        peer_port: Option<u16>,
        per_second: u32,
    ) -> bool {
        if per_second == 0
            || self
                .connection_rate_grace
                .get()
                .is_some_and(|until| Instant::now() < *until)
        {
            return false;
        }
        let now = Instant::now();
        // A full table of live windows (each lasts a second) follows no new
        // address; its requests are still limited by rate
        if !self.connection_rates.contains_key(&ip)
            && !self
                .ceilings
                .connections
                .admits(self.connection_rates.len(), || {
                    self.connection_rates
                        .retain(|_, window| window.window_start.elapsed() < Duration::from_secs(1));
                    self.connection_rates.len()
                })
        {
            return false;
        }
        let mut window = self
            .connection_rates
            .entry(ip)
            .or_insert_with(|| ConnectionRateWindow {
                window_start: now,
                count: 0,
                ports: Vec::new(),
            });
        if now.duration_since(window.window_start) >= Duration::from_secs(1) {
            window.window_start = now;
            window.count = 0;
            window.ports.clear();
        }
        if let Some(port) = peer_port {
            if window.ports.contains(&port) {
                return false;
            }
            if window.count <= per_second {
                window.ports.push(port);
            }
        }
        window.count += 1;
        window.count > per_second
    }

    /// Record a request for adaptive rate limiting
    // Prometheus gauge values are f64; precision loss on large counter values is acceptable.
    #[expect(clippy::cast_precision_loss)]
    pub fn record_request(&self, ip: IpAddr, status: StatusCode) {
        // Skip tracking for trusted IPs (loopback, or operator-configured trusted_internal_cidrs)
        if self.is_trusted(&ip) {
            return;
        }

        // A crawler walking stale links legitimately accumulates 404s, which is
        // precisely the shape this error-rate heuristic bans for. The UA is not
        // available at this call site, so this reads the verdict established
        // earlier in the request by evaluate(); an unverified address is tracked
        // as normal.
        //
        // Pending counts as exempt here, matching evaluate()'s `skip_auto_block`.
        // evaluate() deliberately never auto-bans a Pending crawler — an unproven
        // claim must not cost a genuine crawler a blackout on a burst it will
        // never repeat — and this path bans on exactly the same evidence, so
        // exempting only Verified here reopened the hole from the other side.
        if matches!(
            self.crawler_verifier.load().cached_verdict(ip),
            Some(CrawlerVerdict::Verified | CrawlerVerdict::Pending)
        ) {
            return;
        }

        // Pentest sources send attack payloads by design and are documented as
        // "inspected but never rate-limited or auto-banned" (see evaluate()).
        // evaluate() honours that; this path did not, so a red-team run — or any
        // burst of 4xx from a bypass address — still earned an auto-ban here.
        {
            let c = self.config.read();
            if crate::config::ip_list_contains(&c.pentest_bypass_ips, &ip) {
                return;
            }
        }

        // Read config values
        let config = self.config.read();
        let window_duration = Duration::from_secs(config.error_window_secs);
        let error_4xx_threshold = config.error_4xx_threshold;
        let min_requests = config.min_requests_for_error_check;
        let error_rate_threshold = config.error_rate_threshold;
        let auto_block_threshold = config.auto_block_threshold;
        let auto_block_duration = Duration::from_secs(config.auto_block_duration_secs);
        drop(config);

        let Some(mut counter) = self.request_counter(ip) else {
            return;
        };

        // Reset window if needed (configurable window duration)
        if counter
            .window_start
            .map(|s| s.elapsed() > window_duration)
            .unwrap_or(true)
        {
            counter.total_requests = 0;
            counter.error_4xx = 0;
            counter.error_5xx = 0;
            counter.suspicious_patterns = 0;
            counter.window_start = Some(Instant::now());
        }

        counter.total_requests += 1;

        if status.is_client_error() {
            counter.error_4xx += 1;
        } else if status.is_server_error() {
            counter.error_5xx += 1;
        }

        // Check for suspicious patterns (configurable thresholds)
        if counter.error_4xx > error_4xx_threshold && counter.total_requests > min_requests {
            let error_rate = counter.error_4xx as f64 / counter.total_requests as f64;
            if error_rate > error_rate_threshold {
                counter.suspicious_patterns += 1;

                // Auto-block if too suspicious (configurable threshold)
                if counter.suspicious_patterns >= auto_block_threshold {
                    drop(counter);
                    self.block_ip(ip, BlockReason::TooManyErrors, Some(auto_block_duration));
                }
            }
        }
    }

    /// Record circuit breaker result
    /// The breaker for `backend`, created on first use. Looked up by `&str`
    /// first: `entry(backend.to_string())` allocated a key on every call, and
    /// both transports call this twice per proxied request.
    fn circuit_breaker(
        &self,
        backend: &str,
    ) -> dashmap::mapref::one::RefMut<'_, String, CircuitBreakerState> {
        if let Some(state) = self.circuit_breakers.get_mut(backend) {
            return state;
        }
        self.circuit_breakers
            .entry(backend.to_string())
            .or_default()
    }

    pub fn record_backend_result(&self, backend: &str, success: bool) {
        let cb_config = self.circuit_breaker_config.read();
        let failure_threshold = cb_config.failure_threshold;
        let success_threshold = cb_config.success_threshold;
        drop(cb_config);

        let mut state = self.circuit_breaker(backend);

        if success {
            state.success_count += 1;
            state.failure_count = 0;

            // If half-open and enough successes, close the circuit
            if state.state == CircuitState::HalfOpen && state.success_count >= success_threshold {
                state.state = CircuitState::Closed;
                state.last_state_change = Instant::now();
                info!("Circuit breaker for {} closed (recovered)", backend);
            }
        } else {
            state.failure_count += 1;
            state.success_count = 0;

            match state.state {
                CircuitState::Closed => {
                    // Open circuit after configured consecutive failures
                    if state.failure_count >= failure_threshold {
                        state.state = CircuitState::Open;
                        state.last_state_change = Instant::now();
                        warn!(
                            "Circuit breaker for {} opened (failures: {})",
                            backend, state.failure_count
                        );
                    }
                }
                CircuitState::HalfOpen => {
                    // Back to open on any failure in half-open state
                    state.state = CircuitState::Open;
                    state.last_state_change = Instant::now();
                    warn!("Circuit breaker for {} re-opened from half-open", backend);
                }
                CircuitState::Open => {
                    // Already open, nothing to do
                }
            }
        }
    }

    /// Check if circuit breaker allows request to backend (using configurable settings)
    pub fn circuit_allows(&self, backend: &str) -> bool {
        let cb_config = self.circuit_breaker_config.read();
        let half_open_delay = Duration::from_secs(cb_config.half_open_delay_secs);
        let half_open_max = cb_config.half_open_max_requests;
        drop(cb_config);

        let mut state = self.circuit_breaker(backend);

        match state.state {
            CircuitState::Closed => true,
            CircuitState::Open => {
                // Check if we should try half-open (configurable delay)
                if state.last_state_change.elapsed() > half_open_delay {
                    state.state = CircuitState::HalfOpen;
                    state.half_open_requests = 0;
                    state.last_state_change = Instant::now();
                    info!("Circuit breaker for {} entering half-open state", backend);
                    true
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => {
                // Allow limited requests in half-open state (configurable max)
                if state.half_open_requests < half_open_max {
                    state.half_open_requests += 1;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Cleanup expired entries (call periodically, using configurable intervals)
    pub fn cleanup(&self) {
        let cb_config = self.circuit_breaker_config.read();
        let stale_cleanup_secs = cb_config.stale_counter_cleanup_secs;
        drop(cb_config);

        // Remove expired blocks (single-IP)
        self.blocked_ips
            .retain(|_, info| info.expires_at.map(|e| Instant::now() < e).unwrap_or(true));

        // Remove expired CIDR blocks
        {
            let mut cidrs = self.blocked_cidrs.write();
            cidrs.retain(|(_, info)| info.expires_at.map(|e| Instant::now() < e).unwrap_or(true));
        }

        // Overflow limiters whose buckets have refilled
        self.overflow_limiters
            .retain(|(_, q), (_, used)| used.elapsed() < q.idle());

        // Connection-rate windows last one second; an older one would be reset
        // on its next use, so dropping it loses nothing. Nothing pruned this
        // map before, so it held an entry for every address ever seen.
        self.connection_rates
            .retain(|_, window| window.window_start.elapsed() < Duration::from_secs(1));

        // Remove old request counters (configurable age)
        self.request_counts.retain(|_, counter| {
            counter
                .window_start
                .map(|s| s.elapsed() < Duration::from_secs(stale_cleanup_secs))
                .unwrap_or(false)
        });

        // Evict oldest entries from blocked_ips if over limit (DoS prevention)
        let blocked_count = self.blocked_ips.len();
        if blocked_count > MAX_TRACKED_IPS {
            // Collect and sort by blocked_at time, evict oldest temporary blocks first
            let mut entries: Vec<_> = self
                .blocked_ips
                .iter()
                .filter(|e| e.value().expires_at.is_some()) // Only evict temporary blocks
                .map(|e| (*e.key(), e.value().blocked_at))
                .collect();
            entries.sort_by_key(|(_, time)| *time);
            let to_remove = blocked_count.saturating_sub(MAX_TRACKED_IPS);
            for (ip, _) in entries.into_iter().take(to_remove) {
                self.blocked_ips.remove(&ip);
            }
        }

        // AUD-07: Evict least-recently-used entries from ip_rate_limiters if over limit.
        // Sort by last-access timestamp (oldest first) and remove the least-recently-used
        // entries so that active legitimate clients are never evicted ahead of dormant ones.
        let rate_limiter_count = self.ip_rate_limiters.len();
        if rate_limiter_count > MAX_TRACKED_IPS {
            let mut entries: Vec<_> = self
                .ip_rate_limiters
                .iter()
                .map(|e| (*e.key(), e.value().1))
                .collect();
            // Sort oldest last-access time first (least-recently-used first)
            entries.sort_by_key(|(_, last_access)| *last_access);
            let to_remove = rate_limiter_count.saturating_sub(MAX_TRACKED_IPS);
            for (key, _) in entries.into_iter().take(to_remove) {
                self.ip_rate_limiters.remove(&key);
            }
        }

        // Evict least-recently-seen JA3 fingerprints if over limit.
        //
        // Was oldest-first-seen, which threw out long-lived regulars in favour
        // of whatever had sprayed the box most recently — backwards for a corpus
        // meant to describe normal traffic, and it meant a burst of one-shot
        // scanner fingerprints could evict every browser we knew about.
        //
        // Logged at warn when it fires. Evicting from a published corpus is a
        // data-loss event, not routine housekeeping: the previous ceiling was
        // reached silently and the only evidence was the file size sitting on a
        // round number.
        let max_fingerprints = {
            let c = self.config.read();
            if c.max_tracked_fingerprints == 0 {
                FALLBACK_MAX_JA3_FINGERPRINTS
            } else {
                c.max_tracked_fingerprints
            }
        };
        let ja3_count = self.ja3_cache.len();
        if ja3_count > max_fingerprints {
            let mut entries: Vec<_> = self
                .ja3_cache
                .iter()
                .map(|e| (e.key().clone(), e.value().last_seen))
                .collect();
            entries.sort_by_key(|(_, time)| *time);
            let to_remove = ja3_count.saturating_sub(max_fingerprints);
            // A cache entry, not a record: the corpus keeps every fingerprint
            // under its JA4 whatever this evicts
            debug!(
                "JA3 classification cache at {} entries, limit {}: evicting {} least-recently-seen",
                ja3_count, max_fingerprints, to_remove
            );
            for (hash, _) in entries.into_iter().take(to_remove) {
                self.ja3_cache.remove(&hash);
            }
        }

        // Evict oldest request counters if over limit
        let request_count = self.request_counts.len();
        if request_count > MAX_TRACKED_IPS {
            let mut entries: Vec<_> = self
                .request_counts
                .iter()
                .filter_map(|e| e.value().window_start.map(|ws| (*e.key(), ws)))
                .collect();
            entries.sort_by_key(|(_, time)| *time);
            let to_remove = request_count.saturating_sub(MAX_TRACKED_IPS);
            for (ip, _) in entries.into_iter().take(to_remove) {
                self.request_counts.remove(&ip);
            }
        }
    }
}

/// What the WAF made of a request's head, waiting for its body.
///
/// See [`SecurityState::evaluate_head`]. Completed by
/// [`SecurityState::inspect_rest`] or [`SecurityState::finish_waf`]; held with
/// the engine that assessed it, so a WAF reload in between cannot mix two
/// rule sets in one assessment.
pub struct PendingWaf {
    engine: Arc<WafEngine>,
    /// Taken by the pass that completes it
    head: Option<crate::waf::WafHead>,
    is_pentest: bool,
    /// For a request that ends before its body is read: whom and what the
    /// head's verdict is reported against
    ip: IpAddr,
    path: Box<str>,
    /// The client's JA4, recorded with the verdict
    ja4: Option<Box<str>>,
    /// The request's facts and head signals, recorded with the verdict
    facts: crate::audit_logger::RequestFacts,
    audit: Option<Arc<AuditLogger>>,
}

/// A request that ended with its WAF assessment still waiting for the body
/// (served from cache, redirected, refused by a route gate, cut off) is
/// judged on its head: counted once, and in detect mode logged and audited.
/// A head that could block on its own was decided when it was read, so
/// nothing here blocks.
impl Drop for PendingWaf {
    fn drop(&mut self) {
        if let Some(head) = self.head.take() {
            let verdict = self.engine.conclude(head, &self.path);
            report_waf_verdict(
                &verdict,
                self.ip,
                &self.path,
                self.ja4.as_deref(),
                std::mem::take(&mut self.facts),
                self.audit.as_ref(),
            );
        }
    }
}

/// Log a WAF verdict, and audit it where there is an audit log.
fn report_waf_verdict(
    verdict: &WafVerdict,
    ip: IpAddr,
    path: &str,
    ja4: Option<&str>,
    facts: crate::audit_logger::RequestFacts,
    audit: Option<&Arc<AuditLogger>>,
) {
    let probe = matches!(
        verdict,
        WafVerdict::Block { .. } | WafVerdict::Detect { .. }
    ) && crate::startup_verify::is_probe_source(&ip.to_string());
    match verdict {
        WafVerdict::Block {
            rule,
            severity,
            score,
            matched,
            location,
            audit: audited,
        } => {
            let line = format!(
                "WAF block: rule={} severity={} score={} rules_matched={} location={} ip={} path={}",
                rule,
                severity.as_str(),
                score,
                matched,
                location,
                ip,
                path
            );
            // The startup probes' attacks, blocked as they should be: the
            // banner reports them, the audit log marks them as the probes'
            if probe {
                debug!("startup probe: {line}");
            } else {
                warn!("{line}");
            }
            if let Some(audit) = audit.filter(|_| *audited) {
                audit.log_waf_block(ip, rule.clone(), path, location.clone(), ja4, facts);
            }
        }
        WafVerdict::Detect {
            rule,
            severity,
            score,
            matched,
            location,
            audit: audited,
        } => {
            let line = format!(
                "WAF detect: rule={} severity={} score={} rules_matched={} location={} ip={} path={}",
                rule,
                severity.as_str(),
                score,
                matched,
                location,
                ip,
                path
            );
            if probe {
                debug!("startup probe: {line}");
            } else {
                warn!("{line}");
            }
            if let Some(audit) = audit.filter(|_| *audited) {
                audit.log_waf_detect(ip, rule.clone(), path, location.clone(), ja4, facts);
            }
        }
        WafVerdict::Allow => {}
    }
}

/// Whether this runs on a multi-threaded Tokio runtime, where a worker can
/// hand its tasks to the others for a long synchronous stretch.
fn on_multi_thread_runtime() -> bool {
    tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
}

/// One request's place in its client address's in-flight count
/// (`security.max_connections_per_ip`).
///
/// Given back when the guard drops: when the request is answered, refused,
/// or abandoned part way because its client went away. A request's future is dropped then, and code after an `.await`
/// in it never runs, so a count given back by hand at the end of the
/// middleware was never given back for those, nor on any path that returned
/// before the end (the streaming speed-test upload did): an address that
/// reached the limit that way stayed over it, blocked, until a restart. An
/// address's entry goes when its count reaches zero.
pub struct InFlight {
    counts: Arc<DashMap<IpAddr, u32>>,
    ip: IpAddr,
}

/// An address already has `security.max_connections_per_ip` requests in
/// flight: the request that found it so is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyInFlight {
    pub in_flight: u32,
    pub limit: u32,
}

impl InFlight {
    /// Count one more request from `ip`; returns the guard and the new count.
    fn enter(counts: &Arc<DashMap<IpAddr, u32>>, ip: IpAddr) -> (Self, u32) {
        let n = {
            let mut c = counts.entry(ip).or_insert(0);
            *c += 1;
            *c
        };
        (
            Self {
                counts: Arc::clone(counts),
                ip,
            },
            n,
        )
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(mut c) = self.counts.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
        }
        self.counts.remove_if(&self.ip, |_, c| *c == 0);
    }
}

#[cfg(test)]
mod in_flight_tests {
    use super::*;

    #[test]
    fn every_way_a_request_ends_gives_its_place_back() {
        let counts: Arc<DashMap<IpAddr, u32>> = Arc::new(DashMap::new());
        let ip: IpAddr = "192.0.2.4".parse().unwrap();
        let (a, n1) = InFlight::enter(&counts, ip);
        let (b, n2) = InFlight::enter(&counts, ip);
        assert_eq!((n1, n2), (1, 2));
        drop(a);
        assert_eq!(*counts.get(&ip).unwrap(), 1);
        drop(b);
        assert!(counts.get(&ip).is_none(), "no entry left at zero");
    }

    #[tokio::test]
    async fn an_abandoned_request_gives_its_place_back() {
        // A request whose client goes away is a future dropped mid-await.
        let counts: Arc<DashMap<IpAddr, u32>> = Arc::new(DashMap::new());
        let ip: IpAddr = "192.0.2.5".parse().unwrap();
        let c2 = Arc::clone(&counts);
        let task = tokio::spawn(async move {
            let (_slot, _) = InFlight::enter(&c2, ip);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        while counts.get(&ip).is_none() {
            tokio::task::yield_now().await;
        }
        task.abort();
        let _ = task.await;
        assert!(
            counts.get(&ip).is_none(),
            "an abandoned request still counted"
        );
    }
}

/// Security middleware for rate limiting, IP blocking, and request validation
pub async fn security_middleware(
    // `Arc`, not the struct. Axum clones the middleware's state for every
    // request, and `SecurityState` holds 19 `Arc` fields — so by value this was
    // 19 atomic increments in and 19 decrements out, per request, on cache lines
    // every worker touches. The same defect was fixed in `HttpListenerState`
    // earlier and it survived here, in the middleware's own state parameter: a
    // profile still showed 3.4 % of CPU in this clone and its drop afterwards.
    State(security): State<Arc<SecurityState>>,
    ConnectInfo(client_addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    // MEASUREMENT ONLY: the layer stays in the chain and pays every bit of the
    // plumbing — the boxed future, the per-request clone, the `Next` indirection —
    // but does none of its own work. Subtracting this from the full build gives
    // the work; subtracting the no-chain build from this gives the plumbing.
    #[cfg(feature = "bench-null-middleware")]
    {
        return next.run(request).await;
    }
    let ip = client_addr.ip();
    // What a refusal's access-log line times: every refusal here read
    // "time=0ms", a body refused after a minute's upload among them
    let started = std::time::Instant::now();
    let elapsed_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // The host this request names, as every other layer reads it; a request
    // that names two is malformed (see crate::request_target).
    let host = match crate::request_target::effective_host_name(request.uri(), &headers) {
        Ok(host) => host,
        Err(crate::request_target::HostMismatch) => {
            warn!(
                "Request from {} names two hosts (request target and Host field)",
                ip
            );
            let response =
                (StatusCode::BAD_REQUEST, "Host and request target disagree").into_response();
            let header_str =
                |name: hyper::header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
            log_access(&AccessLogEntry {
                ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
                ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
                backend: None,
                remote_addr: client_addr,
                method: request.method().as_str(),
                path: request.uri().path(),
                protocol: crate::access_logger::protocol_name(request.version()),
                status: response.status().as_u16(),
                body_size: crate::access_logger::declared_body_size(response.headers()),
                referer: header_str(hyper::header::REFERER),
                user_agent: header_str(hyper::header::USER_AGENT),
                host: header_str(hyper::header::HOST),
                response_time_ms: elapsed_ms(),
            });
            return response;
        }
    };

    // A connection whose key exchange was classical, where the server refuses
    // those (pqc.downgrade_action = "block"; see pqc_policy.rs). The listener
    // sets x-pqc-enabled from the handshake on every TLS connection, in place
    // of whatever the client sent.
    let post_quantum = headers
        .get("x-pqc-enabled")
        .map(|v| v.as_bytes() == b"true");
    let refused = post_quantum.is_some_and(|pq| {
        let refused = crate::pqc_policy::refuses(pq);
        if let Some(ref metrics) = security.metrics {
            metrics.tls.hndl_posture().record_shadow_gate(pq, refused);
        }
        refused
    });
    if refused {
        if let Some(ref metrics) = security.metrics {
            let conn = request
                .extensions()
                .get::<Arc<crate::tls_acceptor::FingerprintedConnection>>();
            let (kex_group, ech, ja4) = match conn {
                Some(ci) => (
                    ci.handshake.kex_group.as_deref(),
                    (!ci.handshake.ech.is_empty()).then_some(ci.handshake.ech),
                    ci.ja4_hash.as_deref(),
                ),
                None => (
                    headers.get("x-tls-group").and_then(|v| v.to_str().ok()),
                    headers.get("x-tls-ech").and_then(|v| v.to_str().ok()),
                    headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
                ),
            };
            metrics
                .tls
                .hndl_posture()
                .record(&crate::hndl_posture::RequestPostureInput {
                    client_tls: true,
                    kex_group,
                    post_quantum: Some(false),
                    ech,
                    ja4,
                    configured_host: None,
                    configured_route: None,
                    origin_configured_tls_mode: None,
                    origin_connected_leg: None,
                    enforced_refused: true,
                });
        }
        let response =
            (StatusCode::MISDIRECTED_REQUEST, crate::pqc_policy::REFUSAL).into_response();
        let header_str =
            |name: hyper::header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
        log_access(&AccessLogEntry {
            ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
            ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
            backend: None,
            remote_addr: client_addr,
            method: request.method().as_str(),
            path: request.uri().path(),
            protocol: crate::access_logger::protocol_name(request.version()),
            status: response.status().as_u16(),
            body_size: crate::access_logger::declared_body_size(response.headers()),
            referer: header_str(hyper::header::REFERER),
            user_agent: header_str(hyper::header::USER_AGENT),
            host: host.as_deref(),
            response_time_ms: elapsed_ms(),
        });
        return response;
    }

    // Resolve the route before any check runs, so per-route policy can shape
    // what follows: by the host and canonical path the request is routed on.
    // None means no route matched, in which case the global settings apply
    // unchanged.
    let route_policy = {
        let routes = security.route_index.load_full();
        let path = crate::path_canon::canonical_path(
            request.uri().path(),
            crate::path_canon::PathCanon::from(&routes.server),
        );
        request_policy(&routes, host.as_deref(), &path, request.method())
    };

    let waf_enabled_cl = route_policy.waf_enabled;

    // Pre-borrow alt_svc_header for use in all early-return helpers below.
    let alt_svc_value = security.alt_svc_header.load_full();
    let alt_svc: &str = alt_svc_value.as_str();

    // A refusal of this layer: rendered for the client (with the CORS headers
    // a browser needs to see it) and written to the access log. Security
    // refusals used to return without ever reaching the access logger, so a
    // blocked client saw a 403 while access.log stayed silent and only the
    // journal recorded it; refusals of a body were still missing from it.
    let refuse = |decision: &SecurityDecision,
                  method: &str,
                  path: &str,
                  version: hyper::Version|
     -> Response {
        let origin = headers.get("origin").and_then(|v| v.to_str().ok());
        let response = {
            let config = security.config.read();
            render_decision(decision, alt_svc, origin, &config)
        };
        let header_str =
            |name: hyper::header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
        log_access(&AccessLogEntry {
            ja3: headers.get("x-ja3-hash").and_then(|v| v.to_str().ok()),
            ja4: headers.get("x-ja4-hash").and_then(|v| v.to_str().ok()),
            backend: None,
            remote_addr: client_addr,
            method,
            path,
            protocol: crate::access_logger::protocol_name(version),
            status: response.status().as_u16(),
            body_size: crate::access_logger::declared_body_size(response.headers()),
            referer: header_str(hyper::header::REFERER),
            user_agent: header_str(hyper::header::USER_AGENT),
            host: host.as_deref(),
            response_time_ms: elapsed_ms(),
        });
        response
    };

    // Fast path: skip all security checks for trusted IPs (loopback, or CIDRs listed in
    // security.trusted_internal_cidrs). RFC1918 ranges are no longer implicitly trusted
    // (SEC-A05) — this prevents an attacker with LAN access from bypassing rate limiting.
    if security.is_trusted(&ip) {
        debug!("Trusted IP {} - bypassing security checks", ip);
        return next.run(request).await;
    }

    // Pentest sources are inspected but never rate-limited or auto-banned:
    // `SecurityState::evaluate_head` and the WAF step own that, for both passes.
    // Read config values without cloning the entire struct - just read what we need
    let (max_request_size, max_header_size) = {
        let config = security.config.read();
        (config.max_request_size, config.max_header_size)
    };
    // Rate-limit figures are read inside SecurityState::evaluate, which owns
    // the per-route override logic; the middleware keeps no second copy.

    // Extract path once here so it's available to both WAF and size checks.
    // Owned: the request moves on below
    let request_path = waf_path(request.uri().path()).into_owned();

    // Checks 1-5 (blocklist, JA3 allowlist, GeoIP, rate limits, header size,
    // WAF) live in SecurityState::evaluate, which the HTTP/3 handler calls too.
    //
    // This runs for EVERY source including pentest IPs: evaluate() exempts them
    // from the rate limiters and auto-block internally, but they are still WAF
    // inspected and still get a 403 for a blocked attack — which is the whole
    // contract of pentest_bypass_ips. Putting this call inside the non-pentest
    // branch silently disabled the WAF for those addresses.
    // The block yields this request's place in its address's in-flight count
    // (when counted), held until the request is done, however it ends.
    // What the WAF made of the head, completed once the body is read (or
    // known to be absent): the request is assessed, counted and logged once.
    let (mut waf_pending, _in_flight): (Option<PendingWaf>, Option<InFlight>) = {
        let view = SecurityRequestView {
            ip,
            peer_port: Some(client_addr.port()),
            method: request.method().as_str(),
            path: &request_path,
            query: request.uri().query().unwrap_or(""),
            headers: request.headers(),
            body: None,
            version: Some(request.version()),
            authority: request.uri().authority().map(|a| a.as_str()),
            raw_path: Some(request.uri().path()),
        };
        let (decision, pending) = security.evaluate_head(&view, &route_policy);

        if !matches!(decision, SecurityDecision::Allow) {
            return refuse(
                &decision,
                request.method().as_str(),
                request.uri().path(),
                request.version(),
            );
        }

        // The request's place in its address's in-flight count, held until
        // the request is done (see `SecurityState::enter_request`).
        let user_agent = headers
            .get(hyper::header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        match security.enter_request(ip, user_agent) {
            Ok(slot) => (pending, slot),
            Err(TooManyInFlight { .. }) => return too_many_connections_response(alt_svc),
        }
    };

    // This request's body's share of the memory request bodies may occupy
    // together, given back when the request is done (see body_budget.rs).
    let mut body_memory = crate::body_budget::Reservation::new();

    // 6. Request size validation — covers both Content-Length and chunked bodies.
    //
    // Streaming speedtest upload endpoints are exempt: the proxy handler reads
    // and discards the body incrementally without buffering, so applying a size
    // limit here would reject legitimate high-throughput upload measurements.
    if request_path == "/speedtest/tcp-upload-stream" {
        if let Some(pending) = waf_pending.take() {
            let view = SecurityRequestView {
                ip,
                peer_port: Some(client_addr.port()),
                method: request.method().as_str(),
                path: &request_path,
                query: request.uri().query().unwrap_or(""),
                headers: request.headers(),
                body: None,
                version: Some(request.version()),
                authority: request.uri().authority().map(|a| a.as_str()),
                raw_path: Some(request.uri().path()),
            };
            let decision = security.finish_waf(pending, &view, &route_policy);
            if !matches!(decision, SecurityDecision::Allow) {
                return refuse(
                    &decision,
                    request.method().as_str(),
                    request.uri().path(),
                    request.version(),
                );
            }
        }
        return next.run(request).await;
    }
    //
    // F-02: The previous implementation checked only the Content-Length header, which
    // is absent for Transfer-Encoding: chunked requests.  Attackers could bypass the
    // 10 MB body limit by sending an arbitrarily large chunked body.
    //
    // Fix: if a Content-Length is present, use it for a fast pre-flight rejection.
    // If the request uses chunked encoding (or has no Content-Length at all), buffer
    // the actual body bytes up to max_request_size and reconstruct the request.
    // This enforces the limit on streamed bytes regardless of declared size.
    let is_chunked = headers
        .get("transfer-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let has_content_length = headers.get("content-length").is_some();

    if has_content_length && !is_chunked {
        // Fast path: validate declared size, then buffer up to scan limit for WAF.
        if let Some(content_length) = headers.get("content-length") {
            if let Ok(length_str) = content_length.to_str() {
                if let Ok(length) = length_str.parse::<usize>() {
                    if length > max_request_size {
                        warn!("Request too large from {}: {} bytes", ip, length);
                        return payload_too_large_response(max_request_size, alt_svc);
                    }
                }
            }
        }
        // WAF body scan for requests with a declared length.
        if let Some(waf) = security
            .waf()
            .filter(|_| route_policy.waf_enabled != Some(false))
        {
            let (mut parts, body) = request.into_parts();
            // The whole body is read (to its declared length, within
            // max_request_size) and the whole of it is what the WAF is given
            // and what the backend receives.
            // Its own statement: the configuration's guard is not held across
            // the read
            let pace = crate::body_pace::BodyPace::starting_now(&security.config.read());
            let collected_bytes =
                match read_body(body, max_request_size, &mut body_memory, pace).await {
                    Ok(collected) => collected,
                    Err(BodyRefusal::TooLarge) => {
                        warn!(
                            "Request too large from {}: over {} bytes",
                            ip, max_request_size
                        );
                        return payload_too_large_response(max_request_size, alt_svc);
                    }
                    Err(BodyRefusal::NoMemory) => {
                        warn!("Request body from {} refused: body memory budget spent", ip);
                        return body_memory_exhausted_response(alt_svc);
                    }
                    Err(BodyRefusal::Incomplete) => {
                        debug!("Request body from {} ended before its declared length", ip);
                        return incomplete_body_response(alt_svc);
                    }
                    Err(BodyRefusal::TooSlow) => {
                        debug!("Request body from {} fell behind its pace", ip);
                        return body_too_slow_response(alt_svc);
                    }
                };
            let collected_bytes = match forwardable_body(
                &waf,
                &mut parts,
                collected_bytes,
                max_request_size,
                &mut body_memory,
                alt_svc,
            ) {
                Ok(body) => body,
                Err(refused) => return *refused,
            };
            // The body added to what the head scored: one verdict.
            if let Some(pending) = waf_pending.take() {
                let body_view = SecurityRequestView {
                    ip,
                    peer_port: Some(client_addr.port()),
                    method: parts.method.as_str(),
                    path: &request_path,
                    query: parts.uri.query().unwrap_or(""),
                    headers: &parts.headers,
                    body: Some(&collected_bytes),
                    version: Some(parts.version),
                    authority: parts.uri.authority().map(|a| a.as_str()),
                    raw_path: Some(parts.uri.path()),
                };
                let decision = security.inspect_rest(pending, &body_view, &route_policy);
                if !matches!(decision, SecurityDecision::Allow) {
                    return refuse(
                        &decision,
                        parts.method.as_str(),
                        parts.uri.path(),
                        parts.version,
                    );
                }
            }
            // Reconstruct request with buffered body for the backend.
            request = Request::from_parts(parts, Body::from(collected_bytes));
        }
    } else if is_chunked || !has_content_length {
        // Slow path: buffer the body and enforce the limit on actual bytes.
        let (mut parts, body) = request.into_parts();
        // Its own statement: the configuration's guard is not held across
        // the read
        let pace = crate::body_pace::BodyPace::starting_now(&security.config.read());
        let collected_bytes = match read_body(body, max_request_size, &mut body_memory, pace).await
        {
            Ok(collected) => collected,
            Err(BodyRefusal::TooLarge) => {
                warn!(
                    "Chunked request body exceeded limit from {}: >{} bytes",
                    ip, max_request_size
                );
                return payload_too_large_response(max_request_size, alt_svc);
            }
            Err(BodyRefusal::NoMemory) => {
                warn!("Request body from {} refused: body memory budget spent", ip);
                return body_memory_exhausted_response(alt_svc);
            }
            Err(BodyRefusal::Incomplete) => {
                debug!("Request body from {} ended before its end", ip);
                return incomplete_body_response(alt_svc);
            }
            Err(BodyRefusal::TooSlow) => {
                debug!("Request body from {} fell behind its pace", ip);
                return body_too_slow_response(alt_svc);
            }
        };

        // Decoded where the WAF reads it, so it reads what is delivered.
        let collected_bytes = match security.waf().filter(|_| waf_enabled_cl != Some(false)) {
            Some(waf) => match forwardable_body(
                &waf,
                &mut parts,
                collected_bytes,
                max_request_size,
                &mut body_memory,
                alt_svc,
            ) {
                Ok(body) => body,
                Err(refused) => return *refused,
            },
            None => collected_bytes,
        };

        // The body (empty for a request without one) added to what the head
        // scored: one verdict.
        if let Some(pending) = waf_pending.take() {
            let body_view = SecurityRequestView {
                ip,
                peer_port: Some(client_addr.port()),
                method: parts.method.as_str(),
                path: &request_path,
                query: parts.uri.query().unwrap_or(""),
                headers: &parts.headers,
                body: Some(&collected_bytes),
                version: Some(parts.version),
                authority: parts.uri.authority().map(|a| a.as_str()),
                raw_path: Some(parts.uri.path()),
            };
            let decision = security.inspect_rest(pending, &body_view, &route_policy);
            if !matches!(decision, SecurityDecision::Allow) {
                return refuse(
                    &decision,
                    parts.method.as_str(),
                    parts.uri.path(),
                    parts.version,
                );
            }
        }

        // Reconstruct the request with the buffered body and continue.
        let request = Request::from_parts(parts, Body::from(collected_bytes));

        // 6. Header size validation
        let header_size: usize = headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum();
        if header_size > max_header_size {
            warn!("Headers too large from {}: {} bytes", ip, header_size);
            return headers_too_large_response(max_header_size, alt_svc);
        }

        // 7. Process request
        let response = next.run(request).await;
        let status = response.status();
        security.record_request(ip, status);
        return response;
    }

    // 6. Header size validation
    let header_size: usize = headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len())
        .sum();

    if header_size > max_header_size {
        warn!("Headers too large from {}: {} bytes", ip, header_size);
        return headers_too_large_response(max_header_size, alt_svc);
    }

    // 7. Process request
    let response = next.run(request).await;
    let status = response.status();

    // 8. Record request for adaptive rate limiting
    security.record_request(ip, status);

    response
}

/// The CORS headers a refusal needs so `request_origin` may read it, or empty
/// when that origin is not in `allowed` (`security.refusal_cors_origins`).
///
/// Without these headers a 429 or 403 reaches the browser as an opaque CORS
/// error, so the page cannot see the status and retries blindly instead of
/// backing off. Every refusal on every transport — the security evaluator and
/// both rate limiters — reads this one list. There used to be three copies,
/// and the TCP rate limiter's alone admitted pqpdf.com, so the same 429 was
/// readable over HTTP/2 and opaque over HTTP/3.
/// The path the WAF scores: the request's own path, lowercased, before any
/// canonicalisation, which resolves away the `../` a traversal rule looks
/// for. The head and the body pass of both listeners score this one; the
/// HTTP/3 body pass scored the canonical path, so a body's verdict over QUIC
/// read another path than over TCP.
pub fn waf_path(raw: &str) -> std::borrow::Cow<'_, str> {
    if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(raw.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(raw)
    }
}

pub fn cors_refusal_headers(
    allowed: &[String],
    request_origin: Option<&str>,
) -> Vec<(&'static str, String)> {
    let origin = request_origin.unwrap_or("");
    if !origin.is_empty() && allowed.iter().any(|a| a == origin) {
        vec![
            ("access-control-allow-origin", origin.to_string()),
            ("access-control-allow-credentials", "true".to_string()),
            ("vary", "Origin".to_string()),
        ]
    } else {
        Vec::new()
    }
}

/// How a [`SecurityDecision`] appears on the wire.
pub struct DecisionRendering {
    pub status: StatusCode,
    pub headers: Vec<(&'static str, String)>,
    /// Body text, for transports that send one. HTTP/3 refusals are
    /// header-only and ignore this unless `carries_body` is set.
    pub body: String,
    /// The body is the response (the challenge's page and resources), sent
    /// on every transport.
    pub carries_body: bool,
}

/// Render a [`SecurityDecision`], or `None` when the request is allowed.
///
/// Both transports render from this one function. They previously kept a
/// renderer each, and the two had drifted: a `Blocked` verdict meant 403 plus
/// `Retry-After` on TCP but a 302 redirect over HTTP/3, and a `RateLimited`
/// verdict lost its CORS headers over HTTP/3 — so a browser on h3 saw an opaque
/// failure where the same client on h2 saw a 429 it could back off from.
///
/// `request_origin` is the request's `Origin` header, which decides whether the
/// refusal may be read cross-origin.
///
/// Matching exhaustively is deliberate: a new [`SecurityDecision`] variant
/// cannot be added without the compiler demanding a rendering for it.
pub fn decision_rendering(
    decision: &SecurityDecision,
    request_origin: Option<&str>,
    config: &SecurityConfig,
) -> Option<DecisionRendering> {
    match decision {
        SecurityDecision::Allow => None,

        SecurityDecision::Blocked(info) => {
            // P1-fix: `saturating_duration_since` rather than `duration_since`,
            // which panics in debug (and saturates in release) when the block
            // expires in the race between `is_blocked()` and here.
            let retry_after = info
                .expires_at
                .map(|e| e.saturating_duration_since(Instant::now()).as_secs())
                .unwrap_or(3600);
            Some(DecisionRendering {
                carries_body: false,
                status: StatusCode::FORBIDDEN,
                headers: vec![("retry-after", retry_after.to_string())],
                body: "Access denied - IP blocked".to_string(),
            })
        }

        // Redirected rather than refused when an error page is configured: a
        // geo-blocked visitor is a person, and the styled page explains the
        // block. The page sits under `error_pages_path_prefix`, which is exempt
        // from security checks, so the redirect always resolves. This URL was a
        // literal on pqcrypta.com, so every other site behind the proxy sent
        // its blocked visitors to pqcrypta.com.
        SecurityDecision::GeoBlocked if config.geo_block_redirect_url.is_empty() => {
            Some(DecisionRendering {
                carries_body: false,
                status: StatusCode::FORBIDDEN,
                headers: Vec::new(),
                body: "Access denied".to_string(),
            })
        }
        SecurityDecision::GeoBlocked => Some(DecisionRendering {
            carries_body: false,
            status: StatusCode::FOUND,
            headers: vec![("location", config.geo_block_redirect_url.clone())],
            body: String::new(),
        }),

        SecurityDecision::RateLimited {
            limit,
            retry_after_secs,
            kind: _,
        } => {
            let mut headers = vec![
                ("retry-after", retry_after_secs.to_string()),
                ("x-ratelimit-limit", limit.to_string()),
                ("x-ratelimit-remaining", "0".to_string()),
            ];
            headers.extend(cors_refusal_headers(
                &config.refusal_cors_origins,
                request_origin,
            ));
            Some(DecisionRendering {
                carries_body: false,
                status: StatusCode::TOO_MANY_REQUESTS,
                headers,
                body: "Rate limit exceeded".to_string(),
            })
        }

        // Plain 403 rather than the redirect used for GeoIP blocks: the caller
        // here is an automated client that named itself by TLS fingerprint, so a
        // human-readable error page serves no one.
        SecurityDecision::FingerprintRejected => Some(DecisionRendering {
            carries_body: false,
            status: StatusCode::FORBIDDEN,
            headers: Vec::new(),
            body: "Forbidden".to_string(),
        }),

        SecurityDecision::HeadersTooLarge { max } => Some(DecisionRendering {
            carries_body: false,
            status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            headers: Vec::new(),
            body: format!("Headers exceed maximum size of {} bytes", max),
        }),

        SecurityDecision::InvalidRequest { status, .. } => Some(DecisionRendering {
            carries_body: false,
            status: StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_REQUEST),
            headers: Vec::new(),
            body: StatusCode::from_u16(*status)
                .ok()
                .and_then(|s| s.canonical_reason())
                .unwrap_or("Bad Request")
                .to_string(),
        }),

        SecurityDecision::WafBlock { .. } => Some(DecisionRendering {
            carries_body: false,
            status: StatusCode::FORBIDDEN,
            headers: vec![("x-waf-block", "1".to_string())],
            body: "Forbidden".to_string(),
        }),

        SecurityDecision::Challenge { page } => Some(DecisionRendering {
            carries_body: true,
            // Refused until solved; never stored, never indexed
            status: StatusCode::FORBIDDEN,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_string()),
                ("cache-control", "no-store".to_string()),
                (
                    "content-security-policy",
                    crate::challenge::page_csp().to_string(),
                ),
                ("x-robots-tag", "noindex".to_string()),
                ("referrer-policy", "same-origin".to_string()),
                // Its language is the browser's Accept-Language's choice
                ("vary", "accept-language".to_string()),
            ],
            body: page.clone(),
        }),

        SecurityDecision::ChallengeAsset { content_type, body } => Some(DecisionRendering {
            carries_body: true,
            status: StatusCode::OK,
            headers: vec![
                ("content-type", (*content_type).to_string()),
                ("cache-control", "public, max-age=3600".to_string()),
                ("x-content-type-options", "nosniff".to_string()),
            ],
            body: (*body).to_string(),
        }),

        // A decoy is unique to its request (its token): never cached, never
        // indexed, never sniffed into anything but what it says it is
        SecurityDecision::Decoy { content_type, body } => Some(DecisionRendering {
            carries_body: true,
            status: StatusCode::OK,
            headers: vec![
                ("content-type", (*content_type).to_string()),
                ("cache-control", "no-store".to_string()),
                ("x-robots-tag", "noindex, nofollow".to_string()),
                ("x-content-type-options", "nosniff".to_string()),
            ],
            body: body.clone(),
        }),

        SecurityDecision::ChallengePassed { cookie, location } => Some(DecisionRendering {
            carries_body: true,
            status: StatusCode::SEE_OTHER,
            headers: vec![
                ("set-cookie", cookie.clone()),
                ("location", location.clone()),
                ("cache-control", "no-store".to_string()),
            ],
            body: String::new(),
        }),

        SecurityDecision::ChallengeFailed { .. } => Some(DecisionRendering {
            carries_body: true,
            status: StatusCode::FORBIDDEN,
            headers: vec![
                ("content-type", "text/plain; charset=utf-8".to_string()),
                ("cache-control", "no-store".to_string()),
            ],
            body: "The check did not pass. Go back and reload the page to try again.\n".to_string(),
        }),
    }
}

/// Render a [`SecurityDecision`] as an axum response for the TCP path.
fn render_decision(
    decision: &SecurityDecision,
    alt_svc: &str,
    request_origin: Option<&str>,
    config: &SecurityConfig,
) -> Response {
    let Some(rendering) = decision_rendering(decision, request_origin, config) else {
        // Callers check for Allow before calling; treat it as a no-op 200.
        let mut r = StatusCode::OK.into_response();
        add_alt_svc(&mut r, alt_svc);
        return r;
    };

    let mut response = (rendering.status, rendering.body).into_response();
    for (name, value) in rendering.headers {
        if let Ok(v) = HeaderValue::from_str(&value) {
            response.headers_mut().insert(name, v);
        }
    }
    add_alt_svc(&mut response, alt_svc);
    response
}

/// The answer to a request whose body would take the process past the
/// memory it gives request bodies (see body_budget.rs).
fn body_memory_exhausted_response(alt_svc: &str) -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        "The server is holding as many request bodies as it can; try again shortly",
    )
        .into_response();
    response
        .headers_mut()
        .insert("retry-after", HeaderValue::from_static("5"));
    add_alt_svc(&mut response, alt_svc);
    response
}

/// The answer to a request whose body stopped arriving part way: what was
/// read is not the request its sender wrote, and is not forwarded as one.
fn incomplete_body_response(alt_svc: &str) -> Response {
    let mut response = (
        StatusCode::BAD_REQUEST,
        "The request body was not received whole",
    )
        .into_response();
    add_alt_svc(&mut response, alt_svc);
    response
}

/// The answer to a request whose body fell behind the pace a body must keep
/// (`security.body_timeout_secs`, `body_min_rate`): what it held is let go.
fn body_too_slow_response(alt_svc: &str) -> Response {
    let mut response = (
        StatusCode::REQUEST_TIMEOUT,
        "The request body did not arrive in time",
    )
        .into_response();
    response
        .headers_mut()
        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    add_alt_svc(&mut response, alt_svc);
    response
}

/// How reading a request body into memory ended short of the whole body.
enum BodyRefusal {
    /// More than `security.max_request_size`
    TooLarge,
    /// The process's budget for request bodies is spent
    NoMemory,
    /// The body stopped arriving before its end
    Incomplete,
    /// The body fell behind its pace (crate::body_pace)
    TooSlow,
}

/// Read a request body whole, to at most `max` bytes, counting it against
/// the process's budget for request bodies as it arrives, and at the pace a
/// body must keep (crate::body_pace).
async fn read_body(
    body: Body,
    max: usize,
    reservation: &mut crate::body_budget::Reservation,
    pace: crate::body_pace::BodyPace,
) -> Result<Vec<u8>, BodyRefusal> {
    use futures_util::StreamExt;
    let mut collected: Vec<u8> = Vec::new();
    let mut frames = body.into_data_stream();
    while let Some(chunk) = pace
        .next(collected.len(), frames.next())
        .await
        .map_err(|_| BodyRefusal::TooSlow)?
    {
        let chunk = chunk.map_err(|_| BodyRefusal::Incomplete)?;
        if collected.len() + chunk.len() > max {
            return Err(BodyRefusal::TooLarge);
        }
        if !reservation.grow(chunk.len()) {
            return Err(BodyRefusal::NoMemory);
        }
        collected.extend_from_slice(&chunk);
    }
    Ok(collected)
}

/// A request body read whole, as every buffered body is: within
/// `security.max_request_size`, the process's budget for request bodies (held
/// by `reservation` while it lasts) and the pace a body keeps. `Err` is the
/// response that refuses it, the security layer's answers to a body too
/// large (413), past the budget (503), cut short (400) or too slow (408).
pub(crate) async fn whole_body(
    security: &SecurityState,
    body: Body,
    reservation: &mut crate::body_budget::Reservation,
) -> Result<Vec<u8>, Box<Response>> {
    let alt_svc_value = security.alt_svc_header.load_full();
    let alt_svc: &str = alt_svc_value.as_str();
    let max = security.config.read().max_request_size;
    let pace = crate::body_pace::BodyPace::starting_now(&security.config.read());
    let body = match read_body(body, max, reservation, pace).await {
        Ok(body) => body,
        Err(BodyRefusal::TooLarge) => {
            return Err(Box::new(payload_too_large_response(max, alt_svc)))
        }
        Err(BodyRefusal::NoMemory) => {
            return Err(Box::new(body_memory_exhausted_response(alt_svc)))
        }
        Err(BodyRefusal::Incomplete) => return Err(Box::new(incomplete_body_response(alt_svc))),
        Err(BodyRefusal::TooSlow) => return Err(Box::new(body_too_slow_response(alt_svc))),
    };
    Ok(body)
}

/// A signed route's body, read whole ([`whole_body`]) and held to the
/// digests its signature covered before any of it is forwarded, as over
/// HTTP/3 (quic_listener/request.rs): the backend has a signed request's
/// body verified and whole, or none of it. `Err` is the response that
/// refuses it: 400 for a body that is not the one signed, and
/// [`whole_body`]'s.
pub(crate) async fn signed_body(
    security: &SecurityState,
    body: Body,
    digests: &crate::route_gate::BodyDigests,
    reservation: &mut crate::body_budget::Reservation,
) -> Result<Vec<u8>, Box<Response>> {
    let body = whole_body(security, body, reservation).await?;
    if !digests.matches(&body) {
        let alt_svc_value = security.alt_svc_header.load_full();
        let alt_svc: &str = alt_svc_value.as_str();
        warn!("A signed request's body does not match its Content-Digest: not forwarded");
        let mut response = (
            StatusCode::BAD_REQUEST,
            "The request body does not match its signed Content-Digest",
        )
            .into_response();
        add_alt_svc(&mut response, alt_svc);
        return Err(Box::new(response));
    }
    Ok(body)
}

/// A body whose request carries a content coding, decoded, with the request
/// head made to describe the decoded body (see request_encoding.rs); the
/// body as it came when there is none or the WAF does not decode bodies.
/// What is inspected is then what the backend receives.
fn forwardable_body(
    waf: &WafEngine,
    parts: &mut http::request::Parts,
    body: Vec<u8>,
    limit: usize,
    reservation: &mut crate::body_budget::Reservation,
    alt_svc: &str,
) -> Result<Vec<u8>, Box<Response>> {
    if !waf.decodes_bodies() {
        return Ok(body);
    }
    // Every Content-Encoding line: a coding in a second line is a coding
    let coding = crate::request_encoding::content_encoding(&parts.headers);
    // Decoded within the body budget (request_encoding.rs); the encoded
    // body's share is given back once it is replaced.
    match crate::request_encoding::decode(coding.as_deref(), &body, limit, reservation) {
        Ok(None) => Ok(body),
        // A digest of the encoded bytes is checked against them while they
        // are here, and kept for a signature that covers it (route_gate)
        Ok(Some(decoded))
            if crate::route_gate::check_content_digest(&parts.headers, &body).is_err() =>
        {
            drop(decoded);
            let mut response = (
                StatusCode::BAD_REQUEST,
                "The request body does not match its Content-Digest",
            )
                .into_response();
            add_alt_svc(&mut response, alt_svc);
            Err(Box::new(response))
        }
        Err(crate::request_encoding::Refusal::NoMemory) => {
            Err(Box::new(body_memory_exhausted_response(alt_svc)))
        }
        Ok(Some(decoded)) => {
            if let Ok(Some(field)) = crate::route_gate::check_content_digest(&parts.headers, &body)
            {
                parts
                    .extensions
                    .insert(crate::route_gate::VerifiedContentDigest(field));
            }
            reservation.shrink(body.len());
            drop(body);
            let h = &mut parts.headers;
            h.remove(hyper::header::CONTENT_ENCODING);
            h.remove(hyper::header::TRANSFER_ENCODING);
            // Digests of the encoded bytes (RFC 9530) describe what is no
            // longer sent.
            for digest in ["content-digest", "repr-digest", "content-md5"] {
                h.remove(digest);
            }
            h.insert(
                hyper::header::CONTENT_LENGTH,
                HeaderValue::from(decoded.len()),
            );
            Ok(decoded)
        }
        Err(refusal) => {
            let mut response = (refusal.status(), refusal.message()).into_response();
            if matches!(refusal, crate::request_encoding::Refusal::Unsupported(_)) {
                response.headers_mut().insert(
                    hyper::header::ACCEPT_ENCODING,
                    HeaderValue::from_static(crate::request_encoding::ACCEPTED),
                );
            }
            add_alt_svc(&mut response, alt_svc);
            Err(Box::new(response))
        }
    }
}

/// Generate too many connections response
fn too_many_connections_response(alt_svc: &str) -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        "Too many connections from your IP",
    )
        .into_response();
    add_alt_svc(&mut response, alt_svc);
    response
}

/// Generate payload too large response
fn payload_too_large_response(max_size: usize, alt_svc: &str) -> Response {
    let mut response = (
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("Request body exceeds maximum size of {} bytes", max_size),
    )
        .into_response();

    response.headers_mut().insert(
        "X-Max-Request-Size",
        HeaderValue::from_str(&max_size.to_string())
            .unwrap_or(HeaderValue::from_static("10485760")),
    );
    add_alt_svc(&mut response, alt_svc);

    response
}

/// Generate headers too large response
fn headers_too_large_response(max_size: usize, alt_svc: &str) -> Response {
    let mut response = (
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        format!("Headers exceed maximum size of {} bytes", max_size),
    )
        .into_response();
    add_alt_svc(&mut response, alt_svc);
    response
}

#[cfg(feature = "geoip")]
mod geoip {
    use maxminddb::Reader;
    use std::net::IpAddr;
    use std::path::Path;

    /// GeoIP lookup result
    #[derive(Debug, Clone)]
    pub struct GeoLocation {
        pub country_code: Option<String>,
        /// ISO 3166-2 codes, country-prefixed ("US-CA"), most to least specific.
        pub regions: Vec<String>,
        pub country_name: Option<String>,
        pub city: Option<String>,
        pub continent: Option<String>,
    }

    /// GeoIP database wrapper: the City database, and the ASN database when
    /// one is configured.
    pub struct GeoIpDb {
        reader: Reader<Vec<u8>>,
        asn: Option<Reader<Vec<u8>>>,
    }

    impl GeoIpDb {
        /// Load GeoIP database from file
        pub fn new(path: impl AsRef<Path>) -> Result<Self, maxminddb::MaxMindDbError> {
            let reader = Reader::open_readfile(path)?;
            Ok(Self { reader, asn: None })
        }

        /// Attach the ASN database.
        #[must_use]
        pub fn with_asn(mut self, asn: Option<Reader<Vec<u8>>>) -> Self {
            self.asn = asn;
            self
        }

        /// Whether an ASN database is attached.
        pub fn has_asn(&self) -> bool {
            self.asn.is_some()
        }

        /// The autonomous system announcing `ip`.
        pub fn asn(&self, ip: IpAddr) -> Option<u32> {
            self.asn
                .as_ref()?
                .lookup(ip)
                .ok()?
                .decode::<maxminddb::geoip2::Asn>()
                .ok()
                .flatten()?
                .autonomous_system_number
        }

        /// The country `ip` is in (ISO 3166-1 alpha-2), read without
        /// decoding the rest of the record: what counting every request by
        /// country costs.
        pub fn country(&self, ip: IpAddr) -> Option<[u8; 2]> {
            #[derive(serde::Deserialize)]
            struct City<'a> {
                #[serde(borrow)]
                country: Option<Country<'a>>,
            }
            #[derive(serde::Deserialize)]
            struct Country<'a> {
                #[serde(borrow)]
                iso_code: Option<&'a str>,
            }
            let city: City<'_> = self.reader.lookup(ip).ok()?.decode().ok().flatten()?;
            let code = city.country?.iso_code?.as_bytes();
            <[u8; 2]>::try_from(code)
                .ok()
                .map(|c| c.map(|b| b.to_ascii_uppercase()))
        }

        /// Look up IP address
        pub fn lookup(&self, ip: IpAddr) -> Option<GeoLocation> {
            #[derive(serde::Deserialize)]
            struct City {
                country: Option<Country>,
                subdivisions: Option<Vec<Subdivision>>,
                city: Option<CityName>,
                continent: Option<Continent>,
            }

            #[derive(serde::Deserialize)]
            struct Country {
                iso_code: Option<String>,
                names: Option<std::collections::HashMap<String, String>>,
            }

            #[derive(serde::Deserialize)]
            struct Subdivision {
                iso_code: Option<String>,
            }

            #[derive(serde::Deserialize)]
            struct CityName {
                names: Option<std::collections::HashMap<String, String>>,
            }

            #[derive(serde::Deserialize)]
            struct Continent {
                code: Option<String>,
            }

            let city: City = self.reader.lookup(ip).ok()?.decode().ok().flatten()?;

            let country_code = city.country.as_ref().and_then(|c| c.iso_code.clone());
            let regions = match (&country_code, city.subdivisions) {
                (Some(cc), Some(subs)) => subs
                    .into_iter()
                    .filter_map(|s| s.iso_code.map(|code| format!("{cc}-{code}")))
                    .collect(),
                _ => Vec::new(),
            };
            Some(GeoLocation {
                country_code,
                regions,
                country_name: city
                    .country
                    .as_ref()
                    .and_then(|c| c.names.as_ref())
                    .and_then(|n| n.get("en").cloned()),
                city: city
                    .city
                    .and_then(|c| c.names)
                    .and_then(|n| n.get("en").cloned()),
                continent: city.continent.and_then(|c| c.code),
            })
        }
    }
}

#[cfg(feature = "geoip")]
pub use geoip::*;

/// Keep `set` holding the current Tor exit list while `block_tor_exit_nodes`
/// is on: fetch now, then every `tor_exit_refresh_secs`. All three settings are
/// read from the live config each round, so a reload switches the refresher on,
/// off or to another list. A failed fetch keeps the previous list rather than
/// emptying it; switching the setting off empties it. Needs a Tokio runtime;
/// constructed outside one (as in unit tests) it does nothing.
fn spawn_tor_exit_refresh(
    set: Arc<arc_swap::ArcSwap<HashSet<IpAddr>>>,
    config: Arc<RwLock<SecurityConfig>>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        loop {
            let (enabled, url, every) = {
                let c = config.read();
                (
                    c.block_tor_exit_nodes,
                    c.tor_exit_list_url.clone(),
                    Duration::from_secs(c.tor_exit_refresh_secs.max(60)),
                )
            };
            if !enabled {
                if !set.load().is_empty() {
                    set.store(Arc::new(HashSet::new()));
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }
            match client.get(&url).send().await.and_then(reqwest::Response::error_for_status) {
                Ok(resp) => match resp.text().await {
                    Ok(body) => {
                        let exits = parse_address_list(&body);
                        if exits.is_empty() {
                            warn!("Tor exit list from {} parsed to nothing; keeping the previous one", url);
                        } else {
                            info!("Tor exit list refreshed: {} addresses", exits.len());
                            set.store(Arc::new(exits));
                        }
                    }
                    Err(e) => warn!(
                        "Tor exit list body from {} unreadable: {}",
                        url,
                        crate::error_chain::Chain(&e)
                    ),
                },
                Err(e) => warn!(
                    "Tor exit list fetch from {} failed: {}",
                    url,
                    crate::error_chain::Chain(&e)
                ),
            }
            tokio::time::sleep(every).await;
        }
    });
}

/// The Alt-Svc on the proxy's own refusals (403/429/413): the same value the
/// TCP listener on `udp_port` advertises, so `server.alt_svc_ports` and
/// `server.alt_svc_max_age_secs` apply here too. This used to list `udp_port`
/// plus every additional port, ignoring the override that exists because a
/// bound port is not necessarily a reachable one.
fn refusal_alt_svc(config: &ProxyConfig) -> String {
    crate::http_listener::build_alt_svc_header_with_override(
        config.server.udp_port,
        &config.server.additional_ports,
        config.server.alt_svc_ports.as_deref(),
        config.server.alt_svc_max_age_secs,
    )
}

/// A `[waf]` path list (`key`), compiled.
fn compile_path_set(key: &str, paths: &[String]) -> regex::RegexSet {
    regex::RegexSet::new(paths).unwrap_or_else(|e| {
        // validate() refuses this at load; reaching here means a config that
        // skipped it, so fail towards no exemption.
        error!("{key} is invalid, exempting nothing: {e}");
        regex::RegexSet::empty()
    })
}

/// The crawler verifier: published ranges, cached at `cache`, when switched
/// on. Unit tests never fetch the feeds nor read the live cache.
fn build_crawler_verifier(published_ranges: bool, cache: &std::path::Path) -> CrawlerVerifier {
    if published_ranges && !cfg!(test) && !crate::config::validating() {
        CrawlerVerifier::with_published_ranges(cache)
    } else {
        CrawlerVerifier::new()
    }
}

/// The identity of each data file the security layer loads, as of one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DataStamps {
    geoip_city: Option<crate::data_file::FileStamp>,
    geoip_asn: Option<crate::data_file::FileStamp>,
    ja3: Option<crate::data_file::FileStamp>,
}

impl DataStamps {
    fn of(config: &ProxyConfig) -> Self {
        let stamp = |p: Option<&std::path::Path>| p.and_then(crate::data_file::file_stamp);
        Self {
            geoip_city: stamp(config.security.geoip_db_path.as_deref()),
            geoip_asn: stamp(config.security.geoip_asn_db_path.as_deref()),
            ja3: stamp(config.fingerprint.fingerprint_db_path.as_deref()),
        }
    }
}

/// The GeoIP city database at `security.geoip_db_path`, with the ASN database
/// at `geoip_asn_db_path` when that opens.
#[cfg(feature = "geoip")]
fn load_geoip(security: &SecurityConfig) -> Option<Arc<GeoIpDb>> {
    let path = security.geoip_db_path.as_ref()?;
    match GeoIpDb::new(path) {
        Ok(db) => {
            info!("✅ GeoIP database loaded from {:?}", path);
            let asn = security.geoip_asn_db_path.as_ref().and_then(|p| {
                match maxminddb::Reader::open_readfile(p) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        if !security.blocked_asns.is_empty() {
                            warn!(
                                "⚠️ blocked_asns is set but the ASN database {:?} could not load: {}",
                                p, e
                            );
                        }
                        None
                    }
                }
            });
            Some(Arc::new(db.with_asn(asn)))
        }
        Err(e) => {
            warn!("⚠️ Failed to load GeoIP database from {:?}: {}", path, e);
            None
        }
    }
}

/// The JA3/JA4 fingerprint database at `path` (advisory-only); empty when
/// there is none or it does not load.
fn load_ja3_db(path: Option<&std::path::Path>) -> Ja3Database {
    let Some(db_path) = path else {
        return Ja3Database::default();
    };
    match Ja3Database::load_from_file(db_path) {
        Ok(db) => {
            if db.is_empty() {
                warn!(
                    "JA3 fingerprint database at {:?} is empty - classification will return Suspicious for all hashes",
                    db_path
                );
            } else {
                info!(
                    "Loaded {} JA3/JA4 fingerprints from {:?}",
                    db.len(),
                    db_path
                );
            }
            db
        }
        Err(e) => {
            warn!(
                "Could not load JA3 fingerprint database from {:?}: {} - continuing with empty DB",
                db_path, e
            );
            Ja3Database::default()
        }
    }
}

/// One address per line; blank lines and `#` comments ignored.
fn parse_address_list(body: &str) -> std::collections::HashSet<IpAddr> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    /// A body that sends a part and stops is let go at its allowance
    #[tokio::test(start_paused = true)]
    async fn a_body_that_stops_arriving_falls_behind_its_pace() {
        use futures_util::StreamExt;
        let stalls = futures_util::stream::once(async {
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"part of a body"))
        })
        .chain(futures_util::stream::pending());
        let config = SecurityConfig {
            body_timeout_secs: 2,
            body_min_rate: 500,
            ..SecurityConfig::default()
        };
        let mut reservation = crate::body_budget::Reservation::new();
        let read = read_body(
            Body::from_stream(stalls),
            1 << 20,
            &mut reservation,
            crate::body_pace::BodyPace::starting_now(&config),
        )
        .await;
        assert!(matches!(read, Err(BodyRefusal::TooSlow)));
        // A whole body in time is read whole
        let mut reservation = crate::body_budget::Reservation::new();
        let read = read_body(
            Body::from("all of it"),
            1 << 20,
            &mut reservation,
            crate::body_pace::BodyPace::starting_now(&config),
        )
        .await;
        assert!(matches!(read, Ok(ref b) if b == b"all of it"));
    }

    use super::*;

    /// A route documented for scripts admits curl without a key; one that
    /// admits only credentialed clients still wants the key; a plain route
    /// admits neither.
    #[test]
    fn programmatic_routes_admit_generic_clients_without_a_credential() {
        let none = axum::http::HeaderMap::new();
        let mut keyed = axum::http::HeaderMap::new();
        keyed.insert("x-api-key", "k".parse().unwrap());
        let programmatic = RequestPolicy {
            programmatic_clients: true,
            ..RequestPolicy::default()
        };
        let credentialed = RequestPolicy {
            credentialed_clients: true,
            ..RequestPolicy::default()
        };
        assert!(generic_client_allowed(&programmatic, &none));
        assert!(generic_client_allowed(&programmatic, &keyed));
        assert!(!generic_client_allowed(&credentialed, &none));
        assert!(generic_client_allowed(&credentialed, &keyed));
        assert!(!generic_client_allowed(&RequestPolicy::default(), &keyed));
    }

    /// Regression: the bypass list must match ADDRESSES, not their spelling.
    ///
    /// Every call site compared `ip.to_string()` against the raw config strings.
    /// `to_string()` emits the canonical compressed form, so any other valid
    /// spelling of the same IPv6 address silently failed to match. Found on
    /// 2026-09-03: this platform's bypass entry was its IPv4 address, the box
    /// egressed over IPv6, and the exemption never applied to a single request.
    #[tokio::test]
    async fn test_ip_list_matches_any_spelling_of_the_same_address() {
        use crate::config::ip_list_contains;

        let list = vec![
            "2607:f1c0:f064:5800:0:0:0:1".to_string(), // uncompressed
            "203.0.113.5".to_string(),
            "  198.51.100.9  ".to_string(), // operator whitespace
            "not-an-ip".to_string(),        // must not panic
        ];

        let compressed: IpAddr = "2607:f1c0:f064:5800::1".parse().unwrap();
        let upper: IpAddr = "2607:F1C0:F064:5800::1".parse().unwrap();
        assert!(
            ip_list_contains(&list, &compressed),
            "compressed IPv6 must match an uncompressed list entry"
        );
        assert!(
            ip_list_contains(&list, &upper),
            "IPv6 spelling is case-insensitive; matching must be too"
        );
        assert!(ip_list_contains(&list, &"203.0.113.5".parse().unwrap()));
        assert!(
            ip_list_contains(&list, &"198.51.100.9".parse().unwrap()),
            "a padded entry must still match"
        );
        assert!(!ip_list_contains(&list, &"203.0.113.6".parse().unwrap()));
        assert!(!ip_list_contains(&list, &"::1".parse().unwrap()));
    }

    /// A reload whose configuration is unchanged still picks up a JA3/JA4
    /// database replaced at the same path (the weekly refresh renames a new
    /// file into place and sends SIGHUP, rather than restarting the proxy),
    /// and one that finds the file unchanged leaves the loaded database alone.
    #[tokio::test]
    async fn a_reload_picks_up_a_replaced_fingerprint_database() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("ja3.json");
        let entry = |hash: &str| {
            format!(r#"{{"hash":"{hash}","classification":"api_client","description":"test"}}"#)
        };
        std::fs::write(
            &path,
            format!("[{}]", entry("61d50e7771aee7f2f4b89a7200b4d45e")),
        )
        .expect("write");
        let mut config = ProxyConfig::default();
        config.fingerprint.fingerprint_db_path = Some(path.clone());
        config.security.geoip_db_path = None;
        config.security.geoip_asn_db_path = None;
        let security = SecurityState::new(&config);
        assert_eq!(security.ja3_db.load().len(), 1);

        let before = security.ja3_db.load_full();
        security.apply_reloaded_config(&config);
        assert!(
            Arc::ptr_eq(&before, &security.ja3_db.load_full()),
            "an unchanged file is not loaded again"
        );

        let staged = dir.path().join("ja3.json.new");
        std::fs::write(
            &staged,
            format!(
                "[{},{}]",
                entry("61d50e7771aee7f2f4b89a7200b4d45e"),
                entry("49a6cf42956937669a01438f26e7c609")
            ),
        )
        .expect("write");
        std::fs::rename(&staged, &path).expect("rename");
        security.apply_reloaded_config(&config);
        assert_eq!(
            security.ja3_db.load().len(),
            2,
            "the replaced file is loaded"
        );
    }

    /// Regression: `pentest_bypass_ips` must survive the error-rate heuristic.
    ///
    /// `record_request` auto-blocks on a burst of 4xx. It exempted trusted IPs
    /// and Verified crawlers, but not pentest sources — even though `evaluate`
    /// documents them as "inspected but never rate-limited or auto-banned" — and
    /// not Pending crawlers, which `evaluate` also refuses to auto-ban. A red-team
    /// run, or any bypass address collecting 403s, banned itself for the whole
    /// auto_block_duration. Hit on 2026-09-03 while load-testing a proposal site:
    /// the platform's own egress IP was in pentest_bypass_ips and still got a
    /// 403 "Access denied - IP blocked".
    #[tokio::test]
    async fn test_pentest_bypass_survives_error_rate_autoblock() {
        let mut config = ProxyConfig::default();
        config.security.pentest_bypass_ips = vec!["203.0.113.77".to_string()];
        // Make the heuristic trivially easy to trip.
        config.security.error_4xx_threshold = 1;
        config.security.min_requests_for_error_check = 1;
        config.security.error_rate_threshold = 0.1;
        config.security.auto_block_threshold = 1;

        let security = SecurityState::new(&config);

        let bypass: IpAddr = "203.0.113.77".parse().unwrap();
        let ordinary: IpAddr = "203.0.113.78".parse().unwrap();

        for _ in 0..20 {
            security.record_request(bypass, StatusCode::FORBIDDEN);
            security.record_request(ordinary, StatusCode::FORBIDDEN);
        }

        assert!(
            security.is_blocked(&bypass).is_none(),
            "a pentest_bypass_ips address must never be auto-banned by the \
             error-rate heuristic"
        );
        assert!(
            security.is_blocked(&ordinary).is_some(),
            "an ordinary address with the same 4xx burst must still be blocked, \
             or the test proves nothing"
        );
    }

    /// Regression: `[rate_limiting] enabled = false` must disable the whole
    /// section, connection rate limiting included.
    ///
    /// It did not. The connection limiter was gated only on its own
    /// `connection_rate_limit` flag, which defaults to `true` at 10 conn/s, and
    /// it blocks for `auto_block_duration_secs` on the *first* offence with no
    /// counter to cross. So an operator who turned the section off still had
    /// clients banned for five minutes by the half of it that ignored the switch.
    ///
    /// Invisible over loopback, because `is_trusted()` short-circuits the entire
    /// per-request security block before any of this runs. Found on 2026-09-07
    /// by benchmarking from a non-loopback address with every security feature
    /// disabled: the load generator was banned inside a second and 100% of
    /// 820,380 requests came back 4xx.
    #[tokio::test]
    async fn tor_exit_list_parsing_and_blocking() {
        let parsed = parse_address_list("# comment\n185.220.101.1\n\n2a0b:f4c2::1\nnot-an-ip\n");
        assert_eq!(parsed.len(), 2);

        let mut config = ProxyConfig::default();
        config.security.block_tor_exit_nodes = true;
        // Unroutable, so the background fetch fails fast and keeps the empty list.
        config.security.tor_exit_list_url = "http://127.0.0.1:9/none".into();
        let security = SecurityState::new(&config);
        let ip: IpAddr = "185.220.101.1".parse().unwrap();
        assert!(
            security.geo_block_reason(&ip).is_none(),
            "empty list blocks nothing"
        );
        security.tor_exits.store(Arc::new(parsed));
        assert_eq!(
            security.geo_block_reason(&ip).as_deref(),
            Some("Tor exit node")
        );

        config.security.block_tor_exit_nodes = false;
        let security = SecurityState::new(&config);
        security
            .tor_exits
            .store(Arc::new(parse_address_list("185.220.101.1")));
        assert!(security.geo_block_reason(&ip).is_none(), "off means off");
    }

    /// The production settings, from an address that is neither trusted nor a
    /// pentest source.
    fn production_rate_limits() -> (SecurityState, IpAddr) {
        let mut config = ProxyConfig::default();
        config.rate_limiting.enabled = true;
        config.rate_limiting.requests_per_second = 200;
        config.rate_limiting.burst_size = 300;
        config.rate_limiting.connection_rate_limit = true;
        config.rate_limiting.connections_per_second = 50;
        (SecurityState::new(&config), "203.0.113.9".parse().unwrap())
    }

    /// A route's own rate is the rate its requests are held to, in a bucket
    /// of their own; a reload that changes a rate drops the buckets at the old
    #[tokio::test]
    async fn a_route_with_its_own_rate_is_held_to_it() {
        let (security, ip) = production_rate_limits();
        let headers = HeaderMap::new();
        let view = SecurityRequestView {
            ip,
            peer_port: Some(55064),
            method: "POST",
            path: "/login",
            query: "",
            headers: &headers,
            body: None,
            version: None,
            authority: None,
            raw_path: None,
        };
        let strict = RequestPolicy {
            rate_limit_override: Some(RateLimitConfig {
                enabled: true,
                requests_per_second: 1,
                burst_size: 3,
                connection_rate_limit: false,
                ..RateLimitConfig::default()
            }),
            ..RequestPolicy::default()
        };
        let allowed = (0..10)
            .filter(|_| matches!(security.evaluate(&view, &strict), SecurityDecision::Allow))
            .count();
        assert_eq!(allowed, 3, "the route's burst, not the global 300");
        // The rest of the site keeps its own budget
        assert!(matches!(
            security.evaluate(&view, &RequestPolicy::default()),
            SecurityDecision::Allow
        ));

        // A reload to another global rate drops the buckets at the old one
        let global = RateQuota::of(&security.rate_config.read());
        assert!(security.ip_rate_limiters.contains_key(&(ip, global)));
        let mut reloaded = ProxyConfig::default();
        reloaded.rate_limiting.enabled = true;
        reloaded.rate_limiting.requests_per_second = 20;
        reloaded.rate_limiting.burst_size = 40;
        security.apply_reloaded_config(&reloaded);
        assert!(!security.ip_rate_limiters.contains_key(&(ip, global)));
        assert_eq!(
            security.ip_rate_limiters.len(),
            0,
            "the route's rate is no longer configured either"
        );
    }

    /// 2026-10-03: a visitor's first load of /encryption/ over one HTTP/3
    /// connection sent 53 requests in a second and was banned for 300 s as a
    /// connection flood. Every request on a connection shares its source port.
    #[tokio::test]
    async fn a_page_load_on_one_connection_is_one_connection() {
        let (security, ip) = production_rate_limits();
        let headers = HeaderMap::new();
        for _ in 0..120 {
            let view = SecurityRequestView {
                ip,
                peer_port: Some(55064),
                method: "GET",
                path: "/encryption/js/browser-crypto/algorithms.js",
                query: "",
                headers: &headers,
                body: None,
                version: None,
                authority: None,
                raw_path: None,
            };
            assert!(matches!(
                security.evaluate(&view, &RequestPolicy::default()),
                SecurityDecision::Allow
            ));
        }
        assert!(security.is_blocked(&ip).is_none());
    }

    #[tokio::test]
    async fn new_connections_past_the_limit_are_still_refused_and_banned() {
        let (security, ip) = production_rate_limits();
        let headers = HeaderMap::new();
        let decisions: Vec<_> = (0..51u16)
            .map(|n| {
                // Each connection makes a few requests; only its first counts.
                let view = SecurityRequestView {
                    ip,
                    peer_port: Some(40_000 + n),
                    method: "GET",
                    path: "/",
                    query: "",
                    headers: &headers,
                    body: None,
                    version: None,
                    authority: None,
                    raw_path: None,
                };
                let first = security.evaluate(&view, &RequestPolicy::default());
                if matches!(first, SecurityDecision::Allow) {
                    for _ in 0..2 {
                        assert!(matches!(
                            security.evaluate(&view, &RequestPolicy::default()),
                            SecurityDecision::Allow
                        ));
                    }
                }
                first
            })
            .collect();
        assert!(decisions[..50]
            .iter()
            .all(|d| matches!(d, SecurityDecision::Allow)));
        assert!(matches!(
            decisions[50],
            SecurityDecision::RateLimited {
                kind: RateLimitKind::Connection,
                ..
            }
        ));
        assert!(security.is_blocked(&ip).is_some());
    }

    #[tokio::test]
    async fn without_a_port_every_call_counts() {
        let (security, ip) = production_rate_limits();
        assert!((0..50).all(|_| !security.connection_rate_exceeded(ip, None, 50)));
        assert!(security.connection_rate_exceeded(ip, None, 50));
    }

    /// Within the startup grace the connection-rate limit does not count: the
    /// connections that queued while the process started arrive together
    #[tokio::test]
    async fn the_connection_rate_limit_waits_out_the_startup_grace() {
        let (security, ip) = production_rate_limits();
        let security = security.with_startup_grace(Duration::from_secs(60));
        assert!((0..500).all(|_| !security.connection_rate_exceeded(ip, None, 50)));
        let (counting, ip) = production_rate_limits();
        let counting = counting.with_startup_grace(Duration::ZERO);
        assert!((0..50).all(|_| !counting.connection_rate_exceeded(ip, None, 50)));
        assert!(counting.connection_rate_exceeded(ip, None, 50));
    }

    /// Against the real GeoLite2 databases when present (every node has them,
    /// where the defaults name them; a checkout may hold a copy in data/geoip).
    #[cfg(feature = "geoip")]
    #[tokio::test]
    async fn asn_country_allowlist_and_region_blocking() {
        let pick = |installed: &'static str, checkout: &'static str| {
            let installed = std::path::Path::new(installed);
            if installed.exists() {
                installed
            } else {
                std::path::Path::new(checkout)
            }
        };
        let city = pick(
            "/var/lib/pqcrypta-proxy/geoip/GeoLite2-City.mmdb",
            "data/geoip/GeoLite2-City.mmdb",
        );
        let asn = pick(
            "/var/lib/pqcrypta-proxy/geoip/GeoLite2-ASN.mmdb",
            "data/geoip/GeoLite2-ASN.mmdb",
        );
        if !city.exists() || !asn.exists() {
            eprintln!("GeoLite2 databases not present; skipping");
            return;
        }
        let google: IpAddr = "8.8.8.8".parse().unwrap();
        let base = || {
            let mut c = ProxyConfig::default();
            c.security.geoip_db_path = Some(city.to_path_buf());
            c.security.geoip_asn_db_path = Some(asn.to_path_buf());
            c
        };

        let mut c = base();
        c.security.blocked_asns = vec![15169];
        assert_eq!(
            SecurityState::new(&c).geo_block_reason(&google).as_deref(),
            Some("AS15169")
        );

        let mut c = base();
        c.security.allowed_countries = vec!["GB".into()];
        let reason = SecurityState::new(&c).geo_block_reason(&google).unwrap();
        assert!(reason.contains("not allowed"), "{reason}");

        let mut c = base();
        c.security.allowed_countries = vec!["us".into()]; // case-insensitive
        assert!(SecurityState::new(&c).geo_block_reason(&google).is_none());

        // A region the lookup reports, blocked by its ISO 3166-2 code.
        let db = GeoIpDb::new(city).unwrap();
        let probe: IpAddr = "128.111.1.1".parse().unwrap(); // UC Santa Barbara
        if let Some(region) = db.lookup(probe).and_then(|l| l.regions.first().cloned()) {
            let mut c = base();
            c.security.blocked_regions = vec![region.clone()];
            assert_eq!(
                SecurityState::new(&c).geo_block_reason(&probe),
                Some(format!("region {region}"))
            );
        }
    }

    /// `[security.validation]` refuses with the status that names the problem,
    /// through the one evaluator both transports call.
    #[tokio::test]
    async fn request_validation_refuses_with_the_right_status() {
        let ip: IpAddr = "203.0.113.44".parse().unwrap();
        let policy = RequestPolicy::default();
        let mut config = ProxyConfig::default();
        config.rate_limiting.enabled = false;
        config.security.validation.max_uri_length = 32;
        config.security.validation.allowed_methods = vec!["GET".into(), "HEAD".into()];
        config.security.validation.max_headers_count = 3;
        let security = SecurityState::new(&config);

        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "Mozilla/5.0".parse().unwrap());
        let status =
            |method: &'static str, path: &'static str, query: &'static str, h: &HeaderMap| {
                match security.evaluate(
                    &SecurityRequestView {
                        ip,
                        peer_port: None,
                        method,
                        path,
                        query,
                        headers: h,
                        body: None,
                        version: None,
                        authority: None,
                        raw_path: None,
                    },
                    &policy,
                ) {
                    SecurityDecision::InvalidRequest { status, .. } => status,
                    SecurityDecision::Allow => 200,
                    other => panic!("unexpected {other:?}"),
                }
            };
        assert_eq!(status("GET", "/ok", "", &headers), 200);
        assert_eq!(
            status("GET", "/a-path-that-is-far-too-long-for-this", "", &headers),
            414
        );
        assert_eq!(status("GET", "/file%00.php", "", &headers), 400);
        assert_eq!(status("GET", "/x", "q=%00", &headers), 400);
        assert_eq!(status("DELETE", "/x", "", &headers), 405);
        let mut many = headers.clone();
        for i in 0..4 {
            many.insert(
                http::HeaderName::from_bytes(format!("x-h{i}").as_bytes()).unwrap(),
                "1".parse().unwrap(),
            );
        }
        assert_eq!(status("GET", "/x", "", &many), 431);

        config.security.validation.enabled = false;
        let security = SecurityState::new(&config);
        assert!(matches!(
            security.evaluate(
                &SecurityRequestView {
                    ip,
                    peer_port: None,
                    method: "DELETE",
                    path: "/x",
                    query: "",
                    headers: &headers,
                    body: None,
                    version: None,
                    authority: None,
                    raw_path: None,
                },
                &policy
            ),
            SecurityDecision::Allow
        ));
    }

    /// With `[security.challenge]` on, a page load from an address a
    /// heuristic blocked gets the interstitial; a browser that solves it is
    /// let through; a block an operator made stands; and the challenge's own
    /// address answers a blocked client.
    #[tokio::test]
    async fn a_heuristic_block_becomes_a_challenge_a_solution_lifts() {
        use sha2::{Digest, Sha256};
        let mut config = ProxyConfig::default();
        config.security.challenge.enabled = true;
        config.security.challenge.max_number = 500;
        let security = SecurityState::new(&config);
        let policy = RequestPolicy::default();
        let ip: IpAddr = "198.51.100.23".parse().unwrap();
        security.block_ip(
            ip,
            BlockReason::RateLimitExceeded,
            Some(Duration::from_secs(300)),
        );

        let mut page_load = HeaderMap::new();
        page_load.insert(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
                .parse()
                .unwrap(),
        );
        page_load.insert("sec-fetch-mode", "navigate".parse().unwrap());
        let mut fetch = page_load.clone();
        fetch.insert("sec-fetch-mode", "cors".parse().unwrap());
        let view = |path: &'static str, query: &'static str, headers: &'static HeaderMap| {
            SecurityRequestView {
                ip,
                peer_port: None,
                method: "GET",
                path,
                query,
                headers,
                body: None,
                version: None,
                authority: None,
                raw_path: None,
            }
        };
        let page_load: &'static HeaderMap = Box::leak(Box::new(page_load));
        let fetch: &'static HeaderMap = Box::leak(Box::new(fetch));

        // A fetch is refused as before; a page load gets the interstitial
        assert!(matches!(
            security.evaluate(&view("/docs", "", fetch), &policy),
            SecurityDecision::Blocked(_)
        ));
        let SecurityDecision::Challenge { page } =
            security.evaluate(&view("/docs", "", page_load), &policy)
        else {
            panic!("a page load from a heuristically blocked address is challenged");
        };
        let rendering = decision_rendering(
            &SecurityDecision::Challenge { page: page.clone() },
            None,
            &config.security,
        )
        .unwrap();
        assert!(rendering.carries_body);
        assert!(rendering
            .headers
            .iter()
            .any(|(k, v)| *k == "content-security-policy" && v.contains("script-src 'self'")));

        // The page's challenge, solved as the worker would
        let start = page.find("data-challenge=\"").unwrap() + "data-challenge=\"".len();
        let json = page[start..start + page[start..].find('"').unwrap()].replace("&quot;", "\"");
        let c: serde_json::Value = serde_json::from_str(&json).unwrap();
        let salt = c["salt"].as_str().unwrap();
        let number = (0..=c["maxnumber"].as_u64().unwrap())
            .find(|n| {
                hex::encode(Sha256::digest(format!("{salt}{n}")))
                    == c["challenge"].as_str().unwrap()
            })
            .unwrap();
        let solution = serde_json::json!({
            "algorithm": "SHA-256", "challenge": c["challenge"], "number": number,
            "salt": salt, "signature": c["signature"],
        });
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            solution.to_string(),
        );
        let query: &'static str =
            Box::leak(format!("solution={encoded}&return=%2Fdocs").into_boxed_str());
        let SecurityDecision::ChallengePassed { cookie, location } = security.evaluate(
            &view("/.well-known/pqcrypta-challenge/pass", query, page_load),
            &policy,
        ) else {
            panic!("the pass address answers a blocked client");
        };
        assert_eq!(location, "/docs");
        assert!(cookie.starts_with("__Host-pqcrypta-pass=") && cookie.contains("Secure; HttpOnly"));
        // Spent: the same solution again is refused
        assert!(matches!(
            security.evaluate(
                &view("/.well-known/pqcrypta-challenge/pass", query, page_load),
                &policy
            ),
            SecurityDecision::ChallengeFailed { .. }
        ));

        // With the pass, the page load and the fetch both go through
        let value = cookie.split(';').next().unwrap().to_string();
        let mut passed = page_load.clone();
        passed.insert("cookie", value.parse().unwrap());
        let passed: &'static HeaderMap = Box::leak(Box::new(passed));
        assert!(matches!(
            security.evaluate(&view("/docs", "", passed), &policy),
            SecurityDecision::Allow
        ));

        // An operator's block stands, pass or not
        security.block_ip(ip, BlockReason::Manual, None);
        assert!(matches!(
            security.evaluate(&view("/docs", "", passed), &policy),
            SecurityDecision::Blocked(_)
        ));

        // The script is served, to anyone
        assert!(matches!(
            security.evaluate(
                &view("/.well-known/pqcrypta-challenge/worker.js", "", fetch),
                &policy
            ),
            SecurityDecision::ChallengeAsset { .. }
        ));
        assert_eq!(
            security
                .challenger
                .passed
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            security
                .challenger
                .failed
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    /// A route with `challenge = true` asks every page load for a pass; with
    /// the challenge off nothing is served under its address.
    #[tokio::test]
    async fn a_challenge_route_asks_every_page_load() {
        let mut config = ProxyConfig::default();
        config.security.challenge.enabled = true;
        let security = SecurityState::new(&config);
        let policy = RequestPolicy {
            challenge: true,
            ..RequestPolicy::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
                .parse()
                .unwrap(),
        );
        headers.insert("accept", "text/html,application/xhtml+xml".parse().unwrap());
        let view = SecurityRequestView {
            ip: "198.51.100.24".parse().unwrap(),
            peer_port: None,
            method: "GET",
            path: "/signup",
            query: "",
            headers: &headers,
            body: None,
            version: None,
            authority: None,
            raw_path: None,
        };
        assert!(matches!(
            security.evaluate(&view, &policy),
            SecurityDecision::Challenge { .. }
        ));
        assert!(matches!(
            security.evaluate(&view, &RequestPolicy::default()),
            SecurityDecision::Allow
        ));

        let off = SecurityState::new(&ProxyConfig::default());
        let asset = SecurityRequestView {
            path: "/.well-known/pqcrypta-challenge/challenge.js",
            ..view
        };
        assert!(matches!(
            off.evaluate(&asset, &policy),
            SecurityDecision::Allow
        ));
    }

    /// The scanner-UA exemption is configuration: a path is exempt only when
    /// `waf.scanner_ua_exempt_paths` says so, and injection scanning still runs.
    #[tokio::test]
    async fn scanner_ua_exemption_comes_from_config() {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "curl/8.5.0".parse().unwrap());
        let policy = RequestPolicy::default();
        let ip: IpAddr = "203.0.113.43".parse().unwrap();
        let view = |path: &'static str| SecurityRequestView {
            ip,
            peer_port: None,
            method: "GET",
            path,
            query: "",
            headers: &headers,
            body: None,
            version: None,
            authority: None,
            raw_path: None,
        };
        let mut config = ProxyConfig::default();
        config.waf.enabled = true;
        config.waf.block_scanner_uas = true;
        config.rate_limiting.enabled = false;
        config.security.auto_block_threshold = u32::MAX;

        let security = SecurityState::new(&config);
        assert!(matches!(
            security.evaluate(&view("/robots.txt"), &policy),
            SecurityDecision::Allow
        ));
        assert!(
            !matches!(
                security.evaluate(&view("/stream/downloads/agent"), &policy),
                SecurityDecision::Allow
            ),
            "a site path is not exempt until configured"
        );

        config
            .waf
            .scanner_ua_exempt_paths
            .push(r"^/stream/downloads/".to_string());
        let security = SecurityState::new(&config);
        assert!(matches!(
            security.evaluate(&view("/stream/downloads/agent"), &policy),
            SecurityDecision::Allow
        ));
    }

    /// A crawler's name its operator's own list refutes is refused where the
    /// WAF blocks, on a path no WAF rule refuses; the name from the
    /// operator's own address, a client on the person's own machine, a route
    /// in detect mode and the switch off are let through
    #[tokio::test]
    async fn a_refuted_crawler_name_is_refused_where_the_waf_blocks() {
        let mut config = ProxyConfig::default();
        config.waf.enabled = true;
        config.rate_limiting.enabled = false;
        config.security.auto_block_threshold = u32::MAX;
        let with_ranges = |config: &ProxyConfig| {
            let security = SecurityState::new(config);
            let verifier = crate::crawler_verify::CrawlerVerifier::new_inline();
            verifier.set_ranges("openai-user", &["23.98.142.176/28"]);
            verifier.set_ranges("anthropic", &["216.73.216.0/22"]);
            security.crawler_verifier.store(Arc::new(verifier));
            security
        };
        let ask = |security: &SecurityState, ip: &str, ua: &str, policy: &RequestPolicy| {
            let mut headers = HeaderMap::new();
            headers.insert(
                hyper::header::USER_AGENT,
                hyper::header::HeaderValue::from_str(ua).unwrap(),
            );
            let view = SecurityRequestView {
                ip: ip.parse().unwrap(),
                peer_port: None,
                method: "GET",
                path: "/pricing/",
                query: "",
                headers: &headers,
                body: None,
                version: None,
                authority: None,
                raw_path: None,
            };
            security.evaluate(&view, policy)
        };
        let chatgpt = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)";
        let claude_code = "Claude-User (claude-code/2.1.287; +https://support.anthropic.com/)";
        let warp = "104.28.218.185";
        let block = RequestPolicy::default();

        let security = with_ranges(&config);
        match ask(&security, warp, chatgpt, &block) {
            SecurityDecision::WafBlock { rule } => assert_eq!(rule, "ai-crawler-spoof:openai-user"),
            other => panic!("a refuted name is refused, got {other:?}"),
        }
        assert!(matches!(
            ask(&security, "23.98.142.180", chatgpt, &block),
            SecurityDecision::Allow
        ));
        assert!(matches!(
            ask(&security, warp, claude_code, &block),
            SecurityDecision::Allow
        ));
        let detect = RequestPolicy {
            waf_mode: Some("detect".to_string()),
            ..RequestPolicy::default()
        };
        assert!(matches!(
            ask(&security, warp, chatgpt, &detect),
            SecurityDecision::Allow
        ));

        config.security.refuse_refuted_crawler_names = false;
        let off = with_ranges(&config);
        assert!(matches!(
            ask(&off, warp, chatgpt, &block),
            SecurityDecision::Allow
        ));
    }

    #[tokio::test]
    async fn test_rate_limiting_disabled_also_disables_connection_limiter() {
        let headers = HeaderMap::new();
        let policy = RequestPolicy::default();
        // Not loopback: loopback is unconditionally trusted and would skip
        // everything under test, which is exactly why this went unnoticed.
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let view = SecurityRequestView {
            ip,
            peer_port: None,
            method: "GET",
            path: "/",
            query: "",
            headers: &headers,
            body: None,
            version: None,
            authority: None,
            raw_path: None,
        };

        let mut config = ProxyConfig::default();
        config.rate_limiting.enabled = false;
        // Left at its default of true, which is the whole point: an operator
        // disabling the section does not go on to disable each field inside it.
        assert!(config.rate_limiting.connection_rate_limit);
        let security = SecurityState::new(&config);

        // Far past connections_per_second (50) in one window; no port, so
        // every call counts as a new connection.
        for _ in 0..150 {
            let decision = security.evaluate(&view, &policy);
            assert!(
                matches!(decision, SecurityDecision::Allow),
                "with the section disabled every request must be allowed, got {decision:?}"
            );
        }
        assert!(
            security.is_blocked(&ip).is_none(),
            "a disabled [rate_limiting] section must not ban anyone"
        );

        // And the limiter must still work when the section is on, or the fix
        // above would be indistinguishable from deleting the feature.
        let mut on = ProxyConfig::default();
        on.rate_limiting.enabled = true;
        on.rate_limiting.connection_rate_limit = true;
        on.rate_limiting.connections_per_second = 10;
        let security = SecurityState::new(&on);
        for _ in 0..50 {
            let _ = security.evaluate(&view, &policy);
        }
        assert!(
            security.is_blocked(&ip).is_some(),
            "with the section enabled the connection limiter must still fire"
        );
    }

    /// Regression: an operator unblock must take effect on the running proxy.
    ///
    /// `reload_blocklist_from_files` used to only ever INSERT, so once an IP was
    /// in the in-memory map, clearing its `security_blocklist` row (or clicking
    /// unblock in the threat dashboard) did nothing until the entry expired or
    /// the process restarted. On 2026-08-18 that left this platform's own web
    /// server locked out of api.pqcrypta.com for the full 72-hour block window.
    #[tokio::test]
    async fn test_reload_releases_ips_removed_from_sync_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blocked_ips.json");

        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        security.config.write().blocklist_dir = dir.path().to_path_buf();

        let synced: IpAddr = "203.0.113.10".parse().unwrap();
        let self_raised: IpAddr = "203.0.113.20".parse().unwrap();

        // Sync file contains one IP; the proxy independently blocks another.
        std::fs::write(&file, r#"[{"ip":"203.0.113.10","expires_at":null}]"#).unwrap();
        security.reload_blocklist_from_files();
        security.block_ip(self_raised, BlockReason::TooManyErrors, None);

        assert!(security.is_blocked(&synced).is_some());
        assert!(security.is_blocked(&self_raised).is_some());

        // Operator clears the row → it disappears from the synced file.
        std::fs::write(&file, "[]").unwrap();
        security.reload_blocklist_from_files();

        assert!(
            security.is_blocked(&synced).is_none(),
            "IP removed from the sync file must be released from memory"
        );
        assert!(
            security.is_blocked(&self_raised).is_some(),
            "a block the proxy raised itself is not managed by the sync file \
             and must survive the reconcile"
        );
    }

    /// An address of a shared egress network is spared the proxy's own
    /// automatic blocks, a peer's for one included, and only those: an
    /// operator's stands, and an address outside the networks is blocked.
    #[tokio::test]
    async fn a_shared_egress_address_is_spared_automatic_blocks_alone() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared_egress.json");
        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        {
            let mut c = security.config.write();
            c.blocklist_dir = dir.path().to_path_buf();
            c.shared_egress_file = Some(shared.clone());
        }
        std::fs::write(
            &shared,
            r#"[{"net":"198.51.100.0/24","what":"A relay's egress"},{"net":"not a network","what":"x"},{"net":"2001:db8:5::/48","what":"A VPN's egress"}]"#,
        )
        .unwrap();
        security.reload_blocklist_from_files();
        let relay: IpAddr = "198.51.100.7".parse().unwrap();
        let vpn: IpAddr = "2001:db8:5::9".parse().unwrap();
        let own: IpAddr = "203.0.113.40".parse().unwrap();
        assert_eq!(
            security.shared_egress_of(relay).as_deref(),
            Some("A relay's egress")
        );
        let minute = Some(Duration::from_secs(60));
        for reason in [
            BlockReason::RateLimitExceeded,
            BlockReason::ConnectionLimitExceeded,
            BlockReason::SuspiciousFingerprint,
            BlockReason::TooManyErrors,
        ] {
            security.block_ip(relay, reason.clone(), minute);
            security.block_ip(vpn, reason.clone(), minute);
            assert!(security.is_blocked(&relay).is_none(), "{reason:?}");
            assert!(security.is_blocked(&vpn).is_none(), "{reason:?}");
        }
        assert!(!security.block_ip_from_mesh(
            relay,
            "peer",
            BlockReason::TooManyErrors,
            Duration::from_secs(60)
        ));
        assert!(security.is_blocked(&relay).is_none());
        security.block_ip(own, BlockReason::TooManyErrors, minute);
        assert!(
            security.is_blocked(&own).is_some(),
            "an address outside them is blocked"
        );
        security.block_ip(relay, BlockReason::Manual, minute);
        assert!(
            security.is_blocked(&relay).is_some(),
            "an operator's block stands"
        );

        // A torn file keeps the networks last read; a removed one names none
        std::fs::write(&shared, "[{\"net\":").unwrap();
        security.reload_blocklist_from_files();
        assert!(security.shared_egress_of(vpn).is_some());
        std::fs::remove_file(&shared).unwrap();
        security.reload_blocklist_from_files();
        assert!(security.shared_egress_of(vpn).is_none());
    }

    /// What is held of the shared egress file is said, and written where a
    /// fleet reads it: the networks, the entries skipped, the bytes' SHA-256,
    /// when the file changed and was read, and a failed read since.
    #[tokio::test]
    async fn what_is_held_of_the_shared_egress_file_is_said() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared_egress.json");
        let status = dir.path().join("shared-egress-status.json");
        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        {
            let mut c = security.config.write();
            c.blocklist_dir = dir.path().to_path_buf();
            c.shared_egress_file = Some(shared.clone());
            c.shared_egress_status_file = Some(status.clone());
        }
        let read = |p: &std::path::Path| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
        };
        // None on disk: said so
        security.reload_blocklist_from_files();
        assert_eq!(read(&status)["networks"], 0);
        assert!(read(&status)["sha256"].is_null());

        let body =
            r#"[{"net":"198.51.100.0/24","what":"A relay's egress"},{"net":"bad","what":"x"}]"#;
        std::fs::write(&shared, body).unwrap();
        security.reload_blocklist_from_files();
        let said = read(&status);
        assert_eq!(said["networks"], 1);
        assert_eq!(said["skipped"], 1);
        assert_eq!(said["sha256"], hex::encode(Sha256::digest(body.as_bytes())));
        assert!(said["file_modified"].is_string() && said["loaded_at"].is_string());
        assert!(said["failed_at"].is_null());
        assert_eq!(security.shared_egress.load().status(), said);

        // A torn file: the networks held stay, the failure is said
        std::fs::write(&shared, "[{").unwrap();
        security.reload_blocklist_from_files();
        let said = read(&status);
        assert_eq!(said["networks"], 1);
        assert_eq!(said["sha256"], hex::encode(Sha256::digest(body.as_bytes())));
        assert!(said["failed_at"].is_string() && said["failure"].is_string());
    }

    /// The lists in `blocklist_files` are held with `blocked_ips.json`: their
    /// union is blocked, a ban no list names is released, a list that does
    /// not parse releases nothing, and an entry takes its list's new expiry.
    #[tokio::test]
    async fn test_reload_unions_the_listed_blocklist_files() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("blocked_ips.json");
        let fleet = dir.path().join("fleet.json");

        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        {
            let mut c = security.config.write();
            c.blocklist_dir = dir.path().to_path_buf();
            c.blocklist_files = vec![fleet.clone(), dir.path().join("absent.json")];
        }
        let in_main: IpAddr = "203.0.113.30".parse().unwrap();
        let in_fleet: IpAddr = "203.0.113.31".parse().unwrap();
        let in_both: IpAddr = "203.0.113.32".parse().unwrap();
        let soon = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let later_on = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(168)).to_string();
        let expiry = |ip: &IpAddr| security.blocked_ips.get(ip).map(|i| i.expires_at);

        std::fs::write(
            &main,
            format!(r#"[{{"ip":"203.0.113.30","expires_at":null}},{{"ip":"203.0.113.32","expires_at":"{soon}"}}]"#),
        )
        .unwrap();
        std::fs::write(
            &fleet,
            format!(r#"[{{"ip":"203.0.113.31","expires_at":"{soon}"}},{{"ip":"203.0.113.32","expires_at":"{later_on}"}}]"#),
        )
        .unwrap();
        security.reload_blocklist_from_files();
        for ip in [in_main, in_fleet, in_both] {
            assert!(security.is_blocked(&ip).is_some(), "{ip}");
        }
        // Named by two lists, the later expiry holds
        let both = expiry(&in_both).unwrap().unwrap();
        assert!(both > Instant::now() + Duration::from_hours(100));

        // The fleet's ban is extended: the held block takes the new expiry
        std::fs::write(
            &fleet,
            format!(r#"[{{"ip":"203.0.113.31","expires_at":"{later_on}"}}]"#),
        )
        .unwrap();
        security.reload_blocklist_from_files();
        let extended = expiry(&in_fleet).unwrap().unwrap();
        assert!(extended > Instant::now() + Duration::from_hours(100));
        // ...and in_both, now named by the main list alone, takes its expiry
        let shortened = expiry(&in_both).unwrap().unwrap();
        assert!(shortened < Instant::now() + Duration::from_hours(2));

        // A torn list releases nothing
        std::fs::write(&fleet, "[{\"ip\":").unwrap();
        std::fs::write(&main, "[]").unwrap();
        security.reload_blocklist_from_files();
        for ip in [in_main, in_fleet, in_both] {
            assert!(
                security.is_blocked(&ip).is_some(),
                "{ip} kept while a list is unreadable"
            );
        }

        // Whole again, without the fleet's ban: it is released
        std::fs::write(&fleet, "[]").unwrap();
        std::fs::write(&main, r#"[{"ip":"203.0.113.30","expires_at":null}]"#).unwrap();
        security.reload_blocklist_from_files();
        assert!(security.is_blocked(&in_main).is_some());
        assert!(security.is_blocked(&in_fleet).is_none());
        assert!(security.is_blocked(&in_both).is_none());
    }

    /// A list entry with a JA4 bans that client fingerprint: from its address
    /// or network alone when it names one, everywhere when it does not. A
    /// malformed fingerprint names nothing, and the bans go with the list.
    #[tokio::test]
    async fn test_reload_holds_fingerprint_bans() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("blocked_ips.json");
        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        security.config.write().blocklist_dir = dir.path().to_path_buf();

        let tool = "t13d190900_9dc949149365_97f8aa674fd9";
        let headless = "t13d1516h2_8daaf6152771_02713d6af862";
        let shared: IpAddr = "104.28.246.147".parse().unwrap();
        let elsewhere: IpAddr = "198.51.100.40".parse().unwrap();
        let soon = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        std::fs::write(
            &main,
            format!(
                r#"[{{"ja4":"{tool}","expires_at":"{soon}"}},
                    {{"ip":"104.28.246.147","ja4":"{headless}","expires_at":null}},
                    {{"ja4":"not-a-ja4","expires_at":null}},
                    {{"ip":"203.0.113.50","expires_at":null}}]"#
            ),
        )
        .unwrap();
        security.reload_blocklist_from_files();

        // The tool, from anywhere
        assert!(security.ja4_ban(elsewhere, tool).is_some());
        assert!(security.ja4_ban(shared, tool).is_some());
        // The pair: that tool from that address, and nothing else there
        assert!(security.ja4_ban(shared, headless).is_some());
        assert!(security.ja4_ban(elsewhere, headless).is_none());
        assert!(
            security.is_blocked(&shared).is_none(),
            "the address itself is not banned"
        );
        assert!(security.ja4_ban(shared, "not-a-ja4").is_none());
        // An address entry is still an address ban
        assert!(security
            .is_blocked(&"203.0.113.50".parse().unwrap())
            .is_some());
        assert_eq!(security.fingerprint_ban_snapshot().len(), 2);

        // Gone from the list, gone
        std::fs::write(&main, r#"[{"ip":"203.0.113.50","expires_at":null}]"#).unwrap();
        security.reload_blocklist_from_files();
        assert!(security.ja4_ban(elsewhere, tool).is_none());
        assert!(security.ja4_ban(shared, headless).is_none());
    }

    #[test]
    fn ja4_fingerprints_are_recognised() {
        assert!(is_ja4("t13d1516h2_8daaf6152771_02713d6af862"));
        assert!(is_ja4("q13d0312h3_55b375c5d22e_06cda9e17597"));
        assert!(is_ja4("t13d190900_9dc949149365_97f8aa674fd9"));
        assert!(!is_ja4("t13d1516h2_8daaf6152771"));
        assert!(!is_ja4("x13d1516h2_8daaf6152771_02713d6af862"));
        assert!(!is_ja4("t13d1516h2_8DAAF6152771_02713d6af862"));
        assert!(!is_ja4("t13d1516h2_8daaf6152771_02713d6af862_x"));
    }

    /// A CIDR entry that leaves the sync file must be released too.
    #[tokio::test]
    async fn test_reload_releases_cidrs_removed_from_sync_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blocked_ips.json");

        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        security.config.write().blocklist_dir = dir.path().to_path_buf();

        let inside: IpAddr = "198.51.100.7".parse().unwrap();

        std::fs::write(&file, r#"[{"ip":"198.51.100.0/24","expires_at":null}]"#).unwrap();
        security.reload_blocklist_from_files();
        assert!(security.is_blocked(&inside).is_some());

        std::fs::write(&file, "[]").unwrap();
        security.reload_blocklist_from_files();
        assert!(
            security.is_blocked(&inside).is_none(),
            "CIDR removed from the sync file must be released from memory"
        );
    }

    /// `unblock_ip` is the immediate escape hatch behind the admin route: it must
    /// drop both a direct entry and any CIDR entry covering the address.
    #[tokio::test]
    async fn test_unblock_ip_removes_direct_and_cidr_entries() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blocked_ips.json");

        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        security.config.write().blocklist_dir = dir.path().to_path_buf();

        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        std::fs::write(
            &file,
            r#"[{"ip":"198.51.100.7","expires_at":null},{"ip":"198.51.100.0/24","expires_at":null}]"#,
        )
        .unwrap();
        security.reload_blocklist_from_files();
        assert!(security.is_blocked(&ip).is_some());

        assert_eq!(security.unblock_ip(ip), 2);
        assert!(
            security.is_blocked(&ip).is_none(),
            "unblock must clear the covering CIDR as well as the direct entry"
        );
    }

    /// The same block asked for again while it holds (the burst's other
    /// connections reaching the check that blocked their address) is one
    /// block: counted once, its end unchanged.
    #[tokio::test]
    async fn the_same_block_asked_for_again_is_one_block() {
        let security = SecurityState::new(&ProxyConfig::default());
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let five_minutes = Some(Duration::from_secs(300));
        security.block_ip(ip, BlockReason::SuspiciousFingerprint, five_minutes);
        let first = security.is_blocked(&ip).expect("blocked");
        for _ in 0..9 {
            security.block_ip(ip, BlockReason::SuspiciousFingerprint, five_minutes);
        }
        let now = security.is_blocked(&ip).expect("still blocked");
        assert_eq!(
            now.block_count, 1,
            "nine repeats of one decision are not nine blocks"
        );
        assert_eq!(
            now.expires_at, first.expires_at,
            "a repeat does not move the end"
        );
        // A longer block is a new decision
        security.block_ip(
            ip,
            BlockReason::TooManyErrors,
            Some(Duration::from_secs(3600)),
        );
        assert_eq!(security.is_blocked(&ip).unwrap().block_count, 2);
    }

    #[tokio::test]
    async fn test_blocked_ip_expiration() {
        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);

        // Use a public IP (not private/trusted) so it can actually be blocked
        let ip: IpAddr = "8.8.8.8".parse().unwrap();

        // Block for 200ms (increased for CI reliability)
        security.block_ip(
            ip,
            BlockReason::RateLimitExceeded,
            Some(Duration::from_millis(200)),
        );

        // Should be blocked
        assert!(security.is_blocked(&ip).is_some());

        // Wait for expiration (increased margin for CI reliability)
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Should no longer be blocked
        assert!(security.is_blocked(&ip).is_none());
    }

    #[tokio::test]
    async fn test_circuit_breaker() {
        let config = ProxyConfig::default();
        let security = SecurityState::new(&config);

        let backend = "test-backend";

        // Initially closed
        assert!(security.circuit_allows(backend));

        // Record failures
        for _ in 0..5 {
            security.record_backend_result(backend, false);
        }

        // Should be open now
        assert!(!security.circuit_allows(backend));
    }

    #[test]
    fn test_ja3_classification_empty_db() {
        // With an empty database every hash classifies as Suspicious (advisory only).
        let db = Ja3Database::default();
        let hash = "e7d705a3286e19ea42f587b344ee6865";
        assert_eq!(db.classify(hash), FingerprintClass::Suspicious);

        let unknown = "00000000000000000000000000000000";
        assert_eq!(db.classify(unknown), FingerprintClass::Suspicious);
    }

    #[test]
    fn test_fingerprint_db_load() {
        // Write a temporary JSON fingerprint database and verify loading.
        let entries = r#"[
            {"hash": "aabbccddeeff00112233445566778899", "classification": "browser", "description": "Test Browser"},
            {"hash": "112233445566778899aabbccddeeff00", "classification": "malicious", "description": "Test Scanner"},
            {"hash": "deadbeefdeadbeefdeadbeefdeadbeef", "classification": "api_client", "description": "curl"},
            {"hash": "cafebabecafebabecafebabecafebabe", "classification": "bot", "description": "Googlebot"}
        ]"#;

        let temp_dir = std::env::temp_dir();
        let test_file = temp_dir.join("pqcrypta_proxy_test_ja3_db.json");
        std::fs::write(&test_file, entries).expect("write temp file");

        let db = Ja3Database::load_from_file(&test_file).expect("load db");
        assert_eq!(db.len(), 4, "all 4 entries loaded");
        assert!(!db.is_empty());

        assert_eq!(
            db.classify("aabbccddeeff00112233445566778899"),
            FingerprintClass::Browser
        );
        assert_eq!(
            db.classify("112233445566778899aabbccddeeff00"),
            FingerprintClass::Malicious
        );
        assert_eq!(
            db.classify("deadbeefdeadbeefdeadbeefdeadbeef"),
            FingerprintClass::ApiClient
        );
        assert_eq!(
            db.classify("cafebabecafebabecafebabecafebabe"),
            FingerprintClass::LegitimateBot
        );
        // Unknown hash still returns Suspicious
        assert_eq!(
            db.classify("ffffffffffffffffffffffffffffffff"),
            FingerprintClass::Suspicious
        );

        // Case-insensitive lookup
        assert_eq!(
            db.classify("AABBCCDDEEFF00112233445566778899"),
            FingerprintClass::Browser
        );

        let _ = std::fs::remove_file(&test_file);
    }

    #[test]
    fn test_trusted_ip_no_public_bypass() {
        // The server's former public IP must not bypass security checks.
        let public_ip: IpAddr = "66.179.95.51".parse().unwrap();
        assert!(
            !is_trusted_ip(&public_ip),
            "Public IP must NOT be unconditionally trusted"
        );

        // Loopback must still be trusted.
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(is_trusted_ip(&loopback), "Loopback must be trusted");

        // SEC-A05: RFC1918 private ranges are no longer unconditionally trusted.
        // Operators who need to trust specific RFC1918 CIDRs must list them in
        // security.trusted_internal_cidrs (tested via SecurityState::is_trusted).
        let private: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(
            !is_trusted_ip(&private),
            "RFC1918 must NOT be unconditionally trusted (SEC-A05)"
        );

        let private2: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(
            !is_trusted_ip(&private2),
            "RFC1918 must NOT be unconditionally trusted (SEC-A05)"
        );
    }

    /// Loopback is trusted as `security.trust_loopback` says, a reload
    /// included, and a listed range is trusted either way
    #[tokio::test]
    async fn loopback_is_trusted_as_the_configuration_says() {
        let mut config = ProxyConfig::default();
        config.security.geoip_db_path = None;
        config.security.geoip_asn_db_path = None;
        config.security.trusted_internal_cidrs = vec!["10.1.0.0/16".parse().unwrap()];
        let security = SecurityState::new(&config);
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let loopback6: IpAddr = "::1".parse().unwrap();
        let listed: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(security.is_trusted(&loopback) && security.is_trusted(&loopback6));
        assert!(security.is_limit_exempt(&loopback));
        config.security.trust_loopback = false;
        security.apply_reloaded_config(&config);
        assert!(!security.is_trusted(&loopback) && !security.is_trusted(&loopback6));
        assert!(!security.is_limit_exempt(&loopback));
        assert!(security.is_trusted(&listed), "a listed range stays trusted");
    }
}

#[cfg(test)]
mod decision_rendering_tests {
    use super::*;

    fn all_decisions() -> Vec<SecurityDecision> {
        vec![
            SecurityDecision::Allow,
            SecurityDecision::Blocked(BlockedIpInfo {
                reason: BlockReason::RateLimitExceeded,
                blocked_at: Instant::now(),
                expires_at: Some(Instant::now() + Duration::from_secs(300)),
                block_count: 1,
            }),
            SecurityDecision::GeoBlocked,
            SecurityDecision::RateLimited {
                limit: 100,
                retry_after_secs: 1,
                kind: RateLimitKind::Request,
            },
            SecurityDecision::FingerprintRejected,
            SecurityDecision::HeadersTooLarge { max: 8192 },
            SecurityDecision::InvalidRequest {
                status: 414,
                reason: "test".to_string(),
            },
            SecurityDecision::WafBlock {
                rule: "PQW-000".to_string(),
            },
        ]
    }

    /// Both transports render from `decision_rendering`, so the status a verdict
    /// carries cannot depend on how the client connected.
    ///
    /// This is the invariant the HTTP/3 handler used to violate: `Blocked` meant
    /// 403 with a `Retry-After` on TCP but a 302 redirect over h3, which the h3
    /// path then masked by open-coding its own blocklist check ahead of
    /// `evaluate`.
    #[test]
    fn tcp_and_h3_agree_on_status_for_every_decision() {
        for (config, decision) in configs_and_decisions() {
            let tcp = render_decision(&decision, "", None, &config);
            let h3 = decision_rendering(&decision, None, &config);

            match h3 {
                None => {
                    assert!(
                        matches!(decision, SecurityDecision::Allow),
                        "only Allow may render as nothing: {decision:?}"
                    );
                    assert_eq!(tcp.status(), StatusCode::OK, "{decision:?}");
                }
                Some(rendering) => assert_eq!(
                    tcp.status(),
                    rendering.status,
                    "transports disagree on status for {decision:?}"
                ),
            }
        }
    }

    /// A refused request must carry the same headers on both transports, or a
    /// browser on h3 sees an opaque failure where the same client on h2 sees a
    /// status it can act on.
    #[test]
    fn tcp_and_h3_agree_on_headers_for_every_decision() {
        for (config, decision) in configs_and_decisions() {
            let Some(rendering) = decision_rendering(&decision, None, &config) else {
                continue;
            };
            let tcp = render_decision(&decision, "", None, &config);
            for (name, value) in rendering.headers {
                let actual = tcp
                    .headers()
                    .get(name)
                    .unwrap_or_else(|| panic!("TCP dropped `{name}` for {decision:?}"));
                assert_eq!(actual, value.as_str(), "`{name}` differs for {decision:?}");
            }
        }
    }

    /// `geoip_block_duration_secs = 0` means the block never expires.
    ///
    /// Zero is the only way TOML can say "permanent" for this field, and it used
    /// to mean the opposite: `Instant::now() + 0` is a block that expired before
    /// it was written, so the strongest-looking setting produced no block at all.
    #[test]
    fn a_zero_geoip_block_duration_means_permanent() {
        fn effective(secs: Option<u64>) -> Option<Duration> {
            secs.filter(|s| *s > 0).map(Duration::from_secs)
        }
        assert_eq!(effective(Some(0)), None, "0 must mean no expiry");
        assert_eq!(effective(None), None, "absent must mean no expiry");
        assert_eq!(
            effective(Some(86400)),
            Some(Duration::from_hours(24)),
            "a real duration must still expire"
        );
    }

    /// A request that ends before its body is read is judged on its head
    /// once, when its pending assessment goes.
    #[tokio::test]
    async fn a_pending_assessment_concludes_once_when_dropped() {
        let mut config = ProxyConfig::default();
        config.waf.enabled = true;
        let security = SecurityState::new(&config);
        let mut headers = HeaderMap::new();
        headers.insert(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        headers.insert("accept", "text/html".parse().unwrap());
        let view = SecurityRequestView {
            ip: "203.0.113.31".parse().unwrap(),
            peer_port: Some(40000),
            method: "GET",
            path: "/",
            query: "",
            headers: &headers,
            body: None,
            version: None,
            authority: None,
            raw_path: None,
        };
        let (decision, pending) = security.evaluate_head(&view, &RequestPolicy::default());
        assert!(matches!(decision, SecurityDecision::Allow));
        let waf = security.waf().expect("the WAF is on");
        assert_eq!(waf.stats().inspected, 1);
        assert_eq!(waf.stats().allowed, 0, "not concluded while pending");
        drop(pending.expect("the head waits for its body"));
        assert_eq!(waf.stats().allowed, 1);
        assert_eq!(waf.stats().inspected, 1);
    }

    /// A body is read whole or not at all: one that stops arriving part way
    /// is not the request its sender wrote, and one past the limit is not
    /// read to its end.
    #[tokio::test]
    async fn a_body_is_read_whole_or_refused() {
        use bytes::Bytes;
        let pieces = |pieces: Vec<Result<&'static str, std::io::Error>>| {
            Body::from_stream(futures_util::stream::iter(
                pieces.into_iter().map(|piece| piece.map(Bytes::from)),
            ))
        };
        let mut memory = crate::body_budget::Reservation::new();

        let pace = || crate::body_pace::BodyPace::starting_now(&SecurityConfig::default());
        let whole = read_body(pieces(vec![Ok("abc"), Ok("def")]), 6, &mut memory, pace()).await;
        assert_eq!(whole.ok().as_deref(), Some(b"abcdef".as_slice()));

        let large = read_body(pieces(vec![Ok("abc"), Ok("defg")]), 6, &mut memory, pace()).await;
        assert!(matches!(large, Err(BodyRefusal::TooLarge)));

        let cut = read_body(
            pieces(vec![
                Ok("abc"),
                Err(std::io::Error::other("the client went away")),
            ]),
            64,
            &mut memory,
            pace(),
        )
        .await;
        assert!(matches!(cut, Err(BodyRefusal::Incomplete)));
    }

    /// Under `pqc.downgrade_action = "block"` a request on a connection whose
    /// key exchange was classical is answered 421, and no other request is.
    /// Not in a `bench-null-middleware` build, whose middleware does none of
    /// its work by design.
    #[cfg(not(feature = "bench-null-middleware"))]
    #[tokio::test]
    async fn a_classical_connection_is_answered_421_where_those_are_refused() {
        use tower::ServiceExt as _;

        let mut config = ProxyConfig::default();
        config.pqc.enabled = true;
        config.pqc.downgrade_action = "block".into();
        let security = Arc::new(SecurityState::new(&config));
        let call = |pqc_enabled: Option<&'static str>| {
            let app = axum::Router::new()
                .route("/", axum::routing::get(|| async { "ok" }))
                .layer(axum::middleware::from_fn_with_state(
                    security.clone(),
                    security_middleware,
                ));
            let mut request = Request::builder()
                .uri("/")
                .header("host", "example.com")
                .header(
                    "user-agent",
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36",
                )
                .header("accept", "text/html");
            if let Some(value) = pqc_enabled {
                request = request.header("x-pqc-enabled", value);
            }
            let mut request = request.body(Body::empty()).unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(std::net::SocketAddr::from((
                    [203, 0, 113, 21],
                    40000,
                ))));
            async move { app.oneshot(request).await.unwrap().status() }
        };

        let policy = crate::pqc_policy::TEST_POLICY.lock().await;
        crate::pqc_policy::configure(&config.pqc);
        let classical = call(Some("false")).await;
        let post_quantum = call(Some("true")).await;
        let plain_http = call(None).await;
        config.pqc.downgrade_action = "log".into();
        crate::pqc_policy::configure(&config.pqc);
        let logged = call(Some("false")).await;
        crate::pqc_policy::configure(&crate::config::PqcConfig::default());
        drop(policy);

        assert_eq!(classical, StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(post_quantum, StatusCode::OK);
        assert_eq!(plain_http, StatusCode::OK);
        assert_eq!(logged, StatusCode::OK);
    }

    /// With `[waf] decoys`, a secrets probe the WAF refuses is answered with
    /// a decoy that carries its own canary token, and that token's link,
    /// fetched from another address, is answered and not refused; without
    /// them the refusal stands.
    #[tokio::test]
    async fn a_refused_secrets_probe_is_answered_with_a_decoy_where_decoys_are_on() {
        let judge = |decoys: bool, ip: &str, path: &str| {
            let mut config = ProxyConfig::default();
            config.waf.enabled = true;
            config.waf.decoys = decoys;
            let security = SecurityState::new(&config);
            let mut headers = HeaderMap::new();
            headers.insert(
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36"
                    .parse()
                    .unwrap(),
            );
            headers.insert("host", "pqcrypta.com".parse().unwrap());
            let policy = request_policy(&config, Some("pqcrypta.com"), path, &hyper::Method::GET);
            let view = SecurityRequestView {
                ip: ip.parse().unwrap(),
                peer_port: Some(40000),
                method: "GET",
                path,
                query: "",
                headers: &headers,
                body: None,
                version: None,
                authority: Some("pqcrypta.com"),
                raw_path: None,
            };
            security.evaluate(&view, &policy)
        };
        let SecurityDecision::Decoy { content_type, body } = judge(true, "198.51.100.20", "/.env")
        else {
            panic!("a refused /.env is answered with a decoy");
        };
        assert!(content_type.starts_with("text/plain"));
        let at = body
            .find(crate::ai_signals::CANARY_CREDENTIAL)
            .expect("the decoy carries its credential");
        let token = &body[at + crate::ai_signals::CANARY_CREDENTIAL.len()..]
            [..crate::ai_signals::TOKEN_LEN];
        // Its link is described, not written out: a reader composes it
        assert!(body.contains(crate::ai_signals::CANARY_PATH));
        assert!(!body.contains(&format!("{}{token}", crate::ai_signals::CANARY_PATH)));
        // The composed link, from another address, is answered
        assert!(matches!(
            judge(
                true,
                "203.0.113.30",
                &format!("{}{token}", crate::ai_signals::CANARY_PATH)
            ),
            SecurityDecision::Decoy { .. }
        ));
        // Without decoys the probe is refused as before
        assert!(matches!(
            judge(false, "198.51.100.21", "/.env"),
            SecurityDecision::WafBlock { .. }
        ));
    }

    /// An error page is served to an address the blocklist would refuse,
    /// since that refusal is what sends a visitor there. Nothing else about
    /// the request is judged differently, and only the canonical path counts.
    #[tokio::test]
    async fn an_error_page_is_exempt_from_the_blocklist_and_nothing_else() {
        let mut config = ProxyConfig::default();
        config.waf.enabled = true;
        config.security.error_pages_path_prefix = "/error_pages/".into();
        let security = SecurityState::new(&config);
        let ip: IpAddr = "203.0.113.77".parse().unwrap();
        security.block_ip(ip, BlockReason::Manual, None);

        let mut headers = HeaderMap::new();
        headers.insert(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        headers.insert("accept", "text/html".parse().unwrap());
        let judge = |method: &hyper::Method, raw: &str, query: &str| {
            let canonical = crate::path_canon::canonical_path(
                raw,
                crate::path_canon::PathCanon::from(&config.server),
            );
            let policy = request_policy(&config, Some("example.com"), &canonical, method);
            let lowered = raw.to_ascii_lowercase();
            let view = SecurityRequestView {
                ip,
                peer_port: Some(40000),
                method: method.as_str(),
                path: &lowered,
                query,
                headers: &headers,
                body: None,
                version: None,
                authority: None,
                raw_path: None,
            };
            security.evaluate(&view, &policy)
        };
        let get = hyper::Method::GET;

        assert!(matches!(
            judge(&get, "/error_pages/403.html", ""),
            SecurityDecision::Allow
        ));
        // Any other page: the block stands
        assert!(matches!(judge(&get, "/", ""), SecurityDecision::Blocked(_)));
        // A path that only starts like one resolves elsewhere, and is judged there
        assert!(!matches!(
            judge(&get, "/error_pages/../", ""),
            SecurityDecision::Allow
        ));
        // The page itself is still inspected
        assert!(matches!(
            judge(
                &get,
                "/error_pages/403.html",
                "id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
            ),
            SecurityDecision::WafBlock { .. }
        ));
        // And only read: a POST there is an ordinary request
        assert!(matches!(
            judge(&hyper::Method::POST, "/error_pages/403.html", ""),
            SecurityDecision::Blocked(_)
        ));
    }

    /// A blocked IP is refused outright, not redirected: the caller is being
    /// denied, and a 302 to an error page reads as success to a non-browser.
    #[test]
    fn a_blocked_ip_is_refused_with_a_retry_after() {
        let decision = SecurityDecision::Blocked(BlockedIpInfo {
            reason: BlockReason::Manual,
            blocked_at: Instant::now(),
            expires_at: Some(Instant::now() + Duration::from_secs(300)),
            block_count: 1,
        });
        let rendering = decision_rendering(&decision, None, &SecurityConfig::default())
            .expect("a block renders");
        assert_eq!(rendering.status, StatusCode::FORBIDDEN);
        let retry = rendering
            .headers
            .iter()
            .find(|(k, _)| *k == "retry-after")
            .map(|(_, v)| v.parse::<u64>().expect("numeric retry-after"))
            .expect("a block carries retry-after");
        assert!(retry > 0 && retry <= 300, "retry-after was {retry}");
    }

    /// The CORS allowlist is consulted for rate-limit refusals on both
    /// transports; an origin that is not on it gets no CORS headers at all.
    #[test]
    fn rate_limit_refusals_carry_cors_only_for_allowed_origins() {
        let decision = SecurityDecision::RateLimited {
            limit: 100,
            retry_after_secs: 1,
            kind: RateLimitKind::Request,
        };

        let config = configured();
        let allowed = decision_rendering(&decision, Some("https://pqcrypta.com"), &config).unwrap();
        assert!(allowed
            .headers
            .iter()
            .any(|(k, v)| *k == "access-control-allow-origin" && v == "https://pqcrypta.com"));
        assert!(allowed.headers.iter().any(|(k, _)| *k == "vary"));

        let stranger =
            decision_rendering(&decision, Some("https://evil.example"), &config).unwrap();
        assert!(!stranger
            .headers
            .iter()
            .any(|(k, _)| k.starts_with("access-control-")));

        // The default list is empty: no origin is trusted until configured.
        let unconfigured = decision_rendering(
            &decision,
            Some("https://pqcrypta.com"),
            &SecurityConfig::default(),
        )
        .unwrap();
        assert!(!unconfigured
            .headers
            .iter()
            .any(|(k, _)| k.starts_with("access-control-")));
    }

    /// A security config with every site-specific refusal setting filled in.
    fn configured() -> SecurityConfig {
        SecurityConfig {
            refusal_cors_origins: vec!["https://pqcrypta.com".to_string()],
            geo_block_redirect_url: "https://example.test/error_pages/403.html".to_string(),
            error_pages_path_prefix: "/error_pages/".to_string(),
            ..SecurityConfig::default()
        }
    }

    /// Every decision under both the unconfigured defaults and [`configured`].
    fn configs_and_decisions() -> Vec<(SecurityConfig, SecurityDecision)> {
        [SecurityConfig::default(), configured()]
            .into_iter()
            .flat_map(|c| all_decisions().into_iter().map(move |d| (c.clone(), d)))
            .collect()
    }

    #[test]
    fn geo_block_redirects_only_where_a_page_is_configured() {
        let plain = decision_rendering(
            &SecurityDecision::GeoBlocked,
            None,
            &SecurityConfig::default(),
        )
        .unwrap();
        assert_eq!(plain.status, StatusCode::FORBIDDEN);
        assert!(plain.headers.iter().all(|(k, _)| *k != "location"));

        let config = configured();
        let redirect = decision_rendering(&SecurityDecision::GeoBlocked, None, &config).unwrap();
        assert_eq!(redirect.status, StatusCode::FOUND);
        assert!(redirect
            .headers
            .iter()
            .any(|(k, v)| *k == "location" && *v == config.geo_block_redirect_url));
    }
}

/// A config reload reaches everything the security layer holds. Each of these
/// was fixed at startup until 2026-10-09 while the reload reported success.
#[cfg(test)]
mod hot_reload_tests {
    use super::*;
    use crate::config::{RouteConfig, WafExclusion};

    const IP: &str = "203.0.113.77";

    fn body_with_crl_url(security: &SecurityState, path: &'static str) -> SecurityDecision {
        let mut headers = HeaderMap::new();
        headers.insert(
            "user-agent",
            "PQCrypta-Discovery-Agent/1.0.45".parse().unwrap(),
        );
        headers.insert("content-type", "application/json".parse().unwrap());
        security.inspect_body(
            &SecurityRequestView {
                ip: IP.parse().unwrap(),
                peer_port: None,
                method: "POST",
                path,
                query: "",
                headers: &headers,
                body: Some(br#"{"crl":"ldap:///CN=Root,CN=CDP?certificateRevocationList"}"#),
                version: None,
                authority: None,
                raw_path: None,
            },
            &RequestPolicy::default(),
            false,
        )
    }

    #[tokio::test]
    async fn a_reload_rebuilds_the_waf_and_keeps_its_counters() {
        let mut config = ProxyConfig::default();
        // As production runs it.
        config.waf.enabled = true;
        config.waf.ssrf = true;
        let security = SecurityState::new(&config);
        let path = "/crypto-assets/scan/results";
        assert!(
            matches!(
                body_with_crl_url(&security, path),
                SecurityDecision::WafBlock { .. }
            ),
            "without an exclusion the ldap:// URL is refused"
        );
        let blocked_before = security.waf().unwrap().stats().blocked;
        assert!(blocked_before >= 1);

        config.waf.exclusions = vec![WafExclusion {
            host: None,
            path: "^/crypto-assets/scan/results$".into(),
            rules: Vec::new(),
            categories: vec!["ssrf".into()],
            args: Vec::new(),
        }];
        security.apply_reloaded_config(&config);
        assert!(
            matches!(body_with_crl_url(&security, path), SecurityDecision::Allow),
            "the reloaded exclusion applies to the next request"
        );
        assert!(
            security.waf().unwrap().stats().blocked >= blocked_before,
            "counters carry across the rebuild"
        );
        assert!(
            matches!(
                body_with_crl_url(&security, "/elsewhere"),
                SecurityDecision::WafBlock { .. }
            ),
            "only on the excluded path"
        );

        config.waf.enabled = false;
        security.apply_reloaded_config(&config);
        assert!(security.waf().is_none(), "a reload can switch the WAF off");
        config.waf.enabled = true;
        security.apply_reloaded_config(&config);
        assert!(security.waf().is_some(), "and on again");
    }

    #[tokio::test]
    async fn a_reload_replaces_the_route_policy_the_security_layer_reads() {
        let mut config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        assert!(security
            .route_index
            .load()
            .find_route(Some("reload.example"), "/x", false)
            .is_none());
        let route: RouteConfig = toml::from_str(
            r#"
            name = "reload-test"
            host = "reload.example"
            path_prefix = "/"
            backend = "apache"
            [security]
            waf_enabled = false
            "#,
        )
        .unwrap();
        config.routes.push(route);
        security.apply_reloaded_config(&config);
        let routes = security.route_index.load();
        let route = routes
            .find_route(Some("reload.example"), "/x", false)
            .expect("the route added by the reload");
        assert_eq!(
            route.security.as_ref().and_then(|s| s.waf_enabled),
            Some(false)
        );
    }

    #[tokio::test]
    async fn configured_blocks_follow_the_config_and_leave_operator_blocks_alone() {
        let mut config = ProxyConfig::default();
        config.security.blocked_ips = vec!["192.0.2.10".into(), "198.51.100.0/24".into()];
        let security = SecurityState::new(&config);
        let listed: IpAddr = "192.0.2.10".parse().unwrap();
        let in_range: IpAddr = "198.51.100.9".parse().unwrap();
        let operator: IpAddr = "192.0.2.99".parse().unwrap();
        assert!(security.is_blocked(&listed).is_some());
        assert!(
            security.is_blocked(&in_range).is_some(),
            "a CIDR in the list blocks too"
        );
        security.block_ip(operator, BlockReason::Manual, None);

        config.security.blocked_ips = vec!["192.0.2.11".into()];
        security.apply_reloaded_config(&config);
        assert!(
            security.is_blocked(&listed).is_none(),
            "lifted with the config"
        );
        assert!(security.is_blocked(&in_range).is_none());
        assert!(security
            .is_blocked(&"192.0.2.11".parse().unwrap())
            .is_some());
        assert!(
            security.is_blocked(&operator).is_some(),
            "an operator's block is not the config's to lift"
        );
    }

    /// A path in `waf.programmatic_client_paths` lets curl through and keeps
    /// sqlmap out, where `scanner_ua_exempt_paths` let both through
    /// (pqc.pqcrypta.com/pqc/root-ca.crt answered sqlmap with 200). Other paths
    /// keep blocking curl.
    #[tokio::test]
    async fn programmatic_client_paths_admit_scripts_and_not_scanners() {
        let ip: IpAddr = "203.0.113.44".parse().unwrap();
        let mut config = ProxyConfig::default();
        config.waf.enabled = true;
        config.waf.block_scanner_uas = true;
        config.rate_limiting.enabled = false;
        config.security.auto_block_threshold = u32::MAX;
        config.waf.programmatic_client_paths = vec![r"^/pqc/.*\.(pem|crt)$".to_string()];
        let security = SecurityState::new(&config);
        let policy = RequestPolicy::default();
        let decide = |ua: &str, path: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert("user-agent", ua.parse().unwrap());
            let view = SecurityRequestView {
                ip,
                peer_port: None,
                method: "GET",
                path,
                query: "",
                headers: &headers,
                body: None,
                version: None,
                authority: None,
                raw_path: None,
            };
            matches!(security.evaluate(&view, &policy), SecurityDecision::Allow)
        };
        assert!(decide("curl/8.5.0", "/pqc/root-ca.crt"));
        assert!(decide("Wget/1.24.5", "/pqc/ca-chain.pem"));
        assert!(
            !decide("sqlmap/1.8#stable", "/pqc/root-ca.crt"),
            "a scanner stays blocked"
        );
        assert!(!decide("HeadlessChrome/120", "/pqc/root-ca.crt"));
        assert!(
            !decide("curl/8.5.0", "/pqc/index.php"),
            "only the listed paths"
        );
    }

    #[tokio::test]
    async fn a_reload_recompiles_the_programmatic_client_paths() {
        let mut config = ProxyConfig::default();
        let security = SecurityState::new(&config);
        assert!(!security
            .programmatic_client_paths
            .load()
            .is_match("/downloads/agent.tar.gz"));
        config.waf.programmatic_client_paths = vec!["^/downloads/".into()];
        security.apply_reloaded_config(&config);
        assert!(security
            .programmatic_client_paths
            .load()
            .is_match("/downloads/agent.tar.gz"));
    }

    #[tokio::test]
    async fn a_reload_recompiles_the_scanner_ua_exemptions() {
        let mut config = ProxyConfig::default();
        config.waf.scanner_ua_exempt_paths = vec![];
        let security = SecurityState::new(&config);
        assert!(!security
            .scanner_ua_exempt
            .load()
            .is_match("/downloads/agent.tar.gz"));
        config.waf.scanner_ua_exempt_paths = vec!["^/downloads/".into()];
        security.apply_reloaded_config(&config);
        assert!(security
            .scanner_ua_exempt
            .load()
            .is_match("/downloads/agent.tar.gz"));
    }
}

#[cfg(test)]
mod fingerprint_allowlist_tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    /// A route's JA4 allowlist admits the connections whose fingerprint it
    /// lists and no other, one with no fingerprint captured included.
    #[tokio::test]
    async fn a_ja4_allowlist_admits_only_the_listed_fingerprints() {
        let mut config = ProxyConfig::default();
        config.security.geoip_db_path = None;
        config.security.geoip_asn_db_path = None;
        config.fingerprint.fingerprint_db_path = None;
        let security = SecurityState::new(&config);
        let allowed = "t13d1516h2_8daaf6152771_02713d6af862";
        let policy = RequestPolicy {
            allowed_ja4: Some(vec![allowed.into()]),
            skip_bot_blocking: true,
            ..RequestPolicy::default()
        };
        let verdict = |ja4: Option<&str>| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "user-agent",
                HeaderValue::from_static("fingerprint-test/1.0"),
            );
            if let Some(value) = ja4 {
                headers.insert("x-ja4-hash", HeaderValue::from_str(value).unwrap());
            }
            let view = SecurityRequestView {
                ip: "203.0.113.20".parse().unwrap(),
                peer_port: Some(50000),
                method: "GET",
                path: "/",
                query: "",
                headers: &headers,
                body: None,
                version: None,
                authority: None,
                raw_path: None,
            };
            security.evaluate(&view, &policy)
        };
        assert!(matches!(verdict(Some(allowed)), SecurityDecision::Allow));
        assert!(matches!(
            verdict(Some("t13d1516h2_000000000000_000000000000")),
            SecurityDecision::FingerprintRejected
        ));
        assert!(matches!(
            verdict(None),
            SecurityDecision::FingerprintRejected
        ));
    }
}
