// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configuration module with TOML parsing and hot-reload support
//!
//! All configuration values are externalized - no hardcoded ports, paths, or addresses.
//! Supports hot-reload of config and TLS certificates without process restart.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;

use arc_swap::{ArcSwap, ArcSwapOption};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::acme::AcmeConfig;
use crate::cache::ResponseCacheConfig;
use crate::rate_limiter::AdvancedRateLimitConfig;

/// OpenTelemetry distributed tracing configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OtelConfig {
    /// Enable OpenTelemetry tracing and OTLP export (default: false)
    pub enabled: bool,
    /// Service name reported to the tracing backend
    pub service_name: String,
    /// OTLP HTTP/JSON endpoint for span export (default: http://localhost:4318)
    pub otlp_endpoint: String,
    /// Sampling ratio: 1.0 = always sample, 0.0 = never, 0.1 = 10% (default: 1.0)
    pub sample_ratio: f64,
    /// Additional OpenTelemetry resource attributes (key = "value" pairs)
    pub resource_attributes: HashMap<String, String>,
    /// Addresses or CIDR ranges whose requests continue the trace they name
    /// (`traceparent`, B3): the proxy's own tracing peers, such as a load
    /// balancer in front of it. Every other request begins a trace of the
    /// proxy's own and keeps the context it named as a link: a client that
    /// chose trace IDs, or set the sampled flag on every request it makes,
    /// would otherwise decide what is traced and exported (default: none)
    pub trusted_parents: Vec<String>,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            service_name: "pqcrypta-proxy".to_string(),
            // Standard OTLP HTTP port — compatible with Jaeger, Tempo, Honeycomb, etc.
            otlp_endpoint: "http://localhost:4318".to_string(),
            sample_ratio: 1.0,
            resource_attributes: HashMap::new(),
            trusted_parents: Vec::new(),
        }
    }
}

/// OCSP stapling configuration (TOML-compatible version)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OcspConfig {
    /// Enable OCSP stapling
    pub enabled: bool,
    /// Cache duration for OCSP responses (seconds)
    pub cache_duration_secs: u64,
    /// Refresh OCSP response before expiry (seconds)
    pub refresh_before_expiry_secs: u64,
    /// OCSP request timeout (seconds)
    pub timeout_secs: u64,
    /// Maximum retries for OCSP requests
    pub max_retries: u32,
    /// Retry delay between attempts (milliseconds)
    pub retry_delay_ms: u64,
}

impl Default for OcspConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cache_duration_secs: 3600,
            refresh_before_expiry_secs: 300,
            timeout_secs: 10,
            max_retries: 3,
            retry_delay_ms: 1000,
        }
    }
}

/// Global configuration container with hot-reload support
pub struct ConfigManager {
    /// Current active configuration (atomic swap for hot-reload)
    config: ArcSwap<ProxyConfig>,
    /// File watcher for hot-reload
    watcher: RwLock<Option<RecommendedWatcher>>,
    /// Channel to notify config changes. Unbounded, so the watcher's
    /// callback, which runs on the watcher's own thread, never waits on it:
    /// a reload that moves the watch (`refresh_crs_watch`) waits on that
    /// thread, and the two waiting on each other deadlocked.
    reload_tx: mpsc::UnboundedSender<ConfigReloadEvent>,
    /// Configuration file path
    config_path: PathBuf,
    /// Applied to the file on every load, see [`ConfigOverrides`].
    overrides: Arc<RwLock<ConfigOverrides>>,
    /// The CRS entry's directory the watcher follows (`[waf.crs]`), shared
    /// with its callback: a reload that turns the rule set on, or moves its
    /// entry, moves the watch with it ([`Self::store_config`]). Read without
    /// a lock, so the callback never waits on a reload.
    crs_watch: Arc<ArcSwapOption<PathBuf>>,
    /// The directories the watcher was started on (the config's, the
    /// certificate's), which a CRS directory never takes off it.
    base_watch: RwLock<Vec<PathBuf>>,
}

/// What turns the config file into the configuration in force.
///
/// The per-environment overlay (`--env`) and the command-line overrides. Every
/// load applies them -- startup, the file watcher, SIGHUP and the admin API's
/// reload alike. Until 2026-10-09 only startup did, so the first hot reload
/// quietly dropped the overlay and undid `--udp-port`, `--admin-port` and
/// `--no-pqc`.
#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    /// A partial TOML file merged over the base config, its keys winning.
    pub env_overlay: Option<PathBuf>,
    /// `--udp-port`
    pub udp_port: Option<u16>,
    /// `--admin-port`
    pub admin_port: Option<u16>,
    /// `--no-pqc`
    pub no_pqc: bool,
}

/// Events emitted on configuration changes
#[derive(Debug, Clone)]
pub enum ConfigReloadEvent {
    /// Full configuration reload
    ConfigReloaded(Arc<ProxyConfig>),
    /// TLS certificates reloaded (triggered via admin API)
    TlsCertsReloaded,
    /// Reload failed with error
    ReloadFailed(String),
}

/// The shortest admin token or HMAC signing secret the configuration accepts,
/// in characters: what `openssl rand -base64 24` prints, 192 bits.
pub const MIN_SECRET_CHARS: usize = 32;

/// Main proxy configuration structure
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// Config schema version (default 1; warn if absent, error if > CURRENT_CONFIG_VERSION)
    pub version: Option<u32>,
    /// Server bind configuration
    pub server: ServerConfig,
    /// TLS configuration
    pub tls: TlsConfig,
    /// Post-quantum cryptography settings
    pub pqc: PqcConfig,
    /// Web Application Firewall configuration
    #[serde(default)]
    pub waf: WafConfig,
    /// Backend definitions (single backend per name)
    #[serde(default)]
    pub backends: HashMap<String, BackendConfig>,
    /// Backend pools (multiple servers with load balancing)
    #[serde(default)]
    pub backend_pools: HashMap<String, BackendPoolConfig>,
    /// Route mappings
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    /// TLS passthrough routes (SNI-based routing without termination)
    #[serde(default)]
    pub passthrough_routes: Vec<PassthroughRoute>,
    /// Admin API configuration
    pub admin: AdminConfig,
    /// Logging configuration
    pub logging: LoggingConfig,
    /// Rate limiting configuration (basic)
    pub rate_limiting: RateLimitConfig,
    /// Advanced multi-dimensional rate limiting
    #[serde(default)]
    pub advanced_rate_limiting: AdvancedRateLimitConfig,
    /// Security settings
    pub security: SecurityConfig,
    /// Security headers configuration
    #[serde(default)]
    pub headers: HeadersConfig,
    /// Response compression (TCP listeners). Defaults to on, as it always was;
    /// before this section existed the setting could not be changed at all.
    #[serde(default)]
    pub compression: crate::compression::CompressionConfig,
    /// HTTP redirect configuration
    #[serde(default)]
    pub http_redirect: HttpRedirectConfig,
    /// Load balancer configuration
    #[serde(default)]
    pub load_balancer: LoadBalancerConfig,
    /// TLS fingerprint detection configuration
    #[serde(default)]
    pub fingerprint: FingerprintConfig,
    /// Circuit breaker configuration
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
    /// HTTP connection pool configuration
    #[serde(default)]
    pub connection_pool: ConnectionPoolConfig,
    /// OCSP stapling configuration
    #[serde(default)]
    pub ocsp: OcspConfig,
    /// ACME certificate automation configuration
    #[serde(default)]
    pub acme: AcmeConfig,
    /// HTTP/3 advanced features configuration
    #[serde(default)]
    pub http3: Http3Config,
    /// Response cache configuration
    #[serde(default)]
    pub cache: ResponseCacheConfig,
    /// OpenTelemetry distributed tracing configuration
    #[serde(default)]
    pub otel: OtelConfig,
    /// MASQUE / CONNECT-UDP proxying configuration (RFC 9298)
    #[serde(default)]
    pub masque: MasqueConfig,
    /// HTTP/3 + QUIC client conformance suite
    #[serde(default)]
    pub conformance: ConformanceConfig,
    /// DNS over HTTPS (RFC 8484) for a name server on this host
    #[serde(default)]
    pub doh: DohConfig,
    /// DNS over QUIC (RFC 9250) on the QUIC listener, for the same name server
    #[serde(default)]
    pub doq: DoqConfig,
    /// Media over QUIC (draft-ietf-moq-transport): a relay on the QUIC
    /// listener and at a WebTransport path
    #[serde(default)]
    pub moq: MoqConfig,
    /// Opt-in QUIC transport-aware origin steering (`[transport_steering]`, off by default)
    #[serde(default)]
    pub transport_steering: crate::transport_steering::TransportSteeringConfig,
    /// Authenticated QUIC security gossip mesh (`[security_mesh]`, off by default)
    #[serde(default)]
    pub security_mesh: crate::security_mesh::SecurityMeshConfig,
}

/// Current config schema version supported by this binary
pub const CURRENT_CONFIG_VERSION: u32 = 1;

/// DNS over HTTPS (RFC 8484) for an authoritative name server on this host.
///
/// Off by default. When on, the proxy runs the gateway in [`crate::doh`] on
/// `listen`, which a `[backends]` entry of type "http1" names as its address,
/// so routes send DoH there like any other request; the gateway asks
/// `upstream` over TCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DohConfig {
    /// Master switch. Default: false.
    pub enabled: bool,
    /// Address the gateway listens on, `ip:port`. Loopback only, which is
    /// checked at load: the gateway applies no rate limits or WAF rules of its
    /// own, and a client reaching it directly would skip the route's.
    /// Default: "127.0.0.1:8053".
    pub listen: String,
    /// The name server, `ip:port`, asked over TCP. Default: "127.0.0.1:53".
    pub upstream: String,
    /// The path of the URI template the gateway serves, `{path}{?dns}`.
    /// Default: "/dns-query".
    pub path: String,
    /// Time allowed for the name server's answer, in milliseconds; past it the
    /// client gets 504. Default: 3000.
    pub timeout_ms: u64,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:8053".to_string(),
            upstream: "127.0.0.1:53".to_string(),
            path: "/dns-query".to_string(),
            timeout_ms: 3000,
        }
    }
}

impl DohConfig {
    /// The checks `ProxyConfig::validate` runs when the gateway is on.
    pub fn validate(&self) -> anyhow::Result<()> {
        let listen: std::net::SocketAddr = self
            .listen
            .parse()
            .map_err(|e| anyhow::anyhow!("doh.listen {:?} is not ip:port: {}", self.listen, e))?;
        if !listen.ip().is_loopback() {
            return Err(anyhow::anyhow!(
                "doh.listen {} is not a loopback address: the gateway applies no rate limits \
                 or WAF rules of its own, so it must be reachable only through a route",
                listen
            ));
        }
        self.upstream.parse::<std::net::SocketAddr>().map_err(|e| {
            anyhow::anyhow!("doh.upstream {:?} is not ip:port: {}", self.upstream, e)
        })?;
        if !self.path.starts_with('/') || self.path.contains(['?', '#']) {
            return Err(anyhow::anyhow!(
                "doh.path {:?} must be an absolute path with no query or fragment",
                self.path
            ));
        }
        if self.timeout_ms == 0 {
            return Err(anyhow::anyhow!("doh.timeout_ms must be more than 0"));
        }
        Ok(())
    }
}

/// DNS over QUIC (RFC 9250) on the QUIC listener: a client that names `doq`
/// in ALPN on the port HTTP/3 answers is served DNS instead ([`crate::doq`]).
///
/// Off by default. The name server answers DoQ on 853 itself; this is for a
/// client whose path carries UDP 443 and not 853, asked through the DNS over
/// HTTPS gateway's checks: `upstream` over TCP, standard queries only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DoqConfig {
    /// Master switch. Default: false.
    pub enabled: bool,
    /// The name server, `ip:port`, asked over TCP. Default: "127.0.0.1:53".
    pub upstream: String,
    /// Time allowed for the name server's answer, in milliseconds; past it the
    /// client gets SERVFAIL with Extended DNS Error 22. Default: 3000.
    pub timeout_ms: u64,
}

impl Default for DoqConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            upstream: "127.0.0.1:53".to_string(),
            timeout_ms: 3000,
        }
    }
}

impl DoqConfig {
    /// The checks `ProxyConfig::validate` runs when DoQ is on.
    pub fn validate(&self) -> anyhow::Result<()> {
        self.upstream.parse::<std::net::SocketAddr>().map_err(|e| {
            anyhow::anyhow!("doq.upstream {:?} is not ip:port: {}", self.upstream, e)
        })?;
        if self.timeout_ms == 0 {
            return Err(anyhow::anyhow!("doq.timeout_ms must be more than 0"));
        }
        Ok(())
    }
}

/// Media over QUIC Transport (draft-ietf-moq-transport): [`crate::moq`].
///
/// A client offering a MOQT ALPN (`moqt-23`,
/// `moqt-22`: the versions in [`crate::moq::version`]) gets a MOQT session
/// on the port HTTP/3 answers, and an extended CONNECT to `path` with
/// `WT-Available-Protocols` gets one over WebTransport, on the HTTP/3 port
/// and on the WebTransport server's.
///
/// Off by default. Subscribing is open; publishing needs a token signed with
/// `publish_key` (`pqcrypta-proxy --moq-token`), so with no key nobody can
/// publish and the relay serves only what other relays hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MoqConfig {
    /// Master switch. Default: false.
    pub enabled: bool,
    /// The WebTransport path, which is also the PATH a native QUIC client
    /// names in SETUP. Default: "/moq".
    pub path: String,
    /// Further PATH values native QUIC clients may name (the empty path is
    /// the authority's root). Default: one entry, the empty path.
    pub extra_paths: Vec<String>,
    /// Host names a native QUIC client may name in AUTHORITY; empty accepts
    /// any well-formed authority. Default: [].
    pub authorities: Vec<String>,
    /// An upstream relay, `moqt://host[:port]/path`, asked for every
    /// namespace no local publisher advertises; empty for none. Default: "".
    pub upstream: String,
    /// The key publish tokens are signed with (HMAC-SHA-384): a string, or
    /// `{ credential = "..." }` / `{ file = "..." }`. Default: none.
    #[serde(default, deserialize_with = "crate::secret_source::optional")]
    pub publish_key: Option<String>,
    /// The object cache, across every track, in MiB. Default: 256.
    pub cache_mb: usize,
    /// The largest object the relay takes, in KiB. Default: 4096.
    pub max_object_kb: usize,
    /// Tracks the relay holds at once. Default: 100000.
    pub max_tracks: usize,
    /// The longest a SUBSCRIBE waits for a publisher (RENDEZVOUS_TIMEOUT),
    /// in milliseconds. Default: 30000.
    pub rendezvous_max_ms: u64,
    /// The longest a FETCH waits for upstream objects (FILL_TIMEOUT), in
    /// milliseconds. Default: 5000.
    pub fill_timeout_ms: u64,
    /// How long an upstream subscription that a publisher started paused
    /// (one the relay's SUBSCRIBE_TRACKS asked for) stays resumed after the
    /// last subscriber here stops, in milliseconds. Default: 30000.
    pub pause_after_ms: u64,
    /// GOAWAY's timeout when the proxy drains, in milliseconds. Default:
    /// 10000.
    pub goaway_timeout_ms: u64,
    /// MAX_REQUEST_UPDATES sent in SETUP. Default: 16.
    pub max_request_updates: u64,
    /// MAX_FILTER_RANGES sent in SETUP. Default: 64.
    pub max_filter_ranges: u64,
    /// MAX_AUTH_TOKEN_CACHE_SIZE sent in SETUP, in bytes. Default: 4096.
    pub max_auth_token_cache: u64,
    /// MAX_CONTROL_MESSAGE_SIZE sent in SETUP (draft 23), in bytes; at least
    /// 65535. Default: 65535.
    pub max_control_message: u64,
    /// Further origins whose pages may open a WebTransport session at `path`
    /// (draft-ietf-webtrans-http3-17 section 3.2: a server verifies a
    /// browser's Origin). A page on the origin the request itself names
    /// (`https://` and its authority) always may, `"*"` admits every origin,
    /// and a client that sends no Origin (not a browser) is not asked; any
    /// other is refused with 403. Default: [].
    pub allowed_origins: Vec<String>,
    /// A namespace prefix under which anyone may PUBLISH a track without a
    /// token, so a client can test the relay end to end (a publisher and a
    /// subscriber of its own): each entry one field, e.g.
    /// `["moq-conformance"]`. A track's namespace must have a field of its
    /// own past the prefix; PUBLISH_NAMESPACE there still needs a token, and
    /// what is published is held to the open limits (a few tracks per
    /// session and across the relay, small objects, few of them). Empty for
    /// none. Default: [].
    pub open_namespace: Vec<String>,
}

impl Default for MoqConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "/moq".to_string(),
            extra_paths: vec![String::new()],
            authorities: Vec::new(),
            upstream: String::new(),
            publish_key: None,
            cache_mb: 256,
            max_object_kb: 4096,
            max_tracks: 100_000,
            rendezvous_max_ms: 30_000,
            fill_timeout_ms: 5_000,
            pause_after_ms: 30_000,
            goaway_timeout_ms: 10_000,
            max_request_updates: 16,
            max_filter_ranges: 64,
            max_auth_token_cache: 4096,
            max_control_message: 65_535,
            allowed_origins: Vec::new(),
            open_namespace: Vec::new(),
        }
    }
}

impl MoqConfig {
    /// The checks `ProxyConfig::validate` runs when MoQ is on.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.path.starts_with('/') {
            return Err(anyhow::anyhow!(
                "moq.path must start with '/': {:?}",
                self.path
            ));
        }
        if let Some(p) = self
            .extra_paths
            .iter()
            .find(|p| !(p.is_empty() || p.starts_with('/')))
        {
            return Err(anyhow::anyhow!(
                "moq.extra_paths entries are empty or start with '/': {:?}",
                p
            ));
        }
        if self.cache_mb == 0 || self.max_object_kb == 0 || self.max_tracks == 0 {
            return Err(anyhow::anyhow!(
                "moq.cache_mb, max_object_kb and max_tracks must be more than 0"
            ));
        }
        if self.max_object_kb.saturating_mul(1024) > self.cache_mb.saturating_mul(1 << 20) {
            return Err(anyhow::anyhow!(
                "moq.max_object_kb is larger than the whole cache"
            ));
        }
        if !self.upstream.is_empty() {
            crate::moq::upstream::UpstreamUri::parse(&self.upstream)?;
        }
        if self.open_namespace.iter().any(String::is_empty)
            || self
                .open_namespace
                .first()
                .is_some_and(|f| f.starts_with('.'))
        {
            return Err(anyhow::anyhow!(
                "moq.open_namespace fields must not be empty, and the first must not start with '.' (the reserved namespace)"
            ));
        }
        if self.max_control_message < 65_535 {
            return Err(anyhow::anyhow!("moq.max_control_message must be at least 65535 (draft-ietf-moq-transport section 9.1.8)"));
        }
        Ok(())
    }
}

impl ProxyConfig {
    /// The application protocols the QUIC listener serves, by ALPN: HTTP/3,
    /// WebTransport over QUIC where it is on, DNS over QUIC where it is on,
    /// and every MOQT version where MoQ is on. A name the listener does not
    /// serve is refused with no_application_protocol (RFC 9001 section 8.1).
    pub fn quic_applications(&self) -> Vec<Vec<u8>> {
        let mut names = vec![b"h3".to_vec()];
        if self.server.webtransport_over_quic {
            names.push(crate::wt_quic::ALPN.to_vec());
        }
        if self.doq.enabled {
            names.push(crate::doq::ALPN.to_vec());
        }
        if self.moq.enabled {
            names.extend(crate::moq::version::Version::alpns());
        }
        names
    }
}

/// Web Application Firewall configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WafConfig {
    /// Enable WAF (default false — opt-in)
    pub enabled: bool,
    /// Mode: "detect" (log only) | "block" (reject request) — default "block"
    pub mode: String,
    /// Enable SQLi pattern matching
    pub sqli: bool,
    /// Enable XSS pattern matching
    pub xss: bool,
    /// Enable path traversal detection
    pub path_traversal: bool,
    /// Enable NoSQL injection detection
    pub nosqli: bool,
    /// Enable SSRF pattern detection (higher false-positive rate)
    pub ssrf: bool,
    /// Scan JSON request bodies
    pub scan_json_body: bool,
    /// How much of a request body the WAF inspects, in bytes. 0 (the
    /// default): all of it, since the backend reads all of it. A number
    /// limits inspection to that many leading bytes, and what follows them
    /// reaches the backend unread.
    pub max_body_scan_bytes: usize,
    /// User-supplied extra regex patterns (applied in block mode)
    pub custom_patterns: Vec<String>,
    /// Block known scanner/reconnaissance probe paths (default true)
    pub scanner_probe: bool,
    /// Answer a refused secrets probe (`/.env`, `/.git/config`,
    /// `/.aws/credentials`, ...) with a decoy file carrying a canary token,
    /// in place of the 403: an AI agent that reads it and follows its
    /// instruction, or anyone who uses its credential, shows itself
    /// (ai_signals.rs). Default false.
    #[serde(default)]
    pub decoys: bool,
    /// Block known malicious scanner/bot user-agents (sqlmap, nikto, masscan, etc.)
    #[serde(default = "default_true")]
    pub block_scanner_uas: bool,
    /// Paths exempt from the scanner/bot User-Agent check, as regular
    /// expressions over the lowercased request path. For artefacts whose whole
    /// purpose is programmatic access — the ones a site tells people to `curl`.
    /// Injection and traversal scanning still run on them. The default covers
    /// files that exist for tools by convention; a site adds its own. These
    /// used to be compiled in, and named one site's pages.
    #[serde(default = "default_scanner_ua_exempt_paths")]
    pub scanner_ua_exempt_paths: Vec<String>,
    /// Paths where programmatic HTTP clients (curl, Wget, python-requests,
    /// python-urllib, Go, Java, no User-Agent) pass the user-agent rules and
    /// scanners, scrapers and headless browsers do not: the path form of a
    /// route's `allow_programmatic_clients`, for downloads and APIs a page
    /// tells people to fetch with a script. `scanner_ua_exempt_paths` lifts
    /// every user-agent rule, which files read by every kind of crawler
    /// (robots.txt, /.well-known/) need and a download does not. Regular
    /// expressions over the lowercased path, like that list.
    #[serde(default)]
    pub programmatic_client_paths: Vec<String>,
    /// OWASP A03: OS command injection detection
    #[serde(default = "default_true")]
    pub cmd_injection: bool,
    /// OWASP A08: XML external entity detection
    #[serde(default = "default_true")]
    pub xxe: bool,
    /// OWASP A08: insecure deserialization detection (Java/PHP/Python)
    #[serde(default = "default_true")]
    pub deserialization: bool,
    /// OWASP A06: JNDI/Log4Shell and expression-language injection
    #[serde(default = "default_true")]
    pub jndi: bool,
    /// OWASP A03: server-side template injection
    #[serde(default = "default_true")]
    pub ssti: bool,
    /// Local/remote file inclusion via URL stream wrappers (php://, expect://)
    #[serde(default = "default_true")]
    pub file_inclusion: bool,
    /// CRLF injection / HTTP response splitting
    #[serde(default = "default_true")]
    pub crlf_injection: bool,
    /// JavaScript prototype pollution
    #[serde(default = "default_true")]
    pub proto_pollution: bool,
    /// GraphQL schema introspection (default false — legitimate for public schemas)
    #[serde(default)]
    pub graphql: bool,
    /// Structural request anomalies: request smuggling, header injection,
    /// diagnostic methods, malformed Host
    #[serde(default = "default_true")]
    pub request_anomaly: bool,
    /// Anomaly score at which a request is blocked (default 5).
    ///
    /// Severities contribute Low 2, Medium 5, High 8, Critical 10. At the
    /// default, any single Medium-or-higher rule blocks on its own while two
    /// Low-severity signals must agree. Raise it to require more corroboration
    /// on a route that produces false positives; lower it to act on single weak
    /// signals.
    #[serde(default = "default_anomaly_threshold")]
    pub anomaly_threshold: u32,
    /// How many times to percent-decode an input before matching (default 3).
    ///
    /// One pass is a bypass: `%253Cscript%253E` decodes once to
    /// `%3Cscript%3E`, matches nothing, and is decoded again by the origin.
    #[serde(default = "default_max_decode_passes")]
    pub max_decode_passes: usize,
    /// Scan all request headers rather than a fixed short list (default true).
    /// Content negotiation, cache validators, client hints and credentials are
    /// always skipped.
    #[serde(default = "default_true")]
    pub scan_all_headers: bool,
    /// Maximum bytes of any single header value to scan (default 8192)
    #[serde(default = "default_max_header_scan_bytes")]
    pub max_header_scan_bytes: usize,
    /// Header count above which a request is flagged as anomalous (default 80)
    #[serde(default = "default_max_header_count")]
    pub max_header_count: usize,
    /// Per-path rule exclusions for false-positive tuning
    #[serde(default)]
    pub exclusions: Vec<WafExclusion>,
    /// Decompress Content-Encoding'd request bodies before scanning them.
    ///
    /// Without this a gzip/br/zstd/deflate request body is inspected compressed
    /// — pure entropy to the pattern engine — so a compressed `<script>` or
    /// `' OR 1=1` reaches the origin unmatched.
    #[serde(default = "default_true")]
    pub decode_compressed_body: bool,
    /// Cap on decompressed body bytes inspected (default 1 MiB), so a
    /// compression bomb cannot exhaust memory during inspection.
    #[serde(default = "default_max_decompressed_body_bytes")]
    pub max_decompressed_body_bytes: usize,
    /// The OWASP Core Rule Set, run beside the native rules
    #[serde(default)]
    pub crs: WafCrsConfig,
}

/// `[waf.crs]`: the OWASP Core Rule Set, run by a pure-Rust SecLang engine
/// beside the native rules (`src/waf_crs.rs`).
///
/// `entry` is a SecLang file that turns the engine on (`SecRuleEngine On`,
/// `SecRequestBodyAccess On`) and `Include`s `crs-setup.conf`, CRS's
/// `rules/*.conf` and the site's exclusions. Paranoia level and anomaly
/// thresholds are CRS's own, set there. A request CRS denies is blocked when
/// `mode` is `"block"` and the route's WAF mode blocks, and only reported in
/// `"detect"`; either way it is named by the CRS rules that scored it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WafCrsConfig {
    /// Run CRS (default false)
    pub enabled: bool,
    /// "detect" (report only, the default) | "block"
    pub mode: String,
    /// The entry SecLang file (default `/etc/pqcrypta/crs/main.conf`)
    pub entry: String,
}

impl Default for WafCrsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "detect".to_string(),
            entry: "/etc/pqcrypta/crs/main.conf".to_string(),
        }
    }
}

/// Suppress specific WAF rules or categories on paths matching a regex, on
/// every host or on the hosts `host` matches.
///
/// Tuning used to mean switching a whole category off globally: a single
/// false positive on one endpoint cost the protection everywhere.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafExclusion {
    /// Regex matched against the request path
    pub path: String,
    /// Regex matched against the request's host (its authority over HTTP/2
    /// and HTTP/3, its Host header over HTTP/1.1, without a port); every
    /// host when absent. A node serves many sites, and an endpoint's path
    /// alone may name another site's page.
    #[serde(default)]
    pub host: Option<String>,
    /// Rule identifiers to suppress, e.g. "PQW-NOSQL-001"
    #[serde(default)]
    pub rules: Vec<String>,
    /// Whole categories to suppress, e.g. "nosqli"
    #[serde(default)]
    pub categories: Vec<String>,
    /// Query arguments the rules and categories are lifted from, alone: the
    /// path, every other argument, the headers and the body are still read by
    /// every rule. Empty: the whole request. For a search over attacks, where
    /// people look up "/etc/passwd" and "' OR 1=1", and the value is matched
    /// with bound parameters and printed escaped, never opened, fetched or run.
    #[serde(default)]
    pub args: Vec<String>,
}

const fn default_anomaly_threshold() -> u32 {
    5
}

const fn default_max_decode_passes() -> usize {
    3
}

const fn default_max_header_scan_bytes() -> usize {
    8192
}

const fn default_max_header_count() -> usize {
    80
}

const fn default_max_decompressed_body_bytes() -> usize {
    1024 * 1024
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "block".to_string(),
            sqli: true,
            xss: true,
            path_traversal: true,
            nosqli: true,
            ssrf: false,
            scan_json_body: true,
            max_body_scan_bytes: 0,
            custom_patterns: Vec::new(),
            scanner_probe: true,
            decoys: false,
            block_scanner_uas: true,
            scanner_ua_exempt_paths: default_scanner_ua_exempt_paths(),
            programmatic_client_paths: Vec::new(),
            cmd_injection: true,
            xxe: true,
            deserialization: true,
            jndi: true,
            ssti: true,
            file_inclusion: true,
            crlf_injection: true,
            proto_pollution: true,
            graphql: false,
            request_anomaly: true,
            anomaly_threshold: default_anomaly_threshold(),
            max_decode_passes: default_max_decode_passes(),
            scan_all_headers: true,
            max_header_scan_bytes: default_max_header_scan_bytes(),
            max_header_count: default_max_header_count(),
            exclusions: Vec::new(),
            decode_compressed_body: true,
            max_decompressed_body_bytes: default_max_decompressed_body_bytes(),
            crs: WafCrsConfig::default(),
        }
    }
}

/// Whether the TLS listeners ask the client for a certificate; see
/// [`ProxyConfig::client_auth`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    /// Not requested.
    None,
    /// Requested; a client without one still completes the handshake, and the
    /// route gate refuses it on the routes that need one.
    Requested,
    /// Required of every client at the handshake.
    Required,
}

/// Per-route security policy override
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RouteSecurityPolicy {
    /// Require mTLS for this route
    pub mtls_required: Option<bool>,
    /// Allowlisted JA3 fingerprint hashes for this route (32 hexadecimal
    /// digits each). A client must match this list and `allowed_ja4` where
    /// both are set; a connection whose fingerprint was not captured matches
    /// neither.
    pub allowed_ja3: Option<Vec<String>>,
    /// Allowlisted JA4 fingerprints for this route (FoxIO's form, such as
    /// `t13d1516h2_8daaf6152771_02713d6af862`). JA4 sorts the cipher suites
    /// and extensions before hashing, so it holds for a client that reorders
    /// its extensions on every connection, as Chrome does, where JA3 does not.
    pub allowed_ja4: Option<Vec<String>>,
    /// Rate limit override for this route
    pub rate_limit_override: Option<RateLimitConfig>,
    /// Allow 0-RTT for this route (overrides global tls.enable_0rtt)
    pub enable_0rtt: Option<bool>,
    /// Enable WAF for this route (overrides global waf.enabled)
    pub waf_enabled: Option<bool>,
    /// WAF mode for this route: "detect" | "block"
    pub waf_mode: Option<String>,
    /// Every page load on this route needs a challenge pass
    /// (`[security.challenge]`), blocked address or not; other requests are
    /// unaffected.
    pub challenge: Option<bool>,
    /// HMAC-SHA256 secret for per-request signing on this route.
    /// When set, requests must carry `X-Request-Signature`,
    /// `X-Request-Timestamp` and `X-Request-Nonce` (8 to 128 characters).
    /// Signature = hex HMAC-SHA256(METHOD + "\n" + PATH_AND_QUERY + "\n" +
    /// TIMESTAMP + "\n" + NONCE, secret), over the request target as sent.
    /// The timestamp must be within 300 seconds of server time, either way,
    /// and a nonce is accepted once for as long as a signature can be.
    /// At least [`MIN_SECRET_CHARS`] characters. A string, or where it is
    /// (`{ credential = "name" }`, `{ file = "/path" }`, see `secret_source`).
    #[serde(default, deserialize_with = "crate::secret_source::optional")]
    pub hmac_secret: Option<String>,
}

/// A single resource to preload via 103 Early Hints
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreloadResourceConfig {
    /// Hostname to restrict this rule to (e.g. "stlweb.dev"). None = all hosts.
    #[serde(default)]
    pub host: Option<String>,
    /// Path that triggers this preload. By default a prefix (e.g. "/" matches
    /// all pages); with `exact = true` it must equal the request path exactly.
    pub path: String,
    /// Resource href (e.g. "/css/style.css")
    pub href: String,
    /// The file whose modification time is the href's `?v=` cache-buster, as
    /// the page computes it (PHP `filemtime`), e.g.
    /// "/var/www/pqpdf/css/pdf.css" for `href = "/css/pdf.css"`. A hint is
    /// used only when its URL is byte-for-byte the one the page links, and
    /// pinned `?v=` values went stale with every edit of the file: 10 of the
    /// 20 hints on web1 named a version no page linked (2026-10-22), so each
    /// of those files was fetched twice. Absolute; the href then carries no
    /// `v=` of its own.
    #[serde(default)]
    pub version_file: Option<String>,
    /// Link relation: "preload" (default), "modulepreload", "preconnect",
    /// "dns-prefetch" or "prerender".
    #[serde(default = "default_preload_rel")]
    pub rel: String,
    /// Resource type for the `as=` attribute (style, script, font, image, etc.).
    /// Required for `rel = "preload"`, ignored by the others.
    #[serde(default)]
    pub as_type: String,
    /// Optional crossorigin attribute value
    #[serde(default)]
    pub crossorigin: Option<String>,
    /// Match `path` exactly instead of as a prefix. Use for page-specific
    /// assets (e.g. the homepage's CSS should only preload on "/", not on
    /// every page whose path starts with "/").
    #[serde(default)]
    pub exact: bool,
}

/// HTTP/3 advanced features configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Http3Config {
    /// Enable Early Hints (103 status code)
    pub early_hints_enabled: bool,
    /// Enable Priority Hints (RFC 9218)
    pub priority_hints_enabled: bool,
    /// Enable Request Coalescing (deduplicate identical requests)
    pub coalescing_enabled: bool,
    /// Default preconnect origins for Early Hints
    pub preconnect_origins: Vec<String>,
    /// Resources to preload via 103 Early Hints.
    /// Each entry maps a path prefix to a resource. Empty = no preloads.
    pub preload_resources: Vec<PreloadResourceConfig>,
    /// Maximum wait time for coalesced requests (ms)
    pub coalescing_max_wait_ms: u64,
    /// Maximum subscribers per coalesced request
    pub coalescing_max_subscribers: usize,
    /// HTTP methods to coalesce
    pub coalescing_methods: Vec<String>,
    /// Paths to exclude from coalescing
    pub coalescing_exclude_paths: Vec<String>,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            early_hints_enabled: true,
            priority_hints_enabled: true,
            coalescing_enabled: true,
            // Only the origins an operator names: a site's third-party
            // origins are its own to list.
            preconnect_origins: vec![],
            preload_resources: vec![],
            coalescing_max_wait_ms: 100,
            coalescing_max_subscribers: 100,
            coalescing_methods: vec!["GET".to_string(), "HEAD".to_string()],
            coalescing_exclude_paths: vec![
                "/api/".to_string(),
                "/ws".to_string(),
                "/stream".to_string(),
            ],
        }
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            version: Some(CURRENT_CONFIG_VERSION),
            server: ServerConfig::default(),
            tls: TlsConfig::default(),
            pqc: PqcConfig::default(),
            waf: WafConfig::default(),
            backends: HashMap::new(),
            backend_pools: HashMap::new(),
            routes: Vec::new(),
            passthrough_routes: Vec::new(),
            admin: AdminConfig::default(),
            logging: LoggingConfig::default(),
            rate_limiting: RateLimitConfig::default(),
            advanced_rate_limiting: AdvancedRateLimitConfig::default(),
            security: SecurityConfig::default(),
            headers: HeadersConfig::default(),
            compression: crate::compression::CompressionConfig::default(),
            http_redirect: HttpRedirectConfig::default(),
            load_balancer: LoadBalancerConfig::default(),
            fingerprint: FingerprintConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            connection_pool: ConnectionPoolConfig::default(),
            ocsp: OcspConfig::default(),
            acme: AcmeConfig::default(),
            http3: Http3Config::default(),
            cache: ResponseCacheConfig::default(),
            otel: OtelConfig::default(),
            masque: MasqueConfig::default(),
            conformance: ConformanceConfig::default(),
            doh: DohConfig::default(),
            doq: DoqConfig::default(),
            moq: MoqConfig::default(),
            transport_steering: crate::transport_steering::TransportSteeringConfig::default(),
            security_mesh: crate::security_mesh::SecurityMeshConfig::default(),
        }
    }
}

/// MASQUE / CONNECT-UDP proxying configuration (RFC 9298).
///
/// When enabled, the proxy accepts HTTP/3 Extended CONNECT requests with
/// `:protocol = connect-udp` and relays UDP datagrams between the client and a
/// target `host:port`. UDP payloads travel as HTTP Datagrams (RFC 9297) bound
/// to the CONNECT request stream.
///
/// **Security:** disabled by default. An open UDP relay can be abused for
/// amplification, scanning, and exfiltration, so a target MUST match
/// `allowed_targets` before a session is established.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MasqueConfig {
    /// Master switch for CONNECT-UDP. Default: false.
    pub enabled: bool,

    /// CONNECT-IP (RFC 9484) over the same allowlist (connect_ip.rs): a
    /// session is assigned an address of its own and reaches, as IP packets,
    /// the addresses and UDP ports `allowed_targets` lists, under the same
    /// client rules. Needs `enabled`. Default: false.
    pub connect_ip: bool,

    /// Allowlist of permitted relay targets. Each entry is `host:port`, where
    /// `host` may be an exact name/IP or `*` (any host), and `port` may be an
    /// exact port or `*` (any port). A request is permitted only if it matches
    /// at least one entry. An empty list permits nothing.
    ///
    /// Examples:
    /// ```toml
    /// allowed_targets = ["dns.example.com:853", "*:443"]
    /// ```
    pub allowed_targets: Vec<String>,

    /// Per-session idle timeout in seconds. A session with no datagrams in
    /// either direction for this long is closed. Default: 60.
    pub session_idle_timeout_secs: u64,

    /// Maximum concurrent CONNECT-UDP sessions per QUIC connection. Default: 8.
    pub max_sessions_per_connection: usize,

    /// The clients a session is relayed for: addresses, CIDR networks, and
    /// host names, each standing for the addresses it resolves to through
    /// `security.host_resolver` (see host_names.rs). Empty (the default): any
    /// client.
    pub allowed_clients: Vec<String>,

    /// The clients a session is relayed for when its target is on this host
    /// or on a private network (loopback, RFC 1918, link-local, unique
    /// local), written as `allowed_clients` is. Empty (the default): no
    /// client, so such a target is relayed for nobody whatever
    /// `allowed_targets` lists.
    pub private_target_clients: Vec<String>,
}

impl Default for MasqueConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            connect_ip: false,
            allowed_targets: Vec::new(),
            session_idle_timeout_secs: 60,
            max_sessions_per_connection: 8,
            allowed_clients: Vec::new(),
            private_target_clients: Vec::new(),
        }
    }
}

/// HTTP/3 and QUIC **client** conformance suite.
///
/// Exists because we fork the QUIC stack. A conformance service has to make the
/// server misbehave on demand — GREASE frames, reserved stream types, deliberate
/// protocol violations — which is not something a CDN customer or cloud tenant
/// can arrange. The client under test connects, the server emits the anomaly,
/// and the server records whether the client tolerated it.
///
/// **Every test owns a UDP port** from [`port_range`](Self::port_range), and the
/// listener knows which test it is serving from its own `local_addr()`.
///
/// Selecting by URL path was the original design, kept for the HTTP/3-layer
/// tests while the QUIC-layer ones took ports of their own. It did not survive:
/// reading a path means QPACK-decoding the client's request, and the `h3` crate
/// exposes no way to inject an arbitrary frame into a response it is managing.
/// Owning the connection from its first packet avoids the decoder entirely, so
/// the split went away and every test now selects the same way.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConformanceConfig {
    /// Master switch. Default: false — this deliberately serves malformed
    /// protocol output and must never come up by accident on a normal vhost.
    pub enabled: bool,

    /// Hostname serving the catalogue, the reports and the badge. Requests for
    /// any other host are handled normally, so a misrouted request cannot land
    /// on a test — and this vhost does not select tests either, which is what
    /// the per-test ports are for.
    pub host: String,

    /// Inclusive UDP port range, one port per test. Must not overlap
    /// `server.udp_port` or `server.additional_ports`; startup refuses to bind
    /// if it does, and refuses just as firmly if the range is too narrow for the
    /// catalogue rather than quietly serving the tests that fit.
    ///
    /// Sized with headroom on purpose. Widening it later means a firewall change
    /// on every node before the new ports are reachable, and a test nobody
    /// outside can connect to reports nothing at all.
    pub port_range: (u16, u16),

    /// How long a session's verdicts are retained before expiry, in seconds.
    /// A session is a single client's walk through the catalogue. Default: 3600.
    pub session_ttl_secs: u64,

    /// Maximum concurrent sessions. Each holds a small verdict map; the cap
    /// exists so an unauthenticated public endpoint cannot be used to grow
    /// memory without bound. Default: 512.
    pub max_sessions: usize,

    /// How long to wait for the liveness probe that follows every test, in
    /// milliseconds.
    ///
    /// The probe is what makes a verdict meaningful: after the anomaly the
    /// server expects one ordinary request on the same connection. Without it,
    /// "ignored correctly" and "crashed" look identical from here.
    ///
    /// Arrival is evidence the client got through the anomaly. Silence is not
    /// the opposite of that: a client can reject an anomaly correctly and have
    /// the close go missing, so a probe that never comes is judged against what
    /// the test was measuring rather than read as acceptance. Default: 5000.
    pub liveness_timeout_ms: u64,

    /// The certificate chain `t-cert-compression-pq` serves, PEM, leaf first.
    ///
    /// ML-DSA-87 throughout, and deliberately not the showcase chain /pqc/
    /// publishes. That one is an SLH-DSA-SHA2-256s root over ML-DSA-87
    /// intermediates, and verifying it needs two post-quantum signature
    /// families, which nothing in the client fleet has: the clients that passed
    /// against it reached the end with certificate verification disabled. The
    /// test asks whether a client can process a compressed ML-DSA-87
    /// certificate message, and the CA's family is incidental to that, so the
    /// fixture is one family and a client with ML-DSA-87 can verify it rather
    /// than skip it.
    ///
    /// Issued by a private CA on purpose -- see the catalogue entry for why
    /// being untrusted is what makes the measurement work. The verdicts quote
    /// the chain's size as loaded from here, so replacing the file changes
    /// what they say. Default: `/etc/pqcrypta/pqc-certs/conformance/fullchain.pem`.
    pub pq_chain_cert: PathBuf,

    /// The private key for [`pq_chain_cert`](Self::pq_chain_cert).
    /// Default: `/etc/pqcrypta/pqc-certs/conformance/server.key`.
    pub pq_chain_key: PathBuf,
}

impl Default for ConformanceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "conformance.pqcrypta.com".to_string(),
            port_range: (4460, 4600),
            session_ttl_secs: 3600,
            max_sessions: 512,
            liveness_timeout_ms: 5000,
            pq_chain_cert: PathBuf::from("/etc/pqcrypta/pqc-certs/conformance/fullchain.pem"),
            pq_chain_key: PathBuf::from("/etc/pqcrypta/pqc-certs/conformance/server.key"),
        }
    }
}

impl MasqueConfig {
    /// One client-list entry as a network: a CIDR, or a single address.
    fn client_network(entry: &str) -> Option<ipnet::IpNet> {
        let entry = entry.trim();
        entry.parse::<ipnet::IpNet>().ok().or_else(|| {
            entry
                .parse::<std::net::IpAddr>()
                .ok()
                .map(ipnet::IpNet::from)
        })
    }

    /// Every entry of `allowed_clients` and `private_target_clients`.
    fn client_entries(&self) -> impl Iterator<Item = &String> {
        self.allowed_clients
            .iter()
            .chain(&self.private_target_clients)
    }

    /// Entries of the client lists that are not an address, a network or a
    /// host name.
    pub fn invalid_clients(&self) -> Vec<&str> {
        self.client_entries()
            .filter(|entry| {
                Self::client_network(entry).is_none() && !crate::host_names::is_host_name(entry)
            })
            .map(String::as_str)
            .collect()
    }

    /// The host names in the client lists, which are kept resolved (see
    /// host_names.rs).
    pub fn client_names(&self) -> Vec<String> {
        self.client_entries()
            .filter(|entry| Self::client_network(entry).is_none())
            .filter(|entry| crate::host_names::is_host_name(entry))
            .cloned()
            .collect()
    }

    /// Whether a session from `client` to the resolved `target` is relayed:
    /// for a client `allowed_clients` admits, and to a target that is not
    /// globally routable only for one `private_target_clients` names.
    pub fn is_client_allowed(&self, client: std::net::IpAddr, target: std::net::IpAddr) -> bool {
        let client = client.to_canonical();
        let listed = |list: &[String]| {
            list.iter().any(|entry| match Self::client_network(entry) {
                Some(network) => network.contains(&client),
                None => crate::host_names::resolves_to(entry, &client),
            })
        };
        (self.allowed_clients.is_empty() || listed(&self.allowed_clients))
            && (validate_acme_ip(target.to_canonical()).is_ok()
                || listed(&self.private_target_clients))
    }

    /// An `allowed_targets` entry as (host, port): `host:port`, with `*` for
    /// either, and an IPv6 literal in brackets (`[2001:db8::1]:443`), whose host
    /// is the address without them. Split at its last colon alone, a bracketed
    /// entry's host kept the brackets: it matched no target and was looked up
    /// as a name.
    pub fn split_target(entry: &str) -> Option<(&str, &str)> {
        match entry.strip_prefix('[') {
            Some(rest) => rest.split_once("]:"),
            None => entry.rsplit_once(':'),
        }
    }

    /// Returns true if the given target host/port is permitted by the allowlist.
    pub fn is_target_allowed(&self, host: &str, port: u16) -> bool {
        self.allowed_targets.iter().any(|entry| {
            let Some((h, p)) = Self::split_target(entry) else {
                return false;
            };
            let host_ok = h == "*" || h.eq_ignore_ascii_case(host);
            let port_ok = p == "*" || p.parse::<u16>().map(|v| v == port).unwrap_or(false);
            host_ok && port_ok
        })
    }
}

impl ServerConfig {
    /// Is `host` (a Host header or :authority, port and case as sent) one of
    /// `tcp_only_hosts`?
    ///
    /// A host on a port other than 443 arrives as `name:port`; compared as sent,
    /// fortress's `tcp2.pqcrypta.com:4433` never matched `tcp2.pqcrypta.com`,
    /// so its TCP-only responses advertised HTTP/3 (`h3=":4434"`) instead of
    /// `Alt-Svc: clear`, and browsers ran its "TCP" speed test over QUIC.
    pub fn is_tcp_only_host(&self, host: &str) -> bool {
        let name = host_without_port(host);
        self.tcp_only_hosts
            .iter()
            .any(|t| t.eq_ignore_ascii_case(name))
    }
}

/// The largest UDP payload QUIC path MTU discovery probes for.
///
/// It is what a 1500-byte IPv4 link carries (IPv6 settles at 1452 on such a
/// link by itself). noq's default of 1452 stopped every IPv4 path 20 bytes short.
pub const QUIC_MAX_UDP_PAYLOAD_PROBED: u16 = 1472;

/// Path MTU discovery for the QUIC listeners.
///
/// DPLPMTUD (RFC 8899; RFC 9000 section 14.3) up to
/// [`QUIC_MAX_UDP_PAYLOAD_PROBED`], and to the byte (noq's
/// default stops once a step would change the size by less than 20 bytes),
/// so the size it settles on is the path's own. Probes are single padded
/// PINGs; a lost one is not taken as congestion.
pub fn quic_mtu_discovery() -> quinn::MtuDiscoveryConfig {
    let mut mtud = quinn::MtuDiscoveryConfig::default();
    mtud.upper_bound(QUIC_MAX_UDP_PAYLOAD_PROBED)
        .minimum_change(1);
    mtud
}

/// Which clients a QUIC Retry is asked of (see `server.quic_retry_policy`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicRetryPolicy {
    /// Only while handshakes from unvalidated addresses pile up
    /// ([`crate::quic_retry`]).
    #[default]
    Adaptive,
    /// Every client whose Initial carries no token.
    Always,
}

/// A QUIC congestion controller (see `server.quic_congestion_control`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicCongestionControl {
    /// BBRv3: model-based, paced at the measured bottleneck rate.
    #[default]
    Bbr3,
    /// CUBIC (RFC 9438): loss-based.
    Cubic,
    /// NewReno (RFC 9002 §7): loss-based.
    NewReno,
}

impl QuicCongestionControl {
    /// The controller's name, as configured.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bbr3 => "bbr3",
            Self::Cubic => "cubic",
            Self::NewReno => "new_reno",
        }
    }

    /// A factory for QUIC transport configs.
    pub fn factory(self) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
        match self {
            Self::Bbr3 => Arc::new(quinn::congestion::Bbr3Config::default()),
            Self::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
            Self::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
        }
    }
}

/// Server bind configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Bind address for QUIC listener (default: 0.0.0.0)
    pub bind_address: String,
    /// Primary UDP port for QUIC/HTTP3/WebTransport (default: 443)
    pub udp_port: u16,
    /// Additional ports for WebTransport (e.g., [4433, 4434])
    #[serde(default)]
    pub additional_ports: Vec<u16>,
    /// The UDP ports to advertise in Alt-Svc, when that is not simply every port
    /// the proxy binds.
    ///
    /// Binding a UDP port is not the same as serving HTTP/3 on it, and only the
    /// operator knows the difference:
    ///
    ///   * on the mail host, inbound UDP/443 is filtered by the provider and never
    ///     reaches the machine — the proxy binds it, logs a clean QUIC start, and no
    ///     datagram ever arrives
    ///   * on the Midwest speedtest node, UDP/4433 is deliberately the WebTransport
    ///     endpoint, so a plain HTTP/3 request there is answered by the WebTransport
    ///     server and gets no response headers
    ///
    /// In both cases the derived value advertised HTTP/3 on a port a browser cannot
    /// use, which costs every visitor a QUIC attempt that can only time out before
    /// it falls back to TCP. Set this to the ports that actually answer.
    ///
    /// `None` keeps the derived behaviour (this listener's port plus
    /// `additional_ports`); an empty list advertises no HTTP/3 at all, which is the
    /// truthful value for a node that serves none.
    #[serde(default)]
    pub alt_svc_ports: Option<Vec<u16>>,
    /// Maximum concurrent connections
    pub max_connections: u32,
    /// Maximum concurrent BIDIRECTIONAL streams per connection (HTTP/3 requests).
    pub max_streams_per_connection: u32,
    /// Maximum concurrent UNIDIRECTIONAL streams per connection.
    ///
    /// Split out from `max_streams_per_connection`, which drove both directions.
    /// HTTP/3 needs exactly three unidirectional streams — the control stream and
    /// the two QPACK streams — and a WebTransport session opens a handful more.
    /// Advertising the bidirectional figure here told every peer it could open a
    /// thousand, each with its own per-stream receive window and stream state, for
    /// a capability nothing uses. HAProxy advertises 3 here; 100 leaves generous
    /// WebTransport headroom while dropping the advertised ceiling tenfold.
    #[serde(default = "default_max_uni_streams")]
    pub max_uni_streams_per_connection: u32,
    /// How often the QUIC listener sends a keep-alive PING, in seconds: a NAT
    /// keeps the path of a connection with a session or tunnel open. An idle
    /// connection is still closed after `max_idle_timeout_secs`.
    pub keepalive_interval_secs: u64,
    /// How long a connection may be idle, in seconds: the QUIC idle timeout,
    /// the time a TCP or HTTP/3 connection may have nothing in flight before
    /// it is closed, and how long a request's header block may take to arrive
    pub max_idle_timeout_secs: u64,
    /// Enable IPv6 dual-stack binding
    pub enable_ipv6: bool,
    /// Worker threads (0 = auto-detect)
    pub worker_threads: usize,
    /// Graceful shutdown drain timeout in seconds (AUD-11).
    /// After receiving a shutdown signal the proxy waits up to this many seconds
    /// for in-flight requests to complete before exiting.
    /// Should not exceed systemd TimeoutStopSec (default 30 s).
    pub graceful_shutdown_timeout_secs: u64,
    /// SR-02: Allowed Origin values for incoming WebTransport sessions.
    ///
    /// WebTransport sessions carry an HTTP `Origin` header from the browser.
    /// Any session whose `Origin` is not in this list is rejected with 403 to
    /// prevent cross-origin abuse from arbitrary web pages.
    ///
    /// Set to your frontend origin(s), e.g.:
    /// ```toml
    /// webtransport_allowed_origins = ["https://pqcrypta.com"]
    /// ```
    ///
    /// An empty list (the default) rejects ALL cross-origin sessions.
    /// Sessions without an `Origin` header (non-browser clients) are always
    /// accepted when the list is empty; if the list is non-empty they must
    /// match one of the listed origins.
    #[serde(default)]
    pub webtransport_allowed_origins: Vec<String>,

    /// Optional override for the maximum request body size, in bytes.
    ///
    /// The enforced limit lives in `security.max_request_size`; this is the
    /// server-side name for the same thing and was previously read by nothing,
    /// so setting it did not change what was accepted. It is now an Option so
    /// "not configured" is distinguishable from a default that would otherwise
    /// silently lower an explicitly configured security limit — when set, it
    /// replaces `security.max_request_size` at load time.
    #[serde(default)]
    pub max_request_body_bytes: Option<u64>,

    /// Enable QUIC connection migration (RFC 9000 §9).
    /// Allows clients to migrate to a new network path without losing the session.
    /// Default: true (enabled — Quinn default behaviour).
    #[serde(default = "default_true")]
    pub enable_quic_migration: bool,

    /// Enable the QUIC ACK Frequency extension (draft-ietf-quic-ack-frequency).
    ///
    /// Lets the peer request fewer, batched acknowledgements, cutting ACK
    /// traffic and CPU on high-throughput connections (bulk download/upload,
    /// speedtest). Only takes effect when the peer also negotiates the
    /// extension, so enabling it is safe for clients that do not support it.
    /// Default: true.
    #[serde(default = "default_true")]
    pub enable_ack_frequency: bool,

    /// How many ack-eliciting QUIC packets to accept before sending an
    /// ACK-only packet.
    ///
    /// An ACK-only packet goes out once the count *exceeds* this; 1 — RFC 9000's
    /// "acknowledge every other packet" — is the default. Below it, an owed ACK
    /// rides on the next packet sent for any other reason (`ack_piggyback`), so
    /// a lone request is acknowledged by its own response rather than waiting.
    ///
    /// This was 0 before piggybacking existed, because without it a lone request
    /// was not acknowledged until `max_ack_delay` (25 ms) expired and the client
    /// would not start its next request until it was — 384 req/s at one stream.
    /// 0 fixed that by sending a separate ACK for every request, which at a
    /// hundred connections was 0.64 extra datagrams per request. With
    /// piggybacking, measured on one machine, HTTP/3, interleaved:
    ///
    /// | cell | threshold 0 | threshold 1 |
    /// |---|---|---|
    /// | 1 KB, 10 connections × 1 stream | 11,392 req/s | 13,171 req/s |
    /// | empty, 10 × 10 | 21,063 | 21,286 |
    /// | empty, 100 × 10 | 12,289 | 13,404 |
    ///
    /// Set 0 to acknowledge every packet immediately regardless.
    #[serde(default = "default_ack_eliciting_threshold")]
    pub ack_eliciting_threshold: u64,

    /// Carry owed QUIC ACKs on packets that are being sent anyway (default: true).
    ///
    /// Without it an acknowledgement below `ack_eliciting_threshold` is not
    /// sent until the threshold is crossed or `max_ack_delay` expires, even
    /// when a response packet is leaving with room for it — so the response
    /// arrives without acknowledging the request it answers. With it the ACK
    /// rides on that packet, and `ack_eliciting_threshold` only decides when a
    /// separate ACK-only packet is worth sending.
    #[serde(default = "default_true")]
    pub ack_piggyback: bool,

    /// Let other ready work run before a QUIC connection transmits (default: true).
    ///
    /// Each response written to a connection wakes its driver, which otherwise
    /// sends at once — one packet per response, and the client answers each
    /// with one of its own. With this the driver yields once first, so every
    /// response already finishing on that connection leaves in the same
    /// transmit: the flush-once-per-turn an event-loop server does by
    /// construction.
    ///
    /// Measured on one machine, HTTP/3, empty body, a hundred connections of
    /// ten streams: 13,540 req/s without it, 19,528 with it, and datagrams per
    /// request from 2.08 to about 1.3 — on the same machine HAProxy's event
    /// loop sends 0.31. At ten connections and at one stream per connection it
    /// measured level: there is less finishing together to coalesce.
    #[serde(default = "default_true")]
    pub quic_send_coalescing: bool,

    /// Set `TCP_NODELAY` on accepted client-facing sockets (default: true).
    ///
    /// With Nagle left on, the kernel refuses to put a short segment on the
    /// wire while earlier data is unacknowledged. A proxy writes a response and
    /// then waits, so the peer has nothing to piggyback an acknowledgement on
    /// and its delayed-ACK timer — 40 ms on Linux — has to expire first. That
    /// was measured here as a flat 41.7 ms on every HTTP/2 request at a 1 KB
    /// body, and 41.9 ms at 64 KB with a single stream in flight.
    ///
    /// Disabling this restores Nagle's coalescing. Whether that buys measurable
    /// throughput on large bodies is being measured and is NOT yet established
    /// — a pooled matrix suggested it at 64 KB, inside the run-to-run spread,
    /// which is a hypothesis rather than a result. The default stays `true`
    /// regardless: a 40 ms per-request stall is not a trade worth making for
    /// anything interactive.
    #[serde(default = "default_tcp_nodelay")]
    pub tcp_nodelay: bool,

    /// Coalesce received UDP datagrams with the kernel's UDP_GRO.
    ///
    /// Off by default, and that is a correctness choice with a throughput
    /// cost attached. Measured 2026-09-21, four trials each way against our
    /// own conformance suite: with GRO the receiver saw 1 ECN-marked datagram
    /// per connection, without it 12 to 19. The kernel does not deliver the
    /// IP_TOS control message for most coalesced batches, so the markings are
    /// absent rather than undercounted.
    ///
    /// That matters more as a server than as a client. An endpoint reporting
    /// fewer ECT(0) than its peer sent fails that peer's ECN validation
    /// (RFC 9000 §13.4.2), and the peer then disables ECN for the path -- so
    /// every client marking toward this proxy was being told the path was
    /// broken. Silently degrading every peer's congestion control is a worse
    /// trade than spending some receive-side CPU.
    ///
    /// Turn it back on if inbound volume ever makes it pay: GRO helps where
    /// many datagrams from one flow arrive together, which is bulk upload,
    /// not the small requests and acknowledgements a content site receives.
    /// There was no h3 inbound traffic at all in a 45-second capture when
    /// this was decided, so the cost could not be measured -- and the
    /// benchmark rig drives HTTP/2 over TCP, which never touches this path.
    #[serde(default)]
    pub udp_gro: bool,

    /// Enable QUIC Retry for explicit address validation (RFC 9000 §8.1.2).
    ///
    /// A Retry answers a client's first Initial with a token the client must
    /// echo before the handshake proceeds: it proves the client receives at
    /// the address it claims, at the cost of one round trip. When enabled,
    /// `quic_retry_policy` says which clients are asked: by default only
    /// while handshakes from unvalidated addresses pile up
    /// ([`crate::quic_retry`]), or when it presents a NEW_TOKEN token
    /// (§8.1.3) that is refused, as one presented again is. A client
    /// presenting an unused one is never asked. When disabled (the
    /// default), the server relies on RFC 9000's implicit validation via the
    /// 3x anti-amplification limit alone.
    /// Default: false.
    #[serde(default)]
    pub enable_quic_retry: bool,

    /// Which clients a Retry is asked of, where `enable_quic_retry` is on:
    /// `"adaptive"` (the default) only while the handshakes from unvalidated
    /// addresses in flight reach `quic_retry_unvalidated_limit` on the proxy
    /// or `quic_retry_unvalidated_per_ip` from one client network, and of a
    /// client whose NEW_TOKEN token is refused (for another address, expired,
    /// or presented before); `"always"` every client without a valid token.
    #[serde(default)]
    pub quic_retry_policy: QuicRetryPolicy,

    /// Handshakes from unvalidated addresses the proxy keeps in flight before
    /// every new client without a token is asked for a Retry (adaptive
    /// policy). Default: 256.
    #[serde(default = "default_quic_retry_unvalidated_limit")]
    pub quic_retry_unvalidated_limit: u32,

    /// Handshakes from unvalidated addresses one client network (an IPv4
    /// address, an IPv6 /64) keeps in flight before its next is asked for a
    /// Retry (adaptive policy); addresses exempt from the connection limits
    /// are held to `quic_retry_unvalidated_limit` alone. Default: 8.
    #[serde(default = "default_quic_retry_unvalidated_per_ip")]
    pub quic_retry_unvalidated_per_ip: u32,

    /// Maximum concurrent data-carrying paths per connection
    /// (multipath QUIC, RFC 10069), served by the noq QUIC stack.
    ///
    /// The full extension is implemented — per-path packet-number spaces,
    /// PATH_ACK/ABANDON/STATUS lifecycle frames, per-path loss recovery and a
    /// scheduler — and paths are created, validated and torn down
    /// automatically once the peer negotiates multipath. Peers that do not
    /// advertise it are unaffected whatever this is set to.
    ///
    /// 1 leaves every connection single-path; 0 disables the extension so it
    /// is never negotiated. Default: 4.
    #[serde(default = "default_multipath_paths")]
    pub max_concurrent_multipath_paths: u32,

    /// Congestion controller for every QUIC connection this proxy serves, on
    /// the main listener and the WebTransport endpoint alike.
    ///
    /// `bbr3` (default): BBRv3 (draft-ietf-ccwg-bbr). It models the path's
    /// bottleneck bandwidth and round-trip time and paces at that rate, so it
    /// fills a long or lossy path that a loss-based controller backs off from at
    /// the first random drop, and keeps the bottleneck queue short while doing
    /// it. The nodes' TCP runs the kernel's BBR, so a speed test compares QUIC and
    /// TCP under the same model rather than Cubic against BBR. `cubic` and
    /// `new_reno` are the loss-based alternatives.
    #[serde(default)]
    pub quic_congestion_control: QuicCongestionControl,

    /// Maximum concurrent WebTransport sessions per origin (default 4096).
    ///
    /// A browser session's origin is the page that opened it, so every visitor
    /// of one page shares this count: it bounds the whole site's sessions, not
    /// one visitor's (see `webtransport_max_sessions_per_client`). At 100 a
    /// handful of open tabs filled it for everyone, and a speed test's upload
    /// alone opens up to 32 sessions.
    #[serde(default = "default_wt_max_sessions")]
    pub webtransport_max_sessions_per_origin: u32,

    /// Maximum concurrent WebTransport sessions from one client address
    /// (default 64; 0 for no limit). The speed test's upload opens up to 32
    /// sessions at once: a browser holds only about 128 KB in flight per
    /// WebTransport session, so one session cannot fill a long path, and
    /// parallel sessions are its parallel connections, as six are over TCP.
    #[serde(default = "default_wt_max_sessions_per_client")]
    pub webtransport_max_sessions_per_client: u32,

    /// Streams a WebTransport session may have open in each direction
    /// (default 256), the initial limits its draft-17 SETTINGS declare
    /// (draft-ietf-webtrans-http3-17 section 5.6.2), within what QUIC allows
    /// the connection (`max_streams_per_connection`, which also holds the
    /// session's CONNECT stream). Below the connection's own limit, a session's
    /// is one a client can reach and the server holds it to; the speed test
    /// opens 12 a session.
    #[serde(default = "default_wt_max_streams")]
    pub webtransport_max_streams_per_session: u32,

    /// Maximum datagrams per second per WebTransport session (default 500).
    #[serde(default = "default_wt_max_datagrams")]
    pub webtransport_max_datagrams_per_sec: u32,

    /// A UDP port the QUIC listener serves besides `udp_port` and
    /// `additional_ports` (default 4433): HTTP/3 and WebTransport, as on every
    /// QUIC port, for clients that ask for WebTransport here. It needs no TCP
    /// listener. Listed in `additional_ports` (or as `udp_port`), it is also
    /// advertised in Alt-Svc and served over TCP.
    #[serde(default = "default_webtransport_port")]
    pub webtransport_port: u16,

    /// WebTransport over QUIC (draft-vvv-webtransport-quic-02): a session
    /// that is a whole QUIC connection, by ALPN `wq-vvv-01`, on every QUIC
    /// port beside HTTP/3 (default on). The client names the session's path
    /// and origin in a client indication on its first unidirectional stream;
    /// the session is admitted by the rules a WebTransport session over
    /// HTTP/3 meets (`webtransport_allowed_origins`, the session caps, the
    /// route's gates) and served the same way: the speed test, the telemetry
    /// wall, or a WebTransport route's backend. Off, the ALPN is not offered
    /// and such a handshake fails with no_application_protocol.
    #[serde(default = "default_true")]
    pub webtransport_over_quic: bool,

    /// Hosts that must never advertise HTTP/3 upgrade.
    ///
    /// When a request arrives from one of these hostnames, the proxy sends
    /// `Alt-Svc: clear` instead of an h3 advertisement, actively evicting any
    /// cached Alt-Svc in the browser so it always connects via TCP/TLS.
    ///
    /// Example — a dedicated TCP-only speedtest subdomain:
    /// ```toml
    /// tcp_only_hosts = ["tcp.pqcrypta.com"]
    /// ```
    #[serde(default)]
    pub tcp_only_hosts: Vec<String>,

    /// Hosts a route's `redirect` may send a client to by absolute URL
    /// (`https://pqcrypta.com/dns/`), besides a path on the request's own
    /// host. A name server's root, served on its own name, redirects to the
    /// site's page about it so. Empty (the default): relative paths only
    /// (SEC-09).
    ///
    /// The target is the configuration's, never the request's: the request's
    /// path and query are joined below it (`route_gate::redirect_target`),
    /// so it cannot leave the host named here.
    ///
    /// ```toml
    /// redirect_hosts = ["pqcrypta.com"]
    /// ```
    #[serde(default)]
    pub redirect_hosts: Vec<String>,

    /// Value of the `Server` header on every response (SEC-08: product name,
    /// no version). An empty string leaves the backend's own `Server` header in
    /// place on proxied responses and sends none on the proxy's own — the
    /// pass-through HAProxy and NGINX do by default, which discloses whatever
    /// the backend advertises.
    #[serde(default = "default_server_header")]
    pub server_header: String,

    /// Header carrying a per-request ID to the backend and back to the client
    /// (e.g. "x-request-id"). A sane client-supplied ID is kept; otherwise
    /// 128 random bits are minted as hex. Empty (the default) turns it off.
    #[serde(default)]
    pub request_id_header: String,

    /// Load balancers allowed to send a PROXY protocol header (v1 or v2). A
    /// connection from one of these must open with it, and the address it
    /// names becomes the client address; from anyone else no header is read.
    /// Empty (the default) accepts no PROXY headers.
    #[serde(default)]
    pub proxy_protocol_trusted: Vec<ipnet::IpNet>,

    /// How long a trusted peer has to send its PROXY header.
    #[serde(default = "default_proxy_protocol_timeout_ms")]
    pub proxy_protocol_timeout_ms: u64,

    /// `ma` (max-age, seconds) on every Alt-Svc alternative the proxy advertises.
    #[serde(default = "default_alt_svc_max_age_secs")]
    pub alt_svc_max_age_secs: u64,

    /// Clients that get `Alt-Svc: clear` instead of an HTTP/3 advertisement on
    /// TCP, by source network. Defaults to Cloudflare's published ranges:
    /// Cloudflare Radar / URLScan fetch with a generic Chrome UA, so they can
    /// only be recognised by address, and they fail on a QUIC upgrade.
    #[serde(default = "default_alt_svc_clear_cidrs")]
    pub alt_svc_clear_cidrs: Vec<ipnet::IpNet>,

    /// Clients that get `Alt-Svc: clear`, by case-insensitive User-Agent
    /// substring. Defaults to the search-engine crawlers and TLS scanners that
    /// either fail on QUIC or record empty MIME types after upgrading.
    #[serde(default = "default_alt_svc_clear_user_agents")]
    pub alt_svc_clear_user_agents: Vec<String>,

    /// Hosts that must negotiate HTTP/1.1 only — `h2` is NOT included in the
    /// ALPN list for these SNI names.
    ///
    /// When a browser connects to one of these hosts it cannot coalesce all
    /// `fetch()` streams into a single HTTP/2 connection.  Instead, each stream
    /// opens an independent TCP connection (up to the browser's 6-per-origin
    /// HTTP/1.1 limit), which eliminates head-of-line blocking across parallel
    /// speed test streams.
    ///
    /// Example:
    /// ```toml
    /// http11_only_hosts = ["tcp.pqcrypta.com"]
    /// ```
    #[serde(default)]
    pub http11_only_hosts: Vec<String>,

    /// Lowercase request paths before route matching and before forwarding to backends.
    ///
    /// When `true` (default) all incoming paths are lowercased, mirroring the
    /// historical behaviour of the proxy and the Apache `RewriteMap tolower`
    /// pattern used on most hosted sites.
    ///
    /// Set to `false` for backends that have case-sensitive URL paths (e.g.
    /// REST APIs, AI chat endpoints, PHP apps that use mixed-case slugs).
    ///
    /// Route matching remains case-insensitive regardless of this setting —
    /// only the path forwarded to the backend is affected. Dot segments and
    /// repeated slashes are handled by `resolve_dot_segments` and
    /// `merge_slashes`, independently of this.
    ///
    /// ```toml
    /// normalize_paths = false
    /// ```
    #[serde(default = "default_true")]
    pub normalize_paths: bool,

    /// Remove `.` and `..` segments (literal or percent-encoded) from the path
    /// before routing and forwarding, as RFC 3986 §5.2.4 resolves them.
    ///
    /// Without it `/x/../dev/` and `/%2e/dev/` miss a route on `/dev/` while the
    /// origin, which resolves them, serves `/dev/`. The WAF still inspects the
    /// raw path, so traversal attempts are detected either way. See
    /// [`crate::path_canon`].
    #[serde(default = "default_true")]
    pub resolve_dot_segments: bool,

    /// Collapse repeated slashes (`/a//b` → `/a/b`) before routing and
    /// forwarding, as Apache's `MergeSlashes` does at the origin. Turn it off
    /// for a backend that gives an empty path segment a meaning.
    #[serde(default = "default_true")]
    pub merge_slashes: bool,
}

impl ServerConfig {
    /// Bind address to actually listen on.
    ///
    /// `enable_ipv6 = false` downgrades a dual-stack `[::]` bind to IPv4-only,
    /// which is what the setting has always claimed to do — until now nothing
    /// read it, so the only thing that decided address family was the literal
    /// in `bind_address`. An explicitly non-wildcard IPv6 address is left alone
    /// and warned about, since silently rewriting an operator's chosen address
    /// would be worse than honouring it.
    pub fn effective_bind_address(&self) -> String {
        if self.enable_ipv6 {
            return self.bind_address.clone();
        }
        match self.bind_address.as_str() {
            "[::]" | "::" => {
                tracing::info!(
                    "enable_ipv6 = false: binding 0.0.0.0 instead of {}",
                    self.bind_address
                );
                "0.0.0.0".to_string()
            }
            addr if addr.starts_with('[') => {
                tracing::warn!(
                    "enable_ipv6 = false but bind_address is {} — honouring the explicit address",
                    addr
                );
                addr.to_string()
            }
            addr => addr.to_string(),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0".to_string(),
            udp_port: 443,
            additional_ports: vec![4433, 4434],
            alt_svc_ports: None,
            max_connections: 10000,
            max_streams_per_connection: 1000,
            max_uni_streams_per_connection: default_max_uni_streams(),
            keepalive_interval_secs: 15,
            max_idle_timeout_secs: 120,
            enable_ipv6: true,
            worker_threads: 0,
            graceful_shutdown_timeout_secs: 30,
            // SR-02: Empty by default — all cross-origin sessions are rejected
            // until the operator explicitly lists allowed origins.
            webtransport_allowed_origins: Vec::new(),
            max_request_body_bytes: None,
            enable_quic_migration: true,
            enable_ack_frequency: true,
            ack_eliciting_threshold: default_ack_eliciting_threshold(),
            ack_piggyback: true,
            quic_send_coalescing: true,
            tcp_nodelay: default_tcp_nodelay(),
            udp_gro: false,
            enable_quic_retry: false,
            quic_retry_policy: QuicRetryPolicy::default(),
            quic_retry_unvalidated_limit: default_quic_retry_unvalidated_limit(),
            quic_retry_unvalidated_per_ip: default_quic_retry_unvalidated_per_ip(),
            max_concurrent_multipath_paths: 4,
            quic_congestion_control: QuicCongestionControl::default(),
            webtransport_max_sessions_per_origin: default_wt_max_sessions(),
            webtransport_max_sessions_per_client: default_wt_max_sessions_per_client(),
            webtransport_max_streams_per_session: default_wt_max_streams(),
            webtransport_max_datagrams_per_sec: 500,
            webtransport_port: 4433,
            webtransport_over_quic: true,
            tcp_only_hosts: Vec::new(),
            redirect_hosts: Vec::new(),
            server_header: default_server_header(),
            request_id_header: String::new(),
            proxy_protocol_trusted: Vec::new(),
            proxy_protocol_timeout_ms: default_proxy_protocol_timeout_ms(),
            alt_svc_max_age_secs: default_alt_svc_max_age_secs(),
            alt_svc_clear_cidrs: default_alt_svc_clear_cidrs(),
            alt_svc_clear_user_agents: default_alt_svc_clear_user_agents(),
            http11_only_hosts: Vec::new(),
            normalize_paths: true,
            resolve_dot_segments: true,
            merge_slashes: true,
        }
    }
}

/// Whether this process only validates its configuration (`--validate`):
/// then what it builds starts no background task and writes no state (the
/// crawler ranges cache, the shared egress status, the fingerprint corpus),
/// all of which belong to the proxy that runs. A validation run as another
/// user, or with another umask, rewrote the live crawler ranges cache with a
/// mode its other readers could not read.
static VALIDATING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Mark this process as one that only validates its configuration.
pub fn set_validating() {
    VALIDATING.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this process only validates its configuration.
#[must_use]
pub fn validating() -> bool {
    VALIDATING.load(std::sync::atomic::Ordering::Relaxed)
}

/// Parse a configuration, returning it with every key serde discarded.
///
/// `ProxyConfig` does not deny unknown fields — a node may carry a key a newer
/// or older binary does not know — so a misspelt or invented key used to be
/// dropped without a word, and the setting the operator thought they had made
/// silently did not exist. The paths are reported instead.
///
/// The file is read over the whole default configuration: a key it leaves out
/// takes its value from `ProxyConfig::default()` whether or not its table is
/// written, so every setting has one default, the one
/// `docs/config-defaults.json` and `docs/CONFIG.md` state.
pub fn parse_config_str(content: &str) -> Result<(ProxyConfig, Vec<String>), toml::de::Error> {
    use serde::de::Error as _;
    // The keys no setting reads are those of the file as written.
    let mut ignored = Vec::new();
    let _: ProxyConfig = serde_ignored::deserialize(toml::Deserializer::parse(content)?, |path| {
        ignored.push(path.to_string());
    })?;
    let file: toml::Value = toml::from_str(content)?;
    let defaults = toml::Value::try_from(ProxyConfig::default())
        .map_err(|e| toml::de::Error::custom(format!("the default configuration: {e}")))?;
    let config = merge_toml_values(defaults, file).try_into()?;
    Ok((config, ignored))
}

/// One section of the configuration, `[name]`, read without the rest.
///
/// It is the section `parse_config_str` gives, over the same defaults. A tool
/// that needs one section (the admin client `[admin]`, a MoQ token `[moq]`)
/// resolves only that section's secrets: another section's credential is
/// never read, so a unit that runs the tool is given only the credentials it
/// uses.
pub fn parse_config_section<T>(content: &str, name: &str) -> Result<T, toml::de::Error>
where
    T: Default + Serialize + serde::de::DeserializeOwned,
{
    use serde::de::Error as _;
    let mut file: toml::Table = toml::from_str(content)?;
    let defaults = toml::Value::try_from(T::default())
        .map_err(|e| toml::de::Error::custom(format!("the default [{name}]: {e}")))?;
    match file.remove(name) {
        Some(section @ toml::Value::Table(_)) => merge_toml_values(defaults, section).try_into(),
        Some(_) => Err(toml::de::Error::custom(format!("`{name}` is not a table"))),
        None => defaults.try_into(),
    }
}

fn warn_ignored_keys(path: &Path, ignored: &[String]) {
    for key in ignored {
        warn!(
            "{}: `{}` is not a configuration setting and was ignored",
            path.display(),
            key
        );
    }
}

fn default_scanner_ua_exempt_paths() -> Vec<String> {
    [
        r"^/robots\.txt$",
        r"^/sitemap\.xml$",
        r"^/llms\.txt$",
        r"^/\.well-known/",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

fn default_preload_rel() -> String {
    "preload".to_string()
}

/// In state/, the directory the proxy writes, beside root's fingerprints/
/// (the JA3 list it reads), which the proxy only reads.
fn default_observed_fingerprints_path() -> Option<PathBuf> {
    Some(PathBuf::from("/var/lib/pqcrypta-proxy/state/observed.json"))
}

fn default_access_log_format() -> String {
    "combined".to_string()
}

fn default_proxy_protocol_timeout_ms() -> u64 {
    3000
}

fn default_server_header() -> String {
    "pqcrypta".to_string()
}

fn default_alt_svc_max_age_secs() -> u64 {
    86400
}

fn default_alt_svc_clear_cidrs() -> Vec<ipnet::IpNet> {
    // https://www.cloudflare.com/ips/
    [
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    ]
    .iter()
    .filter_map(|c| c.parse().ok())
    .collect()
}

fn default_alt_svc_clear_user_agents() -> Vec<String> {
    [
        "googlebot",
        "adsbot-google",
        "google-inspectiontool",
        "googleother",
        "bingbot",
        "msnbot",
        "yandexbot",
        "baiduspider",
        "duckduckbot",
        "slurp",
        "applebot",
        "semrushbot",
        "ahrefsbot",
        "dotbot",
        "sogou",
        "exabot",
        "facebot",
        "ia_archiver",
        "ssllabs",
        "qualys",
        "ssl-pulse",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

fn default_max_uni_streams() -> u32 {
    100
}

/// ACK-only packets for every other ack-eliciting packet; owed ACKs otherwise
/// ride on outgoing data. See [`ServerConfig::ack_eliciting_threshold`] for the
/// measurement behind this.
fn default_ack_eliciting_threshold() -> u64 {
    1
}

/// Nagle off on accepted sockets. See [`ServerConfig::tcp_nodelay`].
fn default_tcp_nodelay() -> bool {
    true
}

const fn default_quic_retry_unvalidated_limit() -> u32 {
    crate::quic_retry::DEFAULT_LIMIT
}

const fn default_quic_retry_unvalidated_per_ip() -> u32 {
    crate::quic_retry::DEFAULT_LIMIT_PER_NETWORK
}

fn default_multipath_paths() -> u32 {
    4
}

fn default_wt_max_sessions() -> u32 {
    4096
}

fn default_wt_max_sessions_per_client() -> u32 {
    64
}

fn default_wt_max_streams() -> u32 {
    256
}

fn default_webtransport_port() -> u16 {
    4433
}

fn default_wt_max_datagrams() -> u32 {
    500
}

/// One socket a listener of the configuration binds ([`ProxyConfig::listen_sockets`])
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenSocket {
    pub kind: crate::inherited::Kind,
    pub addr: SocketAddr,
    /// What listens on it, as the socket unit's comment says
    pub role: String,
}

impl ServerConfig {
    /// Get the full socket address
    pub fn socket_addr(&self) -> Result<SocketAddr, std::net::AddrParseError> {
        format!("{}:{}", self.bind_address, self.udp_port).parse()
    }
}

/// TLS configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// Path to TLS certificate (PEM format)
    pub cert_path: PathBuf,
    /// Path to TLS private key (PEM format)
    pub key_path: PathBuf,
    /// Optional CA certificate for client verification (mTLS)
    pub ca_cert_path: Option<PathBuf>,
    /// Require client certificates (mTLS)
    pub require_client_cert: bool,
    /// Minimum TLS version (1.2 or 1.3)
    pub min_version: String,
    /// Enable OCSP stapling
    pub ocsp_stapling: bool,
    /// Certificate reload interval in seconds (0 = disabled)
    pub cert_reload_interval_secs: u64,
    /// Enable 0-RTT (early data) on TCP and QUIC. SECURITY: early data can be
    /// replayed by anyone who recorded it. Default: false.
    ///
    /// When enabled, session tickets allow early data and requests that arrive
    /// in it are served before the handshake completes (see `early_data.rs`).
    /// A request dispatched before completion is early: the route gate answers
    /// 425 Too Early unless the route has `allow_0rtt = true` and the method is
    /// in `zero_rtt_safe_methods`, and one that is forwarded carries
    /// `Early-Data: 1` to the backend (RFC 8470 §5.1). `zero_rtt_replay_protection`
    /// refuses a repeated ClientHello or ticket within its window.
    pub enable_0rtt: bool,

    /// Bytes of early data a TCP session ticket allows when `enable_0rtt` is
    /// on (default 16384, OpenSSL's receive limit). QUIC tickets always carry
    /// 0xffffffff, the only non-zero value RFC 9001 §4.6.1 allows, with
    /// QUIC's own flow control bounding what is sent.
    #[serde(default = "default_zero_rtt_max_early_data")]
    pub zero_rtt_max_early_data: u32,

    /// Seconds a TCP client has to complete its TLS handshake, ClientHello
    /// included, before the connection is dropped (default 10). The listeners
    /// served through `axum_server` had its fixed 10 s; the two with their own
    /// accept loops had no bound at all, so a client that connected and sent
    /// nothing held its task for as long as it kept the socket open.
    #[serde(default = "default_tls_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,

    /// L-5: HTTP methods that are safe to forward via 0-RTT early data.
    /// Defaults to `["GET", "HEAD"]` (the only idempotent, side-effect-free methods).
    /// POST, PUT, DELETE, PATCH and others must NOT appear here unless the backend
    /// implements idempotency-key-based deduplication.
    #[serde(default = "default_zero_rtt_safe_methods")]
    pub zero_rtt_safe_methods: Vec<String>,

    /// 0-RTT replay protection mode: "strict" | "session" | "none" — default "strict".
    /// Applied, where `enable_0rtt` is on, to every TCP ClientHello that offers
    /// early data: a repeat within `zero_rtt_nonce_window_secs` has its early
    /// data declined and completes a full handshake (RFC 8446 §8), as does a
    /// ClientHello the store, full, cannot vouch for. The store holds a bounded
    /// number of digests and costs the same per ClientHello however many it
    /// holds.
    /// - "strict": the ClientHello itself (its random is among the bytes
    ///   hashed), so an exact replay's early data is declined.
    /// - "session": the session ticket it resumes, so each ticket carries early
    ///   data once (RFC 8446 §8.1, single-use tickets). A ClientHello whose
    ///   ticket was not in the bytes read falls back to "strict".
    /// - "none": no replay protection (not recommended).
    ///
    /// "session" was documented and did nothing until 2026-09-25.
    #[serde(default = "default_zero_rtt_replay_protection")]
    pub zero_rtt_replay_protection: String,

    /// Time window (seconds) for 0-RTT nonce tracking (default 60).
    #[serde(default = "default_zero_rtt_nonce_window")]
    pub zero_rtt_nonce_window_secs: u64,

    /// Issue TLS 1.3 session tickets sealed with ML-KEM-1024 (FIPS 203).
    ///
    /// rustls installs no ticketer by default, so with this off the proxy
    /// issues no tickets and resumption relies on rustls session storage. When
    /// on, each ticket carries its own ML-KEM encapsulation and the resumption
    /// state is sealed with an AES-256-GCM key derived from that encapsulation;
    /// the keypair rolls every `session_ticket_lifetime_secs` with one
    /// generation of overlap. Default: false.
    #[serde(default)]
    pub pqc_session_tickets: bool,

    /// Sessions a rustls listener keeps for stateful resumption (default
    /// 16384). Used whenever it issues no stateless tickets: with
    /// `pqc_session_tickets` off, and with `enable_0rtt` on -- rustls accepts
    /// early data only from a session it can use once, which a stateless ticket
    /// cannot be. A stateful ticket is an opaque handle with nothing sealed in
    /// it, so it meets the purpose of `pqc_session_tickets` too: there is no
    /// ticket content on the wire for a future quantum adversary to open.
    /// rustls's own default was 256, which a busy listener evicts in seconds.
    #[serde(default = "default_session_cache_entries")]
    pub session_cache_entries: usize,

    /// Ticket key lifetime in seconds; also the lifetime hint sent to clients.
    /// Rotation is what bounds the damage a stolen ticket can do, so this is a
    /// forward-secrecy control rather than a tuning knob. Default 43200 (12 h).
    #[serde(default = "default_session_ticket_lifetime")]
    pub session_ticket_lifetime_secs: u32,

    /// RFC 8879 certificate compression: `"auto"` (default) or `"off"`.
    ///
    /// `auto` offers whatever the compiled TLS stack can actually produce —
    /// brotli, zlib and zstd on the OpenSSL side, as many as its build has, and
    /// brotli or zlib on rustls for QUIC and HTTP/3 —
    /// and `off` sends an uncompressed chain on both. The semantics match
    /// HAProxy's `tune.ssl.certificate-compression`, which is the closest thing
    /// to a convention here; nginx spells the same idea
    /// `ssl_certificate_compression on|off` but defaults it to off.
    ///
    /// Default `auto` rather than `off` because the saving is real and costs
    /// only CPU: 1,051 bytes off every full handshake on this chain, which is
    /// most of what the X25519MLKEM768 key share adds.
    ///
    /// Takes effect at restart, not on config reload: both stacks bake the
    /// answer into the TLS context when it is built rather than consulting it
    /// per handshake, so a reloaded value would not reach the live listeners.
    #[serde(default = "default_certificate_compression")]
    pub certificate_compression: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_path: PathBuf::from("/etc/pqcrypta/cert.pem"),
            key_path: PathBuf::from("/etc/pqcrypta/key.pem"),
            ca_cert_path: None,
            require_client_cert: false,
            min_version: "1.3".to_string(),
            ocsp_stapling: true,
            cert_reload_interval_secs: 3600,
            enable_0rtt: false, // Disabled by default for security (replay attack risk)
            zero_rtt_max_early_data: default_zero_rtt_max_early_data(),
            handshake_timeout_secs: default_tls_handshake_timeout_secs(),
            zero_rtt_safe_methods: default_zero_rtt_safe_methods(),
            zero_rtt_replay_protection: default_zero_rtt_replay_protection(),
            zero_rtt_nonce_window_secs: default_zero_rtt_nonce_window(),
            pqc_session_tickets: false,
            session_cache_entries: default_session_cache_entries(),
            session_ticket_lifetime_secs: default_session_ticket_lifetime(),
            certificate_compression: default_certificate_compression(),
        }
    }
}

fn default_session_cache_entries() -> usize {
    16_384
}

fn default_zero_rtt_max_early_data() -> u32 {
    16_384
}

fn default_tls_handshake_timeout_secs() -> u64 {
    10
}

fn default_zero_rtt_replay_protection() -> String {
    "strict".to_string()
}

fn default_session_ticket_lifetime() -> u32 {
    43_200 // 12 hours
}

/// Follow the TLS library, as HAProxy's `auto` does.
fn default_certificate_compression() -> String {
    "auto".to_string()
}

fn default_zero_rtt_nonce_window() -> u64 {
    60
}

fn default_zero_rtt_safe_methods() -> Vec<String> {
    // L-5: Only GET and HEAD are safe for 0-RTT early data by default.
    // These are the only idempotent, side-effect-free HTTP methods.
    vec!["GET".to_string(), "HEAD".to_string()]
}

/// Which TLS library terminates TLS over TCP (`pqc.provider`). QUIC is
/// always rustls: it is the only QUIC TLS stack the proxy has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PqcProvider {
    /// OpenSSL serves TCP, and a ClientHello offering ECH is handed to
    /// rustls, which opens it: each connection gets the library that can
    /// serve what it offers.
    #[default]
    Auto,
    /// rustls serves TCP too: one memory-safe TLS stack on every transport,
    /// with no C TLS library on any connection.
    Rustls,
    /// OpenSSL serves every TCP ClientHello; ECH is then served over QUIC
    /// only.
    OpenSsl,
}

impl PqcProvider {
    /// The setting's value, as the configuration file spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rustls => "rustls",
            Self::OpenSsl => "openssl",
        }
    }

    /// Whether OpenSSL terminates TCP, given whether its post-quantum key
    /// exchange is usable in this process.
    #[must_use]
    pub fn openssl_serves_tcp(self, openssl_usable: bool) -> bool {
        self != Self::Rustls && openssl_usable
    }

    /// Whether the OpenSSL listener hands a ClientHello offering ECH to
    /// rustls rather than serving it itself.
    #[must_use]
    pub fn ech_to_rustls(self) -> bool {
        self == Self::Auto
    }
}

impl std::fmt::Display for PqcProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Post-quantum cryptography configuration
///
/// Both TLS libraries serve: rustls (aws-lc-rs) on QUIC, and on TCP the one
/// `provider` names.
///
/// ## Algorithm Support
///
/// | Algorithm | rustls | OpenSSL |
/// |-----------|--------|---------|
/// | X25519MLKEM768 | ✅ | ✅ |
/// | SecP256r1MLKEM768 | ✅ | ✅ |
/// | SecP384r1MLKEM1024 | ✅ | ✅ |
/// | ML-KEM-512/768/1024 | ✅ | ✅ |
/// | `experimental_groups` (a loaded OpenSSL provider's) | ✅ (`provider_kx`) | ✅ |
/// | ML-DSA-87 certificates | 🔧 | ✅ |
///
/// ✅ = Available, 🔧 = Requires the `pqc-signatures` feature
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PqcConfig {
    /// Enable PQC hybrid key exchange
    pub enabled: bool,
    /// Refuse to start unless a post-quantum key exchange is *verified* at startup.
    ///
    /// `enabled` asks for PQC; this insists on it. When true, the proxy performs an
    /// in-memory TLS 1.3 handshake against its own provider during startup and exits
    /// non-zero unless the negotiated group is a post-quantum hybrid — including when
    /// the handshake could not be completed at all, because "we could not check" is not
    /// grounds to claim a post-quantum boundary.
    ///
    /// Defaults to false so an existing deployment keeps its current behaviour on
    /// upgrade. An operator who is selling PQC as the security property wants it true.
    #[serde(default)]
    pub required: bool,
    /// The TLS library that terminates TCP: `"auto"` (the default: OpenSSL,
    /// with ClientHellos offering ECH handed to rustls), `"rustls"` (rustls
    /// on every transport) or `"openssl"` (OpenSSL for every TCP ClientHello;
    /// ECH over QUIC only). QUIC is rustls under each.
    pub provider: PqcProvider,
    /// Preferred KEM algorithm for key exchange
    pub preferred_kem: String,
    /// Offer the classical key-exchange groups (P-384, P-256 and X25519, one
    /// tuple, on every listener) after the hybrid PQC groups, so a client with
    /// no ML-KEM support can still complete a handshake. This is a CLIENT COMPATIBILITY switch, not a statement about
    /// our own posture: with it off, such clients cannot connect at all.
    ///
    /// Measured on this deployment before the split: system curl built against
    /// quictls 3.1.4 has no ML-KEM and reaches the site over P-384, as do
    /// third-party monitoring and several crawlers. Turning this off is a live
    /// lockout, which is why it no longer also governs startup strictness —
    /// see `require_pqc_provider`.
    pub fallback_to_classical: bool,
    /// Refuse to start when PQC is enabled but its provider cannot be used,
    /// instead of degrading to a classical-only listener with a warning.
    ///
    /// Split out of `fallback_to_classical`, which conflated two unrelated
    /// decisions: what we offer CLIENTS, and what we do when our OWN crypto is
    /// broken. An operator wanting to fail closed on the second had to accept a
    /// client lockout as the price, so in practice nobody did.
    #[serde(default = "default_require_pqc_provider")]
    pub require_pqc_provider: bool,
    /// Minimum security level (1-5, corresponding to NIST levels)
    /// - 1: 128-bit (ML-KEM-512)
    /// - 3: 192-bit (X25519MLKEM768, ML-KEM-768) - recommended
    /// - 5: 256-bit (ML-KEM-1024, SecP384r1MLKEM1024)
    #[serde(default = "default_min_security_level")]
    pub min_security_level: u8,
    /// Additional KEM algorithms to offer (in preference order)
    #[serde(default)]
    pub additional_kems: Vec<String>,
    /// Key-exchange groups a loaded OpenSSL provider adds that have no IANA
    /// codepoint -- the OQS provider's FrodoKEM, HQC and the like -- by their
    /// OpenSSL group names, in preference order. Offered by every listener in
    /// a tuple of their own, after the standard ML-KEM tuples and before the
    /// classical fallback: a client that offers ML-KEM gets ML-KEM, one that
    /// offers only these and a classical group gets one of these. No browser
    /// offers them. OpenSSL negotiates them on TCP; over QUIC rustls runs the
    /// same provider's KEM through OpenSSL's encapsulation API
    /// (`provider_kx`). Each is kept only if a loaded provider carries it;
    /// under `require_hybrid` only the hybrids (named for their classical
    /// half: p384_frodo976shake), on both transports; `min_security_level`
    /// does not apply. Default: none.
    #[serde(default)]
    pub experimental_groups: Vec<String>,
    /// Offer every TLS 1.3 key-exchange group the linked OpenSSL's providers
    /// carry, on every listener: each IANA ML-KEM group (hybrids and pure, of
    /// every NIST level from `min_security_level`), every other
    /// key-encapsulation group a provider adds (FrodoKEM, HQC, BIKE and their
    /// hybrids; `experimental_groups` lead that tuple as listed), and every
    /// elliptic-curve group (X448, P-521, the brainpool TLS 1.3 curves,
    /// curveSM2 after P-384, P-256 and X25519). RFC 7919's finite-field
    /// groups are not offered: their shares cost far more to compute than an
    /// elliptic curve's of the same strength, and a TLS 1.3 client that offers
    /// one also offers an elliptic curve.
    /// The list is the providers' own statement (their TLS-GROUP
    /// capability), read at startup, so it follows the library rather than
    /// a table. The tuples keep the configured offer's order of preference:
    /// a client that supports a standard ML-KEM group gets one, one that
    /// supports only an experimental group and a classical one gets the
    /// experimental group, and any client gets the strongest group it has
    /// from among those it offers. Over QUIC the groups rustls does not
    /// implement run through the same providers (`provider_kx`).
    /// `require_hybrid` and `fallback_to_classical` apply as to the
    /// configured offer. TLS 1.2 groups are never offered: they apply only
    /// where TLS 1.2 is. Requires the `pqc` build feature. Default false.
    #[serde(default)]
    pub offer_every_group: bool,
    /// What is done with a connection whose key exchange is classical, where
    /// `enabled` is true (see pqc_policy.rs): `"allow"` serves it, `"log"`
    /// (the default) serves it and records it in the audit log, `"block"`
    /// answers every request on it 421 and records it.
    #[serde(default = "default_downgrade_action")]
    pub downgrade_action: String,

    /// Record classical handshakes in the audit log, once per address in ten
    /// minutes, under `downgrade_action` "log" or "block" (default true).
    #[serde(default = "default_true_pqc")]
    pub log_downgrades: bool,

    /// Serve ML-DSA-87 (FIPS 204) certificate keys.
    ///
    /// When a loaded key is an ML-DSA-87 PKCS#8 key, it is signed with the
    /// dedicated PQDSA signer (TLS signature scheme 0x0906) rather than the
    /// provider's key loader, which cannot handle it. Setting this false makes
    /// the proxy refuse such keys instead, so a host configured with an ML-DSA
    /// certificate stops serving rather than silently falling back.
    /// Requires the `pqc-signatures` build feature. Default: true.
    #[serde(default = "default_true_pqc")]
    pub enable_signatures: bool,

    /// Require every offered key-exchange group to be hybrid (classical + PQC).
    ///
    /// Suppresses the pure-PQC preferred KEM and the classical fallback in
    /// the offered group list, so a peer that supports neither a hybrid group
    /// nor nothing at all fails the handshake outright. Default false: on a
    /// public listener this turns away every client without PQC support.
    #[serde(default)]
    pub require_hybrid: bool,
    /// Verify OpenSSL provider integrity at startup
    #[serde(default = "default_true_pqc")]
    pub verify_provider: bool,
    /// Check TLS key file permissions for security
    #[serde(default = "default_true_pqc")]
    pub check_key_permissions: bool,
    /// Fail startup if key permissions are insecure (vs just warning)
    #[serde(default)]
    pub strict_key_permissions: bool,
    /// End-to-end HNDL exposure telemetry and shadow PQC enforcement policy (`[pqc.shadow]`)
    #[serde(default)]
    pub shadow: crate::hndl_posture::PqcShadowPolicy,
}

fn default_min_security_level() -> u8 {
    3 // NIST Level 3 (192-bit equivalent)
}

fn default_true_pqc() -> bool {
    true
}

impl Default for PqcConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            provider: PqcProvider::Auto,
            // X25519MLKEM768 is the IETF standard hybrid (classical + PQC)
            // Provides NIST Level 3 security with classical fallback
            preferred_kem: "X25519MLKEM768".to_string(),
            fallback_to_classical: true,
            require_pqc_provider: default_require_pqc_provider(),
            min_security_level: 3,
            additional_kems: vec![
                "SecP256r1MLKEM768".to_string(),
                "SecP384r1MLKEM1024".to_string(),
            ],
            experimental_groups: Vec::new(),
            offer_every_group: false,
            downgrade_action: default_downgrade_action(),
            log_downgrades: true,
            enable_signatures: true,
            require_hybrid: false,
            verify_provider: true,
            check_key_permissions: true,
            strict_key_permissions: false,
            shadow: crate::hndl_posture::PqcShadowPolicy::default(),
        }
    }
}

/// Fail closed by default. `pqc.enabled` already gates this, so it only fires
/// where an operator asked for PQC and the provider is broken — a state that
/// should stop a deployment rather than quietly serve classical crypto under a
/// configuration that claims otherwise.
fn default_require_pqc_provider() -> bool {
    true
}

fn default_downgrade_action() -> String {
    "log".to_string()
}

/// Backend server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendConfig {
    /// Backend name (used in routing)
    pub name: String,
    /// Backend type: http1, http2, http3, unix, tcp
    #[serde(rename = "type")]
    pub backend_type: BackendType,
    /// Backend address (e.g., "127.0.0.1:8080" or "unix:/run/php-fpm.sock")
    pub address: String,
    /// TLS mode for backend connection
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// Enable TLS to backend (re-encrypt) - legacy option, use tls_mode instead
    #[serde(default)]
    pub tls: bool,
    /// TLS certificate for backend verification (CA cert)
    pub tls_cert: Option<PathBuf>,
    /// TLS client certificate for mTLS
    pub tls_client_cert: Option<PathBuf>,
    /// TLS client key for mTLS
    pub tls_client_key: Option<PathBuf>,
    /// Refused by validation: a backend's certificate is always verified
    /// (pin a self-signed one with `tls_cert`). Kept so a configuration
    /// that sets it is told so rather than silently changed.
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// SNI hostname for backend TLS (defaults to backend address hostname)
    pub tls_sni: Option<String>,
    /// Connection timeout in milliseconds
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum connections to this backend
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Health check endpoint
    pub health_check: Option<String>,
    /// Health check interval in seconds
    #[serde(default = "default_health_interval")]
    pub health_check_interval_secs: u64,

    /// Retry count for failed requests (default 3)
    pub retries: Option<u8>,
    /// Initial retry backoff in milliseconds (doubles each attempt, default 50)
    pub retry_backoff_ms: Option<u64>,
    /// Conditions that trigger a retry: "connect-failure", "timeout", "5xx"
    pub retry_on: Option<Vec<String>>,
    /// Per-backend circuit breaker parameter overrides
    pub circuit_breaker: Option<CircuitBreakerOverride>,
    /// Disable connection pooling/reuse for this backend — every request opens a
    /// brand-new connection instead of reusing one from the pool. Costs a fresh
    /// TCP handshake per request (negligible for loopback backends), but
    /// sidesteps pooled-connection-reuse hangs/resets seen under sustained
    /// concurrent load on some backends.
    #[serde(default)]
    pub disable_pooling: bool,
}

impl BackendConfig {
    /// Whether requests to this backend go over TLS: `tls = true`, or
    /// `tls_mode = "reencrypt"`.
    ///
    /// The two settings say the same thing and both are documented, but the
    /// transports each read one: the TCP listener re-encrypted on `tls_mode`
    /// while HTTP/3 looked only at `tls`, so a backend configured with
    /// `tls_mode = "reencrypt"` alone was reached over TLS from HTTP/1.1 and
    /// HTTP/2 and in plain text from HTTP/3.
    pub fn wants_tls(&self) -> bool {
        self.tls || matches!(self.tls_mode, TlsMode::Reencrypt)
    }
}

/// Per-backend circuit breaker parameter overrides
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerOverride {
    /// Failure count before opening circuit (overrides global)
    pub failure_threshold: Option<u32>,
    /// Seconds to wait before moving from Open to Half-Open (overrides global)
    pub half_open_delay_secs: Option<u64>,
    /// Success count in Half-Open before closing circuit (overrides global)
    pub success_threshold: Option<u32>,
}

/// TLS mode for backend connections
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Terminate TLS at proxy, connect to backend via plain HTTP (default)
    #[default]
    Terminate,
    /// Terminate TLS at proxy, re-encrypt connection to backend via HTTPS
    Reencrypt,
    /// Pass through TLS without termination (SNI-based routing)
    Passthrough,
}

/// TLS passthrough route configuration (SNI-based routing)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassthroughRoute {
    /// Route name for logging
    pub name: Option<String>,
    /// SNI hostname pattern to match (supports wildcards: *.example.com)
    pub sni: String,
    /// Backend address to forward to (host:port)
    pub backend: String,
    /// Enable PROXY protocol v2 when connecting to backend
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Connection timeout in milliseconds
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    30000
}

fn default_max_connections() -> u32 {
    100
}

fn default_health_interval() -> u64 {
    30
}

/// Backend type enumeration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendType {
    /// HTTP/1.1 backend
    Http1,
    /// HTTP/2 backend
    Http2,
    /// HTTP/3 (QUIC) backend
    Http3,
    /// Unix socket backend
    Unix,
    /// Raw TCP backend
    Tcp,
}

/// Route configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Route name for logging/metrics
    pub name: Option<String>,
    /// Host pattern to match (supports wildcards: *.example.com)
    pub host: Option<String>,
    /// Path prefix to match
    pub path_prefix: Option<String>,
    /// Exact path match
    pub path_exact: Option<String>,
    /// Path regex pattern
    pub path_regex: Option<String>,
    /// `path_regex` compiled, built once on first use and reused thereafter.
    ///
    /// It used to be compiled from source inside `route_matches`, which runs on
    /// every request against every route — so a request hitting a config with
    /// nine regex routes paid nine regex *compilations*, an operation orders of
    /// magnitude dearer than the match it exists to perform. Not serialised and
    /// not part of the config surface: it is derived state, and `#[serde(skip)]`
    /// gives it its `Default` on load and on reload.
    #[serde(skip)]
    compiled_path_regex: std::sync::OnceLock<Option<regex::Regex>>,
    /// Enable WebTransport for this route
    #[serde(default)]
    pub webtransport: bool,
    /// Backend name to route to (not required if redirect is set)
    #[serde(default)]
    pub backend: String,
    /// The HTTP method a WebTransport stream's or datagram's payload is
    /// forwarded to the backend with: POST (the default), PUT or PATCH
    /// ([`RouteConfig::STREAM_METHODS`])
    pub stream_to_method: Option<String>,
    /// Headers to add to backend request
    #[serde(default)]
    pub add_headers: HashMap<String, String>,
    /// Backend response headers not to forward to the client, on every
    /// transport. (Applied to the response, not the backend request.)
    #[serde(default)]
    pub remove_headers: Vec<String>,
    /// Forward client identity header
    #[serde(default)]
    pub forward_client_identity: bool,
    /// Client identity header name
    pub client_identity_header: Option<String>,
    /// Priority (lower = higher priority)
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// CORS configuration for this route
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    /// Redirect URL (for SEO redirects)
    pub redirect: Option<String>,
    /// Permanent redirect (301) vs temporary (302)
    #[serde(default)]
    pub redirect_permanent: bool,
    /// Override headers for this route
    #[serde(default)]
    pub headers_override: HashMap<String, String>,
    /// Allow HTTP/1.1 for this route (for search bots)
    #[serde(default)]
    pub allow_http11: bool,
    /// Skip bot blocking for this route
    #[serde(default)]
    pub skip_bot_blocking: bool,
    /// Let programmatic HTTP clients (curl, Wget, python-requests,
    /// python-urllib, Go, Java, or no User-Agent) through the user-agent rules
    /// when they carry a credential: `X-API-Key` or `Authorization: Bearer`.
    /// Scanner, scraper and headless-browser user agents stay blocked whatever
    /// they carry. The backend must refuse a credential that is not valid,
    /// even on endpoints that need none, or this is a way around the rules.
    #[serde(default)]
    pub allow_credentialed_clients: bool,
    /// Let the same programmatic HTTP clients through the user-agent rules
    /// with or without a credential: for an API whose public endpoints are
    /// documented for scripts, such as a published dataset or a scanner's
    /// timeline. Scanner, scraper and headless-browser user agents stay
    /// blocked, which is the difference from `skip_bot_blocking`: that lifts
    /// every user-agent rule, sqlmap and nikto included.
    #[serde(default)]
    pub allow_programmatic_clients: bool,
    /// Stripe.js compatibility (removes COEP/COOP headers)
    #[serde(default)]
    pub stripe_compatibility: bool,
    /// Timeout override in milliseconds
    pub timeout_override_ms: Option<u64>,

    /// L-5: Allow 0-RTT (early data) for this route.
    ///
    /// When `tls.enable_0rtt = true`, this per-route flag controls whether
    /// early data is accepted.  Only set to `true` for routes that serve
    /// **idempotent** requests (GET, HEAD) and whose backends are safe to
    /// receive duplicate deliveries.  The proxy enforces `tls.zero_rtt_safe_methods`
    /// when this flag is set.
    #[serde(default)]
    pub allow_0rtt: bool,

    /// Mark this route as internal-only (service-to-service).
    /// When true: mTLS is required by default, HMAC signing is enforced if hmac_secret set.
    #[serde(default)]
    pub internal: bool,
    /// Per-route security policy override (mTLS, JA3 allowlist, rate limit, WAF mode)
    pub security: Option<RouteSecurityPolicy>,
    /// Shadow / traffic-mirroring — async fire-and-forget copy of requests sent to a
    /// secondary backend without affecting the client response.
    #[serde(default)]
    pub shadow: Option<ShadowConfig>,

    /// Enable WebSocket upgrade proxying for this route.
    /// When true the proxy passes HTTP/1.1 upgrade handshakes and pipes the raw upgraded TCP
    /// stream bidirectionally, bypassing the normal body-buffering path.
    /// Implies HTTP/1.1 is permitted for the upgrade request regardless of `allow_http11`.
    #[serde(default)]
    pub supports_websocket: bool,

    /// Idle timeout for proxied WebSocket connections, in seconds.
    /// A connection with no data in either direction for this long is dropped.
    /// Set to 0 to disable (not recommended for production).
    #[serde(default = "default_ws_idle_timeout_secs")]
    pub ws_idle_timeout_secs: u64,

    /// JSON fields to strip from backend response bodies (application/json only).
    /// Use to remove internal stack traces (e.g. Frappe `exc` field) before
    /// forwarding responses to clients.
    #[serde(default)]
    pub strip_response_json_fields: Vec<String>,

    /// Enforce HttpOnly and Secure attributes on all Set-Cookie headers from
    /// the backend. Use for backends (e.g. Frappe/ERPNext) that intentionally
    /// omit HttpOnly on non-session cookies but where the proxy should add it.
    /// Applied on HTTP/1.1, HTTP/2 and HTTP/3, streamed or buffered.
    #[serde(default)]
    pub enforce_cookie_security: bool,

    /// `Domain` added to every backend Set-Cookie that has none. Applied on
    /// every transport: a cookie scoped one way over HTTP/2 and another over
    /// HTTP/3 leaves the browser holding two cookies of the same name.
    #[serde(default)]
    pub set_cookie_domain: Option<String>,
}

impl RouteConfig {
    /// The methods a WebTransport payload may be forwarded with: those whose
    /// request content has defined semantics (RFC 9110 sections 9.3.3,
    /// 9.3.4; RFC 5789).
    pub const STREAM_METHODS: [&'static str; 3] = ["POST", "PUT", "PATCH"];

    /// The method this route's WebTransport payloads are forwarded with.
    #[must_use]
    pub fn stream_method(&self) -> http::Method {
        self.stream_to_method
            .as_deref()
            .and_then(|m| http::Method::from_bytes(m.as_bytes()).ok())
            .unwrap_or(http::Method::POST)
    }

    /// Whether requests to this route must come with a client certificate:
    /// `security.mtls_required`, defaulting to `internal`.
    pub fn requires_client_cert(&self) -> bool {
        self.security
            .as_ref()
            .and_then(|s| s.mtls_required)
            .unwrap_or(self.internal)
    }

    /// Whether this route rewrites backend Set-Cookie headers at all.
    pub fn rewrites_set_cookie(&self) -> bool {
        self.enforce_cookie_security
            || self
                .set_cookie_domain
                .as_deref()
                .is_some_and(|d| !d.is_empty())
    }

    /// Apply this route's Set-Cookie policy to one backend cookie, or `None`
    /// when it needs no change.
    ///
    /// Attributes are matched by name. The substring test this replaced read
    /// a cookie *named* `securetoken` as already carrying `Secure`.
    pub fn rewrite_set_cookie(&self, cookie: &str) -> Option<String> {
        let has = |attr: &str| {
            cookie.split(';').skip(1).any(|a| {
                a.split('=')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case(attr)
            })
        };
        let mut out = String::new();
        if self.enforce_cookie_security {
            if !has("HttpOnly") {
                out.push_str("; HttpOnly");
            }
            if !has("Secure") {
                out.push_str("; Secure");
            }
        }
        if let Some(domain) = self.set_cookie_domain.as_deref().filter(|d| !d.is_empty()) {
            if !has("Domain") {
                out.push_str("; Domain=");
                out.push_str(domain);
            }
        }
        (!out.is_empty()).then(|| format!("{cookie}{out}"))
    }

    /// Apply [`Self::rewrite_set_cookie`] to every Set-Cookie in `headers`.
    pub fn apply_set_cookie_policy(&self, headers: &mut http::HeaderMap) {
        if !self.rewrites_set_cookie() || !headers.contains_key(http::header::SET_COOKIE) {
            return;
        }
        let cookies: Vec<http::HeaderValue> = headers
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| {
                v.to_str()
                    .ok()
                    .and_then(|c| self.rewrite_set_cookie(c))
                    .and_then(|c| http::HeaderValue::from_str(&c).ok())
                    .unwrap_or_else(|| v.clone())
            })
            .collect();
        headers.remove(http::header::SET_COOKIE);
        for c in cookies {
            headers.append(http::header::SET_COOKIE, c);
        }
    }
}

fn default_priority() -> i32 {
    100
}

fn default_ws_idle_timeout_secs() -> u64 {
    300
}

fn default_shadow_percent() -> u8 {
    100
}

fn default_shadow_timeout_ms() -> u64 {
    5000
}

fn default_shadow_header() -> String {
    "X-Shadow-Request".to_string()
}

fn default_shadow_header_value() -> String {
    "1".to_string()
}

/// Shadow / traffic-mirroring configuration.
///
/// When present on a route, a fire-and-forget copy of each selected request is
/// sent asynchronously to `backend`.  The client only ever sees the primary
/// backend response; the shadow response is logged and discarded.  The shadow
/// backend receives an identical request body with the configurable marker header
/// appended so it can distinguish mirror traffic from real traffic.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowConfig {
    /// Backend name that receives the mirrored copy (must be a key in `[backends.*]`)
    pub backend: String,
    /// Percentage of requests to mirror (0–100, default 100)
    #[serde(default = "default_shadow_percent")]
    pub percent: u8,
    /// Timeout for the shadow request in milliseconds — independent of the primary
    /// backend timeout (default 5000 ms).  Shadow tasks are abandoned after this.
    #[serde(default = "default_shadow_timeout_ms")]
    pub timeout_ms: u64,
    /// Name of the request header injected on shadow requests so the shadow
    /// backend can identify mirror traffic (default "X-Shadow-Request")
    #[serde(default = "default_shadow_header")]
    pub shadow_header: String,
    /// Value written into `shadow_header` (default "1")
    #[serde(default = "default_shadow_header_value")]
    pub shadow_header_value: String,
    /// Log shadow response status and latency at INFO level (default true)
    #[serde(default = "default_true")]
    pub log_responses: bool,
}

impl Default for ShadowConfig {
    fn default() -> Self {
        Self {
            backend: String::new(),
            percent: default_shadow_percent(),
            timeout_ms: default_shadow_timeout_ms(),
            shadow_header: default_shadow_header(),
            shadow_header_value: default_shadow_header_value(),
            log_responses: true,
        }
    }
}

/// Admin API configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    /// Enable admin API
    pub enabled: bool,
    /// Admin API bind address
    pub bind_address: String,
    /// Admin API port
    pub port: u16,
    /// Serve the admin API over TLS 1.3 and require a client certificate
    /// issued by [`client_ca_path`](Self::client_ca_path). The certificate is
    /// then the credential: `auth_token` becomes optional, and is still
    /// checked when set.
    pub require_mtls: bool,
    /// Certificate the admin listener presents under `require_mtls`.
    /// Default: `tls.cert_path`.
    pub tls_cert_path: Option<PathBuf>,
    /// Its private key. Default: `tls.key_path`.
    pub tls_key_path: Option<PathBuf>,
    /// CA that issues admin client certificates. Default: `tls.ca_cert_path`;
    /// `require_mtls` refuses to start with neither.
    pub client_ca_path: Option<PathBuf>,
    /// Admin API token for authentication (if not using mTLS): a string, or
    /// where it is (`{ credential = "name" }`, `{ file = "/path" }`, see
    /// `secret_source`)
    #[serde(default, deserialize_with = "crate::secret_source::optional")]
    pub auth_token: Option<String>,
    /// Allowed IP addresses for admin API
    pub allowed_ips: Vec<String>,
    /// Proof-of-possession HMAC secret for admin API.
    /// When set, every admin request carries `X-Admin-Signature`,
    /// `X-Admin-Timestamp` and `X-Admin-Nonce`: the signature is hex
    /// HMAC-SHA256(METHOD + "\n" + PATH_AND_QUERY + "\n" + TIMESTAMP + "\n" +
    /// NONCE, secret), beside the bearer token. A string, or where it is
    /// (`{ credential = "name" }`, `{ file = "/path" }`, see `secret_source`).
    #[serde(default, deserialize_with = "crate::secret_source::optional")]
    pub hmac_secret: Option<String>,
    /// A second bearer token that reads the metrics alone: `GET` (or `HEAD`)
    /// of `/metrics`, `/metrics/json` and `/metrics/errors`, with no request
    /// signature, so a scraper that cannot sign (Prometheus) needs neither the
    /// admin token nor `hmac_secret`. It authorises nothing else. At least
    /// [`MIN_SECRET_CHARS`] characters, and not `auth_token`. A string, or
    /// where it is (`{ credential = "name" }`, `{ file = "/path" }`).
    #[serde(default, deserialize_with = "crate::secret_source::optional")]
    pub metrics_token: Option<String>,
    /// Refuse to start if the admin bind address is not loopback (default: true).
    /// Applies to the plain-HTTP listener, where a non-loopback bind transmits
    /// Bearer tokens in cleartext; set it to `false` only behind a TLS tunnel
    /// (SSH port-forward, WireGuard). Under `require_mtls` the listener is TLS
    /// with client authentication, and a non-loopback bind is what it is for.
    #[serde(default = "default_require_loopback")]
    pub require_loopback: bool,
    /// Where a token generated at startup is written when neither
    /// `auth_token` nor mTLS is configured: created readable by the proxy's
    /// own user alone, and never logged. Default
    /// `/var/lib/pqcrypta-proxy/state/admin-token`.
    #[serde(default = "default_generated_token_path")]
    pub generated_token_path: PathBuf,
}

/// A JA3 hash: 32 lowercase hexadecimal digits (an MD5 digest).
fn is_ja3(entry: &str) -> bool {
    entry.len() == 32
        && entry
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A JA4 fingerprint, `a_b_c`: the 10-character prefix (protocol `t`, `q` or
/// `d`; version; `d` or `i` for SNI; two two-digit counts; the ALPN's first
/// and last characters), then two 12-digit lowercase hexadecimal hashes.
fn is_ja4(entry: &str) -> bool {
    let mut parts = entry.split('_');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let hex12 =
        |s: &str| s.len() == 12 && s.bytes().all(|x| matches!(x, b'0'..=b'9' | b'a'..=b'f'));
    let a = a.as_bytes();
    a.len() == 10
        && matches!(a[0], b't' | b'q' | b'd')
        && a[1..3].iter().all(u8::is_ascii_alphanumeric)
        && matches!(a[3], b'd' | b'i')
        && a[4..8].iter().all(u8::is_ascii_digit)
        && a[8..10].iter().all(u8::is_ascii_alphanumeric)
        && hex12(b)
        && hex12(c)
}

fn default_require_loopback() -> bool {
    true
}

fn default_generated_token_path() -> PathBuf {
    PathBuf::from("/var/lib/pqcrypta-proxy/state/admin-token")
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            // SEC-13: Admin API disabled by default — operators must explicitly set
            // [admin] enabled = true in config. This prevents accidental exposure
            // in container environments where 127.0.0.1 may be shared across containers.
            enabled: false,
            bind_address: "127.0.0.1".to_string(),
            port: 8081,
            require_mtls: false,
            tls_cert_path: None,
            tls_key_path: None,
            client_ca_path: None,
            auth_token: None,
            allowed_ips: vec!["127.0.0.1".to_string(), "::1".to_string()],
            hmac_secret: None,
            metrics_token: None,
            require_loopback: default_require_loopback(),
            generated_token_path: default_generated_token_path(),
        }
    }
}

impl AdminConfig {
    /// Get the full socket address
    pub fn socket_addr(&self) -> Result<SocketAddr, std::net::AddrParseError> {
        format!("{}:{}", self.bind_address, self.port).parse()
    }
}

/// Logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// Log level: trace, debug, info, warn, error
    pub level: String,
    /// Log format: json or text
    pub format: String,
    /// Log file path (empty = stdout)
    pub file: Option<PathBuf>,
    /// Enable access logs
    pub access_log: bool,
    /// Access log file path
    pub access_log_file: Option<PathBuf>,
    /// Access log line format: "combined" (default), "json", or a template of
    /// `$variables` such as `$remote_addr [$time_local] "$request" $status $ja4`.
    #[serde(default = "default_access_log_format")]
    pub access_log_format: String,
    /// Audit log file path (None = write to stderr)
    pub audit_log_path: Option<PathBuf>,
    /// Enable structured audit logging (default true)
    #[serde(default = "default_true")]
    pub audit_log_enabled: bool,
    /// Rotate `file` once it reaches this size, in MB (0 = never rotate on size)
    #[serde(default = "default_log_max_size_mb")]
    pub max_size_mb: u64,
    /// How many rotated files to keep alongside `file`
    #[serde(default = "default_log_max_backups")]
    pub max_backups: usize,
    /// Delete rotated files older than this many days (0 = never delete on age)
    #[serde(default = "default_log_max_age_days")]
    pub max_age_days: u64,
}

fn default_log_max_size_mb() -> u64 {
    50
}

fn default_log_max_backups() -> usize {
    3
}

fn default_log_max_age_days() -> u64 {
    7
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: "json".to_string(),
            file: None,
            access_log: true,
            access_log_file: None,
            access_log_format: default_access_log_format(),
            audit_log_path: None,
            audit_log_enabled: true,
            max_size_mb: default_log_max_size_mb(),
            max_backups: default_log_max_backups(),
            max_age_days: default_log_max_age_days(),
        }
    }
}

/// Rate limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Enable rate limiting.
    ///
    /// The master switch for this whole section: `false` turns off the request
    /// limiter *and* the connection limiter below. It did not always — the
    /// connection limiter was gated only on its own flag, which defaults to
    /// true, so disabling the section left it banning clients for 300s.
    pub enabled: bool,
    /// Requests per second per IP
    pub requests_per_second: u32,
    /// Burst size
    pub burst_size: u32,
    /// Enable connection rate limiting. Only consulted when `enabled` is true.
    pub connection_rate_limit: bool,
    /// New connections per second per IP. Each connection counts once, by its
    /// source port, however many requests it carries; exceeding it bans the
    /// address on the first offence.
    pub connections_per_second: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: 100,
            burst_size: 50,
            connection_rate_limit: true,
            // 10 was low enough for one HTTP/1.1 browser on two hosts (six
            // connections each) to be banned.
            connections_per_second: 50,
        }
    }
}

/// Security configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Maximum request size in bytes
    pub max_request_size: usize,
    /// The memory all request bodies together may occupy while the proxy
    /// holds them, in bytes (see body_budget.rs): a request whose body would
    /// take the process past it is answered 503. 0 (the default): four
    /// bodies of `max_request_size`, and at least 256 MiB.
    pub max_buffered_body_bytes: usize,
    /// How long a request body may take to arrive, in seconds, before it has
    /// earned more: the allowance it starts with, extended one second for
    /// every `body_min_rate` bytes received (as Apache's mod_reqtimeout
    /// `body=20,MinRate=500`). A body that falls behind is answered 408 and
    /// what it held is let go: one that stops arriving, or arrives a byte at
    /// a time, cannot keep a backend slot or the body budget. 0: no limit.
    pub body_timeout_secs: u64,
    /// The rate, in bytes a second, that earns a request body more time
    /// (`body_timeout_secs`).
    pub body_min_rate: u64,
    /// Maximum header size in bytes
    pub max_header_size: usize,
    /// Connection timeout in seconds
    pub connection_timeout_secs: u64,
    /// Enable DoS protection
    pub dos_protection: bool,
    /// Blocked IP addresses
    pub blocked_ips: Vec<String>,
    /// Allowed IP addresses (whitelist mode)
    pub allowed_ips: Vec<String>,
    /// GeoIP database path (for country blocking)
    pub geoip_db_path: Option<PathBuf>,
    /// Blocked country codes (ISO 3166-1 alpha-2, e.g., "CN", "RU")
    pub blocked_countries: Vec<String>,
    /// Maximum connections per IP
    pub max_connections_per_ip: u32,
    /// Auto-block threshold (suspicious patterns before auto-block)
    pub auto_block_threshold: u32,
    /// Auto-block duration in seconds
    pub auto_block_duration_secs: u64,
    /// 4xx error count threshold before checking error rate
    pub error_4xx_threshold: u32,
    /// Minimum requests before error rate check applies
    pub min_requests_for_error_check: u64,
    /// Error rate threshold (0.0-1.0) to trigger suspicious pattern
    pub error_rate_threshold: f64,
    /// Request window duration in seconds for error tracking
    pub error_window_secs: u64,
    /// Address ranges trusted as loopback is (see `trust_loopback`): outside
    /// the WAF, the rate limits, the blocklists and the per-address connection
    /// limit. Private ranges (RFC 1918, ULA) are trusted only when listed here.
    /// Deprecated in favour of client certificates (`tls.require_client_cert`);
    /// a startup warning names it while it is set. Default: empty.
    #[serde(default)]
    pub trusted_internal_cidrs: Vec<IpNet>,
    /// Whether a client on loopback (127.0.0.0/8, ::1) is trusted: outside the
    /// WAF, the rate limits, the blocklists and the per-address connection
    /// limit, as the host's own health checks and tools need. `false` holds it
    /// to every rule a client from outside meets, for a host where processes
    /// that are not the operator's can reach loopback; `zero_trust_mode`
    /// requires it. Default: true.
    pub trust_loopback: bool,
    /// Directory for database-synced blocklist JSON files.
    /// Must be outside the web root and mode 0700, owned by the service user.
    pub blocklist_dir: PathBuf,
    /// Further synced blocklists, read with `blocklist_dir`'s
    /// `blocked_ips.json` (another source's list: a fleet's shared bans, for
    /// one). The same format; their union is what the proxy holds, and a ban
    /// no list names any more is released. A list that does not exist names
    /// nothing. Default: none.
    #[serde(default)]
    pub blocklist_files: Vec<PathBuf>,
    /// Networks many people share at once (privacy relays' and VPNs'
    /// egress): a JSON array of `{"net": "<CIDR>", "what": "<name>"}`, such
    /// as a fleet keeps beside its bans, read with the synced blocklists. An
    /// address inside one is many people's, so the proxy's own automatic
    /// blocks (its rate and connection limits, its WAF, a suspicious
    /// fingerprint, and a peer's mesh block for one of those) are not made
    /// against it: its requests are still refused one by one and limited,
    /// and a synced fingerprint ban still refuses a tool from it. An
    /// operator's block, a configured one, a geo block and a synced list's
    /// stand. A file that cannot be read keeps the networks last read; one
    /// that does not exist names none. Default: none.
    #[serde(default)]
    pub shared_egress_file: Option<PathBuf>,
    /// Where the proxy writes what it holds of `shared_egress_file`, as JSON,
    /// each time that changes: the networks it parsed, the entries it
    /// skipped, the SHA-256 of the bytes it read, the file's modification
    /// time, when it read it, and the last read that failed since. A fleet
    /// compares it with the list it put, so a node holding an older list is
    /// seen. `GET /security/status` says the same. Default: none.
    #[serde(default)]
    pub shared_egress_status_file: Option<PathBuf>,
    /// F-01: Allow backends that resolve to RFC1918 private addresses.
    ///
    /// By default PQCrypta Proxy warns when a backend address falls in an RFC1918
    /// range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and **rejects** any
    /// backend that resolves to the link-local range (169.254.0.0/16) which is
    /// used by cloud metadata services (AWS IMDSv1/v2, GCP, Azure) and must
    /// **never** be reachable via the proxy.
    ///
    /// Set `allow_internal_backends = true` only in controlled environments where
    /// RFC1918 backends are intentional (e.g. a fully private internal network)
    /// and the SSRF risk has been explicitly accepted.
    ///
    /// Link-local (169.254.0.0/16) rejection cannot be disabled.
    #[serde(default)]
    pub allow_internal_backends: bool,
    /// Duration in seconds for GeoIP-based IP blocks.
    ///
    /// `0` means the block never expires. TOML has no null and this field carries
    /// a serde default, so omitting it cannot express "permanent" — zero is the
    /// only spelling available. Any other `n` expires the block after n seconds.
    /// Default: 86400 — 24 h, giving operators recourse for mis-classified IPs.
    ///
    /// Note this is global, not per-country: it applies to every entry in
    /// `blocked_countries`.
    #[serde(default = "default_geoip_block_duration_secs")]
    pub geoip_block_duration_secs: Option<u64>,
    /// Enable zero-trust mode. At startup, enforces:
    /// - All backends must use tls_mode = "reencrypt" or "passthrough" (no plaintext)
    /// - trusted_internal_cidrs must be empty, and trust_loopback false
    /// - TLS require_client_cert must be true
    /// - admin.hmac_secret or admin.require_mtls must be set (bearer-only admin auth is insufficient)
    ///
    /// Startup aborts if any constraint is violated.
    #[serde(default)]
    pub zero_trust_mode: bool,
    /// Authorized pentest IPs — skip rate-limiting and auto-block but still run WAF.
    /// Each blocked attack still returns 403; the IP is never auto-banned mid-run.
    /// Remove these entries after the pentest engagement ends.
    ///
    /// An entry can be a host name, standing for the addresses it resolves to
    /// through `host_resolver` (see host_names.rs): a host whose address
    /// changes is listed once and DNS carries the change.
    #[serde(default)]
    pub pentest_bypass_ips: Vec<String>,
    /// A validating resolver (address and port, reached over TCP) for the host
    /// names in `pentest_bypass_ips`. Only an answer it authenticates (AD)
    /// counts; without one, a name matches nothing.
    #[serde(default)]
    pub host_resolver: Option<SocketAddr>,
    /// Origins allowed to read the proxy's own refusals (403/429) cross-origin.
    /// Without CORS headers a refusal reaches the page as an opaque CORS error,
    /// so it cannot see the status and retries instead of backing off. One list
    /// for every transport and both rate limiters.
    #[serde(default = "default_refusal_cors_origins")]
    pub refusal_cors_origins: Vec<String>,
    /// Where a geo-blocked request is redirected (302). Empty refuses it with a
    /// plain 403 instead. Must be served under `error_pages_path_prefix`, which
    /// is exempt from blocking, or the redirect loops.
    #[serde(default = "default_geo_block_redirect_url")]
    pub geo_block_redirect_url: String,
    /// Path prefix exempt from IP, country and rate blocking, so a blocked
    /// visitor can still load the error page that explains the block. Empty
    /// exempts nothing.
    #[serde(default = "default_error_pages_path_prefix")]
    pub error_pages_path_prefix: String,
    /// Request hygiene limits, checked before the WAF on every transport.
    #[serde(default)]
    pub validation: RequestValidationConfig,
    /// A proof-of-work challenge in place of a heuristic block for page loads
    /// (see challenge.rs).
    #[serde(default)]
    pub challenge: ChallengeConfig,
    /// When non-empty, only these countries (ISO 3166-1 alpha-2) are served;
    /// an address with no country in the database is not refused by it.
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    /// Refused regions, ISO 3166-2 (e.g. "US-CA"), from the City database.
    #[serde(default)]
    pub blocked_regions: Vec<String>,
    /// Refused autonomous systems, by number, from the ASN database.
    #[serde(default)]
    pub blocked_asns: Vec<u32>,
    /// MaxMind GeoLite2-ASN database: `blocked_asns` and the speed test's
    /// ISP lookup.
    #[serde(default = "default_geoip_asn_db_path")]
    pub geoip_asn_db_path: Option<PathBuf>,
    /// Refuse Tor exit nodes, from the list at `tor_exit_list_url`.
    #[serde(default)]
    pub block_tor_exit_nodes: bool,
    /// One address per line; the Tor Project publishes the current exits.
    #[serde(default = "default_tor_exit_list_url")]
    pub tor_exit_list_url: String,
    /// How often the exit list is re-fetched.
    #[serde(default = "default_tor_exit_refresh_secs")]
    pub tor_exit_refresh_secs: u64,
    /// Verify crawlers against the address ranges their operators publish
    /// (Google, Bing, DuckDuckGo, Apple, OpenAI, Perplexity, Anthropic,
    /// Mistral AI, Amazon, Common Crawl, Ahrefs), fetched every six hours
    /// and cached in `crawler_ranges_cache`. Off, crawlers are verified by
    /// reverse DNS alone, which cannot verify DuckDuckBot.
    #[serde(default = "default_true")]
    pub crawler_published_ranges: bool,
    /// Refuse a request whose AI crawler name its operator's own published
    /// list (or DNS) refutes: it lies about who sends it. Only where the
    /// route's WAF blocks (in detect mode it is recorded and let through),
    /// never from a pentest source, and never for a client on the person's
    /// own machine, whose name no list covers (crawler_verify CLIENT_TOKENS).
    #[serde(default = "default_true")]
    pub refuse_refuted_crawler_names: bool,
    /// Where the published crawler ranges are cached between refreshes and
    /// restarts, in a directory the proxy's account writes.
    /// scripts/detect_bots_from_logs.sh reads the default path.
    pub crawler_ranges_cache: PathBuf,
    /// How many JA3s the classification cache holds for the request path,
    /// least recently seen evicted first.
    ///
    /// It bounds a cache and nothing else. It once bounded the published
    /// corpus too, as the corpus was this cache written to disk: a client that
    /// randomises its extension order brings a new JA3 almost every
    /// connection, and at the limit those evicted the rare JA4s `/ja4/`
    /// exists to record. The corpus (`crate::fingerprint_corpus`) is keyed by
    /// JA4 and keeps every one; an entry evicted here is lost to no record.
    #[serde(default = "default_max_tracked_fingerprints")]
    pub max_tracked_fingerprints: usize,
}

fn default_max_tracked_fingerprints() -> usize {
    250_000
}

fn default_geoip_asn_db_path() -> Option<PathBuf> {
    Some(PathBuf::from(
        "/var/lib/pqcrypta-proxy/geoip/GeoLite2-ASN.mmdb",
    ))
}

fn default_tor_exit_list_url() -> String {
    "https://check.torproject.org/torbulkexitlist".to_string()
}

fn default_tor_exit_refresh_secs() -> u64 {
    3600
}

fn default_geoip_block_duration_secs() -> Option<u64> {
    Some(86400) // 24 hours — prevents permanent blocks from stale GeoIP data
}

// Site-specific refusal settings default to nothing: no origin trusted, a
// plain 403 for a geo block, no exempt path. Each deployment names its own in
// `[security]`; these used to be literals naming pqcrypta.com.
fn default_refusal_cors_origins() -> Vec<String> {
    Vec::new()
}

fn default_geo_block_redirect_url() -> String {
    String::new()
}

fn default_error_pages_path_prefix() -> String {
    String::new()
}

/// `[security.validation]`: structural limits on a request.
///
/// Each is refused with the status that names the problem (414, 431, 405,
/// 400). A missing Host is
/// already refused by routing, which matches on it — over HTTP/2 and HTTP/3 the
/// host is the `:authority` pseudo-header rather than a `Host` field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestValidationConfig {
    pub enabled: bool,
    /// Path plus query string, in bytes (414 above it).
    pub max_uri_length: usize,
    /// Number of header fields (431 above it).
    pub max_headers_count: usize,
    /// Longest header name, in bytes (431 above it).
    pub max_header_name_length: usize,
    /// Longest single header value, in bytes (431 above it).
    pub max_header_value_length: usize,
    /// Methods accepted; empty accepts any (405 otherwise).
    pub allowed_methods: Vec<String>,
    /// Refuse a NUL byte, raw or percent-encoded, in the path or query (400).
    pub reject_null_bytes: bool,
}

/// `[security.challenge]`: a proof of work in place of a heuristic block.
///
/// A page load from an address a heuristic has blocked (request or error
/// rate, a fingerprint seen too often) gets an interstitial instead of a
/// refusal, and the pass it earns lets that browser through those blocks
/// (see challenge.rs). Blocks an operator or the database made stand.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ChallengeConfig {
    /// Off by default: a heuristic block refuses every request.
    pub enabled: bool,
    /// The challenge's range: the browser computes on average half this
    /// many SHA-256 digests (ALTCHA's `maxnumber`). 100,000 is about a
    /// second in a current browser.
    pub max_number: u64,
    /// How long a pass lets its browser through, in seconds.
    pub pass_ttl_secs: u64,
    /// The key challenges and passes are signed with, shared by the nodes
    /// that should honour each other's passes. Unset: one of the process's
    /// own, so passes lapse when it restarts. A string, or where it is
    /// (`{ credential = "name" }`, `{ file = "/path" }`, see
    /// `secret_source`); at least [`MIN_SECRET_CHARS`] characters.
    #[serde(deserialize_with = "crate::secret_source::optional")]
    pub secret: Option<String>,
    /// The interstitial in other languages, each table under its BCP 47
    /// language tag (`de`, `pt-BR`); a message one leaves out is English's.
    /// The browser's `Accept-Language` chooses, English when it asks for
    /// none of them (`challenge::negotiate`).
    pub translations: std::collections::BTreeMap<String, crate::challenge::Messages>,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_number: 100_000,
            pass_ttl_secs: 3600,
            secret: None,
            translations: std::collections::BTreeMap::new(),
        }
    }
}

impl Default for RequestValidationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_uri_length: 16384,
            max_headers_count: 200,
            max_header_name_length: 256,
            max_header_value_length: 16384,
            allowed_methods: Vec::new(),
            reject_null_bytes: true,
        }
    }
}

impl RequestValidationConfig {
    /// The status and reason for a request these limits refuse, if any.
    pub fn check(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
    ) -> Option<(u16, String)> {
        if !self.enabled {
            return None;
        }
        let uri_len = path.len() + if query.is_empty() { 0 } else { query.len() + 1 };
        if uri_len > self.max_uri_length {
            return Some((
                414,
                format!("URI of {uri_len} bytes exceeds {}", self.max_uri_length),
            ));
        }
        if self.reject_null_bytes {
            let has_nul = |s: &str| {
                s.contains('\0')
                    || s.as_bytes()
                        .windows(3)
                        .any(|w| w[0] == b'%' && w[1] == b'0' && w[2] == b'0')
            };
            if has_nul(path) || has_nul(query) {
                return Some((400, "NUL byte in request target".to_string()));
            }
        }
        if !self.allowed_methods.is_empty() && !self.allowed_methods.iter().any(|m| m == method) {
            return Some((405, format!("method {method} not allowed")));
        }
        if headers.len() > self.max_headers_count {
            return Some((
                431,
                format!(
                    "{} header fields exceed {}",
                    headers.len(),
                    self.max_headers_count
                ),
            ));
        }
        for (name, value) in headers {
            if name.as_str().len() > self.max_header_name_length {
                return Some((
                    431,
                    format!("header name exceeds {} bytes", self.max_header_name_length),
                ));
            }
            if value.len() > self.max_header_value_length {
                return Some((
                    431,
                    format!(
                        "header {} exceeds {} bytes",
                        name, self.max_header_value_length
                    ),
                ));
            }
        }
        None
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_request_size: 10 * 1024 * 1024, // 10MB
            max_buffered_body_bytes: 0,
            body_timeout_secs: 20,
            body_min_rate: 500,
            max_header_size: 64 * 1024, // 64KB
            connection_timeout_secs: 30,
            dos_protection: true,
            blocked_ips: Vec::new(),
            allowed_ips: Vec::new(),
            geoip_db_path: Some(PathBuf::from(
                "/var/lib/pqcrypta-proxy/geoip/GeoLite2-City.mmdb",
            )),
            blocked_countries: Vec::new(), // e.g., vec!["CN", "RU", "KP", "IR"]
            max_connections_per_ip: 100,
            auto_block_threshold: 10, // 10 suspicious patterns before auto-block
            auto_block_duration_secs: 300, // 5 minute auto-block
            error_4xx_threshold: 100, // 100 4xx errors before checking rate
            min_requests_for_error_check: 200, // Need 200+ requests before error check
            error_rate_threshold: 0.7, // 70% error rate triggers suspicious
            error_window_secs: 60,    // 1 minute sliding window
            max_tracked_fingerprints: default_max_tracked_fingerprints(),
            trusted_internal_cidrs: Vec::new(),
            blocklist_dir: PathBuf::from("/var/lib/pqcrypta-proxy/blocklists"),
            blocklist_files: Vec::new(),
            shared_egress_file: None,
            shared_egress_status_file: None,
            allow_internal_backends: false,
            geoip_block_duration_secs: default_geoip_block_duration_secs(),
            zero_trust_mode: false,
            trust_loopback: true,
            pentest_bypass_ips: Vec::new(),
            host_resolver: None,
            refusal_cors_origins: default_refusal_cors_origins(),
            geo_block_redirect_url: default_geo_block_redirect_url(),
            error_pages_path_prefix: default_error_pages_path_prefix(),
            validation: RequestValidationConfig::default(),
            challenge: ChallengeConfig::default(),
            allowed_countries: Vec::new(),
            blocked_regions: Vec::new(),
            blocked_asns: Vec::new(),
            geoip_asn_db_path: default_geoip_asn_db_path(),
            block_tor_exit_nodes: false,
            tor_exit_list_url: default_tor_exit_list_url(),
            tor_exit_refresh_secs: default_tor_exit_refresh_secs(),
            crawler_published_ranges: true,
            refuse_refuted_crawler_names: true,
            crawler_ranges_cache: PathBuf::from(crate::crawler_verify::RANGES_CACHE),
        }
    }
}

/// Fingerprint detection configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FingerprintConfig {
    /// Enable TLS fingerprint detection
    pub enabled: bool,
    /// Use TLS-layer capture with custom accept loop (captures raw ClientHello)
    /// When enabled, uses FingerprintingTlsAcceptor for full JA3/JA4 capture
    /// before TLS handshake, allowing early blocking of malicious clients.
    /// When disabled, fingerprinting relies on headers from middleware layer.
    pub tls_layer_capture: bool,
    /// Block duration for malicious fingerprints (seconds)
    pub malicious_block_duration_secs: u64,
    /// Block duration for suspicious fingerprints with high rate (seconds)
    pub suspicious_block_duration_secs: u64,
    /// Request count threshold to trigger suspicious fingerprint rate check
    pub suspicious_rate_threshold: u64,
    /// Time window for suspicious rate detection (seconds)
    pub suspicious_rate_window_secs: u64,
    /// How long a fingerprint the classification cache has not seen again is
    /// kept, in seconds: what a full cache (65,536 fingerprints) sweeps out to
    /// make room
    pub cache_max_age_secs: u64,
    /// Block scanner fingerprints (Nmap, Nikto, Burp Suite, etc.)
    pub block_scanners: bool,
    /// Add fingerprint info headers to responses (for debugging/monitoring)
    pub add_response_headers: bool,
    /// Path to the JA3/JA4 fingerprint database JSON file.
    /// Format: [{hash, classification, description}] where classification is one of:
    /// "browser", "bot", "legitimate_bot", "malicious", "scanner", "api_client"
    /// If None or the file is missing, an empty database is used (advisory only).
    pub fingerprint_db_path: Option<PathBuf>,
    /// Where the observed-fingerprint corpus persists between restarts.
    /// `None` keeps it in memory only. Loaded and flushed only while
    /// fingerprinting is enabled.
    #[serde(default = "default_observed_fingerprints_path")]
    pub observed_path: Option<PathBuf>,
    /// AUD-12: Automatically block connections whose JA3/JA4 fingerprint is classified
    /// as Malicious in the fingerprint database.
    /// Default: true — Malicious fingerprints are blocked, which is the point of
    /// AUD-12. (This comment previously claimed the default was false, advisory-only;
    /// the Default impl below has always set true, so the comment was wrong.)
    /// Set to false to make classification advisory if your fingerprint database
    /// produces false positives against legitimate clients.
    pub block_malicious: bool,

    /// Replay detection: one fingerprint that is not a browser's or a known
    /// crawler's arriving from many client networks (IPv4 /24, IPv6 /48) at
    /// once: one tool run from many addresses
    #[serde(default = "default_true")]
    pub replay_detection: bool,
    /// Window in seconds for replay detection (default 60)
    #[serde(default = "default_fp_replay_window")]
    pub replay_window_secs: u64,
    /// Client networks one fingerprint must arrive from within the window to
    /// be flagged (default 50)
    #[serde(default = "default_fp_replay_min_networks")]
    pub replay_min_networks: usize,
    /// What a flagged replay does: "log" (warn and audit) or "block" (also
    /// block the address for `suspicious_block_duration_secs`)
    #[serde(default = "default_fp_threat_action")]
    pub replay_action: String,
    /// Drift detection: one client network presenting a different
    /// fingerprint on most of its connections (a client rotating its TLS
    /// fingerprint). A browser keeps one JA4 per transport and resumption.
    #[serde(default = "default_true")]
    pub drift_detection: bool,
    /// Window in seconds for drift detection (default 300)
    #[serde(default = "default_fp_drift_window")]
    pub drift_window_secs: u64,
    /// Distinct fingerprints per connection from one network, in the window,
    /// that is flagged (0.0–1.0, default 0.7)
    #[serde(default = "default_fp_drift_threshold")]
    pub drift_threshold: f64,
    /// Connections from one network in the window before drift is judged
    /// (default 12): a few connections say nothing
    #[serde(default = "default_fp_drift_min_connections")]
    pub drift_min_connections: u32,
    /// What flagged drift does: "log" or "block", as `replay_action`
    #[serde(default = "default_fp_threat_action")]
    pub drift_action: String,
}

fn default_fp_replay_min_networks() -> usize {
    50
}

fn default_fp_drift_min_connections() -> u32 {
    12
}

fn default_fp_threat_action() -> String {
    "log".to_string()
}

fn default_fp_replay_window() -> u64 {
    60
}

fn default_fp_drift_window() -> u64 {
    300
}

fn default_fp_drift_threshold() -> f64 {
    0.7
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tls_layer_capture: false, // Use middleware-based capture by default
            malicious_block_duration_secs: 3600, // 1 hour
            suspicious_block_duration_secs: 300, // 5 minutes
            suspicious_rate_threshold: 100, // 100 requests
            suspicious_rate_window_secs: 60, // 1 minute
            cache_max_age_secs: 3600, // 1 hour
            block_scanners: false,    // Log but don't block by default
            add_response_headers: false, // Disabled by default for security
            fingerprint_db_path: Some(PathBuf::from(
                "/var/lib/pqcrypta-proxy/fingerprints/ja3.json",
            )),
            observed_path: default_observed_fingerprints_path(),
            block_malicious: true, // Block malicious fingerprints by default (AUD-12)
            replay_detection: true,
            replay_window_secs: 60,
            replay_min_networks: default_fp_replay_min_networks(),
            replay_action: default_fp_threat_action(),
            drift_detection: true,
            drift_window_secs: 300,
            drift_threshold: 0.7,
            drift_min_connections: default_fp_drift_min_connections(),
            drift_action: default_fp_threat_action(),
        }
    }
}

/// Circuit breaker configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    /// Enable circuit breaker
    pub enabled: bool,
    /// Time before circuit breaker transitions from Open to Half-Open (seconds)
    pub half_open_delay_secs: u64,
    /// Maximum test requests allowed in Half-Open state
    pub half_open_max_requests: u32,
    /// Failure threshold to open the circuit
    pub failure_threshold: u32,
    /// Success threshold to close the circuit from Half-Open
    pub success_threshold: u32,
    /// Stale request counter cleanup interval (seconds)
    pub stale_counter_cleanup_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            half_open_delay_secs: 30,        // 30 seconds
            half_open_max_requests: 3,       // 3 test requests
            failure_threshold: 5,            // 5 failures to open
            success_threshold: 2,            // 2 successes to close
            stale_counter_cleanup_secs: 300, // 5 minutes
        }
    }
}

/// HTTP connection pool configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionPoolConfig {
    /// Pool idle timeout (seconds) - how long idle connections stay in pool
    pub idle_timeout_secs: u64,
    /// Maximum idle connections per host
    pub max_idle_per_host: usize,
    /// Maximum total connections per host
    pub max_connections_per_host: usize,
    /// Connection acquire timeout (milliseconds)
    pub acquire_timeout_ms: u64,
}

impl Default for ConnectionPoolConfig {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 90,         // 90 seconds
            max_idle_per_host: 10,         // 10 idle connections
            max_connections_per_host: 100, // 100 total connections
            acquire_timeout_ms: 5000,      // 5 second timeout
        }
    }
}

/// Security headers configuration (similar to nginx/Apache security headers)
///
/// Every value is optional: an empty string omits that header. With all of
/// them empty and `server_timing_enabled = false` the TCP listener leaves the
/// response-header layer out of its middleware chain altogether.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HeadersConfig {
    /// HSTS header
    pub hsts: String,
    /// X-Frame-Options header
    pub x_frame_options: String,
    /// X-Content-Type-Options header
    pub x_content_type_options: String,
    /// Referrer-Policy header
    pub referrer_policy: String,
    /// Permissions-Policy header
    pub permissions_policy: String,
    /// Cross-Origin-Opener-Policy header
    pub cross_origin_opener_policy: String,
    /// Cross-Origin-Embedder-Policy header
    pub cross_origin_embedder_policy: String,
    /// Cross-Origin-Resource-Policy header
    pub cross_origin_resource_policy: String,
    /// X-Permitted-Cross-Domain-Policies header
    pub x_permitted_cross_domain_policies: String,
    /// X-Download-Options header
    pub x_download_options: String,
    /// X-DNS-Prefetch-Control header
    pub x_dns_prefetch_control: String,
    /// X-Quantum-Resistant branding header
    pub x_quantum_resistant: String,
    /// X-Security-Level branding header
    pub x_security_level: String,
    /// SEC-07: Content-Security-Policy header.
    /// Default restricts sources to same-origin. Set to empty string to omit the header.
    pub content_security_policy: String,

    // ═══════════════════════════════════════════════════════════════
    // HTTP/3 Performance & Monitoring Headers
    // ═══════════════════════════════════════════════════════════════
    /// Enable Server-Timing header (performance metrics)
    #[serde(default = "default_true")]
    pub server_timing_enabled: bool,

    /// `desc` of the Server-Timing metric.
    #[serde(default = "default_server_timing_desc")]
    pub server_timing_desc: String,

    /// Accept-CH (RFC 8942): the client hints the origin reads, asked of the
    /// browser for its later requests. Empty sends no header. Name only hints
    /// something consumes: each one costs bytes on every request and hands the
    /// origin a little more about the visitor. The low-entropy `Sec-CH-UA`,
    /// `Sec-CH-UA-Mobile` and `Sec-CH-UA-Platform` arrive without asking, and
    /// Chromium no longer sends the unprefixed `DPR`, `Width` and
    /// `Viewport-Width`, so asking for those gets nothing.
    /// Example: "Sec-CH-DPR, Sec-CH-Viewport-Width, ECT, RTT, Downlink"
    #[serde(default)]
    pub accept_ch: String,

    /// NEL (Network Error Logging) header for client-side error reporting
    /// JSON configuration for NEL policy
    #[serde(default)]
    pub nel: String,

    /// Report-To header endpoint configuration for NEL and other reports
    /// JSON array of reporting endpoints
    #[serde(default)]
    pub report_to: String,

    /// Reporting-Endpoints header (W3C Reporting API): named endpoints for a
    /// page's reports, e.g. `default="https://example.com/reports"`, which a
    /// CSP `report-to` directive and the other Reporting API reports name.
    /// It supersedes Report-To for every report but NEL's, which browsers
    /// still read from Report-To, so a configuration with `nel` keeps both.
    /// Sent only where the backend sent none, so a page's own wins.
    #[serde(default)]
    pub reporting_endpoints: String,

    /// Priority header for HTTP/3 response prioritization (RFC 9218)
    /// Format: `u=<urgency>, i` where urgency is 0-7 and i indicates incremental
    #[serde(default)]
    pub priority: String,

    // ═══════════════════════════════════════════════════════════════
    // Outlook add-in surface exception
    // ═══════════════════════════════════════════════════════════════
    // Office hosts the add-in task pane in a cross-origin iframe, so this URL
    // prefix must NOT receive X-Frame-Options and instead gets an add-in CSP
    // (frame-ancestors for the Office hosts). Leave addin_csp empty to disable.
    /// Hosts on which the add-in exception applies (matched against the Host header).
    #[serde(default = "default_addin_hosts")]
    pub addin_hosts: Vec<String>,
    /// URL path prefix that identifies the add-in surface.
    #[serde(default = "default_addin_path_prefix")]
    pub addin_path_prefix: String,
    /// CSP applied to the add-in surface. Empty disables the exception entirely.
    #[serde(default = "default_addin_csp")]
    pub addin_csp: String,
}

fn default_server_timing_desc() -> String {
    "PQ Crypta Processing".to_string()
}

// The Outlook add-in exception is off unless configured. These defaults used
// to name pqpdf.com's hosts and CSP, so every deployment inherited one site's
// framing exception.
fn default_addin_hosts() -> Vec<String> {
    Vec::new()
}
fn default_addin_path_prefix() -> String {
    String::new()
}
fn default_addin_csp() -> String {
    String::new()
}

impl Default for HeadersConfig {
    fn default() -> Self {
        Self {
            hsts: "max-age=63072000; includeSubDomains; preload".to_string(),
            x_frame_options: "DENY".to_string(),
            x_content_type_options: "nosniff".to_string(),
            referrer_policy: "strict-origin-when-cross-origin".to_string(),
            permissions_policy:
                "camera=(), microphone=(), geolocation=(), fullscreen=(self), payment=()"
                    .to_string(),
            cross_origin_opener_policy: "same-origin".to_string(),
            cross_origin_embedder_policy: "require-corp".to_string(),
            cross_origin_resource_policy: "same-origin".to_string(),
            x_permitted_cross_domain_policies: "none".to_string(),
            x_download_options: "noopen".to_string(),
            x_dns_prefetch_control: "off".to_string(),
            x_quantum_resistant: "ML-KEM-1024, ML-DSA-87, X25519MLKEM768".to_string(),
            x_security_level: "Post-Quantum Ready".to_string(),
            // SEC-07: Provide a safe default CSP. Operators should tighten this per-deployment.
            content_security_policy:
                "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
                    .to_string(),

            // HTTP/3 Performance & Monitoring Headers
            server_timing_enabled: true,
            server_timing_desc: default_server_timing_desc(),

            // Accept-CH, NEL, Report-To, Reporting-Endpoints and Priority are
            // empty by default, the same
            // value `#[serde(default)]` gives each field when a `[headers]` section
            // omits it. The two used to disagree: a config with no `[headers]`
            // section at all took these from here, and this default pointed every
            // other operator's browsers at pqcrypta.com's report collector.
            accept_ch: String::new(),
            nel: String::new(),
            report_to: String::new(),
            reporting_endpoints: String::new(),
            priority: String::new(),

            // Outlook add-in surface exception
            addin_hosts: default_addin_hosts(),
            addin_path_prefix: default_addin_path_prefix(),
            addin_csp: default_addin_csp(),
        }
    }
}

/// HTTP redirect configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpRedirectConfig {
    /// Enable HTTP redirect server
    pub enabled: bool,
    /// HTTP port to listen on
    pub port: u16,
    /// Redirect all HTTP to HTTPS
    pub redirect_to_https: bool,
    /// AUD-02: Allowed hostnames for the HTTP→HTTPS redirect.
    /// Requests whose Host header is not in this list receive 400 Bad Request,
    /// preventing open-redirect abuse.  An empty list disables host validation.
    pub allowed_domains: Vec<String>,
    /// Status of the HTTP→HTTPS redirect: 301, 302, 307 or 308 (default).
    /// 307/308 keep the method and body; 301/302 let a client turn a POST into
    /// a GET, which breaks anything that posts over plain HTTP first.
    pub redirect_status: u16,
}

impl Default for HttpRedirectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: 80,
            redirect_to_https: true,
            allowed_domains: vec![],
            redirect_status: 308,
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// Load Balancer Configuration
// ═══════════════════════════════════════════════════════════════

/// Load balancer global configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadBalancerConfig {
    /// Enable load balancing
    pub enabled: bool,
    /// Default algorithm: least_connections, round_robin, weighted_round_robin, random, ip_hash, least_response_time
    pub default_algorithm: String,
    /// Session affinity configuration
    pub session_affinity: SessionAffinityConfig,
    /// Request queue configuration
    pub queue: QueueConfig,
    /// Slow start configuration for recovering backends
    pub slow_start: SlowStartLbConfig,
    /// Connection draining configuration
    pub connection_draining: ConnectionDrainingConfig,
}

impl Default for LoadBalancerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_algorithm: "least_connections".to_string(),
            session_affinity: SessionAffinityConfig::default(),
            queue: QueueConfig::default(),
            slow_start: SlowStartLbConfig::default(),
            connection_draining: ConnectionDrainingConfig::default(),
        }
    }
}

/// Session affinity (sticky sessions) configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionAffinityConfig {
    /// Enable session affinity globally
    pub enabled: bool,
    /// Cookie name for session tracking
    pub cookie_name: String,
    /// Cookie TTL in seconds (0 = session cookie)
    pub cookie_ttl_secs: u64,
    /// Use secure cookies (HTTPS only)
    pub cookie_secure: bool,
    /// Use HttpOnly cookies
    pub cookie_httponly: bool,
    /// SameSite attribute: strict, lax, none
    pub cookie_samesite: String,
}

impl Default for SessionAffinityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cookie_name: "PQCPROXY_BACKEND".to_string(),
            cookie_ttl_secs: 3600,
            cookie_secure: true,
            cookie_httponly: true,
            cookie_samesite: "lax".to_string(),
        }
    }
}

/// Request queue configuration for saturated backends
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueConfig {
    /// Enable request queuing
    pub enabled: bool,
    /// Maximum queue size per pool
    pub max_size: usize,
    /// Queue timeout in milliseconds
    pub timeout_ms: u64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_size: 1000,
            timeout_ms: 5000,
        }
    }
}

/// Slow start configuration for recovering backends
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SlowStartLbConfig {
    /// Enable slow start
    pub enabled: bool,
    /// Duration in seconds for gradual traffic increase
    pub duration_secs: u64,
    /// Initial weight percentage (1-100)
    pub initial_weight_percent: u32,
}

impl Default for SlowStartLbConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            duration_secs: 30,
            initial_weight_percent: 10,
        }
    }
}

/// Connection draining configuration for graceful backend removal
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionDrainingConfig {
    /// Enable connection draining
    pub enabled: bool,
    /// Maximum time to wait for connections to drain (seconds)
    pub timeout_secs: u64,
}

impl Default for ConnectionDrainingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_secs: 30,
        }
    }
}

/// Backend pool configuration (multiple servers with load balancing)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendPoolConfig {
    /// Pool name (used in routes as backend = "name")
    pub name: String,
    /// Load balancing algorithm (overrides global default)
    #[serde(default = "default_lb_algorithm")]
    pub algorithm: String,
    /// Enable health-aware routing (skip unhealthy backends)
    #[serde(default = "default_true")]
    pub health_aware: bool,
    /// Session affinity mode
    #[serde(default)]
    pub affinity: AffinityMode,
    /// Header name for header-based affinity
    pub affinity_header: Option<String>,
    /// Pool-specific queue max size (overrides global)
    pub queue_max_size: Option<usize>,
    /// Pool-specific queue timeout (overrides global)
    pub queue_timeout_ms: Option<u64>,
    /// Health check endpoint path
    pub health_check_path: Option<String>,
    /// Health check interval in seconds
    #[serde(default = "default_pool_health_interval")]
    pub health_check_interval_secs: u64,
    /// Servers in this pool
    #[serde(default)]
    pub servers: Vec<PoolServerConfig>,
    /// Canary deployment configuration for this pool
    #[serde(default)]
    pub canary: Option<CanaryPoolConfig>,
}

/// The conditions `retry_on` may name: an unknown one was ignored, so a
/// typo left a backend with no retry where one was asked for.
pub const RETRY_CONDITIONS: &[&str] = &["connect-failure", "timeout", "5xx"];

fn validate_retry_on(conditions: Option<&[String]>) -> anyhow::Result<()> {
    for condition in conditions.unwrap_or_default() {
        if !RETRY_CONDITIONS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(condition))
        {
            return Err(anyhow::anyhow!(
                "retry_on names {condition:?}: expected one of {}",
                RETRY_CONDITIONS.join(", ")
            ));
        }
    }
    Ok(())
}

/// A pool's canary settings, each in its range, and no member marked a
/// canary where the pool routes none (it would take no request at all).
fn validate_canary(name: &str, pool: &BackendPoolConfig) -> anyhow::Result<()> {
    let enabled = pool.canary.as_ref().is_some_and(|c| c.enabled);
    if !enabled {
        if let Some(server) = pool.servers.iter().find(|s| s.canary) {
            return Err(anyhow::anyhow!(
                "Server '{}' in pool '{name}' is a canary, but the pool's canary is not \
                 enabled: it would take no requests",
                server.address
            ));
        }
    }
    let Some(canary) = &pool.canary else {
        return Ok(());
    };
    let field = |what: &str| format!("backend_pools[{name:?}].canary.{what}");
    if !(canary.rollback_error_rate > 0.0 && canary.rollback_error_rate <= 1.0) {
        return Err(anyhow::anyhow!(
            "{} = {}: expected more than 0 and at most 1",
            field("rollback_error_rate"),
            canary.rollback_error_rate
        ));
    }
    if canary.rollback_window_secs == 0 {
        return Err(anyhow::anyhow!(
            "{} = 0: the error rate needs a window",
            field("rollback_window_secs")
        ));
    }
    if let Some(status) = canary
        .rollback_ignored_statuses
        .iter()
        .find(|s| !(500..600).contains(*s))
    {
        return Err(anyhow::anyhow!(
            "{} names {status}: only a 5xx counts against a canary",
            field("rollback_ignored_statuses")
        ));
    }
    if canary.ramp_percent.iter().any(|p| *p == 0 || *p > 100)
        || canary.ramp_percent.windows(2).any(|w| w[0] >= w[1])
    {
        return Err(anyhow::anyhow!(
            "{} = {:?}: expected weights from 1 to 100, ascending",
            field("ramp_percent"),
            canary.ramp_percent
        ));
    }
    if !canary.ramp_percent.is_empty() && canary.ramp_step_secs == 0 {
        return Err(anyhow::anyhow!(
            "{} = 0: each step of the ramp needs a time",
            field("ramp_step_secs")
        ));
    }
    if !matches!(canary.cohort.as_str(), "random" | "ip") && canary.cohort_header().is_none() {
        return Err(anyhow::anyhow!(
            "{} = {:?}: expected \"random\", \"ip\" or \"header:<name>\"",
            field("cohort"),
            canary.cohort
        ));
    }
    if canary.auto_promote && canary.ramp_percent.is_empty() {
        return Err(anyhow::anyhow!(
            "{} needs ramp_percent: a canary is promoted when it has held the last step",
            field("auto_promote")
        ));
    }
    Ok(())
}

fn default_lb_algorithm() -> String {
    "least_connections".to_string()
}

fn default_true() -> bool {
    true
}

fn default_pool_health_interval() -> u64 {
    10
}

/// Pool-level canary deployment configuration.
///
/// When enabled, a fraction of new traffic is probabilistically routed to
/// servers marked `canary = true`, with optional sticky-cookie assignment and
/// automatic rollback on error-rate threshold.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CanaryPoolConfig {
    /// Enable canary routing for this pool (default: false)
    pub enabled: bool,
    /// Stick an assigned client to the same canary via a response cookie (default: true)
    pub sticky: bool,
    /// Name of the sticky-canary Set-Cookie (default: "PQCPROXY_CANARY")
    pub sticky_cookie_name: String,
    /// Max-Age of the sticky cookie in seconds (default: 3600)
    pub sticky_cookie_ttl_secs: u64,
    /// Optional request header that pre-assigns a client to canary (e.g. "X-Canary-Group").
    /// Any request carrying this header (regardless of value) is routed to the canary.
    pub sticky_header: Option<String>,
    /// Automatically suspend the canary when its error rate exceeds `rollback_error_rate` (default: false)
    pub auto_rollback: bool,
    /// Error-rate threshold that triggers auto-rollback (0.0–1.0, default: 0.05 = 5%)
    pub rollback_error_rate: f64,
    /// Sliding window length for error-rate measurement in seconds (default: 60)
    pub rollback_window_secs: u64,
    /// Minimum requests in the window before rollback can trigger (default: 10)
    pub rollback_min_requests: u64,
    /// Minimum errors in the window before rollback can trigger (default: 3),
    /// so one failure among few requests does not suspend a deployment
    pub rollback_min_errors: u64,
    /// Roll back only when the canary's error rate exceeds the stable servers'
    /// by more than `rollback_error_rate` (default: true), so a failure they
    /// share, a database going down, does not suspend the canary
    pub rollback_compare_stable: bool,
    /// 5xx statuses that are not the canary's errors, e.g. 501 (default: none)
    pub rollback_ignored_statuses: Vec<u16>,
    /// A progressive rollout: the canary weights a server made canary through
    /// the admin API without a weight steps through, ascending, each held
    /// for `ramp_step_secs` (default: none, the weight it is given applies)
    pub ramp_percent: Vec<u8>,
    /// How long each ramp step lasts at least, in seconds (default: 120)
    pub ramp_step_secs: u64,
    /// Requests the canary answers in a step before the rollout moves on, so
    /// a quiet spell does not carry an untried version forward (default: 10)
    pub ramp_min_requests: u64,
    /// Promote the canary when it has held the last ramp step: it becomes a
    /// stable server and the servers it was compared with drain (default:
    /// false, it waits at the last step for `promote` through the admin API)
    pub auto_promote: bool,
    /// Who goes to the canary: `"random"`, each new request by chance
    /// (default); `"ip"`, each client by a hash of its address; or
    /// `"header:<name>"`, by a hash of that header (by chance without it). A
    /// client of a cohort keeps its side while the weight holds, and moves to
    /// the canary at most once as the weight rises, so per-process state
    /// (a bound session's keys) changes hands once per rollout
    pub cohort: String,
}

impl CanaryPoolConfig {
    /// The header a `header:<name>` cohort hashes, if that is the cohort.
    pub fn cohort_header(&self) -> Option<&str> {
        self.cohort
            .strip_prefix("header:")
            .filter(|n| !n.is_empty())
    }
}

impl CanaryPoolConfig {
    /// Whether a response with this status counts against the canary.
    pub fn is_error_status(&self, status: u16) -> bool {
        (500..600).contains(&status) && !self.rollback_ignored_statuses.contains(&status)
    }
}

impl Default for CanaryPoolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sticky: true,
            sticky_cookie_name: "PQCPROXY_CANARY".to_string(),
            sticky_cookie_ttl_secs: 3600,
            sticky_header: None,
            auto_rollback: false,
            rollback_error_rate: 0.05,
            rollback_window_secs: 60,
            rollback_min_requests: 10,
            rollback_min_errors: 3,
            rollback_compare_stable: true,
            rollback_ignored_statuses: Vec::new(),
            ramp_percent: Vec::new(),
            ramp_step_secs: 120,
            ramp_min_requests: 10,
            auto_promote: false,
            cohort: "random".to_string(),
        }
    }
}

/// Individual server within a backend pool
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolServerConfig {
    /// Server address (host:port)
    pub address: String,
    /// Weight for weighted algorithms (1-1000)
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Priority for failover (lower = higher priority)
    #[serde(default = "default_server_priority")]
    pub priority: u32,
    /// Maximum connections to this server
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Request timeout in milliseconds
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// TLS mode for this server
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// TLS certificate for backend verification
    pub tls_cert: Option<PathBuf>,
    /// Refused by validation, as `BackendConfig::tls_skip_verify`
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// Custom SNI hostname
    pub tls_sni: Option<String>,
    /// Circuit breaker: number of consecutive failures before tripping (overrides global default of 5)
    #[serde(default)]
    pub cb_failure_threshold: Option<u32>,
    /// Circuit breaker: number of consecutive successes to close the circuit (overrides global default of 3)
    #[serde(default)]
    pub cb_success_threshold: Option<u32>,
    /// Circuit breaker: seconds an open breaker waits before a trial request (default 30)
    #[serde(default)]
    pub cb_half_open_delay_secs: Option<u64>,
    /// Mark this server as a canary deployment target
    #[serde(default)]
    pub canary: bool,
    /// Percentage of new traffic to route to this canary server (0–100).
    /// Only used when canary = true and pool.canary.enabled = true.
    #[serde(default)]
    pub canary_weight_percent: u8,
    /// A connection per request rather than kept-alive ones, as
    /// `BackendConfig::disable_pooling`
    #[serde(default)]
    pub disable_pooling: bool,
    /// Attempts after the first, as `BackendConfig::retries` (default 2)
    #[serde(default)]
    pub retries: Option<u8>,
    /// Before the first retry, doubled before each after it, as
    /// `BackendConfig::retry_backoff_ms` (default 50)
    #[serde(default)]
    pub retry_backoff_ms: Option<u64>,
    /// When a request goes to this server again, as `BackendConfig::retry_on`
    /// (default: a connection that could not be made). A request that could
    /// not reach the server at all goes on to another member of the pool.
    #[serde(default)]
    pub retry_on: Option<Vec<String>>,
}

fn default_weight() -> u32 {
    100
}

fn default_server_priority() -> u32 {
    1
}

/// Session affinity mode for sticky sessions
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AffinityMode {
    /// No session affinity
    #[default]
    None,
    /// Cookie-based sticky sessions
    Cookie,
    /// IP hash sticky sessions
    IpHash,
    /// Header-based sticky sessions
    Header,
}

impl AffinityMode {
    /// Get header name for the affinity mode
    pub fn header_name(&self) -> &'static str {
        match self {
            Self::Header => "X-Session-ID",
            Self::Cookie => "Cookie",
            Self::IpHash => "X-Forwarded-For",
            Self::None => "",
        }
    }
}

/// CORS configuration for routes
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorsConfig {
    /// Allowed origin (e.g. `https://pqcrypta.com`) — single origin, legacy
    pub allow_origin: Option<String>,
    /// Allowed origins list — when set, the matching request origin is reflected
    #[serde(default)]
    pub allow_origins: Vec<String>,
    /// Allowed methods
    #[serde(default)]
    pub allow_methods: Vec<String>,
    /// Allowed headers
    #[serde(default)]
    pub allow_headers: Vec<String>,
    /// Allow credentials
    #[serde(default)]
    pub allow_credentials: bool,
    /// Max age for preflight cache
    #[serde(default)]
    pub max_age: u64,
}

impl ConfigManager {
    /// Create a new configuration manager and load initial config
    #[expect(clippy::unused_async_trait_impl)] // public async API; callers .await it
    pub async fn new(
        config_path: impl AsRef<Path>,
    ) -> anyhow::Result<(Self, mpsc::UnboundedReceiver<ConfigReloadEvent>)> {
        let config_path = config_path.as_ref().to_path_buf();
        let (reload_tx, reload_rx) = mpsc::unbounded_channel();

        // Load initial configuration
        let config = Self::load_config(&config_path)?;
        info!("Configuration loaded from {:?}", config_path);

        let manager = Self {
            config: ArcSwap::new(Arc::new(config)),
            watcher: RwLock::new(None),
            reload_tx,
            config_path,
            overrides: Arc::new(RwLock::new(ConfigOverrides::default())),
            crs_watch: Arc::new(ArcSwapOption::empty()),
            base_watch: RwLock::new(Vec::new()),
        };

        Ok((manager, reload_rx))
    }

    /// Set what every load applies to the file, and reload with it now.
    pub fn set_overrides(&self, overrides: ConfigOverrides) -> anyhow::Result<()> {
        let config = Self::load_effective(&self.config_path, &overrides)?;
        *self.overrides.write() = overrides;
        self.config.store(Arc::new(config));
        Ok(())
    }

    /// The configuration in force: the file, then the overlay, then the
    /// command-line overrides, validated.
    fn load_effective(path: &Path, overrides: &ConfigOverrides) -> anyhow::Result<ProxyConfig> {
        let mut config = Self::load_config(path)?;
        if let Some(ref overlay) = overrides.env_overlay {
            config = overlay_config(&config, overlay)?;
            // As for the file alone: an overlay's server.max_request_body_bytes
            // is the limit enforced
            config.apply_body_size_override();
        }
        if let Some(port) = overrides.udp_port {
            config.server.udp_port = port;
        }
        if let Some(port) = overrides.admin_port {
            config.admin.port = port;
        }
        if overrides.no_pqc {
            config.pqc.enabled = false;
        }
        config.validate()?;
        Ok(config)
    }

    /// Load configuration from TOML file
    fn load_config(path: &Path) -> anyhow::Result<ProxyConfig> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read config file {:?}: {}", path, e))?;
        // An empty file parses as every default: no routes, no backends, the
        // default ports. That is a file caught being written or truncated, never
        // a configuration anyone means, so it is refused, not applied.
        if content.trim().is_empty() {
            anyhow::bail!("Config file {:?} is empty", path);
        }

        let (mut config, ignored) = parse_config_str(&content)
            .map_err(|e| anyhow::anyhow!("Failed to parse config file {:?}: {}", path, e))?;
        warn_ignored_keys(path, &ignored);

        config.apply_body_size_override();

        // Validate configuration
        config.validate()?;

        Ok(config)
    }

    /// Get current configuration
    pub fn get(&self) -> Arc<ProxyConfig> {
        self.config.load_full()
    }

    /// Atomically swap in a freshly-loaded configuration so subsequent `get()`
    /// calls observe it. The file-watcher path (`start_watching`) emits a reload
    /// event but does not update this `ArcSwap` itself; the reload handler calls
    /// this to keep the central snapshot consistent with what listeners apply.
    pub fn store_config(&self, config: Arc<ProxyConfig>) {
        self.refresh_crs_watch(&config);
        self.config.store(config);
    }

    /// Point the watcher at the CRS entry's directory `config` names, or at
    /// none: every reload passes through here ([`Self::store_config`]), so a
    /// rule set turned on after the proxy started is watched from that
    /// reload on, and one turned off stops being watched. A directory the
    /// watcher was started on stays watched.
    ///
    /// `watch` and `unwatch` wait on the watcher's own thread, which runs its
    /// callback; the callback reads the directory without a lock and sends on
    /// an unbounded channel, so it never waits on this. Reloads take the
    /// watcher's lock, one at a time. The new directory is published before
    /// it is watched, so its first event is recognised; the old one's last
    /// events, from before it is unwatched, are ignored with it.
    pub fn refresh_crs_watch(&self, config: &ProxyConfig) {
        let next = crs_watch_dir(config);
        let mut watcher = self.watcher.write();
        let current = self.crs_watch.load_full();
        if current.as_deref() == next.as_ref() {
            return;
        }
        self.crs_watch.store(next.clone().map(Arc::new));
        if let Some(watcher) = watcher.as_mut() {
            let base = self.base_watch.read().clone();
            if let Some(old) = current.as_deref().filter(|d| !base.contains(d)) {
                if let Err(e) = watcher.unwatch(old) {
                    warn!("Could not stop watching {:?}: {}", old, e);
                }
            }
            if let Some(new) = next.as_ref().filter(|d| !base.contains(d)) {
                match watcher.watch(new, RecursiveMode::NonRecursive) {
                    Ok(()) => info!("Watching directory {:?} (the CRS rule set)", new),
                    Err(e) => warn!(
                        "Could not watch {:?}: {}; CRS changes need a reload",
                        new, e
                    ),
                }
            }
        }
    }
} // impl ConfigManager

/// Settings the running proxy reads only when it starts.
///
/// Listening sockets, QUIC transport parameters, the listener kinds, and
/// process-wide services (logging, tracing, OCSP, ACME, the response cache, the
/// conformance suite, the load balancer's global settings). Everything else is
/// applied by a reload. A reload that changes one of these is applied
/// everywhere it can be and names these in a warning, rather than reporting
/// success while they wait for a restart.
pub const RESTART_BOUND_SETTINGS: &[&str] = &[
    "server.bind_address",
    "server.udp_port",
    "server.additional_ports",
    "server.enable_ipv6",
    "server.worker_threads",
    "server.max_connections",
    "server.max_streams_per_connection",
    "server.max_uni_streams_per_connection",
    "server.keepalive_interval_secs",
    "server.max_idle_timeout_secs",
    "server.graceful_shutdown_timeout_secs",
    "server.enable_quic_migration",
    "server.enable_ack_frequency",
    "server.quic_congestion_control",
    "server.ack_eliciting_threshold",
    "server.ack_piggyback",
    "server.quic_send_coalescing",
    "server.tcp_nodelay",
    "server.udp_gro",
    "server.proxy_protocol_trusted",
    "server.proxy_protocol_timeout_ms",
    "server.webtransport_port",
    "server.webtransport_over_quic",
    "tls.handshake_timeout_secs",
    "pqc.enabled",
    "fingerprint.enabled",
    "fingerprint.tls_layer_capture",
    "admin.enabled",
    "admin.bind_address",
    "admin.port",
    "admin.require_mtls",
    "admin.tls_cert_path",
    "admin.tls_key_path",
    "admin.client_ca_path",
    "admin.require_loopback",
    "http_redirect.enabled",
    "http_redirect.port",
    "logging",
    "otel",
    "ocsp",
    "acme",
    "cache",
    "conformance",
    "doh",
    "load_balancer",
];

/// Which of [`RESTART_BOUND_SETTINGS`] differ between two configurations.
pub fn restart_bound_changes(old: &ProxyConfig, new: &ProxyConfig) -> Vec<&'static str> {
    let (Ok(old), Ok(new)) = (serde_json::to_value(old), serde_json::to_value(new)) else {
        return Vec::new();
    };
    let at = |v: &serde_json::Value, path: &str| -> Option<serde_json::Value> {
        path.split('.').try_fold(v, |v, key| v.get(key)).cloned()
    };
    RESTART_BOUND_SETTINGS
        .iter()
        .copied()
        .filter(|path| at(&old, path) != at(&new, path))
        .collect()
}

/// The top-level sections that differ between two configurations, by name.
pub fn changed_sections(old: &ProxyConfig, new: &ProxyConfig) -> Vec<String> {
    let (Ok(serde_json::Value::Object(old)), Ok(serde_json::Value::Object(new))) =
        (serde_json::to_value(old), serde_json::to_value(new))
    else {
        return Vec::new();
    };
    let mut changed: Vec<String> = old
        .keys()
        .chain(new.keys())
        .filter(|section| old.get(*section) != new.get(*section))
        .cloned()
        .collect();
    changed.sort();
    changed.dedup();
    changed
}

/// Two configuration sections compared by value. The config structs do not
/// implement `PartialEq` -- some hold types that do not -- but all serialize.
pub fn same_settings<T: Serialize>(a: &T, b: &T) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// `base` with the partial TOML file at `overlay_path` merged over it: tables
/// merge recursively and every other value is replaced, so the overlay wins.
///
/// Merged as values, never as text: `base` goes to a [`toml::Value`] and the
/// merge comes back from one. It went through TOML text both ways, and TOML
/// text cannot write a value after a table, which a struct that declares a
/// field after a map or a list of tables (a route, `[waf]`, `[otel]`) needs:
/// every overlay failed with "values must be emitted before tables".
fn overlay_config(base: &ProxyConfig, overlay_path: &Path) -> anyhow::Result<ProxyConfig> {
    let overlay_str = std::fs::read_to_string(overlay_path)
        .map_err(|e| anyhow::anyhow!("Failed to read env overlay {:?}: {}", overlay_path, e))?;
    overlay_config_str(base, &overlay_str, overlay_path)
}

fn overlay_config_str(
    base: &ProxyConfig,
    overlay_str: &str,
    overlay_path: &Path,
) -> anyhow::Result<ProxyConfig> {
    let base_val = toml::Value::try_from(base)
        .map_err(|e| anyhow::anyhow!("Failed to represent the base config: {}", e))?;
    let overlay_val: toml::Value = toml::from_str(overlay_str)
        .map_err(|e| anyhow::anyhow!("Failed to parse env overlay {:?}: {}", overlay_path, e))?;
    let overlay_ignored = parse_config_str(overlay_str)
        .map(|(_, ignored)| ignored)
        .unwrap_or_default();
    warn_ignored_keys(overlay_path, &overlay_ignored);
    merge_toml_values(base_val, overlay_val)
        .try_into()
        .map_err(|e| anyhow::anyhow!("Failed to read the merged config: {}", e))
}

/// Recursively merge two TOML values.
///
/// For `Table` values the overlay keys are merged on top of the base; all
/// other value types are replaced by the overlay value (overlay wins).
fn merge_toml_values(base: toml::Value, overlay: toml::Value) -> toml::Value {
    match (base, overlay) {
        (toml::Value::Table(mut base_table), toml::Value::Table(overlay_table)) => {
            for (key, overlay_val) in overlay_table {
                let merged = match base_table.remove(&key) {
                    Some(base_val) => merge_toml_values(base_val, overlay_val),
                    None => overlay_val,
                };
                base_table.insert(key, merged);
            }
            toml::Value::Table(base_table)
        }
        // For all other combinations the overlay wins unconditionally.
        (_, overlay) => overlay,
    }
}

/// Whether a watched file's event means a write to it has finished: its
/// writer closed it, or another file was renamed onto it (`sed -i`, certbot,
/// anything that writes a temporary file and renames it into place).
///
/// The watcher reloaded on every modification. Writing a file in place
/// truncates it and then writes it, an event each, so the first reload could
/// read the file empty or half written; an empty file parses as every default,
/// which was then applied until the next event, and each such reload logged
/// the defaults' ports, listeners and admin settings as changed settings that
/// needed a restart.
fn is_finished_write(kind: &notify::EventKind) -> bool {
    use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
    matches!(
        kind,
        notify::EventKind::Access(AccessKind::Close(AccessMode::Write))
            | notify::EventKind::Modify(ModifyKind::Name(
                RenameMode::To | RenameMode::Both | RenameMode::Any
            ))
    )
}

/// Whether a watched file's event changed who may read it: its owner or its
/// mode. A reload that could not read the config file is tried again on one.
/// install(1) closes the file it writes before it sets the file's owner and
/// mode, so the reload that close sets off finds a file only root may open;
/// the owner and mode that follow are the file becoming readable, and nothing
/// else would read it again until the next write.
fn is_access_change(kind: &notify::EventKind) -> bool {
    use notify::event::{MetadataKind, ModifyKind};
    matches!(
        kind,
        notify::EventKind::Modify(ModifyKind::Metadata(
            MetadataKind::Ownership | MetadataKind::Permissions | MetadataKind::Any
        ))
    )
}

/// The directory of the CRS entry `config` runs, canonical, when the WAF and
/// its CRS layer are on and it exists.
fn crs_watch_dir(config: &ProxyConfig) -> Option<PathBuf> {
    (config.waf.enabled && config.waf.crs.enabled)
        .then(|| {
            Path::new(&config.waf.crs.entry)
                .parent()
                .map(Path::to_path_buf)
        })
        .flatten()
        .filter(|d| !d.as_os_str().is_empty() && d.is_dir())
        .map(|d| d.canonicalize().unwrap_or(d))
}

/// A file of the CRS layer in its entry's directory: a `.conf` file (the
/// entry, its setup, the exclusions) or the `rules` link. Editors' swap and
/// backup files beside them are not.
fn is_crs_file(dir: &Path, path: &Path) -> bool {
    path.parent() == Some(dir)
        && (path.extension().is_some_and(|e| e == "conf")
            || path.file_name().is_some_and(|n| n == "rules"))
}

impl ConfigManager {
    // re-open for remaining methods

    /// Manually reload configuration. The file is read and parsed on the
    /// blocking pool, never on a runtime worker.
    pub async fn reload(&self) -> anyhow::Result<()> {
        let overrides = self.overrides.read().clone();
        let path = self.config_path.clone();
        let loaded = tokio::task::spawn_blocking(move || Self::load_effective(&path, &overrides))
            .await
            .map_err(|e| anyhow::anyhow!("the configuration load task failed: {e}"))
            .and_then(|loaded| loaded);
        match loaded {
            Ok(new_config) => {
                let new_config = Arc::new(new_config);
                self.config.store(new_config.clone());
                info!("Configuration reloaded successfully");

                // Notify listeners
                let _ = self
                    .reload_tx
                    .send(ConfigReloadEvent::ConfigReloaded(new_config));
                Ok(())
            }
            Err(e) => {
                error!("Failed to reload configuration: {}", e);
                let _ = self
                    .reload_tx
                    .send(ConfigReloadEvent::ReloadFailed(e.to_string()));
                Err(e)
            }
        }
    }

    /// Start watching the configuration file and the TLS cert/key for changes
    ///
    /// Watches PARENT DIRECTORIES, never the files themselves. inotify follows
    /// the inode, and almost every way of replacing a file — `sed -i`, vim, most
    /// editors, certbot's renew-then-rename, any write-temp-then-rename — swaps
    /// it. Watching a file directly therefore fires exactly once and then goes
    /// permanently deaf, with no error and no log line. Measured over three
    /// consecutive `sed -i` edits: file watch [1, 0, 0], directory watch
    /// [3, 3, 3]. Watching the directory and filtering by path survives it.
    pub fn start_watching(&self) -> anyhow::Result<()> {
        let config_path = self.config_path.clone();
        let reload_tx = self.reload_tx.clone();
        let overrides = Arc::clone(&self.overrides);
        let config = Arc::clone(&self.config.load_full());

        // Canonicalise so events (which carry absolute paths) compare equal even
        // when the process was given a relative --config. A path that does not
        // exist yet cannot be canonicalised; fall back to it as given, so a cert
        // that appears later is still recognised.
        let canon = |p: &Path| -> PathBuf { p.canonicalize().unwrap_or_else(|_| p.to_path_buf()) };

        let config_file = canon(&config_path);
        let cert_file = canon(&config.tls.cert_path);
        let key_file = canon(&config.tls.key_path);

        // Directories to watch, deduplicated — cert and key usually share one,
        // and may well be the config directory too. Watching the same path twice
        // would just deliver every event twice.
        let mut dirs: Vec<PathBuf> = Vec::new();
        let add_dir = |p: &Path, dirs: &mut Vec<PathBuf>| {
            if let Some(d) = p.parent() {
                if d.as_os_str().is_empty() || !d.is_dir() {
                    return;
                }
                let d = canon(d);
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
        };
        add_dir(&config_file, &mut dirs);
        add_dir(&cert_file, &mut dirs);
        add_dir(&key_file, &mut dirs);
        let base = dirs.clone();
        // The CRS entry's directory: its setup, the site's exclusions, and
        // the link to the installed rules, which an install renames into
        // place. A change there reloads like a change to the file, and the
        // reload rebuilds the WAF because the rules changed
        // (`WafEngine::crs_current`). Followed across reloads
        // (`refresh_crs_watch`), so it is read from shared state per event.
        let crs_dir = crs_watch_dir(&config);
        if let Some(d) = &crs_dir {
            if !dirs.contains(d) {
                dirs.push(d.clone());
            }
        }
        self.crs_watch.store(crs_dir.map(Arc::new));
        *self.base_watch.write() = base;
        let crs_watch = Arc::clone(&self.crs_watch);
        if dirs.is_empty() {
            anyhow::bail!("no watchable directory for config {:?}", config_file);
        }

        let ev_config = config_file.clone();
        let ev_cert = cert_file.clone();
        let ev_key = key_file.clone();

        // Whether the last reload this watcher tried failed: an owner or mode
        // change on the file then tries it again (is_access_change)
        let mut reload_failed = false;
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            match res {
                Ok(event) => {
                    let finished = is_finished_write(&event.kind);
                    let retry = reload_failed && is_access_change(&event.kind);
                    if !finished && !retry {
                        return;
                    }
                    // A directory watch also reports siblings — editor swap files,
                    // .bak copies, certbot's staging files — so dispatch strictly
                    // on which watched path the event names.
                    let crs_dir = crs_watch.load_full();
                    let hit_config = event.paths.iter().any(|p| {
                        p == &ev_config || crs_dir.as_deref().is_some_and(|d| is_crs_file(d, p))
                    });
                    let hit_tls =
                        finished && event.paths.iter().any(|p| p == &ev_cert || p == &ev_key);

                    if hit_config {
                        if retry {
                            info!("Config file's owner or mode changed after a failed reload: reloading");
                        }
                        debug!("Config file change detected: {:?}", event);
                        let current_overrides = overrides.read().clone();
                        match Self::load_effective(&config_path, &current_overrides) {
                            Ok(new_config) => {
                                reload_failed = false;
                                let new_config = Arc::new(new_config);
                                info!("Configuration hot-reloaded");
                                // Unbounded: this thread never waits on a reload
                                let _ =
                                    reload_tx.send(ConfigReloadEvent::ConfigReloaded(new_config));
                            }
                            Err(e) => {
                                reload_failed = true;
                                error!("Failed to hot-reload configuration: {}", e);
                                let _ =
                                    reload_tx.send(ConfigReloadEvent::ReloadFailed(e.to_string()));
                            }
                        }
                    }

                    if hit_tls {
                        // Previously a cert change fell through to the config
                        // branch, which re-read the TOML and never re-read the
                        // certificate off disk — so the watcher could not
                        // actually reload a renewed cert. Emit the event that
                        // main.rs and quic_listener.rs already handle.
                        info!("TLS certificate or key changed on disk");
                        let _ = reload_tx.send(ConfigReloadEvent::TlsCertsReloaded);
                    }
                }
                Err(e) => {
                    warn!("Config file watch error: {}", e);
                }
            }
        })?;

        for d in &dirs {
            watcher.watch(d, RecursiveMode::NonRecursive)?;
            info!("Watching directory {:?}", d);
        }
        info!(
            "Config watch target {:?}; TLS watch targets {:?} and {:?}",
            config_file, cert_file, key_file
        );

        *self.watcher.write() = Some(watcher);
        info!("Configuration file watching enabled");

        Ok(())
    }

    /// Stop watching configuration file
    pub fn stop_watching(&self) {
        *self.watcher.write() = None;
        info!("Configuration file watching disabled");
    }
}

/// M-3: Validate an ACME domain name against RFC 1035 rules and path-safety requirements.
///
/// Rejects domains containing '/', '\\', '..', null bytes, or characters that are
/// not permitted in domain names, preventing path traversal in certificate file paths.
pub fn validate_acme_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() {
        return Err("domain name is empty".to_string());
    }
    if domain.len() > 253 {
        return Err(format!(
            "domain name exceeds 253 characters (len={})",
            domain.len()
        ));
    }
    // Reject path-traversal characters and null bytes
    if domain.contains('/') {
        return Err("domain name contains '/'".to_string());
    }
    if domain.contains('\\') {
        return Err("domain name contains '\\'".to_string());
    }
    if domain.contains("..") {
        return Err("domain name contains '..'".to_string());
    }
    if domain.contains('\0') {
        return Err("domain name contains a null byte".to_string());
    }
    // Only RFC 1035 characters: letters, digits, hyphens and dots, and a
    // wildcard only as the whole left-most label ("*.example.org")
    let name = domain.strip_prefix("*.").unwrap_or(domain);
    let valid = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if !valid {
        return Err(format!(
            "domain name '{}' contains characters not permitted by RFC 1035",
            domain
        ));
    }
    Ok(())
}

/// The `[acme]` checks of [`ProxyConfig::validate`]: every domain safe as a
/// file name, and every address on a configured domain's certificate and one
/// a public CA can certify.
fn validate_acme(acme: &AcmeConfig) -> anyhow::Result<()> {
    if acme.challenge_type == crate::acme::ChallengeType::Dns01 {
        let update = acme.dns_update.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "acme.challenge_type is dns-01 but acme.dns_update (the UPDATE server and \
                 TSIG key that publish the TXT records) is not set"
            )
        })?;
        crate::acme_dns::DnsUpdater::from_config(update)?;
    }
    for domain in &acme.domains {
        validate_acme_domain(domain)
            .map_err(|e| anyhow::anyhow!("Invalid ACME domain '{}': {}", domain, e))?;
        if domain.starts_with("*.") && acme.dns_update.is_none() {
            anyhow::bail!(
                "acme.domains has the wildcard '{domain}', which only a DNS challenge can \
                 validate: set acme.dns_update"
            );
        }
    }
    for (domain, addresses) in &acme.ip_addresses {
        if !acme.domains.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
            return Err(anyhow::anyhow!(
                "acme.ip_addresses names '{}', which is not in acme.domains: \
                 its certificate is never ordered",
                domain
            ));
        }
        for address in addresses {
            validate_acme_ip(*address)
                .map_err(|e| anyhow::anyhow!("Invalid ACME address for '{}': {}", domain, e))?;
        }
    }
    Ok(())
}

/// An IP address a public CA can certify (RFC 8738).
///
/// A globally routable unicast address. The IANA special-purpose ranges -- loopback, private,
/// shared (100.64.0.0/10), link-local, unique local, documentation,
/// multicast, reserved, IPv4-mapped -- are refused by the CA, so they are
/// refused here, at load, rather than in a failed order.
pub fn validate_acme_ip(address: std::net::IpAddr) -> Result<(), String> {
    use std::net::IpAddr;
    let special = match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (b & 0xc0) == 64)
                || (a == 192 && b == 0 && v4.octets()[2] == 0)
                || (a == 198 && (b & 0xfe) == 18)
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some()
                // documentation 2001:db8::/32, NAT64 64:ff9b::/32, discard 100::/64
                || segments[..2] == [0x2001, 0x0db8]
                || segments[..2] == [0x0064, 0xff9b]
                || segments[..4] == [0x0100, 0, 0, 0]
        }
    };
    if special {
        Err(format!(
            "{address} is not a globally routable address, which a public CA can certify"
        ))
    } else {
        Ok(())
    }
}

/// SEC-009 / F-01: Validate a backend address against dangerous IP ranges to
/// prevent Server-Side Request Forgery (SSRF) attacks.
///
/// Rules:
///   • Link-local (169.254.0.0/16, fe80::/10): **always rejected** — these ranges
///     host cloud metadata services (AWS IMDSv1/v2, GCP, Azure) whose exposure
///     via a proxy is an unconditional SSRF vulnerability.
///   • Loopback + RFC1918: warn unless `allow_internal` is `true`.
///   • Known dangerous hostnames (e.g. `169.254.169.254`) are caught before IP
///     parsing so that operator typos are flagged early.
///   • Hostnames that do not resolve to an IP at config-load time are skipped
///     (DNS is not resolved here; operators should ensure backends are IPs).
fn validate_backend_address_ssrf(address: &str, allow_internal: bool) -> anyhow::Result<()> {
    use std::net::IpAddr;

    // Strip scheme prefix (e.g. unix: paths are not IP-based — skip them)
    if address.starts_with("unix:") || address.starts_with('/') {
        return Ok(());
    }

    // Extract host from host:port — handle IPv6 brackets: [::1]:8080
    let host = if address.starts_with('[') {
        // IPv6 bracket notation: [addr]:port
        address.find(']').map(|i| &address[1..i]).unwrap_or(address)
    } else {
        // IPv4 or hostname: strip trailing :port
        address.rfind(':').map_or(address, |i| &address[..i])
    };

    // Block well-known dangerous hostnames before IP parsing
    const METADATA_HOSTS: &[&str] = &[
        "169.254.169.254", // AWS/Azure IMDSv1, GCP
        "169.254.170.2",   // AWS ECS metadata
        "metadata.google.internal",
        "metadata",
        "instance-data", // common internal alias
    ];
    if METADATA_HOSTS.contains(&host) {
        return Err(anyhow::anyhow!(
            "SEC-009 / F-01: Backend '{}' resolves to a well-known cloud metadata service. \
             Routing requests here would create an SSRF vulnerability allowing attackers \
             to extract IAM credentials.  Use a non-link-local backend address.",
            address
        ));
    }

    // Check if the host is a parseable IP address for range validation
    let Ok(ip) = host.parse::<IpAddr>() else {
        // SEC-04: Hostname backends cannot have their IP range validated at config load
        // because DNS resolution is deferred. A hostname that resolves to a link-local or
        // cloud-metadata address (e.g. 169.254.169.254) would bypass SSRF protection.
        // Operators must ensure backend hostnames only resolve to trusted addresses.
        warn!(
            "SEC-04: Backend '{}' is a hostname — SSRF range check skipped (DNS not resolved at \
             config load). Ensure this hostname cannot resolve to a private/link-local address.",
            address
        );
        return Ok(());
    };

    // Link-local (169.254.0.0/16 or fe80::/10) — hard reject, no override
    let is_link_local = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 169 && o[1] == 254
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            o[0] == 0xfe && (o[1] & 0xc0) == 0x80
        }
    };
    if is_link_local {
        return Err(anyhow::anyhow!(
            "SEC-009 / F-01: Backend '{}' is in the link-local range \
             (169.254.0.0/16 or fe80::/10).  This range hosts cloud metadata services \
             (AWS IMDSv1/v2, GCP, Azure) — proxying requests here is an SSRF \
             vulnerability.  This restriction cannot be disabled.",
            address
        ));
    }

    // RFC1918 / loopback — warn unless explicitly permitted
    if !allow_internal {
        let is_private = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                o[0] == 127                                              // loopback
                    || o[0] == 10                                        // 10.0.0.0/8
                    || (o[0] == 172 && (16..=31).contains(&o[1]))       // 172.16.0.0/12
                    || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16
            }
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        if is_private {
            warn!(
                "SEC-009 / F-01: Backend '{}' is in a private/loopback range.  In cloud \
                 environments this could expose internal services.  If intentional, set \
                 `allow_internal_backends = true` in [security] to suppress this warning.",
                address
            );
        }
    }

    Ok(())
}

/// `haystack.starts_with(prefix)`, ASCII-case-insensitively, without allocating.
pub(crate) fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// `haystack.ends_with(suffix)`, ASCII-case-insensitively, without allocating.
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack.len() >= suffix.len()
        && haystack.as_bytes()[haystack.len() - suffix.len()..]
            .eq_ignore_ascii_case(suffix.as_bytes())
}

impl ProxyConfig {
    /// `[admin]` with its TLS paths filled from `[tls]` where it names none.
    pub fn admin_resolved(&self) -> AdminConfig {
        let mut admin = self.admin.clone();
        admin
            .tls_cert_path
            .get_or_insert_with(|| self.tls.cert_path.clone());
        admin
            .tls_key_path
            .get_or_insert_with(|| self.tls.key_path.clone());
        if admin.client_ca_path.is_none() {
            admin.client_ca_path = self.tls.ca_cert_path.clone();
        }
        admin
    }

    /// How the listeners ask for client certificates: required of every
    /// client when `tls.require_client_cert` is set; requested but optional
    /// when only some routes need one, so the TLS layer still carries the
    /// certificate to the route gate that decides; not requested otherwise.
    ///
    /// Without the middle case a route with `mtls_required` could never be
    /// satisfied unless every route required a certificate: no listener asked
    /// for one, so no client ever sent one.
    pub fn client_auth(&self) -> ClientAuth {
        if self.tls.require_client_cert {
            ClientAuth::Required
        } else if self.routes.iter().any(RouteConfig::requires_client_cert) {
            ClientAuth::Requested
        } else {
            ClientAuth::None
        }
    }

    /// `security.zero_trust_mode`'s constraints, every one that is not met:
    /// no backend reached in plaintext (a `[backends]` entry or a pool's
    /// server with tls_mode = "terminate"), no `trusted_internal_cidrs` and
    /// no trust in loopback, a client certificate from every client, and an admin API that needs
    /// proof of possession (a signature or a client certificate). Part of
    /// [`Self::validate`], so a reload is held to them as startup was: they
    /// were checked at startup alone, and over `[backends]` alone.
    fn validate_zero_trust(&self) -> anyhow::Result<()> {
        if !self.security.zero_trust_mode {
            return Ok(());
        }
        let mut broken: Vec<String> = Vec::new();
        for (name, backend) in &self.backends {
            if backend.tls_mode == TlsMode::Terminate {
                broken.push(format!(
                    "backend '{name}' uses tls_mode=terminate (plaintext); \
                     zero_trust_mode requires reencrypt or passthrough"
                ));
            }
        }
        for (pool, config) in &self.backend_pools {
            for server in config
                .servers
                .iter()
                .filter(|s| s.tls_mode == TlsMode::Terminate)
            {
                broken.push(format!(
                    "pool '{pool}' server '{}' uses tls_mode=terminate (plaintext); \
                     zero_trust_mode requires reencrypt or passthrough",
                    server.address
                ));
            }
        }
        if !self.security.trusted_internal_cidrs.is_empty() {
            broken.push(
                "security.trusted_internal_cidrs must be empty in zero_trust_mode; \
                 use mTLS client certificates for identity-based trust"
                    .to_string(),
            );
        }
        if self.security.trust_loopback {
            broken.push(
                "security.trust_loopback must be false in zero_trust_mode; \
                 a client on loopback is held to the rules every client is"
                    .to_string(),
            );
        }
        if !self.tls.require_client_cert {
            broken.push("tls.require_client_cert must be true in zero_trust_mode".to_string());
        }
        if self.admin.hmac_secret.is_none() && !self.admin.require_mtls {
            broken.push(
                "admin.hmac_secret or admin.require_mtls must be set in zero_trust_mode; \
                 bearer-only admin auth is insufficient for zero-trust"
                    .to_string(),
            );
        }
        if broken.is_empty() {
            return Ok(());
        }
        Err(anyhow::anyhow!(
            "{} zero_trust_mode constraint(s) violated: {}",
            broken.len(),
            broken.join("; ")
        ))
    }

    /// Validate the configuration
    /// Fold `server.max_request_body_bytes` into the limit that is actually
    /// enforced (`security.max_request_size`).
    ///
    /// Two settings named for the same thing is the real defect here; only the
    /// security one was ever read. Rather than have one silently lose, an
    /// explicit server-side value now wins and says so, and leaving it unset
    /// changes nothing.
    pub fn apply_body_size_override(&mut self) {
        if let Some(limit) = self.server.max_request_body_bytes {
            let Ok(limit) = usize::try_from(limit) else {
                warn!(
                    "server.max_request_body_bytes = {} does not fit in usize on this platform — ignoring",
                    limit
                );
                return;
            };
            if limit != self.security.max_request_size {
                info!(
                    "server.max_request_body_bytes = {} overrides security.max_request_size = {}",
                    limit, self.security.max_request_size
                );
            }
            self.security.max_request_size = limit;
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        crate::otel::parse_trusted_parents(&self.otel.trusted_parents)
            .map_err(|e| anyhow::anyhow!("otel.trusted_parents: {e}"))?;

        // Config schema version check
        match self.version {
            None => {
                warn!(
                    "Config missing 'version' field — assuming v{}. Add `version = 1` to suppress this warning.",
                    CURRENT_CONFIG_VERSION
                );
            }
            Some(v) if v > CURRENT_CONFIG_VERSION => {
                return Err(anyhow::anyhow!(
                    "Config version {} is newer than this binary supports (max {}). \
                     Please upgrade pqcrypta-proxy.",
                    v,
                    CURRENT_CONFIG_VERSION
                ));
            }
            Some(_) => {}
        }

        for (i, r) in self.http3.preload_resources.iter().enumerate() {
            match r.rel.as_str() {
                "preload" if r.as_type.is_empty() => {
                    return Err(anyhow::anyhow!(
                        "http3.preload_resources[{i}] ({}): rel = \"preload\" needs as_type",
                        r.href
                    ));
                }
                "preload" | "modulepreload" | "preconnect" | "dns-prefetch" | "prerender" => {}
                other => {
                    return Err(anyhow::anyhow!(
                        "http3.preload_resources[{i}] ({}): rel {other:?} is not one of \
                         preload, modulepreload, preconnect, dns-prefetch, prerender",
                        r.href
                    ));
                }
            }
            if let Some(file) = &r.version_file {
                if !std::path::Path::new(file).is_absolute() {
                    return Err(anyhow::anyhow!(
                        "http3.preload_resources[{i}] ({}): version_file {file:?} must be an absolute path",
                        r.href
                    ));
                }
                if r.href
                    .split_once('?')
                    .is_some_and(|(_, q)| q.split('&').any(|p| p.starts_with("v=")))
                {
                    return Err(anyhow::anyhow!(
                        "http3.preload_resources[{i}] ({}): the href has its own v= and version_file adds one; \
                         drop the pinned ?v=",
                        r.href
                    ));
                }
                if !matches!(r.rel.as_str(), "preload" | "modulepreload") {
                    return Err(anyhow::anyhow!(
                        "http3.preload_resources[{i}] ({}): version_file applies to preload and modulepreload only",
                        r.href
                    ));
                }
            }
        }

        if !matches!(self.http_redirect.redirect_status, 301 | 302 | 307 | 308) {
            return Err(anyhow::anyhow!(
                "http_redirect.redirect_status must be 301, 302, 307 or 308, not {}",
                self.http_redirect.redirect_status
            ));
        }

        if let Err(e) = crate::access_logger::LogFormat::parse(&self.logging.access_log_format) {
            return Err(anyhow::anyhow!("logging.access_log_format: {e}"));
        }

        if !self.server.request_id_header.is_empty()
            && crate::request_id::header_name(&self.server.request_id_header).is_none()
        {
            return Err(anyhow::anyhow!(
                "server.request_id_header {:?} is not a valid header name",
                self.server.request_id_header
            ));
        }

        if let Err(e) = regex::RegexSet::new(&self.waf.scanner_ua_exempt_paths) {
            return Err(anyhow::anyhow!("waf.scanner_ua_exempt_paths: {e}"));
        }
        if let Err(e) = regex::RegexSet::new(&self.waf.programmatic_client_paths) {
            return Err(anyhow::anyhow!("waf.programmatic_client_paths: {e}"));
        }
        if !matches!(self.waf.crs.mode.as_str(), "detect" | "block") {
            return Err(anyhow::anyhow!(
                "waf.crs.mode {:?}: \"detect\" or \"block\"",
                self.waf.crs.mode
            ));
        }
        // The rule set loads here too, so `--validate` (and a reload) refuses
        // a configuration whose CRS would not load, rather than the running
        // proxy finding out
        if self.waf.enabled && self.waf.crs.enabled {
            let crs = crate::waf_crs::CrsLayer::load(&self.waf.crs.entry)
                .map_err(|e| anyhow::anyhow!("waf.crs.entry: {e}"))?;
            if crs.rule_count() == 0 {
                return Err(anyhow::anyhow!(
                    "waf.crs.entry {}: no rules loaded",
                    self.waf.crs.entry
                ));
            }
        }

        // `headers_override` takes literal header names, while `[headers]` spells
        // the same headers as snake_case TOML keys. Copying one into the other
        // produced `cross_origin_embedder_policy: unsafe-none` on the wire — a
        // header no browser reads — while the real policy stayed in force.
        // Refuse a snake_case spelling of a header the proxy itself manages.
        {
            const MANAGED: &[&str] = &[
                "strict-transport-security",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
                "cross-origin-opener-policy",
                "cross-origin-embedder-policy",
                "cross-origin-resource-policy",
                "x-permitted-cross-domain-policies",
                "x-download-options",
                "x-dns-prefetch-control",
                "content-security-policy",
                "access-control-allow-origin",
                "cache-control",
                "accept-ch",
                "nel",
                "report-to",
                "reporting-endpoints",
                "priority",
            ];
            let bad: Vec<String> = self
                .routes
                .iter()
                .flat_map(|r| {
                    r.headers_override.keys().filter_map(move |k| {
                        let dashed = k.to_ascii_lowercase().replace('_', "-");
                        (k.contains('_') && MANAGED.contains(&dashed.as_str())).then(|| {
                            format!(
                                "route {:?}: headers_override key {k:?} (did you mean {dashed:?}?)",
                                r.name.as_deref().unwrap_or("<unnamed>")
                            )
                        })
                    })
                })
                .collect();
            if !bad.is_empty() {
                return Err(anyhow::anyhow!(
                    "headers_override takes header names, not [headers] keys: {}",
                    bad.join("; ")
                ));
            }
        }

        // An unknown load balancing algorithm used to fall through to
        // `least_connections` in silence. An operator who wrote `ip_hash ` with a
        // stray space, or `leastconn` from HAProxy muscle memory, would get
        // round-robin-ish behaviour and no way to discover it — sticky sessions
        // simply would not stick. Refuse it at load instead.
        {
            let mut bad: Vec<String> = Vec::new();
            if !crate::load_balancer::BackendPool::is_known_algorithm(
                &self.load_balancer.default_algorithm,
            ) {
                bad.push(format!(
                    "load_balancer.default_algorithm = {:?}",
                    self.load_balancer.default_algorithm
                ));
            }
            for (pool_name, pool) in &self.backend_pools {
                if !crate::load_balancer::BackendPool::is_known_algorithm(&pool.algorithm) {
                    bad.push(format!(
                        "backend_pools[{pool_name:?}].algorithm = {:?}",
                        pool.algorithm
                    ));
                }
            }
            if !bad.is_empty() {
                return Err(anyhow::anyhow!(
                    "Unknown load balancing algorithm: {}. Supported: {}.",
                    bad.join(", "),
                    crate::load_balancer::BackendPool::ALGORITHMS.join(", ")
                ));
            }
        }

        // Config conflict: mTLS required but no CA cert
        if self.tls.require_client_cert && self.tls.ca_cert_path.is_none() {
            return Err(anyhow::anyhow!(
                "tls.require_client_cert = true but tls.ca_cert_path is not set. \
                 Provide a CA certificate path to verify client certificates."
            ));
        }
        // The same for a route that needs one: without a CA the listeners would
        // verify against the system roots, and any publicly issued certificate
        // would satisfy the route.
        if self.client_auth() == ClientAuth::Requested && self.tls.ca_cert_path.is_none() {
            let routes: Vec<&str> = self
                .routes
                .iter()
                .filter(|r| r.requires_client_cert())
                .map(|r| r.name.as_deref().unwrap_or("(unnamed)"))
                .collect();
            return Err(anyhow::anyhow!(
                "route(s) {} require a client certificate (mtls_required, or internal = true) \
                 but tls.ca_cert_path is not set. Provide the CA that issues them.",
                routes.join(", ")
            ));
        }

        if crate::pqc_policy::ClassicalAction::parse(&self.pqc.downgrade_action).is_none() {
            return Err(anyhow::anyhow!(
                "pqc.downgrade_action = \"{}\" is not one of \"allow\", \"log\", \"block\"",
                self.pqc.downgrade_action
            ));
        }

        if self.transport_steering.enabled
            && self.transport_steering.rtt_threshold_ms == 0
            && self.transport_steering.loss_threshold_bps == 0
            && self.transport_steering.cwnd_threshold_bytes == 0
        {
            return Err(anyhow::anyhow!(
                "transport_steering requires at least one non-zero threshold (rtt_threshold_ms, loss_threshold_bps, or cwnd_threshold_bytes)"
            ));
        }

        if self.security_mesh.enabled {
            if self.security_mesh.node_id.trim().is_empty() {
                return Err(anyhow::anyhow!(
                    "security_mesh.node_id must not be empty when security_mesh.enabled = true"
                ));
            }
            if self
                .security_mesh
                .bind_addr
                .parse::<std::net::SocketAddr>()
                .is_err()
            {
                return Err(anyhow::anyhow!(
                    "security_mesh.bind_addr '{}' is not a valid socket address",
                    self.security_mesh.bind_addr
                ));
            }
            if self.security_mesh.peers.is_empty() {
                return Err(anyhow::anyhow!(
                    "security_mesh.peers must list at least one peer when security_mesh.enabled = true"
                ));
            }
            for peer in &self.security_mesh.peers {
                if peer.parse::<std::net::SocketAddr>().is_err() {
                    return Err(anyhow::anyhow!(
                        "security_mesh.peers entry '{}' is not a valid socket address",
                        peer
                    ));
                }
            }
            if self.security_mesh.ca_cert_path.is_none()
                || self.security_mesh.cert_path.is_none()
                || self.security_mesh.key_path.is_none()
            {
                return Err(anyhow::anyhow!(
                    "security_mesh requires ca_cert_path, cert_path, and key_path for mutual TLS authentication"
                ));
            }
            if self.security_mesh.signing_key_path.is_none() {
                return Err(anyhow::anyhow!(
                    "security_mesh.signing_key_path must be configured when security_mesh.enabled = true"
                ));
            }
            if self.security_mesh.max_remote_ttl_secs == 0 {
                return Err(anyhow::anyhow!(
                    "security_mesh.max_remote_ttl_secs must be >= 1 (remote blocks are always time-limited)"
                ));
            }
            if self.security_mesh.max_updates_per_peer_per_sec == 0 {
                return Err(anyhow::anyhow!(
                    "security_mesh.max_updates_per_peer_per_sec must be >= 1"
                ));
            }
        }

        // [pqc] group settings that contradict each other or name nothing.
        if ![1, 3, 5].contains(&self.pqc.min_security_level) {
            return Err(anyhow::anyhow!(
                "pqc.min_security_level = {} is not a NIST level; use 1, 3 or 5",
                self.pqc.min_security_level
            ));
        }
        if ![1, 3, 5].contains(&self.pqc.shadow.min_security_level) {
            return Err(anyhow::anyhow!(
                "pqc.shadow.min_security_level = {} is not a NIST level; use 1, 3 or 5",
                self.pqc.shadow.min_security_level
            ));
        }
        if !(0.0..=100.0).contains(&self.pqc.shadow.max_breakage_percent)
            || self.pqc.shadow.max_breakage_percent.is_nan()
        {
            return Err(anyhow::anyhow!(
                "pqc.shadow.max_breakage_percent = {} must be between 0.0 and 100.0",
                self.pqc.shadow.max_breakage_percent
            ));
        }
        let unknown: Vec<&str> = self
            .pqc
            .additional_kems
            .iter()
            .filter(|k| crate::pqc_tls::PqcKemAlgorithm::from_str(k).is_none())
            .map(String::as_str)
            .collect();
        if !unknown.is_empty() {
            return Err(anyhow::anyhow!(
                "pqc.additional_kems names unknown KEM(s): {}",
                unknown.join(", ")
            ));
        }
        for group in &self.pqc.experimental_groups {
            crate::pqc_tls::check_experimental_group(group)
                .map_err(|why| anyhow::anyhow!("pqc.experimental_groups: {}", why))?;
        }
        if self.pqc.offer_every_group && !cfg!(feature = "pqc") {
            return Err(anyhow::anyhow!(
                "pqc.offer_every_group needs the `pqc` build feature: without OpenSSL \
                 there are no provider groups to offer"
            ));
        }
        if let Some(kem) = crate::pqc_tls::PqcKemAlgorithm::from_str(&self.pqc.preferred_kem) {
            if kem.security_level() < self.pqc.min_security_level {
                return Err(anyhow::anyhow!(
                    "pqc.preferred_kem {} is NIST level {}, below pqc.min_security_level {}",
                    self.pqc.preferred_kem,
                    kem.security_level(),
                    self.pqc.min_security_level
                ));
            }
        }

        self.validate_zero_trust()?;

        // Admin mTLS needs a CA to verify client certificates against.
        if self.admin.require_mtls
            && self.admin.client_ca_path.is_none()
            && self.tls.ca_cert_path.is_none()
        {
            return Err(anyhow::anyhow!(
                "admin.require_mtls = true but neither admin.client_ca_path nor \
                 tls.ca_cert_path is set. Provide the CA that issues admin client certificates."
            ));
        }

        // RFC 8446 section 4.6.1: a ticket lifetime is at most seven days, and a
        // ticket whose lifetime is zero is discarded at once. The ticket key
        // rolls on this lifetime, so it is held to the same range.
        if self.tls.pqc_session_tickets
            && !(1..=604_800).contains(&self.tls.session_ticket_lifetime_secs)
        {
            anyhow::bail!(
                "tls.session_ticket_lifetime_secs is {}: a ticket lifetime is 1 to 604800 \
                 seconds (RFC 8446 section 4.6.1)",
                self.tls.session_ticket_lifetime_secs
            );
        }

        // Config conflict: 0-RTT enabled with non-safe methods and no replay protection
        if self.tls.enable_0rtt && self.tls.zero_rtt_replay_protection == "none" {
            for route in &self.routes {
                if route.allow_0rtt {
                    // Check if any non-safe method route could accept 0-RTT
                    warn!(
                        "SEC-11: Route {:?} has allow_0rtt = true with zero_rtt_replay_protection = \"none\". \
                         This allows replay attacks. Use \"strict\" or \"session\" replay protection.",
                        route.name
                    );
                }
            }
        }

        // Config conflict: WebTransport routes but no allowed origins
        let has_wt_routes = self.routes.iter().any(|r| r.webtransport);
        if has_wt_routes && self.server.webtransport_allowed_origins.is_empty() {
            warn!(
                "SR-02: WebTransport routes are configured but server.webtransport_allowed_origins is empty. \
                 All cross-origin WebTransport sessions will be rejected. \
                 Set webtransport_allowed_origins to your frontend origins."
            );
        }

        // MASQUE / CONNECT-UDP: enabled with no allowlist accepts no targets.
        if self.masque.enabled && self.masque.allowed_targets.is_empty() {
            warn!(
                "masque.enabled = true but masque.allowed_targets is empty. \
                 Every CONNECT-UDP request will be rejected with 403. \
                 Add entries like \"host:port\" (host/port may be \"*\")."
            );
        }

        let invalid = self.masque.invalid_clients();
        if !invalid.is_empty() {
            return Err(anyhow::anyhow!(
                "masque.allowed_clients / masque.private_target_clients: {invalid:?} is not \
                 an address, a CIDR network or a host name"
            ));
        }

        if self.doh.enabled {
            self.doh.validate()?;
        }
        if self.moq.enabled {
            self.moq.validate()?;
        }
        if self.doq.enabled {
            self.doq.validate()?;
        }
        self.advanced_rate_limiting.validate()?;
        // A route limit with no pattern is chosen by its route's name: one
        // that names no route would apply to nothing, however strict
        for (key, limits) in &self.advanced_rate_limiting.route_limits {
            if limits.pattern.is_none()
                && !self.routes.iter().any(|r| r.name.as_deref() == Some(key))
            {
                anyhow::bail!(
                    "advanced_rate_limiting.route_limits.{key}: no pattern, and no route is \
                     named {key:?}, so it would apply to nothing"
                );
            }
        }

        // PQC passthrough conflict
        for route in &self.routes {
            if let Some(backend_name) = route.backend.split(',').next() {
                if let Some(backend) = self.backends.get(backend_name.trim()) {
                    if backend.tls_mode == TlsMode::Passthrough && self.pqc.enabled {
                        warn!(
                            "Route {:?} backend '{}' uses TLS passthrough — PQC headers cannot \
                             be added to passthrough connections.",
                            route.name, backend_name
                        );
                    }
                }
            }
        }

        // Validate server config
        self.server
            .socket_addr()
            .map_err(|e| anyhow::anyhow!("Invalid server bind address: {}", e))?;

        // Validate TLS config
        if !self.tls.cert_path.exists() {
            warn!("TLS certificate not found: {:?}", self.tls.cert_path);
        }
        if !self.tls.key_path.exists() {
            warn!("TLS private key not found: {:?}", self.tls.key_path);
        }

        #[cfg(not(feature = "pqc"))]
        if self.pqc.enabled && self.pqc.provider == PqcProvider::OpenSsl {
            return Err(anyhow::anyhow!(
                "pqc.provider \"openssl\": this build has no OpenSSL (the pqc feature)"
            ));
        }

        // The key challenges and passes are signed with, held to the same floor
        if let Some(secret) = self.security.challenge.secret.as_ref() {
            if secret.len() < MIN_SECRET_CHARS {
                return Err(anyhow::anyhow!(
                    "security.challenge.secret is too short ({} characters): it must be at least \
                     {MIN_SECRET_CHARS}. Generate one with: openssl rand -base64 48",
                    secret.len()
                ));
            }
        }
        crate::challenge::validate_translations(&self.security.challenge.translations)?;
        if self.security.challenge.enabled && self.security.challenge.pass_ttl_secs == 0 {
            return Err(anyhow::anyhow!(
                "security.challenge.pass_ttl_secs is 0: a pass would lapse as it is issued"
            ));
        }
        if !self.security.challenge.enabled {
            if let Some(route) = self
                .routes
                .iter()
                .find(|r| r.security.as_ref().and_then(|s| s.challenge) == Some(true))
            {
                return Err(anyhow::anyhow!(
                    "route {:?} sets security.challenge, but [security.challenge] is not enabled: \
                     its page loads would not be asked for a pass",
                    route.name.as_deref().unwrap_or("")
                ));
            }
        }

        // Validate routes reference existing backends or backend_pools (unless they're redirect routes)
        for route in &self.routes {
            if let Some(method) = route.stream_to_method.as_deref() {
                if !RouteConfig::STREAM_METHODS.contains(&method) {
                    return Err(anyhow::anyhow!(
                        "route {:?}: stream_to_method {method:?} must be one of {:?}",
                        route.name.as_deref().unwrap_or(""),
                        RouteConfig::STREAM_METHODS
                    ));
                }
            }
            // A fingerprint allowlist entry that cannot be a fingerprint could
            // never match: the route would refuse every client without saying
            // why.
            if let Some(policy) = route.security.as_ref() {
                let lists = [
                    (
                        "allowed_ja3",
                        policy.allowed_ja3.as_deref(),
                        is_ja3 as fn(&str) -> bool,
                    ),
                    ("allowed_ja4", policy.allowed_ja4.as_deref(), is_ja4),
                ];
                for (field, list, valid) in lists {
                    if let Some(bad) = list.into_iter().flatten().find(|entry| !valid(entry)) {
                        return Err(anyhow::anyhow!(
                            "route {:?}: security.{field} entry {bad:?} is not a {} fingerprint",
                            route.name.as_deref().unwrap_or(""),
                            if field == "allowed_ja3" { "JA3" } else { "JA4" }
                        ));
                    }
                }
            }
            // A route's request-signing key, held to the admin token's floor.
            if let Some(secret) = route.security.as_ref().and_then(|p| p.hmac_secret.as_ref()) {
                if secret.len() < MIN_SECRET_CHARS {
                    return Err(anyhow::anyhow!(
                        "route {:?}: security.hmac_secret is too short ({} characters): it must be \
                         at least {MIN_SECRET_CHARS}. Generate one with: openssl rand -base64 48",
                        route.name.as_deref().unwrap_or(""),
                        secret.len()
                    ));
                }
            }
            // SEC-09: Validate redirect target to prevent open redirect.
            // A relative path, or an https URL on a host `server.redirect_hosts`
            // names; any other absolute URL is rejected.
            if let Some(ref redirect_target) = route.redirect {
                if !redirect_target.starts_with('/') {
                    match absolute_redirect_host(redirect_target) {
                        Some(host)
                            if self
                                .server
                                .redirect_hosts
                                .iter()
                                .any(|h| h.eq_ignore_ascii_case(host)) =>
                        {
                            continue;
                        }
                        _ => {
                            return Err(anyhow::anyhow!(
                                "Route {:?}: redirect target '{}' must be a relative path \
                                 starting with '/', or an https URL on a host server.redirect_hosts \
                                 names, to prevent open redirect.",
                                route.name,
                                redirect_target
                            ));
                        }
                    }
                }
                // Reject any attempt to embed absolute URL components in a relative path
                if redirect_target.contains("://") || redirect_target.contains("//") {
                    return Err(anyhow::anyhow!(
                        "Route {:?}: redirect target '{}' contains a protocol separator — \
                         use a plain relative path to prevent open redirect.",
                        route.name,
                        redirect_target
                    ));
                }
                continue;
            }

            // Check if backend exists in either backends or backend_pools
            let backend_exists = self.backends.contains_key(&route.backend)
                || self.backend_pools.contains_key(&route.backend);

            if route.backend.is_empty() || !backend_exists {
                return Err(anyhow::anyhow!(
                    "Route {:?} references unknown backend or pool: {}",
                    route.name,
                    route.backend
                ));
            }

            // A raw TCP backend carries a WebTransport session's streams as
            // bytes; it answers no HTTP request
            if !route.webtransport
                && !self.backend_pools.contains_key(&route.backend)
                && self
                    .backends
                    .get(&route.backend)
                    .is_some_and(|b| b.backend_type == BackendType::Tcp)
            {
                return Err(anyhow::anyhow!(
                    "Route {:?} sends HTTP requests to backend '{}', which is type \"tcp\": \
                     a tcp backend serves only WebTransport routes (webtransport = true)",
                    route.name,
                    route.backend
                ));
            }

            // Validate path_regex to prevent ReDoS attacks
            if let Some(ref regex_str) = route.path_regex {
                // Check regex length limit (prevent extremely long patterns)
                if regex_str.len() > 1024 {
                    return Err(anyhow::anyhow!(
                        "Route {:?} has path_regex exceeding 1024 characters (ReDoS prevention)",
                        route.name
                    ));
                }

                // Validate regex compiles and use regex with size limits
                match regex::RegexBuilder::new(regex_str)
                    .size_limit(1024 * 1024) // 1MB compiled size limit
                    .build()
                {
                    Ok(_) => {}
                    Err(e) => {
                        return Err(anyhow::anyhow!(
                            "Route {:?} has invalid path_regex '{}': {}",
                            route.name,
                            regex_str,
                            e
                        ));
                    }
                }
            }

            // Validate host pattern format
            if let Some(ref pattern) = route.host {
                if pattern.starts_with("*.") && pattern.len() <= 2 {
                    return Err(anyhow::anyhow!(
                        "Route {:?} has invalid wildcard host pattern '{}' (missing domain)",
                        route.name,
                        pattern
                    ));
                }
            }

            // SEC-11: Warn whenever allow_0rtt is explicitly enabled on a route.
            // 0-RTT early data may be replayed by the TLS layer, delivering POST/PUT/
            // DELETE/PATCH requests twice with no indication to the backend. Operators
            // must ensure this route only handles GET/HEAD (idempotent) traffic, or
            // that the backend implements idempotency-key deduplication.
            if route.allow_0rtt {
                warn!(
                    "SEC-11: Route {:?} has allow_0rtt = true. TLS 0-RTT early data is \
                     susceptible to replay attacks. Ensure this route only accepts idempotent \
                     methods (GET, HEAD) and that backends handle duplicate requests safely. \
                     Set allow_0rtt = false if in doubt.",
                    route.name
                );
            }

            // SEC-004: Reject wildcard CORS origin combined with allow_credentials.
            // The CORS spec (and all modern browsers) forbid Access-Control-Allow-Origin: *
            // with Access-Control-Allow-Credentials: true.  Silently emitting this combination
            // causes confusing client failures and may expose credentials to unintended origins
            // in non-compliant clients.  Fail at config load time rather than at request time.
            if let Some(ref cors) = route.cors {
                if cors.allow_credentials && cors.allow_origin.as_deref() == Some("*") {
                    return Err(anyhow::anyhow!(
                        "Route {:?} has a CORS misconfiguration: allow_credentials = true cannot \
                         be combined with allow_origin = \"*\" (RFC 6454, CORS specification). \
                         All modern browsers will refuse this combination. Set allow_origin to a \
                         specific origin (e.g. \"https://pqcrypta.com\") instead of the wildcard.",
                        route.name
                    ));
                }
            }
        }

        // Validate backend pool server addresses
        for (name, pool) in &self.backend_pools {
            if pool.servers.is_empty() {
                return Err(anyhow::anyhow!(
                    "Backend pool '{}' has no servers configured",
                    name
                ));
            }
            // A route names a backend or a pool, and a pool is looked up
            // first: a backend of the same name would never be reached.
            if self.backends.contains_key(name) {
                return Err(anyhow::anyhow!(
                    "'{}' is both a backend and a backend pool; routes would reach only the pool",
                    name
                ));
            }
            let mut members = std::collections::HashSet::new();
            for server in &pool.servers {
                let Ok(addr) = server.address.parse::<std::net::SocketAddr>() else {
                    return Err(anyhow::anyhow!(
                        "Invalid server address '{}' in pool '{}'",
                        server.address,
                        name
                    ));
                };
                // A member is known by its address (admin API, sessions,
                // its limit and connections), so it is there once, and no
                // backend has that name.
                let id = format!("{}:{}", addr.ip(), addr.port());
                if !members.insert(id.clone()) {
                    return Err(anyhow::anyhow!(
                        "Server '{}' is in pool '{}' twice",
                        server.address,
                        name
                    ));
                }
                if self.backends.contains_key(&id) {
                    return Err(anyhow::anyhow!(
                        "Backend '{}' is named as pool '{}''s member at that address; name it otherwise",
                        id,
                        name
                    ));
                }
                // SEC-009 / F-01: SSRF check on pool server addresses
                validate_backend_address_ssrf(
                    &server.address,
                    self.security.allow_internal_backends,
                )?;
                validate_retry_on(server.retry_on.as_deref()).map_err(|e| {
                    anyhow::anyhow!("Server '{}' in pool '{name}': {e}", server.address)
                })?;
                if server.canary_weight_percent > 100 {
                    return Err(anyhow::anyhow!(
                        "Server '{}' in pool '{name}': canary_weight_percent = {} is more than 100",
                        server.address,
                        server.canary_weight_percent
                    ));
                }
            }
            validate_canary(name, pool)?;
        }
        for (name, backend) in &self.backends {
            validate_retry_on(backend.retry_on.as_deref())
                .map_err(|e| anyhow::anyhow!("Backend '{name}': {e}"))?;
        }

        // SEC-009 / F-01: SSRF check on all named backend addresses
        for (backend_name, backend) in &self.backends {
            if let Err(e) = validate_backend_address_ssrf(
                &backend.address,
                self.security.allow_internal_backends,
            ) {
                return Err(anyhow::anyhow!(
                    "Backend '{}' failed SSRF validation: {}",
                    backend_name,
                    e
                ));
            }
        }

        // Fingerprint replay and drift
        for (name, action) in [
            ("replay_action", &self.fingerprint.replay_action),
            ("drift_action", &self.fingerprint.drift_action),
        ] {
            if !matches!(action.as_str(), "log" | "block") {
                return Err(anyhow::anyhow!(
                    "fingerprint.{name} = {action:?}: expected \"log\" or \"block\""
                ));
            }
        }
        if !(self.fingerprint.drift_threshold > 0.0 && self.fingerprint.drift_threshold <= 1.0) {
            return Err(anyhow::anyhow!(
                "fingerprint.drift_threshold = {}: expected more than 0 and at most 1",
                self.fingerprint.drift_threshold
            ));
        }

        // OCSP responses are verified with OpenSSL's OCSP implementation
        if self.ocsp.enabled && self.tls.ocsp_stapling && !cfg!(feature = "pqc") {
            return Err(anyhow::anyhow!(
                "ocsp.enabled with tls.ocsp_stapling needs OpenSSL to verify responses: \
                 this build has no `pqc` feature"
            ));
        }

        // Validate admin config
        if self.admin.enabled {
            self.admin
                .socket_addr()
                .map_err(|e| anyhow::anyhow!("Invalid admin bind address: {}", e))?;

            // SEC-005: Enforce a minimum token length to reject trivially weak tokens.
            // A token shorter than MIN_SECRET_CHARS offers insufficient entropy against
            // offline dictionary or brute-force attacks.
            if let Some(ref token) = self.admin.auth_token {
                if token.len() < MIN_SECRET_CHARS {
                    return Err(anyhow::anyhow!(
                        "Admin API auth_token is too short ({} characters). \
                         The token must be at least {MIN_SECRET_CHARS} characters to ensure sufficient entropy. \
                         Generate a strong token with: openssl rand -base64 48",
                        token.len()
                    ));
                }
            }
            // The metrics token is a bearer token too, held to the same floor,
            // and a token of its own: were it the admin token, the admin token
            // would read the metrics unsigned.
            if let Some(ref token) = self.admin.metrics_token {
                if token.len() < MIN_SECRET_CHARS {
                    return Err(anyhow::anyhow!(
                        "admin.metrics_token is too short ({} characters): it must be at least \
                         {MIN_SECRET_CHARS}. Generate one with: openssl rand -base64 48",
                        token.len()
                    ));
                }
                if self.admin.auth_token.as_deref() == Some(token.as_str()) {
                    return Err(anyhow::anyhow!(
                        "admin.metrics_token is admin.auth_token: give the metrics a token of their own"
                    ));
                }
            }
            // The key that signs admin requests, held to the same floor: a short
            // one is guessed offline from a single signed request.
            if let Some(ref secret) = self.admin.hmac_secret {
                if secret.len() < MIN_SECRET_CHARS {
                    return Err(anyhow::anyhow!(
                        "admin.hmac_secret is too short ({} characters): it must be at least \
                         {MIN_SECRET_CHARS}. Generate one with: openssl rand -base64 48",
                        secret.len()
                    ));
                }
            }

            // H-1: Require auth_token, a client certificate (require_mtls),
            // or loopback-only allowed_ips for admin API. An admin API with
            // none of them is unauthenticated; under require_mtls the
            // certificate is the credential and the token optional.
            if self.admin.auth_token.is_none() && !self.admin.require_mtls {
                let loopback_prefixes = ["127.", "::1", "localhost"];
                let is_loopback_only = !self.admin.allowed_ips.is_empty()
                    && self.admin.allowed_ips.iter().all(|ip| {
                        loopback_prefixes
                            .iter()
                            .any(|prefix| ip.starts_with(prefix) || ip.as_str() == *prefix)
                    });

                if !is_loopback_only {
                    return Err(anyhow::anyhow!(
                        "Admin API security error: `auth_token` must be configured in [admin] \
                         when `allowed_ips` is not restricted to loopback addresses (127.x.x.x, ::1). \
                         Current allowed_ips: {:?}. \
                         Either set `auth_token = \"<secret>\"` or ensure `allowed_ips` contains \
                         only loopback addresses.",
                        self.admin.allowed_ips
                    ));
                }
            }
        }

        // A backend's certificate is always verified. `tls_skip_verify` let a
        // backend go unverified; `tls_cert` pins a backend's own (self-signed)
        // certificate or its private CA instead.
        for (name, backend) in &self.backends {
            if backend.tls_skip_verify {
                return Err(anyhow::anyhow!(
                    "Backend '{}' sets tls_skip_verify, which is no longer accepted: a \
                     backend's certificate is always verified. Point tls_cert at its \
                     certificate (self-signed) or at the CA that issued it.",
                    name
                ));
            }
        }
        for (pool_name, pool) in &self.backend_pools {
            if let Some(server) = pool.servers.iter().find(|s| s.tls_skip_verify) {
                return Err(anyhow::anyhow!(
                    "Server {} in backend pool '{}' sets tls_skip_verify, which is no longer \
                     accepted: a backend's certificate is always verified. Point tls_cert at \
                     its certificate (self-signed) or at the CA that issued it.",
                    server.address,
                    pool_name
                ));
            }
        }

        // M-3: Validate ACME domain names against RFC 1035 before they are used in file paths.
        // Domain names are used directly in PathBuf::join(); a domain like "../etc/cron.d/evil"
        // would result in arbitrary file writes.
        if self.acme.enabled {
            validate_acme(&self.acme)?;
        }

        Ok(())
    }

    /// Find matching route for a request
    pub fn find_route(
        &self,
        host: Option<&str>,
        path: &str,
        is_webtransport: bool,
    ) -> Option<&RouteConfig> {
        // Lowest priority wins. This used to collect every match into a Vec and
        // sort it, allocating on a path that runs for every request on every
        // transport; a single min pass gives the same answer with no allocation.
        // `min_by_key` keeps the *first* of equal keys, which is the same route
        // a stable sort would have put first.
        self.routes
            .iter()
            .filter(|r| self.route_matches(r, host, path, is_webtransport))
            .min_by_key(|r| r.priority)
    }

    /// Every socket the listeners of this configuration bind.
    ///
    /// As the proxy starts them: TCP for HTTPS and UDP for HTTP/3 on `udp_port` and each of
    /// `additional_ports`, UDP for HTTP/3 on `webtransport_port`, the plain-HTTP
    /// redirect, one UDP port per conformance test, the DNS over HTTPS gateway
    /// and the admin API.
    ///
    /// `pqcrypta-proxy --socket-unit` writes the systemd socket unit from this
    /// list, so the sockets the service manager holds (crate::inherited) are
    /// the ones the listeners ask for.
    pub fn listen_sockets(&self) -> Vec<ListenSocket> {
        use crate::inherited::Kind;
        let bind = self.server.effective_bind_address();
        let at = |port: u16| format!("{bind}:{port}").parse::<SocketAddr>().ok();
        let mut out = Vec::new();
        let mut push = |kind, addr: Option<SocketAddr>, role: String| {
            if let Some(addr) = addr {
                if !out
                    .iter()
                    .any(|s: &ListenSocket| s.kind == kind && s.addr == addr)
                {
                    out.push(ListenSocket { kind, addr, role });
                }
            }
        };
        let https = std::iter::once(self.server.udp_port)
            .chain(self.server.additional_ports.iter().copied());
        for port in https {
            push(Kind::Tcp, at(port), format!("https {port}"));
            push(Kind::Udp, at(port), format!("http3 {port}"));
        }
        let wt = self.server.webtransport_port;
        push(Kind::Udp, at(wt), format!("http3 {wt}"));
        if self.http_redirect.enabled {
            push(
                Kind::Tcp,
                at(self.http_redirect.port),
                "http redirect".into(),
            );
        }
        if self.conformance.enabled
            && crate::conformance::check_port_conflicts(
                &self.conformance,
                self.server.udp_port,
                &self.server.additional_ports,
            )
            .is_ok()
        {
            let start = self.conformance.port_range.0;
            for test in crate::conformance::catalog::CATALOG {
                if let Some(offset) = test.port_offset {
                    push(
                        Kind::Udp,
                        start.checked_add(offset).and_then(at),
                        format!("conformance {}", test.id),
                    );
                }
            }
        }
        if self.doh.enabled {
            push(
                Kind::Tcp,
                self.doh.listen.parse().ok(),
                "dns over https".into(),
            );
        }
        if self.admin.enabled {
            push(Kind::Tcp, self.admin.socket_addr().ok(), "admin".into());
        }
        out
    }

    /// The systemd socket unit for [`Self::listen_sockets`].
    ///
    /// For `pqcrypta-proxy --socket-unit`: the service manager holds the
    /// sockets across a restart, so what arrives while one process drains and
    /// the next starts waits instead of being refused.
    pub fn socket_unit(&self, config_path: &str) -> String {
        use std::fmt::Write as _;
        let mut unit = format!(
            "# Written by `pqcrypta-proxy --config {config_path} --socket-unit FILE`: write it\n\
             # again when the listeners change. The proxy takes each socket by its\n\
             # address and binds what is not here itself; one passed that no listener\n\
             # takes is reported at startup.\n\
             [Unit]\n\
             Description=PQCrypta Proxy listening sockets\n\
             # Opened once the host firewall has its rules: firewalls (nftables,\n\
             # ufw, firewalld) start before network-pre.target\n\
             After=network-pre.target\n\
             \n\
             [Socket]\n"
        );
        for s in self.listen_sockets() {
            let directive = match s.kind {
                crate::inherited::Kind::Tcp => "ListenStream",
                crate::inherited::Kind::Udp => "ListenDatagram",
            };
            let _ = writeln!(unit, "# {}\n{directive}={}", s.role, s.addr);
        }
        // `[::]` takes IPv4 too, as the proxy's own dual-stack sockets do
        unit.push_str(
            "BindIPv6Only=both\n\
             Backlog=4096\n\
             Service=pqcrypta-proxy.service\n\
             \n\
             [Install]\n\
             WantedBy=sockets.target\n",
        );
        unit
    }

    /// Whether any route names `host` (its own pattern, or a wildcard that
    /// covers it). A path no route takes on a host this proxy serves is a gap
    /// in the configuration; on a host it never served (an address, a name
    /// pointed here by someone else) it is a scanner's guess.
    pub fn serves_host(&self, host: &str) -> bool {
        let host = host_without_port(host);
        self.routes
            .iter()
            .filter_map(|r| r.host.as_deref())
            .any(|pattern| self.host_matches(pattern, host))
    }

    /// Check if a route matches the request
    /// All path and host comparisons are case-insensitive (lowercased)
    fn route_matches(
        &self,
        route: &RouteConfig,
        host: Option<&str>,
        path: &str,
        is_webtransport: bool,
    ) -> bool {
        // Check WebTransport requirement
        if route.webtransport && !is_webtransport {
            return false;
        }

        // Check host pattern (case-insensitive)
        if let Some(ref pattern) = route.host {
            if let Some(h) = host {
                if !self.host_matches(pattern, h) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // Check path - exact match takes priority (case-insensitive)
        if let Some(ref exact) = route.path_exact {
            return path.eq_ignore_ascii_case(exact);
        }

        // Check path regex. Compiled once into the route's OnceLock and reused;
        // it was previously rebuilt from source here, on every request, for
        // every route carrying one. The regex is built case-insensitive, so it
        // matches the raw path and needs no lowercased copy of it.
        if let Some(ref regex_str) = route.path_regex {
            let compiled = route.compiled_path_regex.get_or_init(|| {
                regex::RegexBuilder::new(regex_str)
                    .case_insensitive(true)
                    .size_limit(1024 * 1024)
                    .build()
                    .ok()
            });
            // A pattern that will not compile matches nothing, rather than being
            // silently skipped so the route matches everything after it.
            return compiled.as_ref().is_some_and(|re| re.is_match(path));
        }

        // Check path prefix (case-insensitive)
        if let Some(ref prefix) = route.path_prefix {
            if !starts_with_ignore_ascii_case(path, prefix) {
                return false;
            }
        }

        true
    }

    /// Check if host matches pattern (supports wildcards)
    /// Case-insensitive comparison
    fn host_matches(&self, pattern: &str, host: &str) -> bool {
        if let Some(rest) = pattern.strip_prefix("*.") {
            // Wildcard subdomain: `*.example.com` matches `api.example.com` and
            // the apex `example.com` itself.
            ends_with_ignore_ascii_case(host, &pattern[1..]) || host.eq_ignore_ascii_case(rest)
        } else {
            pattern.eq_ignore_ascii_case(host)
        }
    }

    /// Get backend by name
    pub fn get_backend(&self, name: &str) -> Option<&BackendConfig> {
        self.backends.get(name)
    }
}

/// The host of an absolute redirect target, when it is one a route may name:
/// `https://`, a host with no user information and no port, and a path that
/// is a path (not `//`). None for anything else.
fn absolute_redirect_host(target: &str) -> Option<&str> {
    let rest = target.strip_prefix("https://")?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let valid_host = !authority.is_empty()
        && authority
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.');
    (valid_host && !path.starts_with("//") && !path.contains("://")).then_some(authority)
}

/// A request's host with any port removed, as route hosts are written.
///
/// An IPv6 literal keeps its brackets, `[2001:db8::1]`, which is how
/// `http::uri::Authority::host` gives it. Every caller used to cut the host at
/// its first colon, which left `[2001` of an IPv6 literal: such a request
/// matched no route, so the security layer applied the default policy instead
/// of the route's, and the TCP listener kept the port on a bracketed literal.
pub fn host_without_port(host: &str) -> &str {
    match host.rfind(':') {
        Some(colon)
            if host[colon + 1..].bytes().all(|b| b.is_ascii_digit())
                && (!host.starts_with('[') || host[..colon].ends_with(']')) =>
        {
            &host[..colon]
        }
        _ => host,
    }
}

/// Does `ip` appear in a `pentest_bypass_ips`-style list, as an address or as
/// one a host name in it resolves to (see host_names.rs)?
///
/// Compares PARSED addresses, not strings. `IpAddr::to_string()` emits the
/// canonical compressed form, so a string comparison silently fails for every
/// other valid spelling of the same IPv6 address — `2607:f1c0:f064:5800:0:0:0:1`
/// and `2607:F1C0:F064:5800::1` are the same host but neither matches
/// `2607:f1c0:f064:5800::1`. An operator editing this list by hand should not
/// have to guess Rust's formatting to make a bypass take effect.
pub fn ip_list_contains(list: &[String], ip: &std::net::IpAddr) -> bool {
    list.iter()
        .any(|entry| match entry.trim().parse::<std::net::IpAddr>() {
            Ok(parsed) => &parsed == ip,
            Err(_) => crate::host_names::resolves_to(entry, ip),
        })
}

#[cfg(test)]
mod tests {

    /// A rule set turned on after the watcher started is watched from the
    /// reload that turned it on, and one turned off is no longer watched
    #[tokio::test]
    async fn the_watcher_follows_the_crs_directory_across_reloads() {
        let base = std::env::temp_dir().join(format!("crs-watch-{}", std::process::id()));
        let etc = base.join("etc");
        let crs = base.join("crs");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&crs).unwrap();
        let file = etc.join("proxy.toml");
        std::fs::write(&file, "[waf]\nenabled = false\n").unwrap();
        std::fs::write(crs.join("main.conf"), "SecRuleEngine On\n").unwrap();

        let (manager, mut events) = ConfigManager::new(&file).await.expect("config loads");
        let manager = Arc::new(manager);
        manager.start_watching().expect("watching");
        let mut on = (*manager.get()).clone();
        on.waf.enabled = true;
        on.waf.crs.enabled = true;
        on.waf.crs.entry = crs.join("main.conf").to_string_lossy().into_owned();
        store_within(&manager, on).await;

        // Renamed into place, as an install or an editor replaces a file: the
        // event every platform reports (macOS reports no close after write)
        let replace = |text: &str| {
            let tmp = crs.join(".exclusions.tmp");
            std::fs::write(&tmp, text).unwrap();
            std::fs::rename(
                &tmp,
                crs.join("REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"),
            )
            .unwrap();
        };
        replace("# 1\n");
        let event = tokio::time::timeout(std::time::Duration::from_secs(10), events.recv())
            .await
            .expect("a CRS file replaced after the reload turned CRS on reloads");
        assert!(matches!(event, Some(ConfigReloadEvent::ConfigReloaded(_))));

        let mut off = (*manager.get()).clone();
        off.waf.crs.enabled = false;
        store_within(&manager, off).await;
        while events.try_recv().is_ok() {}
        replace("# 2\n");
        let quiet = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv()).await;
        assert!(
            quiet.is_err(),
            "CRS turned off: its directory is no longer watched"
        );
        manager.stop_watching();
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Store `config` as a reload does, failing rather than hanging if it
    /// waits on the watcher's thread while that thread waits on it. On a
    /// thread of its own, not the runtime's blocking pool, whose shutdown
    /// would wait for a deadlocked task and hang the test instead.
    async fn store_within(manager: &Arc<ConfigManager>, config: ProxyConfig) {
        let manager = Arc::clone(manager);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            manager.store_config(Arc::new(config));
            let _ = done_tx.send(());
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), done_rx)
            .await
            .expect("a reload that moves the watch does not deadlock with the watcher")
            .unwrap();
    }

    /// Reloads that move the watch, while the watcher's thread is busy with
    /// the directory's events, never wait on each other: each such reload
    /// asks that thread to watch or unwatch, and that thread used to wait on
    /// the reload's lock and on a full reload channel.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reloads_that_move_the_watch_never_deadlock_with_its_events() {
        let base = std::env::temp_dir().join(format!("crs-watch-race-{}", std::process::id()));
        let etc = base.join("etc");
        let crs = base.join("crs");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&crs).unwrap();
        let file = etc.join("proxy.toml");
        std::fs::write(&file, "[waf]\nenabled = false\n").unwrap();
        std::fs::write(crs.join("main.conf"), "SecRuleEngine On\n").unwrap();
        // Nobody reads the reload events: a bounded channel filled up
        let (manager, _events) = ConfigManager::new(&file).await.expect("config loads");
        let manager = Arc::new(manager);
        manager.start_watching().expect("watching");
        /// Stops the writer however the test ends
        struct Stop(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Stop {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _stop_writer = Stop(Arc::clone(&stop));
        let writer = {
            let (crs, stop) = (crs.clone(), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let tmp = crs.join(".x.tmp");
                    std::fs::write(&tmp, format!("# {n}\n")).unwrap();
                    std::fs::rename(
                        &tmp,
                        crs.join("REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"),
                    )
                    .unwrap();
                    n += 1;
                }
            })
        };
        for round in 0..50 {
            let mut next = (*manager.get()).clone();
            next.waf.enabled = true;
            next.waf.crs.enabled = round % 2 == 0;
            next.waf.crs.entry = crs.join("main.conf").to_string_lossy().into_owned();
            store_within(&manager, next).await;
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
        manager.stop_watching();
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The watcher reloads for the CRS layer's files and its rules link,
    /// never for an editor's swap file beside them
    #[test]
    fn crs_files_are_the_conf_files_and_the_rules_link() {
        let dir = Path::new("/etc/pqcrypta/crs");
        assert!(is_crs_file(
            dir,
            &dir.join("REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf")
        ));
        assert!(is_crs_file(dir, &dir.join("rules")));
        assert!(!is_crs_file(dir, &dir.join(".main.conf.swp")));
        assert!(!is_crs_file(dir, &dir.join("main.conf~")));
        assert!(!is_crs_file(
            dir,
            Path::new("/etc/pqcrypta/proxy-config.conf")
        ));
    }
    use super::*;

    /// An allowed target splits at its port, a bracketed IPv6 literal without
    /// its brackets, and the allowlist matches it
    #[test]
    fn masque_targets_split_bracketed_ipv6() {
        assert_eq!(
            MasqueConfig::split_target("[2001:db8::1]:443"),
            Some(("2001:db8::1", "443"))
        );
        assert_eq!(
            MasqueConfig::split_target("[2001:db8::1]:*"),
            Some(("2001:db8::1", "*"))
        );
        assert_eq!(
            MasqueConfig::split_target("example.com:53"),
            Some(("example.com", "53"))
        );
        assert_eq!(MasqueConfig::split_target("*:443"), Some(("*", "443")));
        assert_eq!(MasqueConfig::split_target("[2001:db8::1]"), None);
        assert_eq!(MasqueConfig::split_target("no-port"), None);
        let masque = MasqueConfig {
            allowed_targets: vec!["[2001:db8::1]:443".into()],
            ..Default::default()
        };
        assert!(masque.is_target_allowed("2001:db8::1", 443));
        assert!(!masque.is_target_allowed("2001:db8::1", 80));
    }

    /// Every listed setting names a real key: a typo would be a setting that
    /// silently never reports its change.
    #[test]
    fn restart_bound_settings_name_real_keys() {
        let config = serde_json::to_value(ProxyConfig::default()).unwrap();
        for path in RESTART_BOUND_SETTINGS {
            assert!(
                path.split('.').try_fold(&config, |v, k| v.get(k)).is_some(),
                "{path} is not a key of the configuration"
            );
        }
    }

    #[test]
    fn only_a_finished_write_reloads() {
        use notify::event::{
            AccessKind, AccessMode, CreateKind, DataChange, ModifyKind, RenameMode,
        };
        use notify::EventKind;
        // A writer closing the file, a file renamed onto it
        assert!(super::is_finished_write(&EventKind::Access(
            AccessKind::Close(AccessMode::Write)
        )));
        assert!(super::is_finished_write(&EventKind::Modify(
            ModifyKind::Name(RenameMode::To)
        )));
        assert!(super::is_finished_write(&EventKind::Modify(
            ModifyKind::Name(RenameMode::Both)
        )));
        // Part way through a write: the truncation, each write, a file just
        // created; and the file renamed away
        assert!(!super::is_finished_write(&EventKind::Modify(
            ModifyKind::Data(DataChange::Any)
        )));
        assert!(!super::is_finished_write(&EventKind::Modify(
            ModifyKind::Any
        )));
        assert!(!super::is_finished_write(&EventKind::Create(
            CreateKind::File
        )));
        assert!(!super::is_finished_write(&EventKind::Modify(
            ModifyKind::Name(RenameMode::From)
        )));
    }

    #[test]
    fn only_an_owner_or_mode_change_is_an_access_change() {
        use notify::event::{AccessKind, AccessMode, DataChange, MetadataKind, ModifyKind};
        use notify::EventKind;
        for kind in [
            MetadataKind::Ownership,
            MetadataKind::Permissions,
            MetadataKind::Any,
        ] {
            assert!(super::is_access_change(&EventKind::Modify(
                ModifyKind::Metadata(kind)
            )));
        }
        // Times and the file's contents say nothing about who may read it
        assert!(!super::is_access_change(&EventKind::Modify(
            ModifyKind::Metadata(MetadataKind::WriteTime)
        )));
        assert!(!super::is_access_change(&EventKind::Modify(
            ModifyKind::Data(DataChange::Any)
        )));
        assert!(!super::is_access_change(&EventKind::Access(
            AccessKind::Close(AccessMode::Write)
        )));
    }

    /// install(1)'s order: the file put in place while nobody may read it,
    /// then given its mode. The reload its arrival sets off fails; the mode
    /// change reloads it. Put in place by a rename, the event every platform
    /// reports (macOS reports no close after write; on Linux install(1)'s own
    /// close is reported the same way). Root reads any file, so as root the
    /// first reload succeeds and there is nothing to retry: the case is only
    /// reachable unprivileged, as CI runs.
    #[tokio::test]
    async fn a_reload_that_could_not_read_the_file_is_retried_when_it_becomes_readable() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("pqcrypta-reread-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("proxy.toml");
        std::fs::write(&file, "[waf]\nenabled = false\n").unwrap();
        let (manager, mut events) = ConfigManager::new(&file).await.expect("config loads");
        manager.start_watching().expect("watching");

        let staged = dir.join(".proxy.toml.new");
        std::fs::write(&staged, "[waf]\nenabled = true\n").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o200)).unwrap();
        std::fs::rename(&staged, &file).unwrap();
        let first = tokio::time::timeout(std::time::Duration::from_secs(10), events.recv())
            .await
            .expect("the file renamed into place reloads");
        assert!(
            matches!(first, Some(ConfigReloadEvent::ReloadFailed(_))),
            "a file nobody may read does not load"
        );
        // A rename is reported more than once (inotify: the target moved to,
        // then the pair of paths): each fails the same way. Let them all land
        // before the mode changes, so the reload that follows is the retry's.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        while let Ok(event) = events.try_recv() {
            assert!(
                matches!(event, ConfigReloadEvent::ReloadFailed(_)),
                "every reload of the unreadable file fails"
            );
        }

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let second = tokio::time::timeout(std::time::Duration::from_secs(10), events.recv())
            .await
            .expect("the mode change after a failed reload reloads");
        match second {
            Some(ConfigReloadEvent::ConfigReloaded(config)) => assert!(config.waf.enabled),
            other => panic!("expected the file to load once readable, got {other:?}"),
        }

        // With nothing failed, a mode change is not a reload. Asserted where
        // inotify reports it alone: FSEvents may carry an item's earlier flags
        // (renamed) with a later change, which reads as a finished write
        #[cfg(target_os = "linux")]
        {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            let quiet =
                tokio::time::timeout(std::time::Duration::from_secs(2), events.recv()).await;
            assert!(
                quiet.is_err(),
                "a mode change with no failed reload reloads nothing"
            );
        }
        manager.stop_watching();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_empty_config_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("pqcrypta-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("proxy-config.toml");
        std::fs::write(&path, "\n  \n").unwrap();
        let err = super::ConfigManager::load_config(&path).unwrap_err();
        assert!(err.to_string().contains("is empty"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_reload_names_the_restart_bound_settings_it_changed() {
        let old = ProxyConfig::default();
        let mut new = old.clone();
        assert_eq!(restart_bound_changes(&old, &new), Vec::<&str>::new());
        new.server.udp_port = old.server.udp_port.wrapping_add(1);
        new.admin.port = old.admin.port.wrapping_add(1);
        // Applied live, so not reported.
        new.waf.anomaly_threshold = old.waf.anomaly_threshold + 1;
        new.security.blocked_ips.push("192.0.2.7".into());
        assert_eq!(
            restart_bound_changes(&old, &new),
            vec!["server.udp_port", "admin.port"]
        );
    }

    #[test]
    fn test_default_config() {
        let config = ProxyConfig::default();
        // Verify defaults exist and are sensible - actual values come from config
        assert!(config.server.udp_port > 0);
        assert!(config.admin.port > 0);
        assert!(config.pqc.enabled);
    }

    /// An address a public CA can certify passes; the special-purpose ranges
    /// the CA refuses are refused at load.
    #[test]
    fn acme_addresses_must_be_globally_routable() {
        for ok in [
            "1.1.1.1",
            "66.179.95.51",
            "2606:4700:4700::1111",
            "2607:f1c0:f064:5800::1",
        ] {
            assert!(validate_acme_ip(ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for refused in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
            "100::1",
            "2001:db8::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(
                validate_acme_ip(refused.parse().unwrap()).is_err(),
                "{refused}"
            );
        }
    }

    /// Addresses belong to a configured domain's certificate: addresses for
    /// a domain never ordered, or a private address, fail the load.
    #[test]
    fn acme_ip_addresses_need_their_domain_and_a_public_address() {
        let config: ProxyConfig = toml::from_str(
            r#"
            [acme]
            enabled = true
            domains = ["ns1.example.com"]
            ip_addresses = { "NS1.example.com" = ["1.1.1.1", "2606:4700:4700::1111"] }
            "#,
        )
        .unwrap();
        assert_eq!(config.acme.ip_profile, "shortlived");
        assert_eq!(
            config.acme.ip_addresses_for("ns1.example.com"),
            vec![
                "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse().unwrap()
            ]
        );
        assert_eq!(
            config.acme.ip_addresses_for("other.example.com"),
            Vec::<std::net::IpAddr>::new()
        );
        validate_acme(&config.acme).unwrap();

        let mut unordered = config.clone();
        unordered.acme.domains = vec!["ns2.example.com".into()];
        let err = validate_acme(&unordered.acme).unwrap_err().to_string();
        assert!(err.contains("not in acme.domains"), "{err}");

        let mut private = config;
        private
            .acme
            .ip_addresses
            .insert("ns1.example.com".into(), vec!["10.0.0.1".parse().unwrap()]);
        let err = validate_acme(&private.acme).unwrap_err().to_string();
        assert!(err.contains("not a globally routable address"), "{err}");
    }

    /// A wildcard is the whole left-most label, and only a DNS challenge can
    /// validate one, so it needs the DNS UPDATE settings.
    #[test]
    fn acme_wildcards_are_one_label_and_need_dns_update() {
        assert!(validate_acme_domain("*.conformance.example.org").is_ok());
        for bad in [
            "*example.org",
            "a.*.example.org",
            "**.example.org",
            "*.*.example.org",
        ] {
            assert!(validate_acme_domain(bad).is_err(), "{bad}");
        }

        let config: ProxyConfig = toml::from_str(
            r#"
            [acme]
            enabled = true
            domains = ["conformance.example.org", "*.conformance.example.org"]
            "#,
        )
        .unwrap();
        let err = validate_acme(&config.acme).unwrap_err().to_string();
        assert!(err.contains("only a DNS challenge"), "{err}");
    }

    #[test]
    fn headers_override_refuses_a_snake_case_managed_header() {
        let mut config = ProxyConfig::default();
        let mut r = route(None, Some("/grafana"), None, None, 3);
        r.headers_override
            .insert("cross_origin_embedder_policy".into(), "unsafe-none".into());
        config.routes.push(r);
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("cross-origin-embedder-policy"), "{err}");

        // The header name itself is accepted, and so is an unmanaged underscore.
        let mut r = route(None, Some("/grafana"), None, None, 3);
        r.headers_override
            .insert("cross-origin-embedder-policy".into(), "unsafe-none".into());
        r.headers_override.insert("x_custom".into(), "1".into());
        config.routes = vec![r];
        if let Err(e) = config.validate() {
            assert!(!e.to_string().contains("headers_override"), "{e}");
        }
    }

    /// `--validate` (and a reload) refuses a configuration whose CRS rule set
    /// does not load: a directive the parser refuses, or no entry file. One
    /// that loads is not refused for its CRS.
    #[test]
    fn a_crs_that_does_not_load_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("main.conf");
        let mut config = ProxyConfig::default();
        config.waf.enabled = true;
        config.waf.crs.enabled = true;
        config.waf.crs.mode = "detect".into();
        config.waf.crs.entry = entry.to_str().unwrap().into();
        std::fs::write(&entry, "SecRuleEngine On\nSecArgumentsLimit many\n").unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("waf.crs.entry") && err.contains("SecArgumentsLimit"),
            "{err}"
        );
        config.waf.crs.entry = dir.path().join("absent.conf").to_str().unwrap().into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("waf.crs.entry"), "{err}");
        config.waf.crs.entry = entry.to_str().unwrap().into();
        std::fs::write(
            &entry,
            "SecRuleEngine On\nSecRule REQUEST_HEADERS:User-Agent \"@contains nikto\" \"id:913100,phase:1,deny,status:403\"\n",
        )
        .unwrap();
        if let Err(e) = config.validate() {
            assert!(!e.to_string().contains("waf.crs"), "{e}");
        }
    }

    #[test]
    fn set_cookie_policy_matches_attributes_by_name() {
        let mut r = route(None, Some("/"), None, None, 1);
        assert_eq!(r.rewrite_set_cookie("a=1"), None, "no policy, no change");

        r.enforce_cookie_security = true;
        // A cookie NAMED securetoken does not carry the Secure attribute.
        assert_eq!(
            r.rewrite_set_cookie("securetoken=1; Path=/").as_deref(),
            Some("securetoken=1; Path=/; HttpOnly; Secure")
        );
        assert_eq!(r.rewrite_set_cookie("a=1; Secure; HttpOnly"), None);

        r.enforce_cookie_security = false;
        r.set_cookie_domain = Some("example.test".into());
        assert_eq!(
            r.rewrite_set_cookie("sid=x; Path=/").as_deref(),
            Some("sid=x; Path=/; Domain=example.test")
        );
        // Idempotent, so a cached, already-rewritten header is left alone.
        assert_eq!(
            r.rewrite_set_cookie("sid=x; Path=/; Domain=example.test"),
            None
        );
    }

    #[test]
    fn ignored_keys_are_reported_with_their_path() {
        // The production defect: keys after an array-of-tables header belong
        // to its last entry, where nothing reads them.
        let (_, ignored) = parse_config_str(
            "[http3]\ncoalescing_enabled = true\n[[http3.preload_resources]]\nhost = \"a\"\npath = \"/\"\nhref = \"/x.css\"\nas_type = \"style\"\ncoalescing_max_wait_ms = 5\n[headers]\nstrict_transport_security = \"x\"\n",
        )
        .unwrap();
        assert!(
            ignored
                .iter()
                .any(|k| k == "http3.preload_resources.0.coalescing_max_wait_ms"),
            "{ignored:?}"
        );
        assert!(
            ignored
                .iter()
                .any(|k| k == "headers.strict_transport_security"),
            "{ignored:?}"
        );
        let (_, clean) = parse_config_str("[headers]\nhsts = \"x\"\n").unwrap();
        assert!(clean.is_empty(), "{clean:?}");
    }

    /// A section read alone is the section the whole file gives.
    ///
    /// It reads no other section's secret: the admin client runs where the
    /// MoQ publish key is not a credential it was given.
    #[test]
    fn a_section_alone_matches_the_whole_file_and_reads_only_its_own_secrets() {
        let file = "[admin]\nenabled = true\nport = 9443\nauth_token = \"an-admin-token-long-enough-for-the-floor-0123456789\"\n\
                    [moq]\nenabled = true\ncache_mb = 64\npublish_key = \"a-publish-key\"\n";
        let (whole, _) = parse_config_str(file).unwrap();
        let admin: AdminConfig = parse_config_section(file, "admin").unwrap();
        let moq: MoqConfig = parse_config_section(file, "moq").unwrap();
        fn value<T: Serialize>(v: &T) -> toml::Value {
            toml::Value::try_from(v).unwrap()
        }
        assert_eq!(value(&admin), value(&whole.admin));
        assert_eq!(value(&moq), value(&whole.moq));
        // An absent section is the default one
        let absent: MoqConfig = parse_config_section("[admin]\nenabled = true\n", "moq").unwrap();
        assert_eq!(value(&absent), value(&MoqConfig::default()));
        // Another section's credential that cannot be read refuses the whole
        // file, and not the section that does not name it
        let dir = tempfile::tempdir().unwrap();
        let unreadable = file.replace(
            "publish_key = \"a-publish-key\"",
            &format!(
                "publish_key = {{ file = {:?} }}",
                dir.path().join("absent").display().to_string()
            ),
        );
        assert!(parse_config_str(&unreadable).is_err());
        let admin: AdminConfig = parse_config_section(&unreadable, "admin").unwrap();
        assert_eq!(value(&admin), value(&whole.admin));
        assert!(parse_config_section::<MoqConfig>(&unreadable, "moq").is_err());
        assert!(parse_config_section::<MoqConfig>("moq = 3\n", "moq").is_err());
    }

    /// Signing secrets are held to the admin token's floor: a secret one
    /// character short is refused, at the admin API and on a route, and one
    /// of the full length is not refused for its length.
    #[test]
    fn short_signing_secrets_are_refused() {
        let mut c = ProxyConfig::default();
        c.admin.enabled = true;
        c.admin.hmac_secret = Some("s".repeat(MIN_SECRET_CHARS - 1));
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("admin.hmac_secret is too short"), "{err}");
        c.admin.hmac_secret = Some("s".repeat(MIN_SECRET_CHARS));
        if let Err(e) = c.validate() {
            assert!(!e.to_string().contains("hmac_secret"), "{e}");
        }

        let mut r = route(None, Some("/signed"), None, None, 1);
        r.security = Some(RouteSecurityPolicy {
            hmac_secret: Some("s".repeat(MIN_SECRET_CHARS - 1)),
            ..RouteSecurityPolicy::default()
        });
        c.routes.push(r);
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("security.hmac_secret is too short"), "{err}");
    }

    /// Zero-trust mode's constraints are the configuration's: a pool's
    /// plaintext server breaks them as a backend's does
    #[test]
    fn zero_trust_holds_pools_to_it_too() {
        let mut c: ProxyConfig = toml::from_str(
            "[security]\nzero_trust_mode = true\ntrust_loopback = false\n\n\
             [tls]\nrequire_client_cert = true\n\n\
             [admin]\nrequire_mtls = true\n\n[backend_pools.p]\nname = \"p\"\n\
             [[backend_pools.p.servers]]\naddress = \"10.0.0.2:8080\"\ntls_mode = \"terminate\"\n",
        )
        .expect("a configuration");
        let err = c.validate_zero_trust().unwrap_err().to_string();
        assert!(err.contains("pool 'p' server '10.0.0.2:8080'"), "{err}");
        c.backend_pools.get_mut("p").unwrap().servers[0].tls_mode = TlsMode::Reencrypt;
        assert!(c.validate_zero_trust().is_ok());
    }

    /// Each of the configuration's refusals, from a configuration that is
    /// otherwise valid: what is wrong with it is named in the error
    #[test]
    fn what_a_configuration_cannot_mean_is_refused_by_name() {
        const BASE: &str = "[backends.app]\nname = \"app\"\ntype = \"http1\"\n\
             address = \"127.0.0.1:8080\"\n\n[[routes]]\nname = \"app\"\n\
             host = \"example.test\"\nbackend = \"app\"\n";
        let config = |top: &str, rest: &str| -> ProxyConfig {
            toml::from_str(&format!("{top}\n{BASE}\n{rest}")).expect("parses")
        };
        config("version = 1", "")
            .validate()
            .expect("the base is valid");
        let cases: &[(&str, &str, &str)] = &[
            ("version = 99", "", "newer than this binary"),
            (
                "",
                "[server]\nrequest_id_header = \"bad header\"\n",
                "request_id_header",
            ),
            ("", "[waf.crs]\nmode = \"maybe\"\n", "crs"),
            (
                "",
                "[load_balancer]\ndefault_algorithm = \"dice\"\n",
                "default_algorithm",
            ),
            (
                "",
                "[backend_pools.p]\nname = \"p\"\nalgorithm = \"dice\"\n\
                 [[backend_pools.p.servers]]\naddress = \"127.0.0.1:1\"\n",
                "algorithm",
            ),
            ("", "[tls]\nrequire_client_cert = true\n", "ca_cert_path"),
            (
                "",
                "[[routes]]\nname = \"private\"\nhost = \"private.test\"\nbackend = \"app\"\n\
                 [routes.security]\nmtls_required = true\n",
                "private",
            ),
            (
                "",
                "[pqc]\ndowngrade_action = \"shrug\"\n",
                "downgrade_action",
            ),
            ("", "[pqc]\nmin_security_level = 2\n", "min_security_level"),
            (
                "",
                "[pqc]\nadditional_kems = [\"not-a-kem\"]\n",
                "not-a-kem",
            ),
            (
                "",
                "[pqc]\npreferred_kem = \"mlkem768\"\nmin_security_level = 5\n",
                "below pqc.min_security_level",
            ),
            ("", "[admin]\nrequire_mtls = true\n", "require_mtls"),
            (
                "",
                "[masque]\nallowed_clients = [\"not an address!\"]\n",
                "masque",
            ),
            (
                "",
                "[[routes]]\nname = \"signed\"\nhost = \"signed.test\"\nbackend = \"app\"\n\
                 [routes.security]\nhmac_secret = \"short\"\n",
                "hmac_secret is too short",
            ),
            (
                "",
                "[[routes]]\nname = \"away\"\nhost = \"away.test\"\nbackend = \"app\"\n\
                 redirect = \"https://elsewhere.example/\"\n",
                "relative path",
            ),
            (
                "",
                "[[routes]]\nname = \"orphan\"\nhost = \"orphan.test\"\nbackend = \"nowhere\"\n",
                "orphan",
            ),
            (
                "",
                "[[routes]]\nname = \"rx\"\nhost = \"rx.test\"\nbackend = \"app\"\n\
                 path_regex = \"^/(unclosed\"\n",
                "path_regex",
            ),
            (
                "",
                "[[routes]]\nname = \"cors\"\nhost = \"cors.test\"\nbackend = \"app\"\n\
                 [routes.cors]\nallow_origin = \"*\"\nallow_credentials = true\n",
                "allow_credentials",
            ),
            (
                "",
                "[advanced_rate_limiting.route_limits.nobody]\n",
                "no route is named",
            ),
        ];
        for (top, rest, named) in cases {
            let err = match config(top, rest).validate() {
                Ok(()) => panic!("accepted: {top} {rest}"),
                Err(e) => format!("{e:#}"),
            };
            assert!(err.contains(named), "{rest}: {err}");
        }
    }

    /// Zero trust extends to loopback: a configuration that trusts it is
    /// refused, and loopback is trusted unless it says otherwise
    #[test]
    fn zero_trust_refuses_a_trusted_loopback() {
        assert!(ProxyConfig::default().security.trust_loopback);
        let mut c: ProxyConfig = toml::from_str(
            "[security]\nzero_trust_mode = true\n\n[tls]\nrequire_client_cert = true\n\n\
             [admin]\nrequire_mtls = true\n",
        )
        .expect("a configuration");
        let err = c.validate_zero_trust().unwrap_err().to_string();
        assert!(
            err.contains("security.trust_loopback must be false"),
            "{err}"
        );
        c.security.trust_loopback = false;
        assert!(c.validate_zero_trust().is_ok());
    }

    /// An overlay merges over a whole configuration, its routes, WAF and
    /// tracing included: the values it names win, and the rest is the base
    #[test]
    fn an_overlay_merges_over_a_whole_configuration() {
        let example = include_str!("../config/example-config.toml");
        let (base, _) = parse_config_str(example).expect("the example parses");
        let overlay = "[server]\nudp_port = 4433\n\n[waf]\nenabled = false\n";
        let merged =
            overlay_config_str(&base, overlay, Path::new("config.test.toml")).expect("merged");
        assert_eq!(merged.server.udp_port, 4433);
        assert!(!merged.waf.enabled);
        assert_eq!(merged.routes.len(), base.routes.len());
        assert_eq!(merged.backends.len(), base.backends.len());
        assert_eq!(merged.tls.cert_path, base.tls.cert_path);
    }

    /// Under require_mtls a client certificate is the credential: an admin
    /// API open beyond loopback needs no bearer token, and one without
    /// either is still refused
    #[test]
    fn a_client_certificate_is_an_admin_credential() {
        let mut c = ProxyConfig::default();
        c.admin.enabled = true;
        c.admin.allowed_ips = vec!["10.0.0.5".into()];
        c.admin.hmac_secret = Some("s".repeat(MIN_SECRET_CHARS));
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("`auth_token` must be configured"), "{err}");
        c.admin.require_mtls = true;
        c.admin.client_ca_path = Some("/etc/pqcrypta/admin-ca.pem".into());
        if let Err(e) = c.validate() {
            assert!(!e.to_string().contains("auth_token"), "{e}");
        }
    }

    /// The metrics token is held to the token floor and must not be the admin
    /// token, which would then read the metrics unsigned.
    #[test]
    fn the_metrics_token_is_long_and_its_own() {
        let mut c = ProxyConfig::default();
        c.admin.enabled = true;
        c.admin.auth_token = Some("a".repeat(MIN_SECRET_CHARS));
        c.admin.metrics_token = Some("m".repeat(MIN_SECRET_CHARS - 1));
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("admin.metrics_token is too short"), "{err}");
        c.admin.metrics_token = c.admin.auth_token.clone();
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("admin.metrics_token is admin.auth_token"),
            "{err}"
        );
        c.admin.metrics_token = Some("m".repeat(MIN_SECRET_CHARS));
        if let Err(e) = c.validate() {
            assert!(!e.to_string().contains("metrics_token"), "{e}");
        }
    }

    /// A WebTransport route forwards with its `stream_to_method`, POST when it
    /// names none, and a method without defined request content is refused.
    #[test]
    fn stream_to_method_is_used_and_validated() {
        let mut r = route(None, Some("/wt"), None, None, 1);
        assert_eq!(r.stream_method(), http::Method::POST);
        r.stream_to_method = Some("PUT".into());
        assert_eq!(r.stream_method(), http::Method::PUT);

        let mut c = ProxyConfig::default();
        r.stream_to_method = Some("GET".into());
        c.routes.push(r);
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("stream_to_method"), "{err}");
    }

    /// Fingerprint allowlists hold fingerprints: an entry that is not one is
    /// refused at load, where it would otherwise lock every client out.
    #[test]
    fn fingerprint_allowlist_entries_are_checked() {
        assert!(is_ja3("0123456789abcdef0123456789abcdef"));
        assert!(!is_ja3("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_ja3("abc123..."));
        assert!(is_ja4("t13d1516h2_8daaf6152771_02713d6af862"));
        assert!(is_ja4("q13d0310h3_55b375c5d22e_cd85d2d88918"));
        assert!(!is_ja4("t13d1516h2_8daaf6152771"));
        assert!(!is_ja4("x13d1516h2_8daaf6152771_02713d6af862"));
        assert!(!is_ja4("t13d1516h2_8DAAF6152771_02713d6af862"));

        let mut c = ProxyConfig::default();
        let mut r = route(None, Some("/fp"), None, None, 1);
        r.security = Some(RouteSecurityPolicy {
            allowed_ja4: Some(vec!["t13d1516h2_8daaf6152771".into()]),
            ..RouteSecurityPolicy::default()
        });
        c.routes.push(r);
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("security.allowed_ja4"), "{err}");
    }

    /// A ticket lifetime is 1 to 604800 seconds (RFC 8446 section 4.6.1); the
    /// ticket key rolls on it, so a value outside that is refused at load.
    #[test]
    fn session_ticket_lifetimes_are_held_to_rfc_8446() {
        let mut c = ProxyConfig::default();
        c.tls.pqc_session_tickets = true;
        for refused in [0, 604_801] {
            c.tls.session_ticket_lifetime_secs = refused;
            let err = c.validate().unwrap_err().to_string();
            assert!(err.contains("session_ticket_lifetime_secs"), "{err}");
        }
        for accepted in [1, 43_200, 604_800] {
            c.tls.session_ticket_lifetime_secs = accepted;
            if let Err(e) = c.validate() {
                assert!(
                    !e.to_string().contains("session_ticket_lifetime_secs"),
                    "{e}"
                );
            }
        }
    }

    /// `pqc.provider` chooses the TCP library: rustls takes OpenSSL off TCP,
    /// OpenSSL keeps ECH offers for itself, and a value outside the three
    /// fails the load rather than meaning "auto".
    #[test]
    fn pqc_provider_chooses_the_tcp_library() {
        let parse = |v: &str| toml::from_str::<PqcConfig>(&format!("provider = {v:?}"));
        assert_eq!(parse("auto").unwrap().provider, PqcProvider::Auto);
        assert_eq!(parse("rustls").unwrap().provider, PqcProvider::Rustls);
        assert_eq!(parse("openssl").unwrap().provider, PqcProvider::OpenSsl);
        assert!(parse("openssl3.5").is_err());
        assert_eq!(PqcConfig::default().provider, PqcProvider::Auto);

        assert!(PqcProvider::Auto.openssl_serves_tcp(true));
        assert!(PqcProvider::OpenSsl.openssl_serves_tcp(true));
        assert!(!PqcProvider::Rustls.openssl_serves_tcp(true));
        assert!(!PqcProvider::Auto.openssl_serves_tcp(false));
        assert!(PqcProvider::Auto.ech_to_rustls());
        assert!(!PqcProvider::OpenSsl.ech_to_rustls());
        for p in [PqcProvider::Auto, PqcProvider::Rustls, PqcProvider::OpenSsl] {
            assert_eq!(parse(p.name()).unwrap().provider, p);
        }
    }

    #[test]
    fn redirect_status_is_validated() {
        let mut c = ProxyConfig::default();
        c.http_redirect.redirect_status = 200;
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("redirect_status"));
        c.http_redirect.redirect_status = 301;
        if let Err(e) = c.validate() {
            assert!(!e.to_string().contains("redirect_status"), "{e}");
        }
    }

    /// A route redirects to a path on its own host, or to an https URL on a
    /// host `server.redirect_hosts` names; no other absolute target loads.
    #[test]
    fn a_redirect_names_a_path_or_a_listed_host() {
        let with = |target: &str, hosts: &[&str]| {
            let mut c = ProxyConfig::default();
            c.server.redirect_hosts = hosts.iter().map(|h| (*h).to_string()).collect();
            let mut r: RouteConfig =
                serde_json::from_str(r#"{"backend":""}"#).expect("minimal route");
            r.name = Some("ns-root".into());
            r.path_exact = Some("/".into());
            r.redirect = Some(target.into());
            c.routes = vec![r];
            match c.validate() {
                Ok(()) => true,
                Err(e) => !e.to_string().contains("ns-root"),
            }
        };
        assert!(with("/dns/", &[]));
        assert!(with("https://pqcrypta.com/dns/", &["pqcrypta.com"]));
        assert!(with("https://PQCRYPTA.com", &["pqcrypta.com"]));
        assert!(!with("https://pqcrypta.com/dns/", &[]));
        assert!(!with("https://evil.example/", &["pqcrypta.com"]));
        assert!(!with("http://pqcrypta.com/dns/", &["pqcrypta.com"]));
        assert!(!with("https://user@pqcrypta.com/", &["pqcrypta.com"]));
        assert!(!with("https://pqcrypta.com:8443/", &["pqcrypta.com"]));
        assert!(!with(
            "https://pqcrypta.com//evil.example/",
            &["pqcrypta.com"]
        ));
        assert!(!with("//pqcrypta.com/dns/", &["pqcrypta.com"]));
    }

    /// Build a route carrying just the matching fields under test.
    fn route(
        host: Option<&str>,
        prefix: Option<&str>,
        exact: Option<&str>,
        rx: Option<&str>,
        priority: i32,
    ) -> RouteConfig {
        let mut r: RouteConfig = serde_json::from_str(r#"{"backend":"b"}"#).expect("minimal route");
        r.host = host.map(String::from);
        r.path_prefix = prefix.map(String::from);
        r.path_exact = exact.map(String::from);
        r.path_regex = rx.map(String::from);
        r.priority = priority;
        r
    }

    fn config_with(routes: Vec<RouteConfig>) -> ProxyConfig {
        ProxyConfig {
            routes,
            ..Default::default()
        }
    }

    #[test]
    fn path_prefix_matches_case_insensitively_without_allocating() {
        let c = config_with(vec![route(None, Some("/API"), None, None, 1)]);
        assert!(c.find_route(None, "/api/v1/thing", false).is_some());
        assert!(c.find_route(None, "/ApI/v1", false).is_some());
        assert!(c.find_route(None, "/other", false).is_none());
    }

    #[test]
    fn the_port_is_removed_from_names_and_bracketed_ipv6_literals() {
        assert_eq!(host_without_port("example.com"), "example.com");
        assert_eq!(host_without_port("example.com:8443"), "example.com");
        assert_eq!(host_without_port("66.179.95.51:443"), "66.179.95.51");
        assert_eq!(host_without_port("[2001:db8::1]"), "[2001:db8::1]");
        assert_eq!(host_without_port("[2001:db8::1]:443"), "[2001:db8::1]");
        assert_eq!(host_without_port("[::1]"), "[::1]");
        assert_eq!(host_without_port("[2001:db8::]"), "[2001:db8::]");
        // The HTTP/3 and HTTP/2 paths take the host from the URI's authority,
        // which keeps the brackets: route hosts are written the same way.
        let uri: http::Uri = "https://[2001:db8::1]:443/dns-query".parse().unwrap();
        assert_eq!(uri.host(), Some("[2001:db8::1]"));
    }

    #[test]
    fn an_ipv6_literal_host_finds_its_route() {
        let c = config_with(vec![route(
            Some("[2001:db8::1]"),
            None,
            Some("/dns-query"),
            None,
            1,
        )]);
        for host in ["[2001:db8::1]", "[2001:db8::1]:443"] {
            assert!(
                c.find_route(Some(host_without_port(host)), "/dns-query", false)
                    .is_some(),
                "{host}"
            );
        }
    }

    #[test]
    fn path_exact_matches_only_the_exact_path() {
        let c = config_with(vec![route(None, None, Some("/Health"), None, 1)]);
        assert!(c.find_route(None, "/health", false).is_some());
        assert!(c.find_route(None, "/HEALTH", false).is_some());
        assert!(
            c.find_route(None, "/health/sub", false).is_none(),
            "exact must not match a longer path"
        );
    }

    #[test]
    fn path_regex_matches_and_is_compiled_once() {
        let c = config_with(vec![route(None, None, None, Some(r"\.(woff2?|ttf)$"), 1)]);
        assert!(c.find_route(None, "/fonts/a.woff2", false).is_some());
        assert!(
            c.find_route(None, "/fonts/A.TTF", false).is_some(),
            "case-insensitive"
        );
        assert!(c.find_route(None, "/fonts/a.png", false).is_none());

        // The compiled regex is cached on the route rather than rebuilt: after a
        // match the slot is populated, which is what makes repeat requests cheap.
        assert!(
            c.routes[0].compiled_path_regex.get().is_some(),
            "regex should be compiled and cached after first use"
        );
    }

    #[test]
    fn an_uncompilable_regex_matches_nothing_rather_than_everything() {
        // Unbalanced bracket: it cannot compile. The route must then match no
        // path at all, never fall through to matching every path.
        let c = config_with(vec![route(None, None, None, Some("[unclosed"), 1)]);
        assert!(c.find_route(None, "/anything", false).is_none());
    }

    #[test]
    fn lowest_priority_wins_and_ties_keep_declaration_order() {
        let c = config_with(vec![
            route(None, Some("/"), None, None, 10),
            route(None, Some("/api"), None, None, 2),
            route(None, Some("/api"), None, None, 2),
        ]);
        let hit = c
            .find_route(None, "/api/x", false)
            .expect("a route matches");
        assert_eq!(hit.priority, 2);
        // Ties resolve to the first declared, as a stable sort would have.
        assert!(std::ptr::eq(hit, std::ptr::from_ref(&c.routes[1])));
    }

    #[test]
    fn wildcard_host_matches_subdomain_and_apex() {
        let c = config_with(vec![route(Some("*.example.com"), Some("/"), None, None, 1)]);
        assert!(c.find_route(Some("api.example.com"), "/x", false).is_some());
        assert!(
            c.find_route(Some("EXAMPLE.COM"), "/x", false).is_some(),
            "apex, any case"
        );
        assert!(c.find_route(Some("example.org"), "/x", false).is_none());
    }

    #[test]
    fn test_host_matching() {
        let config = ProxyConfig::default();

        assert!(config.host_matches("example.com", "example.com"));
        assert!(config.host_matches("*.example.com", "api.example.com"));
        assert!(config.host_matches("*.example.com", "example.com"));
        assert!(!config.host_matches("*.example.com", "other.com"));
    }

    #[test]
    fn test_config_parsing() {
        let toml_content = r#"
[server]
bind_address = "0.0.0.0"
udp_port = 4433

[tls]
cert_path = "/etc/pqcrypta/cert.pem"
key_path = "/etc/pqcrypta/key.pem"

[pqc]
enabled = true
provider = "openssl"

[admin]
enabled = true
port = 8081

[backends.php]
name = "php"
type = "unix"
address = "unix:/run/php-fpm.sock"

[[routes]]
name = "webtransport-to-php"
webtransport = true
backend = "php"
stream_to_method = "POST"
"#;

        let config: ProxyConfig = toml::from_str(toml_content).unwrap();
        assert_eq!(config.server.udp_port, 4433);
        assert!(config.pqc.enabled);
        assert_eq!(config.backends.len(), 1);
        assert_eq!(config.routes.len(), 1);
    }
}

#[cfg(test)]
mod listen_socket_tests {
    use super::*;
    use crate::inherited::Kind;

    fn has(sockets: &[ListenSocket], kind: Kind, addr: &str) -> bool {
        let addr: SocketAddr = addr.parse().unwrap();
        sockets.iter().any(|s| s.kind == kind && s.addr == addr)
    }

    /// The sockets the listeners bind, and only those: HTTP/3 is not on the
    /// WebTransport port, the redirect and the admin API follow their
    /// switches, and each conformance test has its port
    #[test]
    fn the_listen_sockets_are_the_listeners() {
        let mut c = ProxyConfig::default();
        c.server.bind_address = "[::]".into();
        c.server.enable_ipv6 = true;
        c.server.udp_port = 443;
        c.server.additional_ports = vec![4434, 4433];
        c.server.webtransport_port = 4433;
        c.http_redirect.enabled = true;
        c.http_redirect.port = 80;
        c.admin.enabled = true;
        c.admin.bind_address = "127.0.0.1".into();
        c.admin.port = 8082;
        let s = c.listen_sockets();
        for port in [443, 4434, 4433] {
            assert!(has(&s, Kind::Tcp, &format!("[::]:{port}")), "https {port}");
        }
        assert!(has(&s, Kind::Udp, "[::]:443") && has(&s, Kind::Udp, "[::]:4434"));
        assert_eq!(
            s.iter()
                .filter(|x| x.kind == Kind::Udp && x.addr.port() == 4433)
                .count(),
            1,
            "the WebTransport port once, for the WebTransport server"
        );
        assert!(has(&s, Kind::Tcp, "[::]:80"));
        assert!(has(&s, Kind::Tcp, "127.0.0.1:8082"));

        c.conformance.enabled = true;
        c.conformance.port_range = (4460, 4600);
        let tests = crate::conformance::catalog::CATALOG
            .iter()
            .filter(|t| t.port_offset.is_some())
            .count();
        let with = c.listen_sockets();
        assert_eq!(
            with.iter()
                .filter(|x| x.role.starts_with("conformance "))
                .count(),
            tests
        );

        c.server.enable_ipv6 = false;
        assert!(
            has(&c.listen_sockets(), Kind::Tcp, "0.0.0.0:443"),
            "enable_ipv6 applied"
        );
    }

    #[test]
    fn the_socket_unit_lists_every_socket() {
        let mut c = ProxyConfig::default();
        c.server.bind_address = "[::]".into();
        c.server.enable_ipv6 = true;
        let unit = c.socket_unit("/etc/pqcrypta/proxy-config.toml");
        for s in c.listen_sockets() {
            let directive = match s.kind {
                Kind::Tcp => "ListenStream",
                Kind::Udp => "ListenDatagram",
            };
            assert!(unit.contains(&format!("{directive}={}\n", s.addr)), "{s:?}");
        }
        assert!(unit.contains("Service=pqcrypta-proxy.service"));
        assert!(unit.contains("BindIPv6Only=both"));
        // The sockets outlive a restart of the service: PartOf= would stop the
        // socket unit with it and close them
        assert!(!unit.contains("PartOf="), "{unit}");
        assert!(unit.contains("After=network-pre.target\n"), "{unit}");
    }
}

#[cfg(test)]
mod pool_validation_tests {
    use super::*;

    fn pool(toml_src: &str) -> BackendPoolConfig {
        toml::from_str(toml_src).expect("pool config")
    }

    const POOL: &str = r#"
        name = "api"
        [canary]
        enabled = true
        ramp_percent = [10, 50]
        auto_promote = true
        [[servers]]
        address = "127.0.0.1:3013"
    "#;

    #[test]
    fn canary_settings_are_held_to_their_ranges() {
        assert!(validate_canary("api", &pool(POOL)).is_ok());
        for (from, to) in [
            ("ramp_percent = [10, 50]", "ramp_percent = [50, 10]"),
            ("ramp_percent = [10, 50]", "ramp_percent = [0, 50]"),
            ("ramp_percent = [10, 50]", "ramp_percent = [10, 101]"),
            ("ramp_percent = [10, 50]", "ramp_percent = []"),
            (
                "enabled = true",
                "enabled = true\nrollback_error_rate = 0.0",
            ),
            ("enabled = true", "enabled = true\nrollback_window_secs = 0"),
            (
                "enabled = true",
                "enabled = true\nrollback_ignored_statuses = [404]",
            ),
            ("enabled = true", "enabled = true\nramp_step_secs = 0"),
            ("enabled = true", "enabled = true\ncohort = \"client\""),
            ("enabled = true", "enabled = true\ncohort = \"header:\""),
        ] {
            let bad = POOL.replace(from, to);
            assert!(
                validate_canary("api", &pool(&bad)).is_err(),
                "{to} accepted"
            );
        }
    }

    #[test]
    fn a_canary_member_needs_the_pool_canary_enabled() {
        let marked = POOL.replace(
            "address = \"127.0.0.1:3013\"",
            "address = \"127.0.0.1:3013\"\ncanary = true",
        );
        assert!(validate_canary("api", &pool(&marked)).is_ok());
        let off = marked.replace("enabled = true", "enabled = false");
        assert!(validate_canary("api", &pool(&off)).is_err());
    }

    #[test]
    fn retry_on_names_only_known_conditions() {
        assert!(validate_retry_on(None).is_ok());
        assert!(validate_retry_on(Some(&["connect-failure".into(), "5XX".into()])).is_ok());
        assert!(validate_retry_on(Some(&["connect_failure".into()])).is_err());
    }
}
