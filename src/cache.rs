// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HTTP response cache (RFC 9111)
//!
//! - Cache-Control parsing (max-age, s-maxage, no-cache, no-store, private,
//!   public), `Expires` and `Pragma`
//! - ETag / If-None-Match and Last-Modified / If-Modified-Since
//! - `Vary`: only a response that varies on nothing the key leaves out is kept
//! - A store bounded by size, counting an entry's key and headers with its
//!   body, with S3-FIFO admission and eviction: a new entry starts in a small
//!   queue and reaches the main one only if it is asked for again, so a run of
//!   URLs each requested once passes through without displacing what is in use
//! - Expired entries are removed as they are met and by a periodic sweep
//!
//! The cache stores the response as the route produced it, before
//! compression. A listener consults it once a request has passed its route's
//! gates, and every outer layer (security headers, Alt-Svc, compression)
//! applies to a stored response as to a new one.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, trace};

// ============================================================================
// Configuration
// ============================================================================

/// Configuration for the shared response cache.
///
/// Add a `[cache]` section to `config.toml` to enable.  Cache is **disabled**
/// by default so that existing deployments are not affected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseCacheConfig {
    /// Enable response caching (default: false — must be opted in)
    pub enabled: bool,
    /// Maximum total cache size in MiB (default: 128)
    pub max_size_mb: usize,
    /// Default TTL in seconds when no Cache-Control directive is present (default: 60)
    pub default_ttl_secs: u64,
    /// Maximum response body size to cache in bytes (default: 2 MiB).
    /// Responses larger than this value are forwarded but never stored.
    pub max_body_size_bytes: usize,
    /// URL path prefixes that are never cached
    pub excluded_paths: Vec<String>,
    /// Hostnames that are never cached (exact match or subdomain suffix).
    /// Use this to exclude API subdomains whose backends do not set
    /// `Cache-Control: no-store`.  Example: `["api.example.com"]`
    pub excluded_hosts: Vec<String>,
    /// Do not cache responses that set cookies (default: true)
    pub no_cache_set_cookie: bool,
}

impl Default for ResponseCacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_size_mb: 128,
            default_ttl_secs: 60,
            max_body_size_bytes: 2 * 1024 * 1024,
            excluded_paths: vec![
                "/api/".to_string(),
                "/ws".to_string(),
                "/stream".to_string(),
                "/auth".to_string(),
                "/admin".to_string(),
            ],
            excluded_hosts: vec![],
            no_cache_set_cookie: true,
        }
    }
}

// ============================================================================
// Cache entry
// ============================================================================

struct CacheEntry {
    /// HTTP status code from backend
    status: u16,
    /// Response headers forwarded from the backend
    headers: Vec<(String, String)>,
    /// Response body bytes (uncompressed; compression is handled by outer middleware).
    /// `Bytes` rather than `Arc<Vec<u8>>` so serving a hit clones a refcount
    /// instead of copying the whole body.
    body: Bytes,
    /// ETag header value from backend (for If-None-Match comparison)
    etag: Option<String>,
    /// Last-Modified header value from backend (sent back on a 304)
    last_modified: Option<String>,
    /// That value as a time, for If-Modified-Since
    modified_at: Option<jiff::Timestamp>,
    /// Raw Cache-Control header from backend (forwarded on 304 responses)
    cache_control: Option<String>,
    /// When this entry was created (used to compute Age header)
    created_at: Instant,
    /// When this entry expires and must be evicted
    expires_at: Instant,
    /// The origin stated this response's freshness for a shared cache
    /// (`max-age`, `s-maxage`, `Expires` or `public`); otherwise it is kept
    /// for the default lifetime, and only for requests without credentials.
    explicit: bool,
    /// What the entry counts for against the cache's size
    cost: usize,
    /// Which insertion of its key this is; a queue slot names it, so a slot
    /// left behind by an entry since replaced or removed is recognised
    id: u64,
    /// Hits since eviction last considered it, to 3
    freq: AtomicU8,
    /// In the main queue rather than the small one
    in_main: AtomicBool,
}

/// What an entry costs beyond its strings: its place in the map and a queue.
const ENTRY_OVERHEAD: usize = 512;
/// What a stored header costs beyond its name and value.
const HEADER_OVERHEAD: usize = 48;
/// Keys remembered after leaving the small queue unrequested, as hashes.
const GHOST_MAX: usize = 100_000;
/// How often expired entries are swept out.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// The longest a response with an error status is kept on the default
/// lifetime (it was not stated to be cacheable, only allowed to be).
const NEGATIVE_TTL: Duration = Duration::from_secs(10);

impl CacheEntry {
    fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

/// The S3-FIFO queues, and the bytes each holds. A slot is a key and the id
/// of the entry it was pushed for.
#[derive(Default)]
struct Queues {
    small: VecDeque<(String, u64)>,
    main: VecDeque<(String, u64)>,
    small_bytes: usize,
    main_bytes: usize,
    ghost: VecDeque<u64>,
    ghost_set: HashSet<u64>,
}

impl Queues {
    /// Take `entry`'s cost off the queue it is in.
    fn forget(&mut self, entry: &CacheEntry) {
        if entry.in_main.load(Ordering::Relaxed) {
            self.main_bytes = self.main_bytes.saturating_sub(entry.cost);
        } else {
            self.small_bytes = self.small_bytes.saturating_sub(entry.cost);
        }
    }

    fn remember(&mut self, hash: u64) {
        if self.ghost_set.insert(hash) {
            self.ghost.push_back(hash);
        }
        while self.ghost.len() > GHOST_MAX {
            if let Some(old) = self.ghost.pop_front() {
                self.ghost_set.remove(&old);
            }
        }
    }
}

// ============================================================================
// Cache lookup result
// ============================================================================

/// The longest lifetime a response is kept for: 2^31 seconds, which RFC 9111
/// section 1.2.2 has a cache take for any delta-seconds it cannot represent.
const DELTA_SECONDS_MAX: u64 = 1 << 31;

/// Result of a cache lookup
pub enum CacheLookup {
    /// Cache hit — serve stored response
    Hit {
        status: u16,
        headers: Vec<(String, String)>,
        body: Bytes,
        /// Seconds elapsed since the entry was stored (for the `Age` header)
        age_secs: u64,
    },
    /// Conditional request — resource not modified, return 304
    NotModified {
        etag: Option<String>,
        last_modified: Option<String>,
        cache_control: Option<String>,
        age_secs: u64,
    },
    /// Cache miss — forward request to backend
    Miss,
}

// ============================================================================
// Cache-Control parser
// ============================================================================

#[derive(Default)]
struct CacheControlDirectives {
    no_store: bool,
    no_cache: bool,
    is_private: bool,
    is_public: bool,
    max_age: Option<u64>,
    s_maxage: Option<u64>,
}

impl CacheControlDirectives {
    /// Every `Cache-Control` field line of `headers` together.
    fn of(headers: &HeaderMap) -> Self {
        let mut d = Self::default();
        for value in headers.get_all(header::CACHE_CONTROL) {
            if let Ok(value) = value.to_str() {
                d.add(value);
            }
        }
        d
    }

    fn add(&mut self, header: &str) {
        for part in header.split(',') {
            let part = part.trim().to_lowercase();
            if part == "no-store" {
                self.no_store = true;
            } else if part == "no-cache" || part.starts_with("no-cache=") {
                self.no_cache = true;
            } else if part == "private" || part.starts_with("private=") {
                self.is_private = true;
            } else if part == "public" {
                self.is_public = true;
            } else if let Some(val) = part.strip_prefix("max-age=") {
                self.max_age = val.trim_matches('"').parse::<u64>().ok();
            } else if let Some(val) = part.strip_prefix("s-maxage=") {
                self.s_maxage = val.trim_matches('"').parse::<u64>().ok();
            }
        }
    }
}

/// An HTTP-date (RFC 9110 section 5.6.7) as a time. Senders write the
/// IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`); a recipient must also accept
/// the two obsolete forms, RFC 850's (`Sunday, 06-Nov-94 08:49:37 GMT`) and
/// asctime's (`Sun Nov  6 08:49:37 1994`). A weekday that is not its date's
/// makes it not a date.
fn http_date(value: &str) -> Option<jiff::Timestamp> {
    let value = value.trim();
    if let Ok(at) = jiff::fmt::rfc2822::DateTimeParser::new().parse_timestamp(value) {
        return Some(at);
    }
    let utc = |at: jiff::civil::DateTime| {
        at.to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .ok()
            .map(|at| at.timestamp())
    };
    if let Ok(at) = jiff::civil::DateTime::strptime("%a %b %e %H:%M:%S %Y", value) {
        return utc(at);
    }
    rfc850_date(value).and_then(utc)
}

/// RFC 850's form of an HTTP-date, its two-digit year read as RFC 9110 section
/// 5.6.7 says: a year more than 50 years ahead is the most recent past year
/// with those two digits.
fn rfc850_date(value: &str) -> Option<jiff::civil::DateTime> {
    let (weekday, rest) = value.split_once(", ")?;
    let (date, time) = rest.split_once(' ')?;
    let (day_month, yy) = date.rsplit_once('-')?;
    if yy.len() != 2 || !yy.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let yy: i32 = yy.parse().ok()?;
    let now = i32::from(
        jiff::Timestamp::now()
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .year(),
    );
    let mut year = now - now.rem_euclid(100) + yy;
    if year > now + 50 {
        year -= 100;
    }
    jiff::civil::DateTime::strptime(
        "%A, %d-%b-%Y %H:%M:%S GMT",
        format!("{weekday}, {day_month}-{year} {time}"),
    )
    .ok()
}

/// A request the cache may answer and keep the answer to
/// ([`ResponseCache::plan`]).
#[derive(Debug, Clone)]
pub struct CachePlan {
    /// The entry's key
    pub key: String,
    /// The request carries a cookie: only a response the origin stated to be
    /// cacheable is kept for it or served to it
    pub credentialed: bool,
    /// The client did not ask for a response fresh from the origin
    pub lookup: bool,
}

// ============================================================================
// Response cache
// ============================================================================

/// One step of eviction, from one of the two queues; false when it is empty.
type Evict = fn(&ResponseCache, &mut Queues) -> bool;

/// Shared, concurrent response cache.
///
/// Entries live in a `DashMap`, so a lookup takes no lock of the cache's own.
/// Everything that adds or removes an entry holds `queues`, taken before any
/// lock of the map.
pub struct ResponseCache {
    store: DashMap<String, CacheEntry>,
    queues: Mutex<Queues>,
    size_bytes: AtomicUsize,
    next_id: AtomicU64,
    /// Public config reference (read by the listeners)
    pub config: ResponseCacheConfig,
    /// Misses being fetched, by key: what identical requests wait on
    inflight: Arc<DashMap<String, InFlight>>,
    /// How misses are collapsed (`http3.coalescing_*`), as last configured
    collapse: parking_lot::RwLock<CollapseSettings>,
    /// Keys currently undergoing a single-flight `stale-while-revalidate` refresh.
    revalidating: Arc<DashMap<String, ()>>,
}

/// Response extension attached when a `stale-while-revalidate` hit should
/// trigger one background origin refresh.
#[derive(Clone, Copy, Debug)]
pub struct StaleWhileRevalidatePending;

/// A miss being fetched: the requests waiting on it watch `done`, which
/// closes when the fetch has stored its response or given up.
struct InFlight {
    done: tokio::sync::watch::Receiver<()>,
    waiting: Arc<AtomicUsize>,
}

/// How identical misses are collapsed onto one fetch (`[http3]`
/// `coalescing_enabled`, `coalescing_max_wait_ms`, `coalescing_max_subscribers`,
/// `coalescing_methods`, `coalescing_exclude_paths`).
#[derive(Debug, Clone)]
pub struct CollapseSettings {
    pub enabled: bool,
    /// How long a request waits for the fetch it joined
    pub wait: std::time::Duration,
    /// Requests that may wait on one fetch; one past them fetches for itself
    pub max_waiting: usize,
    /// Methods that wait (GET leads a fetch; HEAD only waits on one)
    pub methods: Vec<Method>,
    /// Path prefixes never collapsed
    pub exclude_paths: Vec<String>,
}

impl Default for CollapseSettings {
    fn default() -> Self {
        Self::of(&crate::config::Http3Config::default())
    }
}

impl CollapseSettings {
    pub fn of(config: &crate::config::Http3Config) -> Self {
        Self {
            enabled: config.coalescing_enabled,
            wait: std::time::Duration::from_millis(config.coalescing_max_wait_ms),
            max_waiting: config.coalescing_max_subscribers,
            methods: config
                .coalescing_methods
                .iter()
                .filter_map(|m| m.parse().ok())
                .collect(),
            exclude_paths: config.coalescing_exclude_paths.clone(),
        }
    }
}

/// The fetch of a miss, which identical requests wait on until this drops:
/// held until the response has been stored (or will not be).
pub struct Leading {
    inflight: Arc<DashMap<String, InFlight>>,
    key: String,
    _done: tokio::sync::watch::Sender<()>,
}

impl Drop for Leading {
    fn drop(&mut self) {
        // Out of the map first, so no request joins a fetch that has ended;
        // the sender drops after this and wakes every one that did.
        self.inflight.remove(&self.key);
    }
}

impl ResponseCache {
    /// Create a new cache with the given configuration.
    pub fn new(config: ResponseCacheConfig) -> Self {
        Self {
            store: DashMap::new(),
            queues: Mutex::new(Queues::default()),
            size_bytes: AtomicUsize::new(0),
            next_id: AtomicU64::new(0),
            config,
            inflight: Arc::new(DashMap::new()),
            collapse: parking_lot::RwLock::new(CollapseSettings::default()),
            revalidating: Arc::new(DashMap::new()),
        }
    }

    fn max_bytes(&self) -> usize {
        self.config.max_size_mb.saturating_mul(1024 * 1024)
    }

    fn key_hash(key: &str) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hasher);
        hasher.finish()
    }

    /// Build a cache key from the request method, host, and path (with query string).
    ///
    /// We do not include `Accept-Encoding` in the key because the cache stores
    /// uncompressed responses; the outer compression middleware re-encodes on
    /// every response, including cache hits.
    pub fn build_key(method: &str, host: &str, path_with_query: &str) -> String {
        format!(
            "{}|{}|{}",
            method.to_uppercase(),
            host.to_lowercase(),
            path_with_query
        )
    }

    /// Whether the cache may answer this request and keep its response, and
    /// under which key. `host` is lowercase without its port and `path` the
    /// canonical path: what the request is routed on.
    ///
    /// GET and HEAD only, a HEAD answered from the GET's entry. A range
    /// request goes to the backend (the cache keeps whole responses), and so
    /// does one carrying `Authorization` (RFC 9111 section 3.5) or asking not
    /// to be stored.
    pub fn plan(
        &self,
        method: &Method,
        headers: &HeaderMap,
        host: &str,
        path: &str,
        query: Option<&str>,
    ) -> Option<CachePlan> {
        if !self.config.enabled || !matches!(*method, Method::GET | Method::HEAD) {
            return None;
        }
        if headers.contains_key(header::RANGE) || headers.contains_key(header::AUTHORIZATION) {
            return None;
        }
        if self.is_excluded_path(path) || self.is_excluded_host(host) {
            return None;
        }
        let asked = CacheControlDirectives::of(headers);
        if asked.no_store {
            return None;
        }
        let pragma_no_cache = headers
            .get(header::PRAGMA)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("no-cache"));
        let key = match query {
            Some(q) => Self::build_key("GET", host, &format!("{path}?{q}")),
            None => Self::build_key("GET", host, path),
        };
        Some(CachePlan {
            key,
            credentialed: headers.contains_key(header::COOKIE),
            // RFC 9111 section 5.2.1: the client wants the origin's answer
            lookup: !(asked.no_cache || asked.max_age == Some(0) || pragma_no_cache),
        })
    }

    /// Apply `[http3]`'s collapse settings, at startup and on every reload.
    pub fn configure_collapse(&self, config: &crate::config::Http3Config) {
        *self.collapse.write() = CollapseSettings::of(config);
    }

    /// Look up `plan`'s response; on a miss, collapse identical requests onto
    /// one fetch. The first GET to miss leads: it fetches, and the returned
    /// [`Leading`] is held until its response has been stored. A request that
    /// misses while a fetch for the same key is under way waits for it (up to
    /// `coalescing_max_wait_ms`) and looks again, answered from the cache when
    /// the response could be kept, or fetching for itself when it could not.
    ///
    /// The key is the cache's own (host, path and query), and a request is
    /// answered from what was stored only by the cache's own rules (a request
    /// with a cookie only from an entry the origin stated to be cacheable), so
    /// no response reaches a request it would not have been served to from the
    /// cache anyway.
    pub async fn lookup(
        &self,
        plan: &CachePlan,
        method: &Method,
        path: &str,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
    ) -> (CacheLookup, Option<Leading>) {
        let (res, leading, _) = self
            .lookup_with_steering(plan, method, path, if_none_match, if_modified_since, None)
            .await;
        (res, leading)
    }

    async fn lookup_with_steering(
        &self,
        plan: &CachePlan,
        method: &Method,
        path: &str,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
        steering_wait: Option<Duration>,
    ) -> (CacheLookup, Option<Leading>, bool) {
        let first = self.get_for(
            &plan.key,
            plan.credentialed,
            if_none_match,
            if_modified_since,
        );
        if !matches!(first, CacheLookup::Miss) {
            return (first, None, false);
        }
        let settings = self.collapse.read().clone();
        let collapse_enabled = settings.enabled || steering_wait.is_some();
        let method_allowed = settings.methods.contains(method)
            || (steering_wait.is_some() && matches!(*method, Method::GET | Method::HEAD));
        if !collapse_enabled
            || !method_allowed
            || settings
                .exclude_paths
                .iter()
                .any(|p| path.starts_with(p.as_str()))
        {
            return (first, None, false);
        }
        let wait_duration = match steering_wait {
            Some(window) if settings.enabled => settings.wait.max(window),
            Some(window) => window,
            None => settings.wait,
        };
        let joined = match self.inflight.entry(plan.key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(fetch) => {
                let fetch = fetch.get();
                (fetch.waiting.load(Ordering::Relaxed) < settings.max_waiting)
                    .then(|| (fetch.done.clone(), Arc::clone(&fetch.waiting)))
            }
            dashmap::mapref::entry::Entry::Vacant(free) => {
                if *method != Method::GET {
                    // Only a GET's response is stored: a HEAD does not lead.
                    return (first, None, false);
                }
                let (done, watch) = tokio::sync::watch::channel(());
                free.insert(InFlight {
                    done: watch,
                    waiting: Arc::new(AtomicUsize::new(0)),
                });
                return (
                    first,
                    Some(Leading {
                        inflight: Arc::clone(&self.inflight),
                        key: plan.key.clone(),
                        _done: done,
                    }),
                    false,
                );
            }
        };
        let Some((mut done, waiting)) = joined else {
            return (first, None, false);
        };
        waiting.fetch_add(1, Ordering::Relaxed);
        // `changed` ends with the fetch: the sender goes when it does.
        let _ = tokio::time::timeout(wait_duration, done.changed()).await;
        waiting.fetch_sub(1, Ordering::Relaxed);
        (
            self.get_for(
                &plan.key,
                plan.credentialed,
                if_none_match,
                if_modified_since,
            ),
            None,
            true,
        )
    }

    /// Shared cache lookup and response construction for TCP and HTTP/3 listeners.
    ///
    /// Evaluates `If-None-Match` and `If-Modified-Since` from `request_headers`,
    /// returning `(Some(response), None)` for a `200`/`304` hit (with `x-cache: HIT`)
    /// or `(None, leading)` on a miss.
    pub async fn lookup_response(
        &self,
        plan: &CachePlan,
        method: &Method,
        path: &str,
        request_headers: &HeaderMap,
    ) -> (Option<Response<Body>>, Option<Leading>) {
        let (resp, leading, _) = self
            .lookup_response_with_steering(plan, method, path, request_headers, None)
            .await;
        (resp, leading)
    }

    /// Same as [`Self::lookup_response`], with an optional transport-steering
    /// wait window for constrained connections. The returned boolean is `true`
    /// when this request waited on an in-flight `Leading` fetch.
    pub async fn lookup_response_with_steering(
        &self,
        plan: &CachePlan,
        method: &Method,
        path: &str,
        request_headers: &HeaderMap,
        steering_wait: Option<Duration>,
    ) -> (Option<Response<Body>>, Option<Leading>, bool) {
        let conditional =
            |name: HeaderName| request_headers.get(name).and_then(|v| v.to_str().ok());
        let (found, leading, waited) = self
            .lookup_with_steering(
                plan,
                method,
                path,
                conditional(header::IF_NONE_MATCH),
                conditional(header::IF_MODIFIED_SINCE),
                steering_wait,
            )
            .await;
        let stored = match found {
            CacheLookup::Hit {
                status,
                headers,
                body,
                age_secs,
            } => {
                let mut resp =
                    hit_response(*method == Method::HEAD, status, &headers, body, age_secs);
                if self.store.get(&plan.key).is_some_and(|e| e.is_expired())
                    && self.revalidating.insert(plan.key.clone(), ()).is_none()
                {
                    resp.extensions_mut().insert(StaleWhileRevalidatePending);
                }
                Some(resp)
            }
            CacheLookup::NotModified {
                etag,
                last_modified,
                cache_control,
                age_secs,
            } => Some(not_modified_response(
                etag,
                last_modified,
                cache_control,
                age_secs,
            )),
            CacheLookup::Miss => None,
        };
        (stored, leading, waited)
    }

    /// Mark a background `stale-while-revalidate` refresh for `key` complete.
    pub fn finish_revalidation(&self, key: &str) {
        self.revalidating.remove(key);
    }

    /// Consult `stale-if-error` for an expired cache entry when the origin fails
    /// or returns a 5xx response.
    pub fn lookup_stale_on_error(&self, key: &str, head_only: bool) -> Option<Response<Body>> {
        let entry = self.store.get(key)?;
        if !entry.is_expired() {
            return None;
        }
        let stale_age_secs = Instant::now()
            .saturating_duration_since(entry.expires_at)
            .as_secs();
        let granted = entry.cache_control.as_deref().is_some_and(|cc| {
            crate::transport_steering::shared().check_stale_grant(cc, stale_age_secs, true)
        });
        if !granted {
            return None;
        }
        let mut resp = hit_response(
            head_only,
            entry.status,
            &entry.headers,
            entry.body.clone(),
            entry.created_at.elapsed().as_secs(),
        );
        resp.headers_mut().insert(
            header::WARNING,
            axum::http::HeaderValue::from_static("110 - \"Response is Stale\""),
        );
        Some(resp)
    }

    /// Look up a response for a request without credentials.
    pub fn get(
        &self,
        key: &str,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
    ) -> CacheLookup {
        self.get_for(key, false, if_none_match, if_modified_since)
    }

    /// Look up a response.  Returns `Hit`, `NotModified`, or `Miss`.
    ///
    /// A `credentialed` request (one carrying a cookie) is answered only from
    /// an entry the origin stated to be cacheable.
    pub fn get_for(
        &self,
        key: &str,
        credentialed: bool,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
    ) -> CacheLookup {
        if !self.config.enabled {
            return CacheLookup::Miss;
        }

        let Some(entry) = self.store.get(key) else {
            return CacheLookup::Miss;
        };

        if entry.is_expired() {
            let stale_age_secs = Instant::now()
                .saturating_duration_since(entry.expires_at)
                .as_secs();
            let steering = crate::transport_steering::shared();
            let granted = entry
                .cache_control
                .as_deref()
                .is_some_and(|cc| steering.check_stale_grant(cc, stale_age_secs, false));
            if !granted {
                // Keep expired entries that remain eligible for `stale-if-error`
                // so a 5xx or origin failure on this miss can still fall back.
                let keep_for_stale_on_error = entry
                    .cache_control
                    .as_deref()
                    .is_some_and(|cc| steering.can_serve_stale_on_error(cc, stale_age_secs));
                // The map's guard goes before `queues` is taken (see the type).
                drop(entry);
                if !keep_for_stale_on_error {
                    self.remove_expired(key);
                }
                return CacheLookup::Miss;
            }
        }
        if credentialed && !entry.explicit {
            return CacheLookup::Miss;
        }

        // Asked for again: what S3-FIFO keeps an entry on.
        let _ = entry
            .freq
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |f| {
                (f < 3).then_some(f + 1)
            });

        let age_secs = entry.created_at.elapsed().as_secs();

        // --- ETag conditional check (If-None-Match) ---
        // A list of validators, each compared weakly (RFC 9110 section 13.1.2).
        if let (Some(inm), Some(etag)) = (if_none_match, &entry.etag) {
            let opaque = |tag: &str| -> String {
                tag.trim()
                    .trim_start_matches("W/")
                    .trim_matches('"')
                    .to_string()
            };
            let cached = opaque(etag);
            if inm
                .split(',')
                .map(str::trim)
                .any(|candidate| candidate == "*" || opaque(candidate) == cached)
            {
                trace!("Cache 304 via ETag for {}", key);
                return CacheLookup::NotModified {
                    etag: entry.etag.clone(),
                    last_modified: entry.last_modified.clone(),
                    cache_control: entry.cache_control.clone(),
                    age_secs,
                };
            }
        }

        // --- Last-Modified conditional check (If-Modified-Since) ---
        // Only when no If-None-Match was sent (RFC 9110 §13.1.3), and only
        // where both dates read as dates.
        if if_none_match.is_none() {
            if let (Some(since), Some(modified)) =
                (if_modified_since.and_then(http_date), entry.modified_at)
            {
                if modified <= since {
                    trace!("Cache 304 via Last-Modified for {}", key);
                    return CacheLookup::NotModified {
                        etag: entry.etag.clone(),
                        last_modified: entry.last_modified.clone(),
                        cache_control: entry.cache_control.clone(),
                        age_secs,
                    };
                }
            }
        }

        debug!(
            "Cache HIT: {} (age {}s, {} bytes)",
            key,
            age_secs,
            entry.body.len()
        );
        CacheLookup::Hit {
            status: entry.status,
            headers: entry.headers.clone(),
            body: entry.body.clone(),
            age_secs,
        }
    }

    /// Store a backend response to a request without credentials.
    pub fn put(&self, key: &str, status: u16, response_headers: &[(String, String)], body: Bytes) {
        self.put_for(key, false, status, response_headers, body);
    }

    /// Store a backend response.  Respects Cache-Control directives, size limits,
    /// and the `no_cache_set_cookie` configuration flag.
    ///
    /// The response to a `credentialed` request (one carrying a cookie) is kept
    /// only when the origin stated it to be cacheable; one it said nothing
    /// about may be that visitor's own.
    pub fn put_for(
        &self,
        key: &str,
        credentialed: bool,
        status: u16,
        response_headers: &[(String, String)],
        body: Bytes,
    ) {
        // Nothing new is kept while memory is short
        if !self.config.enabled || !crate::memory_pressure::caches() {
            return;
        }

        // A 304 answers one client's validator; it is not a representation
        // (RFC 9111 section 4.3.4: it updates a stored response, it is never
        // stored as one). The key carries no request validators, so a 304
        // kept under it is served to a request that holds nothing to reuse.
        // Nor are informational answers ever final responses to store.
        if status == 304 || status < 200 {
            trace!(
                "Not caching {}: status {} is no representation",
                key,
                status
            );
            return;
        }

        if body.len() > self.config.max_body_size_bytes {
            trace!("Not caching {}: body {} > limit", key, body.len());
            return;
        }

        // Parse headers we care about
        let mut directives = CacheControlDirectives::default();
        let mut cache_control_val: Option<String> = None;
        let mut etag: Option<String> = None;
        let mut last_modified: Option<String> = None;
        let mut expires: Option<String> = None;
        let mut vary: Option<String> = None;
        let mut has_set_cookie = false;
        let mut has_content_encoding = false;
        let mut has_content_range = false;
        let mut has_csp_nonce = false;
        let mut pragma_no_cache = false;

        for (name, value) in response_headers {
            match name.to_lowercase().as_str() {
                "cache-control" => {
                    directives.add(value);
                    cache_control_val = Some(match cache_control_val {
                        Some(held) => format!("{held}, {value}"),
                        None => value.clone(),
                    });
                }
                "etag" => etag = Some(value.clone()),
                "last-modified" => last_modified = Some(value.clone()),
                "expires" => expires = Some(value.clone()),
                "pragma" => pragma_no_cache |= value.to_ascii_lowercase().contains("no-cache"),
                "vary" => {
                    vary = Some(match vary {
                        Some(held) => format!("{held}, {value}"),
                        None => value.clone(),
                    });
                }
                "set-cookie" => has_set_cookie = true,
                "content-encoding" => has_content_encoding = true,
                "content-range" => has_content_range = true,
                "content-security-policy" | "content-security-policy-report-only"
                    if value.contains("'nonce-") =>
                {
                    has_csp_nonce = true;
                }
                _ => {}
            }
        }

        // Never cache a response carrying a CSP nonce.
        //
        // A nonce is the server stating that these exact script and style tags,
        // in this exact response, are the ones permitted to run. Storing that
        // response hands the same nonce to every subsequent visitor for the
        // life of the entry, and a nonce known to everyone authorises everyone:
        // an injected tag carrying it satisfies script-src, which is the one
        // thing the nonce existed to prevent. The header is the reliable signal
        // here: if the CSP names a nonce, the body is unique to one response by
        // construction and is not ours to replay.
        if has_csp_nonce {
            trace!("Not caching {}: response carries a CSP nonce", key);
            return;
        }

        // Never cache partial content. This cache keys on method+host+path with no
        // range component and has no range-recombination logic, so storing a 206 (or
        // any Content-Range response) would let one byte range be served for a
        // different range — corrupting media/video playback. Let range requests
        // always reach the backend.
        if status == 206 || status == 416 || has_content_range {
            trace!(
                "Not caching {}: partial/range response (status {})",
                key,
                status
            );
            return;
        }

        // Never cache responses that set cookies (opt-out via config)
        if has_set_cookie && self.config.no_cache_set_cookie {
            trace!("Not caching {}: Set-Cookie present", key);
            return;
        }

        // Never cache backend-compressed responses (we cache pre-compression bodies)
        if has_content_encoding {
            trace!("Not caching {}: Content-Encoding present", key);
            return;
        }

        // `Vary` names the request headers the body depends on.
        //
        // The cache key is METHOD|host|path and nothing else, so a stored entry
        // cannot tell apart two requests that differ only by a header. Anything
        // the response varies on that the key does not cover therefore means one
        // entry would answer requests that are supposed to get different bodies:
        //
        //   - `Vary: Cookie` or `Vary: Authorization` — one user's personalised
        //     response handed to another. A cross-user leak, not a staleness bug.
        //   - `Vary: Origin` — a stored `Access-Control-Allow-Origin` naming one
        //     origin, returned to a request from a different one, telling that
        //     origin's browser it may read the body.
        //   - `Vary: Accept-Language`, `Accept`, `User-Agent` — simply the wrong
        //     variant.
        //   - `Vary: *` — varies on things not expressible as headers at all.
        //
        // `Accept-Encoding` and `Available-Dictionary` (RFC 9842 §6.2) are safe
        // exceptions because this cache sits inside the compression layer and
        // stores only identity bodies; the outer compression layer applies the
        // client's negotiated coding (including dcz/dcb) to hits and misses alike.
        if let Some(varies_on) = vary.as_deref() {
            let unsupported: Vec<&str> = varies_on
                .split(',')
                .map(str::trim)
                .filter(|h| {
                    !h.is_empty()
                        && !h.eq_ignore_ascii_case("accept-encoding")
                        && !h.eq_ignore_ascii_case("available-dictionary")
                })
                .collect();
            if !unsupported.is_empty() {
                trace!(
                    "Not caching {key}: Vary on {unsupported:?}, which the cache key \
                     cannot distinguish"
                );
                return;
            }
        }

        if directives.no_store || directives.is_private || directives.no_cache {
            trace!("Not caching {}: no-store, private or no-cache", key);
            return;
        }

        // How long, and whether the origin said so. s-maxage takes precedence
        // over max-age for a shared cache, and either over Expires (RFC 9111
        // section 5.2.2.10, 5.3). A lifetime of zero is a response to
        // revalidate every time: there is nothing to keep.
        let stated = match directives.s_maxage.or(directives.max_age) {
            Some(0) => {
                trace!("Not caching {}: a lifetime of zero", key);
                return;
            }
            // RFC 9111 section 1.2.2: a delta-seconds past what a cache can
            // represent, or whose sums overflow, is taken as 2^31
            Some(secs) => Some(Duration::from_secs(secs.min(DELTA_SECONDS_MAX))),
            None => match expires.as_deref() {
                Some(expires) => {
                    let left = http_date(expires)
                        .map(|at| at.duration_since(jiff::Timestamp::now()).as_secs())
                        .unwrap_or(0);
                    match u64::try_from(left) {
                        Ok(secs) if secs > 0 => {
                            Some(Duration::from_secs(secs.min(DELTA_SECONDS_MAX)))
                        }
                        // In the past, or not a date: already stale
                        _ => {
                            trace!("Not caching {}: Expires is not in the future", key);
                            return;
                        }
                    }
                }
                None => None,
            },
        };
        let explicit = stated.is_some() || directives.is_public;
        let ttl = match stated {
            Some(ttl) => ttl,
            None => {
                // The origin stated no lifetime: only the status codes that are
                // heuristically cacheable (RFC 9110 §15.1), for the default one.
                if pragma_no_cache || !is_cacheable_by_default(status) {
                    trace!(
                        "Not caching {}: status {} with no stated lifetime",
                        key,
                        status
                    );
                    return;
                }
                let default = Duration::from_secs(self.config.default_ttl_secs);
                if status >= 400 {
                    default.min(NEGATIVE_TTL)
                } else {
                    default
                }
            }
        };
        if ttl.is_zero() {
            return;
        }
        if credentialed && !explicit {
            trace!(
                "Not caching {}: the request carried a cookie and the origin stated no lifetime",
                key
            );
            return;
        }

        let cost = ENTRY_OVERHEAD
            + key.len()
            + body.len()
            + response_headers
                .iter()
                .map(|(n, v)| n.len() + v.len() + HEADER_OVERHEAD)
                .sum::<usize>();
        let now = Instant::now();
        let body_size = body.len();
        self.insert(
            key,
            CacheEntry {
                status,
                headers: response_headers.to_vec(),
                body,
                etag,
                modified_at: last_modified.as_deref().and_then(http_date),
                last_modified,
                cache_control: cache_control_val,
                created_at: now,
                // Bounded above (DELTA_SECONDS_MAX), and the sum checked
                expires_at: now
                    .checked_add(ttl)
                    .unwrap_or_else(|| now + Duration::from_secs(DELTA_SECONDS_MAX)),
                explicit,
                cost,
                id: self.next_id.fetch_add(1, Ordering::Relaxed),
                freq: AtomicU8::new(0),
                in_main: AtomicBool::new(false),
            },
        );

        debug!("Cached {} (ttl {:?}, {} bytes)", key, ttl, body_size);
    }

    /// Add `entry` under `key`, replacing any it had, and evict until the
    /// cache is within its size.
    fn insert(&self, key: &str, entry: CacheEntry) {
        let max = self.max_bytes();
        if entry.cost > max {
            return;
        }
        let mut queues = self.queues.lock();
        if let Some((_, old)) = self.store.remove(key) {
            queues.forget(&old);
            self.size_bytes.fetch_sub(old.cost, Ordering::Relaxed);
        }
        // A key that left the small queue unrequested and is back goes
        // straight to the main one.
        let to_main = queues.ghost_set.remove(&Self::key_hash(key));
        entry.in_main.store(to_main, Ordering::Relaxed);
        let slot = (key.to_string(), entry.id);
        if to_main {
            queues.main_bytes += entry.cost;
            queues.main.push_back(slot);
        } else {
            queues.small_bytes += entry.cost;
            queues.small.push_back(slot);
        }
        self.size_bytes.fetch_add(entry.cost, Ordering::Relaxed);
        self.store.insert(key.to_string(), entry);
        self.evict_to_fit(&mut queues, max);
    }

    /// Evict until the queues hold no more than `max` bytes (S3-FIFO): from
    /// the small queue while it is over a tenth of the cache, else from the
    /// main one.
    fn evict_to_fit(&self, queues: &mut Queues, max: usize) {
        let small_target = max / 10;
        // Every step takes a slot off a queue, and puts one back at most
        // three times per entry: this many steps empty both.
        let mut steps = (queues.small.len() + queues.main.len()).saturating_mul(5) + 16;
        while queues.small_bytes + queues.main_bytes > max && steps > 0 {
            steps -= 1;
            let from_small = queues.small_bytes > small_target || queues.main.is_empty();
            // The queue to take from, and the other where that one is empty
            let (first, second): (Evict, Evict) = if from_small {
                (Self::evict_small, Self::evict_main)
            } else {
                (Self::evict_main, Self::evict_small)
            };
            if !first(self, queues) && !second(self, queues) {
                break;
            }
        }
    }

    /// Take the oldest slot of the small queue: an entry asked for more than
    /// once since it came moves to the main queue, any other leaves the cache
    /// and its key is remembered. False when the queue is empty.
    fn evict_small(&self, queues: &mut Queues) -> bool {
        let Some((key, id)) = queues.small.pop_front() else {
            return false;
        };
        // (cost, keep) of the entry this slot is for, if it is still there
        let live = self.store.get(&key).filter(|e| e.id == id).map(|e| {
            let keep = !e.is_expired() && e.freq.load(Ordering::Relaxed) > 1;
            if keep {
                e.in_main.store(true, Ordering::Relaxed);
                e.freq.store(0, Ordering::Relaxed);
            }
            (e.cost, keep)
        });
        match live {
            None => {}
            Some((cost, true)) => {
                queues.small_bytes = queues.small_bytes.saturating_sub(cost);
                queues.main_bytes += cost;
                queues.main.push_back((key, id));
            }
            Some((cost, false)) => {
                self.store.remove(&key);
                queues.small_bytes = queues.small_bytes.saturating_sub(cost);
                self.size_bytes.fetch_sub(cost, Ordering::Relaxed);
                queues.remember(Self::key_hash(&key));
            }
        }
        true
    }

    /// Take the oldest slot of the main queue: an entry asked for since it
    /// was last here goes to the back with one use fewer, any other leaves
    /// the cache. False when the queue is empty.
    fn evict_main(&self, queues: &mut Queues) -> bool {
        let Some((key, id)) = queues.main.pop_front() else {
            return false;
        };
        let live = self.store.get(&key).filter(|e| e.id == id).map(|e| {
            let freq = e.freq.load(Ordering::Relaxed);
            let keep = !e.is_expired() && freq > 0;
            if keep {
                e.freq.store(freq - 1, Ordering::Relaxed);
            }
            (e.cost, keep)
        });
        match live {
            None => {}
            Some((_, true)) => queues.main.push_back((key, id)),
            Some((cost, false)) => {
                self.store.remove(&key);
                queues.main_bytes = queues.main_bytes.saturating_sub(cost);
                self.size_bytes.fetch_sub(cost, Ordering::Relaxed);
            }
        }
        true
    }

    /// Remove `key`'s entry if it has expired.
    fn remove_expired(&self, key: &str) {
        let mut queues = self.queues.lock();
        if let Some((_, entry)) = self.store.remove_if(key, |_, e| e.is_expired()) {
            queues.forget(&entry);
            self.size_bytes.fetch_sub(entry.cost, Ordering::Relaxed);
        }
    }

    /// Return `true` if `path` matches any of the configured excluded prefixes.
    pub fn is_excluded_path(&self, path: &str) -> bool {
        self.config
            .excluded_paths
            .iter()
            .any(|p| path.starts_with(p.as_str()))
    }

    /// Return `true` if `host` matches any entry in `excluded_hosts`.
    /// Matches exact hostname or any subdomain of an entry that starts with `.`
    /// (e.g., ".example.com" excludes "api.example.com" and "www.example.com").
    pub fn is_excluded_host(&self, host: &str) -> bool {
        // Host names compare without regard to case (RFC 4343), as sent and as
        // configured
        let host = crate::config::host_without_port(host).to_ascii_lowercase();
        self.config.excluded_hosts.iter().any(|h| {
            let h = h.to_ascii_lowercase();
            match h.strip_prefix('.') {
                Some(apex) => host.ends_with(&h) || host == apex,
                None => host == h,
            }
        })
    }

    /// Remove the entries `gone` selects, then the queue slots that name no
    /// entry any more. Returns how many entries and bytes went.
    fn remove_where<F>(&self, mut gone: F) -> (usize, usize)
    where
        F: FnMut(&str, &CacheEntry) -> bool,
    {
        let mut queues = self.queues.lock();
        let (mut removed, mut bytes) = (0usize, 0usize);
        {
            let queues = &mut *queues;
            self.store.retain(|key, entry| {
                if gone(key, entry) {
                    removed += 1;
                    bytes += entry.cost;
                    queues.forget(entry);
                    false
                } else {
                    true
                }
            });
        }
        if bytes > 0 {
            self.size_bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
        let store = &self.store;
        let live = |(key, id): &(String, u64)| store.get(key).is_some_and(|e| e.id == *id);
        queues.small.retain(live);
        queues.main.retain(live);
        (removed, bytes)
    }

    /// Evict all expired entries and reclaim their size accounting.
    pub fn evict_expired(&self) {
        let (removed, bytes) = self.remove_where(|_, entry| entry.is_expired());
        if removed > 0 {
            debug!("Evicted {removed} expired cache entries ({bytes} bytes)");
        }
    }

    /// Return `(entry_count, total_size_bytes)` for monitoring. The size is
    /// what the entries count for against `max_size_mb`: bodies, headers,
    /// keys and a fixed share each.
    pub fn stats(&self) -> (usize, usize) {
        (self.store.len(), self.size_bytes.load(Ordering::Relaxed))
    }

    /// Evict down to half the cache's budget, the entries least likely to be
    /// asked for again first: what [`crate::memory_pressure`] gives up first.
    pub fn shrink_to_half(&self) {
        let before = self.size_bytes.load(Ordering::Relaxed);
        let target = self.max_bytes() / 2;
        if before <= target {
            return;
        }
        let mut queues = self.queues.lock();
        self.evict_to_fit(&mut queues, target);
        drop(queues);
        let after = self.size_bytes.load(Ordering::Relaxed);
        info!("Cache cut for memory: {before} -> {after} bytes");
    }

    /// Drop every entry. Returns how many were removed.
    pub fn purge_all(&self) -> usize {
        let mut queues = self.queues.lock();
        let removed = self.store.len();
        let bytes = self.size_bytes.swap(0, Ordering::Relaxed);
        self.store.clear();
        *queues = Queues::default();
        if removed > 0 {
            info!("Cache purged: {removed} entries, {bytes} bytes");
        }
        removed
    }

    /// Drop entries whose key matches `predicate`. Returns how many were
    /// removed.
    ///
    /// Keys are `METHOD|host|path_with_query` (see [`Self::build_key`]), so a
    /// caller can select by host, by path prefix, or by exact URL without the
    /// cache needing to know which.
    fn purge_where<F>(&self, predicate: F) -> usize
    where
        F: Fn(&str) -> bool,
    {
        self.remove_where(|key, _| predicate(key)).0
    }

    /// Drop every entry for one host, whatever the method or path.
    ///
    /// Matched case-insensitively because [`Self::build_key`] lowercases the
    /// host when building the key, and an operator typing `Example.com` should
    /// not silently purge nothing.
    pub fn purge_host(&self, host: &str) -> usize {
        // The key's host field, as purge_host_prefix reads it: a substring
        // also matched a path that held "|host|", on another host
        let host = host.to_lowercase();
        let n = self.purge_where(|key| key.split('|').nth(1) == Some(host.as_str()));
        info!("Cache purged for host {host}: {n} entries");
        n
    }

    /// Drop every entry whose path starts with `prefix`, on any host.
    ///
    /// The common case after a deploy: one generated path changed and the rest
    /// of the cache is still good.
    pub fn purge_prefix(&self, prefix: &str) -> usize {
        let n = self.purge_where(|key| {
            // key is METHOD|host|path — take everything after the second bar.
            key.splitn(3, '|')
                .nth(2)
                .is_some_and(|path| path.starts_with(prefix))
        });
        info!("Cache purged for prefix {prefix}: {n} entries");
        n
    }

    /// Drop one host's entries whose path starts with `prefix`: a page and
    /// what hangs off it on one site, leaving every other host warm.
    pub fn purge_host_prefix(&self, host: &str, prefix: &str) -> usize {
        let host = host.to_lowercase();
        let n = self.purge_where(|key| {
            // key is METHOD|host|path
            let mut parts = key.splitn(3, '|');
            parts.next();
            parts.next() == Some(host.as_str())
                && parts.next().is_some_and(|path| path.starts_with(prefix))
        });
        info!("Cache purged for {host}{prefix}*: {n} entries");
        n
    }

    /// Drop one host's entry for one exact path, across every method.
    pub fn purge_url(&self, host: &str, path: &str) -> usize {
        let host = host.to_lowercase();
        // The key's host and path fields exactly: a suffix also matched a key
        // whose path ended in "|host|path", on another host
        let n = self.purge_where(|key| {
            let mut fields = key.splitn(3, '|');
            fields.next();
            fields.next() == Some(host.as_str()) && fields.next() == Some(path)
        });
        info!("Cache purged {host}{path}: {n} entries");
        n
    }

    /// Answer a miss: keep `body` if the response may be stored and ends
    /// within the cache's per-entry limit, and pass it on either way.
    ///
    /// A response the cache could never store (`no-store`, `private`,
    /// `no-cache`, or a `Content-Length` over the limit) streams through
    /// untouched, and one that turns out longer than the limit streams on,
    /// the bytes already read first: a body is never held back that cannot be
    /// kept, and never lost. `per_request` names a header that belongs to
    /// this one response (its request ID) and is left out of what is stored.
    pub async fn store_or_stream(
        &self,
        plan: &CachePlan,
        per_request: Option<&HeaderName>,
        parts: axum::http::response::Parts,
        body: Body,
    ) -> Response<Body> {
        let defaults = crate::compression::CompressionConfig::default();
        self.store_or_stream_for_listener(plan, per_request, parts, body, Some(&defaults))
            .await
    }

    /// Shared miss handler for TCP and HTTP/3 listeners.
    ///
    /// When `compression` is enabled and the backend sent a single decodable
    /// content coding for a compressible content type without `Cache-Control: no-transform`,
    /// decodes the body into identity within the cache size limit so the entry is
    /// stored once and re-encoded per client by the outer compression pipeline.
    pub async fn store_or_stream_for_listener(
        &self,
        plan: &CachePlan,
        per_request: Option<&HeaderName>,
        mut parts: axum::http::response::Parts,
        body: Body,
        compression: Option<&crate::compression::CompressionConfig>,
    ) -> Response<Body> {
        let limit = self.config.max_body_size_bytes;
        if !may_store(&parts.headers, limit) {
            parts
                .headers
                .insert("x-cache", HeaderValue::from_static("MISS"));
            return Response::from_parts(parts, body);
        }
        match buffer_within(body, limit).await {
            Ok(bytes) => {
                let can_decode = compression.is_some_and(|cfg| {
                    cfg.enabled
                        && crate::compression::should_compress_content_type(
                            parts.headers.get(header::CONTENT_TYPE),
                            cfg,
                        )
                });
                let (bytes, decoded_backend) = if can_decode
                    && !bytes.is_empty()
                    && parts.status != StatusCode::NOT_MODIFIED
                    && parts.status != StatusCode::NO_CONTENT
                    && parts.status != StatusCode::PARTIAL_CONTENT
                    && !crate::compression::forbids_transformation(&parts.headers)
                    && !parts.headers.contains_key(header::CONTENT_RANGE)
                {
                    if let Some(coding) =
                        crate::compression::decodable_backend_encoding(&parts.headers)
                    {
                        let mut budget = crate::body_budget::Reservation::new();
                        match crate::request_encoding::decode(
                            Some(coding),
                            &bytes,
                            limit,
                            &mut budget,
                        ) {
                            Ok(Some(decoded)) => (Bytes::from(decoded), true),
                            _ => (bytes, false),
                        }
                    } else {
                        (bytes, false)
                    }
                } else {
                    (bytes, false)
                };
                if decoded_backend {
                    parts.headers.remove(header::CONTENT_ENCODING);
                    parts
                        .headers
                        .insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
                    for digest in ["content-digest", "repr-digest", "content-md5"] {
                        parts.headers.remove(digest);
                    }
                    crate::compression::weaken_etag(&mut parts.headers);
                }
                let kept: Vec<(String, String)> = parts
                    .headers
                    .iter()
                    .filter(|(name, _)| Some(*name) != per_request)
                    .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.to_string(), v.to_string())))
                    .collect();
                self.put_for(
                    &plan.key,
                    plan.credentialed,
                    parts.status.as_u16(),
                    &kept,
                    bytes.clone(),
                );
                parts
                    .headers
                    .insert("x-cache", HeaderValue::from_static("MISS"));
                Response::from_parts(parts, Body::from(bytes))
            }
            Err(body) => {
                // Longer than the cache keeps: not stored, sent whole.
                parts
                    .headers
                    .insert("x-cache", HeaderValue::from_static("MISS"));
                Response::from_parts(parts, body)
            }
        }
    }
}

/// A stored response as the answer to a request; a HEAD gets the headers a
/// GET would have and no body (RFC 9110 section 9.3.2).
pub fn hit_response(
    is_head: bool,
    status: u16,
    headers: &[(String, String)],
    body: Bytes,
    age_secs: u64,
) -> Response<Body> {
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(status_code);
    for (k, v) in headers {
        // Skip content-length — we set it precisely from the stored body
        if !k.eq_ignore_ascii_case("content-length") {
            if let Ok(val) = HeaderValue::from_str(v) {
                builder = builder.header(k.as_str(), val);
            }
        }
    }
    builder = builder
        .header("content-length", body.len().to_string())
        .header("age", age_secs.to_string())
        .header("x-cache", "HIT");
    let resp_body = if is_head {
        Body::empty()
    } else {
        Body::from(body)
    };
    builder
        .body(resp_body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// 304 for a conditional request the stored response satisfies.
pub fn not_modified_response(
    etag: Option<String>,
    last_modified: Option<String>,
    cache_control: Option<String>,
    age_secs: u64,
) -> Response<Body> {
    let mut builder = Response::builder().status(StatusCode::NOT_MODIFIED);
    for (name, value) in [
        ("etag", etag),
        ("last-modified", last_modified),
        ("cache-control", cache_control),
    ] {
        if let Some(val) = value.and_then(|v| HeaderValue::from_str(&v).ok()) {
            builder = builder.header(name, val);
        }
    }
    builder
        .header("age", age_secs.to_string())
        .header("x-cache", "HIT")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// The one response cache for this process.
///
/// Shared rather than built per listener. There were five instances — one per
/// HTTP listener variant and one per QUIC port — so the same URL was cached
/// separately for h2 and h3 and for each port, and a purge would have cleared
/// one of them while the others kept serving the old body. The cache key is
/// `METHOD|host|path` with no port or protocol in it, so sharing is not just
/// safe but what the key already assumed.
static SHARED: std::sync::OnceLock<Arc<ResponseCache>> = std::sync::OnceLock::new();

/// The process-wide response cache, if one has been built.
pub fn built() -> Option<Arc<ResponseCache>> {
    SHARED.get().cloned()
}

/// Fetch (building on first call) the process-wide response cache.
///
/// The first caller's config wins. Cache sizing cannot follow a hot reload
/// anyway without discarding everything, which is the opposite of what a reload
/// should do.
pub fn shared(config: &ResponseCacheConfig) -> Arc<ResponseCache> {
    SHARED
        .get_or_init(|| {
            let cache = Arc::new(ResponseCache::new(config.clone()));
            // Entries nobody asks for again leave on this timer rather than
            // waiting to be pushed out. Where there is no runtime (a unit
            // test) nothing is spawned and expiry happens on lookup alone.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let swept = Arc::clone(&cache);
                runtime.spawn(async move {
                    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tick.tick().await;
                        swept.evict_expired();
                    }
                });
            }
            cache
        })
        .clone()
}

// ============================================================================
// Status codes cacheable by default (RFC 9110 §15.1)
// ============================================================================

fn is_cacheable_by_default(status: u16) -> bool {
    matches!(
        status,
        200 | 203 | 204 | 206 | 300 | 301 | 404 | 405 | 410 | 414 | 501
    )
}

/// Could a response with these headers be stored? The cheap refusals only,
/// read before any of the body is: `put` still makes the full decision. A
/// response refused here is passed on as it streams.
pub(crate) fn may_store(headers: &axum::http::HeaderMap, max_body: usize) -> bool {
    // While memory is short nothing is stored, so nothing is held to store
    if !crate::memory_pressure::caches() {
        return false;
    }
    // A field the cache cannot read as text is one its decision would not
    // see: a Set-Cookie, or a Cache-Control saying private or no-store,
    // with a byte outside visible ASCII. Such a response is not stored.
    if headers.values().any(|v| v.to_str().is_err()) {
        return false;
    }
    let d = CacheControlDirectives::of(headers);
    let refused = d.no_store || d.is_private || d.no_cache;
    let too_long = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n > max_body as u64);
    !refused && !too_long
}

/// The whole body when it ends within `limit` bytes; otherwise a body that
/// replays what was read and then the rest, as it arrives. A read error part
/// way is passed on after the bytes before it.
async fn buffer_within(mut body: Body, limit: usize) -> Result<Bytes, Body> {
    use futures_util::StreamExt as _;
    use http_body_util::BodyExt as _;
    let mut read: Vec<Bytes> = Vec::new();
    let mut total = 0usize;
    loop {
        match body.frame().await {
            None => {
                let mut whole = bytes::BytesMut::with_capacity(total);
                for b in read {
                    whole.extend_from_slice(&b);
                }
                return Ok(whole.freeze());
            }
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    total += data.len();
                    read.push(data);
                    if total > limit {
                        let head =
                            futures_util::stream::iter(read.into_iter().map(Ok::<_, axum::Error>));
                        return Err(Body::from_stream(head.chain(body.into_data_stream())));
                    }
                }
            }
            Some(Err(e)) => {
                let head = futures_util::stream::iter(read.into_iter().map(Ok::<_, axum::Error>));
                let fail = futures_util::stream::once(async move { Err::<Bytes, _>(e) });
                return Err(Body::from_stream(head.chain(fail)));
            }
        }
    }
}

/// Transport client used by background `stale-while-revalidate` refreshes.
pub enum RevalidationTransport {
    /// TCP listeners (`HTTP/1.1` + `HTTP/2`).
    Http(Arc<crate::backend_client::BackendClient<Body>>),
    /// QUIC / HTTP/3 listener.
    H3(Arc<crate::proxy::BackendPool>),
}

/// Inputs required to execute a single-flight `stale-while-revalidate`
/// background refresh through the ordinary miss path.
pub struct StaleRevalidationJob {
    pub cache: Arc<ResponseCache>,
    pub cache_key: String,
    pub credentialed: bool,
    pub method: Method,
    pub path_with_query: String,
    pub request_headers: HeaderMap,
    pub host: String,
    pub client_ip: std::net::IpAddr,
    pub listener_port: u16,
    pub route: crate::config::RouteConfig,
    pub request_id: Option<(axum::http::HeaderName, axum::http::HeaderValue)>,
    pub config: Arc<crate::config::ProxyConfig>,
    pub load_balancer: Arc<crate::load_balancer::LoadBalancer>,
    pub security: Arc<crate::security::SecurityState>,
    pub transport: RevalidationTransport,
}

struct RevalidationGuard {
    cache: Arc<ResponseCache>,
    key: String,
}

impl Drop for RevalidationGuard {
    fn drop(&mut self) {
        self.cache.finish_revalidation(&self.key);
    }
}

fn build_revalidation_headers(job: &StaleRevalidationJob) -> HeaderMap {
    let mut forward_headers = crate::http_listener::backend_request_headers(
        &job.request_headers,
        &job.host,
        job.client_ip,
        job.listener_port,
        &job.route,
        job.request_id.as_ref(),
    );
    crate::json_strip::prepare_backend_request(&job.route, &mut forward_headers);
    for name in [
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
        header::IF_RANGE,
        header::RANGE,
    ] {
        forward_headers.remove(&name);
    }
    forward_headers
}

fn with_revalidation_timeout(
    mut cfg: crate::config::BackendConfig,
    timeout_override_ms: Option<u64>,
) -> crate::config::BackendConfig {
    if let Some(ms) = timeout_override_ms {
        cfg.timeout_ms = ms;
    }
    cfg
}

/// Spawn one background `stale-while-revalidate` refresh built and sent
/// through the ordinary miss path (both TCP and HTTP/3 share this path).
pub fn spawn_stale_revalidation(job: StaleRevalidationJob) {
    tokio::spawn(async move {
        let _guard = RevalidationGuard {
            cache: Arc::clone(&job.cache),
            key: job.cache_key.clone(),
        };
        let forward_headers = build_revalidation_headers(&job);

        let mut pool_slot: Option<crate::load_balancer::ConnectionSlot> = None;
        let mut pool_server: Option<Arc<crate::load_balancer::BackendServer>> = None;
        let mut pool_choice: Option<(
            Arc<crate::load_balancer::BackendPool>,
            crate::load_balancer::SelectionContext,
        )> = None;

        let mut backend_cfg = if let Some(pool) = job.load_balancer.get_pool(&job.route.backend) {
            let path_only = job
                .path_with_query
                .split('?')
                .next()
                .unwrap_or(&job.path_with_query);
            let query = job.path_with_query.split_once('?').map(|(_, q)| q);
            let ctx = crate::load_balancer::SelectionContext::for_request(
                &pool,
                &job.load_balancer.cookie_config,
                &job.request_headers,
                job.client_ip,
                path_only,
                &job.host,
                query,
            );
            let Some(chosen) = pool.select(&ctx) else {
                return;
            };
            pool_slot = Some(chosen.slot);
            pool_server = Some(Arc::clone(&chosen.server));
            pool_choice = Some((Arc::clone(&pool), ctx));
            with_revalidation_timeout(
                chosen.server.backend_config(),
                job.route.timeout_override_ms,
            )
        } else {
            if !job.security.circuit_allows(&job.route.backend) {
                return;
            }
            let Some(cfg) = job.config.get_backend(&job.route.backend) else {
                return;
            };
            with_revalidation_timeout(cfg.clone(), job.route.timeout_override_ms)
        };

        let backend_start = Instant::now();
        let mut outcome = send_revalidation_once(
            &job.transport,
            &backend_cfg,
            &job.method,
            &job.path_with_query,
            forward_headers.clone(),
        )
        .await;

        if let Some((ref pool, ref ctx)) = pool_choice {
            for _ in 1..pool.member_count() {
                if !matches!(&outcome, Err(true)) {
                    break;
                }
                if let Some(ref server) = pool_server {
                    server.mark_unreachable();
                    job.load_balancer.record_completion(
                        &job.route.backend,
                        server,
                        backend_start.elapsed(),
                        false,
                    );
                }
                drop(pool_slot.take());
                let Some(next) = pool.select(ctx).filter(|next| {
                    pool_server
                        .as_ref()
                        .is_none_or(|failed| !Arc::ptr_eq(failed, &next.server))
                }) else {
                    break;
                };
                backend_cfg = with_revalidation_timeout(
                    next.server.backend_config(),
                    job.route.timeout_override_ms,
                );
                pool_slot = Some(next.slot);
                pool_server = Some(next.server);
                outcome = send_revalidation_once(
                    &job.transport,
                    &backend_cfg,
                    &job.method,
                    &job.path_with_query,
                    forward_headers.clone(),
                )
                .await;
            }
        }

        finish_revalidation_response(&job, &mut pool_slot, &pool_server, backend_start, outcome)
            .await;
    });
}

async fn finish_revalidation_response(
    job: &StaleRevalidationJob,
    pool_slot: &mut Option<crate::load_balancer::ConnectionSlot>,
    pool_server: &Option<Arc<crate::load_balancer::BackendServer>>,
    backend_start: Instant,
    outcome: Result<
        (
            StatusCode,
            HeaderMap,
            crate::backend_client::BackendBody,
            RevalidationLease,
        ),
        bool,
    >,
) {
    let (status, mut resp_headers, body_stream, backend_lease) = match outcome {
        Ok(ok) => ok,
        Err(unreached) => {
            if unreached {
                if let Some(ref server) = pool_server {
                    server.mark_unreachable();
                }
            }
            if let Some(ref server) = pool_server {
                job.load_balancer.record_completion(
                    &job.route.backend,
                    server,
                    backend_start.elapsed(),
                    false,
                );
            } else {
                job.security
                    .record_backend_result(&job.route.backend, false);
            }
            return;
        }
    };

    if let Some(ref server) = pool_server {
        job.load_balancer.record_response(
            &job.route.backend,
            server,
            backend_start.elapsed(),
            status.as_u16(),
        );
    } else {
        job.security.record_backend_result(&job.route.backend, true);
    }

    use http_body_util::BodyExt as _;
    let collected = http_body_util::Limited::new(body_stream, crate::json_strip::MAX_BYTES)
        .collect()
        .await
        .map(|c| c.to_bytes());
    match collected {
        Ok(bytes) => {
            match backend_lease {
                RevalidationLease::Http(l) => l.release(),
                RevalidationLease::H3(l) => l.release(),
            }
            drop(pool_slot.take());
            job.route.apply_set_cookie_policy(&mut resp_headers);
            let pairs: Vec<(String, String)> = resp_headers
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|s| (k.as_str().to_string(), s.to_string()))
                })
                .collect();
            job.cache.put_for(
                &job.cache_key,
                job.credentialed,
                status.as_u16(),
                &pairs,
                bytes,
            );
        }
        Err(_) => {
            if let Some(ref server) = pool_server {
                job.load_balancer
                    .record_body_failure(&job.route.backend, server);
            }
            drop(pool_slot.take());
        }
    }
}

enum RevalidationLease {
    Http(crate::backend_client::Lease<Body>),
    H3(crate::proxy::BackendLease),
}

async fn send_revalidation_once(
    transport: &RevalidationTransport,
    backend_cfg: &crate::config::BackendConfig,
    method: &Method,
    path_with_query: &str,
    headers: HeaderMap,
) -> Result<
    (
        StatusCode,
        HeaderMap,
        crate::backend_client::BackendBody,
        RevalidationLease,
    ),
    bool,
> {
    match transport {
        RevalidationTransport::H3(pool) => pool
            .proxy_stream(backend_cfg, method, path_with_query, headers, Bytes::new())
            .await
            .map(|(s, h, b, l)| (s, h, b, RevalidationLease::H3(l)))
            .map_err(|e| e.is::<crate::proxy::BackendUnreached>()),
        RevalidationTransport::Http(client) => {
            let mut req = axum::http::Request::new(Body::empty());
            *req.method_mut() = method.clone();
            let Ok(uri) = axum::http::Uri::try_from(path_with_query) else {
                return Err(false);
            };
            *req.uri_mut() = uri;
            *req.headers_mut() = headers;
            let timeout = Duration::from_millis(backend_cfg.timeout_ms);
            match client.send_or_hand_back(backend_cfg, req, timeout).await {
                Ok((resp, lease)) => {
                    let status = resp.status();
                    let (parts, body) = resp.into_parts();
                    Ok((status, parts.headers, body, RevalidationLease::Http(lease)))
                }
                Err((crate::backend_client::SendError::Failed(_), Some(_))) => Err(true),
                Err(_) => Err(false),
            }
        }
    }
}

#[cfg(test)]
mod miss_tests {
    use super::*;

    fn cache() -> ResponseCache {
        ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            max_body_size_bytes: 1024 * 1024,
            ..Default::default()
        })
    }

    fn plan() -> CachePlan {
        CachePlan {
            key: ResponseCache::build_key("GET", "pqcrypta.com", "/r"),
            credentialed: false,
            lookup: true,
        }
    }

    /// A response of `chunks` chunks of 64 KiB, as a stream, under `headers`,
    /// through `store_or_stream`; the length that came out.
    async fn body_len(
        c: &ResponseCache,
        chunks: usize,
        headers: &[(&'static str, &'static str)],
    ) -> usize {
        let stream = futures_util::stream::iter(
            (0..chunks).map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![7u8; 64 * 1024]))),
        );
        let mut resp = Response::new(Body::from_stream(stream));
        for (k, v) in headers {
            resp.headers_mut().insert(*k, HeaderValue::from_static(v));
        }
        let (parts, body) = resp.into_parts();
        let resp = c.store_or_stream(&plan(), None, parts, body).await;
        assert_eq!(resp.headers().get("x-cache").unwrap(), "MISS");
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .len()
    }

    #[tokio::test]
    async fn a_body_longer_than_the_cache_keeps_arrives_whole_and_is_not_stored() {
        let c = cache();
        // 4 MiB, no Content-Length, cacheable headers: read past the limit.
        let len = body_len(&c, 64, &[("cache-control", "max-age=60")]).await;
        assert_eq!(len, 64 * 64 * 1024, "every byte reaches the client");
        assert_eq!(c.stats().0, 0, "nothing stored");
    }

    #[tokio::test]
    async fn a_no_store_body_streams_through() {
        let c = cache();
        let len = body_len(&c, 64, &[("cache-control", "no-store, no-cache")]).await;
        assert_eq!(len, 64 * 64 * 1024);
        assert_eq!(c.stats().0, 0);
    }

    #[tokio::test]
    async fn a_short_cacheable_body_is_stored_and_returned() {
        let c = cache();
        let len = body_len(&c, 4, &[("cache-control", "max-age=60")]).await;
        assert_eq!(len, 4 * 64 * 1024);
        assert_eq!(c.stats().0, 1, "stored");
    }

    #[tokio::test]
    async fn a_header_of_this_one_response_is_not_stored() {
        let c = cache();
        let name = HeaderName::from_static("x-request-id");
        let mut resp = Response::new(Body::from("body"));
        resp.headers_mut()
            .insert("cache-control", HeaderValue::from_static("max-age=60"));
        resp.headers_mut()
            .insert(name.clone(), HeaderValue::from_static("first"));
        let (parts, body) = resp.into_parts();
        let sent = c.store_or_stream(&plan(), Some(&name), parts, body).await;
        assert_eq!(sent.headers().get(&name).unwrap(), "first");
        let CacheLookup::Hit { headers, .. } = c.get(&plan().key, None, None) else {
            panic!("stored");
        };
        assert!(headers
            .iter()
            .all(|(k, _)| k != "x-request-id" && k != "x-cache"));
    }

    #[tokio::test]
    async fn store_or_stream_decodes_backend_gzip_to_identity_for_caching() {
        use std::io::Write as _;
        let c = cache();
        let raw = b"body { color: #0f172a; }\n".repeat(100);
        let gzipped = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&raw).unwrap();
            e.finish().unwrap()
        };
        let mut resp = Response::new(Body::from(gzipped.clone()));
        resp.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/css"));
        resp.headers_mut().insert(
            "cache-control",
            HeaderValue::from_static("public, max-age=60"),
        );
        resp.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        resp.headers_mut()
            .insert(header::ETAG, HeaderValue::from_static("\"css-1\""));
        let (parts, body) = resp.into_parts();
        let sent = c.store_or_stream(&plan(), None, parts, body).await;
        assert_eq!(sent.headers().get("x-cache").unwrap(), "MISS");
        assert!(sent.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(sent.headers().get(header::ETAG).unwrap(), "W/\"css-1\"");
        let out = axum::body::to_bytes(sent.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(out.as_ref(), raw.as_slice());
        let CacheLookup::Hit { body: cached, .. } = c.get(&plan().key, None, None) else {
            panic!("decoded identity response should be stored in cache");
        };
        assert_eq!(cached.as_ref(), raw.as_slice());

        // Cache-Control: no-transform leaves backend gzip untouched and uncached
        let c2 = cache();
        let mut no_tx = Response::new(Body::from(gzipped.clone()));
        no_tx
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/css"));
        no_tx.headers_mut().insert(
            "cache-control",
            HeaderValue::from_static("public, max-age=60, no-transform"),
        );
        no_tx
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let (parts, body) = no_tx.into_parts();
        let sent = c2.store_or_stream(&plan(), None, parts, body).await;
        assert_eq!(
            sent.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(c2.stats().0, 0);

        // Non-compressible content types leave backend gzip untouched
        let c3 = cache();
        let mut binary = Response::new(Body::from(gzipped));
        binary.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        binary.headers_mut().insert(
            "cache-control",
            HeaderValue::from_static("public, max-age=60"),
        );
        binary
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let (parts, body) = binary.into_parts();
        let sent = c3.store_or_stream(&plan(), None, parts, body).await;
        assert_eq!(
            sent.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(c3.stats().0, 0);
    }

    #[test]
    fn refusals_are_read_from_the_headers() {
        let mut h = axum::http::HeaderMap::new();
        assert!(may_store(&h, 1024));
        h.insert("content-length", HeaderValue::from_static("4096"));
        assert!(!may_store(&h, 1024), "longer than the cache keeps");
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            "cache-control",
            HeaderValue::from_static("private, max-age=60"),
        );
        assert!(!may_store(&h, 1024));
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    fn cache(max_size_mb: usize) -> ResponseCache {
        ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            max_size_mb,
            ..Default::default()
        })
    }

    fn fresh() -> Vec<(String, String)> {
        vec![("cache-control".to_string(), "max-age=60".to_string())]
    }

    fn key(n: usize) -> String {
        ResponseCache::build_key("GET", "pqcrypta.com", &format!("/page-{n}"))
    }

    /// Any number of distinct URLs leaves the cache within its size, with
    /// every byte of every entry counted.
    #[test]
    fn distinct_urls_never_take_the_cache_past_its_size() {
        let c = cache(1);
        for n in 0..20_000 {
            c.put(&key(n), 200, &fresh(), Bytes::from_static(b"tiny"));
        }
        let (entries, bytes) = c.stats();
        assert!(bytes <= 1024 * 1024, "{bytes} bytes held");
        assert!(entries <= 1024 * 1024 / ENTRY_OVERHEAD, "{entries} entries");
        assert!(entries > 0);
        let queues = c.queues.lock();
        assert_eq!(queues.small_bytes + queues.main_bytes, bytes);
        assert!(queues.small.len() + queues.main.len() <= entries + 1);
    }

    /// An entry in use outlives a run of URLs each asked for once.
    #[test]
    fn an_entry_in_use_survives_urls_requested_once() {
        let c = cache(1);
        let wanted = ResponseCache::build_key("GET", "pqcrypta.com", "/wanted");
        c.put(&wanted, 200, &fresh(), Bytes::from(vec![1u8; 2048]));
        for _ in 0..3 {
            assert!(matches!(
                c.get(&wanted, None, None),
                CacheLookup::Hit { .. }
            ));
        }
        for n in 0..20_000 {
            c.put(&key(n), 200, &fresh(), Bytes::from_static(b"tiny"));
            if n % 500 == 0 {
                assert!(
                    matches!(c.get(&wanted, None, None), CacheLookup::Hit { .. }),
                    "evicted after {n} one-off entries"
                );
            }
        }
    }

    #[test]
    fn replacing_an_entry_counts_it_once() {
        let c = cache(1);
        c.put(&key(1), 200, &fresh(), Bytes::from(vec![0u8; 1000]));
        let first = c.stats().1;
        c.put(&key(1), 200, &fresh(), Bytes::from(vec![0u8; 3000]));
        assert_eq!(c.stats(), (1, first + 2000));
        c.purge_all();
        assert_eq!(c.stats(), (0, 0));
    }

    #[test]
    fn expired_entries_are_swept_with_their_queue_slots() {
        let c = cache(1);
        // An HTTP date holds whole seconds, and a stated lifetime under one is
        // not cached. "Now plus two seconds" came out anywhere from one to two
        // seconds away, so on a slow runner the last puts arrived with less
        // than a second left and were not stored. An expiry three whole
        // seconds past the current second leaves every put at least one
        // however slowly they run, and the wait below is to that exact second.
        let expiry = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 3).unwrap();
        let soon = jiff::fmt::rfc2822::DateTimePrinter::new()
            .timestamp_to_rfc9110_string(&expiry)
            .unwrap();
        for n in 0..50 {
            c.put(
                &key(n),
                200,
                &[("expires".to_string(), soon.clone())],
                Bytes::from_static(b"x"),
            );
        }
        c.put(&key(999), 200, &fresh(), Bytes::from_static(b"x"));
        assert_eq!(c.stats().0, 51);
        let until_expired =
            expiry.duration_since(jiff::Timestamp::now()) + jiff::SignedDuration::from_millis(150);
        std::thread::sleep(Duration::try_from(until_expired).unwrap_or_default());
        c.evict_expired();
        assert_eq!(c.stats().0, 1);
        let queues = c.queues.lock();
        assert_eq!(queues.small.len() + queues.main.len(), 1);
    }
}

#[cfg(test)]
mod freshness_tests {
    use super::*;

    #[test]
    fn http_dates_are_read_in_all_three_forms() {
        // RFC 9110 section 5.6.7's example, in each form a recipient accepts
        let at = "1994-11-06T08:49:37Z".parse::<jiff::Timestamp>().unwrap();
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(at));
        assert_eq!(http_date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(at));
        assert_eq!(http_date("Sun Nov  6 08:49:37 1994"), Some(at));
        assert_eq!(http_date("  Sun, 06 Nov 1994 08:49:37 GMT "), Some(at));
        // A weekday that is not the date's, and values that are not dates
        assert_eq!(http_date("Mon, 06 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(http_date("Monday, 06-Nov-94 08:49:37 GMT"), None);
        assert_eq!(http_date("Mon Nov  6 08:49:37 1994"), None);
        assert_eq!(http_date("Sunday, 06-Nov-1994 08:49:37 GMT"), None);
        assert_eq!(http_date("0"), None);
        assert_eq!(http_date(""), None);
    }

    #[test]
    fn rfc850_years_are_never_more_than_50_years_ahead() {
        let now = jiff::Timestamp::now()
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .year();
        // 50 years ahead is still ahead; 51 is the century before
        for (ahead, year) in [(50, now + 50), (51, now + 51 - 100), (0, now)] {
            let first = jiff::civil::date(now + ahead, 1, 1);
            let printed = format!(
                "{}, 01-Jan-{:02} 00:00:00 GMT",
                jiff::civil::date(year, 1, 1).strftime("%A"),
                first.year().rem_euclid(100)
            );
            let read = http_date(&printed)
                .unwrap_or_else(|| panic!("{printed} is a date"))
                .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                .year();
            assert_eq!(read, year, "{printed}");
        }
    }

    fn cache() -> ResponseCache {
        ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            ..Default::default()
        })
    }

    fn stored(headers: &[(&str, &str)], status: u16, credentialed: bool) -> bool {
        let c = cache();
        let key = ResponseCache::build_key("GET", "pqcrypta.com", "/thing");
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        c.put_for(
            &key,
            credentialed,
            status,
            &headers,
            Bytes::from_static(b"body"),
        );
        c.stats().0 > 0
    }

    /// A response with a field the cache cannot read as text is not stored:
    /// the field may be the Set-Cookie or Cache-Control its decision reads
    #[test]
    fn a_field_the_cache_cannot_read_keeps_the_response_out() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("cache-control", "public, max-age=60".parse().unwrap());
        assert!(may_store(&h, 1 << 20));
        h.insert(
            "set-cookie",
            axum::http::HeaderValue::from_bytes(b"session=abc; display=J\xe9").unwrap(),
        );
        assert!(!may_store(&h, 1 << 20));
    }

    /// A 304, however long the origin says to keep it, is not stored: the
    /// key holds no request validators, and a request without one would be
    /// answered with no body
    #[test]
    fn a_304_is_never_stored() {
        for headers in [
            &[("cache-control", "public, max-age=31536000, immutable")][..],
            &[("cache-control", "s-maxage=300")][..],
            &[][..],
        ] {
            assert!(!stored(headers, 304, false), "{headers:?}");
        }
        assert!(!stored(&[("cache-control", "max-age=60")], 103, false));
        assert!(stored(&[("cache-control", "max-age=60")], 200, false));
    }

    /// A lifetime past what an Instant can add (RFC 9111 section 1.2.2) is
    /// kept as 2^31 seconds, from max-age and s-maxage alike
    #[test]
    fn a_lifetime_too_long_to_represent_is_two_to_the_31() {
        for h in [
            ("cache-control", "max-age=18446744073709551615"),
            ("cache-control", "public, s-maxage=18446744073709551615"),
        ] {
            assert!(stored(&[h], 200, false), "{h:?}");
        }
    }

    #[test]
    fn a_lifetime_of_zero_is_not_kept() {
        assert!(!stored(&[("cache-control", "max-age=0")], 200, false));
        assert!(!stored(
            &[("cache-control", "max-age=60, s-maxage=0")],
            200,
            false
        ));
        assert!(stored(
            &[("cache-control", "max-age=0, s-maxage=60")],
            200,
            false
        ));
    }

    #[test]
    fn expires_is_read_when_cache_control_states_no_lifetime() {
        let past = "Thu, 19 Nov 1981 08:52:00 GMT";
        let future = jiff::fmt::rfc2822::DateTimePrinter::new()
            .timestamp_to_rfc9110_string(
                &(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)),
            )
            .unwrap();
        assert!(!stored(&[("expires", past)], 200, false));
        assert!(!stored(&[("expires", "0")], 200, false));
        assert!(stored(&[("expires", &future)], 200, false));
        // max-age wins over Expires
        assert!(stored(
            &[("cache-control", "max-age=60"), ("expires", past)],
            200,
            false
        ));
        assert!(!stored(&[("pragma", "no-cache")], 200, false));
    }

    #[test]
    fn a_request_with_a_cookie_keeps_only_what_the_origin_called_cacheable() {
        assert!(stored(&[], 200, false), "the default lifetime, no cookie");
        assert!(!stored(&[], 200, true), "nothing stated, a cookie");
        assert!(stored(&[("cache-control", "max-age=60")], 200, true));
        assert!(stored(&[("cache-control", "public")], 200, true));
    }

    #[test]
    fn an_entry_on_the_default_lifetime_is_not_served_to_a_request_with_a_cookie() {
        let c = cache();
        let key = ResponseCache::build_key("GET", "pqcrypta.com", "/thing");
        c.put(&key, 200, &[], Bytes::from_static(b"body"));
        assert!(matches!(
            c.get_for(&key, false, None, None),
            CacheLookup::Hit { .. }
        ));
        assert!(matches!(
            c.get_for(&key, true, None, None),
            CacheLookup::Miss
        ));
    }

    #[test]
    fn if_modified_since_compares_dates() {
        let c = cache();
        let key = ResponseCache::build_key("GET", "pqcrypta.com", "/thing");
        c.put(
            &key,
            200,
            &[
                ("cache-control".to_string(), "max-age=60".to_string()),
                (
                    "last-modified".to_string(),
                    "Mon, 09 Nov 2026 10:00:00 GMT".to_string(),
                ),
            ],
            Bytes::from_static(b"body"),
        );
        // Earlier than the change, though "Wed" sorts after "Mon" as text
        assert!(matches!(
            c.get(&key, None, Some("Wed, 01 Jan 2020 00:00:00 GMT")),
            CacheLookup::Hit { .. }
        ));
        assert!(matches!(
            c.get(&key, None, Some("Mon, 09 Nov 2026 10:00:00 GMT")),
            CacheLookup::NotModified { .. }
        ));
        assert!(matches!(
            c.get(&key, None, Some("Tue, 10 Nov 2026 00:00:00 GMT")),
            CacheLookup::NotModified { .. }
        ));
        assert!(matches!(
            c.get(&key, None, Some("not a date")),
            CacheLookup::Hit { .. }
        ));
    }

    #[test]
    fn if_none_match_reads_a_list() {
        let c = cache();
        let key = ResponseCache::build_key("GET", "pqcrypta.com", "/thing");
        c.put(
            &key,
            200,
            &[
                ("cache-control".to_string(), "max-age=60".to_string()),
                ("etag".to_string(), "\"v2\"".to_string()),
            ],
            Bytes::from_static(b"body"),
        );
        assert!(matches!(
            c.get(&key, Some("\"v1\", W/\"v2\""), None),
            CacheLookup::NotModified { .. }
        ));
        assert!(matches!(
            c.get(&key, Some("\"v1\""), None),
            CacheLookup::Hit { .. }
        ));
    }

    #[test]
    fn the_plan_follows_the_request() {
        let c = ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            excluded_paths: vec!["/auth".to_string()],
            excluded_hosts: vec!["api.pqcrypta.com".to_string()],
            ..Default::default()
        });
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut map = HeaderMap::new();
            for (k, v) in pairs {
                map.insert(*k, HeaderValue::from_static(v));
            }
            map
        };
        let plan = |method: Method, headers: &HeaderMap, host: &str, path: &str| {
            c.plan(&method, headers, host, path, None)
        };
        let get = plan(Method::GET, &h(&[]), "pqcrypta.com", "/page").expect("cacheable");
        assert!(get.lookup && !get.credentialed);
        // A HEAD is answered from the GET's entry
        let head = plan(Method::HEAD, &h(&[]), "pqcrypta.com", "/page").expect("cacheable");
        assert_eq!(head.key, get.key);
        assert!(plan(Method::POST, &h(&[]), "pqcrypta.com", "/page").is_none());
        assert!(plan(Method::GET, &h(&[]), "pqcrypta.com", "/auth/login").is_none());
        assert!(plan(Method::GET, &h(&[]), "api.pqcrypta.com", "/page").is_none());
        for refused in [
            [("authorization", "Bearer x")],
            [("range", "bytes=0-1")],
            [("cache-control", "no-store")],
        ] {
            assert!(plan(Method::GET, &h(&refused), "pqcrypta.com", "/page").is_none());
        }
        let cookie = plan(
            Method::GET,
            &h(&[("cookie", "a=b")]),
            "pqcrypta.com",
            "/page",
        );
        assert!(cookie.expect("cacheable").credentialed);
        for fresh in [
            [("cache-control", "no-cache")],
            [("cache-control", "max-age=0")],
            [("pragma", "no-cache")],
        ] {
            let p = plan(Method::GET, &h(&fresh), "pqcrypta.com", "/page").expect("cacheable");
            assert!(!p.lookup, "{fresh:?} asks for the origin's answer");
        }
        // The query is part of the key
        let with_query = c
            .plan(&Method::GET, &h(&[]), "pqcrypta.com", "/page", Some("a=1"))
            .expect("cacheable");
        assert_ne!(with_query.key, get.key);
    }
}

#[cfg(test)]
mod vary_tests {
    use super::*;

    fn cache() -> ResponseCache {
        ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            ..Default::default()
        })
    }

    /// Store one response carrying `vary`, and report whether it was kept.
    fn cached_with_vary(vary: &str) -> bool {
        let c = cache();
        let key = ResponseCache::build_key("GET", "pqcrypta.com", "/thing");
        let mut headers = vec![("cache-control".to_string(), "max-age=60".to_string())];
        if !vary.is_empty() {
            headers.push(("vary".to_string(), vary.to_string()));
        }
        c.put(&key, 200, &headers, Bytes::from_static(b"body"));
        c.stats().0 > 0
    }

    #[test]
    fn a_response_that_varies_on_nothing_is_cached() {
        assert!(cached_with_vary(""), "the ordinary case must still cache");
    }

    #[test]
    fn accept_encoding_is_the_one_safe_variance() {
        // This cache sits inside the compression layer and stores only identity
        // bodies, so one entry is correct for every client whatever encoding
        // or dictionary they asked for.
        assert!(cached_with_vary("Accept-Encoding"));
        assert!(cached_with_vary("accept-encoding"));
        assert!(cached_with_vary("Accept-Encoding, Available-Dictionary"));
        assert!(cached_with_vary("available-dictionary"));
        assert!(!cached_with_vary("Available-Dictionary, Cookie"));
    }

    #[test]
    fn varying_on_a_user_identifying_header_is_never_cached() {
        // The failure this prevents is one user's personalised response being
        // handed to another, which is a leak rather than a staleness bug — the
        // key is METHOD|host|path and cannot tell the two requests apart.
        assert!(!cached_with_vary("Cookie"));
        assert!(!cached_with_vary("Authorization"));
    }

    #[test]
    fn varying_on_origin_is_never_cached() {
        // Routes reflecting an origin from an allowlist emit `Vary: Origin`.
        // Caching one would return an `Access-Control-Allow-Origin` naming one
        // origin to a request from another.
        assert!(!cached_with_vary("Origin"));
    }

    #[test]
    fn varying_on_a_content_negotiation_header_is_never_cached() {
        assert!(!cached_with_vary("Accept-Language"));
        assert!(!cached_with_vary("Accept"));
        assert!(!cached_with_vary("User-Agent"));
    }

    #[test]
    fn vary_star_is_never_cached() {
        assert!(!cached_with_vary("*"));
    }

    #[test]
    fn a_list_is_refused_when_any_member_is_unsupported() {
        // The safe member must not excuse the unsafe one.
        assert!(!cached_with_vary("Accept-Encoding, Cookie"));
        assert!(!cached_with_vary("Cookie, Accept-Encoding"));
        assert!(cached_with_vary("Accept-Encoding, accept-encoding"));
    }

    #[test]
    fn whitespace_and_case_do_not_smuggle_a_header_past_the_check() {
        assert!(!cached_with_vary("  cOoKiE  "));
        assert!(cached_with_vary("  Accept-Encoding  "));
    }
}

#[cfg(test)]
mod purge_tests {

    /// The first GET to miss fetches; an identical one waits for it and is
    /// answered from what it stored, and goes on alone when nothing was.
    #[tokio::test]
    async fn identical_misses_wait_for_one_fetch() {
        let cache = Arc::new(ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            ..ResponseCacheConfig::default()
        }));
        let http3 = crate::config::Http3Config {
            coalescing_max_wait_ms: 2_000,
            ..crate::config::Http3Config::default()
        };
        cache.configure_collapse(&http3);
        let headers = HeaderMap::new();
        let plan = cache
            .plan(&Method::GET, &headers, "example.com", "/page", None)
            .expect("a cacheable GET");

        let (first, leading) = cache.lookup(&plan, &Method::GET, "/page", None, None).await;
        assert!(matches!(first, CacheLookup::Miss));
        let leading = leading.expect("the first miss leads");

        let follower = {
            let cache = Arc::clone(&cache);
            let plan = plan.clone();
            tokio::spawn(
                async move { cache.lookup(&plan, &Method::GET, "/page", None, None).await },
            )
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!follower.is_finished(), "it waits for the fetch");
        cache.put_for(
            &plan.key,
            false,
            200,
            &[("cache-control".to_string(), "max-age=60".to_string())],
            Bytes::from_static(b"page"),
        );
        drop(leading);
        let (found, led) = follower.await.unwrap();
        assert!(matches!(found, CacheLookup::Hit { .. }));
        assert!(led.is_none());

        // Nothing stored: the waiting request goes on by itself, unled
        let other = cache
            .plan(&Method::GET, &headers, "example.com", "/private", None)
            .unwrap();
        let (_, leading) = cache
            .lookup(&other, &Method::GET, "/private", None, None)
            .await;
        let waiting = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                cache
                    .lookup(&other, &Method::GET, "/private", None, None)
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(leading);
        let (found, led) = waiting.await.unwrap();
        assert!(matches!(found, CacheLookup::Miss));
        assert!(led.is_none());
    }

    use super::*;

    fn cache() -> ResponseCache {
        ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            ..Default::default()
        })
    }

    /// Seed one entry, going through `build_key` so the tests exercise the same
    /// key shape the purge selectors parse.
    fn seed(c: &ResponseCache, method: &str, host: &str, path: &str) {
        c.put(
            &ResponseCache::build_key(method, host, path),
            200,
            &[("cache-control".to_string(), "max-age=60".to_string())],
            Bytes::from_static(b"body"),
        );
    }

    fn seed_a_few(c: &ResponseCache) {
        seed(c, "GET", "pqcrypta.com", "/robots.txt");
        seed(c, "GET", "pqcrypta.com", "/sitemaps/sitemap.xml");
        seed(c, "GET", "pqcrypta.com", "/sitemaps/sitemap-ja4.xml");
        seed(c, "HEAD", "pqcrypta.com", "/robots.txt");
        seed(c, "GET", "pqpdf.com", "/robots.txt");
        seed(c, "GET", "pqpdf.com", "/sitemaps/sitemap.xml");
    }

    #[test]
    fn purging_everything_empties_the_store_and_the_byte_count() {
        let c = cache();
        seed_a_few(&c);
        let (before, bytes) = c.stats();
        assert_eq!(before, 6);
        assert!(bytes > 0);

        assert_eq!(c.purge_all(), 6);
        assert_eq!(c.stats(), (0, 0), "byte accounting must reset too");
    }

    #[test]
    fn purging_a_host_leaves_the_others_warm() {
        let c = cache();
        seed_a_few(&c);
        // Three entries for pqcrypta.com across two methods.
        assert_eq!(c.purge_host("pqcrypta.com"), 4);
        assert_eq!(c.stats().0, 2, "pqpdf.com must be untouched");
    }

    #[test]
    fn a_host_purge_is_case_insensitive() {
        // build_key lowercases the host, so an operator typing it differently
        // would otherwise purge nothing and be told "0 entries" for a host that
        // is plainly cached.
        let c = cache();
        seed_a_few(&c);
        assert_eq!(c.purge_host("PQCrypta.COM"), 4);
    }

    #[test]
    fn a_prefix_purge_crosses_hosts_but_respects_the_path() {
        let c = cache();
        seed_a_few(&c);
        // Two sitemaps on pqcrypta.com, one on pqpdf.com.
        assert_eq!(c.purge_prefix("/sitemaps/"), 3);
        let (left, _) = c.stats();
        assert_eq!(left, 3, "only the robots.txt entries remain");
    }

    #[test]
    fn a_host_prefix_purge_takes_that_path_on_that_host_only() {
        let c = cache();
        seed_a_few(&c);
        // pqcrypta.com's two sitemaps; pqpdf.com's sitemap and every
        // robots.txt stay cached.
        assert_eq!(c.purge_host_prefix("PQCrypta.com", "/sitemaps/"), 2);
        assert_eq!(c.stats().0, 4);
        assert_eq!(c.purge_url("pqpdf.com", "/sitemaps/sitemap.xml"), 1);
    }

    #[test]
    fn a_host_prefix_purge_does_not_take_a_host_that_ends_the_same() {
        let c = cache();
        seed(&c, "GET", "pqcrypta.com", "/entropy/");
        seed(&c, "GET", "api.pqcrypta.com", "/entropy/generate");
        assert_eq!(c.purge_host_prefix("pqcrypta.com", "/entropy/"), 1);
        assert_eq!(c.stats().0, 1, "api.pqcrypta.com is another host");
    }

    #[test]
    fn a_url_purge_takes_every_method_for_that_one_path() {
        let c = cache();
        seed_a_few(&c);
        // GET and HEAD are separate keys; purging the URL must take both, or
        // the operator fixes the page and the HEAD probe still sees the old one.
        assert_eq!(c.purge_url("pqcrypta.com", "/robots.txt"), 2);
        assert_eq!(c.stats().0, 4);
    }

    #[test]
    fn a_url_purge_does_not_match_a_longer_path() {
        let c = cache();
        seed(&c, "GET", "pqcrypta.com", "/sitemaps/sitemap.xml");
        seed(&c, "GET", "pqcrypta.com", "/sitemaps/sitemap-ja4.xml");
        // Suffix matching must not let /sitemap.xml also claim
        // /sitemap-ja4.xml, nor the reverse.
        assert_eq!(c.purge_url("pqcrypta.com", "/sitemaps/sitemap.xml"), 1);
        assert_eq!(c.stats().0, 1);
    }

    #[test]
    fn purging_something_absent_removes_nothing_and_says_so() {
        let c = cache();
        seed_a_few(&c);
        assert_eq!(c.purge_host("example.com"), 0);
        assert_eq!(c.purge_url("pqcrypta.com", "/nope"), 0);
        assert_eq!(c.purge_prefix("/nope/"), 0);
        assert_eq!(c.stats().0, 6, "a miss must not disturb the cache");
    }

    #[test]
    fn the_shared_cache_is_one_instance() {
        // The whole point: five listeners previously held five caches, so a
        // purge cleared one and the rest kept serving the old body.
        let cfg = ResponseCacheConfig {
            enabled: true,
            ..Default::default()
        };
        let a = shared(&cfg);
        let b = shared(&cfg);
        assert!(Arc::ptr_eq(&a, &b));

        seed(&a, "GET", "pqcrypta.com", "/robots.txt");
        assert_eq!(
            b.stats().0,
            1,
            "a write through one handle is visible in the other"
        );
        a.purge_all();
        assert_eq!(b.stats().0, 0);
    }

    /// A host or URL purge selects by the key's own fields: a path holding
    /// "|host|" on another host is not that host's
    #[test]
    fn host_and_url_purges_match_the_keys_fields() {
        let c = cache();
        seed(&c, "GET", "pqcrypta.com", "/proxy/|pqpdf.com|/robots.txt");
        seed(&c, "GET", "pqpdf.com", "/robots.txt");
        assert_eq!(c.purge_url("pqpdf.com", "/robots.txt"), 1);
        assert_eq!(c.purge_host("pqpdf.com"), 0);
        assert_eq!(c.purge_host("pqcrypta.com"), 1);
    }

    /// Excluded hosts compare without regard to case or port, as host names do
    #[test]
    fn excluded_hosts_match_without_case_or_port() {
        let c = ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            excluded_hosts: vec!["Admin.Example.COM".into(), ".Internal.Local".into()],
            ..Default::default()
        });
        assert!(c.is_excluded_host("admin.example.com"));
        assert!(c.is_excluded_host("ADMIN.EXAMPLE.COM:8443"));
        assert!(c.is_excluded_host("api.internal.local:443"));
        assert!(c.is_excluded_host("INTERNAL.LOCAL"));
        assert!(!c.is_excluded_host("notinternal.local"));
    }

    #[tokio::test]
    async fn steering_coalesce_isolates_host_cookie_vary_and_shares_cacheable_get_head() {
        let c = Arc::new(ResponseCache::new(ResponseCacheConfig {
            enabled: true,
            ..Default::default()
        }));
        c.configure_collapse(&crate::config::Http3Config {
            coalescing_enabled: false,
            ..Default::default()
        });
        let steering_wait = Some(Duration::from_millis(250));

        // 1. Different hosts never coalesce even for identical paths.
        let p_alpha = c
            .plan(&Method::GET, &HeaderMap::new(), "alpha.test", "/item", None)
            .unwrap();
        let p_beta = c
            .plan(&Method::GET, &HeaderMap::new(), "beta.test", "/item", None)
            .unwrap();
        let (r1, l1, w1) = c
            .lookup_response_with_steering(
                &p_alpha,
                &Method::GET,
                "/item",
                &HeaderMap::new(),
                steering_wait,
            )
            .await;
        assert!(r1.is_none() && l1.is_some() && !w1);
        let (r2, l2, w2) = c
            .lookup_response_with_steering(
                &p_beta,
                &Method::GET,
                "/item",
                &HeaderMap::new(),
                steering_wait,
            )
            .await;
        assert!(r2.is_none() && l2.is_some() && !w2);
        drop((l1, l2));

        // 2. Credentialed requests whose origin response is uncacheable miss and fetch separately.
        let mut h_alice = HeaderMap::new();
        h_alice.insert(header::COOKIE, "session=alice".parse().unwrap());
        let mut h_bob = HeaderMap::new();
        h_bob.insert(header::COOKIE, "session=bob".parse().unwrap());
        let p_alice = c
            .plan(&Method::GET, &h_alice, "example.test", "/profile", None)
            .unwrap();
        let p_bob = c
            .plan(&Method::GET, &h_bob, "example.test", "/profile", None)
            .unwrap();
        let (r_a, lead_a, _) = c
            .lookup_response_with_steering(
                &p_alice,
                &Method::GET,
                "/profile",
                &h_alice,
                steering_wait,
            )
            .await;
        assert!(r_a.is_none());
        let lead_a = lead_a.expect("alice leads");

        let c_bob = Arc::clone(&c);
        let bob_task = tokio::spawn(async move {
            c_bob
                .lookup_response_with_steering(
                    &p_bob,
                    &Method::GET,
                    "/profile",
                    &h_bob,
                    steering_wait,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        // Origin responds without `public`/explicit lifetime -> not stored for cookie requests.
        c.put_for(
            &p_alice.key,
            p_alice.credentialed,
            200,
            &[],
            Bytes::from_static(b"alice"),
        );
        drop(lead_a);
        let (bob_cached, _, _) = bob_task.await.unwrap();
        assert!(
            bob_cached.is_none(),
            "bob must fetch his own uncacheable cookie response"
        );

        // 3. Public cacheable GET + HEAD share via Leading cleanly (HEAD receives empty body).
        let p_pub = c
            .plan(
                &Method::GET,
                &HeaderMap::new(),
                "example.test",
                "/pub",
                None,
            )
            .unwrap();
        let (pub_r, lead_pub, _) = c
            .lookup_response_with_steering(
                &p_pub,
                &Method::GET,
                "/pub",
                &HeaderMap::new(),
                steering_wait,
            )
            .await;
        assert!(pub_r.is_none());
        let lead_pub = lead_pub.expect("public GET leads");
        let c_head = Arc::clone(&c);
        let p_head = c
            .plan(
                &Method::HEAD,
                &HeaderMap::new(),
                "example.test",
                "/pub",
                None,
            )
            .unwrap();
        let head_task = tokio::spawn(async move {
            c_head
                .lookup_response_with_steering(
                    &p_head,
                    &Method::HEAD,
                    "/pub",
                    &HeaderMap::new(),
                    steering_wait,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        c.put_for(
            &p_pub.key,
            false,
            200,
            &[("cache-control".into(), "public, max-age=60".into())],
            Bytes::from_static(b"shared-body"),
        );
        drop(lead_pub);
        let (head_resp, _, head_waited) = head_task.await.unwrap();
        assert!(head_waited);
        let head_resp = head_resp.expect("HEAD should hit cached entry");
        assert_eq!(
            head_resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            "11"
        );
    }
}
