// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opt-in QUIC Transport-Aware Origin Steering (`[transport_steering]`).
//!
//! Off by default (`enabled = false`), with each sub-feature independently
//! toggleable:
//!
//! - **Constrained-client classification**: measured from the connection's own
//!   QUIC path statistics (`rtt_ms`, `packet_loss_bps`, `cwnd_bytes`) against
//!   configurable thresholds.
//! - **Weighted / canary / affinity guardrail**: any pool using weighted
//!   routing, a canary ramp, session affinity, or IP/consistent hashing is
//!   excluded from steering so operator rollout percentages stay exact.
//! - **RFC 5861 stale serving**: stale responses are served *only* when the
//!   origin explicitly granted `stale-while-revalidate` or `stale-if-error`
//!   and the stale age is strictly within that grant window.
//! - **Pacing & coalescing**: optional byte pacing and safe-GET coalescing
//!   for constrained links.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::bounded::Ceiling;

const MAX_COALESCE_KEYS: usize = 4_096;
const SWEEP_GAP: Duration = Duration::from_secs(30);

static SHARED: LazyLock<TransportSteering> = LazyLock::new(TransportSteering::new);

/// Return the process-wide transport steering coordinator.
pub fn shared() -> &'static TransportSteering {
    &SHARED
}

/// Apply `[transport_steering]` configuration at startup and reload.
pub fn configure(config: &TransportSteeringConfig) {
    SHARED.configure(config);
}

/// Opt-in configuration for `[transport_steering]` (all features off by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportSteeringConfig {
    /// Master opt-in switch. Default: false.
    pub enabled: bool,
    /// Enable transport-aware pacing hints for constrained clients. Default: false.
    pub pacing_enabled: bool,
    /// Enable safe-method origin request coalescing for constrained clients. Default: false.
    pub coalescing_enabled: bool,
    /// Enable RFC 5861 stale serving for constrained clients within origin grants. Default: false.
    pub stale_fallback_enabled: bool,
    /// Smoothed RTT (milliseconds) at or above which a client path is constrained. Default: 150.
    pub rtt_threshold_ms: u64,
    /// Packet loss ratio in basis points (100 bps = 1%) for constrained classification. Default: 200 (2%).
    pub loss_threshold_bps: u32,
    /// Congestion window (bytes) at or below which a path is constrained. Default: 16384.
    pub cwnd_threshold_bytes: u64,
    /// In-flight coalescing join window in milliseconds. Default: 15.
    pub coalesce_window_ms: u64,
    /// Optional bytes-per-second pacing ceiling for constrained links (`0` = no extra cap). Default: 0.
    pub max_pacing_bps: u64,
}

impl Default for TransportSteeringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pacing_enabled: false,
            coalescing_enabled: false,
            stale_fallback_enabled: false,
            rtt_threshold_ms: 150,
            loss_threshold_bps: 200,
            cwnd_threshold_bytes: 16_384,
            coalesce_window_ms: 15,
            max_pacing_bps: 0,
        }
    }
}

/// Measured path statistics from the active QUIC connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct PathTelemetry {
    pub rtt_ms: Option<u64>,
    pub packet_loss_bps: Option<u32>,
    pub cwnd_bytes: Option<u64>,
}

impl PathTelemetry {
    /// Extract real measured path statistics from a live QUIC connection.
    pub fn from_quinn_connection(quic: &quinn::Connection) -> Self {
        let Some(path) = quic.path_stats(quinn::PathId::ZERO) else {
            return Self::default();
        };
        let rtt_ms = Some(u64::try_from(path.rtt.as_millis()).unwrap_or(u64::MAX));
        let cwnd_bytes = Some(path.cwnd);
        let packet_loss_bps = (path.sent_packets > 0).then(|| {
            let bps = path
                .lost_packets
                .saturating_mul(10_000)
                .checked_div(path.sent_packets)
                .unwrap_or(0);
            u32::try_from(bps).unwrap_or(u32::MAX)
        });
        Self {
            rtt_ms,
            packet_loss_bps,
            cwnd_bytes,
        }
    }
}

/// Link classification derived strictly from measured [`PathTelemetry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkClass {
    Constrained,
    Unconstrained,
    Unknown,
}

impl PathTelemetry {
    /// Classify this connection path against `[transport_steering]` thresholds.
    pub fn classify(&self, cfg: &TransportSteeringConfig) -> LinkClass {
        if self.rtt_ms.is_none() && self.packet_loss_bps.is_none() && self.cwnd_bytes.is_none() {
            return LinkClass::Unknown;
        }
        let high_rtt = self.rtt_ms.is_some_and(|r| r >= cfg.rtt_threshold_ms);
        let high_loss = self
            .packet_loss_bps
            .is_some_and(|l| l >= cfg.loss_threshold_bps);
        let tiny_cwnd = self
            .cwnd_bytes
            .is_some_and(|c| c > 0 && c <= cfg.cwnd_threshold_bytes);
        if high_rtt || high_loss || tiny_cwnd {
            LinkClass::Constrained
        } else {
            LinkClass::Unconstrained
        }
    }
}

/// Guardrail check: return `false` for any pool with canary ramps, explicit
/// weights, session affinity, or deterministic hashing so rollout percentages
/// and sticky routing remain exact.
pub fn is_pool_steerable(
    strategy: &str,
    has_canary: bool,
    has_affinity: bool,
    has_custom_weights: bool,
) -> bool {
    if has_canary || has_affinity || has_custom_weights {
        return false;
    }
    let normalized = strategy.trim().to_ascii_lowercase();
    !matches!(
        normalized.as_str(),
        "weighted" | "weighted_round_robin" | "ip_hash" | "consistent_hash"
    )
}

/// Explicit RFC 5861 stale freshness windows parsed from an origin's `Cache-Control`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaleGrant {
    pub stale_while_revalidate_secs: Option<u64>,
    pub stale_if_error_secs: Option<u64>,
}

impl StaleGrant {
    /// Parse `stale-while-revalidate=<N>` and `stale-if-error=<N>` directives.
    pub fn parse_cache_control(cache_control: &str) -> Self {
        let mut grant = Self::default();
        for part in cache_control.split(',') {
            let token = part.trim();
            if let Some(val) = token.strip_prefix("stale-while-revalidate=") {
                if let Ok(secs) = val.trim_matches('"').parse::<u64>() {
                    grant.stale_while_revalidate_secs = Some(secs);
                }
            } else if let Some(val) = token.strip_prefix("stale-if-error=") {
                if let Ok(secs) = val.trim_matches('"').parse::<u64>() {
                    grant.stale_if_error_secs = Some(secs);
                }
            }
        }
        grant
    }

    /// Return `true` only if stale serving is allowed strictly within the origin's RFC 5861 grant.
    pub fn allows_stale(
        self,
        stale_age_secs: u64,
        origin_errored: bool,
        cfg: &TransportSteeringConfig,
    ) -> bool {
        if !cfg.enabled || !cfg.stale_fallback_enabled {
            return false;
        }
        if let Some(swr) = self.stale_while_revalidate_secs {
            if stale_age_secs <= swr {
                return true;
            }
        }
        if origin_errored {
            if let Some(sie) = self.stale_if_error_secs {
                if stale_age_secs <= sie {
                    return true;
                }
            }
        }
        false
    }
}

/// Snapshot of transport steering activity and guardrail skips.
#[derive(Debug, Clone, Serialize)]
pub struct TransportSteeringSnapshot {
    pub enabled: bool,
    pub pacing_enabled: bool,
    pub coalescing_enabled: bool,
    pub stale_fallback_enabled: bool,
    pub constrained_requests: u64,
    pub unconstrained_requests: u64,
    pub excluded_pool_skips: u64,
    pub rfc5861_stale_served: u64,
    pub rfc5861_stale_denied: u64,
    pub coalesced_requests: u64,
}

/// Outcome published by a single-flight coalescing leader to waiting requests.
#[derive(Debug, Clone)]
pub struct CoalescedOutcome {
    pub status: http::StatusCode,
    pub headers: http::HeaderMap,
    pub body: bytes::Bytes,
}

/// Role in a single-flight coalescing group for identical GET/HEAD requests on
/// constrained connections.
pub enum CoalesceFlight {
    /// Coalescing is inactive or bypassed; execute normally.
    Bypass,
    /// This request leads the upstream fetch and publishes its outcome on drop/finish.
    Leader(CoalesceLeader),
    /// Another constrained request is already fetching this key; wait for its outcome.
    Waiter(tokio::sync::watch::Receiver<Option<CoalescedOutcome>>),
}

/// Guard held by the single-flight leader; publishes the outcome or clears the slot.
pub struct CoalesceLeader {
    key: String,
    tx: tokio::sync::watch::Sender<Option<CoalescedOutcome>>,
    flights: Arc<DashMap<String, tokio::sync::watch::Receiver<Option<CoalescedOutcome>>>>,
}

impl CoalesceLeader {
    pub fn finish(self, outcome: Option<CoalescedOutcome>) {
        self.flights.remove(&self.key);
        let _ = self.tx.send(outcome);
    }
}

impl Drop for CoalesceLeader {
    fn drop(&mut self) {
        self.flights.remove(&self.key);
    }
}

/// Process-wide transport-aware steering coordinator.
pub struct TransportSteering {
    config: ArcSwap<TransportSteeringConfig>,
    constrained_requests: AtomicU64,
    unconstrained_requests: AtomicU64,
    excluded_pool_skips: AtomicU64,
    rfc5861_stale_served: AtomicU64,
    rfc5861_stale_denied: AtomicU64,
    coalesced_requests: AtomicU64,
    coalesce_keys: DashMap<String, Instant>,
    coalesce_flights: Arc<DashMap<String, tokio::sync::watch::Receiver<Option<CoalescedOutcome>>>>,
    coalesce_cap: Ceiling,
}

impl Default for TransportSteering {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportSteering {
    pub fn new() -> Self {
        Self {
            config: ArcSwap::from_pointee(TransportSteeringConfig::default()),
            constrained_requests: AtomicU64::new(0),
            unconstrained_requests: AtomicU64::new(0),
            excluded_pool_skips: AtomicU64::new(0),
            rfc5861_stale_served: AtomicU64::new(0),
            rfc5861_stale_denied: AtomicU64::new(0),
            coalesced_requests: AtomicU64::new(0),
            coalesce_keys: DashMap::new(),
            coalesce_flights: Arc::new(DashMap::new()),
            coalesce_cap: Ceiling::new(MAX_COALESCE_KEYS, SWEEP_GAP),
        }
    }

    pub fn configure(&self, cfg: &TransportSteeringConfig) {
        self.config.store(Arc::new(cfg.clone()));
    }

    pub fn config(&self) -> Arc<TransportSteeringConfig> {
        self.config.load_full()
    }

    /// Classify path telemetry and record steering eligibility.
    pub fn evaluate_path(
        &self,
        telemetry: &PathTelemetry,
        strategy: &str,
        has_canary: bool,
        has_affinity: bool,
        has_custom_weights: bool,
    ) -> (LinkClass, bool) {
        let cfg = self.config.load();
        if !cfg.enabled {
            return (LinkClass::Unknown, false);
        }
        let class = telemetry.classify(&cfg);
        match class {
            LinkClass::Constrained => {
                self.constrained_requests.fetch_add(1, Ordering::Relaxed);
            }
            LinkClass::Unconstrained => {
                self.unconstrained_requests.fetch_add(1, Ordering::Relaxed);
            }
            LinkClass::Unknown => {}
        }
        if !is_pool_steerable(strategy, has_canary, has_affinity, has_custom_weights) {
            self.excluded_pool_skips.fetch_add(1, Ordering::Relaxed);
            return (class, false);
        }
        (class, class == LinkClass::Constrained)
    }

    /// Attempt to coalesce a safe GET/HEAD request if `coalescing_enabled` and `Constrained`.
    pub fn try_coalesce(&self, key: &str, link: LinkClass) -> bool {
        let cfg = self.config.load();
        if !cfg.enabled || !cfg.coalescing_enabled || link != LinkClass::Constrained {
            return false;
        }
        let now = Instant::now();
        let window = Duration::from_millis(cfg.coalesce_window_ms.max(1));
        if let Some(ts) = self.coalesce_keys.get(key) {
            if now.duration_since(*ts) <= window {
                self.coalesced_requests.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        if self.coalesce_cap.admits(self.coalesce_keys.len(), || {
            let expired: Vec<String> = self
                .coalesce_keys
                .iter()
                .filter(|e| now.duration_since(*e.value()) > window)
                .map(|e| e.key().clone())
                .collect();
            for k in expired {
                self.coalesce_keys.remove(&k);
            }
            self.coalesce_keys.len()
        }) {
            self.coalesce_keys.insert(key.to_string(), now);
        }
        false
    }

    /// Join or lead a single-flight coalescing group for safe GET/HEAD requests
    /// on constrained connections when `coalescing_enabled` is true.
    pub fn coalesce_flight(&self, key: &str, link: LinkClass) -> CoalesceFlight {
        let cfg = self.config.load();
        if !cfg.enabled || !cfg.coalescing_enabled || link != LinkClass::Constrained {
            return CoalesceFlight::Bypass;
        }
        if let Some(rx) = self.coalesce_flights.get(key) {
            self.coalesced_requests.fetch_add(1, Ordering::Relaxed);
            return CoalesceFlight::Waiter(rx.clone());
        }
        if !self
            .coalesce_cap
            .admits(self.coalesce_flights.len(), || self.coalesce_flights.len())
        {
            return CoalesceFlight::Bypass;
        }
        let (tx, rx) = tokio::sync::watch::channel(None);
        self.coalesce_flights.insert(key.to_string(), rx);
        CoalesceFlight::Leader(CoalesceLeader {
            key: key.to_string(),
            tx,
            flights: Arc::clone(&self.coalesce_flights),
        })
    }

    /// Evaluate strict RFC 5861 stale eligibility for an entry past freshness lifetime.
    pub fn check_stale_grant(
        &self,
        cache_control: &str,
        stale_age_secs: u64,
        origin_errored: bool,
    ) -> bool {
        let cfg = self.config.load();
        let grant = StaleGrant::parse_cache_control(cache_control);
        if grant.allows_stale(stale_age_secs, origin_errored, &cfg) {
            self.rfc5861_stale_served.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.rfc5861_stale_denied.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Return whether an expired entry is within its `stale-if-error` window so
    /// a cache miss keeps it available if the origin attempt fails or 5xxs.
    pub fn can_serve_stale_on_error(&self, cache_control: &str, stale_age_secs: u64) -> bool {
        let cfg = self.config.load();
        StaleGrant::parse_cache_control(cache_control).allows_stale(stale_age_secs, true, &cfg)
    }

    pub fn snapshot(&self) -> TransportSteeringSnapshot {
        let cfg = self.config.load();
        TransportSteeringSnapshot {
            enabled: cfg.enabled,
            pacing_enabled: cfg.pacing_enabled,
            coalescing_enabled: cfg.coalescing_enabled,
            stale_fallback_enabled: cfg.stale_fallback_enabled,
            constrained_requests: self.constrained_requests.load(Ordering::Relaxed),
            unconstrained_requests: self.unconstrained_requests.load(Ordering::Relaxed),
            excluded_pool_skips: self.excluded_pool_skips.load(Ordering::Relaxed),
            rfc5861_stale_served: self.rfc5861_stale_served.load(Ordering::Relaxed),
            rfc5861_stale_denied: self.rfc5861_stale_denied.load(Ordering::Relaxed),
            coalesced_requests: self.coalesced_requests.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_weighted_canary_affinity_and_hash_pools() {
        assert!(is_pool_steerable("round_robin", false, false, false));
        assert!(is_pool_steerable("least_connections", false, false, false));
        assert!(!is_pool_steerable("round_robin", true, false, false));
        assert!(!is_pool_steerable("round_robin", false, true, false));
        assert!(!is_pool_steerable("round_robin", false, false, true));
        assert!(!is_pool_steerable(
            "weighted_round_robin",
            false,
            false,
            false
        ));
        assert!(!is_pool_steerable("ip_hash", false, false, false));
        assert!(!is_pool_steerable("consistent_hash", false, false, false));
    }

    #[test]
    fn rfc5861_stale_serving_respects_exact_origin_grant_windows() {
        let steering = TransportSteering::new();
        steering.configure(&TransportSteeringConfig {
            enabled: true,
            stale_fallback_enabled: true,
            ..TransportSteeringConfig::default()
        });

        // No RFC 5861 directive -> strictly denied
        assert!(!steering.check_stale_grant("public, max-age=60", 1, false));
        // Inside stale-while-revalidate window -> allowed
        assert!(steering.check_stale_grant("max-age=60, stale-while-revalidate=30", 30, false));
        // Past stale-while-revalidate window -> denied
        assert!(!steering.check_stale_grant("max-age=60, stale-while-revalidate=30", 31, false));
        // stale-if-error requires actual origin error AND within window
        assert!(!steering.check_stale_grant("max-age=60, stale-if-error=120", 40, false));
        assert!(steering.check_stale_grant("max-age=60, stale-if-error=120", 40, true));
        assert!(!steering.check_stale_grant("max-age=60, stale-if-error=120", 121, true));
    }

    #[test]
    fn classifies_path_from_measured_telemetry_only_and_respects_toggles() {
        let steering = TransportSteering::new();
        // Disabled by default -> no steering
        let bad_link = PathTelemetry {
            rtt_ms: Some(250),
            packet_loss_bps: Some(500),
            cwnd_bytes: Some(8192),
        };
        assert_eq!(
            steering.evaluate_path(&bad_link, "round_robin", false, false, false),
            (LinkClass::Unknown, false)
        );

        steering.configure(&TransportSteeringConfig {
            enabled: true,
            rtt_threshold_ms: 150,
            loss_threshold_bps: 200,
            cwnd_threshold_bytes: 16_384,
            ..TransportSteeringConfig::default()
        });
        assert_eq!(
            steering.evaluate_path(&bad_link, "round_robin", false, false, false),
            (LinkClass::Constrained, true)
        );
        // Excluded when canary is active on pool
        assert_eq!(
            steering.evaluate_path(&bad_link, "round_robin", true, false, false),
            (LinkClass::Constrained, false)
        );
        // Unconstrained path
        let good_link = PathTelemetry {
            rtt_ms: Some(18),
            packet_loss_bps: Some(0),
            cwnd_bytes: Some(65536),
        };
        assert_eq!(
            steering.evaluate_path(&good_link, "round_robin", false, false, false),
            (LinkClass::Unconstrained, false)
        );

        // Threshold boundary checks: crossing ANY single threshold triggers Constrained.
        assert_eq!(
            PathTelemetry {
                rtt_ms: Some(150),
                packet_loss_bps: Some(0),
                cwnd_bytes: Some(65536),
            }
            .classify(&steering.config()),
            LinkClass::Constrained
        );
        assert_eq!(
            PathTelemetry {
                rtt_ms: Some(10),
                packet_loss_bps: Some(200),
                cwnd_bytes: Some(65536),
            }
            .classify(&steering.config()),
            LinkClass::Constrained
        );
        assert_eq!(
            PathTelemetry {
                rtt_ms: Some(10),
                packet_loss_bps: Some(0),
                cwnd_bytes: Some(16_384),
            }
            .classify(&steering.config()),
            LinkClass::Constrained
        );
    }

    #[tokio::test]
    async fn constrained_connection_steers_and_coalesces_while_unconstrained_does_not() {
        use crate::config::{
            AffinityMode, BackendPoolConfig, LoadBalancerConfig, PoolServerConfig, TlsMode,
        };
        use crate::load_balancer::{BackendPool, SelectionContext};

        let steering = TransportSteering::new();
        steering.configure(&TransportSteeringConfig {
            enabled: true,
            coalescing_enabled: true,
            ..TransportSteeringConfig::default()
        });

        let make_srv = |address: &str| PoolServerConfig {
            address: address.to_string(),
            weight: 100,
            priority: 1,
            max_connections: 100,
            timeout_ms: 30_000,
            tls_mode: TlsMode::Terminate,
            tls_cert: None,
            tls_skip_verify: false,
            tls_sni: None,
            cb_failure_threshold: None,
            cb_half_open_delay_secs: None,
            cb_success_threshold: None,
            canary: false,
            canary_weight_percent: 0,
            disable_pooling: false,
            retries: None,
            retry_backoff_ms: None,
            retry_on: None,
        };
        let pool_cfg = BackendPoolConfig {
            name: "api-pool".to_string(),
            algorithm: "round_robin".to_string(),
            health_aware: false,
            affinity: AffinityMode::None,
            affinity_header: None,
            queue_max_size: None,
            queue_timeout_ms: None,
            health_check_path: None,
            health_check_interval_secs: 10,
            servers: vec![make_srv("127.0.0.1:19001"), make_srv("127.0.0.1:19002")],
            canary: None,
        };
        let pool = BackendPool::from_config(&pool_cfg, &LoadBalancerConfig::default());
        for s in pool.get_healthy_servers() {
            if s.id == "127.0.0.1:19001" {
                s.avg_response_time_us
                    .store(80_000, std::sync::atomic::Ordering::Relaxed);
            } else {
                s.avg_response_time_us
                    .store(1_000, std::sync::atomic::Ordering::Relaxed);
            }
        }

        let ctx = SelectionContext {
            client_ip: "127.0.0.1".parse().unwrap(),
            session_cookie: None,
            affinity_header: None,
            path: "/".to_string(),
            host: "localhost".to_string(),
            canary_cookie: None,
            canary_header: None,
            query: None,
            cohort_header: None,
            hash_header: None,
        };
        let constrained = PathTelemetry {
            rtt_ms: Some(250),
            packet_loss_bps: Some(0),
            cwnd_bytes: Some(65_536),
        };
        let unconstrained = PathTelemetry {
            rtt_ms: Some(10),
            packet_loss_bps: Some(0),
            cwnd_bytes: Some(65_536),
        };

        let (c_link, c_steerable) =
            steering.evaluate_path(&constrained, "round_robin", false, false, false);
        assert_eq!(c_link, LinkClass::Constrained);
        assert!(c_steerable);

        let (u_link, u_steerable) =
            steering.evaluate_path(&unconstrained, "round_robin", false, false, false);
        assert_eq!(u_link, LinkClass::Unconstrained);
        assert!(!u_steerable);

        // Constrained connection repeatedly steers to "127.0.0.1:19002" (lowest avg_response_time_us).
        for _ in 0..4 {
            let chosen = pool.select_steered(&ctx).await.unwrap();
            assert_eq!(chosen.server.id, "127.0.0.1:19002");
        }

        // Unconstrained connection on the exact same pool uses round_robin (hits both slow and fast).
        let mut seen = std::collections::HashSet::new();
        for _ in 0..4 {
            let chosen = pool.select_queued(&ctx).await.unwrap();
            seen.insert(chosen.server.id.clone());
        }
        assert!(seen.contains("127.0.0.1:19001") && seen.contains("127.0.0.1:19002"));

        // Single-flight coalescing: first constrained request leads, second awaits leader's outcome.
        let CoalesceFlight::Leader(leader) = steering.coalesce_flight("/items?q=1", c_link) else {
            panic!("expected Leader");
        };
        let CoalesceFlight::Waiter(mut waiter_rx) = steering.coalesce_flight("/items?q=1", c_link)
        else {
            panic!("expected Waiter");
        };
        assert!(matches!(
            steering.coalesce_flight("/items?q=1", u_link),
            CoalesceFlight::Bypass
        ));
        leader.finish(Some(CoalescedOutcome {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::from_static(b"coalesced-ok"),
        }));
        waiter_rx.changed().await.unwrap();
        let outcome = waiter_rx.borrow().clone().unwrap();
        assert_eq!(outcome.body.as_ref(), b"coalesced-ok");
    }
}
