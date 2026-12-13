// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-layer QUIC transport-aware backend steering, adaptive stale grace,
//! compression boosting, and speculative origin pre-warming
//! (`[transport_steering]`).
//!
//! Traditional L7 reverse proxies look only at backend health/latency when
//! picking an upstream or serving stale responses. Over QUIC/HTTP/3 with
//! post-quantum TLS (hybrid ML-KEM key shares + ML-DSA signatures), the client
//! edge leg carries live congestion, RTT, loss, and BDP telemetry inside
//! `noq`/`quinn` that exposes impaired paths immediately:
//!
//! 1. **Transport-biased backend selection**: constrained clients (`Constrained`
//!    tier) steer non-affinity pool algorithms toward the lowest-latency
//!    non-ramping backend (`least_response_time`) instead of round-robining
//!    onto slow origins.
//! 2. **Adaptive Stale-While-Revalidate (SWR) grace**: when a `Constrained` or
//!    `Moderate` client hits an expired cache entry within `swr_grace_secs`
//!    (and origin did not set `no-store`, `private`, or `must-revalidate`), the
//!    edge answers immediately while refreshing in the background.
//! 3. **Constrained link compression boost**: raises Brotli/Zstd/Gzip effort
//!    slightly on constrained radio/high-RTT links to trim wire bytes.
//! 4. **Speculative origin pre-warming**: opens at most one keep-alive TLS/TCP
//!    socket in the background on cache misses when a pool has no idle
//!    connections, amortizing `tls_mode = "reencrypt"` handshake cost behind
//!    PQC QUIC streams.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::bounded::Ceiling;

const MAX_PREWARM_TRACKED: usize = 512;
const SWEEP_GAP: Duration = Duration::from_secs(30);

static SHARED: LazyLock<TransportSteeringEngine> = LazyLock::new(TransportSteeringEngine::new);

/// Process-wide cross-layer transport steering engine.
pub fn shared() -> &'static TransportSteeringEngine {
    &SHARED
}

/// Apply `[transport_steering]` configuration at startup and on reload.
pub fn configure(cfg: &TransportSteeringConfig) {
    SHARED.configure(cfg);
}

/// Cross-layer QUIC transport steering settings (`[transport_steering]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportSteeringConfig {
    /// Enable transport-aware backend steering, SWR grace, and pre-warming. Default: true.
    pub enabled: bool,
    /// Minimum path RTT (ms) classifying a connection as `Constrained`. Default: 150.
    pub constrained_rtt_ms: u64,
    /// Minimum path RTT (ms) classifying a connection as `Moderate`. Default: 60.
    pub moderate_rtt_ms: u64,
    /// Path packet-loss ratio (per-mille, e.g. 20 = 2.0%) triggering `Constrained`. Default: 20.
    pub constrained_loss_permille: u32,
    /// Steer constrained non-affinity pool requests to the fastest healthy server. Default: true.
    pub steer_constrained_to_fastest: bool,
    /// Maximum Stale-While-Revalidate grace window (seconds) for constrained clients. Default: 15.
    pub swr_grace_secs: u64,
    /// Slightly increase Zstd/Brotli/Gzip effort on constrained clients. Default: true.
    pub boost_compression_on_constrained: bool,
    /// Speculatively warm an idle origin connection on cold pool misses. Default: true.
    pub speculative_prewarm: bool,
    /// Minimum cooldown (seconds) between speculative pre-warm dials per backend. Default: 5.
    pub prewarm_cooldown_secs: u64,
}

impl Default for TransportSteeringConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            constrained_rtt_ms: 150,
            moderate_rtt_ms: 60,
            constrained_loss_permille: 20,
            steer_constrained_to_fastest: true,
            swr_grace_secs: 15,
            boost_compression_on_constrained: true,
            speculative_prewarm: true,
            prewarm_cooldown_secs: 5,
        }
    }
}

/// Live link quality tier inferred from QUIC path telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkTier {
    Fast,
    Moderate,
    Constrained,
}

/// Snapshot of a QUIC connection's transport telemetry at request entry.
#[derive(Debug, Clone, Copy)]
pub struct TransportProfile {
    pub tier: NetworkTier,
    pub rtt_ms: u64,
    pub loss_permille: u32,
    pub cwnd_bytes: u64,
    pub bandwidth_bps: Option<u64>,
    pub congestion_events: u64,
    pub mtu: u16,
    pub is_pq_handshake: bool,
    pub early_data: bool,
}

impl TransportProfile {
    /// Sample path telemetry directly from a live `quinn::Connection`.
    pub fn from_quinn(
        quic: &quinn::Connection,
        is_pq_handshake: bool,
        early_data: bool,
    ) -> Self {
        let cfg = SHARED.config.load();
        let path = quic.path_stats(quinn::PathId::ZERO);
        let rtt = path
            .as_ref()
            .map(|p| p.rtt)
            .or_else(|| quic.rtt(quinn::PathId::ZERO))
            .unwrap_or_default();
        let rtt_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
        let (cwnd_bytes, bandwidth_bps, congestion_events, mtu, sent, lost) = match path {
            Some(p) => (
                p.cwnd,
                p.bandwidth_estimate,
                p.congestion_events,
                p.current_mtu,
                p.sent_packets,
                p.lost_packets,
            ),
            None => (0, None, 0, 1200, 0, 0),
        };
        let loss_permille = compute_loss_permille(sent, lost);
        let tier = classify_tier(rtt_ms, loss_permille, cwnd_bytes, is_pq_handshake, &cfg);
        Self {
            tier,
            rtt_ms,
            loss_permille,
            cwnd_bytes,
            bandwidth_bps,
            congestion_events,
            mtu,
            is_pq_handshake,
            early_data,
        }
    }

    /// Construct a profile from explicit metrics (for unit tests and deterministic callers).
    pub fn classify(
        rtt_ms: u64,
        loss_permille: u32,
        cwnd_bytes: u64,
        is_pq_handshake: bool,
        cfg: &TransportSteeringConfig,
    ) -> Self {
        Self {
            tier: classify_tier(rtt_ms, loss_permille, cwnd_bytes, is_pq_handshake, cfg),
            rtt_ms,
            loss_permille,
            cwnd_bytes,
            bandwidth_bps: None,
            congestion_events: 0,
            mtu: 1200,
            is_pq_handshake,
            early_data: false,
        }
    }
}

/// Telemetry report returned by `GET /steering`.
#[derive(Debug, Clone, Serialize)]
pub struct TransportSteeringReport {
    pub enabled: bool,
    pub config: TransportSteeringConfig,
    pub total_observed: u64,
    pub fast_requests: u64,
    pub moderate_requests: u64,
    pub constrained_requests: u64,
    pub pq_constrained_requests: u64,
    pub mean_rtt_ms: f64,
    pub mean_loss_permille: f64,
    pub lb_fast_steers: u64,
    pub swr_grace_hits: u64,
    pub compression_boosts: u64,
    pub prewarm_triggered: u64,
    pub prewarm_cooldown_skips: u64,
}

/// Process-wide coordinator and telemetry accumulator for cross-layer steering.
pub struct TransportSteeringEngine {
    config: ArcSwap<TransportSteeringConfig>,
    fast_requests: AtomicU64,
    moderate_requests: AtomicU64,
    constrained_requests: AtomicU64,
    pq_constrained_requests: AtomicU64,
    rtt_ms_sum: AtomicU64,
    loss_permille_sum: AtomicU64,
    lb_fast_steers: AtomicU64,
    swr_grace_hits: AtomicU64,
    compression_boosts: AtomicU64,
    prewarm_triggered: AtomicU64,
    prewarm_cooldown_skips: AtomicU64,
    prewarm_last: DashMap<String, Instant>,
    prewarm_ceiling: Ceiling,
}

impl Default for TransportSteeringEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportSteeringEngine {
    /// Create a fresh engine with default settings.
    pub fn new() -> Self {
        Self {
            config: ArcSwap::from_pointee(TransportSteeringConfig::default()),
            fast_requests: AtomicU64::new(0),
            moderate_requests: AtomicU64::new(0),
            constrained_requests: AtomicU64::new(0),
            pq_constrained_requests: AtomicU64::new(0),
            rtt_ms_sum: AtomicU64::new(0),
            loss_permille_sum: AtomicU64::new(0),
            lb_fast_steers: AtomicU64::new(0),
            swr_grace_hits: AtomicU64::new(0),
            compression_boosts: AtomicU64::new(0),
            prewarm_triggered: AtomicU64::new(0),
            prewarm_cooldown_skips: AtomicU64::new(0),
            prewarm_last: DashMap::new(),
            prewarm_ceiling: Ceiling::new(MAX_PREWARM_TRACKED, SWEEP_GAP),
        }
    }

    /// Apply new configuration (called at startup and hot-reload).
    pub fn configure(&self, cfg: &TransportSteeringConfig) {
        self.config.store(Arc::new(cfg.clone()));
    }

    /// Observe an incoming request's transport telemetry.
    pub fn observe(&self, profile: &TransportProfile) {
        let cfg = self.config.load();
        if !cfg.enabled {
            return;
        }
        match profile.tier {
            NetworkTier::Fast => {
                self.fast_requests.fetch_add(1, Ordering::Relaxed);
            }
            NetworkTier::Moderate => {
                self.moderate_requests.fetch_add(1, Ordering::Relaxed);
            }
            NetworkTier::Constrained => {
                self.constrained_requests.fetch_add(1, Ordering::Relaxed);
                if profile.is_pq_handshake {
                    self.pq_constrained_requests.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.rtt_ms_sum.fetch_add(profile.rtt_ms, Ordering::Relaxed);
        self.loss_permille_sum
            .fetch_add(u64::from(profile.loss_permille), Ordering::Relaxed);
    }

    /// Whether a pool should steer a non-affinity request to the fastest healthy server.
    pub fn should_steer_fastest(&self, tier: NetworkTier) -> bool {
        let cfg = self.config.load();
        cfg.enabled && cfg.steer_constrained_to_fastest && tier == NetworkTier::Constrained
    }

    /// Record that a load-balancer choice was steered by transport telemetry.
    pub fn record_lb_fast_steer(&self) {
        self.lb_fast_steers.fetch_add(1, Ordering::Relaxed);
    }

    /// Maximum SWR grace window granted to this transport tier.
    pub fn swr_grace(&self, profile: &TransportProfile) -> Duration {
        let cfg = self.config.load();
        if !cfg.enabled || cfg.swr_grace_secs == 0 {
            return Duration::ZERO;
        }
        match profile.tier {
            NetworkTier::Constrained => Duration::from_secs(cfg.swr_grace_secs),
            NetworkTier::Moderate => Duration::from_secs(cfg.swr_grace_secs / 3),
            NetworkTier::Fast => Duration::ZERO,
        }
    }

    /// Record a Stale-While-Revalidate grace hit served to an impaired client.
    pub fn record_swr_hit(&self) {
        self.swr_grace_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether response compression should boost quality to trim bytes on constrained links.
    pub fn should_boost_compression(&self, profile: &TransportProfile) -> bool {
        let cfg = self.config.load();
        let boost = cfg.enabled
            && cfg.boost_compression_on_constrained
            && profile.tier == NetworkTier::Constrained;
        if boost {
            self.compression_boosts.fetch_add(1, Ordering::Relaxed);
        }
        boost
    }

    /// Claim a rate-limited speculative pre-warm slot for `backend_name`.
    /// Returns `true` if a background connect should proceed.
    pub fn try_claim_prewarm(&self, backend_name: &str) -> bool {
        let cfg = self.config.load();
        if !cfg.enabled || !cfg.speculative_prewarm {
            return false;
        }
        let cooldown = Duration::from_secs(cfg.prewarm_cooldown_secs.max(1));
        let now = Instant::now();
        if let Some(mut last) = self.prewarm_last.get_mut(backend_name) {
            if now.duration_since(*last) < cooldown {
                self.prewarm_cooldown_skips.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            *last = now;
            self.prewarm_triggered.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let admitted = self.prewarm_ceiling.admits(self.prewarm_last.len(), || {
            self.prewarm_last
                .retain(|_, ts| now.duration_since(*ts) < cooldown);
            self.prewarm_last.len()
        });
        if !admitted {
            self.prewarm_cooldown_skips.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.prewarm_last.insert(backend_name.to_string(), now);
        self.prewarm_triggered.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Snapshot metrics and active policy for `GET /steering`.
    #[expect(clippy::cast_precision_loss)]
    pub fn snapshot(&self) -> TransportSteeringReport {
        let cfg = (**self.config.load()).clone();
        let fast = self.fast_requests.load(Ordering::Relaxed);
        let moderate = self.moderate_requests.load(Ordering::Relaxed);
        let constrained = self.constrained_requests.load(Ordering::Relaxed);
        let total = fast + moderate + constrained;
        let round2 = |v: f64| (v * 100.0).round() / 100.0;
        let mean_rtt_ms = if total == 0 {
            0.0
        } else {
            round2(self.rtt_ms_sum.load(Ordering::Relaxed) as f64 / total as f64)
        };
        let mean_loss_permille = if total == 0 {
            0.0
        } else {
            round2(self.loss_permille_sum.load(Ordering::Relaxed) as f64 / total as f64)
        };
        TransportSteeringReport {
            enabled: cfg.enabled,
            config: cfg,
            total_observed: total,
            fast_requests: fast,
            moderate_requests: moderate,
            constrained_requests: constrained,
            pq_constrained_requests: self.pq_constrained_requests.load(Ordering::Relaxed),
            mean_rtt_ms,
            mean_loss_permille,
            lb_fast_steers: self.lb_fast_steers.load(Ordering::Relaxed),
            swr_grace_hits: self.swr_grace_hits.load(Ordering::Relaxed),
            compression_boosts: self.compression_boosts.load(Ordering::Relaxed),
            prewarm_triggered: self.prewarm_triggered.load(Ordering::Relaxed),
            prewarm_cooldown_skips: self.prewarm_cooldown_skips.load(Ordering::Relaxed),
        }
    }

    /// Export Prometheus counters for cross-layer transport steering.
    pub fn export_prometheus(&self, output: &mut String) {
        output.push_str(
            "# HELP pqcrypta_steering_requests_total QUIC requests observed by link quality tier\n",
        );
        output.push_str("# TYPE pqcrypta_steering_requests_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_steering_requests_total{{tier=\"fast\"}} {}",
            self.fast_requests.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_steering_requests_total{{tier=\"moderate\"}} {}",
            self.moderate_requests.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_steering_requests_total{{tier=\"constrained\"}} {}",
            self.constrained_requests.load(Ordering::Relaxed)
        );
        output.push_str(
            "# HELP pqcrypta_steering_actions_total Cross-layer optimization actions triggered\n",
        );
        output.push_str("# TYPE pqcrypta_steering_actions_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_steering_actions_total{{action=\"lb_fast_steer\"}} {}",
            self.lb_fast_steers.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_steering_actions_total{{action=\"swr_grace_hit\"}} {}",
            self.swr_grace_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_steering_actions_total{{action=\"compression_boost\"}} {}",
            self.compression_boosts.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_steering_actions_total{{action=\"prewarm_triggered\"}} {}",
            self.prewarm_triggered.load(Ordering::Relaxed)
        );
    }
}

fn compute_loss_permille(sent: u64, lost: u64) -> u32 {
    if sent < 10 {
        return 0;
    }
    let ratio = u128::from(lost) * 1000 / u128::from(sent);
    u32::try_from(ratio.min(1000)).unwrap_or(1000)
}

fn classify_tier(
    rtt_ms: u64,
    loss_permille: u32,
    cwnd_bytes: u64,
    is_pq_handshake: bool,
    cfg: &TransportSteeringConfig,
) -> NetworkTier {
    if rtt_ms >= cfg.constrained_rtt_ms
        || loss_permille >= cfg.constrained_loss_permille
        || (is_pq_handshake && cwnd_bytes > 0 && cwnd_bytes < 8_192 && loss_permille > 0)
    {
        return NetworkTier::Constrained;
    }
    let moderate_loss = (cfg.constrained_loss_permille / 4).max(3);
    if rtt_ms >= cfg.moderate_rtt_ms || loss_permille >= moderate_loss {
        return NetworkTier::Moderate;
    }
    NetworkTier::Fast
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_tiers_follow_rtt_loss_and_pq_cwnd() {
        let cfg = TransportSteeringConfig::default();
        assert_eq!(
            TransportProfile::classify(20, 0, 65_536, true, &cfg).tier,
            NetworkTier::Fast
        );
        assert_eq!(
            TransportProfile::classify(85, 0, 32_768, true, &cfg).tier,
            NetworkTier::Moderate
        );
        assert_eq!(
            TransportProfile::classify(180, 0, 32_768, true, &cfg).tier,
            NetworkTier::Constrained
        );
        assert_eq!(
            TransportProfile::classify(30, 25, 32_768, false, &cfg).tier,
            NetworkTier::Constrained
        );
        assert_eq!(
            TransportProfile::classify(35, 2, 4_800, true, &cfg).tier,
            NetworkTier::Constrained
        );
    }

    #[test]
    fn swr_grace_and_prewarm_cooldown_respect_policy() {
        let engine = TransportSteeringEngine::new();
        let cfg = TransportSteeringConfig::default();
        let fast = TransportProfile::classify(15, 0, 65_536, true, &cfg);
        let moderate = TransportProfile::classify(80, 0, 65_536, true, &cfg);
        let constrained = TransportProfile::classify(210, 10, 16_384, true, &cfg);

        assert_eq!(engine.swr_grace(&fast), Duration::ZERO);
        assert_eq!(engine.swr_grace(&moderate), Duration::from_secs(5));
        assert_eq!(engine.swr_grace(&constrained), Duration::from_secs(15));

        assert!(engine.try_claim_prewarm("api-pool"));
        assert!(
            !engine.try_claim_prewarm("api-pool"),
            "second claim inside cooldown must be skipped"
        );
        assert!(engine.try_claim_prewarm("other-pool"));
    }
}
