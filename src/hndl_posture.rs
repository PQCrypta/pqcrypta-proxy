// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end Harvest-Now-Decrypt-Later (HNDL) cryptographic posture tracking
//! and shadow PQC enforcement simulator (`[pqc.shadow]`).
//!
//! For every proxied request across TCP and HTTP/3 listeners, this module
//! scores the entire cryptographic boundary rather than the outer client leg in
//! isolation:
//!
//! 1. **Outer key exchange**: hybrid/pure ML-KEM vs classical ECDHE vs plaintext.
//! 2. **ClientHello privacy (ECH)**: whether the inner `ClientHello` was sealed.
//! 3. **NIST PQC level**: strength of the negotiated KEM (`1` / `3` / `5`).
//! 4. **Origin leg confidentiality**: `tls_mode = "reencrypt"` vs local loopback /
//!    Unix socket trust boundary vs cleartext network hop (`OriginCleartextGap`).
//!
//! Alongside live HNDL exposure telemetry, [`HndlPostureTracker`] evaluates a
//! configurable **shadow enforcement policy** (`[pqc.shadow]`) so operators
//! can measure exact client/JA4/route breakage percentages before switching
//! `pqc.downgrade_action = "block"`.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::bounded::Ceiling;
use crate::config::{host_without_port, TlsMode};
use crate::pqc_tls::PqcKemAlgorithm;

const MAX_TRACKED_HOSTS: usize = 2_048;
const MAX_TRACKED_ROUTES: usize = 4_096;
const MAX_TRACKED_JA4: usize = 8_192;
const SWEEP_GAP: Duration = Duration::from_secs(30);
const STALE_BUCKET_TTL: Duration = Duration::from_secs(6 * 3600);

static SHARED: LazyLock<HndlPostureTracker> = LazyLock::new(HndlPostureTracker::new);

/// Return the process-wide HNDL posture tracker.
pub fn shared() -> &'static HndlPostureTracker {
    &SHARED
}

/// Apply `[pqc.shadow]` at startup and on configuration reload.
pub fn configure(policy: &PqcShadowPolicy) {
    SHARED.configure(policy);
}

/// Policy evaluated in shadow mode before turning on hard PQC enforcement.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PqcShadowPolicy {
    /// Enable live HNDL posture telemetry and shadow policy simulation. Default: true.
    pub enabled: bool,
    /// Require a post-quantum (hybrid or pure ML-KEM) key exchange in shadow simulation.
    /// Default: true.
    pub require_pq_kem: bool,
    /// Require Encrypted Client Hello (`ech == "accepted"`) in shadow simulation.
    /// Default: false.
    pub require_ech: bool,
    /// Minimum required NIST security level (1, 3, or 5) for the negotiated KEM.
    /// Default: 3.
    pub min_security_level: u8,
    /// Require encrypted TLS (`reencrypt`) or loopback/Unix origin transport.
    /// Default: false.
    pub require_origin_tls: bool,
    /// Maximum projected breakage percentage considered safe to promote to hard block.
    /// Default: 5.0.
    pub max_breakage_percent: f64,
}

impl Default for PqcShadowPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            require_pq_kem: true,
            require_ech: false,
            min_security_level: 3,
            require_origin_tls: false,
            max_breakage_percent: 5.0,
        }
    }
}

/// End-to-end classification of a request against Harvest-Now-Decrypt-Later threats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HndlGrade {
    /// PQ KEM on client leg + ECH sealed + TLS re-encrypt or trusted local loopback origin.
    QuantumSafeEndToEnd,
    /// PQ KEM on client leg + protected origin boundary, but ECH not accepted.
    HybridEdgeProtected,
    /// PQ KEM on client leg, but upstream leg crosses non-loopback network in plaintext.
    OriginCleartextGap,
    /// Classical ECDHE/RSA key exchange on an encrypted connection.
    DowngradedClassical,
    /// Client leg has no TLS/key-exchange protection.
    PlaintextEdge,
}

impl HndlGrade {
    /// Numeric HNDL exposure score (`0` = minimal exposure, `100` = plaintext exposure).
    pub const fn exposure_score(self) -> u64 {
        match self {
            Self::QuantumSafeEndToEnd => 0,
            Self::HybridEdgeProtected => 20,
            Self::OriginCleartextGap => 75,
            Self::DowngradedClassical => 85,
            Self::PlaintextEdge => 100,
        }
    }
}

/// Origin transport security boundary inferred from backend configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginProtection {
    /// Backend uses `tls_mode = "reencrypt"`.
    EncryptedTls,
    /// Backend is local IPC (`unix:`) or loopback (`127.0.0.1` / `::1` / `localhost`).
    LocalBoundary,
    /// Backend uses plaintext across a non-loopback address.
    RemotePlaintext,
}

/// Cryptographic observation collected at request dispatch time.
pub struct PostureObservation<'a> {
    pub host: &'a str,
    pub route: &'a str,
    pub ja4: Option<&'a str>,
    pub kex_group: Option<&'a str>,
    pub ech: &'a str,
    pub backend_address: &'a str,
    pub backend_tls_mode: TlsMode,
    pub is_post_quantum_kex: bool,
}

struct Counters {
    requests: AtomicU64,
    would_block: AtomicU64,
    pq_kex: AtomicU64,
    ech_accepted: AtomicU64,
    origin_cleartext_gap: AtomicU64,
    last_seen_unix: AtomicU64,
}

impl Counters {
    fn new(now_unix: u64) -> Self {
        Self {
            requests: AtomicU64::new(0),
            would_block: AtomicU64::new(0),
            pq_kex: AtomicU64::new(0),
            ech_accepted: AtomicU64::new(0),
            origin_cleartext_gap: AtomicU64::new(0),
            last_seen_unix: AtomicU64::new(now_unix),
        }
    }

    fn record(
        &self,
        pq_kex: bool,
        ech_accepted: bool,
        origin_gap: bool,
        would_block: bool,
        now_unix: u64,
    ) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if pq_kex {
            self.pq_kex.fetch_add(1, Ordering::Relaxed);
        }
        if ech_accepted {
            self.ech_accepted.fetch_add(1, Ordering::Relaxed);
        }
        if origin_gap {
            self.origin_cleartext_gap.fetch_add(1, Ordering::Relaxed);
        }
        if would_block {
            self.would_block.fetch_add(1, Ordering::Relaxed);
        }
        self.last_seen_unix.store(now_unix, Ordering::Relaxed);
    }
}

/// Snapshot row for a route, host, or JA4 cohort.
#[derive(Debug, Clone, Serialize)]
pub struct CohortPosture {
    pub key: String,
    pub requests: u64,
    pub pq_kex_percent: f64,
    pub ech_accepted_percent: f64,
    pub origin_cleartext_gaps: u64,
    pub shadow_would_block: u64,
    pub shadow_breakage_percent: f64,
}

/// Complete HNDL risk matrix & shadow enforcement readiness report returned by `/pqc/posture`.
#[derive(Debug, Clone, Serialize)]
pub struct HndlPostureReport {
    pub enabled: bool,
    pub policy: PqcShadowPolicy,
    pub total_requests: u64,
    pub mean_hndl_exposure_score: f64,
    pub quantum_safe_end_to_end: u64,
    pub hybrid_edge_protected: u64,
    pub origin_cleartext_gap: u64,
    pub downgraded_classical: u64,
    pub plaintext_edge: u64,
    pub ech_accepted_requests: u64,
    pub shadow_would_block_requests: u64,
    pub projected_breakage_percent: f64,
    pub ready_to_enforce: bool,
    pub readiness_reason: String,
    pub routes: Vec<CohortPosture>,
    pub hosts: Vec<CohortPosture>,
    pub top_impacted_ja4: Vec<CohortPosture>,
    pub uptime_secs: u64,
}

/// Process-wide HNDL posture tracker & shadow policy engine.
pub struct HndlPostureTracker {
    started_at: Instant,
    policy: ArcSwap<PqcShadowPolicy>,
    total_requests: AtomicU64,
    grade_quantum_safe: AtomicU64,
    grade_hybrid_edge: AtomicU64,
    grade_origin_cleartext_gap: AtomicU64,
    grade_downgraded_classical: AtomicU64,
    grade_plaintext_edge: AtomicU64,
    ech_accepted_requests: AtomicU64,
    shadow_would_block_requests: AtomicU64,
    exposure_score_sum: AtomicU64,
    hosts: DashMap<String, Arc<Counters>>,
    routes: DashMap<String, Arc<Counters>>,
    ja4: DashMap<String, Arc<Counters>>,
    host_ceiling: Ceiling,
    route_ceiling: Ceiling,
    ja4_ceiling: Ceiling,
}

impl Default for HndlPostureTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl HndlPostureTracker {
    /// Create a fresh tracker with default shadow policy.
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            policy: ArcSwap::from_pointee(PqcShadowPolicy::default()),
            total_requests: AtomicU64::new(0),
            grade_quantum_safe: AtomicU64::new(0),
            grade_hybrid_edge: AtomicU64::new(0),
            grade_origin_cleartext_gap: AtomicU64::new(0),
            grade_downgraded_classical: AtomicU64::new(0),
            grade_plaintext_edge: AtomicU64::new(0),
            ech_accepted_requests: AtomicU64::new(0),
            shadow_would_block_requests: AtomicU64::new(0),
            exposure_score_sum: AtomicU64::new(0),
            hosts: DashMap::new(),
            routes: DashMap::new(),
            ja4: DashMap::new(),
            host_ceiling: Ceiling::new(MAX_TRACKED_HOSTS, SWEEP_GAP),
            route_ceiling: Ceiling::new(MAX_TRACKED_ROUTES, SWEEP_GAP),
            ja4_ceiling: Ceiling::new(MAX_TRACKED_JA4, SWEEP_GAP),
        }
    }

    /// Update active shadow enforcement policy.
    pub fn configure(&self, policy: &PqcShadowPolicy) {
        self.policy.store(Arc::new(policy.clone()));
    }

    /// Clear accumulated telemetry while keeping the current policy.
    pub fn reset(&self) {
        self.total_requests.store(0, Ordering::Relaxed);
        self.grade_quantum_safe.store(0, Ordering::Relaxed);
        self.grade_hybrid_edge.store(0, Ordering::Relaxed);
        self.grade_origin_cleartext_gap.store(0, Ordering::Relaxed);
        self.grade_downgraded_classical.store(0, Ordering::Relaxed);
        self.grade_plaintext_edge.store(0, Ordering::Relaxed);
        self.ech_accepted_requests.store(0, Ordering::Relaxed);
        self.shadow_would_block_requests.store(0, Ordering::Relaxed);
        self.exposure_score_sum.store(0, Ordering::Relaxed);
        self.hosts.clear();
        self.routes.clear();
        self.ja4.clear();
    }

    /// Assess and record a single proxied request. Returns its [`HndlGrade`].
    pub fn record_request(&self, obs: &PostureObservation<'_>) -> HndlGrade {
        let policy = self.policy.load();
        let origin = classify_origin(obs.backend_address, obs.backend_tls_mode);
        let ech_ok = obs.ech.eq_ignore_ascii_case("accepted");
        let nist_level = kex_security_level(obs.kex_group);
        let pq_kex = obs.is_post_quantum_kex
            || obs
                .kex_group
                .is_some_and(crate::tls::is_post_quantum_group_name);

        let grade = classify_grade(obs.kex_group.is_some(), pq_kex, ech_ok, origin);

        if !policy.enabled {
            return grade;
        }

        let origin_gap = grade == HndlGrade::OriginCleartextGap;
        let would_block = evaluate_shadow_block(&policy, pq_kex, ech_ok, nist_level, origin);

        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.exposure_score_sum
            .fetch_add(grade.exposure_score(), Ordering::Relaxed);
        if ech_ok {
            self.ech_accepted_requests.fetch_add(1, Ordering::Relaxed);
        }
        if would_block {
            self.shadow_would_block_requests
                .fetch_add(1, Ordering::Relaxed);
        }
        match grade {
            HndlGrade::QuantumSafeEndToEnd => {
                self.grade_quantum_safe.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::HybridEdgeProtected => {
                self.grade_hybrid_edge.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::OriginCleartextGap => {
                self.grade_origin_cleartext_gap
                    .fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::DowngradedClassical => {
                self.grade_downgraded_classical
                    .fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::PlaintextEdge => {
                self.grade_plaintext_edge.fetch_add(1, Ordering::Relaxed);
            }
        }

        let now_unix = unix_now_secs();
        let host_key = host_without_port(obs.host).to_ascii_lowercase();
        let host_key = if host_key.is_empty() {
            "<unknown>"
        } else {
            host_key.as_str()
        };
        record_bounded(
            &self.hosts,
            &self.host_ceiling,
            host_key,
            now_unix,
            pq_kex,
            ech_ok,
            origin_gap,
            would_block,
        );

        let route_key = if obs.route.is_empty() {
            "<unmatched>"
        } else {
            obs.route
        };
        record_bounded(
            &self.routes,
            &self.route_ceiling,
            route_key,
            now_unix,
            pq_kex,
            ech_ok,
            origin_gap,
            would_block,
        );

        if let Some(ja4) = obs.ja4.filter(|s| !s.is_empty()) {
            record_bounded(
                &self.ja4,
                &self.ja4_ceiling,
                ja4,
                now_unix,
                pq_kex,
                ech_ok,
                origin_gap,
                would_block,
            );
        }

        grade
    }

    /// Build a full snapshot and enforcement readiness recommendation.
    #[expect(clippy::cast_precision_loss)]
    pub fn report(&self) -> HndlPostureReport {
        let policy = (**self.policy.load()).clone();
        let total = self.total_requests.load(Ordering::Relaxed);
        let would_block = self.shadow_would_block_requests.load(Ordering::Relaxed);
        let exposure_sum = self.exposure_score_sum.load(Ordering::Relaxed);
        let mean_exposure = if total == 0 {
            0.0
        } else {
            exposure_sum as f64 / total as f64
        };
        let breakage_pct = percent(would_block, total);
        let (ready, reason) = if !policy.enabled {
            (false, "pqc.shadow.enabled is false".to_string())
        } else if total == 0 {
            (
                false,
                "insufficient traffic sample (0 observed requests)".to_string(),
            )
        } else if breakage_pct <= policy.max_breakage_percent {
            (
                true,
                format!(
                    "projected breakage ({breakage_pct:.2}%) is within max_breakage_percent ({:.2}%)",
                    policy.max_breakage_percent
                ),
            )
        } else {
            (
                false,
                format!(
                    "projected breakage ({breakage_pct:.2}%) exceeds max_breakage_percent ({:.2}%)",
                    policy.max_breakage_percent
                ),
            )
        };

        let mut routes = collect_cohorts(&self.routes);
        routes.sort_by(|a, b| {
            b.shadow_would_block
                .cmp(&a.shadow_would_block)
                .then_with(|| b.requests.cmp(&a.requests))
        });
        routes.truncate(50);

        let mut hosts = collect_cohorts(&self.hosts);
        hosts.sort_by(|a, b| {
            b.shadow_would_block
                .cmp(&a.shadow_would_block)
                .then_with(|| b.requests.cmp(&a.requests))
        });
        hosts.truncate(50);

        let mut top_impacted_ja4 = collect_cohorts(&self.ja4)
            .into_iter()
            .filter(|c| c.shadow_would_block > 0 || c.origin_cleartext_gaps > 0)
            .collect::<Vec<_>>();
        top_impacted_ja4.sort_by(|a, b| {
            b.shadow_would_block
                .cmp(&a.shadow_would_block)
                .then_with(|| b.requests.cmp(&a.requests))
        });
        top_impacted_ja4.truncate(25);

        HndlPostureReport {
            enabled: policy.enabled,
            policy,
            total_requests: total,
            mean_hndl_exposure_score: (mean_exposure * 100.0).round() / 100.0,
            quantum_safe_end_to_end: self.grade_quantum_safe.load(Ordering::Relaxed),
            hybrid_edge_protected: self.grade_hybrid_edge.load(Ordering::Relaxed),
            origin_cleartext_gap: self.grade_origin_cleartext_gap.load(Ordering::Relaxed),
            downgraded_classical: self.grade_downgraded_classical.load(Ordering::Relaxed),
            plaintext_edge: self.grade_plaintext_edge.load(Ordering::Relaxed),
            ech_accepted_requests: self.ech_accepted_requests.load(Ordering::Relaxed),
            shadow_would_block_requests: would_block,
            projected_breakage_percent: (breakage_pct * 100.0).round() / 100.0,
            ready_to_enforce: ready,
            readiness_reason: reason,
            routes,
            hosts,
            top_impacted_ja4,
            uptime_secs: self.started_at.elapsed().as_secs(),
        }
    }

    /// Export Prometheus metrics for HNDL posture & shadow simulation.
    #[expect(clippy::cast_precision_loss)]
    pub fn export_prometheus(&self, output: &mut String) {
        let total = self.total_requests.load(Ordering::Relaxed);
        let would_block = self.shadow_would_block_requests.load(Ordering::Relaxed);
        let breakage_ratio = if total == 0 {
            0.0
        } else {
            would_block as f64 / total as f64
        };

        output.push_str(
            "# HELP pqcrypta_hndl_requests_total Observed proxied requests by end-to-end HNDL grade\n",
        );
        output.push_str("# TYPE pqcrypta_hndl_requests_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_hndl_requests_total{{grade=\"quantum_safe_end_to_end\"}} {}",
            self.grade_quantum_safe.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_hndl_requests_total{{grade=\"hybrid_edge_protected\"}} {}",
            self.grade_hybrid_edge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_hndl_requests_total{{grade=\"origin_cleartext_gap\"}} {}",
            self.grade_origin_cleartext_gap.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_hndl_requests_total{{grade=\"downgraded_classical\"}} {}",
            self.grade_downgraded_classical.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_hndl_requests_total{{grade=\"plaintext_edge\"}} {}",
            self.grade_plaintext_edge.load(Ordering::Relaxed)
        );

        output.push_str(
            "# HELP pqcrypta_hndl_shadow_would_block_total Requests that would be refused by [pqc.shadow]\n",
        );
        output.push_str("# TYPE pqcrypta_hndl_shadow_would_block_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_hndl_shadow_would_block_total {would_block}"
        );

        output.push_str(
            "# HELP pqcrypta_hndl_shadow_projected_breakage_ratio Projected failure ratio (0..1) if [pqc.shadow] is enforced\n",
        );
        output.push_str("# TYPE pqcrypta_hndl_shadow_projected_breakage_ratio gauge\n");
        let _ = writeln!(
            output,
            "pqcrypta_hndl_shadow_projected_breakage_ratio {breakage_ratio:.6}"
        );
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[expect(clippy::too_many_arguments)]
fn record_bounded(
    map: &DashMap<String, Arc<Counters>>,
    ceiling: &Ceiling,
    key: &str,
    now_unix: u64,
    pq_kex: bool,
    ech_accepted: bool,
    origin_gap: bool,
    would_block: bool,
) {
    if let Some(entry) = map.get(key) {
        entry.record(pq_kex, ech_accepted, origin_gap, would_block, now_unix);
        return;
    }
    let cutoff = now_unix.saturating_sub(STALE_BUCKET_TTL.as_secs());
    let admitted = ceiling.admits(map.len(), || {
        map.retain(|_, c| c.last_seen_unix.load(Ordering::Relaxed) >= cutoff);
        map.len()
    });
    if admitted {
        let counters = map
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Counters::new(now_unix)));
        counters.record(pq_kex, ech_accepted, origin_gap, would_block, now_unix);
    }
}

#[expect(clippy::cast_precision_loss)]
fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64) * 100.0
    }
}

#[expect(clippy::cast_precision_loss)]
fn collect_cohorts(map: &DashMap<String, Arc<Counters>>) -> Vec<CohortPosture> {
    map.iter()
        .map(|entry| {
            let reqs = entry.value().requests.load(Ordering::Relaxed);
            let pq = entry.value().pq_kex.load(Ordering::Relaxed);
            let ech = entry.value().ech_accepted.load(Ordering::Relaxed);
            let gaps = entry.value().origin_cleartext_gap.load(Ordering::Relaxed);
            let wb = entry.value().would_block.load(Ordering::Relaxed);
            let round2 = |v: f64| (v * 100.0).round() / 100.0;
            CohortPosture {
                key: entry.key().clone(),
                requests: reqs,
                pq_kex_percent: round2(percent(pq, reqs)),
                ech_accepted_percent: round2(percent(ech, reqs)),
                origin_cleartext_gaps: gaps,
                shadow_would_block: wb,
                shadow_breakage_percent: round2(percent(wb, reqs)),
            }
        })
        .collect()
}

/// Determine whether an origin address lies inside the local loopback / IPC boundary.
pub fn is_local_origin(address: &str) -> bool {
    let trimmed = address.trim();
    if trimmed.starts_with("unix:") || trimmed.starts_with('/') {
        return true;
    }
    let host = trimmed
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| {
            trimmed
                .rsplit_once(':')
                .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
                .map_or(trimmed, |(h, _)| h)
        });
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Classify the origin hop confidentiality from backend address and `tls_mode`.
pub fn classify_origin(address: &str, tls_mode: TlsMode) -> OriginProtection {
    match tls_mode {
        TlsMode::Reencrypt | TlsMode::Passthrough => OriginProtection::EncryptedTls,
        TlsMode::Terminate => {
            if is_local_origin(address) {
                OriginProtection::LocalBoundary
            } else {
                OriginProtection::RemotePlaintext
            }
        }
    }
}

/// Best-effort NIST security level (1, 3, or 5) of a negotiated TLS key exchange group.
pub fn kex_security_level(group: Option<&str>) -> u8 {
    let Some(group) = group.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    if let Some(alg) = PqcKemAlgorithm::from_str(group) {
        return alg.security_level();
    }
    let upper = group.to_ascii_uppercase();
    if upper.contains("1024") || upper.contains("P521") || upper.contains("SECP521") {
        return 5;
    }
    if upper.contains("768")
        || upper.contains("P384")
        || upper.contains("SECP384")
        || upper.contains("X448")
    {
        return 3;
    }
    if crate::tls::is_post_quantum_group_name(group) {
        return 3;
    }
    1
}

fn classify_grade(
    has_tls: bool,
    pq_kex: bool,
    ech_accepted: bool,
    origin: OriginProtection,
) -> HndlGrade {
    if !has_tls {
        return HndlGrade::PlaintextEdge;
    }
    if !pq_kex {
        return HndlGrade::DowngradedClassical;
    }
    if origin == OriginProtection::RemotePlaintext {
        return HndlGrade::OriginCleartextGap;
    }
    if ech_accepted {
        HndlGrade::QuantumSafeEndToEnd
    } else {
        HndlGrade::HybridEdgeProtected
    }
}

fn evaluate_shadow_block(
    policy: &PqcShadowPolicy,
    pq_kex: bool,
    ech_accepted: bool,
    nist_level: u8,
    origin: OriginProtection,
) -> bool {
    if policy.require_pq_kem && !pq_kex {
        return true;
    }
    if policy.require_ech && !ech_accepted {
        return true;
    }
    if nist_level < policy.min_security_level {
        return true;
    }
    if policy.require_origin_tls && origin == OriginProtection::RemotePlaintext {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs<'a>(
        route: &'a str,
        kex_group: Option<&'a str>,
        ech: &'a str,
        backend_address: &'a str,
        backend_tls_mode: TlsMode,
        ja4: Option<&'a str>,
    ) -> PostureObservation<'a> {
        PostureObservation {
            host: "api.example.com:443",
            route,
            ja4,
            kex_group,
            ech,
            backend_address,
            backend_tls_mode,
            is_post_quantum_kex: kex_group.is_some_and(|g| PqcKemAlgorithm::from_str(g).is_some()),
        }
    }

    #[test]
    fn grades_distinguish_quantum_safe_gap_and_classical() {
        let tracker = HndlPostureTracker::new();
        assert_eq!(
            tracker.record_request(&obs(
                "root",
                Some("X25519MLKEM768"),
                "accepted",
                "127.0.0.1:8080",
                TlsMode::Terminate,
                Some("ja4_modern"),
            )),
            HndlGrade::QuantumSafeEndToEnd
        );
        assert_eq!(
            tracker.record_request(&obs(
                "root",
                Some("X25519MLKEM768"),
                "not-offered",
                "10.20.0.5:8080",
                TlsMode::Terminate,
                Some("ja4_modern"),
            )),
            HndlGrade::OriginCleartextGap
        );
        assert_eq!(
            tracker.record_request(&obs(
                "legacy",
                Some("X25519"),
                "not-offered",
                "10.20.0.5:8443",
                TlsMode::Reencrypt,
                Some("ja4_legacy"),
            )),
            HndlGrade::DowngradedClassical
        );

        let report = tracker.report();
        assert_eq!(report.total_requests, 3);
        assert_eq!(report.quantum_safe_end_to_end, 1);
        assert_eq!(report.origin_cleartext_gap, 1);
        assert_eq!(report.downgraded_classical, 1);
        assert_eq!(report.shadow_would_block_requests, 1);
        assert!(!report.ready_to_enforce, "33% breakage exceeds default 5%");
        assert_eq!(report.top_impacted_ja4[0].key, "ja4_legacy");
    }

    #[test]
    fn readiness_gate_turns_green_within_breakage_threshold() {
        let tracker = HndlPostureTracker::new();
        tracker.configure(&PqcShadowPolicy {
            enabled: true,
            require_pq_kem: true,
            require_ech: false,
            min_security_level: 3,
            require_origin_tls: true,
            max_breakage_percent: 10.0,
        });

        for _ in 0..19 {
            tracker.record_request(&obs(
                "checkout",
                Some("X25519MLKEM768"),
                "not-offered",
                "10.0.0.2:8443",
                TlsMode::Reencrypt,
                None,
            ));
        }
        tracker.record_request(&obs(
            "checkout",
            Some("X25519"),
            "not-offered",
            "10.0.0.2:8443",
            TlsMode::Reencrypt,
            Some("ja4_old"),
        ));

        let report = tracker.report();
        assert_eq!(report.total_requests, 20);
        assert_eq!(report.shadow_would_block_requests, 1);
        assert!(report.ready_to_enforce, "5.0% <= 10.0%: {:?}", report);
    }

    #[test]
    fn local_origin_handles_unix_loopback_and_ipv6() {
        assert!(is_local_origin("unix:/run/app.sock"));
        assert!(is_local_origin("127.0.0.1:8080"));
        assert!(is_local_origin("[::1]:9000"));
        assert!(is_local_origin("localhost:3000"));
        assert!(!is_local_origin("10.0.1.50:8080"));
        assert!(!is_local_origin("origin.internal:443"));
    }
}
