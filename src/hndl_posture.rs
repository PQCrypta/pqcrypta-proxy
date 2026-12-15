// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end Harvest-Now-Decrypt-Later (HNDL) cryptographic posture tracking
//! and shadow PQC enforcement simulator (`[pqc.shadow]`).
//!
//! For every proxied request across TCP and HTTP/3 listeners, this module
//! records what was **measured** (never inferred) on both boundaries:
//!
//! 1. **Client leg**: whether TLS was used, negotiated key-exchange group and
//!    its NIST PQC security level (`1` / `3` / `5`) when known, ECH acceptance
//!    when known, and JA4 cohort when measured. Unknown fields stay absent
//!    (`None`), rather than being defaulted.
//! 2. **Origin leg**: both `TlsMode` *as configured* on the resolved backend
//!    and *as actually connected* (`TlsReencrypt`, `TlsPassthrough`,
//!    `LoopbackPlaintext`, `RemotePlaintext`) when an upstream connection was
//!    established.
//!
//! Alongside live HNDL exposure telemetry, [`HndlPostureTracker`] evaluates a
//! configurable **shadow enforcement policy** (`[pqc.shadow]`) so operators
//! can measure exact client/JA4/route breakage percentages before switching
//! `pqc.downgrade_action = "block"`.
//!
//! The tracker lives inside [`crate::metrics::TlsMetrics`] so Prometheus export
//! (`/metrics`) and `/pqc/posture` always report one set of numbers.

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

static ACTIVE_POLICY: LazyLock<ArcSwap<PqcShadowPolicy>> =
    LazyLock::new(|| ArcSwap::from_pointee(PqcShadowPolicy::default()));

/// Apply `[pqc.shadow]` at startup and on configuration reload.
pub fn configure(policy: &PqcShadowPolicy) {
    ACTIVE_POLICY.store(Arc::new(policy.clone()));
}

/// Return the currently active process-wide `[pqc.shadow]` policy.
pub fn current_policy() -> PqcShadowPolicy {
    (*ACTIVE_POLICY.load_full()).clone()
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
    /// Client used TLS, but key-exchange group was not measured/reported by the transport.
    Unmeasured,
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
            Self::Unmeasured => 50,
        }
    }
}

/// Origin transport security boundary observed on an actual upstream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginLegSecurity {
    /// Upstream connection established with TLS re-encryption.
    TlsReencrypt,
    /// Upstream connection tunneled with end-to-end TLS passthrough.
    TlsPassthrough,
    /// Upstream plaintext connection confined to loopback (`127.0.0.0/8`, `::1`, or `unix:`).
    LoopbackPlaintext,
    /// Upstream plaintext connection over a non-loopback network address.
    RemotePlaintext,
}

impl OriginLegSecurity {
    /// Classify an established upstream connection from its TLS usage and address.
    pub fn classify(wants_tls: bool, tls_mode: &TlsMode, backend_address: &str) -> Self {
        if *tls_mode == TlsMode::Passthrough {
            return Self::TlsPassthrough;
        }
        if wants_tls || *tls_mode == TlsMode::Reencrypt {
            return Self::TlsReencrypt;
        }
        if is_local_origin(backend_address) {
            Self::LoopbackPlaintext
        } else {
            Self::RemotePlaintext
        }
    }

    /// True if this origin boundary does not expose cleartext across a network hop.
    pub const fn is_protected(self) -> bool {
        matches!(
            self,
            Self::TlsReencrypt | Self::TlsPassthrough | Self::LoopbackPlaintext
        )
    }
}

fn is_local_origin(address: &str) -> bool {
    let trimmed = address.trim();
    if trimmed.starts_with("unix:") || trimmed.starts_with('/') {
        return true;
    }
    let host_part = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let host = host_without_port(host_part);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Reason a request would be blocked under the active shadow policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowBlockReason {
    PlaintextEdge,
    UnmeasuredKex,
    MissingPqKem,
    InsufficientSecurityLevel,
    MissingEch,
    OriginCleartextGap,
}

/// Measured inputs for a single proxied request's HNDL posture evaluation.
///
/// Any field not known or not applicable for the request MUST be `None`
/// (measured, never inferred).
#[derive(Debug, Clone)]
pub struct RequestPostureInput<'a> {
    pub client_tls: bool,
    pub kex_group: Option<&'a str>,
    /// Explicitly measured PQ classification when known; `None` if not measured.
    pub post_quantum: Option<bool>,
    /// ECH status when measured (`"accepted"`, `"rejected"`, `"not-offered"`).
    pub ech: Option<&'a str>,
    /// JA4 client fingerprint when measured.
    pub ja4: Option<&'a str>,
    /// Request Host/`:authority` header when present.
    pub host: Option<&'a str>,
    /// Request path/route when present.
    pub route: Option<&'a str>,
    /// Origin TLS mode *as configured* on the resolved backend (absent if unrouted).
    pub origin_configured_tls_mode: Option<TlsMode>,
    /// Origin leg *as actually connected* (absent if no upstream leg was opened).
    pub origin_connected_leg: Option<OriginLegSecurity>,
}

/// Evaluated HNDL verdict for a single request.
#[derive(Debug, Clone, Serialize)]
pub struct RequestPostureVerdict {
    pub grade: HndlGrade,
    pub exposure_score: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kex_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nist_level: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_configured_tls_mode: Option<TlsMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_connected_leg: Option<OriginLegSecurity>,
    pub shadow_would_block: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_reason: Option<ShadowBlockReason>,
}

struct MutableBucket {
    total_requests: AtomicU64,
    pq_requests: AtomicU64,
    classical_requests: AtomicU64,
    plaintext_requests: AtomicU64,
    unmeasured_requests: AtomicU64,
    ech_accepted: AtomicU64,
    origin_cleartext_gap: AtomicU64,
    origin_tls_reencrypt: AtomicU64,
    shadow_would_block: AtomicU64,
    exposure_sum: AtomicU64,
    last_seen: parking_lot::Mutex<Instant>,
}

impl MutableBucket {
    fn new(now: Instant) -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            pq_requests: AtomicU64::new(0),
            classical_requests: AtomicU64::new(0),
            plaintext_requests: AtomicU64::new(0),
            unmeasured_requests: AtomicU64::new(0),
            ech_accepted: AtomicU64::new(0),
            origin_cleartext_gap: AtomicU64::new(0),
            origin_tls_reencrypt: AtomicU64::new(0),
            shadow_would_block: AtomicU64::new(0),
            exposure_sum: AtomicU64::new(0),
            last_seen: parking_lot::Mutex::new(now),
        }
    }

    fn record(
        &self,
        grade: HndlGrade,
        ech_accepted: bool,
        origin_leg: Option<OriginLegSecurity>,
        would_block: bool,
        now: Instant,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.exposure_sum
            .fetch_add(grade.exposure_score(), Ordering::Relaxed);
        match grade {
            HndlGrade::QuantumSafeEndToEnd
            | HndlGrade::HybridEdgeProtected
            | HndlGrade::OriginCleartextGap => {
                self.pq_requests.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::DowngradedClassical => {
                self.classical_requests.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::PlaintextEdge => {
                self.plaintext_requests.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::Unmeasured => {
                self.unmeasured_requests.fetch_add(1, Ordering::Relaxed);
            }
        }
        if ech_accepted {
            self.ech_accepted.fetch_add(1, Ordering::Relaxed);
        }
        if matches!(origin_leg, Some(OriginLegSecurity::RemotePlaintext)) {
            self.origin_cleartext_gap.fetch_add(1, Ordering::Relaxed);
        }
        if matches!(
            origin_leg,
            Some(OriginLegSecurity::TlsReencrypt | OriginLegSecurity::TlsPassthrough)
        ) {
            self.origin_tls_reencrypt.fetch_add(1, Ordering::Relaxed);
        }
        if would_block {
            self.shadow_would_block.fetch_add(1, Ordering::Relaxed);
        }
        *self.last_seen.lock() = now;
    }

    fn snapshot_counts(&self, key: String) -> CohortStats {
        let total = self.total_requests.load(Ordering::Relaxed);
        let would_block = self.shadow_would_block.load(Ordering::Relaxed);
        let exposure_sum = self.exposure_sum.load(Ordering::Relaxed);
        CohortStats {
            key,
            total_requests: total,
            pq_requests: self.pq_requests.load(Ordering::Relaxed),
            classical_requests: self.classical_requests.load(Ordering::Relaxed),
            plaintext_requests: self.plaintext_requests.load(Ordering::Relaxed),
            unmeasured_requests: self.unmeasured_requests.load(Ordering::Relaxed),
            ech_accepted: self.ech_accepted.load(Ordering::Relaxed),
            origin_cleartext_gap: self.origin_cleartext_gap.load(Ordering::Relaxed),
            origin_tls_reencrypt: self.origin_tls_reencrypt.load(Ordering::Relaxed),
            shadow_would_block: would_block,
            shadow_breakage_percent: percent(would_block, total),
            avg_exposure_score: avg_f64(exposure_sum, total),
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64) * 100.0 / (total as f64)
    }
}

#[allow(clippy::cast_precision_loss)]
fn avg_f64(sum: u64, count: u64) -> f64 {
    if count == 0 {
        0.0
    } else {
        (sum as f64) / (count as f64)
    }
}

/// Aggregated HNDL & shadow posture statistics for a host, route, or JA4 cohort.
#[derive(Debug, Clone, Serialize)]
pub struct CohortStats {
    pub key: String,
    pub total_requests: u64,
    pub pq_requests: u64,
    pub classical_requests: u64,
    pub plaintext_requests: u64,
    pub unmeasured_requests: u64,
    pub ech_accepted: u64,
    pub origin_cleartext_gap: u64,
    pub origin_tls_reencrypt: u64,
    pub shadow_would_block: u64,
    pub shadow_breakage_percent: f64,
    pub avg_exposure_score: f64,
}

/// Grade distribution across all measured requests.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GradeDistribution {
    pub quantum_safe_end_to_end: u64,
    pub hybrid_edge_protected: u64,
    pub origin_cleartext_gap: u64,
    pub downgraded_classical: u64,
    pub plaintext_edge: u64,
    pub unmeasured: u64,
}

/// Origin leg mode breakdown comparing configured policy vs connected transport.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OriginPostureSummary {
    pub configured_reencrypt: u64,
    pub configured_terminate: u64,
    pub configured_passthrough: u64,
    pub connected_tls_reencrypt: u64,
    pub connected_tls_passthrough: u64,
    pub connected_loopback_plaintext: u64,
    pub connected_remote_plaintext: u64,
    pub not_connected: u64,
}

/// Breakdown of shadow policy block reasons.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ShadowReasonBreakdown {
    pub plaintext_edge: u64,
    pub unmeasured_kex: u64,
    pub missing_pq_kem: u64,
    pub insufficient_security_level: u64,
    pub missing_ech: u64,
    pub origin_cleartext_gap: u64,
}

/// Bounded map eviction counters.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EvictionCounts {
    pub hosts: u64,
    pub routes: u64,
    pub ja4: u64,
}

/// Shadow simulation report used to decide whether `pqc.downgrade_action = "block"`
/// can be safely promoted.
#[derive(Debug, Clone, Serialize)]
pub struct ShadowReport {
    pub policy: PqcShadowPolicy,
    pub total_evaluated: u64,
    pub would_allow: u64,
    pub would_block: u64,
    pub projected_breakage_percent: f64,
    pub safe_to_promote: bool,
    pub reasons: ShadowReasonBreakdown,
}

/// Full JSON snapshot returned by `GET /pqc/posture`.
#[derive(Debug, Clone, Serialize)]
pub struct HndlPostureSnapshot {
    pub total_requests: u64,
    pub avg_exposure_score: f64,
    pub grades: GradeDistribution,
    pub origin: OriginPostureSummary,
    pub shadow: ShadowReport,
    pub top_exposed_routes: Vec<CohortStats>,
    pub top_exposed_hosts: Vec<CohortStats>,
    pub top_ja4_cohorts: Vec<CohortStats>,
    pub tracked_hosts: usize,
    pub tracked_routes: usize,
    pub tracked_ja4: usize,
    pub evictions: EvictionCounts,
}

/// Process or per-registry HNDL posture and shadow enforcement simulator tracker.
pub struct HndlPostureTracker {
    policy_override: parking_lot::RwLock<Option<PqcShadowPolicy>>,
    total_requests: AtomicU64,
    exposure_sum: AtomicU64,

    // Grade counters
    grade_quantum_safe: AtomicU64,
    grade_hybrid_edge: AtomicU64,
    grade_origin_gap: AtomicU64,
    grade_classical: AtomicU64,
    grade_plaintext: AtomicU64,
    grade_unmeasured: AtomicU64,

    // Configured vs actually-connected origin counters
    origin_cfg_reencrypt: AtomicU64,
    origin_cfg_terminate: AtomicU64,
    origin_cfg_passthrough: AtomicU64,
    origin_conn_reencrypt: AtomicU64,
    origin_conn_passthrough: AtomicU64,
    origin_conn_loopback: AtomicU64,
    origin_conn_remote_plain: AtomicU64,
    origin_not_connected: AtomicU64,

    // Shadow enforcement simulation counters
    shadow_would_allow: AtomicU64,
    shadow_would_block: AtomicU64,
    reason_plaintext: AtomicU64,
    reason_unmeasured: AtomicU64,
    reason_missing_pq: AtomicU64,
    reason_min_level: AtomicU64,
    reason_missing_ech: AtomicU64,
    reason_origin_gap: AtomicU64,

    // Bounded maps
    hosts: DashMap<String, MutableBucket>,
    routes: DashMap<String, MutableBucket>,
    ja4_cohorts: DashMap<String, MutableBucket>,
    host_cap: Ceiling,
    route_cap: Ceiling,
    ja4_cap: Ceiling,
    host_evictions: AtomicU64,
    route_evictions: AtomicU64,
    ja4_evictions: AtomicU64,

    sweep_gap: Duration,
    stale_ttl: Duration,
    last_sweep: parking_lot::Mutex<Instant>,
}

impl Default for HndlPostureTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl HndlPostureTracker {
    /// Create a new bounded HNDL posture tracker with production caps.
    pub fn new() -> Self {
        Self::with_caps(
            MAX_TRACKED_HOSTS,
            MAX_TRACKED_ROUTES,
            MAX_TRACKED_JA4,
            SWEEP_GAP,
            STALE_BUCKET_TTL,
        )
    }

    /// Create a tracker with explicit map caps and sweep intervals (useful for bounds tests).
    pub fn with_caps(
        max_hosts: usize,
        max_routes: usize,
        max_ja4: usize,
        sweep_gap: Duration,
        stale_ttl: Duration,
    ) -> Self {
        Self {
            policy_override: parking_lot::RwLock::new(None),
            total_requests: AtomicU64::new(0),
            exposure_sum: AtomicU64::new(0),
            grade_quantum_safe: AtomicU64::new(0),
            grade_hybrid_edge: AtomicU64::new(0),
            grade_origin_gap: AtomicU64::new(0),
            grade_classical: AtomicU64::new(0),
            grade_plaintext: AtomicU64::new(0),
            grade_unmeasured: AtomicU64::new(0),
            origin_cfg_reencrypt: AtomicU64::new(0),
            origin_cfg_terminate: AtomicU64::new(0),
            origin_cfg_passthrough: AtomicU64::new(0),
            origin_conn_reencrypt: AtomicU64::new(0),
            origin_conn_passthrough: AtomicU64::new(0),
            origin_conn_loopback: AtomicU64::new(0),
            origin_conn_remote_plain: AtomicU64::new(0),
            origin_not_connected: AtomicU64::new(0),
            shadow_would_allow: AtomicU64::new(0),
            shadow_would_block: AtomicU64::new(0),
            reason_plaintext: AtomicU64::new(0),
            reason_unmeasured: AtomicU64::new(0),
            reason_missing_pq: AtomicU64::new(0),
            reason_min_level: AtomicU64::new(0),
            reason_missing_ech: AtomicU64::new(0),
            reason_origin_gap: AtomicU64::new(0),
            hosts: DashMap::new(),
            routes: DashMap::new(),
            ja4_cohorts: DashMap::new(),
            host_cap: Ceiling::new(max_hosts, sweep_gap),
            route_cap: Ceiling::new(max_routes, sweep_gap),
            ja4_cap: Ceiling::new(max_ja4, sweep_gap),
            host_evictions: AtomicU64::new(0),
            route_evictions: AtomicU64::new(0),
            ja4_evictions: AtomicU64::new(0),
            sweep_gap,
            stale_ttl,
            last_sweep: parking_lot::Mutex::new(Instant::now()),
        }
    }

    /// Override the `[pqc.shadow]` policy for this tracker instance (or clear with `None`).
    pub fn set_policy(&self, policy: Option<PqcShadowPolicy>) {
        *self.policy_override.write() = policy;
    }

    /// Read the active policy (instance override if set, otherwise process-wide config).
    pub fn policy(&self) -> PqcShadowPolicy {
        if let Some(p) = self.policy_override.read().as_ref() {
            return p.clone();
        }
        current_policy()
    }

    /// Evaluate and record a single proxied request from its measured facts.
    pub fn record(&self, input: &RequestPostureInput<'_>) -> RequestPostureVerdict {
        let policy = self.policy();
        let kex_group = input.kex_group.map(str::trim).filter(|s| !s.is_empty());
        let ech = input.ech.map(str::trim).filter(|s| !s.is_empty());
        let ech_accepted = ech.is_some_and(|e| e.eq_ignore_ascii_case("accepted"));

        let kem = kex_group.and_then(PqcKemAlgorithm::from_str);
        let nist_level = kem.map(|k| k.security_level());

        // Determine PQ status ONLY when measured.
        let measured_pq = match (input.client_tls, input.post_quantum, kex_group) {
            (false, _, _) => Some(false),
            (true, Some(pq), Some(_)) => Some(pq),
            (true, None, Some(_)) => Some(kem.is_some()),
            (true, _, None) => None,
        };

        let origin_connected = input.origin_connected_leg;
        let origin_protected = origin_connected.map(OriginLegSecurity::is_protected);

        let grade = match (input.client_tls, measured_pq, origin_protected) {
            (false, _, _) => HndlGrade::PlaintextEdge,
            (true, None, _) => HndlGrade::Unmeasured,
            (true, Some(false), _) => HndlGrade::DowngradedClassical,
            (true, Some(true), Some(false)) => HndlGrade::OriginCleartextGap,
            (true, Some(true), _) if ech_accepted => HndlGrade::QuantumSafeEndToEnd,
            (true, Some(true), _) => HndlGrade::HybridEdgeProtected,
        };

        // Evaluate shadow enforcement policy against measured fields.
        let shadow_reason = if !policy.enabled {
            None
        } else if !input.client_tls {
            Some(ShadowBlockReason::PlaintextEdge)
        } else if measured_pq.is_none() {
            Some(ShadowBlockReason::UnmeasuredKex)
        } else if policy.require_pq_kem && measured_pq != Some(true) {
            Some(ShadowBlockReason::MissingPqKem)
        } else if policy.require_pq_kem
            && nist_level.is_some_and(|lvl| lvl < policy.min_security_level)
        {
            Some(ShadowBlockReason::InsufficientSecurityLevel)
        } else if policy.require_ech && !ech_accepted {
            Some(ShadowBlockReason::MissingEch)
        } else if policy.require_origin_tls
            && matches!(origin_connected, Some(OriginLegSecurity::RemotePlaintext))
        {
            Some(ShadowBlockReason::OriginCleartextGap)
        } else {
            None
        };

        let would_block = shadow_reason.is_some();

        // Update global counters in lock-free atomics.
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.exposure_sum
            .fetch_add(grade.exposure_score(), Ordering::Relaxed);

        match grade {
            HndlGrade::QuantumSafeEndToEnd => {
                self.grade_quantum_safe.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::HybridEdgeProtected => {
                self.grade_hybrid_edge.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::OriginCleartextGap => {
                self.grade_origin_gap.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::DowngradedClassical => {
                self.grade_classical.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::PlaintextEdge => {
                self.grade_plaintext.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::Unmeasured => {
                self.grade_unmeasured.fetch_add(1, Ordering::Relaxed);
            }
        }

        if let Some(cfg_mode) = &input.origin_configured_tls_mode {
            match cfg_mode {
                TlsMode::Reencrypt => self.origin_cfg_reencrypt.fetch_add(1, Ordering::Relaxed),
                TlsMode::Terminate => self.origin_cfg_terminate.fetch_add(1, Ordering::Relaxed),
                TlsMode::Passthrough => self.origin_cfg_passthrough.fetch_add(1, Ordering::Relaxed),
            };
        }

        match origin_connected {
            Some(OriginLegSecurity::TlsReencrypt) => {
                self.origin_conn_reencrypt.fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::TlsPassthrough) => {
                self.origin_conn_passthrough.fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::LoopbackPlaintext) => {
                self.origin_conn_loopback.fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::RemotePlaintext) => {
                self.origin_conn_remote_plain
                    .fetch_add(1, Ordering::Relaxed);
            }
            None => {
                self.origin_not_connected.fetch_add(1, Ordering::Relaxed);
            }
        }

        if policy.enabled {
            if let Some(reason) = shadow_reason {
                self.shadow_would_block.fetch_add(1, Ordering::Relaxed);
                match reason {
                    ShadowBlockReason::PlaintextEdge => {
                        self.reason_plaintext.fetch_add(1, Ordering::Relaxed);
                    }
                    ShadowBlockReason::UnmeasuredKex => {
                        self.reason_unmeasured.fetch_add(1, Ordering::Relaxed);
                    }
                    ShadowBlockReason::MissingPqKem => {
                        self.reason_missing_pq.fetch_add(1, Ordering::Relaxed);
                    }
                    ShadowBlockReason::InsufficientSecurityLevel => {
                        self.reason_min_level.fetch_add(1, Ordering::Relaxed);
                    }
                    ShadowBlockReason::MissingEch => {
                        self.reason_missing_ech.fetch_add(1, Ordering::Relaxed);
                    }
                    ShadowBlockReason::OriginCleartextGap => {
                        self.reason_origin_gap.fetch_add(1, Ordering::Relaxed);
                    }
                }
            } else {
                self.shadow_would_allow.fetch_add(1, Ordering::Relaxed);
            }
        }

        let now = Instant::now();
        self.maybe_sweep_stale(now);

        if let Some(host) = input
            .host
            .map(host_without_port)
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            Self::record_bounded(
                &self.hosts,
                &self.host_cap,
                &self.host_evictions,
                host,
                grade,
                ech_accepted,
                origin_connected,
                would_block,
                now,
                self.stale_ttl,
            );
        }

        if let Some(route) = input.route.map(str::trim).filter(|r| !r.is_empty()) {
            Self::record_bounded(
                &self.routes,
                &self.route_cap,
                &self.route_evictions,
                route,
                grade,
                ech_accepted,
                origin_connected,
                would_block,
                now,
                self.stale_ttl,
            );
        }

        if let Some(ja4) = input.ja4.map(str::trim).filter(|j| !j.is_empty()) {
            Self::record_bounded(
                &self.ja4_cohorts,
                &self.ja4_cap,
                &self.ja4_evictions,
                ja4,
                grade,
                ech_accepted,
                origin_connected,
                would_block,
                now,
                self.stale_ttl,
            );
        }

        RequestPostureVerdict {
            grade,
            exposure_score: grade.exposure_score(),
            kex_group: kex_group.map(str::to_string),
            nist_level,
            ech: ech.map(str::to_string),
            origin_configured_tls_mode: input.origin_configured_tls_mode.clone(),
            origin_connected_leg: origin_connected,
            shadow_would_block: would_block,
            shadow_reason,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_bounded(
        map: &DashMap<String, MutableBucket>,
        cap: &Ceiling,
        evictions: &AtomicU64,
        key: &str,
        grade: HndlGrade,
        ech_accepted: bool,
        origin_leg: Option<OriginLegSecurity>,
        would_block: bool,
        now: Instant,
        stale_ttl: Duration,
    ) {
        if let Some(existing) = map.get(key) {
            existing.record(grade, ech_accepted, origin_leg, would_block, now);
            return;
        }

        if !cap.admits(map.len(), || {
            Self::sweep_map(map, evictions, now, stale_ttl);
            map.len()
        }) && map.len() >= cap.cap()
        {
            Self::evict_oldest(map, evictions);
        }
        let bucket = map
            .entry(key.to_string())
            .or_insert_with(|| MutableBucket::new(now));
        bucket.record(grade, ech_accepted, origin_leg, would_block, now);
    }

    fn evict_oldest(map: &DashMap<String, MutableBucket>, evictions: &AtomicU64) {
        let oldest = map
            .iter()
            .min_by_key(|entry| *entry.value().last_seen.lock())
            .map(|entry| entry.key().clone());
        if let Some(k) = oldest {
            if map.remove(&k).is_some() {
                evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn maybe_sweep_stale(&self, now: Instant) {
        let should_sweep = {
            let mut last = self.last_sweep.lock();
            if now.duration_since(*last) < self.sweep_gap {
                false
            } else {
                *last = now;
                true
            }
        };
        if !should_sweep {
            return;
        }
        Self::sweep_map(&self.hosts, &self.host_evictions, now, self.stale_ttl);
        Self::sweep_map(&self.routes, &self.route_evictions, now, self.stale_ttl);
        Self::sweep_map(&self.ja4_cohorts, &self.ja4_evictions, now, self.stale_ttl);
    }

    fn sweep_map(
        map: &DashMap<String, MutableBucket>,
        evictions: &AtomicU64,
        now: Instant,
        ttl: Duration,
    ) {
        let expired: Vec<String> = map
            .iter()
            .filter(|entry| now.duration_since(*entry.value().last_seen.lock()) > ttl)
            .map(|entry| entry.key().clone())
            .collect();
        for k in expired {
            if map.remove(&k).is_some() {
                evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Reset all accumulated posture counters and cohort tables (used by `POST /pqc/shadow/reset`).
    pub fn reset(&self) {
        self.total_requests.store(0, Ordering::Relaxed);
        self.exposure_sum.store(0, Ordering::Relaxed);
        self.grade_quantum_safe.store(0, Ordering::Relaxed);
        self.grade_hybrid_edge.store(0, Ordering::Relaxed);
        self.grade_origin_gap.store(0, Ordering::Relaxed);
        self.grade_classical.store(0, Ordering::Relaxed);
        self.grade_plaintext.store(0, Ordering::Relaxed);
        self.grade_unmeasured.store(0, Ordering::Relaxed);
        self.origin_cfg_reencrypt.store(0, Ordering::Relaxed);
        self.origin_cfg_terminate.store(0, Ordering::Relaxed);
        self.origin_cfg_passthrough.store(0, Ordering::Relaxed);
        self.origin_conn_reencrypt.store(0, Ordering::Relaxed);
        self.origin_conn_passthrough.store(0, Ordering::Relaxed);
        self.origin_conn_loopback.store(0, Ordering::Relaxed);
        self.origin_conn_remote_plain.store(0, Ordering::Relaxed);
        self.origin_not_connected.store(0, Ordering::Relaxed);
        self.shadow_would_allow.store(0, Ordering::Relaxed);
        self.shadow_would_block.store(0, Ordering::Relaxed);
        self.reason_plaintext.store(0, Ordering::Relaxed);
        self.reason_unmeasured.store(0, Ordering::Relaxed);
        self.reason_missing_pq.store(0, Ordering::Relaxed);
        self.reason_min_level.store(0, Ordering::Relaxed);
        self.reason_missing_ech.store(0, Ordering::Relaxed);
        self.reason_origin_gap.store(0, Ordering::Relaxed);
        self.host_evictions.store(0, Ordering::Relaxed);
        self.route_evictions.store(0, Ordering::Relaxed);
        self.ja4_evictions.store(0, Ordering::Relaxed);
        self.hosts.clear();
        self.routes.clear();
        self.ja4_cohorts.clear();
    }

    /// Return a complete snapshot of HNDL posture and shadow enforcement telemetry.
    pub fn snapshot(&self) -> HndlPostureSnapshot {
        let policy = self.policy();
        let total = self.total_requests.load(Ordering::Relaxed);
        let exposure_sum = self.exposure_sum.load(Ordering::Relaxed);

        let would_allow = self.shadow_would_allow.load(Ordering::Relaxed);
        let would_block = self.shadow_would_block.load(Ordering::Relaxed);
        let total_evaluated = would_allow + would_block;
        let breakage = percent(would_block, total_evaluated);
        let safe_to_promote = policy.enabled && breakage <= policy.max_breakage_percent;

        HndlPostureSnapshot {
            total_requests: total,
            avg_exposure_score: avg_f64(exposure_sum, total),
            grades: GradeDistribution {
                quantum_safe_end_to_end: self.grade_quantum_safe.load(Ordering::Relaxed),
                hybrid_edge_protected: self.grade_hybrid_edge.load(Ordering::Relaxed),
                origin_cleartext_gap: self.grade_origin_gap.load(Ordering::Relaxed),
                downgraded_classical: self.grade_classical.load(Ordering::Relaxed),
                plaintext_edge: self.grade_plaintext.load(Ordering::Relaxed),
                unmeasured: self.grade_unmeasured.load(Ordering::Relaxed),
            },
            origin: OriginPostureSummary {
                configured_reencrypt: self.origin_cfg_reencrypt.load(Ordering::Relaxed),
                configured_terminate: self.origin_cfg_terminate.load(Ordering::Relaxed),
                configured_passthrough: self.origin_cfg_passthrough.load(Ordering::Relaxed),
                connected_tls_reencrypt: self.origin_conn_reencrypt.load(Ordering::Relaxed),
                connected_tls_passthrough: self.origin_conn_passthrough.load(Ordering::Relaxed),
                connected_loopback_plaintext: self.origin_conn_loopback.load(Ordering::Relaxed),
                connected_remote_plaintext: self.origin_conn_remote_plain.load(Ordering::Relaxed),
                not_connected: self.origin_not_connected.load(Ordering::Relaxed),
            },
            shadow: ShadowReport {
                policy,
                total_evaluated,
                would_allow,
                would_block,
                projected_breakage_percent: breakage,
                safe_to_promote,
                reasons: ShadowReasonBreakdown {
                    plaintext_edge: self.reason_plaintext.load(Ordering::Relaxed),
                    unmeasured_kex: self.reason_unmeasured.load(Ordering::Relaxed),
                    missing_pq_kem: self.reason_missing_pq.load(Ordering::Relaxed),
                    insufficient_security_level: self.reason_min_level.load(Ordering::Relaxed),
                    missing_ech: self.reason_missing_ech.load(Ordering::Relaxed),
                    origin_cleartext_gap: self.reason_origin_gap.load(Ordering::Relaxed),
                },
            },
            top_exposed_routes: Self::collect_top(&self.routes, 20),
            top_exposed_hosts: Self::collect_top(&self.hosts, 20),
            top_ja4_cohorts: Self::collect_top(&self.ja4_cohorts, 20),
            tracked_hosts: self.hosts.len(),
            tracked_routes: self.routes.len(),
            tracked_ja4: self.ja4_cohorts.len(),
            evictions: EvictionCounts {
                hosts: self.host_evictions.load(Ordering::Relaxed),
                routes: self.route_evictions.load(Ordering::Relaxed),
                ja4: self.ja4_evictions.load(Ordering::Relaxed),
            },
        }
    }

    fn collect_top(map: &DashMap<String, MutableBucket>, limit: usize) -> Vec<CohortStats> {
        let mut items: Vec<CohortStats> = map
            .iter()
            .map(|entry| entry.value().snapshot_counts(entry.key().clone()))
            .collect();
        items.sort_by(|a, b| {
            b.shadow_would_block
                .cmp(&a.shadow_would_block)
                .then_with(|| b.total_requests.cmp(&a.total_requests))
                .then_with(|| a.key.cmp(&b.key))
        });
        items.truncate(limit);
        items
    }

    /// Export HNDL posture and shadow simulation metrics as part of `pqcrypta_tls_*`.
    pub fn export_prometheus(&self, output: &mut String) {
        let snap = self.snapshot();

        output.push_str("# HELP pqcrypta_tls_hndl_requests_total Total requests evaluated for HNDL cryptographic posture\n");
        output.push_str("# TYPE pqcrypta_tls_hndl_requests_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_requests_total {}",
            snap.total_requests
        );

        output.push_str("# HELP pqcrypta_tls_hndl_exposure_score_avg Mean HNDL exposure score (0=quantum-safe end-to-end, 100=plaintext)\n");
        output.push_str("# TYPE pqcrypta_tls_hndl_exposure_score_avg gauge\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_exposure_score_avg {:.4}",
            snap.avg_exposure_score
        );

        output.push_str("# HELP pqcrypta_tls_hndl_grade_total Requests grouped by measured end-to-end HNDL grade\n");
        output.push_str("# TYPE pqcrypta_tls_hndl_grade_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"quantum_safe_end_to_end\"}} {}",
            snap.grades.quantum_safe_end_to_end
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"hybrid_edge_protected\"}} {}",
            snap.grades.hybrid_edge_protected
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"origin_cleartext_gap\"}} {}",
            snap.grades.origin_cleartext_gap
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"downgraded_classical\"}} {}",
            snap.grades.downgraded_classical
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"plaintext_edge\"}} {}",
            snap.grades.plaintext_edge
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"unmeasured\"}} {}",
            snap.grades.unmeasured
        );

        output.push_str("# HELP pqcrypta_tls_shadow_would_block_total Requests that would be refused under [pqc.shadow] policy\n");
        output.push_str("# TYPE pqcrypta_tls_shadow_would_block_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_shadow_would_block_total {}",
            snap.shadow.would_block
        );

        output.push_str("# HELP pqcrypta_tls_shadow_would_allow_total Requests that would be allowed under [pqc.shadow] policy\n");
        output.push_str("# TYPE pqcrypta_tls_shadow_would_allow_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_shadow_would_allow_total {}",
            snap.shadow.would_allow
        );

        output.push_str("# HELP pqcrypta_tls_shadow_breakage_percent Projected breakage percentage under [pqc.shadow] policy\n");
        output.push_str("# TYPE pqcrypta_tls_shadow_breakage_percent gauge\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_shadow_breakage_percent {:.4}",
            snap.shadow.projected_breakage_percent
        );

        output.push_str("# HELP pqcrypta_tls_shadow_promotion_ready 1 when projected breakage is within max_breakage_percent\n");
        output.push_str("# TYPE pqcrypta_tls_shadow_promotion_ready gauge\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_shadow_promotion_ready {}",
            u8::from(snap.shadow.safe_to_promote)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_never_inferred_omits_unknown_fields() {
        let tracker = HndlPostureTracker::new();
        tracker.set_policy(Some(PqcShadowPolicy::default()));

        // TLS connection where kex_group, ECH, JA4, and origin leg are all unknown/absent.
        let verdict = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: None,
            post_quantum: None,
            ech: None,
            ja4: None,
            host: Some("api.example.com:443"),
            route: Some("/v1/ping"),
            origin_configured_tls_mode: Some(TlsMode::Terminate),
            origin_connected_leg: None,
        });

        assert_eq!(verdict.grade, HndlGrade::Unmeasured);
        assert!(verdict.kex_group.is_none());
        assert!(verdict.nist_level.is_none());
        assert!(verdict.ech.is_none());
        assert_eq!(verdict.origin_configured_tls_mode, Some(TlsMode::Terminate));
        assert!(verdict.origin_connected_leg.is_none());
        assert!(verdict.shadow_would_block);
        assert_eq!(
            verdict.shadow_reason,
            Some(ShadowBlockReason::UnmeasuredKex)
        );

        let json = serde_json::to_value(&verdict).unwrap();
        assert!(json.get("kex_group").is_none());
        assert!(json.get("nist_level").is_none());
        assert!(json.get("ech").is_none());
        assert!(json.get("origin_connected_leg").is_none());

        let snap = tracker.snapshot();
        // Absent JA4 must never be bucketed under "unknown".
        assert_eq!(snap.tracked_ja4, 0);
        assert_eq!(snap.origin.configured_terminate, 1);
        assert_eq!(snap.origin.not_connected, 1);
    }

    #[test]
    fn distinguishes_quantum_safe_hybrid_gap_classical_and_plaintext() {
        let tracker = HndlPostureTracker::new();
        tracker.set_policy(Some(PqcShadowPolicy {
            require_origin_tls: true,
            ..PqcShadowPolicy::default()
        }));

        let v_qs = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: Some("X25519MLKEM768"),
            post_quantum: Some(true),
            ech: Some("accepted"),
            ja4: Some("t13d1516h2_ja4_qs"),
            host: Some("app.example.com"),
            route: Some("/qs"),
            origin_configured_tls_mode: Some(TlsMode::Reencrypt),
            origin_connected_leg: Some(OriginLegSecurity::TlsReencrypt),
        });
        assert_eq!(v_qs.grade, HndlGrade::QuantumSafeEndToEnd);
        assert_eq!(v_qs.nist_level, Some(3));
        assert!(!v_qs.shadow_would_block);

        let v_gap = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: Some("X25519MLKEM768"),
            post_quantum: Some(true),
            ech: Some("not-offered"),
            ja4: Some("t13d1516h2_ja4_gap"),
            host: Some("app.example.com"),
            route: Some("/gap"),
            origin_configured_tls_mode: Some(TlsMode::Terminate),
            origin_connected_leg: Some(OriginLegSecurity::RemotePlaintext),
        });
        assert_eq!(v_gap.grade, HndlGrade::OriginCleartextGap);
        assert!(v_gap.shadow_would_block);
        assert_eq!(
            v_gap.shadow_reason,
            Some(ShadowBlockReason::OriginCleartextGap)
        );

        let v_cls = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: Some("X25519"),
            post_quantum: Some(false),
            ech: Some("not-offered"),
            ja4: Some("t13d1516h2_ja4_cls"),
            host: Some("app.example.com"),
            route: Some("/cls"),
            origin_configured_tls_mode: Some(TlsMode::Terminate),
            origin_connected_leg: Some(OriginLegSecurity::LoopbackPlaintext),
        });
        assert_eq!(v_cls.grade, HndlGrade::DowngradedClassical);
        assert_eq!(v_cls.nist_level, None);
        assert!(v_cls.shadow_would_block);
        assert_eq!(v_cls.shadow_reason, Some(ShadowBlockReason::MissingPqKem));

        let snap = tracker.snapshot();
        assert_eq!(snap.total_requests, 3);
        assert_eq!(snap.grades.quantum_safe_end_to_end, 1);
        assert_eq!(snap.grades.origin_cleartext_gap, 1);
        assert_eq!(snap.grades.downgraded_classical, 1);
        assert_eq!(snap.shadow.would_allow, 1);
        assert_eq!(snap.shadow.would_block, 2);
    }

    #[test]
    fn ceiling_caps_and_stale_eviction_bound_memory_and_preserve_totals() {
        let tracker = HndlPostureTracker::with_caps(
            4,
            5,
            6,
            Duration::from_secs(0),
            Duration::from_millis(5),
        );
        tracker.set_policy(Some(PqcShadowPolicy::default()));

        for i in 0..25 {
            let host = format!("h{i}.example.com");
            let route = format!("/route/{i}");
            let ja4 = format!("ja4_{i}");
            tracker.record(&RequestPostureInput {
                client_tls: true,
                kex_group: Some("X25519MLKEM768"),
                post_quantum: Some(true),
                ech: Some("accepted"),
                ja4: Some(&ja4),
                host: Some(&host),
                route: Some(&route),
                origin_configured_tls_mode: Some(TlsMode::Reencrypt),
                origin_connected_leg: Some(OriginLegSecurity::TlsReencrypt),
            });
        }

        let snap = tracker.snapshot();
        assert!(snap.tracked_hosts <= 4);
        assert!(snap.tracked_routes <= 5);
        assert!(snap.tracked_ja4 <= 6);
        assert_eq!(snap.total_requests, 25);
        assert!(snap.evictions.hosts > 0);
        assert!(snap.evictions.routes > 0);
        assert!(snap.evictions.ja4 > 0);

        // Stale eviction removes expired buckets while retaining total counters.
        std::thread::sleep(Duration::from_millis(10));
        tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: Some("X25519MLKEM768"),
            post_quantum: Some(true),
            ech: Some("accepted"),
            ja4: Some("ja4_final"),
            host: Some("final.example.com"),
            route: Some("/final"),
            origin_configured_tls_mode: Some(TlsMode::Reencrypt),
            origin_connected_leg: Some(OriginLegSecurity::TlsReencrypt),
        });

        let after_sweep = tracker.snapshot();
        assert_eq!(after_sweep.total_requests, 26);
        assert_eq!(after_sweep.tracked_hosts, 1);
        assert_eq!(after_sweep.tracked_routes, 1);
        assert_eq!(after_sweep.tracked_ja4, 1);
    }
}
