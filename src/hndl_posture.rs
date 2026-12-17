// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end Harvest-Now-Decrypt-Later (HNDL) cryptographic posture tracking
//! and shadow PQC enforcement simulator (`[pqc.shadow]`).
//!
//! For every request across TCP, HTTP/3, WebTransport, MoQ, and DoQ listeners,
//! this module records what was **measured** (never inferred) on both boundaries:
//!
//! 1. **Client leg**: whether TLS was used, negotiated key-exchange group and
//!    its NIST PQC security level (`1` / `3` / `5`) when known, ECH acceptance
//!    when known, and JA4 cohort when measured. Unknown fields stay absent
//!    (`None`), rather than being defaulted.
//! 2. **Origin leg**: both `TlsMode` *as configured* on the resolved backend
//!    and *as actually connected* from [`crate::backend_client::UpstreamConnectionFacts`]
//!    (`TlsReencryptPqc`, `TlsReencryptClassical`, `LoopbackPlaintext`, `RemotePlaintext`).
//!
//! The shadow enforcement report (`shadow`) matches the exact predicate of
//! `pqc.downgrade_action = "block"` (`pqc_policy::refuses`), while stricter
//! posture checks (`require_ech`, `min_security_level`, `require_origin_tls`)
//! are reported separately in `candidate_policy`.
//!
//! The tracker lives inside [`crate::metrics::TlsMetrics`] so Prometheus export
//! (`/metrics`) and `/pqc/posture` share one state: Prometheus reads monotonic
//! atomics directly in O(1) without building a cohort snapshot, while
//! `POST /pqc/shadow/reset` restarts only the `/pqc/posture` report window.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::backend_client::UpstreamConnectionFacts;
use crate::bounded::Ceiling;
use crate::config::TlsMode;
use crate::pqc_tls::PqcKemAlgorithm;

const MAX_TRACKED_HOSTS: usize = 2_048;
const MAX_TRACKED_ROUTES: usize = 4_096;
const MAX_TRACKED_JA4: usize = 8_192;
const SWEEP_GAP: Duration = Duration::from_secs(30);
const STALE_BUCKET_TTL: Duration = Duration::from_hours(6);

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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Candidate posture policy evaluated alongside the exact `downgrade_action` shadow report.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PqcShadowPolicy {
    /// Enable live HNDL posture telemetry and shadow policy simulation. Default: true.
    pub enabled: bool,
    /// Require a post-quantum (hybrid or pure ML-KEM) key exchange in candidate policy. Default: true.
    pub require_pq_kem: bool,
    /// Require Encrypted Client Hello (`ech == "accepted"`) in candidate policy. Default: false.
    pub require_ech: bool,
    /// Minimum required NIST security level (1, 3, or 5) in candidate policy. Default: 3.
    pub min_security_level: u8,
    /// Require PQ TLS or trusted loopback origin transport in candidate policy. Default: false.
    pub require_origin_tls: bool,
    /// Maximum projected breakage percentage considered safe to promote to hard block. Default: 5.0.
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
    /// PQ KEM on client leg + ECH accepted + connected origin leg is PQ TLS or loopback.
    QuantumSafeEndToEnd,
    /// PQ KEM on client leg + protected (or unopened) origin without full ECH.
    HybridEdgeProtected,
    /// PQ KEM on client leg, but connected upstream TLS negotiated a classical KEM.
    OriginDowngradedClassical,
    /// PQ KEM on client leg, but connected upstream leg crosses non-loopback network in plaintext.
    OriginCleartextGap,
    /// Classical ECDHE/RSA key exchange on an encrypted client connection.
    DowngradedClassical,
    /// Client leg has no TLS/key-exchange protection.
    PlaintextEdge,
    /// Client used TLS, but key-exchange group was not measured/reported by the transport.
    Unmeasured,
}

impl HndlGrade {
    /// Measured HNDL exposure score (`0` = quantum-safe end-to-end, `100` = plaintext),
    /// or `None` when the key exchange was not measured.
    pub const fn measured_exposure_score(self) -> Option<u64> {
        match self {
            Self::QuantumSafeEndToEnd => Some(0),
            Self::HybridEdgeProtected => Some(20),
            Self::OriginDowngradedClassical => Some(65),
            Self::OriginCleartextGap => Some(75),
            Self::DowngradedClassical => Some(85),
            Self::PlaintextEdge => Some(100),
            Self::Unmeasured => None,
        }
    }
}

/// Origin transport security boundary measured from an actual upstream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginLegSecurity {
    /// Upstream connection established with TLS using a post-quantum KEM.
    TlsReencryptPqc,
    /// Upstream connection established with TLS using a classical-only KEM.
    TlsReencryptClassical,
    /// Upstream connection established with TLS whose negotiated group was not measured.
    TlsReencryptUnmeasured,
    /// Upstream connection tunneled with end-to-end TLS passthrough.
    TlsPassthrough,
    /// Upstream plaintext connection confined to loopback (`127.0.0.0/8`, `::1`, or `unix:`).
    LoopbackPlaintext,
    /// Upstream plaintext connection over a non-loopback network address.
    RemotePlaintext,
}

impl OriginLegSecurity {
    /// Classify an established upstream connection from measured [`UpstreamConnectionFacts`].
    pub fn from_upstream_facts(facts: &UpstreamConnectionFacts) -> Self {
        if facts.is_tls {
            return match facts.post_quantum {
                Some(true) => Self::TlsReencryptPqc,
                Some(false) => Self::TlsReencryptClassical,
                None => Self::TlsReencryptUnmeasured,
            };
        }
        if facts.is_unix || facts.peer_addr.is_some_and(|a| a.ip().is_loopback()) {
            Self::LoopbackPlaintext
        } else {
            Self::RemotePlaintext
        }
    }

    /// True if this origin boundary is safe for end-to-end PQ confidentiality.
    pub const fn is_quantum_safe(self) -> bool {
        matches!(
            self,
            Self::TlsReencryptPqc | Self::TlsPassthrough | Self::LoopbackPlaintext
        )
    }

    /// True if this origin boundary is encrypted or confined to loopback.
    pub const fn is_protected(self) -> bool {
        !matches!(self, Self::RemotePlaintext)
    }
}

/// Reason a request would be blocked under the stricter candidate policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateBlockReason {
    PlaintextEdge,
    UnmeasuredKex,
    MissingPqKem,
    InsufficientSecurityLevel,
    MissingEch,
    OriginGap,
}

/// Measured inputs for a single request's HNDL posture evaluation.
///
/// Any field not known or not applicable for the request MUST be `None`
/// (measured, never inferred). Cohorts MUST be keyed by configuration
/// (`configured_route`, `configured_host`), never by raw client headers/paths.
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
    /// Configured virtual host pattern matched by the request (never raw `Host` header).
    pub configured_host: Option<&'a str>,
    /// Configured route name matched by the request (never raw URI path).
    pub configured_route: Option<&'a str>,
    /// Origin TLS mode *as configured* on the resolved backend (absent if unrouted/refused).
    pub origin_configured_tls_mode: Option<TlsMode>,
    /// Origin leg *as actually connected* from the upstream connection (absent if not opened).
    pub origin_connected_leg: Option<OriginLegSecurity>,
    /// Whether this request was already refused by `pqc_policy::refuses` (or equivalent).
    pub enforced_refused: bool,
}

/// Evaluated HNDL verdict for a single request.
#[derive(Debug, Clone, Serialize)]
pub struct RequestPostureVerdict {
    pub grade: HndlGrade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposure_score: Option<u64>,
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
    /// Exact enforcement shadow verdict (`pqc_policy::refuses` predicate).
    pub shadow_would_refuse: bool,
    /// Stricter candidate policy verdict (not enforced by `downgrade_action`).
    pub candidate_would_block: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_reason: Option<CandidateBlockReason>,
}

struct MutableBucket {
    total_requests: AtomicU64,
    pq_requests: AtomicU64,
    classical_requests: AtomicU64,
    plaintext_requests: AtomicU64,
    unmeasured_requests: AtomicU64,
    ech_accepted: AtomicU64,
    origin_cleartext_gap: AtomicU64,
    origin_classical_reencrypt: AtomicU64,
    origin_pqc_reencrypt: AtomicU64,
    shadow_would_refuse: AtomicU64,
    candidate_would_block: AtomicU64,
    exposure_sum: AtomicU64,
    measured_count: AtomicU64,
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
            origin_classical_reencrypt: AtomicU64::new(0),
            origin_pqc_reencrypt: AtomicU64::new(0),
            shadow_would_refuse: AtomicU64::new(0),
            candidate_would_block: AtomicU64::new(0),
            exposure_sum: AtomicU64::new(0),
            measured_count: AtomicU64::new(0),
            last_seen: parking_lot::Mutex::new(now),
        }
    }

    fn reset(&self, now: Instant) {
        self.total_requests.store(0, Ordering::Relaxed);
        self.pq_requests.store(0, Ordering::Relaxed);
        self.classical_requests.store(0, Ordering::Relaxed);
        self.plaintext_requests.store(0, Ordering::Relaxed);
        self.unmeasured_requests.store(0, Ordering::Relaxed);
        self.ech_accepted.store(0, Ordering::Relaxed);
        self.origin_cleartext_gap.store(0, Ordering::Relaxed);
        self.origin_classical_reencrypt.store(0, Ordering::Relaxed);
        self.origin_pqc_reencrypt.store(0, Ordering::Relaxed);
        self.shadow_would_refuse.store(0, Ordering::Relaxed);
        self.candidate_would_block.store(0, Ordering::Relaxed);
        self.exposure_sum.store(0, Ordering::Relaxed);
        self.measured_count.store(0, Ordering::Relaxed);
        *self.last_seen.lock() = now;
    }

    fn record(
        &self,
        grade: HndlGrade,
        ech_accepted: bool,
        origin_leg: Option<OriginLegSecurity>,
        shadow_refuse: bool,
        candidate_block: bool,
        now: Instant,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        if let Some(score) = grade.measured_exposure_score() {
            self.exposure_sum.fetch_add(score, Ordering::Relaxed);
            self.measured_count.fetch_add(1, Ordering::Relaxed);
        }
        match grade {
            HndlGrade::QuantumSafeEndToEnd
            | HndlGrade::HybridEdgeProtected
            | HndlGrade::OriginDowngradedClassical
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
        match origin_leg {
            Some(OriginLegSecurity::RemotePlaintext) => {
                self.origin_cleartext_gap.fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::TlsReencryptClassical) => {
                self.origin_classical_reencrypt
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::TlsReencryptPqc | OriginLegSecurity::TlsPassthrough) => {
                self.origin_pqc_reencrypt.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        if shadow_refuse {
            self.shadow_would_refuse.fetch_add(1, Ordering::Relaxed);
        }
        if candidate_block {
            self.candidate_would_block.fetch_add(1, Ordering::Relaxed);
        }
        *self.last_seen.lock() = now;
    }

    fn snapshot_counts(&self, key: String) -> CohortStats {
        let total = self.total_requests.load(Ordering::Relaxed);
        let would_block = self.shadow_would_refuse.load(Ordering::Relaxed);
        let exposure_sum = self.exposure_sum.load(Ordering::Relaxed);
        let measured = self.measured_count.load(Ordering::Relaxed);
        CohortStats {
            key,
            total_requests: total,
            pq_requests: self.pq_requests.load(Ordering::Relaxed),
            classical_requests: self.classical_requests.load(Ordering::Relaxed),
            plaintext_requests: self.plaintext_requests.load(Ordering::Relaxed),
            unmeasured_requests: self.unmeasured_requests.load(Ordering::Relaxed),
            ech_accepted: self.ech_accepted.load(Ordering::Relaxed),
            origin_cleartext_gap: self.origin_cleartext_gap.load(Ordering::Relaxed),
            origin_classical_reencrypt: self.origin_classical_reencrypt.load(Ordering::Relaxed),
            origin_pqc_reencrypt: self.origin_pqc_reencrypt.load(Ordering::Relaxed),
            shadow_would_block: would_block,
            candidate_would_block: self.candidate_would_block.load(Ordering::Relaxed),
            shadow_breakage_percent: percent(would_block, total),
            avg_exposure_score: avg_f64(exposure_sum, measured),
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

/// Aggregated HNDL & shadow posture statistics for a configured host, route, or JA4 cohort.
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
    pub origin_classical_reencrypt: u64,
    pub origin_pqc_reencrypt: u64,
    pub shadow_would_block: u64,
    pub candidate_would_block: u64,
    pub shadow_breakage_percent: f64,
    pub avg_exposure_score: f64,
}

/// Grade distribution across all observed requests.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GradeDistribution {
    pub quantum_safe_end_to_end: u64,
    pub hybrid_edge_protected: u64,
    pub origin_downgraded_classical: u64,
    pub origin_cleartext_gap: u64,
    pub downgraded_classical: u64,
    pub plaintext_edge: u64,
    pub unmeasured: u64,
}

/// Origin leg breakdown comparing configured policy vs actually connected transport.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OriginPostureSummary {
    pub configured_reencrypt: u64,
    pub configured_terminate: u64,
    pub configured_passthrough: u64,
    pub connected_tls_reencrypt_pqc: u64,
    pub connected_tls_reencrypt_classical: u64,
    pub connected_tls_reencrypt_unmeasured: u64,
    pub connected_tls_passthrough: u64,
    pub connected_loopback_plaintext: u64,
    pub connected_remote_plaintext: u64,
    pub not_connected: u64,
}

/// Breakdown of candidate policy block reasons (stricter than `downgrade_action`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct CandidateReasonBreakdown {
    pub plaintext_edge: u64,
    pub unmeasured_kex: u64,
    pub missing_pq_kem: u64,
    pub insufficient_security_level: u64,
    pub missing_ech: u64,
    pub origin_gap: u64,
}

/// Overflow counts past configured `Ceiling` limits (never O(n) evicted).
#[derive(Debug, Clone, Default, Serialize)]
pub struct OverflowCounts {
    pub hosts: u64,
    pub routes: u64,
    pub ja4: u64,
}

/// Exact enforcement shadow report matching `pqc.downgrade_action = "block"`.
#[derive(Debug, Clone, Serialize)]
pub struct ShadowReport {
    pub since_unix: u64,
    pub max_breakage_percent: f64,
    pub total_evaluated: u64,
    pub would_allow: u64,
    pub would_block: u64,
    pub actual_refused: u64,
    pub projected_breakage_percent: f64,
    pub safe_to_promote: bool,
}

/// Candidate stricter posture policy report (informational; NOT enforced by `downgrade_action`).
#[derive(Debug, Clone, Serialize)]
pub struct CandidatePolicyReport {
    pub enforced_by_downgrade_action: bool,
    pub policy: PqcShadowPolicy,
    pub total_evaluated: u64,
    pub would_allow: u64,
    pub would_block: u64,
    pub projected_breakage_percent: f64,
    pub reasons: CandidateReasonBreakdown,
}

/// Full JSON snapshot returned by `GET /pqc/posture`.
#[derive(Debug, Clone, Serialize)]
pub struct HndlPostureSnapshot {
    pub since_unix: u64,
    pub total_requests: u64,
    pub measured_requests: u64,
    pub unmeasured_requests: u64,
    pub avg_exposure_score: f64,
    pub grades: GradeDistribution,
    pub origin: OriginPostureSummary,
    pub shadow: ShadowReport,
    pub candidate_policy: CandidatePolicyReport,
    pub top_exposed_routes: Vec<CohortStats>,
    pub top_exposed_hosts: Vec<CohortStats>,
    pub top_ja4_cohorts: Vec<CohortStats>,
    pub tracked_hosts: usize,
    pub tracked_routes: usize,
    pub tracked_ja4: usize,
    pub overflow: OverflowCounts,
}

struct WindowCounters {
    since_unix: AtomicU64,
    total_requests: AtomicU64,
    measured_requests: AtomicU64,
    exposure_sum: AtomicU64,

    grade_quantum_safe: AtomicU64,
    grade_hybrid_edge: AtomicU64,
    grade_origin_classical: AtomicU64,
    grade_origin_gap: AtomicU64,
    grade_classical: AtomicU64,
    grade_plaintext: AtomicU64,
    grade_unmeasured: AtomicU64,

    origin_cfg_reencrypt: AtomicU64,
    origin_cfg_terminate: AtomicU64,
    origin_cfg_passthrough: AtomicU64,
    origin_conn_pqc: AtomicU64,
    origin_conn_classical: AtomicU64,
    origin_conn_unmeasured: AtomicU64,
    origin_conn_passthrough: AtomicU64,
    origin_conn_loopback: AtomicU64,
    origin_conn_remote_plain: AtomicU64,
    origin_not_connected: AtomicU64,

    shadow_would_allow: AtomicU64,
    shadow_would_block: AtomicU64,
    shadow_actual_refused: AtomicU64,

    cand_would_allow: AtomicU64,
    cand_would_block: AtomicU64,
    reason_plaintext: AtomicU64,
    reason_unmeasured: AtomicU64,
    reason_missing_pq: AtomicU64,
    reason_min_level: AtomicU64,
    reason_missing_ech: AtomicU64,
    reason_origin_gap: AtomicU64,
}

impl WindowCounters {
    fn new() -> Self {
        Self {
            since_unix: AtomicU64::new(unix_now()),
            total_requests: AtomicU64::new(0),
            measured_requests: AtomicU64::new(0),
            exposure_sum: AtomicU64::new(0),
            grade_quantum_safe: AtomicU64::new(0),
            grade_hybrid_edge: AtomicU64::new(0),
            grade_origin_classical: AtomicU64::new(0),
            grade_origin_gap: AtomicU64::new(0),
            grade_classical: AtomicU64::new(0),
            grade_plaintext: AtomicU64::new(0),
            grade_unmeasured: AtomicU64::new(0),
            origin_cfg_reencrypt: AtomicU64::new(0),
            origin_cfg_terminate: AtomicU64::new(0),
            origin_cfg_passthrough: AtomicU64::new(0),
            origin_conn_pqc: AtomicU64::new(0),
            origin_conn_classical: AtomicU64::new(0),
            origin_conn_unmeasured: AtomicU64::new(0),
            origin_conn_passthrough: AtomicU64::new(0),
            origin_conn_loopback: AtomicU64::new(0),
            origin_conn_remote_plain: AtomicU64::new(0),
            origin_not_connected: AtomicU64::new(0),
            shadow_would_allow: AtomicU64::new(0),
            shadow_would_block: AtomicU64::new(0),
            shadow_actual_refused: AtomicU64::new(0),
            cand_would_allow: AtomicU64::new(0),
            cand_would_block: AtomicU64::new(0),
            reason_plaintext: AtomicU64::new(0),
            reason_unmeasured: AtomicU64::new(0),
            reason_missing_pq: AtomicU64::new(0),
            reason_min_level: AtomicU64::new(0),
            reason_missing_ech: AtomicU64::new(0),
            reason_origin_gap: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.since_unix.store(unix_now(), Ordering::Relaxed);
        self.total_requests.store(0, Ordering::Relaxed);
        self.measured_requests.store(0, Ordering::Relaxed);
        self.exposure_sum.store(0, Ordering::Relaxed);
        self.grade_quantum_safe.store(0, Ordering::Relaxed);
        self.grade_hybrid_edge.store(0, Ordering::Relaxed);
        self.grade_origin_classical.store(0, Ordering::Relaxed);
        self.grade_origin_gap.store(0, Ordering::Relaxed);
        self.grade_classical.store(0, Ordering::Relaxed);
        self.grade_plaintext.store(0, Ordering::Relaxed);
        self.grade_unmeasured.store(0, Ordering::Relaxed);
        self.origin_cfg_reencrypt.store(0, Ordering::Relaxed);
        self.origin_cfg_terminate.store(0, Ordering::Relaxed);
        self.origin_cfg_passthrough.store(0, Ordering::Relaxed);
        self.origin_conn_pqc.store(0, Ordering::Relaxed);
        self.origin_conn_classical.store(0, Ordering::Relaxed);
        self.origin_conn_unmeasured.store(0, Ordering::Relaxed);
        self.origin_conn_passthrough.store(0, Ordering::Relaxed);
        self.origin_conn_loopback.store(0, Ordering::Relaxed);
        self.origin_conn_remote_plain.store(0, Ordering::Relaxed);
        self.origin_not_connected.store(0, Ordering::Relaxed);
        self.shadow_would_allow.store(0, Ordering::Relaxed);
        self.shadow_would_block.store(0, Ordering::Relaxed);
        self.shadow_actual_refused.store(0, Ordering::Relaxed);
        self.cand_would_allow.store(0, Ordering::Relaxed);
        self.cand_would_block.store(0, Ordering::Relaxed);
        self.reason_plaintext.store(0, Ordering::Relaxed);
        self.reason_unmeasured.store(0, Ordering::Relaxed);
        self.reason_missing_pq.store(0, Ordering::Relaxed);
        self.reason_min_level.store(0, Ordering::Relaxed);
        self.reason_missing_ech.store(0, Ordering::Relaxed);
        self.reason_origin_gap.store(0, Ordering::Relaxed);
    }
}

/// Monotonic counters exported directly by Prometheus (`export_prometheus`),
/// never reset when `POST /pqc/shadow/reset` restarts the report window.
struct MonotonicPromCounters {
    requests_total: AtomicU64,
    measured_total: AtomicU64,
    exposure_sum_total: AtomicU64,
    grade_quantum_safe: AtomicU64,
    grade_hybrid_edge: AtomicU64,
    grade_origin_classical: AtomicU64,
    grade_origin_gap: AtomicU64,
    grade_classical: AtomicU64,
    grade_plaintext: AtomicU64,
    grade_unmeasured: AtomicU64,
    shadow_would_block: AtomicU64,
    shadow_would_allow: AtomicU64,
    shadow_actual_refused: AtomicU64,
}

impl MonotonicPromCounters {
    fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            measured_total: AtomicU64::new(0),
            exposure_sum_total: AtomicU64::new(0),
            grade_quantum_safe: AtomicU64::new(0),
            grade_hybrid_edge: AtomicU64::new(0),
            grade_origin_classical: AtomicU64::new(0),
            grade_origin_gap: AtomicU64::new(0),
            grade_classical: AtomicU64::new(0),
            grade_plaintext: AtomicU64::new(0),
            grade_unmeasured: AtomicU64::new(0),
            shadow_would_block: AtomicU64::new(0),
            shadow_would_allow: AtomicU64::new(0),
            shadow_actual_refused: AtomicU64::new(0),
        }
    }
}

/// Process or per-registry HNDL posture and shadow enforcement simulator tracker.
pub struct HndlPostureTracker {
    policy_override: parking_lot::RwLock<Option<PqcShadowPolicy>>,
    window: WindowCounters,
    prom: MonotonicPromCounters,

    // Bounded maps keyed by configuration (never raw request strings)
    hosts: DashMap<String, MutableBucket>,
    routes: DashMap<String, MutableBucket>,
    ja4_cohorts: DashMap<String, MutableBucket>,
    hosts_overflow: MutableBucket,
    routes_overflow: MutableBucket,
    ja4_overflow: MutableBucket,

    host_cap: Ceiling,
    route_cap: Ceiling,
    ja4_cap: Ceiling,
    stale_ttl: Duration,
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

    /// Create a tracker with explicit map caps and sweep intervals (for bounds tests).
    pub fn with_caps(
        max_hosts: usize,
        max_routes: usize,
        max_ja4: usize,
        sweep_gap: Duration,
        stale_ttl: Duration,
    ) -> Self {
        let now = Instant::now();
        Self {
            policy_override: parking_lot::RwLock::new(None),
            window: WindowCounters::new(),
            prom: MonotonicPromCounters::new(),
            hosts: DashMap::new(),
            routes: DashMap::new(),
            ja4_cohorts: DashMap::new(),
            hosts_overflow: MutableBucket::new(now),
            routes_overflow: MutableBucket::new(now),
            ja4_overflow: MutableBucket::new(now),
            host_cap: Ceiling::new(max_hosts, sweep_gap),
            route_cap: Ceiling::new(max_routes, sweep_gap),
            ja4_cap: Ceiling::new(max_ja4, sweep_gap),
            stale_ttl,
        }
    }

    /// Override the `[pqc.shadow]` candidate policy for this tracker instance.
    pub fn set_policy(&self, policy: Option<PqcShadowPolicy>) {
        *self.policy_override.write() = policy;
    }

    /// Borrow the active policy (`policy_override` guard if set, otherwise `ACTIVE_POLICY.load()`).
    fn with_policy<R>(&self, f: impl FnOnce(&PqcShadowPolicy) -> R) -> R {
        let guard = self.policy_override.read();
        if let Some(p) = guard.as_ref() {
            return f(p);
        }
        drop(guard);
        let active = ACTIVE_POLICY.load();
        f(&active)
    }

    /// Read the active policy (instance override if set, otherwise process-wide config).
    pub fn policy(&self) -> PqcShadowPolicy {
        self.with_policy(Clone::clone)
    }

    /// Record the exact enforcement shadow verdict at the gate where
    /// `pqc_policy::refuses(post_quantum)` is evaluated (in both `log` and
    /// `block` modes), independent of whether the request later hits cache,
    /// returns a local answer, or reaches a backend.
    pub fn record_shadow_gate(&self, post_quantum: bool, refused: bool) {
        let would_refuse = crate::pqc_policy::would_refuse(post_quantum);
        if would_refuse {
            self.window
                .shadow_would_block
                .fetch_add(1, Ordering::Relaxed);
            self.prom.shadow_would_block.fetch_add(1, Ordering::Relaxed);
        } else {
            self.window
                .shadow_would_allow
                .fetch_add(1, Ordering::Relaxed);
            self.prom.shadow_would_allow.fetch_add(1, Ordering::Relaxed);
        }
        if refused {
            self.window
                .shadow_actual_refused
                .fetch_add(1, Ordering::Relaxed);
            self.prom
                .shadow_actual_refused
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Evaluate and record a single request's posture (grades, exposure, origin leg, cohorts).
    pub fn record(&self, input: &RequestPostureInput<'_>) -> RequestPostureVerdict {
        let kex_group = input.kex_group.map(str::trim).filter(|s| !s.is_empty());
        let ech = input.ech.map(str::trim).filter(|s| !s.is_empty());
        let ech_accepted = ech.is_some_and(|e| e.eq_ignore_ascii_case("accepted"));

        let kem = kex_group.and_then(PqcKemAlgorithm::from_str);
        let nist_level = kem.map(|k| k.security_level());

        let measured_pq = match (input.client_tls, input.post_quantum, kex_group) {
            (false, _, _) => Some(false),
            (true, Some(pq), Some(_)) => Some(pq),
            (true, None, Some(_)) => Some(kem.is_some()),
            (true, _, None) => None,
        };

        let origin_connected = input.origin_connected_leg;
        let grade = match (input.client_tls, measured_pq, origin_connected) {
            (false, _, _) => HndlGrade::PlaintextEdge,
            (true, None, _) => HndlGrade::Unmeasured,
            (true, Some(false), _) => HndlGrade::DowngradedClassical,
            (true, Some(true), Some(OriginLegSecurity::RemotePlaintext)) => {
                HndlGrade::OriginCleartextGap
            }
            (true, Some(true), Some(OriginLegSecurity::TlsReencryptClassical)) => {
                HndlGrade::OriginDowngradedClassical
            }
            (true, Some(true), Some(leg)) if ech_accepted && leg.is_quantum_safe() => {
                HndlGrade::QuantumSafeEndToEnd
            }
            (true, Some(true), _) => HndlGrade::HybridEdgeProtected,
        };

        // 1. Exact enforcement shadow verdict: uses the single `pqc_policy::would_refuse`
        // predicate (unmeasured TLS handshakes count as `post_quantum = false`).
        let shadow_would_refuse =
            input.client_tls && crate::pqc_policy::would_refuse(measured_pq.unwrap_or(false));

        // 2. Stricter candidate policy (informational; NOT enforced by `downgrade_action`).
        let (policy_enabled, candidate_reason) = self.with_policy(|policy| {
            let reason = if !policy.enabled {
                None
            } else if !input.client_tls {
                Some(CandidateBlockReason::PlaintextEdge)
            } else if measured_pq.is_none() {
                Some(CandidateBlockReason::UnmeasuredKex)
            } else if policy.require_pq_kem && measured_pq != Some(true) {
                Some(CandidateBlockReason::MissingPqKem)
            } else if policy.require_pq_kem
                && nist_level.is_some_and(|lvl| lvl < policy.min_security_level)
            {
                Some(CandidateBlockReason::InsufficientSecurityLevel)
            } else if policy.require_ech && !ech_accepted {
                Some(CandidateBlockReason::MissingEch)
            } else if policy.require_origin_tls
                && origin_connected.is_some_and(|l| !l.is_quantum_safe())
            {
                Some(CandidateBlockReason::OriginGap)
            } else {
                None
            };
            (policy.enabled, reason)
        });
        let candidate_would_block = candidate_reason.is_some();

        // Update both windowed counters and monotonic Prometheus atomics.
        self.window.total_requests.fetch_add(1, Ordering::Relaxed);
        self.prom.requests_total.fetch_add(1, Ordering::Relaxed);

        if let Some(score) = grade.measured_exposure_score() {
            self.window
                .measured_requests
                .fetch_add(1, Ordering::Relaxed);
            self.window.exposure_sum.fetch_add(score, Ordering::Relaxed);
            self.prom.measured_total.fetch_add(1, Ordering::Relaxed);
            self.prom
                .exposure_sum_total
                .fetch_add(score, Ordering::Relaxed);
        }

        match grade {
            HndlGrade::QuantumSafeEndToEnd => {
                self.window
                    .grade_quantum_safe
                    .fetch_add(1, Ordering::Relaxed);
                self.prom.grade_quantum_safe.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::HybridEdgeProtected => {
                self.window
                    .grade_hybrid_edge
                    .fetch_add(1, Ordering::Relaxed);
                self.prom.grade_hybrid_edge.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::OriginDowngradedClassical => {
                self.window
                    .grade_origin_classical
                    .fetch_add(1, Ordering::Relaxed);
                self.prom
                    .grade_origin_classical
                    .fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::OriginCleartextGap => {
                self.window.grade_origin_gap.fetch_add(1, Ordering::Relaxed);
                self.prom.grade_origin_gap.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::DowngradedClassical => {
                self.window.grade_classical.fetch_add(1, Ordering::Relaxed);
                self.prom.grade_classical.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::PlaintextEdge => {
                self.window.grade_plaintext.fetch_add(1, Ordering::Relaxed);
                self.prom.grade_plaintext.fetch_add(1, Ordering::Relaxed);
            }
            HndlGrade::Unmeasured => {
                self.window.grade_unmeasured.fetch_add(1, Ordering::Relaxed);
                self.prom.grade_unmeasured.fetch_add(1, Ordering::Relaxed);
            }
        }

        if let Some(cfg_mode) = &input.origin_configured_tls_mode {
            match cfg_mode {
                TlsMode::Reencrypt => self
                    .window
                    .origin_cfg_reencrypt
                    .fetch_add(1, Ordering::Relaxed),
                TlsMode::Terminate => self
                    .window
                    .origin_cfg_terminate
                    .fetch_add(1, Ordering::Relaxed),
                TlsMode::Passthrough => self
                    .window
                    .origin_cfg_passthrough
                    .fetch_add(1, Ordering::Relaxed),
            };
        }

        match origin_connected {
            Some(OriginLegSecurity::TlsReencryptPqc) => {
                self.window.origin_conn_pqc.fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::TlsReencryptClassical) => {
                self.window
                    .origin_conn_classical
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::TlsReencryptUnmeasured) => {
                self.window
                    .origin_conn_unmeasured
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::TlsPassthrough) => {
                self.window
                    .origin_conn_passthrough
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::LoopbackPlaintext) => {
                self.window
                    .origin_conn_loopback
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(OriginLegSecurity::RemotePlaintext) => {
                self.window
                    .origin_conn_remote_plain
                    .fetch_add(1, Ordering::Relaxed);
            }
            None => {
                self.window
                    .origin_not_connected
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        if policy_enabled {
            if let Some(reason) = candidate_reason {
                self.window.cand_would_block.fetch_add(1, Ordering::Relaxed);
                match reason {
                    CandidateBlockReason::PlaintextEdge => {
                        self.window.reason_plaintext.fetch_add(1, Ordering::Relaxed);
                    }
                    CandidateBlockReason::UnmeasuredKex => {
                        self.window
                            .reason_unmeasured
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    CandidateBlockReason::MissingPqKem => {
                        self.window
                            .reason_missing_pq
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    CandidateBlockReason::InsufficientSecurityLevel => {
                        self.window.reason_min_level.fetch_add(1, Ordering::Relaxed);
                    }
                    CandidateBlockReason::MissingEch => {
                        self.window
                            .reason_missing_ech
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    CandidateBlockReason::OriginGap => {
                        self.window
                            .reason_origin_gap
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            } else {
                self.window.cand_would_allow.fetch_add(1, Ordering::Relaxed);
            }
        }

        let now = Instant::now();

        if let Some(host) = input
            .configured_host
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            Self::record_bounded(
                &self.hosts,
                &self.hosts_overflow,
                &self.host_cap,
                host,
                grade,
                ech_accepted,
                origin_connected,
                shadow_would_refuse,
                candidate_would_block,
                now,
                self.stale_ttl,
            );
        }

        if let Some(route) = input
            .configured_route
            .map(str::trim)
            .filter(|r| !r.is_empty())
        {
            Self::record_bounded(
                &self.routes,
                &self.routes_overflow,
                &self.route_cap,
                route,
                grade,
                ech_accepted,
                origin_connected,
                shadow_would_refuse,
                candidate_would_block,
                now,
                self.stale_ttl,
            );
        }

        if let Some(ja4) = input.ja4.map(str::trim).filter(|j| !j.is_empty()) {
            Self::record_bounded(
                &self.ja4_cohorts,
                &self.ja4_overflow,
                &self.ja4_cap,
                ja4,
                grade,
                ech_accepted,
                origin_connected,
                shadow_would_refuse,
                candidate_would_block,
                now,
                self.stale_ttl,
            );
        }

        RequestPostureVerdict {
            grade,
            exposure_score: grade.measured_exposure_score(),
            kex_group: kex_group.map(str::to_string),
            nist_level,
            ech: ech.map(str::to_string),
            origin_configured_tls_mode: input.origin_configured_tls_mode.clone(),
            origin_connected_leg: origin_connected,
            shadow_would_refuse,
            candidate_would_block,
            candidate_reason,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_bounded(
        map: &DashMap<String, MutableBucket>,
        overflow: &MutableBucket,
        cap: &Ceiling,
        key: &str,
        grade: HndlGrade,
        ech_accepted: bool,
        origin_leg: Option<OriginLegSecurity>,
        shadow_refuse: bool,
        candidate_block: bool,
        now: Instant,
        stale_ttl: Duration,
    ) {
        if let Some(existing) = map.get(key) {
            existing.record(
                grade,
                ech_accepted,
                origin_leg,
                shadow_refuse,
                candidate_block,
                now,
            );
            return;
        }

        // Strict Ceiling contract: never scan/evict oldest O(n) past cap.
        // If `admits` is false (map full after optional stale sweep), count in overflow in O(1).
        if cap.admits(map.len(), || {
            Self::sweep_map(map, now, stale_ttl);
            map.len()
        }) {
            let bucket = map
                .entry(key.to_string())
                .or_insert_with(|| MutableBucket::new(now));
            bucket.record(
                grade,
                ech_accepted,
                origin_leg,
                shadow_refuse,
                candidate_block,
                now,
            );
        } else {
            overflow.record(
                grade,
                ech_accepted,
                origin_leg,
                shadow_refuse,
                candidate_block,
                now,
            );
        }
    }

    fn sweep_map(map: &DashMap<String, MutableBucket>, now: Instant, ttl: Duration) {
        let expired: Vec<String> = map
            .iter()
            .filter(|entry| now.duration_since(*entry.value().last_seen.lock()) > ttl)
            .map(|entry| entry.key().clone())
            .collect();
        for k in expired {
            map.remove(&k);
        }
    }

    /// Restart the `/pqc/posture` report window (`since_unix`) while keeping
    /// monotonic Prometheus counters untouched (`POST /pqc/shadow/reset`).
    pub fn reset(&self) {
        let now = Instant::now();
        self.window.reset();
        self.hosts.clear();
        self.routes.clear();
        self.ja4_cohorts.clear();
        self.hosts_overflow.reset(now);
        self.routes_overflow.reset(now);
        self.ja4_overflow.reset(now);
    }

    /// Return a complete snapshot of HNDL posture and shadow enforcement telemetry.
    pub fn snapshot(&self) -> HndlPostureSnapshot {
        let policy = self.policy();
        let since_unix = self.window.since_unix.load(Ordering::Relaxed);
        let total = self.window.total_requests.load(Ordering::Relaxed);
        let measured = self.window.measured_requests.load(Ordering::Relaxed);
        let unmeasured = self.window.grade_unmeasured.load(Ordering::Relaxed);
        let exposure_sum = self.window.exposure_sum.load(Ordering::Relaxed);

        let would_allow = self.window.shadow_would_allow.load(Ordering::Relaxed);
        let would_block = self.window.shadow_would_block.load(Ordering::Relaxed);
        let actual_refused = self.window.shadow_actual_refused.load(Ordering::Relaxed);
        let total_evaluated = would_allow + would_block;
        let breakage = percent(would_block, total_evaluated);
        let safe_to_promote = breakage <= policy.max_breakage_percent;

        let cand_allow = self.window.cand_would_allow.load(Ordering::Relaxed);
        let cand_block = self.window.cand_would_block.load(Ordering::Relaxed);
        let cand_total = cand_allow + cand_block;
        let cand_breakage = percent(cand_block, cand_total);

        HndlPostureSnapshot {
            since_unix,
            total_requests: total,
            measured_requests: measured,
            unmeasured_requests: unmeasured,
            avg_exposure_score: avg_f64(exposure_sum, measured),
            grades: GradeDistribution {
                quantum_safe_end_to_end: self.window.grade_quantum_safe.load(Ordering::Relaxed),
                hybrid_edge_protected: self.window.grade_hybrid_edge.load(Ordering::Relaxed),
                origin_downgraded_classical: self
                    .window
                    .grade_origin_classical
                    .load(Ordering::Relaxed),
                origin_cleartext_gap: self.window.grade_origin_gap.load(Ordering::Relaxed),
                downgraded_classical: self.window.grade_classical.load(Ordering::Relaxed),
                plaintext_edge: self.window.grade_plaintext.load(Ordering::Relaxed),
                unmeasured,
            },
            origin: OriginPostureSummary {
                configured_reencrypt: self.window.origin_cfg_reencrypt.load(Ordering::Relaxed),
                configured_terminate: self.window.origin_cfg_terminate.load(Ordering::Relaxed),
                configured_passthrough: self.window.origin_cfg_passthrough.load(Ordering::Relaxed),
                connected_tls_reencrypt_pqc: self.window.origin_conn_pqc.load(Ordering::Relaxed),
                connected_tls_reencrypt_classical: self
                    .window
                    .origin_conn_classical
                    .load(Ordering::Relaxed),
                connected_tls_reencrypt_unmeasured: self
                    .window
                    .origin_conn_unmeasured
                    .load(Ordering::Relaxed),
                connected_tls_passthrough: self
                    .window
                    .origin_conn_passthrough
                    .load(Ordering::Relaxed),
                connected_loopback_plaintext: self
                    .window
                    .origin_conn_loopback
                    .load(Ordering::Relaxed),
                connected_remote_plaintext: self
                    .window
                    .origin_conn_remote_plain
                    .load(Ordering::Relaxed),
                not_connected: self.window.origin_not_connected.load(Ordering::Relaxed),
            },
            shadow: ShadowReport {
                since_unix,
                max_breakage_percent: policy.max_breakage_percent,
                total_evaluated,
                would_allow,
                would_block,
                actual_refused,
                projected_breakage_percent: breakage,
                safe_to_promote,
            },
            candidate_policy: CandidatePolicyReport {
                enforced_by_downgrade_action: false,
                policy,
                total_evaluated: cand_total,
                would_allow: cand_allow,
                would_block: cand_block,
                projected_breakage_percent: cand_breakage,
                reasons: CandidateReasonBreakdown {
                    plaintext_edge: self.window.reason_plaintext.load(Ordering::Relaxed),
                    unmeasured_kex: self.window.reason_unmeasured.load(Ordering::Relaxed),
                    missing_pq_kem: self.window.reason_missing_pq.load(Ordering::Relaxed),
                    insufficient_security_level: self
                        .window
                        .reason_min_level
                        .load(Ordering::Relaxed),
                    missing_ech: self.window.reason_missing_ech.load(Ordering::Relaxed),
                    origin_gap: self.window.reason_origin_gap.load(Ordering::Relaxed),
                },
            },
            top_exposed_routes: Self::collect_top(&self.routes, 20),
            top_exposed_hosts: Self::collect_top(&self.hosts, 20),
            top_ja4_cohorts: Self::collect_top(&self.ja4_cohorts, 20),
            tracked_hosts: self.hosts.len(),
            tracked_routes: self.routes.len(),
            tracked_ja4: self.ja4_cohorts.len(),
            overflow: OverflowCounts {
                hosts: self.hosts_overflow.total_requests.load(Ordering::Relaxed),
                routes: self.routes_overflow.total_requests.load(Ordering::Relaxed),
                ja4: self.ja4_overflow.total_requests.load(Ordering::Relaxed),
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

    /// Export monotonic HNDL posture and shadow counters directly in O(1)
    /// without building a cohort snapshot or resetting on `/pqc/shadow/reset`.
    pub fn export_prometheus(&self, output: &mut String) {
        let total = self.prom.requests_total.load(Ordering::Relaxed);
        let measured = self.prom.measured_total.load(Ordering::Relaxed);
        let exposure_sum = self.prom.exposure_sum_total.load(Ordering::Relaxed);
        let would_block = self.prom.shadow_would_block.load(Ordering::Relaxed);
        let would_allow = self.prom.shadow_would_allow.load(Ordering::Relaxed);
        let actual_refused = self.prom.shadow_actual_refused.load(Ordering::Relaxed);

        output.push_str("# HELP pqcrypta_tls_hndl_requests_total Total requests evaluated for HNDL cryptographic posture\n");
        output.push_str("# TYPE pqcrypta_tls_hndl_requests_total counter\n");
        let _ = writeln!(output, "pqcrypta_tls_hndl_requests_total {total}");

        output.push_str("# HELP pqcrypta_tls_hndl_exposure_score_avg Mean HNDL exposure score over measured requests\n");
        output.push_str("# TYPE pqcrypta_tls_hndl_exposure_score_avg gauge\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_exposure_score_avg {:.4}",
            avg_f64(exposure_sum, measured)
        );

        output.push_str("# HELP pqcrypta_tls_hndl_grade_total Requests grouped by measured end-to-end HNDL grade\n");
        output.push_str("# TYPE pqcrypta_tls_hndl_grade_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"quantum_safe_end_to_end\"}} {}",
            self.prom.grade_quantum_safe.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"hybrid_edge_protected\"}} {}",
            self.prom.grade_hybrid_edge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"origin_downgraded_classical\"}} {}",
            self.prom.grade_origin_classical.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"origin_cleartext_gap\"}} {}",
            self.prom.grade_origin_gap.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"downgraded_classical\"}} {}",
            self.prom.grade_classical.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"plaintext_edge\"}} {}",
            self.prom.grade_plaintext.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_tls_hndl_grade_total{{grade=\"unmeasured\"}} {}",
            self.prom.grade_unmeasured.load(Ordering::Relaxed)
        );

        output.push_str("# HELP pqcrypta_tls_shadow_would_block_total Requests that match pqc.downgrade_action=block refusal\n");
        output.push_str("# TYPE pqcrypta_tls_shadow_would_block_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_shadow_would_block_total {would_block}"
        );

        output.push_str("# HELP pqcrypta_tls_shadow_would_allow_total Requests allowed under pqc.downgrade_action=block\n");
        output.push_str("# TYPE pqcrypta_tls_shadow_would_allow_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_shadow_would_allow_total {would_allow}"
        );

        output.push_str("# HELP pqcrypta_tls_shadow_actual_refused_total Requests actively refused by pqc.downgrade_action=block\n");
        output.push_str("# TYPE pqcrypta_tls_shadow_actual_refused_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_tls_shadow_actual_refused_total {actual_refused}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_never_inferred_omits_unknown_fields_and_unmeasured_average() {
        let tracker = HndlPostureTracker::new();
        tracker.set_policy(Some(PqcShadowPolicy::default()));

        // Unknown client kex + no origin leg stays unmeasured and excluded from exposure avg.
        let v_unknown = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: None,
            post_quantum: None,
            ech: None,
            ja4: None,
            configured_host: Some("api.example.com"),
            configured_route: Some("api-route"),
            origin_configured_tls_mode: Some(TlsMode::Terminate),
            origin_connected_leg: None,
            enforced_refused: false,
        });
        assert_eq!(v_unknown.grade, HndlGrade::Unmeasured);
        assert!(v_unknown.exposure_score.is_none());
        assert!(v_unknown.shadow_would_refuse);
        assert!(v_unknown.candidate_would_block);

        // ECH-accepted PQ request WITHOUT an opened origin leg MUST NOT claim QuantumSafeEndToEnd.
        let v_no_origin = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: Some("X25519MLKEM768"),
            post_quantum: Some(true),
            ech: Some("accepted"),
            ja4: Some("ja4_pq"),
            configured_host: Some("api.example.com"),
            configured_route: Some("api-route"),
            origin_configured_tls_mode: None,
            origin_connected_leg: None,
            enforced_refused: false,
        });
        assert_eq!(v_no_origin.grade, HndlGrade::HybridEdgeProtected);

        let snap = tracker.snapshot();
        assert_eq!(snap.total_requests, 2);
        assert_eq!(snap.measured_requests, 1);
        assert_eq!(snap.unmeasured_requests, 1);
        assert!((snap.avg_exposure_score - 20.0).abs() < 0.001);
        assert_eq!(snap.tracked_ja4, 1);
    }

    #[test]
    fn shadow_matches_downgrade_action_while_candidate_policy_flags_stricter_rules() {
        let tracker = HndlPostureTracker::new();
        tracker.set_policy(Some(PqcShadowPolicy {
            min_security_level: 5,
            require_origin_tls: true,
            ..PqcShadowPolicy::default()
        }));

        // PQ client over classical re-encrypt origin leg: allowed by `downgrade_action`, flagged by candidate!
        tracker.record_shadow_gate(true, false);
        let v_origin_cls = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: Some("X25519MLKEM768"),
            post_quantum: Some(true),
            ech: Some("accepted"),
            ja4: Some("ja4_1"),
            configured_host: Some("app.example.com"),
            configured_route: Some("main"),
            origin_configured_tls_mode: Some(TlsMode::Reencrypt),
            origin_connected_leg: Some(OriginLegSecurity::TlsReencryptClassical),
            enforced_refused: false,
        });
        assert_eq!(v_origin_cls.grade, HndlGrade::OriginDowngradedClassical);
        assert!(!v_origin_cls.shadow_would_refuse);
        assert!(v_origin_cls.candidate_would_block);
        assert_eq!(
            v_origin_cls.candidate_reason,
            Some(CandidateBlockReason::InsufficientSecurityLevel)
        );

        // Classical client: refused by `downgrade_action`.
        tracker.record_shadow_gate(false, true);
        let v_cls = tracker.record(&RequestPostureInput {
            client_tls: true,
            kex_group: Some("X25519"),
            post_quantum: Some(false),
            ech: Some("not-offered"),
            ja4: Some("ja4_2"),
            configured_host: Some("app.example.com"),
            configured_route: Some("main"),
            origin_configured_tls_mode: None,
            origin_connected_leg: None,
            enforced_refused: true,
        });
        assert_eq!(v_cls.grade, HndlGrade::DowngradedClassical);
        assert!(v_cls.shadow_would_refuse);

        let snap = tracker.snapshot();
        assert_eq!(snap.shadow.would_allow, 1);
        assert_eq!(snap.shadow.would_block, 1);
        assert_eq!(snap.shadow.actual_refused, 1);
        assert_eq!(snap.candidate_policy.would_block, 2);
        assert!(!snap.candidate_policy.enforced_by_downgrade_action);
    }

    #[test]
    fn ceiling_overflow_bounds_memory_and_keeps_monotonic_prometheus() {
        let tracker = HndlPostureTracker::with_caps(
            4,
            5,
            6,
            Duration::from_secs(60),
            Duration::from_hours(6),
        );
        tracker.set_policy(Some(PqcShadowPolicy::default()));

        for i in 0..25 {
            let host = format!("h{i}.example.com");
            let route = format!("route_{i}");
            let ja4 = format!("ja4_{i}");
            tracker.record(&RequestPostureInput {
                client_tls: true,
                kex_group: Some("X25519MLKEM768"),
                post_quantum: Some(true),
                ech: Some("accepted"),
                ja4: Some(&ja4),
                configured_host: Some(&host),
                configured_route: Some(&route),
                origin_configured_tls_mode: Some(TlsMode::Reencrypt),
                origin_connected_leg: Some(OriginLegSecurity::TlsReencryptPqc),
                enforced_refused: false,
            });
        }

        let snap = tracker.snapshot();
        assert!(snap.tracked_hosts <= 4);
        assert!(snap.tracked_routes <= 5);
        assert!(snap.tracked_ja4 <= 6);
        assert_eq!(snap.total_requests, 25);
        assert_eq!(snap.overflow.hosts, 21);
        assert_eq!(snap.overflow.routes, 20);
        assert_eq!(snap.overflow.ja4, 19);

        // Reset clears window & cohorts, while Prometheus stays monotonic.
        tracker.reset();
        let after_reset = tracker.snapshot();
        assert_eq!(after_reset.total_requests, 0);
        let mut prom = String::new();
        tracker.export_prometheus(&mut prom);
        assert!(prom.contains("pqcrypta_tls_hndl_requests_total 25"));
    }
}
