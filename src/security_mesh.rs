// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated QUIC Security Gossip Mesh (`[security_mesh]`).
//!
//! Synchronizes security state across edge proxy nodes over mutual-TLS QUIC
//! streams (ALPN `pqcrypta-mesh-v1`):
//!
//! - **Off by default**, enabled per node with an explicit peer list.
//! - **Mutual TLS authentication**: peers connect over `noq` QUIC streams using a
//!   dedicated mesh CA (`ca_cert_path`) and node certificates (`cert_path`,
//!   `key_path`) separate from the public serving certificates.
//! - **Signed & replay-protected**: every [`MeshEnvelope`] carries `origin_node`,
//!   strictly monotonic `seq`, random `nonce`, Unix timestamp (checked against
//!   `max_clock_skew_secs`), and an HMAC-SHA256 signature verified in constant time.
//! - **Bounded blast radius**: remote IP blocks are always time-limited (capped
//!   by `max_remote_ttl_secs`), never override `trusted_internal_cidrs` or local
//!   allow-lists, obey a per-peer rate budget, and record their `origin_node` so
//!   an entire peer's updates can be dropped/drained via [`SecurityMesh::drop_peer_blocks`].
//! - **Durable store remains source of truth**: the mesh is a sub-second fast
//!   path; local durable blocklist sync/reloads take precedence and rejoining nodes
//!   catch up from the durable store rather than peers.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::{watch, Notify};
use tracing::{debug, info, warn};

use crate::bounded::Ceiling;
use crate::security::{BlockReason, SecurityState};
use crate::tls_acceptor::HmacNonceStore;

type HmacSha256 = Hmac<Sha256>;

/// Dedicated QUIC ALPN for node-to-node security mesh streams.
pub const ALPN: &[u8] = b"pqcrypta-mesh-v1";

const ENVELOPE_VERSION: u8 = 1;
const DOMAIN_SEP: &[u8] = b"pqcrypta-mesh-v1\0";
const MAX_OUTBOX_DELTAS: usize = 4_096;
const MAX_DELTAS_PER_ENVELOPE: usize = 64;
const MAX_TRACKED_ORIGINS: usize = 1_024;
const MAX_TRACKED_REMOTE_BLOCKS_PER_ORIGIN: usize = 4_096;
const MAX_TRACKED_JA4_BANS: usize = 8_192;
/// Maximum serialized byte size of a single mesh envelope frame.
pub const MAX_ENVELOPE_BYTES: usize = 48 * 1024;
const DEFAULT_TTL_SECS: u64 = 300;
const SWEEP_GAP: Duration = Duration::from_secs(30);

static SHARED: LazyLock<SecurityMesh> = LazyLock::new(SecurityMesh::new);

/// Return the process-wide security mesh coordinator.
pub fn shared() -> &'static SecurityMesh {
    &SHARED
}

/// Apply `[security_mesh]` configuration at startup and reload.
pub fn configure(config: &SecurityMeshConfig) {
    SHARED.configure(config);
}

/// Notify peers of a local IP block (no-op when mesh is disabled).
pub fn notify_ip_block(ip: IpAddr, reason: &str, duration: Option<Duration>, detail: Option<&str>) {
    let max_ttl = SHARED.max_remote_ttl_secs();
    let clamped_ttl = duration.map_or_else(
        || DEFAULT_TTL_SECS.min(max_ttl),
        |d| d.as_secs().clamp(1, max_ttl),
    );
    SHARED.enqueue(MeshDelta::IpBlock {
        ip,
        reason: reason.to_string(),
        ttl_secs: clamped_ttl,
        detail: detail.map(str::to_string),
    });
}

/// Notify peers of an IP unblock (no-op when mesh is disabled).
pub fn notify_ip_unblock(ip: IpAddr) {
    SHARED.enqueue(MeshDelta::IpUnblock { ip });
}

/// Notify peers of an ephemeral JA4 ban (no-op when mesh is disabled).
pub fn notify_ja4_ban(fingerprint: &str, reason: &str, duration: Duration) {
    if fingerprint.trim().is_empty() {
        return;
    }
    let max_ttl = SHARED.max_remote_ttl_secs();
    SHARED.enqueue(MeshDelta::Ja4Ban {
        fingerprint: fingerprint.to_string(),
        reason: reason.to_string(),
        ttl_secs: duration.as_secs().clamp(1, max_ttl),
    });
}

/// Notify peers that a route-gate HMAC nonce was consumed.
///
/// Only a cryptographic digest of the nonce leaves this node so raw nonces stay secret.
pub fn notify_nonce_spent(nonce_digest_hex: &str, ttl_secs: u64) {
    if nonce_digest_hex.trim().is_empty() {
        return;
    }
    SHARED.enqueue(MeshDelta::NonceSpent {
        nonce_digest_hex: nonce_digest_hex.to_string(),
        ttl_secs: ttl_secs.clamp(1, SHARED.max_remote_ttl_secs()),
    });
}

/// Configuration for `[security_mesh]` (off by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityMeshConfig {
    /// Enable the mTLS QUIC security mesh. Default: false.
    pub enabled: bool,
    /// Unique identifier for this node (`origin_node`). Default: "edge-1".
    pub node_id: String,
    /// Local UDP socket address to bind the mesh mTLS QUIC listener.
    pub bind_addr: String,
    /// Explicit list of peer mesh addresses (`ip:port`).
    pub peers: Vec<String>,
    /// Dedicated mesh CA certificate path (separate from `[tls] ca_cert_path`).
    pub ca_cert_path: Option<PathBuf>,
    /// Dedicated mesh node certificate path (separate from `[tls] cert_path`).
    pub cert_path: Option<PathBuf>,
    /// Dedicated mesh node private key path (separate from `[tls] key_path`).
    pub key_path: Option<PathBuf>,
    /// Expected TLS server name (SAN) when dialing peers over mTLS QUIC.
    pub server_name: String,
    /// Envelope signing secret (required alongside mTLS when `enabled = true`).
    pub signing_secret: Option<String>,
    /// Maximum allowed clock skew in seconds for incoming envelopes. Default: 10.
    pub max_clock_skew_secs: u64,
    /// Hard upper bound (seconds) for any remote IP/JA4 block. Default: 300.
    pub max_remote_ttl_secs: u64,
    /// Maximum envelopes accepted per peer per 1-second window. Default: 100.
    pub max_updates_per_peer_per_sec: u32,
    /// Batch flush interval in milliseconds. Default: 250.
    pub sync_interval_ms: u64,
}

impl Default for SecurityMeshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: "edge-1".to_string(),
            bind_addr: "127.0.0.1:9443".to_string(),
            peers: Vec::new(),
            ca_cert_path: None,
            cert_path: None,
            key_path: None,
            server_name: "mesh.pqcrypta.internal".to_string(),
            signing_secret: None,
            max_clock_skew_secs: 10,
            max_remote_ttl_secs: DEFAULT_TTL_SECS,
            max_updates_per_peer_per_sec: 100,
            sync_interval_ms: 250,
        }
    }
}

/// Security state update carried inside a signed [`MeshEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MeshDelta {
    IpBlock {
        ip: IpAddr,
        reason: String,
        ttl_secs: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    IpUnblock {
        ip: IpAddr,
    },
    Ja4Ban {
        fingerprint: String,
        reason: String,
        ttl_secs: u64,
    },
    NonceSpent {
        nonce_digest_hex: String,
        ttl_secs: u64,
    },
}

/// Wire format of a signed, replay-protected mesh update packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshEnvelope {
    pub version: u8,
    pub origin_node: String,
    pub seq: u64,
    pub timestamp_unix: u64,
    pub nonce: String,
    pub deltas: Vec<MeshDelta>,
    pub signature_hex: String,
}

/// Errors produced while parsing or verifying an incoming mesh envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshParseError {
    TooLarge,
    InvalidJson,
    UnsupportedVersion,
    EmptyOrigin,
    EmptyNonce,
    EmptySignature,
    EmptyDeltas,
    TooManyDeltas,
}

/// Outcome of validating and applying an incoming [`MeshEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshApplyOutcome {
    Applied {
        deltas_applied: usize,
        trusted_skipped: usize,
    },
    IgnoredSelf,
    RejectedInvalidSignature,
    RejectedClockSkew,
    RejectedStaleSeq,
    RejectedReplayNonce,
    RejectedRateLimit,
}

/// Parse and structurally validate an untrusted byte slice into a [`MeshEnvelope`].
///
/// Exposed publicly for the `fuzz/fuzz_targets/mesh_envelope.rs` fuzz target.
pub fn parse_envelope(bytes: &[u8]) -> Result<MeshEnvelope, MeshParseError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(MeshParseError::TooLarge);
    }
    let env: MeshEnvelope =
        serde_json::from_slice(bytes).map_err(|_| MeshParseError::InvalidJson)?;
    if env.version != ENVELOPE_VERSION {
        return Err(MeshParseError::UnsupportedVersion);
    }
    if env.origin_node.trim().is_empty() {
        return Err(MeshParseError::EmptyOrigin);
    }
    if env.nonce.trim().is_empty() {
        return Err(MeshParseError::EmptyNonce);
    }
    if env.signature_hex.trim().is_empty() {
        return Err(MeshParseError::EmptySignature);
    }
    if env.deltas.is_empty() {
        return Err(MeshParseError::EmptyDeltas);
    }
    if env.deltas.len() > MAX_DELTAS_PER_ENVELOPE {
        return Err(MeshParseError::TooManyDeltas);
    }
    Ok(env)
}

/// Snapshot of [`SecurityMesh`] metrics for admin API / monitoring.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityMeshSnapshot {
    pub enabled: bool,
    pub node_id: String,
    pub bind_addr: String,
    pub configured_peers: usize,
    pub envelopes_sent: u64,
    pub envelopes_received: u64,
    pub deltas_applied: u64,
    pub rejected_signature: u64,
    pub rejected_skew: u64,
    pub rejected_stale_seq: u64,
    pub rejected_replay: u64,
    pub rejected_rate_limit: u64,
    pub rejected_trusted_ip: u64,
    pub dropped_peer_blocks: u64,
    pub tracked_ja4_bans: usize,
    pub tracked_origins: usize,
}

struct PeerRateWindow {
    window_start: Instant,
    count: u32,
}

struct Ja4BanEntry {
    origin_node: String,
    reason: String,
    expires_at: Instant,
}

struct RemoteBlockRecord {
    origin_node: String,
    expires_at: Instant,
}

struct MeshMetrics {
    envelopes_sent: AtomicU64,
    envelopes_received: AtomicU64,
    deltas_applied: AtomicU64,
    rejected_signature: AtomicU64,
    rejected_skew: AtomicU64,
    rejected_stale_seq: AtomicU64,
    rejected_replay: AtomicU64,
    rejected_rate_limit: AtomicU64,
    rejected_trusted_ip: AtomicU64,
    dropped_peer_blocks: AtomicU64,
}

impl Default for MeshMetrics {
    fn default() -> Self {
        Self {
            envelopes_sent: AtomicU64::new(0),
            envelopes_received: AtomicU64::new(0),
            deltas_applied: AtomicU64::new(0),
            rejected_signature: AtomicU64::new(0),
            rejected_skew: AtomicU64::new(0),
            rejected_stale_seq: AtomicU64::new(0),
            rejected_replay: AtomicU64::new(0),
            rejected_rate_limit: AtomicU64::new(0),
            rejected_trusted_ip: AtomicU64::new(0),
            dropped_peer_blocks: AtomicU64::new(0),
        }
    }
}

/// Authenticated QUIC security gossip coordinator.
pub struct SecurityMesh {
    config: ArcSwap<SecurityMeshConfig>,
    signing_key: RwLock<Option<Vec<u8>>>,
    seq: AtomicU64,
    outbox: Mutex<VecDeque<MeshDelta>>,
    notify: Notify,
    running: AtomicBool,

    // Per-origin monotonic sequence watermarks and per-peer rate windows
    peer_seq: DashMap<String, u64>,
    peer_rates: DashMap<String, PeerRateWindow>,
    origin_cap: Ceiling,

    // Replay protection nonce store
    nonce_store: HmacNonceStore,

    // Origin tracking for remote IP blocks & ephemeral JA4 bans (bounded blast radius)
    remote_blocks: DashMap<IpAddr, RemoteBlockRecord>,
    remote_block_cap: Ceiling,
    ja4_bans: DashMap<String, Ja4BanEntry>,
    ja4_cap: Ceiling,

    metrics: MeshMetrics,
}

impl Default for SecurityMesh {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityMesh {
    /// Construct a new disabled mesh coordinator.
    pub fn new() -> Self {
        Self {
            config: ArcSwap::from_pointee(SecurityMeshConfig::default()),
            signing_key: RwLock::new(None),
            seq: AtomicU64::new(0),
            outbox: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            running: AtomicBool::new(false),
            peer_seq: DashMap::new(),
            peer_rates: DashMap::new(),
            origin_cap: Ceiling::new(MAX_TRACKED_ORIGINS, SWEEP_GAP),
            nonce_store: HmacNonceStore::for_timestamp_skew(60),
            remote_blocks: DashMap::new(),
            remote_block_cap: Ceiling::new(
                MAX_TRACKED_ORIGINS * MAX_TRACKED_REMOTE_BLOCKS_PER_ORIGIN,
                SWEEP_GAP,
            ),
            ja4_bans: DashMap::new(),
            ja4_cap: Ceiling::new(MAX_TRACKED_JA4_BANS, SWEEP_GAP),
            metrics: MeshMetrics::default(),
        }
    }

    /// Apply `[security_mesh]` configuration and load the envelope signing key.
    pub fn configure(&self, cfg: &SecurityMeshConfig) {
        let key_bytes = cfg
            .signing_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec());
        *self.signing_key.write() = key_bytes;
        self.config.store(Arc::new(cfg.clone()));
    }

    /// Return configured hard ceiling for any remote block TTL in seconds.
    pub fn max_remote_ttl_secs(&self) -> u64 {
        self.config.load().max_remote_ttl_secs.max(1)
    }

    /// Queue a local security delta for broadcast to peers (no-op when disabled).
    pub fn enqueue(&self, delta: MeshDelta) {
        if !self.config.load().enabled {
            return;
        }
        {
            let mut out = self.outbox.lock();
            if out.len() >= MAX_OUTBOX_DELTAS {
                let _ = out.pop_front();
            }
            out.push_back(delta);
        }
        self.notify.notify_one();
    }

    /// Check whether a JA4 fingerprint currently has an active mesh ban.
    pub fn is_ja4_banned(&self, ja4: &str) -> Option<String> {
        let now = Instant::now();
        if let Some(entry) = self.ja4_bans.get(ja4) {
            if now < entry.expires_at {
                return Some(entry.reason.clone());
            }
        }
        None
    }

    /// Drop and drain every active remote block & JA4 ban originating from `origin_node`.
    ///
    /// Bounded blast radius guarantee: an operator can revoke a compromised or noisy
    /// peer as a whole without disturbing local blocks or other peers.
    pub fn drop_peer_blocks(&self, origin_node: &str, security: Option<&SecurityState>) -> usize {
        let ips: Vec<IpAddr> = self
            .remote_blocks
            .iter()
            .filter(|e| e.value().origin_node == origin_node)
            .map(|e| *e.key())
            .collect();
        let mut removed = 0usize;
        for ip in ips {
            if self.remote_blocks.remove(&ip).is_some() {
                if let Some(sec) = security {
                    let _ = sec.unblock_ip_from_mesh(&ip);
                }
                removed += 1;
            }
        }
        let ja4s: Vec<String> = self
            .ja4_bans
            .iter()
            .filter(|e| e.value().origin_node == origin_node)
            .map(|e| e.key().clone())
            .collect();
        for ja4 in ja4s {
            if self.ja4_bans.remove(&ja4).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.metrics
                .dropped_peer_blocks
                .fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    /// Sign a batch of deltas into a replay-protected [`MeshEnvelope`].
    pub fn build_signed_envelope(
        &self,
        deltas: Vec<MeshDelta>,
        timestamp_unix: u64,
    ) -> Option<MeshEnvelope> {
        let cfg = self.config.load();
        let key = self.signing_key.read().clone()?;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let nonce = crate::secure_random::hex::<16>();
        let sig = compute_signature(
            &key,
            ENVELOPE_VERSION,
            &cfg.node_id,
            seq,
            timestamp_unix,
            &nonce,
            &deltas,
        )?;
        Some(MeshEnvelope {
            version: ENVELOPE_VERSION,
            origin_node: cfg.node_id.clone(),
            seq,
            timestamp_unix,
            nonce,
            deltas,
            signature_hex: hex::encode(sig),
        })
    }

    /// Validate signature, clock skew, per-peer rate budget, monotonic seq, and nonce,
    /// then apply deltas into `security` / `hmac_nonces` while enforcing blast-radius caps.
    pub fn verify_and_apply(
        &self,
        env: &MeshEnvelope,
        now_unix: u64,
        security: &SecurityState,
        hmac_nonces: Option<&HmacNonceStore>,
    ) -> MeshApplyOutcome {
        self.metrics
            .envelopes_received
            .fetch_add(1, Ordering::Relaxed);

        let cfg = self.config.load();
        if env.origin_node == cfg.node_id {
            return MeshApplyOutcome::IgnoredSelf;
        }

        // 1. Per-peer rate budget check
        if !self.check_peer_rate(&env.origin_node, cfg.max_updates_per_peer_per_sec) {
            self.metrics
                .rejected_rate_limit
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedRateLimit;
        }

        // 2. Cryptographic signature check (constant-time)
        let key_guard = self.signing_key.read();
        let Some(key) = key_guard.as_deref() else {
            self.metrics
                .rejected_signature
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedInvalidSignature;
        };
        let Ok(provided_sig) = hex::decode(env.signature_hex.as_bytes()) else {
            self.metrics
                .rejected_signature
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedInvalidSignature;
        };
        let Some(expected_sig) = compute_signature(
            key,
            env.version,
            &env.origin_node,
            env.seq,
            env.timestamp_unix,
            &env.nonce,
            &env.deltas,
        ) else {
            self.metrics
                .rejected_signature
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedInvalidSignature;
        };
        if !bool::from(provided_sig.as_slice().ct_eq(expected_sig.as_slice())) {
            self.metrics
                .rejected_signature
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedInvalidSignature;
        }
        drop(key_guard);

        // 3. Clock skew window check
        let skew = now_unix.abs_diff(env.timestamp_unix);
        if skew > cfg.max_clock_skew_secs {
            self.metrics.rejected_skew.fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedClockSkew;
        }

        // 4. Replay protection: monotonic counter per origin + seen nonce check
        if let Some(prev) = self.peer_seq.get(&env.origin_node) {
            if env.seq <= *prev {
                self.metrics
                    .rejected_stale_seq
                    .fetch_add(1, Ordering::Relaxed);
                return MeshApplyOutcome::RejectedStaleSeq;
            }
        }
        let scoped_nonce = format!("{}:{}", env.origin_node, env.nonce);
        if self.nonce_store.check_and_insert(&scoped_nonce) {
            self.metrics.rejected_replay.fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedReplayNonce;
        }

        if !self.peer_seq.contains_key(&env.origin_node) {
            let _ = self
                .origin_cap
                .admits(self.peer_seq.len(), || self.peer_seq.len());
        }
        self.peer_seq.insert(env.origin_node.clone(), env.seq);

        // 5. Apply deltas with strict blast-radius enforcement
        let now_inst = Instant::now();
        let max_ttl = cfg.max_remote_ttl_secs.max(1);
        let mut applied = 0usize;
        let mut trusted_skipped = 0usize;

        for delta in &env.deltas {
            match delta {
                MeshDelta::IpBlock {
                    ip,
                    ttl_secs,
                    detail,
                    ..
                } => {
                    if security.is_trusted(ip) {
                        trusted_skipped += 1;
                        self.metrics
                            .rejected_trusted_ip
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let clamped_ttl = Duration::from_secs((*ttl_secs).clamp(1, max_ttl));
                    security.block_ip_from_mesh(
                        *ip,
                        BlockReason::SuspiciousFingerprint,
                        clamped_ttl,
                    );
                    if self.remote_block_cap.admits(self.remote_blocks.len(), || {
                        self.sweep_remote_blocks(now_inst);
                        self.remote_blocks.len()
                    }) {
                        self.remote_blocks.insert(
                            *ip,
                            RemoteBlockRecord {
                                origin_node: env.origin_node.clone(),
                                expires_at: now_inst + clamped_ttl,
                            },
                        );
                    }
                    debug!(
                        "Mesh: blocked {ip} for {}s from peer {} ({:?})",
                        clamped_ttl.as_secs(),
                        env.origin_node,
                        detail
                    );
                    applied += 1;
                }
                MeshDelta::IpUnblock { ip } => {
                    self.remote_blocks.remove(ip);
                    let _ = security.unblock_ip_from_mesh(ip);
                    applied += 1;
                }
                MeshDelta::Ja4Ban {
                    fingerprint,
                    reason,
                    ttl_secs,
                } => {
                    let clamped_ttl = Duration::from_secs((*ttl_secs).clamp(1, max_ttl));
                    if self.ja4_cap.admits(self.ja4_bans.len(), || {
                        self.sweep_ja4_bans(now_inst);
                        self.ja4_bans.len()
                    }) {
                        self.ja4_bans.insert(
                            fingerprint.clone(),
                            Ja4BanEntry {
                                origin_node: env.origin_node.clone(),
                                reason: reason.clone(),
                                expires_at: now_inst + clamped_ttl,
                            },
                        );
                        applied += 1;
                    }
                }
                MeshDelta::NonceSpent {
                    nonce_digest_hex, ..
                } => {
                    if let Some(store) = hmac_nonces {
                        let _ = store.check_and_insert(nonce_digest_hex);
                    }
                    applied += 1;
                }
            }
        }

        self.metrics
            .deltas_applied
            .fetch_add(applied as u64, Ordering::Relaxed);

        MeshApplyOutcome::Applied {
            deltas_applied: applied,
            trusted_skipped,
        }
    }

    fn check_peer_rate(&self, origin: &str, max_per_sec: u32) -> bool {
        let limit = max_per_sec.max(1);
        let now = Instant::now();
        if let Some(mut entry) = self.peer_rates.get_mut(origin) {
            if now.duration_since(entry.window_start) >= Duration::from_secs(1) {
                entry.window_start = now;
                entry.count = 1;
                return true;
            }
            if entry.count >= limit {
                return false;
            }
            entry.count += 1;
            return true;
        }
        let _ = self
            .origin_cap
            .admits(self.peer_rates.len(), || self.peer_rates.len());
        self.peer_rates.insert(
            origin.to_string(),
            PeerRateWindow {
                window_start: now,
                count: 1,
            },
        );
        true
    }

    fn sweep_remote_blocks(&self, now: Instant) {
        let expired: Vec<IpAddr> = self
            .remote_blocks
            .iter()
            .filter(|e| now >= e.value().expires_at)
            .map(|e| *e.key())
            .collect();
        for ip in expired {
            self.remote_blocks.remove(&ip);
        }
    }

    fn sweep_ja4_bans(&self, now: Instant) {
        let expired: Vec<String> = self
            .ja4_bans
            .iter()
            .filter(|e| now >= e.value().expires_at)
            .map(|e| e.key().clone())
            .collect();
        for k in expired {
            self.ja4_bans.remove(&k);
        }
    }

    /// Snapshot metrics and active peer/ban state.
    pub fn snapshot(&self) -> SecurityMeshSnapshot {
        let cfg = self.config.load();
        SecurityMeshSnapshot {
            enabled: cfg.enabled,
            node_id: cfg.node_id.clone(),
            bind_addr: cfg.bind_addr.clone(),
            configured_peers: cfg.peers.len(),
            envelopes_sent: self.metrics.envelopes_sent.load(Ordering::Relaxed),
            envelopes_received: self.metrics.envelopes_received.load(Ordering::Relaxed),
            deltas_applied: self.metrics.deltas_applied.load(Ordering::Relaxed),
            rejected_signature: self.metrics.rejected_signature.load(Ordering::Relaxed),
            rejected_skew: self.metrics.rejected_skew.load(Ordering::Relaxed),
            rejected_stale_seq: self.metrics.rejected_stale_seq.load(Ordering::Relaxed),
            rejected_replay: self.metrics.rejected_replay.load(Ordering::Relaxed),
            rejected_rate_limit: self.metrics.rejected_rate_limit.load(Ordering::Relaxed),
            rejected_trusted_ip: self.metrics.rejected_trusted_ip.load(Ordering::Relaxed),
            dropped_peer_blocks: self.metrics.dropped_peer_blocks.load(Ordering::Relaxed),
            tracked_ja4_bans: self.ja4_bans.len(),
            tracked_origins: self.peer_seq.len(),
        }
    }

    /// Start background mTLS QUIC mesh listener and sender loops if `enabled = true`.
    pub fn start(
        &'static self,
        security: Arc<SecurityState>,
        hmac_nonces: Arc<HmacNonceStore>,
        mut shutdown: watch::Receiver<()>,
    ) -> anyhow::Result<()> {
        let cfg = self.config.load();
        if !cfg.enabled {
            return Ok(());
        }
        if self.running.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        let bind_addr: SocketAddr = cfg.bind_addr.parse().map_err(|e| {
            anyhow::anyhow!("invalid security_mesh.bind_addr '{}': {e}", cfg.bind_addr)
        })?;
        let peer_addrs: Vec<SocketAddr> = cfg
            .peers
            .iter()
            .map(|p| {
                p.parse::<SocketAddr>()
                    .map_err(|e| anyhow::anyhow!("invalid security_mesh.peers entry '{p}': {e}"))
            })
            .collect::<anyhow::Result<_>>()?;

        let (server_cfg, client_cfg) = build_mtls_quic_configs(&cfg)?;
        let endpoint = quinn::Endpoint::server(server_cfg, bind_addr)
            .map_err(|e| anyhow::anyhow!("failed to bind security mesh QUIC endpoint: {e}"))?;

        info!(
            "Security mesh mTLS QUIC listener started on {} (ALPN {}, {} peers)",
            bind_addr,
            String::from_utf8_lossy(ALPN),
            peer_addrs.len()
        );

        let rx_endpoint = endpoint.clone();
        let rx_sec = security;
        let rx_nonces = hmac_nonces;
        let mut rx_shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = rx_shutdown.changed() => {
                        rx_endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                    incoming = rx_endpoint.accept() => {
                        let Some(connecting) = incoming else { break };
                        let sec = rx_sec.clone();
                        let nonces = rx_nonces.clone();
                        tokio::spawn(async move {
                            let Ok(conn) = connecting.await else { return };
                            while let Ok(mut recv) = conn.accept_uni().await {
                                let Ok(buf) = recv.read_to_end(MAX_ENVELOPE_BYTES + 1).await else {
                                    continue;
                                };
                                if let Ok(env) = parse_envelope(&buf) {
                                    let _ = SHARED.verify_and_apply(
                                        &env,
                                        unix_now(),
                                        &sec,
                                        Some(&nonces),
                                    );
                                }
                            }
                        });
                    }
                }
            }
        });

        let tx_endpoint = endpoint;
        let sync_interval = Duration::from_millis(cfg.sync_interval_ms.max(25));
        let server_name = cfg.server_name.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sync_interval);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = self.notify.notified() => {}
                    _ = ticker.tick() => {}
                }
                let batch = {
                    let mut out = self.outbox.lock();
                    if out.is_empty() {
                        continue;
                    }
                    let count = out.len().min(MAX_DELTAS_PER_ENVELOPE);
                    out.drain(..count).collect::<Vec<_>>()
                };
                let Some(env) = self.build_signed_envelope(batch, unix_now()) else {
                    continue;
                };
                let Ok(bytes) = serde_json::to_vec(&env) else {
                    continue;
                };
                if bytes.len() > MAX_ENVELOPE_BYTES {
                    warn!(
                        "Security mesh: skipping oversized batch ({} bytes)",
                        bytes.len()
                    );
                    continue;
                }
                for peer in &peer_addrs {
                    let Ok(connecting) =
                        tx_endpoint.connect_with(client_cfg.clone(), *peer, &server_name)
                    else {
                        continue;
                    };
                    let payload = bytes.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = connecting.await {
                            if let Ok(mut send) = conn.open_uni().await {
                                let _ = send.write_all(&payload).await;
                                let _ = send.finish();
                            }
                            conn.close(0u32.into(), b"done");
                        }
                    });
                }
                self.metrics.envelopes_sent.fetch_add(1, Ordering::Relaxed);
            }
        });

        Ok(())
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn compute_signature(
    key: &[u8],
    version: u8,
    origin_node: &str,
    seq: u64,
    timestamp_unix: u64,
    nonce: &str,
    deltas: &[MeshDelta],
) -> Option<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(DOMAIN_SEP);
    mac.update(&[version]);
    mac.update(&(origin_node.len() as u64).to_be_bytes());
    mac.update(origin_node.as_bytes());
    mac.update(&seq.to_be_bytes());
    mac.update(&timestamp_unix.to_be_bytes());
    mac.update(&(nonce.len() as u64).to_be_bytes());
    mac.update(nonce.as_bytes());
    let deltas_json = serde_json::to_vec(deltas).ok()?;
    mac.update(&(deltas_json.len() as u64).to_be_bytes());
    mac.update(&deltas_json);
    Some(mac.finalize().into_bytes().to_vec())
}

fn build_mtls_quic_configs(
    cfg: &SecurityMeshConfig,
) -> anyhow::Result<(quinn::ServerConfig, quinn::ClientConfig)> {
    use rustls_pki_types::pem::PemObject as _;

    let ca_path = cfg.ca_cert_path.as_ref().ok_or_else(|| {
        anyhow::anyhow!("security_mesh.ca_cert_path must be set when security_mesh.enabled = true")
    })?;
    let cert_path = cfg.cert_path.as_ref().ok_or_else(|| {
        anyhow::anyhow!("security_mesh.cert_path must be set when security_mesh.enabled = true")
    })?;
    let key_path = cfg.key_path.as_ref().ok_or_else(|| {
        anyhow::anyhow!("security_mesh.key_path must be set when security_mesh.enabled = true")
    })?;

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pki_types::CertificateDer::pem_file_iter(ca_path)
        .map_err(|e| anyhow::anyhow!("failed to open mesh CA {}: {e}", ca_path.display()))?
    {
        let cert = cert.map_err(|e| anyhow::anyhow!("invalid mesh CA PEM: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| anyhow::anyhow!("failed to add mesh CA cert: {e}"))?;
    }
    let root_arc = Arc::new(roots);

    let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_file_iter(cert_path)
            .map_err(|e| anyhow::anyhow!("failed to open mesh cert {}: {e}", cert_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("invalid mesh cert PEM: {e}"))?;
    let key = rustls_pki_types::PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| anyhow::anyhow!("failed to load mesh key {}: {e}", key_path.display()))?;

    let provider = Arc::new(crate::tls::build_pqc_provider());

    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        root_arc.clone(),
        provider.clone(),
    )
    .build()
    .map_err(|e| anyhow::anyhow!("failed to build mesh mTLS verifier: {e}"))?;

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow::anyhow!("mesh server TLS versions: {e}"))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs.clone(), key.clone_key())
        .map_err(|e| anyhow::anyhow!("mesh server cert/key: {e}"))?;
    server_tls.alpn_protocols = vec![ALPN.to_vec()];
    let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
        .map_err(|e| anyhow::anyhow!("mesh QUIC server config: {e}"))?;

    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow::anyhow!("mesh client TLS versions: {e}"))?
        .with_root_certificates(root_arc)
        .with_client_auth_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("mesh client cert/key: {e}"))?;
    client_tls.alpn_protocols = vec![ALPN.to_vec()];
    let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
        .map_err(|e| anyhow::anyhow!("mesh QUIC client config: {e}"))?;

    Ok((
        quinn::ServerConfig::with_crypto(Arc::new(quic_server)),
        quinn::ClientConfig::new(Arc::new(quic_client)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyConfig;

    fn test_mesh(node_id: &str, secret: &str, max_per_sec: u32) -> SecurityMesh {
        let mesh = SecurityMesh::new();
        mesh.configure(&SecurityMeshConfig {
            enabled: true,
            node_id: node_id.to_string(),
            signing_secret: Some(secret.to_string()),
            max_remote_ttl_secs: 60,
            max_clock_skew_secs: 10,
            max_updates_per_peer_per_sec: max_per_sec,
            ..SecurityMeshConfig::default()
        });
        mesh
    }

    #[tokio::test]
    async fn signed_envelope_replay_skew_and_monotonic_seq_checks() {
        let secret = crate::secure_random::hex::<24>();
        let sender = test_mesh("pop-1", &secret, 10);
        let receiver = test_mesh("pop-2", &secret, 10);
        let mut cfg = ProxyConfig::default();
        cfg.security.trusted_internal_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
        let security = SecurityState::new(&cfg);
        let nonces = HmacNonceStore::for_timestamp_skew(60);

        let now = 1_700_000_000u64;
        let bad_ip: IpAddr = "203.0.113.50".parse().unwrap();
        let env = sender
            .build_signed_envelope(
                vec![MeshDelta::IpBlock {
                    ip: bad_ip,
                    reason: "waf".into(),
                    ttl_secs: 9999, // exceeds max_remote_ttl_secs=60 -> clamped
                    detail: Some("test".into()),
                }],
                now,
            )
            .unwrap();

        assert_eq!(
            receiver.verify_and_apply(&env, now, &security, Some(&nonces)),
            MeshApplyOutcome::Applied {
                deltas_applied: 1,
                trusted_skipped: 0,
            }
        );
        assert!(security.is_blocked(&bad_ip).is_some());

        // Replay of exact same seq/nonce is rejected.
        assert_eq!(
            receiver.verify_and_apply(&env, now, &security, Some(&nonces)),
            MeshApplyOutcome::RejectedStaleSeq
        );

        // Tampered signature is rejected.
        let mut tampered = env;
        tampered.seq += 1;
        tampered.nonce = "deadbeef".into();
        assert_eq!(
            receiver.verify_and_apply(&tampered, now, &security, Some(&nonces)),
            MeshApplyOutcome::RejectedInvalidSignature
        );

        // Outside clock skew is rejected.
        let skewed = sender
            .build_signed_envelope(
                vec![MeshDelta::Ja4Ban {
                    fingerprint: "t13_bad".into(),
                    reason: "scan".into(),
                    ttl_secs: 30,
                }],
                now + 100,
            )
            .unwrap();
        assert_eq!(
            receiver.verify_and_apply(&skewed, now, &security, Some(&nonces)),
            MeshApplyOutcome::RejectedClockSkew
        );
    }

    #[tokio::test]
    async fn bounded_blast_radius_trusted_protection_rate_limit_and_peer_drop() {
        let secret = crate::secure_random::hex::<24>();
        let sender = test_mesh("rogue-pop", &secret, 3);
        let receiver = test_mesh("pop-2", &secret, 3);
        let mut cfg = ProxyConfig::default();
        cfg.security.trusted_internal_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
        let security = SecurityState::new(&cfg);

        let now = 1_700_000_000u64;
        let trusted_ip: IpAddr = "10.1.2.3".parse().unwrap();
        let blocked_ip: IpAddr = "198.51.100.77".parse().unwrap();

        // Trusted CIDR must never be blocked by a remote peer update.
        let env1 = sender
            .build_signed_envelope(
                vec![
                    MeshDelta::IpBlock {
                        ip: trusted_ip,
                        reason: "spoof".into(),
                        ttl_secs: 60,
                        detail: None,
                    },
                    MeshDelta::IpBlock {
                        ip: blocked_ip,
                        reason: "flood".into(),
                        ttl_secs: 60,
                        detail: None,
                    },
                ],
                now,
            )
            .unwrap();
        assert_eq!(
            receiver.verify_and_apply(&env1, now, &security, None),
            MeshApplyOutcome::Applied {
                deltas_applied: 1,
                trusted_skipped: 1,
            }
        );
        assert!(security.is_blocked(&trusted_ip).is_none());
        assert!(security.is_blocked(&blocked_ip).is_some());

        // Dropping the peer as a whole drains its blocks cleanly.
        assert_eq!(receiver.drop_peer_blocks("rogue-pop", Some(&security)), 1);
        assert!(security.is_blocked(&blocked_ip).is_none());

        // Per-peer rate limit (3/s) blocks 4th update within the same 1s window.
        let env2 = sender
            .build_signed_envelope(
                vec![MeshDelta::Ja4Ban {
                    fingerprint: "j2".into(),
                    reason: "x".into(),
                    ttl_secs: 10,
                }],
                now,
            )
            .unwrap();
        let env3 = sender
            .build_signed_envelope(
                vec![MeshDelta::Ja4Ban {
                    fingerprint: "j3".into(),
                    reason: "x".into(),
                    ttl_secs: 10,
                }],
                now,
            )
            .unwrap();
        let env4 = sender
            .build_signed_envelope(
                vec![MeshDelta::Ja4Ban {
                    fingerprint: "j4".into(),
                    reason: "x".into(),
                    ttl_secs: 10,
                }],
                now,
            )
            .unwrap();
        assert!(matches!(
            receiver.verify_and_apply(&env2, now, &security, None),
            MeshApplyOutcome::Applied { .. }
        ));
        assert!(matches!(
            receiver.verify_and_apply(&env3, now, &security, None),
            MeshApplyOutcome::Applied { .. }
        ));
        assert_eq!(
            receiver.verify_and_apply(&env4, now, &security, None),
            MeshApplyOutcome::RejectedRateLimit
        );
    }
}
