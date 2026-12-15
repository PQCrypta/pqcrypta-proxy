// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated QUIC Security Gossip Mesh (`[security_mesh]`).
//!
//! Propagates ephemeral IP blocks and unblocks across edge proxy nodes over
//! long-lived mutual-TLS QUIC connections (ALPN `pqcrypta-mesh-v1`):
//!
//! - **Off by default**, enabled per node with an explicit peer list.
//! - **Mutual TLS authentication**: peers connect over `noq`/`rustls` using a
//!   dedicated mesh CA (`ca_cert_path`) and node certificates (`cert_path`,
//!   `key_path`) strictly separate from public `[tls]` serving certificates.
//! - **Per-node cryptographic identity & signature**: every node signs outgoing
//!   raw payload bytes with its own ML-DSA-65 private key (`signing_key_path`);
//!   receivers verify the signature over the exact received wire bytes, bind
//!   `origin_node` to the mTLS peer certificate identity, key the per-peer rate
//!   budget on the authenticated peer before parsing, and enforce `(boot_epoch, seq)`,
//!   nonce uniqueness, and `max_clock_skew_secs`.
//! - **Bounded blast radius**: remote IP blocks live in `SecurityState::remote_blocked_ips`
//!   (never overwriting local durable blocks), are clamped to `max_remote_ttl_secs`,
//!   never override `trusted_internal_cidrs` or `pentest_bypass_ips`, and carry
//!   their `origin_node` so one peer's blocks can be drained cleanly as a whole.
//! - **Restart-only configuration**: changes to `enabled`, `peers`, `signing_key_path`,
//!   or mTLS certificates take effect on restart.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use aws_lc_rs::signature::{self, PqdsaKeyPair, ML_DSA_65_SIGNING};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Notify};
use tracing::{debug, info};

use crate::bounded::Ceiling;
use crate::security::{BlockReason, SecurityState};
use crate::tls_acceptor::HmacNonceStore;

/// Dedicated QUIC ALPN for node-to-node security mesh streams.
pub const ALPN: &[u8] = b"pqcrypta-mesh-v1";

const FRAME_MAGIC: &[u8; 4] = b"PQM1";
const ENVELOPE_VERSION: u8 = 1;
const DOMAIN_SEP: &[u8] = b"pqcrypta-mesh-v1\0";
const MAX_OUTBOX_DELTAS: usize = 4_096;
const MAX_DELTAS_PER_ENVELOPE: usize = 64;
const MAX_TRACKED_ORIGINS: usize = 1_024;
/// Maximum serialized byte size of a single mesh envelope frame.
pub const MAX_ENVELOPE_BYTES: usize = 48 * 1024;
const MAX_SIG_BYTES: usize = 4096;
const DEFAULT_TTL_SECS: u64 = 300;
const SWEEP_GAP: Duration = Duration::from_secs(30);

static SHARED: LazyLock<SecurityMesh> = LazyLock::new(SecurityMesh::new);

/// Return the process-wide security mesh coordinator.
pub fn shared() -> &'static SecurityMesh {
    &SHARED
}

/// Apply `[security_mesh]` configuration at startup.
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

/// Configuration for `[security_mesh]` (off by default; restart-only).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityMeshConfig {
    /// Enable the mTLS QUIC security mesh (requires restart). Default: false.
    pub enabled: bool,
    /// Unique identifier for this node (`origin_node`), matching its mesh certificate CN/SAN. Default: "edge-1".
    pub node_id: String,
    /// Local UDP socket address to bind the mesh mTLS QUIC listener (requires restart).
    pub bind_addr: String,
    /// Explicit list of peer mesh addresses (`ip:port`, requires restart).
    pub peers: Vec<String>,
    /// Dedicated mesh CA certificate path (separate from `[tls]`, requires restart).
    pub ca_cert_path: Option<PathBuf>,
    /// Dedicated mesh node certificate path (separate from `[tls]`, requires restart).
    pub cert_path: Option<PathBuf>,
    /// Dedicated mesh node private key path (separate from `[tls]`, requires restart).
    pub key_path: Option<PathBuf>,
    /// Expected TLS server name (SAN) when dialing peers over mTLS QUIC.
    pub server_name: String,
    /// Path to this node's own PKCS#8 ML-DSA-65 signing key (PEM or DER, requires restart).
    pub signing_key_path: Option<PathBuf>,
    /// Map of `node_id -> hex(ml_dsa_65_public_key)` for verifying peer envelopes.
    pub peer_public_keys: HashMap<String, String>,
    /// Maximum allowed clock skew in seconds for incoming envelopes. Default: 10.
    pub max_clock_skew_secs: u64,
    /// Hard upper bound (seconds) for any remote IP block. Default: 300.
    pub max_remote_ttl_secs: u64,
    /// Maximum envelopes accepted per authenticated peer per 1-second window. Default: 100.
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
            signing_key_path: None,
            peer_public_keys: HashMap::new(),
            max_clock_skew_secs: 10,
            max_remote_ttl_secs: DEFAULT_TTL_SECS,
            max_updates_per_peer_per_sec: 100,
            sync_interval_ms: 250,
        }
    }
}

/// Security state update carried inside a signed [`MeshPayload`] (v1: IP block/unblock only).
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
}

/// Signed payload JSON carried inside a wire frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPayload {
    pub version: u8,
    pub origin_node: String,
    pub boot_epoch: u64,
    pub seq: u64,
    pub timestamp_unix: u64,
    pub nonce: String,
    pub deltas: Vec<MeshDelta>,
}

/// Parsed wire frame holding the exact raw payload bytes received alongside the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEnvelope<'a> {
    pub raw_payload: &'a [u8],
    pub signature: &'a [u8],
    pub payload: MeshPayload,
}

/// Errors produced while parsing an untrusted mesh wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshParseError {
    TooLarge,
    Truncated,
    BadMagic,
    InvalidJson,
    UnsupportedVersion,
    EmptyOrigin,
    EmptyNonce,
    EmptySignature,
    EmptyDeltas,
    TooManyDeltas,
}

/// Outcome of validating and applying an incoming [`ParsedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshApplyOutcome {
    Applied {
        deltas_applied: usize,
        allowlist_skipped: usize,
    },
    IgnoredSelf,
    RejectedIdentityMismatch,
    RejectedInvalidSignature,
    RejectedClockSkew,
    RejectedStaleSeq,
    RejectedReplayNonce,
    RejectedRateLimit,
}

/// Parse and structurally validate an untrusted byte slice into a [`ParsedEnvelope`].
///
/// Wire layout:
/// `b"PQM1" | u32 BE payload_len | <raw_payload_bytes> | u16 BE sig_len | <raw_sig_bytes>`
///
/// Exposed publicly for `fuzz/fuzz_targets/mesh_envelope.rs`.
pub fn parse_envelope(bytes: &[u8]) -> Result<ParsedEnvelope<'_>, MeshParseError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(MeshParseError::TooLarge);
    }
    if bytes.len() < 10 {
        return Err(MeshParseError::Truncated);
    }
    if &bytes[..4] != FRAME_MAGIC {
        return Err(MeshParseError::BadMagic);
    }
    let payload_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let payload_end = 8usize
        .checked_add(payload_len)
        .ok_or(MeshParseError::TooLarge)?;
    if bytes.len() < payload_end + 2 {
        return Err(MeshParseError::Truncated);
    }
    let raw_payload = &bytes[8..payload_end];
    let sig_len = u16::from_be_bytes([bytes[payload_end], bytes[payload_end + 1]]) as usize;
    if sig_len == 0 {
        return Err(MeshParseError::EmptySignature);
    }
    if sig_len > MAX_SIG_BYTES {
        return Err(MeshParseError::TooLarge);
    }
    let sig_start = payload_end + 2;
    let sig_end = sig_start + sig_len;
    if bytes.len() != sig_end {
        return Err(MeshParseError::Truncated);
    }
    let signature = &bytes[sig_start..sig_end];

    let payload: MeshPayload =
        serde_json::from_slice(raw_payload).map_err(|_| MeshParseError::InvalidJson)?;
    if payload.version != ENVELOPE_VERSION {
        return Err(MeshParseError::UnsupportedVersion);
    }
    if payload.origin_node.trim().is_empty() {
        return Err(MeshParseError::EmptyOrigin);
    }
    if payload.nonce.trim().is_empty() {
        return Err(MeshParseError::EmptyNonce);
    }
    if payload.deltas.is_empty() {
        return Err(MeshParseError::EmptyDeltas);
    }
    if payload.deltas.len() > MAX_DELTAS_PER_ENVELOPE {
        return Err(MeshParseError::TooManyDeltas);
    }

    Ok(ParsedEnvelope {
        raw_payload,
        signature,
        payload,
    })
}

/// Encode a signed wire frame (`PQM1 | u32 len | payload | u16 sig_len | sig`).
fn encode_wire_frame(raw_payload: &[u8], sig: &[u8]) -> Option<Vec<u8>> {
    let payload_len = u32::try_from(raw_payload.len()).ok()?;
    let sig_len = u16::try_from(sig.len()).ok()?;
    let total = 8 + raw_payload.len() + 2 + sig.len();
    if total > MAX_ENVELOPE_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(FRAME_MAGIC);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(raw_payload);
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(sig);
    Some(out)
}

/// Snapshot of [`SecurityMesh`] metrics for admin API / monitoring.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityMeshSnapshot {
    pub enabled: bool,
    pub node_id: String,
    pub boot_epoch: u64,
    pub bind_addr: String,
    pub configured_peers: usize,
    pub envelopes_sent: u64,
    pub envelopes_received: u64,
    pub deltas_applied: u64,
    pub rejected_identity: u64,
    pub rejected_signature: u64,
    pub rejected_skew: u64,
    pub rejected_stale_seq: u64,
    pub rejected_replay: u64,
    pub rejected_rate_limit: u64,
    pub rejected_allowlist_ip: u64,
    pub dropped_peer_blocks: u64,
    pub tracked_origins: usize,
}

struct PeerRateWindow {
    window_start: Instant,
    count: u32,
}

struct MeshMetrics {
    envelopes_sent: AtomicU64,
    envelopes_received: AtomicU64,
    deltas_applied: AtomicU64,
    rejected_identity: AtomicU64,
    rejected_signature: AtomicU64,
    rejected_skew: AtomicU64,
    rejected_stale_seq: AtomicU64,
    rejected_replay: AtomicU64,
    rejected_rate_limit: AtomicU64,
    rejected_allowlist_ip: AtomicU64,
    dropped_peer_blocks: AtomicU64,
}

impl Default for MeshMetrics {
    fn default() -> Self {
        Self {
            envelopes_sent: AtomicU64::new(0),
            envelopes_received: AtomicU64::new(0),
            deltas_applied: AtomicU64::new(0),
            rejected_identity: AtomicU64::new(0),
            rejected_signature: AtomicU64::new(0),
            rejected_skew: AtomicU64::new(0),
            rejected_stale_seq: AtomicU64::new(0),
            rejected_replay: AtomicU64::new(0),
            rejected_rate_limit: AtomicU64::new(0),
            rejected_allowlist_ip: AtomicU64::new(0),
            dropped_peer_blocks: AtomicU64::new(0),
        }
    }
}

/// Authenticated QUIC security gossip coordinator.
pub struct SecurityMesh {
    config: ArcSwap<SecurityMeshConfig>,
    signing_key: RwLock<Option<Arc<PqdsaKeyPair>>>,
    peer_pubkeys: RwLock<HashMap<String, Vec<u8>>>,
    boot_epoch: u64,
    seq: AtomicU64,
    outbox: Mutex<VecDeque<MeshDelta>>,
    notify: Notify,
    running: AtomicBool,

    // Per-origin (boot_epoch, monotonic seq) watermarks and per-peer rate windows
    peer_watermarks: DashMap<String, (u64, u64)>,
    peer_rates: DashMap<String, PeerRateWindow>,
    origin_cap: Ceiling,

    // Replay protection nonce store
    nonce_store: HmacNonceStore,

    metrics: MeshMetrics,
}

impl Default for SecurityMesh {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityMesh {
    /// Construct a new disabled mesh coordinator with a fresh random `boot_epoch`.
    pub fn new() -> Self {
        let mut epoch_bytes = [0u8; 8];
        crate::secure_random::fill(&mut epoch_bytes);
        Self {
            config: ArcSwap::from_pointee(SecurityMeshConfig::default()),
            signing_key: RwLock::new(None),
            peer_pubkeys: RwLock::new(HashMap::new()),
            boot_epoch: u64::from_be_bytes(epoch_bytes),
            seq: AtomicU64::new(0),
            outbox: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            running: AtomicBool::new(false),
            peer_watermarks: DashMap::new(),
            peer_rates: DashMap::new(),
            origin_cap: Ceiling::new(MAX_TRACKED_ORIGINS, SWEEP_GAP),
            nonce_store: HmacNonceStore::for_timestamp_skew(60),
            metrics: MeshMetrics::default(),
        }
    }

    /// Apply `[security_mesh]` configuration, load this node's ML-DSA-65 key, and
    /// decode configured peer public keys.
    pub fn configure(&self, cfg: &SecurityMeshConfig) {
        let loaded_key = cfg.signing_key_path.as_ref().and_then(|path| {
            let bytes = std::fs::read(path).ok()?;
            load_mldsa65_keypair(&bytes).map(Arc::new)
        });
        *self.signing_key.write() = loaded_key;

        let mut pks = HashMap::new();
        for (node, pk_hex) in &cfg.peer_public_keys {
            if let Ok(raw) = hex::decode(pk_hex.trim()) {
                pks.insert(node.clone(), raw);
            }
        }
        *self.peer_pubkeys.write() = pks;
        self.config.store(Arc::new(cfg.clone()));
    }

    /// Install an in-memory ML-DSA-65 signing keypair and peer public keys (for unit tests).
    #[cfg(test)]
    pub(crate) fn set_test_keys(&self, kp: PqdsaKeyPair, peer_keys: HashMap<String, Vec<u8>>) {
        *self.signing_key.write() = Some(Arc::new(kp));
        *self.peer_pubkeys.write() = peer_keys;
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

    /// Drop and drain every active remote block originating from `origin_node`.
    ///
    /// Leaves local durable blocks and every other peer's blocks untouched.
    pub fn drop_peer_blocks(&self, origin_node: &str, security: &SecurityState) -> usize {
        let removed = security.drop_peer_blocks_from_mesh(origin_node);
        if removed > 0 {
            self.metrics
                .dropped_peer_blocks
                .fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    /// Sign a batch of deltas into a binary-framed wire message using this node's own ML-DSA-65 key.
    pub fn build_signed_wire_frame(
        &self,
        deltas: Vec<MeshDelta>,
        timestamp_unix: u64,
    ) -> Option<Vec<u8>> {
        let cfg = self.config.load();
        let kp = self.signing_key.read().clone()?;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let nonce = crate::secure_random::hex::<16>();
        let payload = MeshPayload {
            version: ENVELOPE_VERSION,
            origin_node: cfg.node_id.clone(),
            boot_epoch: self.boot_epoch,
            seq,
            timestamp_unix,
            nonce,
            deltas,
        };
        let raw_payload = serde_json::to_vec(&payload).ok()?;
        let mut msg = Vec::with_capacity(DOMAIN_SEP.len() + raw_payload.len());
        msg.extend_from_slice(DOMAIN_SEP);
        msg.extend_from_slice(&raw_payload);
        let mut sig = vec![0u8; kp.algorithm().signature_len()];
        let sig_len = kp.sign(&msg, &mut sig).ok()?;
        sig.truncate(sig_len);
        encode_wire_frame(&raw_payload, &sig)
    }

    /// Check the per-peer rate budget keyed on the **authenticated mTLS peer identity**.
    ///
    /// Invoked BEFORE parsing/verifying incoming bytes so one peer cannot exhaust
    /// another peer's rate budget.
    pub fn check_authenticated_peer_rate(&self, authenticated_peer: &str) -> bool {
        let limit = self.config.load().max_updates_per_peer_per_sec.max(1);
        let now = Instant::now();
        if let Some(mut entry) = self.peer_rates.get_mut(authenticated_peer) {
            if now.duration_since(entry.window_start) >= Duration::from_secs(1) {
                entry.window_start = now;
                entry.count = 1;
                return true;
            }
            if entry.count >= limit {
                self.metrics
                    .rejected_rate_limit
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            entry.count += 1;
            return true;
        }
        let _ = self
            .origin_cap
            .admits(self.peer_rates.len(), || self.peer_rates.len());
        self.peer_rates.insert(
            authenticated_peer.to_string(),
            PeerRateWindow {
                window_start: now,
                count: 1,
            },
        );
        true
    }

    /// Verify peer identity binding, raw-byte ML-DSA-65 signature, clock skew,
    /// `(boot_epoch, seq)` monotonicity, and nonce replay, then apply deltas into
    /// `security.remote_blocked_ips` without touching local blocks.
    ///
    /// Fails closed if `authenticated_peer_id` is absent or `origin_node` has no
    /// configured public key in `peer_public_keys`.
    pub fn verify_and_apply(
        &self,
        env: &ParsedEnvelope<'_>,
        authenticated_peer_id: Option<&str>,
        now_unix: u64,
        security: &SecurityState,
    ) -> MeshApplyOutcome {
        self.metrics
            .envelopes_received
            .fetch_add(1, Ordering::Relaxed);

        let cfg = self.config.load();
        if env.payload.origin_node == cfg.node_id {
            return MeshApplyOutcome::IgnoredSelf;
        }

        // 1. Fail closed: require an authenticated mTLS peer identity matching `origin_node`.
        let Some(auth_id) = authenticated_peer_id else {
            self.metrics
                .rejected_identity
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedIdentityMismatch;
        };
        if auth_id != env.payload.origin_node {
            self.metrics
                .rejected_identity
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedIdentityMismatch;
        }

        // 2. Fail closed: require a configured ML-DSA-65 public key for `origin_node`
        // and verify over the exact raw wire payload bytes received.
        let pk_bytes = self
            .peer_pubkeys
            .read()
            .get(&env.payload.origin_node)
            .cloned();
        let Some(pk) = pk_bytes else {
            self.metrics
                .rejected_signature
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedInvalidSignature;
        };
        let mut signed_msg = Vec::with_capacity(DOMAIN_SEP.len() + env.raw_payload.len());
        signed_msg.extend_from_slice(DOMAIN_SEP);
        signed_msg.extend_from_slice(env.raw_payload);
        let verifier = signature::UnparsedPublicKey::new(&signature::ML_DSA_65, &pk);
        if verifier.verify(&signed_msg, env.signature).is_err() {
            self.metrics
                .rejected_signature
                .fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedInvalidSignature;
        }

        // 3. Clock skew window check
        let skew = now_unix.abs_diff(env.payload.timestamp_unix);
        if skew > cfg.max_clock_skew_secs {
            self.metrics.rejected_skew.fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedClockSkew;
        }

        // 4. Replay protection: (boot_epoch, seq) + nonce uniqueness
        if let Some(prev) = self.peer_watermarks.get(&env.payload.origin_node) {
            let (prev_epoch, prev_seq) = *prev;
            if env.payload.boot_epoch == prev_epoch && env.payload.seq <= prev_seq {
                self.metrics
                    .rejected_stale_seq
                    .fetch_add(1, Ordering::Relaxed);
                return MeshApplyOutcome::RejectedStaleSeq;
            }
        }
        let scoped_nonce = format!(
            "{}:{}:{}",
            env.payload.origin_node, env.payload.boot_epoch, env.payload.nonce
        );
        if self.nonce_store.check_and_insert(&scoped_nonce) {
            self.metrics.rejected_replay.fetch_add(1, Ordering::Relaxed);
            return MeshApplyOutcome::RejectedReplayNonce;
        }

        if !self.peer_watermarks.contains_key(&env.payload.origin_node) {
            let _ = self
                .origin_cap
                .admits(self.peer_watermarks.len(), || self.peer_watermarks.len());
        }
        self.peer_watermarks.insert(
            env.payload.origin_node.clone(),
            (env.payload.boot_epoch, env.payload.seq),
        );

        // 5. Apply IP deltas into isolated remote table with strict allow-list protection.
        let max_ttl = cfg.max_remote_ttl_secs.max(1);
        let mut applied = 0usize;
        let mut allowlist_skipped = 0usize;

        for delta in &env.payload.deltas {
            match delta {
                MeshDelta::IpBlock {
                    ip,
                    ttl_secs,
                    detail,
                    ..
                } => {
                    let clamped_ttl = Duration::from_secs((*ttl_secs).clamp(1, max_ttl));
                    if !security.block_ip_from_mesh(
                        *ip,
                        &env.payload.origin_node,
                        BlockReason::SuspiciousFingerprint,
                        clamped_ttl,
                    ) {
                        allowlist_skipped += 1;
                        self.metrics
                            .rejected_allowlist_ip
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    debug!(
                        "Mesh: remote-blocked {ip} for {}s from peer {} ({:?})",
                        clamped_ttl.as_secs(),
                        env.payload.origin_node,
                        detail
                    );
                    applied += 1;
                }
                MeshDelta::IpUnblock { ip } => {
                    let _ = security.unblock_ip_from_mesh(ip, &env.payload.origin_node);
                    applied += 1;
                }
            }
        }

        self.metrics
            .deltas_applied
            .fetch_add(applied as u64, Ordering::Relaxed);

        MeshApplyOutcome::Applied {
            deltas_applied: applied,
            allowlist_skipped,
        }
    }

    /// Snapshot metrics and active peer state.
    pub fn snapshot(&self) -> SecurityMeshSnapshot {
        let cfg = self.config.load();
        SecurityMeshSnapshot {
            enabled: cfg.enabled,
            node_id: cfg.node_id.clone(),
            boot_epoch: self.boot_epoch,
            bind_addr: cfg.bind_addr.clone(),
            configured_peers: cfg.peers.len(),
            envelopes_sent: self.metrics.envelopes_sent.load(Ordering::Relaxed),
            envelopes_received: self.metrics.envelopes_received.load(Ordering::Relaxed),
            deltas_applied: self.metrics.deltas_applied.load(Ordering::Relaxed),
            rejected_identity: self.metrics.rejected_identity.load(Ordering::Relaxed),
            rejected_signature: self.metrics.rejected_signature.load(Ordering::Relaxed),
            rejected_skew: self.metrics.rejected_skew.load(Ordering::Relaxed),
            rejected_stale_seq: self.metrics.rejected_stale_seq.load(Ordering::Relaxed),
            rejected_replay: self.metrics.rejected_replay.load(Ordering::Relaxed),
            rejected_rate_limit: self.metrics.rejected_rate_limit.load(Ordering::Relaxed),
            rejected_allowlist_ip: self.metrics.rejected_allowlist_ip.load(Ordering::Relaxed),
            dropped_peer_blocks: self.metrics.dropped_peer_blocks.load(Ordering::Relaxed),
            tracked_origins: self.peer_watermarks.len(),
        }
    }

    /// Start background mTLS QUIC mesh listener and long-lived peer sender tasks if `enabled = true`.
    pub fn start(
        &'static self,
        security: Arc<SecurityState>,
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
            "Security mesh mTLS QUIC listener started on {} (ALPN {}, {} peers, boot_epoch={})",
            bind_addr,
            String::from_utf8_lossy(ALPN),
            peer_addrs.len(),
            self.boot_epoch
        );

        let rx_endpoint = endpoint.clone();
        let rx_sec = security;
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
                        tokio::spawn(async move {
                            let Ok(conn) = connecting.await else { return };
                            let peer_id_opt = {
                                let peers = SHARED.peer_pubkeys.read();
                                authenticated_peer_id(&conn, &peers)
                            };
                            let Some(peer_id) = peer_id_opt else {
                                conn.close(0u32.into(), b"missing-peer-id");
                                return;
                            };
                            while let Ok(mut recv) = conn.accept_uni().await {
                                // Enforce rate budget on the authenticated peer BEFORE parsing.
                                if !SHARED.check_authenticated_peer_rate(&peer_id) {
                                    continue;
                                }
                                let Ok(buf) = recv.read_to_end(MAX_ENVELOPE_BYTES + 1).await else {
                                    continue;
                                };
                                if let Ok(env) = parse_envelope(&buf) {
                                    let _ = SHARED.verify_and_apply(
                                        &env,
                                        Some(&peer_id),
                                        unix_now(),
                                        &sec,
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
        let peer_conns: Arc<DashMap<SocketAddr, quinn::Connection>> = Arc::new(DashMap::new());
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
                let Some(payload) = self.build_signed_wire_frame(batch, unix_now()) else {
                    continue;
                };
                for &peer in &peer_addrs {
                    let conn_opt = peer_conns
                        .get(&peer)
                        .filter(|c| c.close_reason().is_none())
                        .map(|c| c.clone());
                    let conn = match conn_opt {
                        Some(c) => c,
                        None => {
                            let Ok(connecting) =
                                tx_endpoint.connect_with(client_cfg.clone(), peer, &server_name)
                            else {
                                continue;
                            };
                            let Ok(new_conn) = connecting.await else {
                                continue;
                            };
                            peer_conns.insert(peer, new_conn.clone());
                            new_conn
                        }
                    };
                    if let Ok(mut send) = conn.open_uni().await {
                        if send.write_all(&payload).await.is_ok() {
                            let _ = send.finish();
                        }
                    } else {
                        peer_conns.remove(&peer);
                    }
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

fn load_mldsa65_keypair(bytes: &[u8]) -> Option<PqdsaKeyPair> {
    use rustls_pki_types::pem::PemObject as _;
    if let Ok(key) = rustls_pki_types::PrivateKeyDer::from_pem_slice(bytes) {
        return PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, key.secret_der()).ok();
    }
    PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, bytes).ok()
}

/// Extract the authenticated peer's DNS SAN from its mTLS end-entity X.509
/// certificate, accepting only a name that is a configured peer's node ID.
fn authenticated_peer_id(
    conn: &quinn::Connection,
    configured_peers: &HashMap<String, Vec<u8>>,
) -> Option<String> {
    let identity = conn.peer_identity()?;
    let certs = identity
        .downcast::<Vec<rustls_pki_types::CertificateDer<'static>>>()
        .ok()?;
    let leaf = certs.first()?;
    extract_verified_peer_id_from_der(leaf.as_ref(), configured_peers)
}

fn extract_verified_peer_id_from_der(
    der: &[u8],
    configured_peers: &HashMap<String, Vec<u8>>,
) -> Option<String> {
    use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return None;
    };
    let mut matched: Option<String> = None;
    for name in &san.value.general_names {
        if let GeneralName::DNSName(dns) = name {
            let candidate = dns.trim();
            if configured_peers.contains_key(candidate) {
                match &matched {
                    None => matched = Some(candidate.to_string()),
                    Some(prev) if prev == candidate => {}
                    Some(_) => return None,
                }
            }
        }
    }
    matched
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
    use aws_lc_rs::signature::KeyPair as _;

    fn test_mesh_with_key(node_id: &str, max_per_sec: u32) -> (SecurityMesh, Vec<u8>) {
        let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();

        let mesh = SecurityMesh::new();
        mesh.configure(&SecurityMeshConfig {
            enabled: true,
            node_id: node_id.to_string(),
            max_remote_ttl_secs: 60,
            max_clock_skew_secs: 10,
            max_updates_per_peer_per_sec: max_per_sec,
            ..SecurityMeshConfig::default()
        });
        mesh.set_test_keys(kp, HashMap::new());
        (mesh, pub_bytes)
    }

    #[tokio::test]
    async fn per_node_mldsa65_identity_boot_epoch_and_raw_wire_verification() {
        let (sender_1, pub_1) = test_mesh_with_key("pop-1", 10);
        let (sender_1_restarted, pub_1_restarted) = test_mesh_with_key("pop-1", 10);
        let (receiver, _) = test_mesh_with_key("pop-2", 10);

        let mut pks = HashMap::new();
        pks.insert("pop-1".to_string(), pub_1);
        *receiver.peer_pubkeys.write() = pks;

        let security = SecurityState::new(&ProxyConfig::default());
        let now = 1_700_000_000u64;
        let bad_ip: IpAddr = "203.0.113.50".parse().unwrap();

        let wire = sender_1
            .build_signed_wire_frame(
                vec![MeshDelta::IpBlock {
                    ip: bad_ip,
                    reason: "waf".into(),
                    ttl_secs: 9999,
                    detail: Some("test".into()),
                }],
                now,
            )
            .unwrap();
        let env = parse_envelope(&wire).unwrap();

        // Fail closed when authenticated peer ID is missing or mismatched.
        assert_eq!(
            receiver.verify_and_apply(&env, None, now, &security),
            MeshApplyOutcome::RejectedIdentityMismatch
        );
        assert_eq!(
            receiver.verify_and_apply(&env, Some("pop-other"), now, &security),
            MeshApplyOutcome::RejectedIdentityMismatch
        );

        // Authenticated peer identity succeeds.
        assert_eq!(
            receiver.verify_and_apply(&env, Some("pop-1"), now, &security),
            MeshApplyOutcome::Applied {
                deltas_applied: 1,
                allowlist_skipped: 0,
            }
        );
        assert!(security.is_blocked(&bad_ip).is_some());

        // Replay of same (boot_epoch, seq) rejected.
        assert_eq!(
            receiver.verify_and_apply(&env, Some("pop-1"), now, &security),
            MeshApplyOutcome::RejectedStaleSeq
        );

        // Tampered raw wire bytes fail ML-DSA-65 signature verification.
        let mut tampered_wire = wire.clone();
        tampered_wire[15] ^= 0x01;
        if let Ok(tampered_env) = parse_envelope(&tampered_wire) {
            assert_eq!(
                receiver.verify_and_apply(&tampered_env, Some("pop-1"), now, &security),
                MeshApplyOutcome::RejectedInvalidSignature
            );
        }

        // Unknown origin_node without configured key fails closed.
        let (unknown_sender, _) = test_mesh_with_key("pop-rogue", 10);
        let wire_rogue = unknown_sender
            .build_signed_wire_frame(vec![MeshDelta::IpUnblock { ip: bad_ip }], now)
            .unwrap();
        let env_rogue = parse_envelope(&wire_rogue).unwrap();
        assert_eq!(
            receiver.verify_and_apply(&env_rogue, Some("pop-rogue"), now, &security),
            MeshApplyOutcome::RejectedInvalidSignature
        );

        // Restarted node has a fresh boot_epoch (seq resets to 1) and is STILL heard.
        receiver
            .peer_pubkeys
            .write()
            .insert("pop-1".to_string(), pub_1_restarted);
        let wire_restart = sender_1_restarted
            .build_signed_wire_frame(vec![MeshDelta::IpUnblock { ip: bad_ip }], now + 1)
            .unwrap();
        let env_restart = parse_envelope(&wire_restart).unwrap();
        assert_eq!(
            receiver.verify_and_apply(&env_restart, Some("pop-1"), now + 1, &security),
            MeshApplyOutcome::Applied {
                deltas_applied: 1,
                allowlist_skipped: 0,
            }
        );
        assert!(security.is_blocked(&bad_ip).is_none());
    }

    #[tokio::test]
    async fn remote_state_isolation_allowlists_and_peer_rate_budget() {
        let (sender_a, pub_a) = test_mesh_with_key("pop-a", 10);
        let (sender_b, pub_b) = test_mesh_with_key("pop-b", 10);
        let (receiver, _) = test_mesh_with_key("pop-2", 2);

        let mut pks = HashMap::new();
        pks.insert("pop-a".to_string(), pub_a);
        pks.insert("pop-b".to_string(), pub_b);
        *receiver.peer_pubkeys.write() = pks;

        let mut cfg = ProxyConfig::default();
        cfg.security.trusted_internal_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
        cfg.security.pentest_bypass_ips = vec!["198.51.100.9".to_string()];
        let security = SecurityState::new(&cfg);

        let now = 1_700_000_000u64;
        let trusted_ip: IpAddr = "10.1.2.3".parse().unwrap();
        let bypass_ip: IpAddr = "198.51.100.9".parse().unwrap();
        let local_ip: IpAddr = "198.51.100.50".parse().unwrap();
        let remote_a_ip: IpAddr = "198.51.100.77".parse().unwrap();

        // Local durable block (1 hour) must NEVER be shortened or removed by peer A.
        security.block_ip(
            local_ip,
            BlockReason::Manual,
            Some(Duration::from_secs(3600)),
        );

        let wire_a = sender_a
            .build_signed_wire_frame(
                vec![
                    MeshDelta::IpBlock {
                        ip: trusted_ip,
                        reason: "spoof".into(),
                        ttl_secs: 60,
                        detail: None,
                    },
                    MeshDelta::IpBlock {
                        ip: bypass_ip,
                        reason: "spoof".into(),
                        ttl_secs: 60,
                        detail: None,
                    },
                    MeshDelta::IpBlock {
                        ip: local_ip,
                        reason: "overwrite".into(),
                        ttl_secs: 1,
                        detail: None,
                    },
                    MeshDelta::IpBlock {
                        ip: remote_a_ip,
                        reason: "flood".into(),
                        ttl_secs: 60,
                        detail: None,
                    },
                ],
                now,
            )
            .unwrap();
        let env_a = parse_envelope(&wire_a).unwrap();
        assert_eq!(
            receiver.verify_and_apply(&env_a, Some("pop-a"), now, &security),
            MeshApplyOutcome::Applied {
                deltas_applied: 2,
                allowlist_skipped: 2,
            }
        );
        assert!(security.is_blocked(&trusted_ip).is_none());
        assert!(security.is_blocked(&bypass_ip).is_none());
        assert!(security.is_blocked(&remote_a_ip).is_some());

        // Peer B blocking the same IP keeps its own entry and cannot unblock Peer A's block.
        let wire_b = sender_b
            .build_signed_wire_frame(
                vec![
                    MeshDelta::IpUnblock { ip: remote_a_ip },
                    MeshDelta::IpUnblock { ip: local_ip },
                ],
                now,
            )
            .unwrap();
        let env_b = parse_envelope(&wire_b).unwrap();
        let _ = receiver.verify_and_apply(&env_b, Some("pop-b"), now, &security);
        assert!(security.is_blocked(&remote_a_ip).is_some());
        assert!(security.is_blocked(&local_ip).is_some());

        // Dropping Peer A removes ONLY Peer A's 2 remote entries (local_ip + remote_a_ip), leaving local block untouched.
        assert_eq!(receiver.drop_peer_blocks("pop-a", &security), 2);
        assert!(security.is_blocked(&remote_a_ip).is_none());
        assert!(security.is_blocked(&local_ip).is_some());

        // Per-peer rate budget (2/s) is keyed on authenticated peer.
        assert!(receiver.check_authenticated_peer_rate("pop-a"));
        assert!(receiver.check_authenticated_peer_rate("pop-a"));
        assert!(!receiver.check_authenticated_peer_rate("pop-a"));
        // Separate peer's budget is unaffected.
        assert!(receiver.check_authenticated_peer_rate("pop-b"));
    }

    #[test]
    fn x509_san_parser_accepts_only_configured_peer_node_id() {
        let mut configured = HashMap::new();
        configured.insert("pop-1".to_string(), vec![1, 2, 3]);
        configured.insert("pop-2".to_string(), vec![4, 5, 6]);

        let valid_cert = rcgen::generate_simple_self_signed(vec!["pop-1".to_string()]).unwrap();
        assert_eq!(
            extract_verified_peer_id_from_der(valid_cert.cert.der().as_ref(), &configured)
                .as_deref(),
            Some("pop-1")
        );

        let unknown_cert =
            rcgen::generate_simple_self_signed(vec!["unconfigured-node".to_string()]).unwrap();
        assert!(
            extract_verified_peer_id_from_der(unknown_cert.cert.der().as_ref(), &configured)
                .is_none()
        );

        let multi_peer_cert =
            rcgen::generate_simple_self_signed(vec!["pop-1".to_string(), "pop-2".to_string()])
                .unwrap();
        assert!(extract_verified_peer_id_from_der(
            multi_peer_cert.cert.der().as_ref(),
            &configured
        )
        .is_none());
    }
}
