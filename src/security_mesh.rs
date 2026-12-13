// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Federated Edge Security Gossip Mesh (`[security_mesh]`).
//!
//! Synchronizes security state across edge proxy nodes without polling a
//! central database:
//!
//! - **IP blocks & operator unblocks** (`SecurityState`) propagate across peers
//!   within milliseconds instead of waiting for periodic blocklist sync.
//! - **JA4 fingerprint bans** propagate ephemerally across nodes so scanners
//!   rotating source IPs cannot bypass bans on peer POPs.
//! - **HMAC PoP spent nonces** propagate as SHA-256 digests into each peer's
//!   [`crate::tls_acceptor::HmacNonceStore`], stopping cross-node replay attacks
//!   without exposing raw client nonces on the wire.
//!
//! Every [`MeshEnvelope`] is authenticated with **HMAC-SHA256** (verified in
//! constant time via `subtle::ConstantTimeEq`), bounded in clock skew, and
//! protected against packet replay via a local nonce store and per-origin
//! Lamport watermarks.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::{watch, Notify};
use tracing::{debug, info, warn};

use crate::bounded::Ceiling;
use crate::security::{BlockReason, SecurityState};
use crate::tls_acceptor::HmacNonceStore;

const ENVELOPE_VERSION: u8 = 1;
const DOMAIN_SEP: &[u8] = b"pqcrypta-mesh-v1\0";
const MAX_OUTBOX_DELTAS: usize = 4_096;
const MAX_TRACKED_ORIGINS: usize = 1_024;
const MAX_TRACKED_JA4_BANS: usize = 8_192;
const MAX_DGRAM_BYTES: usize = 48 * 1024;
const DEFAULT_TTL_SECS: u64 = 300;
const SWEEP_GAP: Duration = Duration::from_secs(30);

static SHARED: LazyLock<SecurityMesh> = LazyLock::new(SecurityMesh::new);

/// Process-wide federated security mesh instance.
pub fn shared() -> &'static SecurityMesh {
    &SHARED
}

/// Apply `[security_mesh]` configuration at startup and reload.
pub fn configure(config: &SecurityMeshConfig) {
    SHARED.configure(config);
}

/// Notify peers of a local IP block (no-op when mesh is disabled).
pub fn notify_ip_block(
    ip: IpAddr,
    reason: BlockReason,
    duration: Option<Duration>,
    detail: Option<&str>,
) {
    SHARED.enqueue(MeshDelta::IpBlock {
        ip,
        reason: format!("{reason:?}"),
        ttl_secs: duration.map_or(DEFAULT_TTL_SECS, |d| d.as_secs().max(1)),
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
    SHARED.enqueue(MeshDelta::Ja4Ban {
        fingerprint: fingerprint.to_string(),
        reason: reason.to_string(),
        ttl_secs: duration.as_secs().max(1),
    });
}

/// Notify peers that a route-gate HMAC nonce was consumed.
///
/// Only the SHA-256 digest of the nonce leaves this node, preserving client
/// nonce secrecy while blocking replay on every peer.
pub fn notify_nonce_spent(digest: [u8; 32]) {
    if SHARED.config.load().propagate_nonces {
        SHARED.enqueue(MeshDelta::NonceSpend {
            digest_hex: hex::encode(digest),
        });
    }
}

/// Configuration for the federated security gossip mesh (`[security_mesh]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityMeshConfig {
    /// Enable the federated security gossip mesh. Default: false.
    pub enabled: bool,
    /// Stable node identifier included in signed gossip envelopes. Empty = hostname/UUID fallback.
    pub node_id: String,
    /// Local UDP socket address to bind for inbound/outbound gossip frames.
    pub listen_addr: String,
    /// Peer `host:port` or `ip:port` endpoints to push signed security deltas to.
    pub peers: Vec<String>,
    /// Pre-shared HMAC-SHA256 cluster secret (at least 32 chars when enabled).
    pub shared_secret: String,
    /// Periodic batch flush / heartbeat interval in milliseconds. Default: 250.
    pub sync_interval_ms: u64,
    /// Maximum number of deltas packed into one gossip envelope. Default: 64.
    pub max_batch_size: usize,
    /// Maximum acceptable clock skew (seconds) on inbound gossip envelopes. Default: 60.
    pub skew_tolerance_secs: u64,
    /// Propagate SHA-256 digests of spent route-gate HMAC nonces across peers. Default: true.
    pub propagate_nonces: bool,
}

impl Default for SecurityMeshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: String::new(),
            listen_addr: "127.0.0.1:9443".to_string(),
            peers: Vec::new(),
            shared_secret: String::new(),
            sync_interval_ms: 250,
            max_batch_size: 64,
            skew_tolerance_secs: 60,
            propagate_nonces: true,
        }
    }
}

/// Security state delta propagated across mesh peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MeshDelta {
    IpBlock {
        ip: IpAddr,
        reason: String,
        ttl_secs: u64,
        #[serde(default)]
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
    NonceSpend {
        digest_hex: String,
    },
    Heartbeat {
        active_blocks: usize,
    },
}

/// Signed gossip packet exchanged over UDP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshEnvelope {
    pub version: u8,
    pub origin_node: String,
    pub lamport_clock: u64,
    pub timestamp_secs: u64,
    pub nonce_hex: String,
    pub hops_left: u8,
    pub deltas: Vec<MeshDelta>,
    pub signature_hex: String,
}

/// Reason an inbound mesh datagram was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshDropReason {
    Malformed,
    UnsupportedVersion,
    EmptySecret,
    SelfOriginated,
    BadSignature,
    StaleTimestamp,
    Replay,
    StaleClock,
}

/// Per-peer operational view returned by `/mesh/status`.
#[derive(Debug, Clone, Serialize)]
pub struct PeerStatus {
    pub addr: String,
    pub last_sent_unix: Option<u64>,
    pub last_seen_unix: Option<u64>,
    pub packets_sent: u64,
    pub last_error: Option<String>,
}

/// Runtime snapshot returned by `GET /mesh/status`.
#[derive(Debug, Clone, Serialize)]
pub struct MeshStatusReport {
    pub enabled: bool,
    pub running: bool,
    pub node_id: String,
    pub listen_addr: String,
    pub propagate_nonces: bool,
    pub outbox_depth: usize,
    pub active_ja4_bans: usize,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub deltas_emitted: u64,
    pub deltas_applied: u64,
    pub bad_signature_drops: u64,
    pub replay_drops: u64,
    pub stale_clock_drops: u64,
    pub peers: Vec<PeerStatus>,
}

struct Ja4BanEntry {
    reason: String,
    expires_at: Instant,
}

struct PeerCounters {
    last_sent_unix: AtomicU64,
    last_seen_unix: AtomicU64,
    packets_sent: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl PeerCounters {
    fn new() -> Self {
        Self {
            last_sent_unix: AtomicU64::new(0),
            last_seen_unix: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            last_error: Mutex::new(None),
        }
    }
}

/// Federated edge security gossip coordinator.
pub struct SecurityMesh {
    config: ArcSwap<SecurityMeshConfig>,
    resolved_node_id: RwLock<String>,
    running: AtomicBool,
    lamport_clock: AtomicU64,
    outbox: Mutex<VecDeque<MeshDelta>>,
    wake: Notify,
    nonce_guard: RwLock<Arc<HmacNonceStore>>,
    origin_watermarks: DashMap<String, (u64, Instant)>,
    origin_ceiling: Ceiling,
    ja4_bans: DashMap<String, Ja4BanEntry>,
    ja4_ceiling: Ceiling,
    peer_stats: DashMap<String, Arc<PeerCounters>>,
    packets_sent: AtomicU64,
    packets_received: AtomicU64,
    deltas_emitted: AtomicU64,
    deltas_applied: AtomicU64,
    bad_signature_drops: AtomicU64,
    replay_drops: AtomicU64,
    stale_clock_drops: AtomicU64,
    active_socket: RwLock<Option<Arc<UdpSocket>>>,
}

impl Default for SecurityMesh {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityMesh {
    /// Construct an idle mesh instance.
    pub fn new() -> Self {
        let defaults = SecurityMeshConfig::default();
        let node_id = default_node_id();
        let skew = defaults.skew_tolerance_secs.max(5);
        Self {
            config: ArcSwap::from_pointee(defaults),
            resolved_node_id: RwLock::new(node_id),
            running: AtomicBool::new(false),
            lamport_clock: AtomicU64::new(0),
            outbox: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
            nonce_guard: RwLock::new(Arc::new(HmacNonceStore::for_timestamp_skew(skew))),
            origin_watermarks: DashMap::new(),
            origin_ceiling: Ceiling::new(MAX_TRACKED_ORIGINS, SWEEP_GAP),
            ja4_bans: DashMap::new(),
            ja4_ceiling: Ceiling::new(MAX_TRACKED_JA4_BANS, SWEEP_GAP),
            peer_stats: DashMap::new(),
            packets_sent: AtomicU64::new(0),
            packets_received: AtomicU64::new(0),
            deltas_emitted: AtomicU64::new(0),
            deltas_applied: AtomicU64::new(0),
            bad_signature_drops: AtomicU64::new(0),
            replay_drops: AtomicU64::new(0),
            stale_clock_drops: AtomicU64::new(0),
            active_socket: RwLock::new(None),
        }
    }

    /// Update configuration cleanly (supports reloading peer list and batch tuning).
    pub fn configure(&self, cfg: &SecurityMeshConfig) {
        let old_skew = self.config.load().skew_tolerance_secs;
        let new_skew = cfg.skew_tolerance_secs.max(5);
        if old_skew != new_skew {
            *self.nonce_guard.write() = Arc::new(HmacNonceStore::for_timestamp_skew(new_skew));
        }
        if !cfg.node_id.trim().is_empty() {
            *self.resolved_node_id.write() = cfg.node_id.trim().to_string();
        }
        self.config.store(Arc::new(cfg.clone()));
    }

    /// Effective node identifier included in outbound gossip envelopes.
    pub fn node_id(&self) -> String {
        self.resolved_node_id.read().clone()
    }

    /// Enqueue a local security delta to be shipped on the next sync tick.
    pub fn enqueue(&self, delta: MeshDelta) {
        let cfg = self.config.load();
        if !cfg.enabled || cfg.shared_secret.is_empty() {
            return;
        }
        {
            let mut q = self.outbox.lock();
            if q.len() >= MAX_OUTBOX_DELTAS {
                q.pop_front();
            }
            q.push_back(delta);
        }
        self.deltas_emitted.fetch_add(1, Ordering::Relaxed);
        if self.outbox.lock().len() >= cfg.max_batch_size.max(1) {
            self.wake.notify_one();
        }
    }

    /// Check whether a JA4 fingerprint is currently banned via mesh gossip.
    pub fn ja4_ban_reason(&self, ja4: &str) -> Option<(String, Instant)> {
        let entry = self.ja4_bans.get(ja4)?;
        let now = Instant::now();
        if entry.expires_at > now {
            Some((entry.reason.clone(), entry.expires_at))
        } else {
            drop(entry);
            self.ja4_bans.remove(ja4);
            None
        }
    }

    /// Active mesh JA4 bans for admin diagnostics.
    pub fn active_ja4_bans(&self) -> Vec<(String, String)> {
        let now = Instant::now();
        let mut out = self
            .ja4_bans
            .iter()
            .filter(|e| e.expires_at > now)
            .map(|e| (e.key().clone(), e.value().reason.clone()))
            .collect::<Vec<_>>();
        out.sort();
        out
    }

    /// Build a signed [`MeshEnvelope`] from a list of deltas using `cfg.shared_secret`.
    pub fn build_envelope(
        &self,
        deltas: Vec<MeshDelta>,
        hops_left: u8,
        secret: &str,
    ) -> MeshEnvelope {
        let origin_node = self.node_id();
        let lamport_clock = self.lamport_clock.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp_secs = unix_now_secs();
        let nonce_hex = crate::secure_random::hex::<16>();
        let signature_hex = sign_envelope(
            secret,
            ENVELOPE_VERSION,
            &origin_node,
            lamport_clock,
            timestamp_secs,
            &nonce_hex,
            hops_left,
            &deltas,
        );
        MeshEnvelope {
            version: ENVELOPE_VERSION,
            origin_node,
            lamport_clock,
            timestamp_secs,
            nonce_hex,
            hops_left,
            deltas,
            signature_hex,
        }
    }

    /// Verify and apply an inbound gossip datagram against `security` and the shared nonce store.
    pub fn ingest_datagram(
        &self,
        raw: &[u8],
        from: SocketAddr,
        security: &SecurityState,
    ) -> Result<usize, MeshDropReason> {
        let cfg = self.config.load();
        if cfg.shared_secret.is_empty() {
            return Err(MeshDropReason::EmptySecret);
        }

        let env: MeshEnvelope =
            serde_json::from_slice(raw).map_err(|_| MeshDropReason::Malformed)?;
        if env.version != ENVELOPE_VERSION {
            return Err(MeshDropReason::UnsupportedVersion);
        }
        if env.origin_node == self.node_id() {
            return Err(MeshDropReason::SelfOriginated);
        }

        let expected_sig = sign_envelope(
            &cfg.shared_secret,
            env.version,
            &env.origin_node,
            env.lamport_clock,
            env.timestamp_secs,
            &env.nonce_hex,
            env.hops_left,
            &env.deltas,
        );
        let valid: bool = env
            .signature_hex
            .as_bytes()
            .ct_eq(expected_sig.as_bytes())
            .into();
        if !valid {
            self.bad_signature_drops.fetch_add(1, Ordering::Relaxed);
            warn!(
                "SecurityMesh dropped envelope from {} (origin {}): invalid HMAC signature",
                from, env.origin_node
            );
            return Err(MeshDropReason::BadSignature);
        }

        let skew = cfg.skew_tolerance_secs.max(5);
        if unix_now_secs().abs_diff(env.timestamp_secs) > skew {
            self.stale_clock_drops.fetch_add(1, Ordering::Relaxed);
            return Err(MeshDropReason::StaleTimestamp);
        }

        let guard = Arc::clone(&self.nonce_guard.read());
        if guard.check_and_insert(&format!("{}:{}", env.origin_node, env.nonce_hex)) {
            self.replay_drops.fetch_add(1, Ordering::Relaxed);
            return Err(MeshDropReason::Replay);
        }

        if !self.accept_origin_clock(&env.origin_node, env.lamport_clock) {
            self.stale_clock_drops.fetch_add(1, Ordering::Relaxed);
            return Err(MeshDropReason::StaleClock);
        }

        self.packets_received.fetch_add(1, Ordering::Relaxed);
        let peer_key = from.to_string();
        let peer = self
            .peer_stats
            .entry(peer_key)
            .or_insert_with(|| Arc::new(PeerCounters::new()));
        peer.last_seen_unix
            .store(unix_now_secs(), Ordering::Relaxed);

        let mut applied = 0usize;
        for delta in &env.deltas {
            match delta {
                MeshDelta::IpBlock {
                    ip,
                    reason,
                    ttl_secs,
                    detail,
                } => {
                    let msg = detail
                        .as_deref()
                        .map_or_else(|| format!("mesh:{}:{reason}", env.origin_node), |d| {
                            format!("mesh:{}:{reason} ({d})", env.origin_node)
                        });
                    security.apply_mesh_block(
                        *ip,
                        Duration::from_secs((*ttl_secs).max(1)),
                        Some(&msg),
                    );
                    applied += 1;
                }
                MeshDelta::IpUnblock { ip } => {
                    security.apply_mesh_unblock(*ip);
                    applied += 1;
                }
                MeshDelta::Ja4Ban {
                    fingerprint,
                    reason,
                    ttl_secs,
                } => {
                    self.record_remote_ja4_ban(
                        fingerprint,
                        format!("mesh:{}:{reason}", env.origin_node),
                        Duration::from_secs((*ttl_secs).max(1)),
                    );
                    applied += 1;
                }
                MeshDelta::NonceSpend { digest_hex } => {
                    if let Ok(bytes) = hex::decode(digest_hex) {
                        if let Ok(digest) = <[u8; 32]>::try_from(bytes.as_slice()) {
                            crate::route_gate::shared_nonce_store().insert_digest(digest);
                            applied += 1;
                        }
                    }
                }
                MeshDelta::Heartbeat { .. } => {}
            }
        }

        self.deltas_applied
            .fetch_add(u64::try_from(applied).unwrap_or(u64::MAX), Ordering::Relaxed);

        if env.hops_left > 0 && !env.deltas.is_empty() && cfg.peers.len() > 1 {
            let mut relayed = 0usize;
            let mut q = self.outbox.lock();
            for delta in env.deltas {
                if matches!(delta, MeshDelta::Heartbeat { .. }) {
                    continue;
                }
                if q.len() < MAX_OUTBOX_DELTAS {
                    q.push_back(delta);
                    relayed += 1;
                }
            }
            if relayed > 0 {
                self.wake.notify_one();
            }
        }

        Ok(applied)
    }

    fn accept_origin_clock(&self, origin: &str, clock: u64) -> bool {
        let now = Instant::now();
        if let Some(mut entry) = self.origin_watermarks.get_mut(origin) {
            if clock <= entry.0 {
                return false;
            }
            entry.0 = clock;
            entry.1 = now;
            return true;
        }
        let cutoff = now
            .checked_sub(Duration::from_hours(1))
            .unwrap_or(now);
        let admitted = self.origin_ceiling.admits(self.origin_watermarks.len(), || {
            self.origin_watermarks.retain(|_, (_, seen)| *seen >= cutoff);
            self.origin_watermarks.len()
        });
        if admitted {
            self.origin_watermarks
                .insert(origin.to_string(), (clock, now));
        }
        true
    }

    fn record_remote_ja4_ban(&self, fingerprint: &str, reason: String, ttl: Duration) {
        let expires_at = Instant::now() + ttl;
        if let Some(mut existing) = self.ja4_bans.get_mut(fingerprint) {
            existing.reason = reason;
            if expires_at > existing.expires_at {
                existing.expires_at = expires_at;
            }
            return;
        }
        let now = Instant::now();
        let admitted = self.ja4_ceiling.admits(self.ja4_bans.len(), || {
            self.ja4_bans.retain(|_, v| v.expires_at > now);
            self.ja4_bans.len()
        });
        if admitted {
            self.ja4_bans
                .insert(fingerprint.to_string(), Ja4BanEntry { reason, expires_at });
        }
    }

    /// Pop up to `max_batch_size` deltas and broadcast them to configured peers over `socket`.
    pub async fn flush_once(
        &self,
        socket: &UdpSocket,
        active_blocks: usize,
        include_heartbeat: bool,
    ) -> usize {
        let cfg = self.config.load_full();
        if !cfg.enabled || cfg.shared_secret.is_empty() || cfg.peers.is_empty() {
            return 0;
        }

        let batch_limit = cfg.max_batch_size.clamp(1, 512);
        let mut deltas = Vec::with_capacity(batch_limit.min(64));
        {
            let mut q = self.outbox.lock();
            while deltas.len() < batch_limit {
                if let Some(d) = q.pop_front() {
                    deltas.push(d);
                } else {
                    break;
                }
            }
        }

        if deltas.is_empty() {
            if !include_heartbeat {
                return 0;
            }
            deltas.push(MeshDelta::Heartbeat { active_blocks });
        }

        let envelope = self.build_envelope(deltas, 0, &cfg.shared_secret);
        let Ok(payload) = serde_json::to_vec(&envelope) else {
            return 0;
        };
        if payload.len() > MAX_DGRAM_BYTES {
            warn!(
                "SecurityMesh batch exceeded {} bytes ({}); dropping oversized batch",
                MAX_DGRAM_BYTES,
                payload.len()
            );
            return 0;
        }

        let mut sent_peers = 0usize;
        let now_unix = unix_now_secs();
        for peer in &cfg.peers {
            let trimmed = peer.trim();
            if trimmed.is_empty() {
                continue;
            }
            let target = match trimmed.parse::<SocketAddr>() {
                Ok(addr) => Some(addr),
                Err(_) => tokio::net::lookup_host(trimmed)
                    .await
                    .ok()
                    .and_then(|mut it| it.next()),
            };
            let stats = Arc::clone(
                self.peer_stats
                    .entry(trimmed.to_string())
                    .or_insert_with(|| Arc::new(PeerCounters::new()))
                    .value(),
            );
            let Some(addr) = target else {
                *stats.last_error.lock() = Some("DNS resolution failed".to_string());
                continue;
            };
            match socket.send_to(&payload, addr).await {
                Ok(_) => {
                    stats.last_sent_unix.store(now_unix, Ordering::Relaxed);
                    stats.packets_sent.fetch_add(1, Ordering::Relaxed);
                    *stats.last_error.lock() = None;
                    self.packets_sent.fetch_add(1, Ordering::Relaxed);
                    sent_peers += 1;
                }
                Err(e) => {
                    *stats.last_error.lock() = Some(e.to_string());
                    debug!("SecurityMesh send_to {} failed: {}", addr, e);
                }
            }
        }
        sent_peers
    }

    /// Force an immediate flush (with heartbeat if outbox is empty), for `POST /mesh/sync`.
    pub async fn trigger_sync(&self, active_blocks: usize) -> Result<usize, String> {
        let cfg = self.config.load_full();
        if !cfg.enabled {
            return Err("security_mesh is disabled".to_string());
        }
        if cfg.peers.is_empty() {
            return Ok(0);
        }
        let sock = self.active_socket.read().clone();
        if let Some(socket) = sock {
            return Ok(self.flush_once(&socket, active_blocks, true).await);
        }
        let bind_ip = if cfg.listen_addr.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let ephemeral = UdpSocket::bind(bind_ip)
            .await
            .map_err(|e| format!("failed to bind ephemeral gossip socket: {e}"))?;
        Ok(self.flush_once(&ephemeral, active_blocks, true).await)
    }

    /// Run the background gossip send/receive loop until `shutdown` signals.
    pub async fn run_loop(
        self: &'static Self,
        security: SecurityState,
        mut shutdown: watch::Receiver<()>,
    ) {
        let cfg = self.config.load_full();
        if !cfg.enabled {
            return;
        }
        if cfg.shared_secret.len() < crate::config::MIN_SECRET_CHARS {
            warn!(
                "SecurityMesh disabled: shared_secret is shorter than {} chars",
                crate::config::MIN_SECRET_CHARS
            );
            return;
        }
        let socket = match UdpSocket::bind(&cfg.listen_addr).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                warn!(
                    "SecurityMesh failed to bind UDP gossip socket on {}: {}",
                    cfg.listen_addr, e
                );
                return;
            }
        };
        *self.active_socket.write() = Some(Arc::clone(&socket));
        self.running.store(true, Ordering::Relaxed);
        info!(
            "SecurityMesh active on {} (node_id={}, {} peer(s))",
            cfg.listen_addr,
            self.node_id(),
            cfg.peers.len()
        );

        let mut buf = vec![0u8; MAX_DGRAM_BYTES + 1024];
        let mut heartbeat_tick = 0u64;
        loop {
            let interval_ms = self.config.load().sync_interval_ms.clamp(50, 30_000);
            let sleep_fut = tokio::time::sleep(Duration::from_millis(interval_ms));
            tokio::pin!(sleep_fut);

            tokio::select! {
                _ = shutdown.changed() => {
                    info!("SecurityMesh shutting down");
                    break;
                }
                recv = socket.recv_from(&mut buf) => {
                    match recv {
                        Ok((n, from)) => {
                            let _ = self.ingest_datagram(&buf[..n], from, &security);
                        }
                        Err(e) => {
                            debug!("SecurityMesh UDP recv error: {}", e);
                        }
                    }
                }
                _ = self.wake.notified() => {
                    let blocks = security.blocked_ips.len();
                    self.flush_once(&socket, blocks, false).await;
                }
                () = &mut sleep_fut => {
                    heartbeat_tick = heartbeat_tick.wrapping_add(1);
                    let blocks = security.blocked_ips.len();
                    let send_hb = heartbeat_tick.is_multiple_of(20);
                    self.flush_once(&socket, blocks, send_hb).await;
                    let now = Instant::now();
                    self.ja4_bans.retain(|_, v| v.expires_at > now);
                }
            }
        }

        self.running.store(false, Ordering::Relaxed);
        *self.active_socket.write() = None;
    }

    /// Snapshot operational state for `GET /mesh/status`.
    pub fn status(&self) -> MeshStatusReport {
        let cfg = self.config.load();
        let now = Instant::now();
        let active_ja4_bans = self
            .ja4_bans
            .iter()
            .filter(|e| e.expires_at > now)
            .count();
        let mut peers = cfg
            .peers
            .iter()
            .map(|p| {
                let stats = self.peer_stats.get(p.trim());
                let sent_ts = stats
                    .as_ref()
                    .map(|s| s.last_sent_unix.load(Ordering::Relaxed))
                    .filter(|&v| v > 0);
                let seen_ts = stats
                    .as_ref()
                    .map(|s| s.last_seen_unix.load(Ordering::Relaxed))
                    .filter(|&v| v > 0);
                let packets_sent = stats
                    .as_ref()
                    .map_or(0, |s| s.packets_sent.load(Ordering::Relaxed));
                let last_error = stats.and_then(|s| s.last_error.lock().clone());
                PeerStatus {
                    addr: p.clone(),
                    last_sent_unix: sent_ts,
                    last_seen_unix: seen_ts,
                    packets_sent,
                    last_error,
                }
            })
            .collect::<Vec<_>>();
        peers.sort_by(|a, b| a.addr.cmp(&b.addr));

        MeshStatusReport {
            enabled: cfg.enabled,
            running: self.running.load(Ordering::Relaxed),
            node_id: self.node_id(),
            listen_addr: cfg.listen_addr.clone(),
            propagate_nonces: cfg.propagate_nonces,
            outbox_depth: self.outbox.lock().len(),
            active_ja4_bans,
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            packets_received: self.packets_received.load(Ordering::Relaxed),
            deltas_emitted: self.deltas_emitted.load(Ordering::Relaxed),
            deltas_applied: self.deltas_applied.load(Ordering::Relaxed),
            bad_signature_drops: self.bad_signature_drops.load(Ordering::Relaxed),
            replay_drops: self.replay_drops.load(Ordering::Relaxed),
            stale_clock_drops: self.stale_clock_drops.load(Ordering::Relaxed),
            peers,
        }
    }

    /// Export Prometheus counters for the federated security mesh.
    pub fn export_prometheus(&self, output: &mut String) {
        output.push_str(
            "# HELP pqcrypta_mesh_deltas_total Federated security gossip deltas emitted and applied\n",
        );
        output.push_str("# TYPE pqcrypta_mesh_deltas_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_mesh_deltas_total{{direction=\"emitted\"}} {}",
            self.deltas_emitted.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_mesh_deltas_total{{direction=\"applied\"}} {}",
            self.deltas_applied.load(Ordering::Relaxed)
        );
        output.push_str(
            "# HELP pqcrypta_mesh_drops_total Inbound mesh envelopes rejected by verification\n",
        );
        output.push_str("# TYPE pqcrypta_mesh_drops_total counter\n");
        let _ = writeln!(
            output,
            "pqcrypta_mesh_drops_total{{reason=\"bad_signature\"}} {}",
            self.bad_signature_drops.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_mesh_drops_total{{reason=\"replay\"}} {}",
            self.replay_drops.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "pqcrypta_mesh_drops_total{{reason=\"stale_clock\"}} {}",
            self.stale_clock_drops.load(Ordering::Relaxed)
        );
    }
}

#[expect(clippy::too_many_arguments)]
fn sign_envelope(
    secret: &str,
    version: u8,
    origin: &str,
    clock: u64,
    ts: u64,
    nonce_hex: &str,
    hops_left: u8,
    deltas: &[MeshDelta],
) -> String {
    let payload = serde_json::to_string(deltas).unwrap_or_else(|_| "[]".to_string());
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(DOMAIN_SEP);
    mac.update(
        format!("{version}\0{origin}\0{clock}\0{ts}\0{nonce_hex}\0{hops_left}\0{payload}")
            .as_bytes(),
    );
    hex::encode(mac.finalize().into_bytes())
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn default_node_id() -> String {
    if let Ok(h) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    format!("node-{}", crate::secure_random::hex::<6>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyConfig;

    const CLUSTER_SECRET: &str = "cluster-mesh-test-secret-0123456789abcdef";

    fn test_mesh(node_id: &str, peers: Vec<String>) -> SecurityMesh {
        let mesh = SecurityMesh::new();
        mesh.configure(&SecurityMeshConfig {
            enabled: true,
            node_id: node_id.to_string(),
            listen_addr: "127.0.0.1:0".to_string(),
            peers,
            shared_secret: CLUSTER_SECRET.to_string(),
            sync_interval_ms: 50,
            max_batch_size: 32,
            skew_tolerance_secs: 60,
            propagate_nonces: true,
        });
        mesh
    }

    #[tokio::test]
    async fn signed_udp_gossip_propagates_blocks_unblocks_ja4_and_nonces() {
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let mesh_a = test_mesh("edge-eu-1", vec![addr_b.to_string()]);
        let mesh_b = test_mesh("edge-us-1", vec![addr_a.to_string()]);
        let sec_b = SecurityState::new(&ProxyConfig::default());

        let attacker: IpAddr = "203.0.113.99".parse().unwrap();
        let nonce_digest: [u8; 32] = Sha256::digest(b"pop-nonce-xyz-12345").into();

        mesh_a.enqueue(MeshDelta::IpBlock {
            ip: attacker,
            reason: "RateLimitExceeded".into(),
            ttl_secs: 120,
            detail: Some("burst".into()),
        });
        mesh_a.enqueue(MeshDelta::Ja4Ban {
            fingerprint: "t13d1516h2_8daaf6152771_e5627efa2ab1".into(),
            reason: "scanner".into(),
            ttl_secs: 120,
        });
        mesh_a.enqueue(MeshDelta::NonceSpend {
            digest_hex: hex::encode(nonce_digest),
        });

        assert_eq!(mesh_a.flush_once(&sock_a, 1, false).await, 1);

        let mut buf = vec![0u8; 8192];
        let (len, from) = sock_b.recv_from(&mut buf).await.unwrap();
        let applied = mesh_b.ingest_datagram(&buf[..len], from, &sec_b).unwrap();
        assert_eq!(applied, 3);
        assert!(sec_b.is_blocked(&attacker).is_some());
        assert!(mesh_b
            .ja4_ban_reason("t13d1516h2_8daaf6152771_e5627efa2ab1")
            .is_some());
        assert!(crate::route_gate::shared_nonce_store().check_and_insert("pop-nonce-xyz-12345"));

        // Replaying the exact same datagram must be rejected
        assert_eq!(
            mesh_b.ingest_datagram(&buf[..len], from, &sec_b),
            Err(MeshDropReason::Replay)
        );

        // Tampering with signature must fail
        let mut tampered: MeshEnvelope = serde_json::from_slice(&buf[..len]).unwrap();
        tampered.signature_hex = "00".repeat(32);
        let raw_bad = serde_json::to_vec(&tampered).unwrap();
        assert_eq!(
            mesh_b.ingest_datagram(&raw_bad, from, &sec_b),
            Err(MeshDropReason::BadSignature)
        );

        // Operator unblock propagates and clears the IP on peer B
        mesh_a.enqueue(MeshDelta::IpUnblock { ip: attacker });
        assert_eq!(mesh_a.flush_once(&sock_a, 0, false).await, 1);
        let (len2, from2) = sock_b.recv_from(&mut buf).await.unwrap();
        assert_eq!(mesh_b.ingest_datagram(&buf[..len2], from2, &sec_b), Ok(1));
        assert!(sec_b.is_blocked(&attacker).is_none());
    }
}
