// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native speed test session handler for WebTransport connections on /speedtest
//!
//! Handles WebTransport sessions at the /speedtest path directly, without
//! forwarding to any backend. Provides:
//!
//! - Datagram echo for RTT and packet loss measurement
//! - Download speed testing (server → client bulk data stream)
//! - Upload speed testing (client → server, server measures throughput)
//! - Server capability info query
//! - Route analysis (traceroute from server → client with GeoIP per hop)
//! - Client GeoIP lookup
//! - The session's QUIC counters as this server sees them
//!
//! ## Wire Protocol
//!
//! All stream commands use a length-prefixed JSON frame:
//!   `[4-byte big-endian u32 length][JSON bytes]`
//!
//! ### Download
//! Client sends: framed `{"op":"download","bytes":N}`
//! Server sends: 1-byte status (`0x00` = ok, `0x01` = error) then raw bytes
//!               (or framed error JSON if status byte is `0x01`)
//!
//! ### Upload
//! Client sends: framed `{"op":"upload","bytes":N,"test":ID}` + N raw bytes + closes write side
//! Server sends: framed JSON result `{"bytes_received":M,"duration_ms":D,"throughput_mbps":T}`
//!
//! `test` (32 hex digits, optional) names the upload this stream belongs to:
//! every stream (and every TCP or HTTP/3 request) carrying the same id adds what
//! it receives to one server-side meter ([`crate::speedtest_meter`]).
//!
//! ### Meter
//! Client sends: framed `{"op":"meter","test":ID}`
//! Server sends: framed JSON — the bytes received for that test per
//! `bucket_ms` bucket, counted on arrival at this process, whatever transport
//! carried them. `{"error":"no_meter"}` when none is live.
//!
//! ### Transport
//! Client sends: framed `{"op":"transport"}`
//! Server sends: framed JSON — this session's QUIC counters as the sender
//! sees them: `sent_bytes`/`sent_datagrams` (every UDP datagram put on the
//! wire, retransmissions included), `received_bytes`, `lost_packets`/
//! `lost_bytes` (declared lost, so sent again), `congestion_events`, the
//! path's `rtt_ms`, `cwnd`, `max_udp_payload` (as path MTU discovery has
//! proved it) and `congestion_control`, and the client's
//! `peer_max_udp_payload`. Read before and after a
//! download, the differences are what that transfer cost on the wire and how
//! much of it the path dropped.
//!
//! ### Info
//! Client sends: framed `{"op":"info"}`
//! Server sends: framed JSON capabilities
//!
//! ### GeoIP
//! Client sends: framed `{"op":"geoip"}`
//! Server sends: framed JSON with client IP location + ASN
//!
//! ### Traceroute
//! Client sends: framed `{"op":"traceroute"}`
//! Server sends: stream of framed JSON frames — one per hop — then a done frame.
//!   - `{"type":"client", "ip":"...", "city":"...", ...}` — client's geoip
//!   - `{"type":"hop", "hop":N, "ip":"...", "avg_rtt_ms":F, "org":"...", ...}` — one per hop
//!   - `{"type":"done", "total_hops":N, "path_mtu_bytes":M, ...}` — final frame;
//!     the path MTU is the one this QUIC connection's own path MTU discovery
//!     proved (no ICMP), `path_mtu_at_least` when the search reached its
//!     ceiling (the browser's limit or a 1500-byte link) and the path may carry more
//!   - `{"type":"error", "error":"...", "message":"..."}` — on failure
//!
//! ### Datagrams
//! Any datagram >= 8 bytes is echoed back immediately. The client uses send
//! timestamps (embedded in the payload) to compute RTT and loss statistics.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::time::sleep;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, error, info, warn};

use crate::wt_session::WtSession;

/// Session idle timeout: close session if no stream or datagram activity for this long.
/// Prevents sessions from leaking when a client disconnects without a clean QUIC close
/// (e.g., browser tab closed, network loss) while keep-alive PINGs keep the transport alive.
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_mins(5); // 5 minutes

/// Hard cap on total session lifetime regardless of activity.
const SESSION_MAX_DURATION: Duration = Duration::from_mins(30); // 30 minutes

/// Maximum size for a single download: 1 GB.
///
/// The client enforces a time limit; this cap exists only to prevent runaway
/// sessions on very slow paths. The TCP and HTTP/3 download handlers use the
/// same cap, so no transport's stream runs dry before the client's time limit
/// on a fast link.
pub const MAX_DOWNLOAD_BYTES: usize = 1024 * 1024 * 1024;

/// Maximum size for a single upload: 500 MB (client time-limits to 5–10 s).
pub const MAX_UPLOAD_BYTES: usize = 500 * 1024 * 1024;

/// The longest one upload is read for, over either transport.
pub const UPLOAD_TIME_LIMIT: Duration = Duration::from_mins(2);

/// Maximum framed command size: 64 KB
const MAX_FRAME_BYTES: usize = 65536;

/// How long a stream's command (its length and its JSON) is given to arrive:
/// a stream that names no operation holds nothing past it.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// The application error code a session the speed test ends (at its idle
/// time or its longest run) is closed with: 0, no error.
const SESSION_ENDED: u32 = 0;

/// Chunk size for streaming download data: 256 KB — reduces write syscalls, keeps QUIC buffer full
const DOWNLOAD_CHUNK: usize = 256 * 1024;

/// Minimum datagram size to prevent trivial amplification
const MIN_DATAGRAM_BYTES: usize = 8;

/// Traceroute: max hops
const TRACEROUTE_MAX_HOPS: u32 = 30;

/// GeoLite2 database paths: `security.geoip_db_path` and
/// `security.geoip_asn_db_path`, set once at startup by [`configure_geoip`].
/// These were compiled-in paths, so a node whose config named another
/// location (api3 keeps the City database under /etc/pqcrypta/geoip) had its
/// speed tests annotated from a file the rest of the proxy did not use.
static GEOIP_PATHS: OnceLock<(Option<std::path::PathBuf>, Option<std::path::PathBuf>)> =
    OnceLock::new();

/// The QUIC congestion controller the WebTransport endpoint runs, reported in
/// `info` so a result can say what the server's sender was.
static CONGESTION_CONTROL: OnceLock<&'static str> = OnceLock::new();

/// Record the WebTransport endpoint's congestion controller. Call once, when
/// the endpoint is built; later calls are ignored.
pub fn set_congestion_control(name: &'static str) {
    let _ = CONGESTION_CONTROL.set(name);
}

/// Tell the speed test where the City and ASN databases are. Call once, before
/// the first session; later calls are ignored.
pub fn configure_geoip(city: Option<std::path::PathBuf>, asn: Option<std::path::PathBuf>) {
    let _ = GEOIP_PATHS.set((city, asn));
}

#[cfg(feature = "geoip")]
fn open_geoip(which: &str, path: &std::path::Path) -> Option<maxminddb::Reader<Vec<u8>>> {
    match maxminddb::Reader::open_readfile(path) {
        Ok(r) => Some(r),
        Err(e) => {
            warn!("GeoLite2-{} unavailable ({}): {}", which, path.display(), e);
            None
        }
    }
}

// ─── GeoIP readers (lazy, reloaded when the file changes) ─────────────────
//
// They were loaded once, so after the weekly refresh replaced the databases a
// speed test went on annotating from last week's until the proxy restarted;
// see `crate::data_file`.

#[cfg(feature = "geoip")]
static CITY_READER: crate::data_file::Reloadable<maxminddb::Reader<Vec<u8>>> =
    crate::data_file::Reloadable::new();

#[cfg(feature = "geoip")]
static ASN_READER: crate::data_file::Reloadable<maxminddb::Reader<Vec<u8>>> =
    crate::data_file::Reloadable::new();

// ─── GeoInfo ──────────────────────────────────────────────────────────────

#[derive(Default)]
struct GeoInfo {
    city: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
    asn: Option<u32>,
    org: Option<String>,
}

/// Without the geoip feature there is no database to ask.
#[cfg(not(feature = "geoip"))]
fn lookup_geoip(_ip: IpAddr) -> GeoInfo {
    GeoInfo::default()
}

#[cfg(feature = "geoip")]
fn lookup_geoip(ip: IpAddr) -> GeoInfo {
    let mut info = GeoInfo::default();

    {
        // ── City ─────────────────────────────────────────────────────────
        let city_slot = CITY_READER.get(GEOIP_PATHS.get().and_then(|p| p.0.as_deref()), |path| {
            open_geoip("City", path)
        });
        if let Some(reader) = city_slot {
            if let Ok(result) = reader.lookup(ip) {
                if let Ok(Some(city)) = result.decode::<maxminddb::geoip2::City>() {
                    info.city = city.city.names.english.map(str::to_string);
                    info.country = city.country.names.english.map(str::to_string);
                    info.country_code = city.country.iso_code.map(str::to_string);
                    info.lat = city.location.latitude;
                    info.lon = city.location.longitude;
                }
            }
        }

        // ── ASN ──────────────────────────────────────────────────────────
        let asn_slot = ASN_READER.get(GEOIP_PATHS.get().and_then(|p| p.1.as_deref()), |path| {
            open_geoip("ASN", path)
        });
        if let Some(reader) = asn_slot {
            if let Ok(result) = reader.lookup(ip) {
                if let Ok(Some(asn)) = result.decode::<maxminddb::geoip2::Asn>() {
                    info.asn = asn.autonomous_system_number;
                    info.org = asn.autonomous_system_organization.map(str::to_string);
                }
            }
        }
    }

    info
}

fn geo_to_json(ip: &str, geo: &GeoInfo) -> Value {
    json!({
        "ip":           ip,
        "city":         geo.city,
        "country":      geo.country,
        "country_code": geo.country_code,
        "lat":          geo.lat,
        "lon":          geo.lon,
        "asn":          geo.asn,
        "org":          geo.org,
    })
}

// ─── IP safety check ──────────────────────────────────────────────────────

/// Returns `true` for IPs that should not be tracerouted to (loopback, private, etc.)
fn is_unsafe_for_traceroute(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unspecified(),
    }
}

/// A client address as the speed test keys it: IPv6-mapped IPv4 unwrapped.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    normalise_ip(ip)
}

/// Unwrap IPv6-mapped IPv4 addresses (::ffff:a.b.c.d → a.b.c.d)
fn normalise_ip(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return IpAddr::V4(v4);
        }
    }
    ip
}

// ─── Session entry point ──────────────────────────────────────────────────

/// Handle an established WebTransport session on the /speedtest path.
///
/// Called from `webtransport_server::handle_connection` when `path == "/speedtest"`.
pub async fn handle_speedtest_session<S: WtSession>(
    connection: Arc<S>,
    remote_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    info!("🏎️  Speed test session started: {}", remote_addr);

    // Hard cap: close after SESSION_MAX_DURATION regardless of activity.
    let session_deadline = sleep(SESSION_MAX_DURATION);
    tokio::pin!(session_deadline);

    // Idle timer: reset on every stream or datagram; fires if nothing arrives for
    // SESSION_IDLE_TIMEOUT. This catches clients that disappear without a clean QUIC
    // close (e.g., browser tab closed) while keep-alive PINGs keep the transport alive.
    let idle_deadline = sleep(SESSION_IDLE_TIMEOUT);
    tokio::pin!(idle_deadline);

    // The session's streams are its own: they end with it, whatever ends it,
    // rather than run on, each holding the connection, once it is over
    let mut streams = tokio::task::JoinSet::new();
    // Whether the speed test ended the session, rather than the client
    let mut ended_here = false;

    loop {
        tokio::select! {
            bidi_result = connection.accept_bi() => {
                idle_deadline.as_mut().reset(tokio::time::Instant::now() + SESSION_IDLE_TIMEOUT);
                match bidi_result {
                    Ok((send_stream, recv_stream)) => {
                        debug!("📊 Speed test stream accepted from {}", remote_addr);
                        streams.spawn(handle_speedtest_stream(
                            send_stream,
                            recv_stream,
                            Arc::clone(&connection),
                            remote_addr,
                        ));
                    }
                    Err(e) => {
                        debug!("Speed test bidi accept ended for {}: {}", remote_addr, e);
                        break;
                    }
                }
            }

            datagram_result = connection.receive_datagram() => {
                idle_deadline.as_mut().reset(tokio::time::Instant::now() + SESSION_IDLE_TIMEOUT);
                match datagram_result {
                    Ok(datagram) => {
                        if datagram.len() < MIN_DATAGRAM_BYTES {
                            warn!(
                                "Datagram too small from {} ({} bytes) — ignoring",
                                remote_addr,
                                datagram.len()
                            );
                            continue;
                        }
                        if let Err(e) = connection.send_datagram(&datagram) {
                            debug!("Datagram echo failed for {}: {}", remote_addr, e);
                        }
                    }
                    Err(e) => {
                        debug!("Speed test datagram ended for {}: {}", remote_addr, e);
                        break;
                    }
                }
            }

            // A finished stream is taken off the set as it ends
            Some(_) = streams.join_next(), if !streams.is_empty() => {}

            _ = &mut idle_deadline => {
                warn!(
                    "⏰ Speed test session idle timeout ({}s no activity): {}",
                    SESSION_IDLE_TIMEOUT.as_secs(),
                    remote_addr
                );
                ended_here = true;
                break;
            }

            _ = &mut session_deadline => {
                warn!(
                    "⏰ Speed test session max duration ({}s) reached: {}",
                    SESSION_MAX_DURATION.as_secs(),
                    remote_addr
                );
                ended_here = true;
                break;
            }
        }
    }

    // Its streams end with it, and a session the speed test ended is closed,
    // so the client knows and the connection goes
    streams.abort_all();
    if ended_here {
        connection.close(SESSION_ENDED, "speed test session ended");
    }
    info!("🔚 Speed test session closed: {}", remote_addr);
    Ok(())
}

// ─── Per-stream handler ────────────────────────────────────────────────────

async fn handle_speedtest_stream<
    S: WtSession,
    W: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send,
>(
    mut send: W,
    mut recv: R,
    connection: Arc<S>,
    remote_addr: SocketAddr,
) {
    // The client network's place under its stream limit (speedtest_budget.rs),
    // held for the life of the stream.
    let Some(_slot) = crate::speedtest_budget::enter_stream(remote_addr.ip()) else {
        debug!(
            "Speed test stream from {} refused: stream limit",
            remote_addr
        );
        let _ = write_framed_json(
            &mut send,
            &json!({
                "error": "too_many_streams",
                "max": crate::speedtest_budget::STREAMS_PER_NETWORK
            }),
        )
        .await;
        let _ = send.shutdown().await;
        return;
    };
    if let Err(e) = run_speedtest_stream(&mut send, &mut recv, &*connection, remote_addr).await {
        debug!("Speed test stream error for {}: {}", remote_addr, e);
        let err_payload = json!({"error": "internal_error"});
        let _ = write_framed_json(&mut send, &err_payload).await;
        let _ = send.shutdown().await;
    }
}

async fn run_speedtest_stream<
    S: WtSession,
    W: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send,
>(
    send: &mut W,
    recv: &mut R,
    connection: &S,
    remote_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let command = tokio::time::timeout(COMMAND_TIMEOUT, read_framed_json(recv))
        .await
        .map_err(|_| format!("no command within {}s", COMMAND_TIMEOUT.as_secs()))??;

    match command.get("op").and_then(|v| v.as_str()) {
        Some("info") => handle_op_info(send).await?,
        Some("download") => handle_op_download(send, &command, remote_addr).await?,
        Some("upload") => handle_op_upload(send, recv, &command, remote_addr).await?,
        Some("geoip") => handle_op_geoip(send, remote_addr).await?,
        Some("traceroute") => handle_op_traceroute(send, connection, remote_addr).await?,
        Some("meter") => handle_op_meter(send, &command).await?,
        Some("transport") => handle_op_transport(send, connection).await?,
        Some(op) => {
            warn!("Unknown speedtest op '{}' from {}", op, remote_addr);
            write_framed_json(send, &json!({"error": "unknown_op", "op": op})).await?;
            send.shutdown().await?;
        }
        None => {
            warn!("Speedtest command missing 'op' from {}", remote_addr);
            write_framed_json(send, &json!({"error": "missing_op"})).await?;
            send.shutdown().await?;
        }
    }

    Ok(())
}

// ─── Operations ───────────────────────────────────────────────────────────

async fn handle_op_info<W: AsyncWrite + Unpin + Send>(
    send: &mut W,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server_name =
        std::env::var("SPEEDTEST_SERVER_NAME").unwrap_or_else(|_| "PQ Crypta".to_string());
    let location_id =
        std::env::var("SPEEDTEST_LOCATION_ID").unwrap_or_else(|_| "primary".to_string());
    let info = json!({
        "op": "info_result",
        "protocol": "speedtest/1",
        "server": server_name,
        "location_id": location_id,
        "version": env!("CARGO_PKG_VERSION"),
        "capabilities": {
            "download":        true,
            "upload":          true,
            "datagrams":       true,
            "traceroute":      true,
            "geoip":           true,
            "post_quantum_tls": true,
            "upload_meter":     true,
            "transport_stats":  true,
            "congestion_control": CONGESTION_CONTROL.get().copied(),
            "meter_bucket_ms":  crate::speedtest_meter::BUCKET_MS,
            "max_download_bytes": MAX_DOWNLOAD_BYTES,
            "max_upload_bytes":   MAX_UPLOAD_BYTES,
            "max_traceroute_hops": TRACEROUTE_MAX_HOPS,
            // What the page fits its QUIC upload pool under
            "streams_per_network": crate::speedtest_budget::STREAMS_PER_NETWORK,
            "upload_pool_sessions": crate::speedtest_budget::UPLOAD_POOL_SESSIONS,
            "upload_pool_streams_per_session":
                crate::speedtest_budget::UPLOAD_POOL_STREAMS_PER_SESSION,
        },
        "server_ts_ms": jiff::Timestamp::now().as_millisecond()
    });
    write_framed_json(send, &info).await?;
    send.shutdown().await?;
    Ok(())
}

/// The size an HTTP speed-test download asked for (`size=` or `bytes=`), 10 MB
/// by default; callers clamp it to [`MAX_DOWNLOAD_BYTES`].
pub fn download_size(query: Option<&str>) -> u64 {
    query
        .and_then(|q| {
            q.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                matches!(k, "size" | "bytes")
                    .then(|| v.parse::<u64>().ok())
                    .flatten()
            })
        })
        .unwrap_or(10 * 1024 * 1024)
}

/// The upload meter for a test id (see the module docs): what every stream and
/// request of that test delivered here, per bucket.
/// This session's QUIC counters as the server sees them (see "Transport" above).
async fn handle_op_transport<S: WtSession, W: AsyncWrite + Unpin + Send>(
    send: &mut W,
    connection: &S,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    write_framed_json(send, &transport_stats(connection.quic_connection())).await?;
    send.shutdown().await?;
    Ok(())
}

fn transport_stats(quic: &quinn::Connection) -> Value {
    let stats = quic.stats();
    let path = quic.path_stats(quinn::PathId::ZERO);
    json!({
        "op": "transport_result",
        "sent_bytes": stats.udp_tx.bytes,
        "sent_datagrams": stats.udp_tx.datagrams,
        "received_bytes": stats.udp_rx.bytes,
        "lost_packets": stats.lost_packets,
        "lost_bytes": stats.lost_bytes,
        "congestion_events": path.as_ref().map(|p| p.congestion_events),
        "rtt_ms": path.as_ref().map(|p| p.rtt.as_secs_f64() * 1000.0),
        "cwnd": path.as_ref().map(|p| p.cwnd),
        "max_udp_payload": path.as_ref().map(|p| p.current_mtu),
        "peer_max_udp_payload": quic.peer_max_udp_payload_size(),
        "congestion_control": CONGESTION_CONTROL.get().copied(),
    })
}

async fn handle_op_meter<W: AsyncWrite + Unpin + Send>(
    send: &mut W,
    command: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let reply = command
        .get("test")
        .and_then(|v| v.as_str())
        .and_then(crate::speedtest_meter::snapshot)
        .unwrap_or_else(|| json!({"error": "no_meter"}));
    write_framed_json(send, &reply).await?;
    send.shutdown().await?;
    Ok(())
}

async fn handle_op_download<W: AsyncWrite + Unpin + Send>(
    send: &mut W,
    command: &serde_json::Value,
    remote_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let requested = usize::try_from(
        command
            .get("bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(1_000_000)
            .min(MAX_DOWNLOAD_BYTES as u64),
    )
    .unwrap_or(MAX_DOWNLOAD_BYTES);

    // Client passes max_secs so the server timeout matches the client-side test duration.
    // This prevents server download tasks from running past the client's cancel point, which
    // would cause download and upload to compete on the same QUIC connection.
    // Default 10 s is used only for clients that don't send max_secs (backward compat).
    let max_secs = command
        .get("max_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(10)
        .clamp(1, 30);

    if requested == 0 || requested > MAX_DOWNLOAD_BYTES {
        send.write_all(&[0x01_u8]).await?;
        write_framed_json(
            send,
            &json!({"error": "invalid_bytes", "max": MAX_DOWNLOAD_BYTES}),
        )
        .await?;
        send.shutdown().await?;
        return Ok(());
    }

    // The first block of the allowance, so a download it cannot start is
    // refused before any byte; the rest is drawn as the bytes are sent.
    let mut allowance = match crate::speedtest_budget::reserve(
        remote_addr.ip(),
        crate::speedtest_budget::Direction::Download,
        (requested as u64).min(crate::speedtest_budget::DRAW_BLOCK),
    ) {
        Ok(reservation) => reservation,
        Err(refused) => {
            send.write_all(&[0x01_u8]).await?;
            write_framed_json(
                send,
                &json!({
                    "error": "budget_exhausted",
                    "retry_after_secs": refused.retry_after.as_secs().max(1)
                }),
            )
            .await?;
            send.shutdown().await?;
            return Ok(());
        }
    };

    info!("📥 Download: {} bytes → {}", requested, remote_addr);

    send.write_all(&[0x00_u8]).await?;

    let chunk = generate_chunk(DOWNLOAD_CHUNK);
    let mut remaining = requested;
    let started = Instant::now();
    // Hard timeout = client's test duration (max_secs) + 1 s grace period.
    // STOP_SENDING from the client often does not unblock a write() that is stalled on
    // QUIC flow-control backpressure, so without this the download task keeps running for
    // the full 10 s default even though the client moved on to upload at 5 s.
    // The extra second allows the connection's QUIC CWND / window to drain normally.
    let download_timeout = std::time::Duration::from_secs(max_secs + 1);

    let mut exhausted = false;
    let result = tokio::time::timeout(download_timeout, async {
        while remaining > 0 {
            let to_send = remaining.min(DOWNLOAD_CHUNK);
            // Each piece comes off the allowance before it is sent; a
            // download that spends it ends there, and the client's next
            // request is refused with the time to wait
            if allowance.draw(to_send as u64).is_err() {
                exhausted = true;
                break;
            }
            send.write_all(&chunk[..to_send]).await?;
            remaining -= to_send;
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await;

    if exhausted {
        info!(
            "Download for {} ended: the network's hourly allowance is spent",
            remote_addr
        );
    }
    match result {
        Ok(Ok(())) => {
            send.shutdown().await?;
        }
        Ok(Err(e)) => {
            // Client cancelled via STOP_SENDING — normal time-bounded termination
            debug!("Download stream ended early for {}: {}", remote_addr, e);
        }
        Err(_) => {
            info!(
                "Download timeout for {} after {}s",
                remote_addr,
                max_secs + 1
            );
        }
    }

    info!(
        "✅ Download done: {} bytes in {:.1}ms → {}",
        requested - remaining,
        started.elapsed().as_secs_f64() * 1000.0,
        remote_addr
    );
    Ok(())
}

#[expect(clippy::cast_precision_loss)]
async fn handle_op_upload<W: AsyncWrite + Unpin + Send, R: AsyncRead + Unpin + Send>(
    send: &mut W,
    recv: &mut R,
    command: &serde_json::Value,
    remote_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let declared = usize::try_from(
        command
            .get("bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(1_000_000)
            .min(MAX_UPLOAD_BYTES as u64),
    )
    .unwrap_or(MAX_UPLOAD_BYTES);

    if declared == 0 || declared > MAX_UPLOAD_BYTES {
        write_framed_json(
            send,
            &json!({"error": "invalid_bytes", "max": MAX_UPLOAD_BYTES}),
        )
        .await?;
        send.shutdown().await?;
        return Ok(());
    }

    // The first block of the allowance, so an upload it cannot start is
    // refused before any byte; the rest is drawn as the bytes arrive.
    let mut allowance = match crate::speedtest_budget::reserve(
        remote_addr.ip(),
        crate::speedtest_budget::Direction::Upload,
        (declared as u64).min(crate::speedtest_budget::DRAW_BLOCK),
    ) {
        Ok(reservation) => reservation,
        Err(refused) => {
            write_framed_json(
                send,
                &json!({
                    "error": "budget_exhausted",
                    "retry_after_secs": refused.retry_after.as_secs().max(1)
                }),
            )
            .await?;
            send.shutdown().await?;
            return Ok(());
        }
    };

    info!(
        "📤 Upload: expecting ~{} bytes from {}",
        declared, remote_addr
    );

    // Warmup: discard bytes received in the first 2 s (QUIC slow-start / CWND ramp-up).
    // steady_mbps is computed over the remaining window and is what the client displays.
    // throughput_mbps (overall average) is also reported for diagnostics.
    let warmup_dur = std::time::Duration::from_secs(2);
    let meter = command
        .get("test")
        .and_then(|v| v.as_str())
        .and_then(|id| crate::speedtest_meter::open_stream(id, normalise_ip(remote_addr.ip())));
    let mut start: Option<Instant> = None; // set on first data byte — excludes command-frame RTT
    let mut total_bytes: usize = 0;
    let mut post_warmup_bytes: usize = 0;
    let mut buf = vec![0u8; DOWNLOAD_CHUNK];
    let upload_timeout = UPLOAD_TIME_LIMIT;

    let mut exhausted: Option<std::time::Duration> = None;
    let read_result = tokio::time::timeout(upload_timeout, async {
        loop {
            match recv.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    // Each piece comes off the allowance as it arrives; an
                    // upload that spends it is read no further
                    if let Err(refused) = allowance.draw(n as u64) {
                        exhausted = Some(refused.retry_after);
                        break;
                    }
                    if start.is_none() {
                        start = Some(Instant::now()); // clock starts on first byte received
                    }
                    total_bytes += n;
                    if let Some(m) = &meter {
                        m.record(n);
                    }
                    // Count bytes that arrive after the warmup window has passed
                    if start.is_some_and(|s| s.elapsed() >= warmup_dur) {
                        post_warmup_bytes += n;
                    }
                    if total_bytes >= MAX_UPLOAD_BYTES {
                        break;
                    }
                }
                Ok(_) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })
    .await;

    // The stream has stopped receiving: the meter stops counting it as open.
    drop(meter);
    match read_result {
        Ok(Ok(())) => {}
        // The page closes its sessions when its time is up, and a stream
        // still open then ends this way: the upload's normal end
        Ok(Err(e)) if closed_by_peer(&e) => debug!(
            "Upload from {} ended: the client closed its session",
            remote_addr
        ),
        Ok(Err(e)) => error!("Upload read error from {}: {}", remote_addr, e),
        Err(_) => info!(
            "Upload timeout from {} (measured {} bytes)",
            remote_addr, total_bytes
        ),
    }

    let elapsed = start.map(|s| s.elapsed()).unwrap_or_default();
    let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let throughput_mbps = if elapsed.as_secs_f64() > 0.0 {
        (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0)
    } else {
        0.0
    };

    // Steady-state throughput: bytes received after the warmup period / (elapsed - warmup).
    // Falls back to throughput_mbps if the test was too short to produce a steady window.
    let steady_mbps = if elapsed > warmup_dur {
        let steady_secs = elapsed.saturating_sub(warmup_dur).as_secs_f64();
        if steady_secs >= 0.5 && post_warmup_bytes > 0 {
            (post_warmup_bytes as f64 * 8.0) / (steady_secs * 1_000_000.0)
        } else {
            throughput_mbps
        }
    } else {
        throughput_mbps
    };

    info!(
        "✅ Upload done: {} bytes in {}ms (avg {:.1} Mbps, steady {:.1} Mbps) from {}",
        total_bytes, duration_ms, throughput_mbps, steady_mbps, remote_addr
    );

    if let Some(retry_after) = exhausted {
        info!(
            "Upload from {} ended: the network's hourly allowance is spent",
            remote_addr
        );
        write_framed_json(
            send,
            &json!({
                "error": "budget_exhausted",
                "bytes_received": total_bytes,
                "retry_after_secs": retry_after.as_secs().max(1)
            }),
        )
        .await?;
        send.shutdown().await?;
        return Ok(());
    }

    write_framed_json(
        send,
        &json!({
            "op": "upload_result",
            "bytes_received":  total_bytes,
            "duration_ms":     duration_ms,
            "throughput_mbps": throughput_mbps,
            "steady_mbps":     steady_mbps,
            "server_ts_ms":    jiff::Timestamp::now().as_millisecond()
        }),
    )
    .await?;
    send.shutdown().await?;
    Ok(())
}

/// Whether a stream's read failed because the peer closed the connection (an
/// application or transport close, or a reset), rather than because it was
/// lost (an idle timeout, a protocol error on our side).
fn closed_by_peer(error: &std::io::Error) -> bool {
    use quinn::ConnectionError as Ce;
    let mut source: Option<&(dyn std::error::Error + 'static)> = error
        .get_ref()
        .map(|e| e as &(dyn std::error::Error + 'static));
    while let Some(e) = source {
        if let Some(read) = e.downcast_ref::<quinn::ReadError>() {
            return match read {
                quinn::ReadError::Reset(_) => true,
                quinn::ReadError::ConnectionLost(lost) => matches!(
                    lost,
                    Ce::ApplicationClosed(_) | Ce::ConnectionClosed(_) | Ce::Reset
                ),
                _ => false,
            };
        }
        if let Some(lost) = e.downcast_ref::<Ce>() {
            return matches!(
                lost,
                Ce::ApplicationClosed(_) | Ce::ConnectionClosed(_) | Ce::Reset
            );
        }
        source = e.source();
    }
    false
}

/// Return the client's GeoIP information (city, country, ASN) based on their
/// connecting IP address.
async fn handle_op_geoip<W: AsyncWrite + Unpin + Send>(
    send: &mut W,
    remote_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let ip = normalise_ip(remote_addr.ip());
    let geo = lookup_geoip(ip);
    let mut resp = geo_to_json(&ip.to_string(), &geo);
    resp["op"] = json!("geoip_result");
    write_framed_json(send, &resp).await?;
    send.shutdown().await?;
    Ok(())
}

/// Determine the server's own public-facing IP by reading the primary outbound
/// interface address. Returns `None` if the address cannot be determined.
async fn get_server_public_ip() -> Option<String> {
    // Try reading from /etc/pqcrypta/server-ip if available (fast path)
    if let Ok(s) = tokio::fs::read_to_string("/etc/pqcrypta/server-ip").await {
        let trimmed = s.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    // Fall back: the source address the kernel picks for a route to the
    // internet, read from a connected UDP socket. Connecting one sends
    // nothing; it only chooses the route. (This ran `ip route get` and parsed
    // its output, a process for every route analysis.)
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect("1.1.1.1:53").await.ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then(|| ip.to_string())
}

// ─── Multi-method traceroute helpers ─────────────────────────────────────

/// One hop result from a single mtr probe method.
struct MtrHopRaw {
    ttl: u32,
    ip: Option<String>,
    avg_rtt_ms: Option<f64>,
    best_rtt_ms: Option<f64>,
    worst_rtt_ms: Option<f64>,
    loss_pct: Option<f64>,
}

/// Merged hop from all probe methods at a given TTL.
#[derive(Default)]
struct MergedHop {
    ttl: u32,
    ip: Option<String>,
    avg_rtt_ms: Option<f64>,
    best_rtt_ms: Option<f64>,
    worst_rtt_ms: Option<f64>,
    loss_pct: Option<f64>,
    probe_methods: Vec<&'static str>,
    rtt_delta_ms: Option<f64>,
    congestion_suspect: bool,
}

/// Run one mtr probe toward `ip_str`.
/// `mode`: "icmp" | "udp" | "tcp"
async fn run_mtr_probe(ip_str: String, mode: &'static str, port: u16) -> Vec<MtrHopRaw> {
    let mut args: Vec<String> = vec![
        "--json".into(),
        "--no-dns".into(),
        "--report-cycles".into(),
        "1".into(), // 1 cycle is enough for path discovery; was 3 (3× slower)
        "--max-ttl".into(),
        "15".into(), // virtually all internet paths are ≤ 15 hops; was 20
        "--timeout".into(),
        "1".into(),
        // Wait 1 s, not mtr's default 5, for answers after the last probe: a
        // probe's own timeout is 1 s, so a later answer is one never counted.
        "--gracetime".into(),
        "1".into(),
    ];
    match mode {
        "udp" => {
            args.push("--udp".into());
            args.push("--port".into());
            args.push(port.to_string());
        }
        "tcp" => {
            args.push("--tcp".into());
            args.push("--port".into());
            args.push(port.to_string());
        }
        _ => {} // icmp: default, no extra flags
    }
    args.push(ip_str);

    let result = tokio::time::timeout(
        // One cycle takes the 1 s interval plus the 1 s grace (2.6 s measured
        // to a 14-hop path); this only bounds an mtr that does not return.
        std::time::Duration::from_secs(6),
        tokio::process::Command::new("/usr/bin/mtr")
            .args(&args)
            // Ended with the timeout: dropping the future would leave it running.
            .kill_on_drop(true)
            .output(),
    )
    .await;

    let mut hops: Vec<MtrHopRaw> = Vec::new();
    if let Ok(Ok(output)) = result {
        if let Ok(text) = std::str::from_utf8(&output.stdout) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(text) {
                if let Some(hubs) = val["report"]["hubs"].as_array() {
                    for hub in hubs {
                        let ttl = hub["count"]
                            .as_u64()
                            .and_then(|v| u32::try_from(v).ok())
                            .unwrap_or(0);
                        let host = hub["host"].as_str().unwrap_or("???");
                        let ip = if host == "???" {
                            None
                        } else {
                            Some(host.to_string())
                        };
                        let avg = hub["Avg"].as_f64();
                        let best = hub["Best"].as_f64();
                        let worst = hub["Wrst"].as_f64();
                        // mtr JSON field is literally "Loss%"
                        let loss = hub["Loss%"]
                            .as_f64()
                            .or_else(|| hub["Loss%"].as_str().and_then(|s| s.parse().ok()));
                        hops.push(MtrHopRaw {
                            ttl,
                            ip,
                            avg_rtt_ms: avg,
                            best_rtt_ms: best,
                            worst_rtt_ms: worst,
                            loss_pct: loss,
                        });
                    }
                }
            }
        }
    }
    hops
}

/// Re-compute RTT deltas and congestion suspects on a BTreeMap of hops.
/// Called after each probe method's results are merged in.
fn annotate_rtt_deltas(hops: &mut BTreeMap<u32, MergedHop>) {
    let mut prev_rtt: Option<f64> = None;
    for hop in hops.values_mut() {
        if let (Some(curr), Some(prev)) = (hop.avg_rtt_ms, prev_rtt) {
            let delta = curr - prev;
            hop.rtt_delta_ms = Some(delta);
            hop.congestion_suspect = delta > 20.0;
        }
        if hop.avg_rtt_ms.is_some() {
            prev_rtt = hop.avg_rtt_ms;
        }
    }
}

/// The path MTU toward the client, as QUIC's own path MTU discovery proved it.
///
/// This connection's DPLPMTUD (RFC 8899) proved the largest UDP payload the
/// client acknowledged; the UDP and IP headers are added. It needs no ICMP, which
/// the IONOS-hosted nodes never receive and many clients do not answer: the
/// ping search it replaces waited 2 s on each of seven sizes there (14 s with
/// nothing found). Also whether the search reached its ceiling (the lesser
/// of the client's `max_udp_payload_size` and
/// [`crate::config::QUIC_MAX_UDP_PAYLOAD_PROBED`]), when the path may carry more.
fn quic_path_mtu(quic: &quinn::Connection, client_ip: &IpAddr) -> Option<(u32, bool)> {
    let proved = quic.path_stats(quinn::PathId::ZERO)?.current_mtu;
    let ceiling = quic
        .peer_max_udp_payload_size()
        .min(u64::from(crate::config::QUIC_MAX_UDP_PAYLOAD_PROBED));
    let headers = if client_ip.is_ipv4() { 20 + 8 } else { 40 + 8 };
    Some((u32::from(proved) + headers, u64::from(proved) >= ceiling))
}

/// Run a server-side multi-method route analysis toward the client IP and stream frames back.
/// Sends: client GeoIP → merged hops (ICMP+UDP+TCP parallel) → server frame → done.
async fn handle_op_traceroute<S: WtSession, W: AsyncWrite + Unpin + Send>(
    send: &mut W,
    connection: &S,
    remote_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client_ip = normalise_ip(remote_addr.ip());

    // Always send the client GeoIP frame first so the UI can show origin even when
    // traceroute probing isn't possible (e.g. when the client is on the same LAN and
    // the QUIC endpoint sees a private/RFC-1918 source address).
    let client_geo = lookup_geoip(client_ip);
    let mut origin = geo_to_json(&client_ip.to_string(), &client_geo);
    origin["type"] = json!("client");
    write_framed_json(send, &origin).await?;

    if is_unsafe_for_traceroute(&client_ip) {
        write_framed_json(
            send,
            &json!({
                "type": "error",
                "error": "private_ip",
                "message": "Route analysis not available: server sees a private address for this connection"
            }),
        )
        .await?;
        send.shutdown().await?;
        return Ok(());
    }

    // One analysis at a time per network, spaced, and few on the server.
    let _analysis = match crate::speedtest_budget::start_analysis(client_ip) {
        Ok(slot) => slot,
        Err(refused) => {
            write_framed_json(
                send,
                &json!({
                    "type": "error",
                    "error": "busy",
                    "retry_after_secs": refused.retry_after.as_secs().max(1),
                    "message": "Route analysis is not available right now; try again shortly"
                }),
            )
            .await?;
            send.shutdown().await?;
            return Ok(());
        }
    };

    info!("🗺️  Multi-method traceroute → {} starting", client_ip);

    let ip_str = client_ip.to_string();

    // ── Spawn four concurrent probe methods ───────────────────────────────
    // UDP/4433 targets the live QUIC port: routers that silently drop ICMP or
    // UDP/53 probes often still generate TTL-exceeded ICMP for traffic toward
    // a port they've already seen in use, giving hop visibility others miss.
    let (tx, mut rx) = mpsc::channel::<(&'static str, Vec<MtrHopRaw>)>(5);
    for &(label, mode, port) in &[
        ("icmp", "icmp", 0u16),
        ("udp/53", "udp", 53),
        ("tcp/80", "tcp", 80),
        ("udp/4433", "udp", 4433),
    ] {
        let ip = ip_str.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            let hops = run_mtr_probe(ip, mode, port).await;
            let _ = tx2.send((label, hops)).await;
        });
    }
    drop(tx); // channel closes when all four tasks have sent

    // ── Receive method results and stream hops as each method completes ───
    let mut merged: BTreeMap<u32, MergedHop> = BTreeMap::new();
    let mut sent_ttls: HashSet<u32> = HashSet::new();
    let mut probe_methods_tried: Vec<&'static str> = Vec::new();

    while let Some((label, raw_hops)) = rx.recv().await {
        probe_methods_tried.push(label);

        // Merge this method's data into the shared hop map
        for raw in raw_hops {
            let entry = merged.entry(raw.ttl).or_insert_with(|| MergedHop {
                ttl: raw.ttl,
                ..Default::default()
            });
            let raw_had_ip = raw.ip.is_some();
            if entry.ip.is_none() {
                entry.ip = raw.ip;
            }
            match (entry.avg_rtt_ms, raw.avg_rtt_ms) {
                (None, Some(v)) => entry.avg_rtt_ms = Some(v),
                (Some(a), Some(b)) if b < a => entry.avg_rtt_ms = Some(b),
                _ => {}
            }
            match (entry.best_rtt_ms, raw.best_rtt_ms) {
                (None, Some(v)) => entry.best_rtt_ms = Some(v),
                (Some(a), Some(b)) if b < a => entry.best_rtt_ms = Some(b),
                _ => {}
            }
            match (entry.worst_rtt_ms, raw.worst_rtt_ms) {
                (None, Some(v)) => entry.worst_rtt_ms = Some(v),
                (Some(a), Some(b)) if b > a => entry.worst_rtt_ms = Some(b),
                _ => {}
            }
            if raw_had_ip && entry.loss_pct.is_none() {
                entry.loss_pct = raw.loss_pct;
            }
            if !entry.probe_methods.contains(&label) {
                entry.probe_methods.push(label);
            }
        }

        // Re-annotate RTT deltas with the updated merged set
        annotate_rtt_deltas(&mut merged);

        // Stream any newly-visible hops (not yet sent to client)
        for (&ttl, hop) in &merged {
            if hop.ip.is_none() || sent_ttls.contains(&ttl) {
                continue;
            }
            sent_ttls.insert(ttl);

            let ip_ref = hop.ip.as_deref().unwrap_or("");
            let mut frame = json!({
                "type":               "hop",
                "hop":                hop.ttl,
                "ip":                 ip_ref,
                "avg_rtt_ms":         hop.avg_rtt_ms,
                "best_rtt_ms":        hop.best_rtt_ms,
                "worst_rtt_ms":       hop.worst_rtt_ms,
                "loss_pct":           hop.loss_pct,
                "probe_methods":      hop.probe_methods,
                "rtt_delta_ms":       hop.rtt_delta_ms,
                "congestion_suspect": hop.congestion_suspect,
            });

            if let Ok(hop_ip) = ip_ref.parse::<IpAddr>() {
                if !is_unsafe_for_traceroute(&hop_ip) {
                    let geo = lookup_geoip(hop_ip);
                    frame["city"] = json!(geo.city);
                    frame["country"] = json!(geo.country);
                    frame["country_code"] = json!(geo.country_code);
                    frame["lat"] = json!(geo.lat);
                    frame["lon"] = json!(geo.lon);
                    frame["asn"] = json!(geo.asn);
                    frame["org"] = json!(geo.org);
                }
            }

            write_framed_json(send, &frame).await?;
        }
    }

    // Final counts
    let hop_count =
        u32::try_from(merged.values().filter(|h| h.ip.is_some()).count()).unwrap_or(u32::MAX);
    let hidden_count =
        u32::try_from(merged.values().filter(|h| h.ip.is_none()).count()).unwrap_or(u32::MAX);
    let congestion_count =
        u32::try_from(merged.values().filter(|h| h.congestion_suspect).count()).unwrap_or(u32::MAX);

    // ── Server terminal frame ─────────────────────────────────────────────
    let server_ip_str = get_server_public_ip().await;
    let server_geo = if let Some(ref s) = server_ip_str {
        s.parse::<IpAddr>().ok().map(lookup_geoip)
    } else {
        None
    };
    write_framed_json(
        send,
        &json!({
            "type":         "server",
            "ip":           server_ip_str,
            "city":         server_geo.as_ref().and_then(|g| g.city.as_deref()),
            "country":      server_geo.as_ref().and_then(|g| g.country.as_deref()),
            "country_code": server_geo.as_ref().and_then(|g| g.country_code.as_deref()),
            "org":          server_geo.as_ref().and_then(|g| g.org.as_deref()),
        }),
    )
    .await?;

    // ── Done frame ────────────────────────────────────────────────────────
    let path_mtu = quic_path_mtu(connection.quic_connection(), &client_ip);
    write_framed_json(
        send,
        &json!({
            "type":                "done",
            "total_hops":          hop_count,
            "hidden_hops":         hidden_count,
            "path_mtu_bytes":      path_mtu.map(|(bytes, _)| bytes),
            "path_mtu_at_least":   path_mtu.map(|(_, at_least)| at_least),
            "path_mtu_method":     "quic-dplpmtud",
            "congestion_hops":     congestion_count,
            "probe_methods_tried": probe_methods_tried,
        }),
    )
    .await?;

    info!(
        "🗺️  Traceroute done: {} visible, {} filtered, {} congestion suspects, MTU {:?}, methods {:?} → {}",
        hop_count, hidden_count, congestion_count, path_mtu, probe_methods_tried, client_ip
    );
    send.shutdown().await?;
    Ok(())
}

// ─── Frame I/O helpers ────────────────────────────────────────────────────

/// Read a length-prefixed JSON frame: `[4-byte BE u32][JSON bytes]`
async fn read_framed_json<R: AsyncRead + Unpin + Send>(
    recv: &mut R,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    let mut len_buf = [0u8; 4];
    read_exact(recv, &mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;

    if frame_len == 0 || frame_len > MAX_FRAME_BYTES {
        return Err(format!(
            "frame length {} out of range [1, {}]",
            frame_len, MAX_FRAME_BYTES
        )
        .into());
    }

    let mut body = vec![0u8; frame_len];
    read_exact(recv, &mut body).await?;

    Ok(serde_json::from_slice(&body)?)
}

/// Write a length-prefixed JSON frame: `[4-byte BE u32][JSON bytes]`
async fn write_framed_json<W: AsyncWrite + Unpin + Send>(
    send: &mut W,
    value: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bytes = serde_json::to_vec(value)?;
    let len = u32::try_from(bytes.len())
        .expect("frame too large")
        .to_be_bytes();
    send.write_all(&len).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

/// Read exactly `buf.len()` bytes from a WebTransport stream.
async fn read_exact<R: AsyncRead + Unpin + Send>(
    recv: &mut R,
    buf: &mut [u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut pos = 0;
    while pos < buf.len() {
        match recv.read(&mut buf[pos..]).await {
            Ok(0) => {
                return Err(format!("unexpected EOF after {} of {} bytes", pos, buf.len()).into())
            }
            Ok(n) => pos += n,
            Err(e) => return Err(format!("stream read error: {}", e).into()),
        }
    }
    Ok(())
}

// ─── Data generation ──────────────────────────────────────────────────────

/// Generate a pseudo-random chunk for download testing via xorshift64.
///
/// Avoids all-zeros to prevent ISP compression from inflating apparent speeds.
fn generate_chunk(size: usize) -> Vec<u8> {
    let mut data = vec![0u8; size];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in data.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let len = chunk.len();
        chunk.copy_from_slice(&bytes[..len]);
    }
    data
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use crate::wt_session::WtClosed;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A session that hands out its streams, then waits for ever, or says it
    /// is closed (`client_closes`)
    struct Session {
        streams: parking_lot::Mutex<Vec<(tokio::io::DuplexStream, tokio::io::DuplexStream)>>,
        client_closes: bool,
        closed: AtomicBool,
    }

    impl WtSession for Session {
        type Send = tokio::io::DuplexStream;
        type Recv = tokio::io::DuplexStream;
        async fn accept_bi(&self) -> Result<(Self::Send, Self::Recv), WtClosed> {
            let next = self.streams.lock().pop();
            match next {
                Some(stream) => Ok(stream),
                None if self.client_closes => Err(WtClosed("the client closed it".into())),
                None => std::future::pending().await,
            }
        }
        async fn accept_uni(&self) -> Result<Self::Recv, WtClosed> {
            std::future::pending().await
        }
        async fn open_uni(&self) -> Result<Self::Send, WtClosed> {
            std::future::pending().await
        }
        async fn open_bi(&self) -> Result<(Self::Send, Self::Recv), WtClosed> {
            std::future::pending().await
        }
        async fn receive_datagram(&self) -> Result<bytes::Bytes, WtClosed> {
            std::future::pending().await
        }
        fn send_datagram(&self, _payload: &[u8]) -> Result<(), WtClosed> {
            Ok(())
        }
        fn reset(&self, _send: &mut Self::Send, _code: u32) {}
        fn stop(_recv: &mut Self::Recv, _code: u32) {}
        fn set_priority(_send: &Self::Send, _priority: i32) {}
        fn close(&self, _code: u32, _reason: &str) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn quic_connection(&self) -> &quinn::Connection {
            unreachable!("no operation is run")
        }
    }

    /// A stream, the server's halves and the client's
    fn stream() -> (
        (tokio::io::DuplexStream, tokio::io::DuplexStream),
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
    ) {
        let (server_send, client_recv) = tokio::io::duplex(1 << 16);
        let (client_send, server_recv) = tokio::io::duplex(1 << 16);
        ((server_send, server_recv), client_send, client_recv)
    }

    /// A stream whose command does not come is answered and let go at the
    /// command's deadline, and a session the speed test ends is closed
    #[tokio::test(start_paused = true)]
    async fn a_silent_stream_is_let_go_and_an_idle_session_closed() {
        let (server, mut client_send, mut client_recv) = stream();
        let session = Arc::new(Session {
            streams: parking_lot::Mutex::new(vec![server]),
            client_closes: false,
            closed: AtomicBool::new(false),
        });
        // The length of a 64 KiB command, and none of it
        client_send
            .write_all(&65_536u32.to_be_bytes())
            .await
            .unwrap();
        let running = tokio::spawn(handle_speedtest_session(
            Arc::clone(&session),
            "198.51.100.20:4433".parse().unwrap(),
        ));
        let answer = tokio::time::timeout(COMMAND_TIMEOUT * 2, read_framed_json(&mut client_recv))
            .await
            .expect("answered by the command's deadline")
            .expect("a frame");
        assert_eq!(answer["error"], "internal_error");
        running.await.unwrap().unwrap();
        assert!(
            session.closed.load(Ordering::SeqCst),
            "closed at its idle time"
        );
    }

    /// A session's streams end with it
    #[tokio::test(start_paused = true)]
    async fn a_session_s_streams_end_with_it() {
        let (server, _client_send, _client_recv) = stream();
        let session = Arc::new(Session {
            streams: parking_lot::Mutex::new(vec![server]),
            client_closes: true,
            closed: AtomicBool::new(false),
        });
        handle_speedtest_session(Arc::clone(&session), "198.51.100.21:4433".parse().unwrap())
            .await
            .unwrap();
        for _ in 0..100 {
            if Arc::strong_count(&session) == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            Arc::strong_count(&session),
            1,
            "no stream holds the session"
        );
        assert!(
            !session.closed.load(Ordering::SeqCst),
            "the client closed it"
        );
    }
}
