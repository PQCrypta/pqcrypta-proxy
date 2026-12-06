// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What every listener holds a client connection to.
//!
//! How many may be open at once, in all and from one address; the socket
//! options that notice a peer that has gone; and the idle time after which a
//! connection with nothing in flight is closed.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;

/// `server.max_connections`; 0 for no limit.
static MAX_TOTAL: AtomicU32 = AtomicU32::new(0);
/// `security.max_connections_per_ip`; 0 for no limit.
static MAX_PER_ADDRESS: AtomicU32 = AtomicU32::new(0);
static OPEN: AtomicU64 = AtomicU64::new(0);
static PER_ADDRESS: LazyLock<DashMap<IpAddr, u32>> = LazyLock::new(DashMap::new);

/// Set the limits [`admit`] applies. Called at startup and after a reload.
pub fn configure(max_total: u32, max_per_address: u32) {
    MAX_TOTAL.store(max_total, Ordering::Relaxed);
    MAX_PER_ADDRESS.store(max_per_address, Ordering::Relaxed);
}

/// The network a client is counted as: an IPv4 address (an IPv4-mapped one
/// unwrapped), or the /64 an IPv6 address is in, which one client holds.
pub fn client_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & (!0u128 << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Client connections open now, on every listener.
pub fn open_connections() -> u64 {
    OPEN.load(Ordering::Relaxed)
}

/// One client connection's place under the limits, given back on drop.
#[derive(Debug)]
pub struct ConnectionSlot {
    /// The client network it is counted against ([`client_network`]); None
    /// when it is exempt.
    address: Option<IpAddr>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
        if let Some(address) = self.address {
            if let Some(mut count) = PER_ADDRESS.get_mut(&address) {
                *count = count.saturating_sub(1);
            }
            PER_ADDRESS.remove_if(&address, |_, count| *count == 0);
        }
    }
}

/// Take a place for one more connection from `address`.
///
/// `None` when memory is critically short ([`crate::memory_pressure`]), when
/// the proxy holds `server.max_connections` already, or when this client
/// holds `security.max_connections_per_ip`. A client is its network
/// ([`client_network`]): an IPv4 address, or the /64 an IPv6 address is in,
/// which one host holds whole and can take any address of. `exempt`
/// addresses (the operator's own, and a load balancer that connects for many
/// clients) are counted in the total alone, and are admitted however short
/// memory is.
pub fn admit(address: IpAddr, exempt: bool) -> Option<ConnectionSlot> {
    if crate::memory_pressure::refuses_connection(exempt) {
        return None;
    }
    let max_total = u64::from(MAX_TOTAL.load(Ordering::Relaxed));
    let taken = OPEN.fetch_add(1, Ordering::Relaxed);
    if max_total > 0 && taken >= max_total {
        OPEN.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    let max_per_address = MAX_PER_ADDRESS.load(Ordering::Relaxed);
    if exempt || max_per_address == 0 {
        return Some(ConnectionSlot { address: None });
    }
    let address = client_network(address);
    let within = {
        let mut count = PER_ADDRESS.entry(address).or_insert(0);
        if *count < max_per_address {
            *count += 1;
            true
        } else {
            false
        }
    };
    if within {
        Some(ConnectionSlot {
            address: Some(address),
        })
    } else {
        OPEN.fetch_sub(1, Ordering::Relaxed);
        None
    }
}

/// How long a silent TCP peer is given before it is probed, between probes,
/// and how many unanswered probes end the connection: a peer that went away
/// without closing is found in about a minute and a half.
const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_PROBES: u32 = 3;

/// The options every accepted client socket gets: Nagle off where configured,
/// keep-alive probes, and a bound on how long sent data may go unacknowledged.
pub fn tune_client_socket(stream: &tokio::net::TcpStream, nodelay: bool, unacked: Duration) {
    if nodelay {
        if let Err(e) = stream.set_nodelay(true) {
            tracing::debug!("TCP_NODELAY not set on a client socket: {}", e);
        }
    }
    let socket = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_TIME)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_PROBES);
    if let Err(e) = socket.set_tcp_keepalive(&keepalive) {
        tracing::debug!("keep-alive not set on a client socket: {}", e);
    }
    #[cfg(target_os = "linux")]
    if let Err(e) = socket.set_tcp_user_timeout(Some(unacked)) {
        tracing::debug!("TCP_USER_TIMEOUT not set on a client socket: {}", e);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = unacked;
}

/// Wait out an `accept()` failure that will fail again at once: with no
/// descriptors or memory left the call returns immediately, and a loop that
/// retried it at once would spin.
pub async fn after_accept_error(error: &std::io::Error) {
    #[cfg(unix)]
    let exhausted = matches!(
        error.raw_os_error(),
        Some(libc_codes::EMFILE | libc_codes::ENFILE | libc_codes::ENOBUFS | libc_codes::ENOMEM)
    );
    #[cfg(not(unix))]
    let exhausted = error.kind() == std::io::ErrorKind::OutOfMemory;
    if exhausted {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The errno values [`after_accept_error`] waits on (Linux and the BSDs agree
/// on these four).
#[cfg(unix)]
mod libc_codes {
    pub const ENOMEM: i32 = 12;
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;
    #[cfg(target_os = "linux")]
    pub const ENOBUFS: i32 = 105;
    #[cfg(not(target_os = "linux"))]
    pub const ENOBUFS: i32 = 55;
}

/// What one connection is doing: the exchanges in flight on it, and since
/// when it has had none. An exchange is in flight from its request's arrival
/// until its response body has been sent or dropped.
#[derive(Debug)]
pub struct Activity {
    /// The connection's place under the limits, where it is this one's to
    /// hold: given back when the last holder of the connection's activity
    /// goes, which a tunnel opened from one of its exchanges is
    _slot: Option<ConnectionSlot>,
    in_flight: AtomicUsize,
    idle_since: Mutex<Instant>,
    /// Whether any exchange has begun on the connection, and the wake-up for
    /// a wait on the first ([`Activity::first_exchange`])
    begun: std::sync::atomic::AtomicBool,
    first: tokio::sync::Notify,
}

impl Activity {
    pub fn new() -> Arc<Self> {
        Self::with_slot(None)
    }

    /// A connection's activity that holds its place under the limits.
    pub fn holding(slot: ConnectionSlot) -> Arc<Self> {
        Self::with_slot(Some(slot))
    }

    fn with_slot(slot: Option<ConnectionSlot>) -> Arc<Self> {
        Arc::new(Self {
            _slot: slot,
            in_flight: AtomicUsize::new(0),
            idle_since: Mutex::new(Instant::now()),
            begun: std::sync::atomic::AtomicBool::new(false),
            first: tokio::sync::Notify::new(),
        })
    }

    /// One exchange begins; it ends when the returned guard drops.
    pub fn begin(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if !self.begun.swap(true, Ordering::AcqRel) {
            self.first.notify_waiters();
        }
        InFlight(Arc::clone(self))
    }

    /// Whether any exchange has begun on the connection.
    pub fn has_begun(&self) -> bool {
        self.begun.load(Ordering::Acquire)
    }

    /// Resolves once the connection's first exchange has begun.
    pub async fn first_exchange(&self) {
        let notified = self.first.notified();
        tokio::pin!(notified);
        // Registered before the check, so a begin() between them still wakes it
        notified.as_mut().enable();
        if self.has_begun() {
            return;
        }
        notified.await;
    }

    /// How long the connection has had nothing in flight; `None` while
    /// something is.
    pub fn idle_for(&self) -> Option<Duration> {
        (self.in_flight.load(Ordering::Acquire) == 0).then(|| self.idle_since.lock().elapsed())
    }
}

/// One exchange in flight on a connection ([`Activity::begin`]).
#[derive(Debug)]
pub struct InFlight(Arc<Activity>);

/// A request's connection's activity (a request extension), for what goes on
/// past the exchange's answer.
#[derive(Clone)]
pub struct ConnectionActivity(pub Arc<Activity>);

/// A request's connection's place under the limits (a request extension),
/// where the connection's service holds it rather than its activity.
#[derive(Clone)]
pub struct HeldSlot(pub Arc<ConnectionSlot>);

/// What a tunnel opened from an exchange (a WebSocket) holds of its
/// connection until it ends.
///
/// An exchange in flight, so the connection is
/// not idle while the tunnel moves, and the connection's place under the
/// limits, which an HTTP/1.1 connection otherwise gives back once it is
/// upgraded and its service is dropped.
pub struct TunnelHold {
    _flight: Option<InFlight>,
    _slot: Option<Arc<ConnectionSlot>>,
}

impl TunnelHold {
    pub fn of(extensions: &http::Extensions) -> Self {
        Self {
            _flight: extensions
                .get::<ConnectionActivity>()
                .map(|activity| activity.0.begin()),
            _slot: extensions.get::<HeldSlot>().map(|held| Arc::clone(&held.0)),
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        // The time first: a reader that sees the count reach zero then finds
        // the moment it did.
        *self.0.idle_since.lock() = Instant::now();
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tunnel opened from an exchange keeps its connection busy and its
    /// place under the limits taken until the tunnel ends, after the
    /// connection's own holders have gone
    #[test]
    fn a_tunnel_holds_its_connection_until_it_ends() {
        let slot = admit("198.51.100.77".parse().unwrap(), true).expect("exempt");
        let activity = Activity::holding(slot);
        let mut extensions = http::Extensions::new();
        extensions.insert(ConnectionActivity(Arc::clone(&activity)));
        let held = Arc::new(admit("198.51.100.78".parse().unwrap(), true).expect("exempt"));
        extensions.insert(HeldSlot(Arc::clone(&held)));

        let hold = TunnelHold::of(&extensions);
        drop(extensions);
        assert!(activity.idle_for().is_none(), "the tunnel is in flight");
        let connection = Arc::downgrade(&activity);
        let service_slot = Arc::downgrade(&held);
        drop(activity);
        drop(held);
        assert!(
            connection.upgrade().is_some(),
            "the slot the activity owns is held"
        );
        assert!(
            service_slot.upgrade().is_some(),
            "the service's slot is held"
        );

        drop(hold);
        assert!(connection.upgrade().is_none());
        assert!(service_slot.upgrade().is_none());
    }

    #[test]
    fn a_connection_is_idle_only_with_nothing_in_flight() {
        let activity = Activity::new();
        assert!(activity.idle_for().is_some());
        let first = activity.begin();
        let second = activity.begin();
        assert!(activity.idle_for().is_none());
        drop(first);
        assert!(activity.idle_for().is_none());
        drop(second);
        let idle = activity.idle_for().expect("nothing in flight");
        assert!(idle < Duration::from_secs(1));
    }

    /// The limits are process-wide, so this is the one test that sets them.
    #[test]
    fn an_address_is_held_to_its_share_and_the_proxy_to_its_total() {
        let address: IpAddr = "203.0.113.50".parse().unwrap();
        let other: IpAddr = "203.0.113.51".parse().unwrap();
        configure(0, 2);
        let first = admit(address, false).expect("first");
        let second = admit(address, false).expect("second");
        assert!(admit(address, false).is_none(), "past its share");
        // An IPv4-mapped spelling is the same address
        assert!(admit("::ffff:203.0.113.50".parse().unwrap(), false).is_none());
        let elsewhere = admit(other, false).expect("another address has its own");
        let uncounted = admit(address, true).expect("an exempt connection is not counted");
        drop(first);
        let again = admit(address, false).expect("a place came back");
        drop((second, elsewhere, uncounted, again));
        assert!(PER_ADDRESS.get(&address).is_none(), "nothing left counted");

        // An IPv6 client is its /64: another address in it shares the place
        let host: IpAddr = "2001:db8:5:6::1".parse().unwrap();
        let neighbour: IpAddr = "2001:db8:5:6:ffff:1:2:3".parse().unwrap();
        let next_network: IpAddr = "2001:db8:5:7::1".parse().unwrap();
        let first = admit(host, false).expect("first");
        let second = admit(neighbour, false).expect("second, from the same /64");
        assert!(
            admit("2001:db8:5:6::99".parse().unwrap(), false).is_none(),
            "the /64 is full"
        );
        let other_network = admit(next_network, false).expect("the next /64 has its own");
        drop((first, second, other_network));
        assert!(
            PER_ADDRESS.get(&client_network(host)).is_none(),
            "nothing left counted"
        );
        assert!(PER_ADDRESS.get(&client_network(next_network)).is_none());

        let before = open_connections();
        configure(u32::try_from(before + 1).unwrap(), 0);
        let only = admit(address, false).expect("one place left");
        assert!(admit(other, false).is_none(), "the proxy is full");
        drop(only);
        assert!(admit(other, false).is_some());
        configure(0, 0);
    }
}
