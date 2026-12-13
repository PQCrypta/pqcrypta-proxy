// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! MASQUE CONNECT-IP (RFC 9484), held to `[masque]` as CONNECT-UDP is
//! (`connect_udp.rs`).
//!
//! A client asks with an extended CONNECT whose `:protocol` is `connect-ip`,
//! on the default template `/.well-known/masque/ip/{target}/{ipproto}/`
//! (section 3). The proxy answers 2xx with `Capsule-Protocol: ?1`, assigns the
//! session an address of each family it serves (ADDRESS_ASSIGN, section
//! 4.7.1), and advertises as routes exactly the destinations the session may
//! reach (ROUTE_ADVERTISEMENT, section 4.7.3). IP packets travel as HTTP
//! Datagrams with Context ID 0 (section 6).
//!
//! What a session reaches is what CONNECT-UDP reaches: the addresses and UDP
//! ports `masque.allowed_targets` lists, narrowed by the request's scope, and
//! a destination on this host or a private network only for the clients
//! `masque.private_target_clients` names. The allowlist is the whole safety
//! model, as it is for CONNECT-UDP: a caller cannot aim the tunnel at a
//! victim of its choosing.
//!
//! No TUN device, no privilege: each UDP flow a session opens leaves through
//! a socket of the proxy's own, and its replies are written back as IP
//! packets to the session's address. A packet the policy does not allow is a
//! forwarding error, answered with ICMP (section 7.2.1), not a protocol
//! violation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use ipnet::IpNet;
use percent_encoding::percent_decode_str;
use quinn::VarInt;
use quinn_proto::coding::{Decodable, Encodable};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{debug, info, trace};

use crate::config::MasqueConfig;

/// The extended CONNECT protocol token (RFC 9484 section 4.4)
pub const PROTOCOL: &str = "connect-ip";

const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;
/// The IPv6 minimum link MTU, which the tunnel must carry to offer IPv6
/// (section 7.2)
const IPV6_MIN_MTU: usize = 1280;
/// UDP flows one session holds open at once
const MAX_FLOWS: usize = 64;
/// ICMP errors one session is sent per second
const ICMP_PER_SECOND: u32 = 10;
/// Capsule bytes a session holds while reading one
const MAX_CAPSULE: usize = 64 * 1024;

/// What a request asks to reach (section 4.6)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `*`: any host the proxy allows
    Any,
    /// An address, or a prefix written `address%2Flength`
    Prefix(IpNet),
    /// A DNS name, which the proxy resolves before answering
    Host(String),
}

/// A request's scope: its target and IP protocol (`None`: `*`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub target: Target,
    pub ipproto: Option<u8>,
}

/// The scope of a request on the default template
/// `/.well-known/masque/ip/{target}/{ipproto}/` (section 3), or `None` where
/// the path is not on it or a value is malformed.
pub fn parse_scope(path: &str) -> Option<Scope> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let pos = segments
        .windows(3)
        .position(|w| w == [".well-known", "masque", "ip"])?;
    let target = percent_decode_str(segments.get(pos + 3)?)
        .decode_utf8()
        .ok()?;
    let ipproto = percent_decode_str(segments.get(pos + 4)?)
        .decode_utf8()
        .ok()?;
    if segments.len() > pos + 5 {
        return None;
    }
    let ipproto = match &*ipproto {
        "*" => None,
        p => Some(p.parse::<u8>().ok()?),
    };
    let target = if target == "*" {
        Target::Any
    } else if let Ok(net) = target.parse::<IpNet>() {
        // The bits the prefix length does not cover MUST be zero (4.6)
        if net.trunc() != net {
            return None;
        }
        Target::Prefix(net)
    } else if let Ok(ip) = target.parse::<IpAddr>() {
        Target::Prefix(IpNet::from(ip))
    } else if is_host_name(&target) {
        Target::Host(target.to_ascii_lowercase())
    } else {
        return None;
    };
    Some(Scope { target, ipproto })
}

fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// One destination a session may send to: an address, and the UDP ports
/// open on it (`None`: every port)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub ip: IpAddr,
    pub ports: Option<BTreeSet<u16>>,
}

impl Destination {
    fn admits(&self, port: u16) -> bool {
        self.ports.as_ref().is_none_or(|p| p.contains(&port))
    }
}

/// Why a request is refused before a session opens
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Nothing the request asks for is allowed for this client
    Scope,
    /// The request names an IP protocol other than UDP, the only one relayed
    Protocol,
    /// The request's host name did not resolve (section 4.1)
    Dns,
}

impl Refusal {
    pub fn status(self) -> http::StatusCode {
        match self {
            Self::Scope | Self::Protocol => http::StatusCode::FORBIDDEN,
            Self::Dns => http::StatusCode::BAD_GATEWAY,
        }
    }

    /// The Proxy-Status the refusal carries (RFC 9209)
    pub fn proxy_status(self) -> &'static str {
        match self {
            Self::Scope | Self::Protocol => "pqcrypta-proxy; error=destination_ip_prohibited",
            Self::Dns => "pqcrypta-proxy; error=dns_error",
        }
    }
}

/// The destinations of `masque.allowed_targets` the request's scope selects
/// for `client`, each an address with the UDP ports open on it.
pub async fn destinations(
    masque: &MasqueConfig,
    scope: &Scope,
    client: IpAddr,
) -> Result<Vec<Destination>, Refusal> {
    if scope.ipproto.is_some_and(|p| p != UDP) {
        return Err(Refusal::Protocol);
    }
    // A host name target: the addresses it resolves to (section 4.1)
    let named: Option<BTreeSet<IpAddr>> = match &scope.target {
        Target::Host(name) => {
            let found: BTreeSet<IpAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await
                .map_err(|_| Refusal::Dns)?
                .map(|a| a.ip().to_canonical())
                .collect();
            if found.is_empty() {
                return Err(Refusal::Dns);
            }
            Some(found)
        }
        _ => None,
    };
    let mut allowed: BTreeMap<IpAddr, Option<BTreeSet<u16>>> = BTreeMap::new();
    let mut resolved: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for entry in &masque.allowed_targets {
        let Some((host, port)) = MasqueConfig::split_target(entry) else {
            continue;
        };
        // An address range is what a route names: "any host" has none
        if host == "*" || host.is_empty() {
            continue;
        }
        let port = match port {
            "*" => None,
            p => match p.parse::<u16>() {
                Ok(p) if p != 0 => Some(p),
                _ => continue,
            },
        };
        let ips = match resolved.get(host) {
            Some(ips) => ips.clone(),
            None => {
                let ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
                    Ok(ip) => vec![ip],
                    Err(_) => tokio::net::lookup_host((host, 0))
                        .await
                        .map(|a| a.map(|s| s.ip().to_canonical()).collect())
                        .unwrap_or_default(),
                };
                resolved.insert(host.to_string(), ips.clone());
                ips
            }
        };
        for ip in ips {
            let selected = match &scope.target {
                Target::Any => true,
                Target::Prefix(net) => net.contains(&ip),
                Target::Host(_) => named.as_ref().is_some_and(|n| n.contains(&ip)),
            };
            if !selected || !masque.is_client_allowed(client, ip) {
                continue;
            }
            let ports = allowed.entry(ip).or_insert_with(|| Some(BTreeSet::new()));
            match port {
                // Every port: nothing narrows it again
                None => *ports = None,
                Some(p) => {
                    if let Some(set) = ports.as_mut() {
                        set.insert(p);
                    }
                }
            }
        }
    }
    if allowed.is_empty() {
        return Err(Refusal::Scope);
    }
    Ok(allowed
        .into_iter()
        .map(|(ip, ports)| Destination { ip, ports })
        .collect())
}

/// The addresses a session is assigned: one IPv4 address, and an IPv6 one
/// where the connection carries IPv6's minimum MTU
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assigned {
    pub v4: Ipv4Addr,
    pub v6: Option<Ipv6Addr>,
}

/// This process's IPv6 unique local prefix (RFC 4193): fd00::/8 and a
/// random 40-bit global ID, subnet 0
static ULA: LazyLock<[u8; 8]> = LazyLock::new(|| {
    let id: [u8; 5] = crate::secure_random::bytes();
    [0xfd, id[0], id[1], id[2], id[3], id[4], 0, 0]
});
static NEXT_SESSION: AtomicU32 = AtomicU32::new(0);

/// The addresses of a new session: an IPv4 address of the shared address
/// space (RFC 6598, 100.64.0.0/10) and an IPv6 one of this process's unique
/// local prefix, each session its own
pub fn assign(ipv6: bool) -> Assigned {
    let n = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    // 100.64.0.1 to 100.127.255.254
    let v4 = u32::from(Ipv4Addr::new(100, 64, 0, 0)) + 1 + n % ((1 << 22) - 2);
    let v6 = ipv6.then(|| {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&*ULA);
        b[8..].copy_from_slice(&(u64::from(n) + 1).to_be_bytes());
        Ipv6Addr::from(b)
    });
    Assigned {
        v4: Ipv4Addr::from(v4),
        v6,
    }
}

fn put_varint(out: &mut BytesMut, v: u64) {
    VarInt::from_u64(v)
        .expect("a capsule value fits in 62 bits")
        .encode(out);
}

/// A capsule (RFC 9297 section 3.2): its type, its length, its value
pub fn capsule(kind: u64, value: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(value.len() + 16);
    put_varint(&mut out, kind);
    put_varint(&mut out, value.len() as u64);
    out.put_slice(value);
    out.freeze()
}

fn ip_version(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        4
    } else {
        6
    }
}

fn put_ip(out: &mut BytesMut, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            out.put_u8(4);
            out.put_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.put_u8(6);
            out.put_slice(&v6.octets());
        }
    }
}

/// An ADDRESS_ASSIGN capsule (section 4.7.1) of `(request id, address,
/// prefix length)` entries: the full list the receiver now holds
pub fn address_assign(entries: &[(u64, IpAddr, u8)]) -> Bytes {
    let mut value = BytesMut::new();
    for &(request_id, ip, prefix) in entries {
        put_varint(&mut value, request_id);
        put_ip(&mut value, ip);
        value.put_u8(prefix);
    }
    capsule(CAPSULE_ADDRESS_ASSIGN, &value)
}

/// A ROUTE_ADVERTISEMENT capsule (section 4.7.3) of the session's destinations.
///
/// Each is a single-address UDP range, in the order the section requires: IP
/// version, then IP protocol, then address, none overlapping.
pub fn route_advertisement(destinations: &[Destination]) -> Bytes {
    let mut ips: Vec<IpAddr> = destinations.iter().map(|d| d.ip).collect();
    ips.sort_by_key(|ip| (u8::from(ip.is_ipv6()), *ip));
    ips.dedup();
    let mut value = BytesMut::new();
    for ip in ips {
        put_ip(&mut value, ip);
        // End address: the same address, inclusive
        match ip {
            IpAddr::V4(v4) => value.put_slice(&v4.octets()),
            IpAddr::V6(v6) => value.put_slice(&v6.octets()),
        }
        value.put_u8(UDP);
    }
    capsule(CAPSULE_ROUTE_ADVERTISEMENT, &value)
}

/// A capsule longer than a session holds, or whose header cannot be read
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapsuleTooLong;

impl std::fmt::Display for CapsuleTooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a capsule longer than {MAX_CAPSULE} bytes")
    }
}

impl std::error::Error for CapsuleTooLong {}

/// Capsules read from a request stream's data, as it arrives
#[derive(Default)]
pub struct CapsuleReader {
    buf: BytesMut,
}

impl CapsuleReader {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next whole capsule, `Ok(None)` until one has arrived, or `Err`
    /// for a capsule longer than a session holds
    pub fn next_capsule(&mut self) -> Result<Option<(u64, Bytes)>, CapsuleTooLong> {
        let mut view = &self.buf[..];
        let before = view.len();
        let (Ok(kind), Ok(len)) = (VarInt::decode(&mut view), VarInt::decode(&mut view)) else {
            return if self.buf.len() > 16 {
                Err(CapsuleTooLong)
            } else {
                Ok(None)
            };
        };
        let len = usize::try_from(len.into_inner()).map_err(|_| CapsuleTooLong)?;
        if len > MAX_CAPSULE {
            return Err(CapsuleTooLong);
        }
        let header = before - view.len();
        if self.buf.len() < header + len {
            return Ok(None);
        }
        let mut whole = self.buf.split_to(header + len);
        Ok(Some((kind.into_inner(), whole.split_off(header).freeze())))
    }
}

/// The requests of an ADDRESS_REQUEST capsule (section 4.7.2): each its
/// request ID and IP version. `None` for a malformed one, or one with no
/// request, or with a request ID of zero
pub fn address_requests(mut value: &[u8]) -> Option<Vec<(u64, u8)>> {
    let mut out = Vec::new();
    while !value.is_empty() {
        let id = VarInt::decode(&mut value).ok()?.into_inner();
        let (&version, rest) = value.split_first()?;
        let len = match version {
            4 => 4,
            6 => 16,
            _ => return None,
        };
        // address and prefix length
        let rest = rest.get(len + 1..)?;
        if id == 0 {
            return None;
        }
        out.push((id, version));
        value = rest;
    }
    (!out.is_empty()).then_some(out)
}

/// The packet a session's client sent, judged
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// Relay its UDP payload to `to`, from the client's port `from_port`
    Forward {
        to: SocketAddr,
        from_port: u16,
        payload: &'a [u8],
    },
    /// Answer with this ICMP error (a forwarding error, section 7.2.1)
    Icmp(Bytes),
    /// Drop it without a word (a malformed packet, or one ICMP must not
    /// answer)
    Drop(&'static str),
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &b in *part {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // Folded above: the sum fits 16 bits
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

/// The pseudo-header a UDP or ICMPv6 checksum covers (RFC 768, RFC 8200
/// section 8.1); `None` for a length the header cannot state
fn pseudo_header(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> Option<Vec<u8>> {
    let mut p = Vec::with_capacity(40);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            p.extend_from_slice(&s.octets());
            p.extend_from_slice(&d.octets());
            p.push(0);
            p.push(proto);
            p.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
        }
        (s, d) => {
            p.extend_from_slice(&as_v6(s).octets());
            p.extend_from_slice(&as_v6(d).octets());
            p.extend_from_slice(&u32::try_from(len).ok()?.to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, proto]);
        }
    }
    Some(p)
}

fn as_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V6(v) => v,
        IpAddr::V4(v) => v.to_ipv6_mapped(),
    }
}

/// An IP packet from `src` to `dst` carrying `payload` of protocol `proto`.
///
/// The payload is a UDP or ICMP message whose checksum is already set: IPv4
/// with its header checksum and Don't Fragment, or IPv6; TTL or hop limit
/// 64. `None` for a payload too long for one packet.
fn ip_packet(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> Option<Bytes> {
    if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) {
        let mut h = [0u8; 20];
        h[0] = 0x45;
        h[2..4].copy_from_slice(&u16::try_from(20 + payload.len()).ok()?.to_be_bytes());
        h[6] = 0x40; // Don't Fragment
        h[8] = 64;
        h[9] = proto;
        h[12..16].copy_from_slice(&s.octets());
        h[16..20].copy_from_slice(&d.octets());
        let c = checksum(&[&h]);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        let mut out = BytesMut::with_capacity(20 + payload.len());
        out.put_slice(&h);
        out.put_slice(payload);
        return Some(out.freeze());
    }
    let len = u16::try_from(payload.len()).ok()?;
    let mut out = BytesMut::with_capacity(40 + payload.len());
    out.put_u32(0x6000_0000);
    out.put_u16(len);
    out.put_u8(proto);
    out.put_u8(64);
    out.put_slice(&as_v6(src).octets());
    out.put_slice(&as_v6(dst).octets());
    out.put_slice(payload);
    Some(out.freeze())
}

/// A UDP datagram from `src` to `dst` as an IP packet, its UDP checksum set;
/// `None` for a payload too long for one
pub fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Bytes> {
    let len = 8 + payload.len();
    let mut udp = Vec::with_capacity(len);
    udp.extend_from_slice(&src.port().to_be_bytes());
    udp.extend_from_slice(&dst.port().to_be_bytes());
    udp.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut c = checksum(&[&pseudo_header(src.ip(), dst.ip(), UDP, len)?, &udp]);
    // A computed zero is sent as all ones (RFC 768; mandatory in IPv6)
    if c == 0 {
        c = 0xffff;
    }
    udp[6..8].copy_from_slice(&c.to_be_bytes());
    ip_packet(src.ip(), dst.ip(), UDP, &udp)
}

/// An ICMP or ICMPv6 error about `original`, a packet the client sent.
///
/// It goes from the address the packet was sent to back to its source,
/// quoting as much of the original as the error may (RFC 1812 4.3.2.3, RFC
/// 4443 2.4).
fn icmp_error(original: &[u8], src: IpAddr, dst: IpAddr, kind: u8, code: u8) -> Option<Bytes> {
    let v6 = dst.is_ipv6();
    let quote = original.len().min(if v6 { IPV6_MIN_MTU - 48 } else { 548 });
    let mut msg = Vec::with_capacity(8 + quote);
    msg.push(kind);
    msg.push(code);
    msg.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    msg.extend_from_slice(&original[..quote]);
    let c = if v6 {
        checksum(&[&pseudo_header(src, dst, ICMPV6, msg.len())?, &msg])
    } else {
        checksum(&[&msg])
    };
    msg[2..4].copy_from_slice(&c.to_be_bytes());
    ip_packet(src, dst, if v6 { ICMPV6 } else { ICMP }, &msg)
}

/// Judge a packet the client sent.
///
/// Its source must be the session's address, its protocol UDP, its
/// destination address and port allowed, and it must not be a fragment; a
/// TTL or hop limit of 1 or less has expired.
pub fn judge<'a>(
    packet: &'a [u8],
    assigned: &Assigned,
    destinations: &[Destination],
) -> Verdict<'a> {
    let Some(&first) = packet.first() else {
        return Verdict::Drop("empty");
    };
    let (src, dst, proto, ttl, l4): (IpAddr, IpAddr, u8, u8, &[u8]) = match first >> 4 {
        4 => {
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return Verdict::Drop("short IPv4 header");
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total < ihl || total > packet.len() {
                return Verdict::Drop("IPv4 length");
            }
            if checksum(&[&packet[..ihl]]) != 0 {
                return Verdict::Drop("IPv4 header checksum");
            }
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if frag & 0x3fff != 0 {
                return Verdict::Drop("fragment");
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            (
                src.into(),
                dst.into(),
                packet[9],
                packet[8],
                &packet[ihl..total],
            )
        }
        6 => {
            if packet.len() < 40 {
                return Verdict::Drop("short IPv6 header");
            }
            let len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if 40 + len > packet.len() {
                return Verdict::Drop("IPv6 length");
            }
            let mut s = [0u8; 16];
            s.copy_from_slice(&packet[8..24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&packet[24..40]);
            (
                Ipv6Addr::from(s).into(),
                Ipv6Addr::from(d).into(),
                packet[6],
                packet[7],
                &packet[40..40 + len],
            )
        }
        _ => return Verdict::Drop("not IP"),
    };
    // ICMP is never answered with ICMP, and the session sends none out
    if proto == ICMP || proto == ICMPV6 {
        return Verdict::Drop("ICMP");
    }
    let assigned_src = match src {
        IpAddr::V4(v4) => v4 == assigned.v4,
        IpAddr::V6(v6) => assigned.v6 == Some(v6),
    };
    // Source address validation (BCP 38): a packet from an address the
    // session was not assigned is not its own, and is answered to nobody
    if !assigned_src {
        return Verdict::Drop("source not assigned");
    }
    // Destination Unreachable, administratively prohibited: ICMP 3/13,
    // ICMPv6 1/1. Time Exceeded in transit: ICMP 11/0, ICMPv6 3/0.
    let answer =
        |error: Option<Bytes>| error.map_or(Verdict::Drop("ICMP error too long"), Verdict::Icmp);
    let prohibited = || match dst {
        IpAddr::V4(_) => answer(icmp_error(packet, dst, src, 3, 13)),
        IpAddr::V6(_) => answer(icmp_error(packet, dst, src, 1, 1)),
    };
    if ttl <= 1 {
        return match dst {
            IpAddr::V4(_) => answer(icmp_error(packet, dst, src, 11, 0)),
            IpAddr::V6(_) => answer(icmp_error(packet, dst, src, 3, 0)),
        };
    }
    if proto != UDP {
        return prohibited();
    }
    if l4.len() < 8 {
        return Verdict::Drop("short UDP header");
    }
    let from_port = u16::from_be_bytes([l4[0], l4[1]]);
    let to_port = u16::from_be_bytes([l4[2], l4[3]]);
    let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
    if udp_len < 8 || udp_len > l4.len() {
        return Verdict::Drop("UDP length");
    }
    let allowed = destinations
        .iter()
        .any(|d| d.ip == dst && d.admits(to_port));
    if !allowed || to_port == 0 {
        return prohibited();
    }
    Verdict::Forward {
        to: SocketAddr::new(dst, to_port),
        from_port,
        payload: &l4[8..udp_len],
    }
}

/// Where a session's datagrams go: the QUIC connection, or a test's channel
pub trait DatagramSink: Send + Sync + 'static {
    /// The largest datagram the connection carries now, if it carries any
    fn max_datagram_size(&self) -> Option<usize>;
    /// Send one; false once the connection cannot
    fn send_datagram(&self, datagram: Bytes) -> bool;
}

impl DatagramSink for quinn::Connection {
    fn max_datagram_size(&self) -> Option<usize> {
        quinn::Connection::max_datagram_size(self)
    }

    fn send_datagram(&self, datagram: Bytes) -> bool {
        quinn::Connection::send_datagram(self, datagram).is_ok()
    }
}

/// A session's way to its client: datagrams, and the request stream's data
/// in each direction (`stream_in` closing is the stream's end)
pub struct SessionIo<D: DatagramSink> {
    pub datagrams: Arc<D>,
    pub datagrams_in: mpsc::Receiver<Bytes>,
    pub stream_in: mpsc::Receiver<Bytes>,
    pub stream_out: mpsc::Sender<Bytes>,
}

/// Whether a connection whose datagrams are at most `max` bytes carries
/// IPv6's minimum MTU in a session's datagrams (section 7.2)
pub fn carries_ipv6(max: Option<usize>, quarter_id: u64) -> bool {
    max.is_some_and(|m| m >= prefix(quarter_id).len() + IPV6_MIN_MTU)
}

/// The Quarter Stream ID and Context ID 0 every datagram of a session starts
/// with (RFC 9297 section 2.1, RFC 9484 section 6)
fn prefix(quarter_id: u64) -> Bytes {
    let mut p = BytesMut::new();
    put_varint(&mut p, quarter_id);
    put_varint(&mut p, 0);
    p.freeze()
}

struct Flow {
    socket: Arc<UdpSocket>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Flow {
    /// A flow's replies end with the session that opened it
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Run a CONNECT-IP session until it is idle for `idle`, its client ends
/// the request stream, or the connection goes: send the session's addresses
/// and routes, answer its address requests, and relay its UDP.
pub async fn run_session<D: DatagramSink>(
    io: SessionIo<D>,
    quarter_id: u64,
    assigned: Assigned,
    destinations: Vec<Destination>,
    idle: Duration,
) {
    let SessionIo {
        datagrams,
        mut datagrams_in,
        mut stream_in,
        stream_out,
    } = io;
    let prefix = prefix(quarter_id);
    let born = Instant::now();
    let since_born = move || u64::try_from(born.elapsed().as_millis()).unwrap_or(u64::MAX);
    let last_active = Arc::new(AtomicU64::new(0));

    // The addresses this session holds, each with the request it answered
    // (0: none), as every ADDRESS_ASSIGN must list them all
    let mut held: Vec<(u64, IpAddr, u8)> = vec![(0, IpAddr::V4(assigned.v4), 32)];
    if let Some(v6) = assigned.v6 {
        held.push((0, IpAddr::V6(v6), 128));
    }
    if stream_out.send(address_assign(&held)).await.is_err()
        || stream_out
            .send(route_advertisement(&destinations))
            .await
            .is_err()
    {
        return;
    }
    info!(
        "CONNECT-IP session qsid={} assigned {}{} with {} route(s)",
        quarter_id,
        assigned.v4,
        assigned.v6.map(|v| format!(" and {v}")).unwrap_or_default(),
        destinations.len()
    );

    // The request stream: address requests answered, other capsules skipped
    // (RFC 9297 section 3.2); its end ends the session
    let capsules = {
        let stream_out = stream_out.clone();
        let mut held = held.clone();
        async move {
            let mut reader = CapsuleReader::default();
            while let Some(data) = stream_in.recv().await {
                reader.push(&data);
                loop {
                    match reader.next_capsule() {
                        Ok(Some((CAPSULE_ADDRESS_REQUEST, value))) => {
                            let Some(requests) = address_requests(&value) else {
                                debug!("CONNECT-IP qsid={}: malformed ADDRESS_REQUEST", quarter_id);
                                return;
                            };
                            let mut refused = Vec::new();
                            for (id, version) in requests {
                                match held
                                    .iter_mut()
                                    .find(|(_, ip, _)| ip_version(*ip) == version)
                                {
                                    Some(entry) => entry.0 = id,
                                    // Not served: all-zero, the full prefix
                                    // length, in this answer only (4.7.2)
                                    None => refused.push(if version == 4 {
                                        (id, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32)
                                    } else {
                                        (id, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128)
                                    }),
                                }
                            }
                            let mut answer = held.clone();
                            answer.extend(refused);
                            if stream_out.send(address_assign(&answer)).await.is_err() {
                                return;
                            }
                        }
                        Ok(Some((kind, _))) => {
                            trace!(
                                "CONNECT-IP qsid={}: capsule {:#x} skipped",
                                quarter_id,
                                kind
                            );
                        }
                        Ok(None) => break,
                        Err(CapsuleTooLong) => {
                            debug!("CONNECT-IP qsid={}: oversized capsule", quarter_id);
                            return;
                        }
                    }
                }
            }
        }
    };

    // The client's packets: judged, relayed, or answered with ICMP
    let relay = {
        let datagrams = datagrams.clone();
        let prefix = prefix.clone();
        let last_active = last_active.clone();
        async move {
            let mut flows: HashMap<(SocketAddr, u16), Flow> = HashMap::new();
            let mut icmp_window = (Instant::now(), 0u32);
            while let Some(mut datagram) = datagrams_in.recv().await {
                // Context 0 carries an IP packet; any other is dropped (6)
                match VarInt::decode(&mut datagram) {
                    Ok(ctx) if ctx.into_inner() == 0 => {}
                    _ => continue,
                }
                last_active.store(since_born(), Ordering::Relaxed);
                match judge(&datagram, &assigned, &destinations) {
                    Verdict::Forward {
                        to,
                        from_port,
                        payload,
                    } => {
                        let key = (to, from_port);
                        if !flows.contains_key(&key) {
                            flows.retain(|_, f| !f.task.is_finished());
                            if flows.len() >= MAX_FLOWS {
                                trace!("CONNECT-IP qsid={}: flow limit", quarter_id);
                                continue;
                            }
                            let bind: SocketAddr = match to {
                                SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
                                SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
                            };
                            let socket = match UdpSocket::bind(bind).await {
                                Ok(s) => s,
                                Err(e) => {
                                    debug!("CONNECT-IP qsid={}: no socket: {}", quarter_id, e);
                                    continue;
                                }
                            };
                            if socket.connect(to).await.is_err() {
                                continue;
                            }
                            let socket = Arc::new(socket);
                            let client = SocketAddr::new(
                                match to {
                                    SocketAddr::V4(_) => IpAddr::V4(assigned.v4),
                                    SocketAddr::V6(_) => match assigned.v6 {
                                        Some(v6) => IpAddr::V6(v6),
                                        None => continue,
                                    },
                                },
                                from_port,
                            );
                            let task = tokio::spawn(replies(
                                socket.clone(),
                                datagrams.clone(),
                                prefix.clone(),
                                to,
                                client,
                                last_active.clone(),
                                since_born,
                            ));
                            flows.insert(key, Flow { socket, task });
                        }
                        if let Some(flow) = flows.get(&key) {
                            let _ = flow.socket.send(payload).await;
                        }
                    }
                    Verdict::Icmp(error) => {
                        let (start, sent) = &mut icmp_window;
                        if start.elapsed() >= Duration::from_secs(1) {
                            *start = Instant::now();
                            *sent = 0;
                        }
                        if *sent < ICMP_PER_SECOND {
                            *sent += 1;
                            let mut out = BytesMut::with_capacity(prefix.len() + error.len());
                            out.put_slice(&prefix);
                            out.put_slice(&error);
                            if !datagrams.send_datagram(out.freeze()) {
                                break;
                            }
                        }
                    }
                    Verdict::Drop(why) => {
                        trace!("CONNECT-IP qsid={}: packet dropped ({})", quarter_id, why);
                    }
                }
            }
        }
    };

    // Idle in both directions for `idle`: the session ends
    let watchdog = {
        let last_active = last_active.clone();
        async move {
            loop {
                let quiet = Duration::from_millis(
                    since_born().saturating_sub(last_active.load(Ordering::Relaxed)),
                );
                if quiet >= idle {
                    return;
                }
                tokio::time::sleep(idle.saturating_sub(quiet)).await;
            }
        }
    };

    tokio::select! {
        () = capsules => debug!("CONNECT-IP qsid={}: request stream ended", quarter_id),
        () = relay => debug!("CONNECT-IP qsid={}: datagrams ended", quarter_id),
        () = watchdog => debug!("CONNECT-IP qsid={}: idle", quarter_id),
    }
    info!("CONNECT-IP session closed: qsid={}", quarter_id);
}

/// A flow's replies, written back to the client as IP packets from the
/// destination; one that does not fit a datagram is dropped
async fn replies<D: DatagramSink>(
    socket: Arc<UdpSocket>,
    datagrams: Arc<D>,
    prefix: Bytes,
    from: SocketAddr,
    to: SocketAddr,
    last_active: Arc<AtomicU64>,
    since_born: impl Fn() -> u64 + Send + 'static,
) {
    let mut buf = vec![0u8; 65535];
    while let Ok(n) = socket.recv(&mut buf).await {
        last_active.store(since_born(), Ordering::Relaxed);
        let Some(packet) = udp_packet(from, to, &buf[..n]) else {
            continue;
        };
        if datagrams
            .max_datagram_size()
            .is_none_or(|max| prefix.len() + packet.len() > max)
        {
            trace!(
                "CONNECT-IP: a {}-byte reply does not fit a datagram",
                packet.len()
            );
            continue;
        }
        let mut out = BytesMut::with_capacity(prefix.len() + packet.len());
        out.put_slice(&prefix);
        out.put_slice(&packet);
        if !datagrams.send_datagram(out.freeze()) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest(ip: &str, ports: &[u16]) -> Destination {
        Destination {
            ip: ip.parse().unwrap(),
            ports: Some(ports.iter().copied().collect()),
        }
    }

    #[test]
    fn scope_parsing_never_panics() {
        let seed = b"/.well-known/masque/ip/192.0.2.0%2F24/17/".to_vec();
        crate::fuzz_support::fuzz_bytes(&seed, 200_000, |m| {
            let _ = parse_scope(&String::from_utf8_lossy(m));
        });
    }

    #[test]
    fn the_default_template_and_its_values() {
        assert_eq!(
            parse_scope("/.well-known/masque/ip/*/*/"),
            Some(Scope {
                target: Target::Any,
                ipproto: None
            })
        );
        assert_eq!(
            parse_scope("/.well-known/masque/ip/192.0.2.0%2F24/17/"),
            Some(Scope {
                target: Target::Prefix("192.0.2.0/24".parse().unwrap()),
                ipproto: Some(17)
            })
        );
        assert_eq!(
            parse_scope("/.well-known/masque/ip/2001%3Adb8%3A%3A1/*"),
            Some(Scope {
                target: Target::Prefix("2001:db8::1/128".parse().unwrap()),
                ipproto: None
            })
        );
        assert_eq!(
            parse_scope("/.well-known/masque/ip/NS1.Example.com/*/"),
            Some(Scope {
                target: Target::Host("ns1.example.com".into()),
                ipproto: None
            })
        );
        // Host bits under the prefix set; a protocol past 255; a value missing
        assert_eq!(
            parse_scope("/.well-known/masque/ip/192.0.2.1%2F24/*/"),
            None
        );
        assert_eq!(parse_scope("/.well-known/masque/ip/*/256/"), None);
        assert_eq!(parse_scope("/.well-known/masque/ip/*/"), None);
        assert_eq!(parse_scope("/.well-known/masque/udp/host/53/"), None);
    }

    #[test]
    fn routes_are_ordered_by_version_protocol_and_address() {
        let routes = route_advertisement(&[
            dest("2001:db8::1", &[53]),
            dest("9.9.9.9", &[53]),
            dest("1.1.1.1", &[53, 853]),
        ]);
        let mut r = CapsuleReader::default();
        r.push(&routes);
        let (kind, value) = r.next_capsule().unwrap().unwrap();
        assert_eq!(kind, CAPSULE_ROUTE_ADVERTISEMENT);
        // 1.1.1.1, 9.9.9.9 (each 1 + 4 + 4 + 1), then 2001:db8::1 (1 + 16 + 16 + 1)
        assert_eq!(value.len(), 10 + 10 + 34);
        assert_eq!(&value[..10], &[4, 1, 1, 1, 1, 1, 1, 1, 1, 17]);
        assert_eq!(&value[10..20], &[4, 9, 9, 9, 9, 9, 9, 9, 9, 17]);
        assert_eq!(value[20], 6);
        assert_eq!(value[53], 17);
    }

    #[test]
    fn address_requests_and_their_answers() {
        let mut v = BytesMut::new();
        put_varint(&mut v, 7);
        v.put_u8(4);
        v.put_slice(&[0, 0, 0, 0]);
        v.put_u8(32);
        put_varint(&mut v, 9);
        v.put_u8(6);
        v.put_slice(&[0; 16]);
        v.put_u8(128);
        assert_eq!(address_requests(&v), Some(vec![(7, 4), (9, 6)]));
        // A request ID of zero, an unknown version, and nothing at all
        let mut zero = BytesMut::new();
        put_varint(&mut zero, 0);
        zero.put_u8(4);
        zero.put_slice(&[0, 0, 0, 0, 32]);
        assert_eq!(address_requests(&zero), None);
        assert_eq!(address_requests(&[1, 5, 0, 0, 0, 0, 32]), None);
        assert_eq!(address_requests(&[]), None);
    }

    #[test]
    fn capsules_arrive_whole_however_the_stream_splits_them() {
        let both = [
            address_assign(&[(0, "100.64.0.1".parse().unwrap(), 32)]),
            capsule(0x2b, b"unknown"),
        ]
        .concat();
        let mut r = CapsuleReader::default();
        for byte in &both {
            r.push(&[*byte]);
        }
        assert_eq!(r.next_capsule().unwrap().unwrap().0, CAPSULE_ADDRESS_ASSIGN);
        assert_eq!(
            r.next_capsule().unwrap().unwrap(),
            (0x2b, Bytes::from_static(b"unknown"))
        );
        assert_eq!(r.next_capsule(), Ok(None));
    }

    fn assigned() -> Assigned {
        Assigned {
            v4: "100.64.0.9".parse().unwrap(),
            v6: Some("fd00::9".parse().unwrap()),
        }
    }

    #[test]
    fn a_packet_is_relayed_only_from_the_session_to_an_allowed_port() {
        let a = assigned();
        let dests = [dest("9.9.9.9", &[53])];
        let me: SocketAddr = (a.v4, 40000).into();
        let ok = udp_packet(me, "9.9.9.9:53".parse().unwrap(), b"query").unwrap();
        assert_eq!(
            judge(&ok, &a, &dests),
            Verdict::Forward {
                to: "9.9.9.9:53".parse().unwrap(),
                from_port: 40000,
                payload: b"query"
            }
        );
        // Another port, another address: ICMP administratively prohibited
        let port = udp_packet(me, "9.9.9.9:443".parse().unwrap(), b"x").unwrap();
        let Verdict::Icmp(e) = judge(&port, &a, &dests) else {
            panic!("icmp")
        };
        assert_eq!((e[9], e[20], e[21]), (ICMP, 3, 13));
        assert!(matches!(
            judge(
                &udp_packet(me, "8.8.8.8:53".parse().unwrap(), b"x").unwrap(),
                &a,
                &dests
            ),
            Verdict::Icmp(_)
        ));
        // A source the session was not assigned: dropped, answered to nobody
        let spoof = udp_packet(
            "100.64.0.10:40000".parse().unwrap(),
            "9.9.9.9:53".parse().unwrap(),
            b"x",
        )
        .unwrap();
        assert_eq!(
            judge(&spoof, &a, &dests),
            Verdict::Drop("source not assigned")
        );
        // A corrupted header checksum
        let mut bad = ok.to_vec();
        bad[10] ^= 0xff;
        assert_eq!(
            judge(&bad, &a, &dests),
            Verdict::Drop("IPv4 header checksum")
        );
        // A TTL of 1: Time Exceeded
        let mut ttl = ok.to_vec();
        ttl[8] = 1;
        let c = checksum(&[&{
            let mut h = ttl[..20].to_vec();
            h[10] = 0;
            h[11] = 0;
            h
        }]);
        ttl[10..12].copy_from_slice(&c.to_be_bytes());
        let Verdict::Icmp(e) = judge(&ttl, &a, &dests) else {
            panic!("icmp")
        };
        assert_eq!((e[20], e[21]), (11, 0));
    }

    #[test]
    fn ipv6_packets_and_their_checksums() {
        let a = assigned();
        let dests = [dest("2001:db8::53", &[53])];
        let me: SocketAddr = (a.v6.unwrap(), 50000).into();
        let p = udp_packet(me, "[2001:db8::53]:53".parse().unwrap(), b"q").unwrap();
        assert_eq!(p[0] >> 4, 6);
        // The UDP checksum over the pseudo-header verifies to zero
        let udp = &p[40..];
        assert_eq!(
            checksum(&[
                &pseudo_header(me.ip(), "2001:db8::53".parse().unwrap(), UDP, udp.len()).unwrap(),
                udp
            ]),
            0
        );
        assert!(matches!(
            judge(&p, &a, &dests),
            Verdict::Forward { payload: b"q", .. }
        ));
        let other = udp_packet(me, "[2001:db8::54]:53".parse().unwrap(), b"q").unwrap();
        let Verdict::Icmp(e) = judge(&other, &a, &dests) else {
            panic!("icmp")
        };
        assert_eq!((e[6], e[40], e[41]), (ICMPV6, 1, 1));
        let icmp = &e[40..];
        assert_eq!(
            checksum(&[
                &pseudo_header("2001:db8::54".parse().unwrap(), me.ip(), ICMPV6, icmp.len())
                    .unwrap(),
                icmp
            ]),
            0
        );
    }

    #[test]
    fn every_session_its_own_addresses() {
        let (a, b) = (assign(true), assign(false));
        assert_ne!(a.v4, b.v4);
        assert!("100.64.0.0/10"
            .parse::<IpNet>()
            .unwrap()
            .contains(&IpAddr::V4(a.v4)));
        assert!("fd00::/8"
            .parse::<IpNet>()
            .unwrap()
            .contains(&IpAddr::V6(a.v6.unwrap())));
        assert_eq!(b.v6, None);
    }

    #[tokio::test]
    async fn the_allowlist_narrowed_by_the_scope_and_the_client() {
        let masque = MasqueConfig {
            enabled: true,
            allowed_targets: vec![
                "9.9.9.9:53".into(),
                "9.9.9.9:853".into(),
                "1.1.1.1:53".into(),
                "*:443".into(),
            ],
            ..Default::default()
        };
        let client: IpAddr = "198.51.100.7".parse().unwrap();
        let any = Scope {
            target: Target::Any,
            ipproto: None,
        };
        let all = destinations(&masque, &any, client).await.unwrap();
        assert_eq!(
            all,
            vec![dest("1.1.1.1", &[53]), dest("9.9.9.9", &[53, 853])]
        );
        let narrow = Scope {
            target: Target::Prefix("9.9.9.0/24".parse().unwrap()),
            ipproto: Some(17),
        };
        assert_eq!(
            destinations(&masque, &narrow, client).await.unwrap(),
            vec![dest("9.9.9.9", &[53, 853])]
        );
        let tcp = Scope {
            target: Target::Any,
            ipproto: Some(6),
        };
        assert_eq!(
            destinations(&masque, &tcp, client).await,
            Err(Refusal::Protocol)
        );
        let elsewhere = Scope {
            target: Target::Prefix("192.0.2.0/24".parse().unwrap()),
            ipproto: None,
        };
        assert_eq!(
            destinations(&masque, &elsewhere, client).await,
            Err(Refusal::Scope)
        );
        // A private destination is for the clients private_target_clients names
        let private = MasqueConfig {
            enabled: true,
            allowed_targets: vec!["127.0.0.1:53".into()],
            ..Default::default()
        };
        assert_eq!(
            destinations(&private, &any, client).await,
            Err(Refusal::Scope)
        );
        // Bracketed IPv6 literals are unbracketed rather than fed to DNS as "[...]"
        let v6_masque = MasqueConfig {
            enabled: true,
            allowed_targets: vec!["[2606:4700:4700::1111]:443".into()],
            ..Default::default()
        };
        assert_eq!(
            destinations(&v6_masque, &any, client).await.unwrap(),
            vec![dest("2606:4700:4700::1111", &[443])]
        );
    }

    struct Sink(mpsc::UnboundedSender<Bytes>);
    impl DatagramSink for Sink {
        fn max_datagram_size(&self) -> Option<usize> {
            Some(1350)
        }
        fn send_datagram(&self, datagram: Bytes) -> bool {
            self.0.send(datagram).is_ok()
        }
    }

    /// A whole session without QUIC: its capsules, a DNS-sized query relayed
    /// to a UDP echo server and the reply written back as an IP packet to the
    /// session's address, and an address request answered
    #[tokio::test]
    async fn a_session_relays_udp_and_answers_its_capsules() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let (dg_tx, mut dg_rx) = mpsc::unbounded_channel();
        let (client_tx, client_rx) = mpsc::channel(16);
        let (in_tx, in_rx) = mpsc::channel(8);
        let (out_tx, mut out_rx) = mpsc::channel(8);
        let a = assigned();
        let dests = vec![dest("127.0.0.1", &[echo_addr.port()])];
        let session = tokio::spawn(run_session(
            SessionIo {
                datagrams: Arc::new(Sink(dg_tx)),
                datagrams_in: client_rx,
                stream_in: in_rx,
                stream_out: out_tx,
            },
            3,
            a,
            dests,
            Duration::from_secs(5),
        ));
        // ADDRESS_ASSIGN, then ROUTE_ADVERTISEMENT
        let mut r = CapsuleReader::default();
        r.push(&out_rx.recv().await.unwrap());
        r.push(&out_rx.recv().await.unwrap());
        let (k1, v1) = r.next_capsule().unwrap().unwrap();
        let (k2, _) = r.next_capsule().unwrap().unwrap();
        assert_eq!(
            (k1, k2),
            (CAPSULE_ADDRESS_ASSIGN, CAPSULE_ROUTE_ADVERTISEMENT)
        );
        assert_eq!(&v1[..6], &[0, 4, 100, 64, 0, 9]);

        // A packet from the session's address to the echo server
        let me: SocketAddr = (a.v4, 41000).into();
        let mut dg = BytesMut::new();
        put_varint(&mut dg, 0);
        dg.put_slice(&udp_packet(me, echo_addr, b"dns-sized query").unwrap());
        client_tx.send(dg.freeze()).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), dg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        // Quarter Stream ID 3, Context ID 0, then the IPv4 packet
        assert_eq!(&reply[..2], &[3, 0]);
        let ip = &reply[2..];
        assert_eq!(checksum(&[&ip[..20]]), 0);
        assert_eq!(&ip[12..16], &[127, 0, 0, 1]);
        assert_eq!(&ip[16..20], &a.v4.octets());
        let udp = &ip[20..];
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), echo_addr.port());
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), 41000);
        assert_eq!(&udp[8..], b"dns-sized query");
        assert_eq!(
            checksum(&[
                &pseudo_header(echo_addr.ip(), a.v4.into(), UDP, udp.len()).unwrap(),
                udp
            ]),
            0
        );

        // An address request for IPv4 is answered with its request ID
        let mut req = BytesMut::new();
        put_varint(&mut req, 5);
        req.put_u8(4);
        req.put_slice(&[0, 0, 0, 0, 32]);
        in_tx
            .send(capsule(CAPSULE_ADDRESS_REQUEST, &req))
            .await
            .unwrap();
        let mut r = CapsuleReader::default();
        r.push(&out_rx.recv().await.unwrap());
        let (k, v) = r.next_capsule().unwrap().unwrap();
        assert_eq!(k, CAPSULE_ADDRESS_ASSIGN);
        assert_eq!(&v[..6], &[5, 4, 100, 64, 0, 9]);

        // The request stream's end ends the session
        drop(in_tx);
        tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .unwrap()
            .unwrap();
    }
}
