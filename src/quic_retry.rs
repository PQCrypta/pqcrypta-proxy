// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! QUIC address validation when handshake state piles up.
//!
//! A Retry (RFC 9000 section 8.1.2) proves that a client receives at the
//! address it sends from, and costs that client a round trip before its
//! handshake starts. Until an address is validated, a server sends at most
//! three times what it received from it (section 8.1), so a forged address
//! reflects little; what that limit does not bound is the state the server
//! keeps for each handshake whose client never answers.
//!
//! So a Retry is asked for only while such handshakes pile up: once the ones
//! in flight on this proxy reach `server.quic_retry_unvalidated_limit`, or the
//! ones from one client network reach `server.quic_retry_unvalidated_per_ip`.
//! Each is counted from its first Initial until its handshake ends, either
//! way. A client that presents a token, from a Retry or from an earlier
//! connection's NEW_TOKEN frame (section 8.1.3), is validated already and
//! goes straight to its handshake.
//!
//! One that presents a NEW_TOKEN token the proxy issued but refuses (for
//! another address, expired, or presented before) is asked for a Retry
//! whatever the load. A client uses each token once, so a token presented
//! again most likely comes in a replayed Initial, and the early data a
//! replayed Initial carries is dropped with it rather than served.
//! `server.quic_retry_policy = "always"` asks every client without a valid
//! token instead.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::LazyLock;

use dashmap::DashMap;

use crate::config::QuicRetryPolicy;
use crate::conn_limits::client_network;

/// `server.quic_retry_unvalidated_limit`'s default.
pub const DEFAULT_LIMIT: u32 = 256;
/// `server.quic_retry_unvalidated_per_ip`'s default.
pub const DEFAULT_LIMIT_PER_NETWORK: u32 = 8;

static LIMIT: AtomicU32 = AtomicU32::new(DEFAULT_LIMIT);
static LIMIT_PER_NETWORK: AtomicU32 = AtomicU32::new(DEFAULT_LIMIT_PER_NETWORK);
static UNVALIDATED: AtomicU32 = AtomicU32::new(0);
static PER_NETWORK: LazyLock<DashMap<IpAddr, u32>> = LazyLock::new(DashMap::new);
static RETRIES_SENT: [AtomicU64; RetryReason::ALL.len()] =
    [const { AtomicU64::new(0) }; RetryReason::ALL.len()];

/// Set the limits [`admit`] applies. Called at startup and after a reload.
pub fn configure(limit: u32, per_network: u32) {
    LIMIT.store(limit, Ordering::Relaxed);
    LIMIT_PER_NETWORK.store(per_network, Ordering::Relaxed);
}

/// Why a client was asked for a Retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryReason {
    /// `server.quic_retry_policy = "always"`.
    Policy,
    /// The proxy's handshakes from unvalidated addresses reached
    /// `server.quic_retry_unvalidated_limit`.
    Proxy,
    /// The client network's reached `server.quic_retry_unvalidated_per_ip`.
    Network,
    /// The client presented a NEW_TOKEN token the proxy refused.
    Token,
}

impl RetryReason {
    const ALL: [Self; 4] = [Self::Policy, Self::Proxy, Self::Network, Self::Token];

    /// The reason's label in the proxy's metrics.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Proxy => "proxy",
            Self::Network => "network",
            Self::Token => "token",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Policy => 0,
            Self::Proxy => 1,
            Self::Network => 2,
            Self::Token => 3,
        }
    }
}

/// A handshake from an address not validated yet, counted until it drops:
/// when the handshake ends, completed or not.
#[derive(Debug)]
#[must_use = "the handshake is counted until this drops"]
pub struct Unvalidated {
    /// The client network it is counted against; None when it is exempt.
    network: Option<IpAddr>,
}

impl Drop for Unvalidated {
    fn drop(&mut self) {
        UNVALIDATED.fetch_sub(1, Ordering::Relaxed);
        if let Some(network) = self.network {
            if let Some(mut count) = PER_NETWORK.get_mut(&network) {
                *count = count.saturating_sub(1);
            }
            PER_NETWORK.remove_if(&network, |_, count| *count == 0);
        }
    }
}

/// What a client's first Initial says about its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    /// A token that proves it: from a Retry, or an unused NEW_TOKEN one.
    Validated,
    /// No token, or one the proxy cannot read (another endpoint's, or one
    /// from before a restart).
    Absent,
    /// A NEW_TOKEN token the proxy issued that does not validate: for another
    /// address, expired, or presented before.
    Refused,
}

/// What to do with a client's first Initial.
#[derive(Debug)]
pub enum Admission {
    /// Go on with the handshake; counted while it lasts when the client's
    /// address is not validated yet.
    Accept(Option<Unvalidated>),
    /// Answer with a Retry.
    Retry(RetryReason),
}

/// Whether a client whose first Initial just arrived is asked for a Retry.
///
/// `policy` is None where Retry is off (`server.enable_quic_retry = false`).
/// A client is its network ([`client_network`]); `exempt` ones (the
/// operator's own, as for the connection limits) are counted in the proxy's
/// total alone.
pub fn admit(
    policy: Option<QuicRetryPolicy>,
    token: Token,
    address: IpAddr,
    exempt: bool,
) -> Admission {
    let Some(policy) = policy else {
        return Admission::Accept(None);
    };
    match (token, policy) {
        (Token::Validated, _) => return Admission::Accept(None),
        (_, QuicRetryPolicy::Always) => return Admission::Retry(RetryReason::Policy),
        (Token::Refused, QuicRetryPolicy::Adaptive) => return Admission::Retry(RetryReason::Token),
        (Token::Absent, QuicRetryPolicy::Adaptive) => {}
    }
    if UNVALIDATED.fetch_add(1, Ordering::Relaxed) >= LIMIT.load(Ordering::Relaxed) {
        UNVALIDATED.fetch_sub(1, Ordering::Relaxed);
        return Admission::Retry(RetryReason::Proxy);
    }
    if exempt {
        return Admission::Accept(Some(Unvalidated { network: None }));
    }
    let network = client_network(address);
    let per_network = LIMIT_PER_NETWORK.load(Ordering::Relaxed);
    let within = {
        let mut count = PER_NETWORK.entry(network).or_insert(0);
        if *count < per_network {
            *count += 1;
            true
        } else {
            false
        }
    };
    if within {
        Admission::Accept(Some(Unvalidated {
            network: Some(network),
        }))
    } else {
        PER_NETWORK.remove_if(&network, |_, count| *count == 0);
        UNVALIDATED.fetch_sub(1, Ordering::Relaxed);
        Admission::Retry(RetryReason::Network)
    }
}

/// Count a Retry the listener sent.
pub fn retry_sent(reason: RetryReason) {
    RETRIES_SENT[reason.index()].fetch_add(1, Ordering::Relaxed);
}

/// Handshakes from unvalidated addresses in flight now.
pub fn unvalidated() -> u32 {
    UNVALIDATED.load(Ordering::Relaxed)
}

/// Retries sent for `reason` since the process started.
pub fn retries_sent(reason: RetryReason) -> u64 {
    RETRIES_SENT[reason.index()].load(Ordering::Relaxed)
}

/// `pqcrypta_quic_unvalidated_handshakes` and `pqcrypta_quic_retries_total`.
pub fn export_prometheus(output: &mut String) {
    use std::fmt::Write;
    output.push_str(
        "# HELP pqcrypta_quic_unvalidated_handshakes QUIC handshakes in flight from addresses not validated yet\n",
    );
    output.push_str("# TYPE pqcrypta_quic_unvalidated_handshakes gauge\n");
    let _ = writeln!(
        output,
        "pqcrypta_quic_unvalidated_handshakes {}",
        unvalidated()
    );
    output.push_str("# HELP pqcrypta_quic_retries_total QUIC Retry packets sent, by why\n");
    output.push_str("# TYPE pqcrypta_quic_retries_total counter\n");
    for reason in RetryReason::ALL {
        let _ = writeln!(
            output,
            "pqcrypta_quic_retries_total{{reason=\"{}\"}} {}",
            reason.label(),
            retries_sent(reason)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // The counters are process-wide: each test uses addresses of its own and
    // reads the proxy's total only as a difference, under one lock.
    static SERIAL: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn accepted(admission: Admission) -> Option<Unvalidated> {
        match admission {
            Admission::Accept(held) => held,
            Admission::Retry(reason) => panic!("asked for a Retry ({reason:?})"),
        }
    }

    fn retried(admission: &Admission) -> RetryReason {
        match admission {
            Admission::Retry(reason) => *reason,
            Admission::Accept(_) => panic!("accepted without a Retry"),
        }
    }

    #[test]
    fn with_retry_off_or_a_valid_token_nothing_is_asked_or_counted() {
        let _serial = SERIAL.lock();
        // Limits every other client would be refused under
        configure(0, 0);
        let before = unvalidated();
        for token in [Token::Absent, Token::Refused, Token::Validated] {
            assert!(accepted(admit(None, token, v4(1), false)).is_none());
        }
        for policy in [QuicRetryPolicy::Adaptive, QuicRetryPolicy::Always] {
            assert!(accepted(admit(Some(policy), Token::Validated, v4(1), false)).is_none());
        }
        assert_eq!(unvalidated(), before);
        configure(DEFAULT_LIMIT, DEFAULT_LIMIT_PER_NETWORK);
    }

    #[test]
    fn a_refused_token_is_asked_for_a_retry_whatever_the_load() {
        let _serial = SERIAL.lock();
        configure(DEFAULT_LIMIT, DEFAULT_LIMIT_PER_NETWORK);
        let before = unvalidated();
        let adaptive = Some(QuicRetryPolicy::Adaptive);
        assert_eq!(
            retried(&admit(adaptive, Token::Refused, v4(10), false)),
            RetryReason::Token
        );
        // Exempt or not: the token, not the address, is what is suspect
        assert_eq!(
            retried(&admit(adaptive, Token::Refused, v4(10), true)),
            RetryReason::Token
        );
        let always = Some(QuicRetryPolicy::Always);
        assert_eq!(
            retried(&admit(always, Token::Refused, v4(10), false)),
            RetryReason::Policy
        );
        assert_eq!(unvalidated(), before, "nothing counted for a Retry");
        // The same client with no token goes straight to its handshake
        drop(accepted(admit(adaptive, Token::Absent, v4(10), false)));
    }

    #[test]
    fn always_asks_every_client_without_a_token() {
        let _serial = SERIAL.lock();
        configure(DEFAULT_LIMIT, DEFAULT_LIMIT_PER_NETWORK);
        let before = unvalidated();
        let reason = retried(&admit(
            Some(QuicRetryPolicy::Always),
            Token::Absent,
            v4(2),
            false,
        ));
        assert_eq!(reason, RetryReason::Policy);
        assert_eq!(unvalidated(), before);
    }

    #[test]
    fn a_network_is_asked_once_its_handshakes_reach_the_limit_until_one_ends() {
        let _serial = SERIAL.lock();
        configure(DEFAULT_LIMIT, 2);
        let adaptive = Some(QuicRetryPolicy::Adaptive);
        let before = unvalidated();
        let first = accepted(admit(adaptive, Token::Absent, v4(3), false));
        let second = accepted(admit(adaptive, Token::Absent, v4(3), false));
        assert_eq!(unvalidated(), before + 2);
        assert_eq!(
            retried(&admit(adaptive, Token::Absent, v4(3), false)),
            RetryReason::Network
        );
        assert_eq!(unvalidated(), before + 2, "a refused one is not counted");
        // Another client is not held to this one's handshakes
        let other = accepted(admit(adaptive, Token::Absent, v4(4), false));
        // The handshake ends: the network may start another
        drop(first);
        let third = accepted(admit(adaptive, Token::Absent, v4(3), false));
        drop((second, third, other));
        assert_eq!(unvalidated(), before);
        assert!(
            !PER_NETWORK.contains_key(&v4(3)),
            "an idle network is forgotten"
        );
        configure(DEFAULT_LIMIT, DEFAULT_LIMIT_PER_NETWORK);
    }

    #[test]
    fn an_ipv6_client_is_its_64() {
        let _serial = SERIAL.lock();
        configure(DEFAULT_LIMIT, 1);
        let adaptive = Some(QuicRetryPolicy::Adaptive);
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 0xffff, 0, 0, 2));
        let held = accepted(admit(adaptive, Token::Absent, a, false));
        assert_eq!(
            retried(&admit(adaptive, Token::Absent, b, false)),
            RetryReason::Network
        );
        drop(held);
        configure(DEFAULT_LIMIT, DEFAULT_LIMIT_PER_NETWORK);
    }

    #[test]
    fn every_client_is_asked_once_the_proxy_reaches_its_limit_exempt_ones_too() {
        let _serial = SERIAL.lock();
        let before = unvalidated();
        configure(before + 2, DEFAULT_LIMIT_PER_NETWORK);
        let adaptive = Some(QuicRetryPolicy::Adaptive);
        let one = accepted(admit(adaptive, Token::Absent, v4(5), false));
        let two = accepted(admit(adaptive, Token::Absent, v4(6), true));
        assert_eq!(
            retried(&admit(adaptive, Token::Absent, v4(7), false)),
            RetryReason::Proxy
        );
        assert_eq!(
            retried(&admit(adaptive, Token::Absent, v4(8), true)),
            RetryReason::Proxy
        );
        drop(one);
        let three = accepted(admit(adaptive, Token::Absent, v4(7), false));
        drop((two, three));
        assert_eq!(unvalidated(), before);
        configure(DEFAULT_LIMIT, DEFAULT_LIMIT_PER_NETWORK);
    }

    #[test]
    fn an_exempt_client_is_not_held_to_its_network_limit() {
        let _serial = SERIAL.lock();
        configure(DEFAULT_LIMIT, 1);
        let adaptive = Some(QuicRetryPolicy::Adaptive);
        let held: Vec<_> = (0..4)
            .map(|_| accepted(admit(adaptive, Token::Absent, v4(9), true)))
            .collect();
        assert!(!PER_NETWORK.contains_key(&v4(9)));
        drop(held);
        configure(DEFAULT_LIMIT, DEFAULT_LIMIT_PER_NETWORK);
    }

    #[test]
    fn the_metrics_name_every_reason() {
        let before = retries_sent(RetryReason::Network);
        retry_sent(RetryReason::Network);
        assert_eq!(retries_sent(RetryReason::Network), before + 1);
        let mut out = String::new();
        export_prometheus(&mut out);
        for reason in RetryReason::ALL {
            assert!(out.contains(&format!(
                "pqcrypta_quic_retries_total{{reason=\"{}\"}}",
                reason.label()
            )));
        }
        assert!(out.contains("pqcrypta_quic_unvalidated_handshakes "));
    }
}
