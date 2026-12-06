// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! How long a request body may take to arrive.
//!
//! A body is given `security.body_timeout_secs` to start with and earns one
//! more second for every `security.body_min_rate` bytes it delivers, as
//! Apache's mod_reqtimeout does (`body=20,MinRate=500`). The deadline is for
//! the body so far, not for each part: a body that delivers a byte now and
//! then falls behind the rate as surely as one that stops. Every listener
//! that reads a body into memory reads it against one of these, so a body
//! that does not arrive cannot hold what reading it holds (a backend slot, a
//! share of the body budget, a stream) for longer than the rate allows.

use std::time::Duration;

use crate::config::SecurityConfig;

/// One body's pace, from when its reading began.
#[derive(Debug, Clone, Copy)]
pub struct BodyPace {
    start: tokio::time::Instant,
    allowance: Option<Duration>,
    min_rate: u64,
}

impl BodyPace {
    /// The pace for a body whose reading begins now.
    pub fn starting_now(config: &SecurityConfig) -> Self {
        Self {
            start: tokio::time::Instant::now(),
            allowance: (config.body_timeout_secs > 0)
                .then(|| Duration::from_secs(config.body_timeout_secs)),
            min_rate: config.body_min_rate,
        }
    }

    /// When the rest of the body must have arrived by, after `received`
    /// bytes; None when there is no limit.
    pub fn deadline(&self, received: usize) -> Option<tokio::time::Instant> {
        let allowance = self.allowance?;
        // No rate (0): nothing is earned, the allowance is the whole limit
        let earned = (received as u64)
            .checked_div(self.min_rate)
            .map_or(Duration::ZERO, Duration::from_secs);
        Some(self.start + allowance.saturating_add(earned))
    }

    /// The next part of a body, or None when the body is behind its pace
    /// (`Err` of the timeout).
    pub async fn next<F: std::future::Future>(
        &self,
        received: usize,
        part: F,
    ) -> Result<F::Output, Behind> {
        match self.deadline(received) {
            Some(at) => tokio::time::timeout_at(at, part).await.map_err(|_| Behind),
            None => Ok(part.await),
        }
    }
}

/// A body that fell behind its pace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Behind;

#[cfg(test)]
mod tests {
    use super::*;

    fn pace(secs: u64, rate: u64) -> BodyPace {
        let config = SecurityConfig {
            body_timeout_secs: secs,
            body_min_rate: rate,
            ..SecurityConfig::default()
        };
        BodyPace::starting_now(&config)
    }

    #[test]
    fn the_allowance_grows_with_what_arrived() {
        let p = pace(20, 500);
        let at0 = p.deadline(0).unwrap();
        assert_eq!(at0 - p.start, Duration::from_secs(20));
        assert_eq!(
            p.deadline(5_000).unwrap() - p.start,
            Duration::from_secs(30)
        );
        assert!(pace(0, 500).deadline(1).is_none(), "0: no limit");
        let unrated = pace(5, 0);
        assert_eq!(
            unrated.deadline(1 << 30).unwrap() - unrated.start,
            Duration::from_secs(5)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_stops_or_trickles_falls_behind() {
        let p = pace(2, 1_000);
        // Nothing comes: behind at the allowance
        assert_eq!(p.next(0, std::future::pending::<()>()).await, Err(Behind));
        // A part that comes in time is taken
        let p = pace(2, 1_000);
        assert_eq!(p.next(0, async { 7 }).await, Ok(7));
        // A byte at a time does not earn a second each
        let p = pace(2, 1_000);
        let mut received = 0;
        let behind = loop {
            let r = p
                .next(received, async {
                    tokio::time::sleep(Duration::from_millis(900)).await;
                })
                .await;
            if r.is_err() {
                break true;
            }
            received += 1;
            if received > 100 {
                break false;
            }
        };
        assert!(behind, "a trickle falls behind");
    }
}
