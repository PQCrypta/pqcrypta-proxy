// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Keys, nonces and tokens: every value whose strength is that no one can
//! guess it comes from here.
//!
//! The source is AWS-LC's generator, the one the TLS stack draws its own
//! secrets from (`aws_lc_rs::rand`): a CTR-DRBG (NIST SP 800-90A), seeded and
//! reseeded from the operating system, whose state a forked child does not
//! share with its parent. `rand` stays for choices that protect nothing (a
//! load-balancing pick, a sampling roll, jitter), drawn with
//! `rand::random_range`; clippy refuses `rand::random` and `rand::fill`
//! (clippy.toml), so a secret is not drawn from a generator kept for those.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// Fills `out` from the DRBG.
///
/// # Panics
///
/// If the generator fails, which AWS-LC reports only when the operating
/// system gives it no entropy. No secret can be made then, so none is.
pub fn fill(out: &mut [u8]) {
    SystemRandom::new()
        .fill(out)
        .expect("the operating system gives AWS-LC's generator entropy");
}

/// `N` bytes from the DRBG.
///
/// # Panics
///
/// As [`fill`].
#[must_use]
pub fn bytes<const N: usize>() -> [u8; N] {
    // The array comes out of the generator whole, as AWS-LC's `Random`: no
    // value of this module's making is ever a key, not even for the moment
    // before it is filled
    aws_lc_rs::rand::generate(&SystemRandom::new())
        .expect("the operating system gives AWS-LC's generator entropy")
        .expose()
}

/// `N` bytes from the DRBG, as lowercase hex (`2 * N` characters).
///
/// # Panics
///
/// As [`fill`].
#[must_use]
pub fn hex<const N: usize>() -> String {
    hex::encode(bytes::<N>())
}

/// A `u16` from the DRBG: a DNS message ID, which an off-path spoofer must
/// guess (RFC 5452).
///
/// # Panics
///
/// As [`fill`].
#[must_use]
pub fn u16() -> u16 {
    u16::from_ne_bytes(bytes())
}

/// `len` characters, each drawn evenly from the 62 ASCII letters and digits
/// (5.95 bits a character): a token a person may copy.
///
/// # Panics
///
/// As [`fill`].
#[must_use]
pub fn alphanumeric(len: usize) -> String {
    const SYMBOLS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..len)
        .map(|_| {
            #[expect(clippy::cast_possible_truncation, reason = "up_to(61) is below 62")]
            let index = up_to(61) as usize;
            char::from(SYMBOLS[index])
        })
        .collect()
}

/// An integer in `0..=max`, each as likely as any other.
///
/// Draws below `2^64 mod (max + 1)` are drawn again, so the ones kept span
/// a whole number of `max + 1` blocks and the remainder favours none.
///
/// # Panics
///
/// As [`fill`].
#[must_use]
pub fn up_to(max: u64) -> u64 {
    let Some(span) = max.checked_add(1) else {
        return u64::from_ne_bytes(bytes());
    };
    let rejected_below = span.wrapping_neg() % span;
    loop {
        let draw = u64::from_ne_bytes(bytes());
        if draw >= rejected_below {
            return draw % span;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_draws_differ() {
        assert_ne!(bytes::<32>(), bytes::<32>());
        assert_ne!(hex::<16>(), hex::<16>());
    }

    #[test]
    fn alphanumeric_is_letters_and_digits_of_its_length() {
        let token = alphanumeric(48);
        assert_eq!(token.len(), 48);
        assert!(token.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(token, alphanumeric(48));
    }

    #[test]
    fn hex_is_two_characters_a_byte() {
        let token = hex::<24>();
        assert_eq!(token.len(), 48);
        assert!(token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn up_to_stays_in_range_and_reaches_both_ends() {
        assert_eq!(up_to(0), 0);
        let mut seen = [false; 4];
        for _ in 0..1000 {
            let n = up_to(3);
            assert!(n <= 3);
            seen[usize::try_from(n).unwrap()] = true;
        }
        assert_eq!(seen, [true; 4]);
        // The whole range, where no draw is ever rejected
        let _ = up_to(u64::MAX);
    }

    /// Each of three values is drawn about a third of the time
    #[test]
    fn up_to_is_even_over_its_range() {
        let mut counts = [0u32; 3];
        for _ in 0..30_000 {
            counts[usize::try_from(up_to(2)).unwrap()] += 1;
        }
        for count in counts {
            assert!((9_000..=11_000).contains(&count), "{counts:?}");
        }
    }
}
