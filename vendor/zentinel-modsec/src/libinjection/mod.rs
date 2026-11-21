//! SQL injection and XSS detection for `@detectSQLi` and `@detectXSS`, as
//! libinjection decides them.
//!
//! `@detectSQLi` is a structural port of libinjection 4.0.2 (`sqli.rs`, #89),
//! checked against the C library. `@detectXSS` calls libinjection's XSS
//! detector through `barbacane-libinjection` (imported as `libinjectionrs`),
//! a memory-safe Rust port measured against the C library: this crate's own
//! XSS detector was an approximation of it.

pub mod sqli;
mod sqli_data;
pub mod xss;

pub use sqli::{is_sqli, sqli_fingerprint};
pub use xss::is_xss;

/// A detector's verdict, with the fingerprint when the input is SQL.
#[derive(Debug, Clone)]
pub struct DetectionResult {
    /// The input is an injection.
    pub is_injection: bool,
    /// libinjection's token fingerprint of an injection (SQLi only).
    pub fingerprint: Option<String>,
}

impl DetectionResult {
    /// An injection, with its fingerprint.
    pub fn detected(fingerprint: String) -> Self {
        Self {
            is_injection: true,
            fingerprint: Some(fingerprint),
        }
    }

    /// No injection.
    pub fn safe() -> Self {
        Self {
            is_injection: false,
            fingerprint: None,
        }
    }
}
