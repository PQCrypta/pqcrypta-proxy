// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Crate-level lint configuration for pedantic lints
// SEC-A07: Safety-relevant lints (cast_possible_truncation, cast_sign_loss,
// cast_precision_loss, wildcard_imports) have been removed from this allow-list
// and are now enforced crate-wide.  Any remaining suppressions below apply only
// to style/pedantic lints that do not have security implications.
// These three are relaxed only for the measurement-only `bench-no-middleware`
// build, which removes the middleware chain and so leaves its functions, imports
// and the `MaybeFingerprint::With` variant unreferenced. Every shipping build —
// anything without that feature — keeps all four denies in force.
#![cfg_attr(
    all(
        not(feature = "bench-no-middleware"),
        not(feature = "bench-null-middleware")
    ),
    deny(dead_code)
)]
#![cfg_attr(
    all(
        not(feature = "bench-no-middleware"),
        not(feature = "bench-null-middleware")
    ),
    deny(unused_variables)
)]
#![cfg_attr(
    all(
        not(feature = "bench-no-middleware"),
        not(feature = "bench-null-middleware")
    ),
    deny(unused_imports)
)]
#![cfg_attr(
    all(
        not(feature = "bench-no-middleware"),
        not(feature = "bench-null-middleware")
    ),
    deny(unused_mut)
)]
// The other half of those four denies, and the half that was missing.
//
// Lifting a `deny` only drops a lint back to its default, and all four
// default to `warn`. CI runs `cargo clippy --all-targets --all-features
// -- -D warnings`, which promotes every warning back to an error -- so the
// exemption above was written, looked right, and did nothing: `--all-features`
// turns both measurement features on, and Clippy failed on every push for
// exactly the unused imports and unreferenced middlewares the exemption
// names. Granting the allow is what actually exempts them.
//
// `unreachable_code` joins them because `bench-null-middleware` returns at
// the top of each middleware, which is what makes the remainder of the
// function unreachable. That is the measurement, not a mistake.
//
// A shipping build has neither feature and keeps all five in force.
#![cfg_attr(
    any(feature = "bench-no-middleware", feature = "bench-null-middleware"),
    allow(
        dead_code,
        unused_variables,
        unused_imports,
        unused_mut,
        unreachable_code,
        // The chain builder still takes the states it would have installed
        // into a chain this build does not assemble, so none of them are
        // consumed. Changing the signature to suit the measurement would
        // change the thing being measured.
        clippy::needless_pass_by_value,
        // Same shape: with the chain gone, the last clone of a state has
        // nothing after it, so every one of them reads as redundant.
        clippy::redundant_clone
    )
)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::cognitive_complexity)]
#![allow(clippy::redundant_pub_crate)]
#![allow(clippy::needless_continue)]
#![allow(clippy::option_if_let_else)]
#![allow(clippy::use_self)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::derivable_impls)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::single_match_else)]
#![allow(clippy::manual_let_else)]
#![allow(clippy::map_unwrap_or)]
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::struct_excessive_bools)]
#![allow(clippy::unnecessary_debug_formatting)]
#![allow(clippy::unused_self)]
#![allow(clippy::format_push_string)]
#![allow(clippy::significant_drop_tightening)]
#![allow(clippy::needless_borrow)]
#![allow(clippy::explicit_iter_loop)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(clippy::should_implement_trait)]
#![allow(clippy::single_char_pattern)]
#![allow(clippy::similar_names)]
#![allow(clippy::assigning_clones)]
#![allow(clippy::collapsible_if)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::unnecessary_wraps)]
#![allow(clippy::type_complexity)]
#![allow(clippy::cast_lossless)]
#![allow(clippy::struct_field_names)]
#![allow(clippy::branches_sharing_code)]
#![allow(clippy::unused_async)]
#![allow(clippy::if_not_else)]
#![allow(clippy::ignored_unit_patterns)]
#![allow(clippy::ref_option)]
#![allow(clippy::trivially_copy_pass_by_ref)]

//! `PQCrypta` Proxy - QUIC/HTTP3/WebTransport Proxy with Hybrid PQC TLS
//!
//! A proxy that:
//! - Listens for QUIC connections with HTTP/3 and WebTransport support
//! - Supports hybrid Post-Quantum Cryptography (PQC) key exchange
//! - Routes WebTransport streams and datagrams to various backend types
//! - Provides hot-reload of configuration and TLS certificates
//! - Exposes admin API for health, metrics, and management

pub mod access_logger;
pub mod acme;
pub mod acme_dns;
#[cfg(feature = "admin-api")]
pub mod admin;
pub mod admin_client;
/// What the edge sees of an AI behind a request, and the decoys that make one show itself
pub mod ai_signals;
pub mod audit_logger;
pub mod backend_client;
pub mod backend_limits;
pub mod body_budget;
pub mod body_pace;
pub mod bounded;
pub mod cache;
pub mod cert_compression;
pub mod challenge;
pub mod client_hello;
pub mod compression;
pub mod config;
pub mod conformance;
pub mod conn_limits;
pub mod connect_ip;
pub mod connect_udp;
pub mod crawler_verify;
pub mod data_file;
pub mod dns_wire;
pub mod doh;
pub mod doq;
pub mod early_data;
pub mod ech_config;
pub mod error_chain;
pub mod fingerprint;
pub mod fingerprint_corpus;
#[cfg(test)]
pub(crate) mod fuzz_support;
/// Entry points for the fuzz targets in fuzz/ (cargo-fuzz sets `cfg(fuzzing)`)
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
pub mod health;
pub mod hndl_posture;
pub mod host_names;
pub mod http3_features;
pub mod http_listener;
pub mod inherited;
pub mod json_strip;
pub mod load_balancer;
pub mod log_file;
pub mod memory_pressure;
pub mod metrics;
pub mod moq;
pub mod ocsp;
#[cfg(feature = "pqc")]
pub mod openssl_alloc;
pub mod otel;
pub mod path_canon;
pub mod path_loss;
pub mod pqc_extended;
pub mod pqc_policy;
pub mod pqc_tickets;
pub mod pqc_tls;
#[cfg(feature = "pqc")]
pub mod provider_kx;
pub mod proxy;
pub mod quic_listener;
pub mod quic_retry;
pub mod rate_limiter; // Must be before config (config imports from it)
#[cfg(unix)]
pub mod recv_low_water;
pub mod request_encoding;
pub mod request_id;
pub mod request_target;
pub mod route_gate;
pub mod secret_source;
pub mod secure_random;
pub mod security;
pub mod security_mesh;
pub mod service_notify;
pub mod speedtest;
pub mod speedtest_budget;
pub mod speedtest_meter;
pub mod staged_file;
pub mod startup_verify;
pub mod telemetry;
pub mod test_certificate;
pub mod tls;
pub mod tls_acceptor;
pub mod traffic_shape;
pub mod transport_steering;
pub mod waf;
pub mod waf_crs;
pub mod web_bot_auth;
pub mod webtransport_server;
pub mod ws_tunnel;
pub mod wt_flow;
pub mod wt_quic;
pub mod wt_session;

// Re-export commonly used types
pub use access_logger::{init_access_logger, log_access, AccessLogEntry, AccessLogger};
pub use cache::{CacheLookup, ResponseCache, ResponseCacheConfig};
pub use compression::{compression_middleware, CompressionConfig, CompressionState};
pub use config::{ConfigManager, Http3Config, OtelConfig, ProxyConfig};
pub use fingerprint::{
    fingerprint_middleware, FingerprintExtractor, FingerprintInfo, FingerprintMiddlewareState,
    FingerprintResult, FingerprintStats, Ja3Fingerprint,
};
pub use http3_features::{
    http3_features_middleware, EarlyHintsConfig, EarlyHintsState, Http3FeaturesState, LinkHint,
    PreloadRule, PriorityConfig, PriorityState, ResourcePriority,
};
pub use http_listener::{
    run_http_listener, run_http_listener_with_fingerprint,
    run_http_listener_with_fingerprint_and_resolver, run_http_redirect_server,
};
#[cfg(feature = "pqc")]
pub use http_listener::{run_http_listener_pqc, run_http_listener_pqc_with_fingerprint};
pub use load_balancer::{
    extract_session_cookie, BackendPool as LbBackendPool, BackendServer, LoadBalancer, PoolStats,
    SelectionContext, SessionCookieConfig,
};
pub use otel::{
    extract_context_from_headers, extract_context_from_map, inject_current_context_into_headers,
    inject_current_context_into_map, set_parent_from_headers, set_parent_from_map,
};
// Extended PQC support with unified configuration
pub use acme::{AcmeConfig, AcmeService, AcmeStatusInfo, CertificateUpdate, ChallengeType};
pub use ocsp::{OcspConfig, OcspService, OcspStatus, OcspStatusInfo};
#[cfg(feature = "pqc")]
pub use pqc_extended::verify_openssl_provider;
pub use pqc_extended::{
    ExtendedPqcConfig, KeySecurityCheck, PqcCapabilities, PqcKem, PqcSignature, SecurityLevel,
    TlsBackend,
};
#[cfg(feature = "pqc")]
pub use pqc_tls::openssl_pqc;
pub use pqc_tls::{verify_pqc_support, PqcKemAlgorithm, PqcStatus, PqcTlsProvider};
pub use proxy::BackendPool;
pub use rate_limiter::{
    build_context_from_request, AdvancedRateLimitConfig, AdvancedRateLimiter, RateLimitContext,
    RateLimitKey, RateLimitKeyType, RateLimitResult, RateLimiterSnapshot,
};
pub use security::{security_middleware, SecurityState};
pub use tls::TlsProvider;
pub use tls_acceptor::{FingerprintedConnection, FingerprintingTlsAcceptor};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Library name
pub const NAME: &str = env!("CARGO_PKG_NAME");
