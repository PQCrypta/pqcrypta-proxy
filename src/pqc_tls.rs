// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-Quantum Cryptography TLS Provider
//!
//! Implements hybrid PQC key exchange using OpenSSL 3.5+ with native ML-KEM support.
#![allow(unsafe_code)] // Required for OpenSSL FFI bindings
//! Supports:
//! - X25519MLKEM768 (IETF hybrid - recommended)
//! - SecP256r1MLKEM768
//! - SecP384r1MLKEM1024
//! - ML-KEM-512/768/1024 (pure PQC)
//!
//! All paths are configurable via PqcConfig - no hardcoded paths.

use parking_lot::RwLock;
use tracing::{error, info, warn};

use crate::config::{ClientAuth, PqcConfig, TlsConfig};

/// Supported PQC KEM algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcKemAlgorithm {
    /// X25519 + ML-KEM-768 hybrid (IETF standard, recommended)
    X25519MlKem768,
    /// SecP256r1 + ML-KEM-768 hybrid
    SecP256r1MlKem768,
    /// SecP384r1 + ML-KEM-1024 hybrid
    SecP384r1MlKem1024,
    /// X448 + ML-KEM-1024 hybrid
    X448MlKem1024,
    /// curveSM2 + ML-KEM-768 hybrid (draft-yang-tls-hybrid-sm2-mlkem, 0x11EE).
    /// OpenSSL has it from 4.0; rustls through the vendored fork's `sm2`.
    CurveSm2MlKem768,
    /// Pure ML-KEM-512 (NIST Level 1)
    MlKem512,
    /// Pure ML-KEM-768 (NIST Level 3)
    MlKem768,
    /// Pure ML-KEM-1024 (NIST Level 5)
    MlKem1024,
    /// Kyber768 (pre-NIST round-3 draft — not FIPS 203 compliant)
    /// Gated behind the `legacy-pqc` compile-time feature.  Only available for
    /// backward-compatibility with deployments that have not yet migrated to
    /// the finalised ML-KEM standard.  Not suitable for new deployments.
    #[cfg(feature = "legacy-pqc")]
    Kyber768,
    /// X25519 + Kyber768 hybrid (pre-NIST round-3 draft — not FIPS 203 compliant)
    /// Gated behind the `legacy-pqc` compile-time feature.  See Kyber768 note above.
    #[cfg(feature = "legacy-pqc")]
    X25519Kyber768,
}

impl PqcKemAlgorithm {
    /// Get OpenSSL group name for this algorithm
    pub fn openssl_name(&self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::SecP256r1MlKem768 => "SecP256r1MLKEM768",
            Self::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
            Self::X448MlKem1024 => "X448MLKEM1024",
            Self::CurveSm2MlKem768 => "curveSM2MLKEM768",
            // OpenSSL's TLS group names. "ML-KEM-1024" is its algorithm name,
            // which set_groups_list rejects, so a pure ML-KEM preference was
            // silently not offered.
            Self::MlKem512 => "MLKEM512",
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
            #[cfg(feature = "legacy-pqc")]
            Self::Kyber768 => "kyber768",
            #[cfg(feature = "legacy-pqc")]
            Self::X25519Kyber768 => "x25519_kyber768",
        }
    }

    /// Get security level (NIST level)
    pub fn security_level(&self) -> u8 {
        match self {
            Self::MlKem512 => 1,
            Self::X25519MlKem768
            | Self::SecP256r1MlKem768
            | Self::CurveSm2MlKem768
            | Self::MlKem768 => 3,
            #[cfg(feature = "legacy-pqc")]
            Self::Kyber768 | Self::X25519Kyber768 => 3,
            Self::SecP384r1MlKem1024 | Self::X448MlKem1024 | Self::MlKem1024 => 5,
        }
    }

    /// Whether a FIPS build may offer it ([`fips_approved_group`]).
    ///
    /// ML-KEM, and the hybrids whose first component is approved.
    pub fn fips_approved(&self) -> bool {
        match self {
            Self::X25519MlKem768
            | Self::SecP256r1MlKem768
            | Self::SecP384r1MlKem1024
            | Self::MlKem512
            | Self::MlKem768
            | Self::MlKem1024 => true,
            Self::X448MlKem1024 | Self::CurveSm2MlKem768 => false,
            #[cfg(feature = "legacy-pqc")]
            Self::Kyber768 | Self::X25519Kyber768 => false,
        }
    }

    /// Is this a hybrid algorithm (classical + PQC)?
    pub fn is_hybrid(&self) -> bool {
        match self {
            Self::X25519MlKem768
            | Self::SecP256r1MlKem768
            | Self::SecP384r1MlKem1024
            | Self::X448MlKem1024
            | Self::CurveSm2MlKem768 => true,
            #[cfg(feature = "legacy-pqc")]
            Self::X25519Kyber768 => true,
            _ => false,
        }
    }

    /// Parse from string
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().replace("-", "").replace("_", "").as_str() {
            "x25519mlkem768" => Some(Self::X25519MlKem768),
            "secp256r1mlkem768" | "p256mlkem768" => Some(Self::SecP256r1MlKem768),
            "secp384r1mlkem1024" | "p384mlkem1024" => Some(Self::SecP384r1MlKem1024),
            "x448mlkem1024" => Some(Self::X448MlKem1024),
            "curvesm2mlkem768" | "sm2mlkem768" => Some(Self::CurveSm2MlKem768),
            "mlkem512" => Some(Self::MlKem512),
            "mlkem768" => Some(Self::MlKem768),
            "mlkem1024" => Some(Self::MlKem1024),
            #[cfg(feature = "legacy-pqc")]
            "kyber768" => {
                warn!(
                    "⚠️  DEPRECATED: Kyber768 is a pre-NIST round-3 draft (not FIPS 203). \
                     It is NOT interoperable with ML-KEM-compliant peers and lacks the \
                     security guarantees of the finalised standard. \
                     Migrate to X25519MlKem768 or another FIPS 203 algorithm."
                );
                Some(Self::Kyber768)
            }
            #[cfg(feature = "legacy-pqc")]
            "x25519kyber768" => {
                warn!(
                    "⚠️  DEPRECATED: X25519Kyber768 is a pre-NIST round-3 draft hybrid \
                     (not FIPS 203). It is NOT interoperable with ML-KEM-compliant peers. \
                     Migrate to X25519MlKem768 (IETF standard, FIPS 203 compliant)."
                );
                Some(Self::X25519Kyber768)
            }
            _ => None,
        }
    }

    /// Get all available hybrid algorithms (recommended order)
    pub fn recommended_hybrids() -> Vec<Self> {
        vec![
            Self::X25519MlKem768,     // IETF standard, best compatibility
            Self::SecP256r1MlKem768,  // NIST curve variant
            Self::SecP384r1MlKem1024, // Higher security
            Self::X448MlKem1024,      // Maximum security
            Self::CurveSm2MlKem768,   // SM2 deployments (OpenSSL 4.0+, rustls fork)
        ]
    }

    /// Every algorithm this build knows: the hybrids in recommended order, then
    /// pure ML-KEM
    pub fn all() -> Vec<Self> {
        let mut all = Self::recommended_hybrids();
        all.extend([Self::MlKem512, Self::MlKem768, Self::MlKem1024]);
        #[cfg(feature = "legacy-pqc")]
        all.extend([Self::Kyber768, Self::X25519Kyber768]);
        all
    }
}

/// PQC TLS provider status
#[derive(Debug, Clone)]
pub struct PqcStatus {
    /// Whether PQC is available on this system
    pub available: bool,
    /// OpenSSL version string
    pub openssl_version: String,
    /// The post-quantum TLS groups the linked libssl accepts, by OpenSSL name
    pub available_kems: Vec<String>,
    /// Currently configured KEM
    pub configured_kem: Option<PqcKemAlgorithm>,
    /// Whether hybrid mode is active
    pub hybrid_mode: bool,
    /// Error message if PQC is not available
    pub error: Option<String>,
}

/// What the OpenSSL this process links can do, asked of the library itself.
///
/// The startup checks used to run an `openssl` binary (`openssl_path`, or
/// `/usr/local/openssl-3.5/bin/openssl` by default) and read its `version` and
/// `list -kem-algorithms`. That answered for whichever build sat at the path,
/// not for the libssl the listeners use: a host whose binary was another
/// release reported that release, and one without the default path logged
/// "PQC not available" while its listeners negotiated ML-KEM.
#[cfg(feature = "pqc")]
pub mod linked {
    use openssl::ssl::{SslContext, SslMethod};

    /// The linked library's version line ("OpenSSL 4.0.3 29 Sep 2026")
    pub fn version() -> &'static str {
        openssl::version::version()
    }

    /// Of `groups`, the TLS groups the linked libssl offers, in the order given.
    ///
    /// Each is set alone on a scratch context with `SSL_CTX_set1_groups_list`,
    /// the call the listeners make, with the providers this process loaded, so
    /// a group is counted exactly when a listener could offer it.
    pub fn tls_groups<'a>(groups: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
        let Ok(mut ctx) = SslContext::builder(SslMethod::tls_server()) else {
            return Vec::new();
        };
        groups
            .into_iter()
            .filter(|group| ctx.set_groups_list(group).is_ok())
            .collect()
    }

    /// Whether the linked libcrypto implements a signature algorithm, by its
    /// OpenSSL name ("ML-DSA-87"): `EVP_SIGNATURE_fetch` from the default
    /// library context, which is where the listeners' keys are used
    pub fn has_signature(name: &str) -> bool {
        let Ok(name) = std::ffi::CString::new(name) else {
            return false;
        };
        openssl::init();
        // SAFETY: a null library context and property query are the defaults;
        // `name` outlives the call, and a fetched algorithm is freed at once.
        let signature = unsafe {
            openssl_sys::EVP_SIGNATURE_fetch(std::ptr::null_mut(), name.as_ptr(), std::ptr::null())
        };
        if signature.is_null() {
            // A failed fetch queues an error nothing else should read
            drop(openssl::error::ErrorStack::get());
            return false;
        }
        // SAFETY: fetched above, not used again
        unsafe { openssl_sys::EVP_SIGNATURE_free(signature) };
        true
    }
}

/// Whether an `experimental_groups` entry is a hybrid: the OQS provider
/// names one for its classical half (p384_frodo976shake, bp256_mlkem512).
pub fn experimental_group_is_hybrid(name: &str) -> bool {
    [
        "p256_", "p384_", "p521_", "x25519_", "x448_", "bp256_", "bp384_", "bp512_",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

/// The IANA registry's ML-KEM groups, by code point: (NIST level, hybrid).
///
/// Every other post-quantum group a provider carries (FrodoKEM, HQC, BIKE,
/// the OQS hybrids) is experimental, offered in a tuple of its own after
/// these.
pub fn standard_pq_group(id: u16) -> Option<(u8, bool)> {
    match id {
        0x0200 => Some((1, false)),
        0x0201 => Some((3, false)),
        0x0202 => Some((5, false)),
        // SecP256r1MLKEM512, X25519MLKEM512
        0x11E9 | 0x11EA => Some((1, true)),
        // SecP256r1MLKEM768, X25519MLKEM768, curveSM2MLKEM768
        0x11EB | 0x11EC | 0x11EE => Some((3, true)),
        // SecP384r1MLKEM1024
        0x11ED => Some((5, true)),
        _ => None,
    }
}

/// Whether FIPS 140-3 approves the key exchange of TLS group `id`.
///
/// The NIST curves (SP 800-186), the safe-prime finite-field groups (SP 800-56A),
/// ML-KEM (FIPS 203), and a hybrid whose first component is approved, which
/// SP 800-56C rev 2 lets control approval and rustls rates its own groups by
/// (X25519MLKEM768 sends its ML-KEM share first), the three the FIPS module
/// implements. Not X25519, X448, the brainpool curves, curveSM2 and its
/// hybrid, nor a group an OpenSSL provider adds (oqs-provider's
/// SecP256r1MLKEM512 among them: its ML-KEM is not the module's).
pub const fn fips_approved_group(id: u16) -> bool {
    matches!(
        id,
        // P-256, P-384, P-521
        0x0017 | 0x0018 | 0x0019
        // ffdhe2048 to ffdhe8192
        | 0x0100
            ..=0x0104
        // ML-KEM-512, -768, -1024
        | 0x0200 | 0x0201 | 0x0202
        // SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024
        | 0x11EB | 0x11EC | 0x11ED
    )
}

/// The classical tuple the OpenSSL listener offers.
///
/// P-384, P-256 and X25519 (RFC 8446 section 9.1: P-256 MUST, X25519 SHOULD),
/// and in a FIPS build P-384 and P-256 alone ([`fips_approved_group`])
pub const CLASSICAL_TUPLE: &str = if cfg!(feature = "fips") {
    "P-384:P-256"
} else {
    "P-384:P-256:X25519"
};

/// Whether a listener may offer TLS group `id` in this build.
///
/// In a FIPS build (`--features fips`) the approved ones ([`fips_approved_group`]),
/// on both listeners alike, so the FIPS mode the proxy announces holds for key
/// exchange; in any other, all.
pub const fn fips_allows(id: u16) -> bool {
    !cfg!(feature = "fips") || fips_approved_group(id)
}

/// The order within an ML-KEM tier, strongest first: pure ML-KEM-1024 leads
/// (the CNSA 2.0 TLS profile admits nothing else), then the hybrids, the
/// most deployed first, then pure ML-KEM.
#[cfg(feature = "pqc")]
const STANDARD_PQ_ORDER: [u16; 9] = [
    0x0202, 0x11ED, 0x11EC, 0x11EB, 0x11EE, 0x0201, 0x11EA, 0x11E9, 0x0200,
];

/// The classical groups that lead their tuple: P-384, P-256 (RFC 8446
/// section 9.1 MUST), X25519 (SHOULD), as every listener has offered them
#[cfg(feature = "pqc")]
const CLASSICAL_ORDER: [u16; 3] = [0x0018, 0x0017, 0x001D];

/// A group in an offer: the name the OpenSSL listener sets, the code point
/// the rustls listeners match
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedGroup {
    pub name: String,
    pub id: u16,
}

/// Under `offer_every_group`: every TLS 1.3 group the loaded providers
/// carry, in the tuples both transports offer (see [`plan_every_group`]).
#[cfg(feature = "pqc")]
pub fn every_group_tuples(config: &PqcConfig) -> Vec<Vec<PlannedGroup>> {
    plan_every_group(crate::provider_kx::provider_groups(), config)
}

/// `groups` (the providers' TLS-GROUP statement) as an offer, shaped by `config`.
///
/// Tuples of comparable strength: the IANA ML-KEM groups by
/// NIST level (5, 3, 1), then every other key-encapsulation group a provider
/// carries (FrodoKEM, HQC, BIKE and their hybrids: `experimental_groups`
/// first as listed, then by level and hybrids first), then every classical
/// group (P-384, P-256, X25519 first). Each code point once, under the first
/// name its provider gives it; a group the provider does not allow in TLS
/// 1.3 is left out.
///
/// `require_hybrid` keeps only hybrids, `min_security_level` holds the
/// ML-KEM groups to that level, and `fallback_to_classical` off (or
/// `require_hybrid`) leaves the classical tuple out, as in the configured
/// offer.
#[cfg(feature = "pqc")]
pub fn plan_every_group(
    groups: &[crate::provider_kx::ProviderGroup],
    config: &PqcConfig,
) -> Vec<Vec<PlannedGroup>> {
    let mut seen = std::collections::HashSet::new();
    let unique: Vec<&crate::provider_kx::ProviderGroup> = groups
        .iter()
        .filter(|g| g.tls13 && fips_allows(g.id) && seen.insert(g.id))
        .collect();
    let planned = |g: &crate::provider_kx::ProviderGroup| PlannedGroup {
        name: g.name.clone(),
        id: g.id,
    };
    let named = |name: &str| {
        std::iter::once(&config.preferred_kem)
            .chain(config.additional_kems.iter())
            .position(|k| k.eq_ignore_ascii_case(name))
    };
    let mut tuples = Vec::new();
    for level in [5u8, 3, 1] {
        let mut tier: Vec<&crate::provider_kx::ProviderGroup> = unique
            .iter()
            .copied()
            .filter(|g| {
                standard_pq_group(g.id).is_some_and(|(l, hybrid)| {
                    l == level
                        && l >= config.min_security_level
                        && (hybrid || !config.require_hybrid)
                })
            })
            .collect();
        tier.sort_by_key(|g| {
            let rank = STANDARD_PQ_ORDER.iter().position(|id| *id == g.id);
            let hybrid = standard_pq_group(g.id).is_some_and(|(_, hybrid)| hybrid);
            // MLKEM1024 leads its tier, then the hybrids, then pure ML-KEM
            // (`crate::tls::group_tuples` ranks a tier so); within each, the
            // named groups as listed, then the order above
            (
                g.id != 0x0202,
                !hybrid,
                named(&g.name).unwrap_or(usize::MAX),
                rank.unwrap_or(usize::MAX),
            )
        });
        if !tier.is_empty() {
            tuples.push(tier.into_iter().map(planned).collect());
        }
    }

    let level = |g: &crate::provider_kx::ProviderGroup| match g.security_bits {
        0..=128 => 1u8,
        129..=192 => 3,
        _ => 5,
    };
    let mut experimental: Vec<&crate::provider_kx::ProviderGroup> = unique
        .iter()
        .copied()
        .filter(|g| {
            g.kem
                && standard_pq_group(g.id).is_none()
                && (!config.require_hybrid || experimental_group_is_hybrid(&g.name))
        })
        .collect();
    experimental.sort_by_key(|g| {
        let listed = config
            .experimental_groups
            .iter()
            .position(|e| e.eq_ignore_ascii_case(&g.name));
        (
            listed.is_none(),
            listed,
            std::cmp::Reverse(level(g)),
            !experimental_group_is_hybrid(&g.name),
            g.id,
        )
    });
    if !experimental.is_empty() {
        tuples.push(experimental.into_iter().map(planned).collect());
    }

    if config.fallback_to_classical && !config.require_hybrid {
        // Every elliptic-curve group, and none of RFC 7919's finite-field
        // ones: a finite-field share costs a modular exponentiation as wide as
        // the group (8,192 bits for ffdhe8192), far more than an elliptic
        // curve of the same strength, and a TLS 1.3 client that offers one
        // also offers an elliptic curve.
        let mut classical: Vec<&crate::provider_kx::ProviderGroup> = unique
            .iter()
            .copied()
            .filter(|g| !g.kem && standard_pq_group(g.id).is_none() && !is_ffdhe(g.id))
            .collect();
        classical.sort_by_key(|g| {
            (
                CLASSICAL_ORDER
                    .iter()
                    .position(|id| *id == g.id)
                    .unwrap_or(CLASSICAL_ORDER.len()),
                std::cmp::Reverse(g.security_bits),
                g.id,
            )
        });
        if !classical.is_empty() {
            tuples.push(classical.into_iter().map(planned).collect());
        }
    }
    tuples
}

/// A finite-field Diffie-Hellman group: RFC 7919's code points (0x0100 to
/// 0x01FF, ffdhe2048 to ffdhe8192 and the private-use range).
#[cfg(feature = "pqc")]
pub(crate) const fn is_ffdhe(id: u16) -> bool {
    matches!(id, 0x0100..=0x01FF)
}

/// The `experimental_groups` entries a listener offers, in the order listed.
///
/// All of them, or under `require_hybrid` only their hybrids. One selection
/// for the OpenSSL listeners and the rustls (QUIC) ones, so TCP and QUIC
/// offer the same groups.
pub fn offered_experimental_groups(config: &PqcConfig) -> Vec<&str> {
    config
        .experimental_groups
        .iter()
        .map(String::as_str)
        .filter(|g| !config.require_hybrid || experimental_group_is_hybrid(g))
        .collect()
}

/// An `experimental_groups` entry: a provider's group name, and neither a
/// standard ML-KEM group nor a classical one, which have their own settings
/// and their own place in the offer.
pub fn check_experimental_group(name: &str) -> Result<(), String> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(format!("\"{}\" is not an OpenSSL group name", name));
    }
    if PqcKemAlgorithm::from_str(name).is_some() {
        return Err(format!(
            "{} is a standard ML-KEM group: name it in additional_kems",
            name
        ));
    }
    let lower = name.to_ascii_lowercase();
    if matches!(lower.as_str(), "x25519" | "x448")
        || ["secp", "prime", "ffdhe", "brainpool"]
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    {
        return Err(format!(
            "{} is a classical group: the classical fallback is fallback_to_classical",
            name
        ));
    }
    Ok(())
}

/// Whether `openssl version` output names an OpenSSL with native ML-KEM:
/// 3.5 or later, read as numbers.
///
/// This was three copies of `contains("3.5") || contains("3.6") ||
/// contains("3.7")`, which refused OpenSSL 4.0.3 as "requires 3.5+" (and with
/// `require_pqc_provider` the proxy would not start on it), would have refused
/// 3.8 and every later release the same way, and matched a "3.5" anywhere in
/// the line. When the binary and its library differ ("OpenSSL 3.0.13 ...
/// (Library: OpenSSL 3.5.5 ...)"), the library is what provides the KEMs, so
/// its version is the one read. LibreSSL and other forks print their own name
/// and are not OpenSSL.
pub fn openssl_has_native_mlkem(version_output: &str) -> bool {
    let line = version_output.trim();
    let reported = match line.find("(Library: ") {
        Some(at) => &line[at + "(Library: ".len()..],
        None => line,
    };
    let Some(rest) = reported.strip_prefix("OpenSSL ") else {
        return false;
    };
    let mut parts = rest
        .split(|c: char| !c.is_ascii_digit())
        .take(2)
        .map(|n| n.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= (3, 5),
        _ => false,
    }
}

/// PQC TLS Provider
pub struct PqcTlsProvider {
    /// PQC configuration
    config: RwLock<PqcConfig>,
    /// Current status
    status: RwLock<PqcStatus>,
    /// Configured groups string for OpenSSL
    groups_string: RwLock<String>,
    /// `[tls]` settings the OpenSSL contexts apply; see [`OpensslTlsSettings`].
    /// Behind a lock so a reloaded `[tls]` reaches the contexts rebuilt from it.
    tls_settings: RwLock<OpensslTlsSettings>,
}

/// The `[tls]` settings every OpenSSL context this provider builds applies.
///
/// The OpenSSL listener fixed TLS 1.3 and never asked for a client
/// certificate, whatever `tls.min_version` and `tls.require_client_cert` said,
/// while the QUIC listener honoured both. These are the same two settings
/// `crate::tls::ServerTlsPolicy` carries for the rustls listeners.
#[derive(Debug, Clone)]
pub struct OpensslTlsSettings {
    /// `tls.min_version == "1.3"`.
    pub tls13_only: bool,
    /// Whether clients are asked for a certificate; see `ProxyConfig::client_auth`.
    pub client_auth: ClientAuth,
    /// `tls.ca_cert_path`: the CA client certificates are verified against, or
    /// `None` for the system roots.
    pub client_ca: Option<std::path::PathBuf>,
    /// Early data a session ticket allows: `tls.zero_rtt_max_early_data` when
    /// `tls.enable_0rtt`, otherwise 0. Non-zero also turns on OpenSSL's own
    /// replay protection, and obliges every connection to be accepted through
    /// `SSL_read_early_data` (`crate::early_data::EarlyOpenssl`).
    pub max_early_data: u32,
    /// `tls.session_ticket_lifetime_secs`: how long the session ticket keys
    /// are used before new ones are made ([`ticket_keys`])
    pub ticket_lifetime_secs: u32,
}

impl Default for OpensslTlsSettings {
    /// TLS 1.3 only, no client authentication: what the contexts did before
    /// they read the configuration.
    fn default() -> Self {
        Self {
            tls13_only: true,
            client_auth: ClientAuth::None,
            client_ca: None,
            max_early_data: 0,
            ticket_lifetime_secs: TlsConfig::default().session_ticket_lifetime_secs,
        }
    }
}

impl OpensslTlsSettings {
    pub fn from_config(tls: &TlsConfig, client_auth: ClientAuth) -> Self {
        Self {
            tls13_only: tls.min_version == "1.3",
            client_auth,
            client_ca: tls.ca_cert_path.clone(),
            max_early_data: if tls.enable_0rtt {
                tls.zero_rtt_max_early_data
            } else {
                0
            },
            ticket_lifetime_secs: tls.session_ticket_lifetime_secs,
        }
    }
}

/// The session ticket keys of every OpenSSL context this process builds: a
/// key name (16 bytes), an HMAC key and an AES-256 key (32 each), as
/// `SSL_CTX_set_tlsext_ticket_keys` takes them.
///
/// One set for the process, not one per context: a context is rebuilt on
/// every TLS reload (an ECH key rotated, a certificate renewed) and the SNI
/// contexts with it, and each made its own keys, so a reload ended every
/// client's resumption. The set is made again once it has been in use for
/// `lifetime_secs`, at the next context built after that, so a key does not
/// outlive the tickets it seals by more than the time to the next reload.
#[cfg(feature = "pqc")]
fn ticket_keys(lifetime_secs: u32) -> [u8; 80] {
    use std::sync::Mutex;
    static KEYS: Mutex<Option<([u8; 80], std::time::Instant)>> = Mutex::new(None);
    let mut keys = KEYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let lifetime = std::time::Duration::from_secs(u64::from(lifetime_secs.max(1)));
    match *keys {
        Some((current, made)) if made.elapsed() < lifetime => current,
        _ => {
            let mut fresh = [0u8; 80];
            openssl::rand::rand_bytes(&mut fresh).expect("the OpenSSL random generator");
            *keys = Some((fresh, std::time::Instant::now()));
            fresh
        }
    }
}

/// The application protocols the TCP listeners serve, by ALPN, in the
/// server's order of preference.
pub const TCP_APPLICATIONS: [&str; 2] = ["h2", "http/1.1"];
#[cfg(feature = "pqc")]
const TCP_APPLICATIONS_WIRE: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The first of `ours`, in our order, that the client's ALPN list offers.
///
/// A client that offers none of them is refused with a fatal
/// no_application_protocol alert, as RFC 7301 section 3.2 requires ("SHALL").
/// The callback runs only when the ClientHello carries ALPN at all, so a
/// client that names no protocol still connects. A malformed list (a length
/// past its end) offers nothing.
#[cfg(feature = "pqc")]
pub(crate) fn select_application<'a>(
    client_protos: &[u8],
    ours: &[&'a [u8]],
) -> Result<&'a [u8], openssl::ssl::AlpnError> {
    let mut offered = Vec::new();
    let mut pos = 0;
    while pos < client_protos.len() {
        let len = usize::from(client_protos[pos]);
        let Some(name) = client_protos.get(pos + 1..pos + 1 + len) else {
            break;
        };
        offered.push(name);
        pos += 1 + len;
    }
    ours.iter()
        .find(|ours| offered.contains(ours))
        .copied()
        .ok_or(openssl::ssl::AlpnError::ALERT_FATAL)
}

impl PqcTlsProvider {
    /// Create new PQC TLS provider
    pub fn new(config: &PqcConfig) -> Self {
        let provider = Self {
            config: RwLock::new(config.clone()),
            status: RwLock::new(PqcStatus {
                available: false,
                openssl_version: String::new(),
                available_kems: Vec::new(),
                configured_kem: None,
                hybrid_mode: false,
                error: None,
            }),
            groups_string: RwLock::new(String::new()),
            tls_settings: RwLock::new(OpensslTlsSettings::default()),
        };

        // Initialize and check availability
        provider.initialize();
        provider
    }

    /// Apply the `[tls]` settings to every context this provider builds.
    #[must_use]
    pub fn with_tls_settings(self, tls: &TlsConfig, client_auth: ClientAuth) -> Self {
        self.update_tls_settings(tls, client_auth);
        self
    }

    /// Replace the `[tls]` settings, for contexts built from now on: a reloaded
    /// configuration, which the OpenSSL listeners then rebuild their contexts
    /// from.
    pub fn update_tls_settings(&self, tls: &TlsConfig, client_auth: ClientAuth) {
        *self.tls_settings.write() = OpensslTlsSettings::from_config(tls, client_auth);
    }

    /// The `[tls]` settings the OpenSSL contexts apply.
    pub fn tls_settings(&self) -> OpensslTlsSettings {
        self.tls_settings.read().clone()
    }

    /// Initialize the PQC provider
    fn initialize(&self) {
        let config = self.config.read().clone();

        if !config.enabled {
            info!("PQC hybrid key exchange disabled by configuration");
            return;
        }

        // Check OpenSSL 3.5 availability
        match Self::check_linked_openssl() {
            Ok((version, kems)) => {
                let mut status = self.status.write();
                status.available = true;
                status.openssl_version = version;
                status.available_kems = kems.clone();

                // Parse preferred KEM
                let preferred = PqcKemAlgorithm::from_str(&config.preferred_kem);

                // A non-empty but unrecognised value silently falls through to the
                // recommended-hybrid chain, which previously masked stale config such
                // as the deprecated `x25519_kyber768` name. Surface it so metrics and
                // the admin API never advertise a KEM that isn't actually offered.
                if preferred.is_none() && !config.preferred_kem.trim().is_empty() {
                    warn!(
                        "preferred_kem = \"{}\" was not recognised (legacy Kyber names \
                         require the `legacy-pqc` build feature); falling back to the \
                         recommended hybrid order starting with X25519MLKEM768",
                        config.preferred_kem
                    );
                }

                // Build groups string with fallback chain
                let groups = Self::build_groups_string(&config, &kems, preferred);
                *self.groups_string.write() = groups.clone();

                status.configured_kem = preferred;
                status.hybrid_mode = preferred.map(|k| k.is_hybrid()).unwrap_or(true);

                info!("PQC TLS initialized successfully");
                info!("  OpenSSL version: {}", status.openssl_version);
                info!("  Available KEMs: {}", status.available_kems.len());
                info!("  Configured groups: {}", groups);
                if let Some(kem) = preferred {
                    info!(
                        "  Preferred KEM: {} (Security Level {})",
                        kem.openssl_name(),
                        kem.security_level()
                    );
                }
            }
            Err(e) => {
                let mut status = self.status.write();
                status.available = false;
                status.error = Some(e.clone());

                if config.require_pqc_provider {
                    error!("PQC required but not available: {}", e);
                } else {
                    warn!("PQC not available, falling back to classical TLS: {}", e);
                }
            }
        }
    }

    /// The linked OpenSSL's version, and the post-quantum TLS groups it offers
    /// (see [`linked`]): the PQC listeners' own library, asked directly.
    #[cfg(feature = "pqc")]
    fn check_linked_openssl() -> Result<(String, Vec<String>), String> {
        let version = linked::version().to_string();
        if !openssl_has_native_mlkem(&version) {
            return Err(format!(
                "OpenSSL version {version} does not support native ML-KEM (requires 3.5 or later)"
            ));
        }
        let known = PqcKemAlgorithm::all();
        let groups: Vec<String> =
            linked::tls_groups(known.iter().map(PqcKemAlgorithm::openssl_name))
                .into_iter()
                .map(String::from)
                .collect();
        if groups.is_empty() {
            return Err(format!(
                "{version} offers none of the post-quantum TLS groups this build knows"
            ));
        }
        Ok((version, groups))
    }

    #[cfg(not(feature = "pqc"))]
    fn check_linked_openssl() -> Result<(String, Vec<String>), String> {
        Err("built without the `pqc` feature: no OpenSSL is linked".to_string())
    }

    /// Build OpenSSL groups string for TLS configuration
    fn build_groups_string(
        config: &PqcConfig,
        available_kems: &[String],
        preferred: Option<PqcKemAlgorithm>,
    ) -> String {
        // Every group the providers carry, in the tuples the rustls listeners
        // take them in too (`crate::tls::server_provider`)
        #[cfg(feature = "pqc")]
        if config.offer_every_group {
            if !config.fallback_to_classical || config.require_hybrid {
                warn!(
                    "offer_every_group: {}, so no classical group is offered and clients \
                     without post-quantum support cannot complete a handshake",
                    if config.require_hybrid {
                        "require_hybrid is set"
                    } else {
                        "fallback_to_classical is off"
                    }
                );
            }
            return every_group_tuples(config)
                .iter()
                .map(|tuple| {
                    tuple
                        .iter()
                        .map(|g| g.name.as_str())
                        .collect::<Vec<_>>()
                        .join(":")
                })
                .collect::<Vec<_>>()
                .join("/");
        }
        // (name, NIST level, hybrid) of each post-quantum group offered
        let mut groups: Vec<(&'static str, u8, bool)> = Vec::new();

        // In order: preferred_kem, then additional_kems as listed, then every
        // recommended hybrid. A pure ML-KEM group is offered only when named
        // (preferred or additional) and never under require_hybrid, whose point
        // is that every negotiated group carries a classical and a
        // post-quantum component so a break of either alone is not enough.
        // min_security_level drops groups below the NIST level. The last two
        // were read by nothing until 2026-09-24.
        let mut named: Vec<PqcKemAlgorithm> = preferred.into_iter().collect();
        for name in &config.additional_kems {
            match PqcKemAlgorithm::from_str(name) {
                Some(kem) => named.push(kem),
                None => warn!("additional_kems: \"{}\" is not a known KEM; ignored", name),
            }
        }
        let candidates = named.iter().map(|k| (*k, true)).chain(
            PqcKemAlgorithm::recommended_hybrids()
                .into_iter()
                .map(|k| (k, false)),
        );
        for (kem, explicit) in candidates {
            let name = kem.openssl_name();
            if groups.iter().any(|(g, _, _)| *g == name) {
                continue;
            }
            if cfg!(feature = "fips") && !kem.fips_approved() {
                if explicit {
                    warn!(
                        "{} is not FIPS-approved; a FIPS build does not offer it",
                        name
                    );
                }
                continue;
            }
            if !kem.is_hybrid() && (config.require_hybrid || !explicit) {
                if explicit {
                    warn!(
                        "require_hybrid is set, so {} (pure PQC) is not offered",
                        name
                    );
                }
                continue;
            }
            if kem.security_level() < config.min_security_level {
                if explicit {
                    warn!(
                        "{} is NIST level {}, below min_security_level {}; not offered",
                        name,
                        kem.security_level(),
                        config.min_security_level
                    );
                }
                continue;
            }
            if available_kems.iter().any(|k| k == name) {
                groups.push((name, kem.security_level(), kem.is_hybrid()));
            }
        }

        // Tuples of comparable strength, "/" between them (OpenSSL 3.5): the
        // strongest NIST level first, hybrids ahead of pure ML-KEM within a
        // level, the classical fallback last. OpenSSL takes the first tuple
        // holding a group the client supports, asking with a HelloRetryRequest
        // when the client sent no key share for it, so a client that lists a
        // classical group first still gets a post-quantum one it supports.
        // As one colon-separated list, a single tuple, it took the client's
        // order: such a client got P-384 (OpenSSL's documentation warns that
        // this lets a network attacker downgrade). Browsers send an
        // X25519MLKEM768 key share and do not list ML-KEM-1024, so they still
        // get X25519MLKEM768 without a retry; a client that lists ML-KEM-1024
        // gets it, as CNSA 2.0 asks a server to prefer.
        // Within a level, hybrids lead (a break of ML-KEM alone is not enough),
        // except pure ML-KEM-1024: the CNSA 2.0 TLS profile admits nothing
        // else, and a CNSA client lists it first and must not be given a
        // hybrid, so it leads the level-5 tuple.
        let rank = |&(name, _, hybrid): &(&str, u8, bool)| match (name, hybrid) {
            ("MLKEM1024", _) => 0,
            (_, true) => 1,
            _ => 2,
        };
        groups.sort_by(|a, b| b.1.cmp(&a.1).then(rank(a).cmp(&rank(b))));
        let mut tuples: Vec<String> = Vec::new();
        for level in [5u8, 3, 1] {
            let tier: Vec<&str> = groups
                .iter()
                .filter(|(_, l, _)| *l == level)
                .map(|(n, _, _)| *n)
                .collect();
            if !tier.is_empty() {
                tuples.push(tier.join(":"));
            }
        }

        // Classical fallback: one tuple, P-384, P-256 and X25519. A client's
        // own classical key share is used where it sent one, so a client with
        // no ML-KEM (Safari 18 and earlier, which shares X25519) completes in
        // one round trip; one that sent no share we accept is asked for P-384,
        // the strongest. RFC 8446 section 9.1 has every TLS 1.3 implementation
        // support P-256 (MUST) and X25519 (SHOULD); picotls's QUIC offers
        // nothing classical but P-256. Both transports take the same groups in
        // the same tuples (`tls::group_tuples`), so a DNS HTTPS record's
        // tls-supported-groups can state one list for both.
        //
        // require_hybrid wins over fallback_to_classical: a classical group is what
        // lets a client with no PQC support complete a handshake, so leaving it
        // in would make the setting meaningless. With it suppressed, such a
        // client finds no mutually supported group and the handshake fails —
        // which is the intended, and deliberately disruptive, behaviour.
        // Experimental groups (`experimental_groups`), a tuple of their own:
        // after standard ML-KEM, so a client that offers ML-KEM gets it, and
        // before the classical fallback, so a client that offers one of these
        // and a classical group gets post-quantum.
        let experimental = offered_experimental_groups(config);
        if cfg!(feature = "fips") {
            if !experimental.is_empty() {
                warn!(
                    "experimental_groups: none is FIPS-approved; a FIPS build offers none of {}",
                    experimental.join(", ")
                );
            }
        } else if !experimental.is_empty() {
            tuples.push(experimental.join(":"));
        }

        if config.fallback_to_classical && !config.require_hybrid {
            tuples.push(CLASSICAL_TUPLE.to_string());
        } else {
            // Warn whichever setting caused it. `require_hybrid` used to warn and
            // `fallback_to_classical = false` did not, so the more obscure of the
            // two routes to a client lockout was the silent one — and an operator
            // reading "fallback to classical" as a startup safety valve would have
            // cut off every non-ML-KEM client without a line in the log.
            let cause = if config.require_hybrid {
                "require_hybrid is set"
            } else {
                "fallback_to_classical is off"
            };
            warn!(
                "{}: no classical key-exchange group is offered, so clients without \
                 hybrid PQC support cannot complete a handshake at all",
                cause
            );
        }

        tuples.join("/")
    }

    /// Get current PQC status
    pub fn status(&self) -> PqcStatus {
        self.status.read().clone()
    }

    /// Check if PQC is available and enabled
    pub fn is_available(&self) -> bool {
        self.status.read().available
    }

    /// Get the configured groups string for OpenSSL
    pub fn groups_string(&self) -> String {
        self.groups_string.read().clone()
    }

    /// Update configuration
    pub fn update_config(&self, config: &PqcConfig) {
        *self.config.write() = config.clone();
        self.initialize();
    }
}

// ============================================================================
// OpenSSL 3.5+ PQC TLS Backend
// ============================================================================
// This module provides the OpenSSL-based TLS backend with native ML-KEM support.
// OpenSSL 3.5+ offers:
// - Multiple ML-KEM variants (512/768/1024)
// - Multiple hybrid modes (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)
// - Hardware acceleration for cryptographic operations
// - Broader ecosystem compatibility
//
// Use this backend when you need:
// - Maximum PQC algorithm flexibility
// - Hardware-accelerated cryptography
// - Compatibility with internal PKI systems
// ============================================================================

/// OpenSSL SSL context configuration for PQC
///
/// This module provides the OpenSSL 3.5+ TLS backend with native ML-KEM support.
/// Used by `http_listener::run_http_listener_pqc` for post-quantum TLS.
#[cfg(feature = "pqc")]
pub mod openssl_pqc {
    use super::{select_application, PqcTlsProvider, TCP_APPLICATIONS_WIRE};
    use crate::config::ClientAuth;
    use foreign_types::ForeignTypeRef;
    use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod, SslVerifyMode, SslVersion};
    use parking_lot::RwLock;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Arc;
    use tracing::{debug, info, warn};

    /// Live-reloadable OpenSSL SNI context map.
    ///
    /// `Arc<RwLock<...>>` is shared between the SNI servername callback (reader)
    /// and the ACME cert-update handler (writer).  A reload atomically replaces
    /// the whole [`SniContexts`], so in-flight handshakes complete against the
    /// old contexts while new handshakes immediately use the fresh certificates.
    pub type PqcSniMap = Arc<RwLock<SniContexts>>;

    /// The per-domain contexts, and the one for a client connecting by address.
    #[derive(Default)]
    pub struct SniContexts {
        /// domain → its context
        by_name: HashMap<String, Arc<openssl::ssl::SslContext>>,
        /// The context of the certificate that names this host's IP addresses
        /// ([`crate::tls::address_domain`]), for a ClientHello with no server
        /// name. Without one, such a client keeps the acceptor's default
        /// certificate, `tls.cert_path`.
        by_address: Option<Arc<openssl::ssl::SslContext>>,
    }

    impl SniContexts {
        /// The number of domain contexts
        pub fn len(&self) -> usize {
            self.by_name.len()
        }

        /// Whether no domain has a context
        pub fn is_empty(&self) -> bool {
            self.by_name.is_empty()
        }

        /// The context for a ClientHello's server name (its own, or the
        /// wildcard's that covers it), or for one without.
        ///
        /// An address in the server name is a client connecting by address:
        /// RFC 6066 3 does not allow one there, but GnuTLS clients such as
        /// kdig send it, and rustls (the QUIC listener) ignores it, so both
        /// listeners answer it as they answer no server name.
        fn for_server_name(&self, sni: Option<&str>) -> Option<Arc<openssl::ssl::SslContext>> {
            match sni {
                Some(name) if !is_address_literal(name) => {
                    crate::tls::covering_name(&self.by_name, name).cloned()
                }
                _ => self.by_address.clone(),
            }
        }
    }

    /// The DNS names a certificate file's leaf covers (its subjectAltName
    /// entries, a wildcard as written), lowercased, each keyed by itself for
    /// `crate::tls::covering_name`
    fn default_certificate_names(
        cert_path: &Path,
    ) -> Result<std::collections::HashMap<String, String>, String> {
        let pem = std::fs::read(cert_path)
            .map_err(|e| format!("Failed to read default certificate: {}", e))?;
        let leaf = openssl::x509::X509::from_pem(&pem)
            .map_err(|e| format!("Failed to parse default certificate: {}", e))?;
        Ok(leaf
            .subject_alt_names()
            .into_iter()
            .flatten()
            .filter_map(|name| name.dnsname().map(str::to_ascii_lowercase))
            .map(|name| (name.clone(), name))
            .collect())
    }

    /// Whether a server name is an IPv4 or IPv6 address, bracketed or not
    fn is_address_literal(name: &str) -> bool {
        name.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok()
    }

    /// Build a fresh `PqcSniMap` from all cert/key pairs in `certs_dir`.
    pub fn build_sni_map(
        certs_dir: &Path,
        pqc_provider: &PqcTlsProvider,
        http11_only_hosts: &[String],
    ) -> PqcSniMap {
        let map = build_sni_hashmap(certs_dir, pqc_provider, http11_only_hosts, None);
        info!("OpenSSL SNI map built: {} domain context(s)", map.len());
        Arc::new(RwLock::new(map))
    }

    /// Reload an existing `PqcSniMap` in-place by rescanning `certs_dir`.
    ///
    /// Called by each OpenSSL listener on every TLS reload (the admin API's,
    /// the certificate poller's, ACME's) and on a changed `[pqc]` or `[tls]`.
    /// The write lock is held only while swapping the `HashMap`; reads from the
    /// SNI callback are blocked for at most microseconds.
    pub fn reload_sni_map(
        sni_map: &PqcSniMap,
        certs_dir: &Path,
        pqc_provider: &PqcTlsProvider,
        http11_only_hosts: &[String],
    ) {
        // Built beside the map in service, which it keeps a domain from when
        // that domain's files do not load (a renewal caught half written)
        let new_map = {
            let serving = sni_map.read();
            build_sni_hashmap(certs_dir, pqc_provider, http11_only_hosts, Some(&serving))
        };
        let n = new_map.len();
        *sni_map.write() = new_map;
        info!("OpenSSL SNI map reloaded: {} domain context(s)", n);
    }

    /// Scan `certs_dir` and return each domain's `SslContext`, and which
    /// answers a client connecting by address.
    ///
    /// A domain is its file's stem lowercased, as the lookup lowercases the
    /// name a client asks for (`tls::covering_name`) and the rustls resolver
    /// keys its own: `Example.org.crt` was never found. A domain whose files
    /// do not load keeps the context `serving` has for it, as the rustls
    /// resolver keeps its certificate in service, where it was dropped and its
    /// clients given the default certificate until the next reload.
    fn build_sni_hashmap(
        certs_dir: &Path,
        pqc_provider: &PqcTlsProvider,
        http11_only_hosts: &[String],
        serving: Option<&SniContexts>,
    ) -> SniContexts {
        let mut map = HashMap::new();
        let mut naming_addresses = Vec::new();
        if let Ok(entries) = std::fs::read_dir(certs_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("crt") {
                    continue;
                }
                let domain = match path.file_stem().and_then(|s| s.to_str()) {
                    Some(d) => d.to_ascii_lowercase(),
                    None => continue,
                };
                // A post-quantum companion is loaded into its domain's context
                if domain.ends_with(crate::tls::POST_QUANTUM_COMPANION) {
                    continue;
                }
                let key_path = path.with_extension("key");
                if !key_path.exists() {
                    continue;
                }
                let use_http11_only = http11_only_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&domain));
                let build_result = if use_http11_only {
                    info!("SNI: using HTTP/1.1-only ALPN for '{}'", domain);
                    build_ssl_context_http11_only(&path, &key_path, pqc_provider)
                } else {
                    build_ssl_context(&path, &key_path, pqc_provider)
                };
                match build_result {
                    Ok(ctx) => {
                        if !crate::tls::certificate_file_ip_addresses(&path).is_empty() {
                            naming_addresses.push(domain.clone());
                        }
                        map.insert(domain.clone(), Arc::new(ctx));
                    }
                    Err(e) => match serving.and_then(|s| s.by_name.get(&domain)) {
                        Some(kept) => {
                            warn!(
                                "SNI: '{}' not loaded, the context in service stays — {}",
                                domain, e
                            );
                            let names_addresses = serving
                                .and_then(|s| s.by_address.as_ref())
                                .is_some_and(|by_address| Arc::ptr_eq(by_address, kept));
                            if names_addresses {
                                naming_addresses.push(domain.clone());
                            }
                            map.insert(domain.clone(), Arc::clone(kept));
                        }
                        None => warn!("SNI: skipping '{}' — {}", domain, e),
                    },
                }
            }
        }
        let by_address = crate::tls::address_domain(naming_addresses).and_then(|domain| {
            info!("SNI: clients connecting by address get '{}'", domain);
            map.get(&domain).cloned()
        });
        SniContexts {
            by_name: map,
            by_address,
        }
    }

    /// Enable RFC 8879 certificate compression on the TCP listener.
    ///
    /// OpenSSL will *receive* a compressed chain by default but never *sends* one
    /// unless a preference list is set — a stock 3.5.5 `s_server` answers a client
    /// offering zlib with a plain Certificate, which is exactly what this proxy was
    /// doing. The rustls side (QUIC/HTTP-3) needs no equivalent: there the crate
    /// features alone populate `ServerConfig::cert_compressors`.
    ///
    /// Raw FFI because neither the `openssl` nor the `openssl-sys` crate binds these
    /// calls, though libssl exports them.
    ///
    /// Every algorithm RFC 8879 defines is named, in OpenSSL's own default order
    /// (brotli, zlib, zstd), and the library keeps those it was built with:
    /// "unknown algorithms in algs are ignored"
    /// (`SSL_CTX_set1_cert_comp_preference(3)`), so one list fits every build. The
    /// client's order then picks among the algorithms both sides have. The stack
    /// under `/usr/local/openssl-<version>` has all three
    /// (`pqcrypta-configs/openssl/build-openssl-stack.sh`). Built with zlib alone,
    /// it sent a plain Certificate to a client offering only brotli, as BoringSSL's
    /// clients do.
    ///
    /// What each algorithm makes of the context's chain is logged once, read from
    /// the library itself, so the log names the algorithms the loaded build has.
    fn enable_cert_compression(ctx: *mut openssl_sys::SSL_CTX) {
        // `tls.certificate_compression = "off"` leaves the context alone, which is
        // all that is needed here: OpenSSL sends an uncompressed chain unless
        // asked, so not asking is the off switch.
        if !crate::cert_compression::enabled() {
            return;
        }

        // int SSL_CTX_set1_cert_comp_preference(SSL_CTX *ctx, int *algs, size_t len);
        unsafe extern "C" {
            fn SSL_CTX_set1_cert_comp_preference(
                ctx: *mut openssl_sys::SSL_CTX,
                algs: *mut std::os::raw::c_int,
                len: usize,
            ) -> std::os::raw::c_int;
            // int SSL_CTX_compress_certs(SSL_CTX *ctx, int alg);
            fn SSL_CTX_compress_certs(
                ctx: *mut openssl_sys::SSL_CTX,
                alg: std::os::raw::c_int,
            ) -> std::os::raw::c_int;
            // size_t SSL_CTX_get1_compressed_cert(SSL_CTX *ctx, int alg,
            //                                     unsigned char **data, size_t *orig_len);
            fn SSL_CTX_get1_compressed_cert(
                ctx: *mut openssl_sys::SSL_CTX,
                alg: std::os::raw::c_int,
                data: *mut *mut u8,
                orig_len: *mut usize,
            ) -> usize;
        }

        // RFC 8879 section 7.3's code points, in OpenSSL's default order
        const ALGORITHMS: [(std::os::raw::c_int, &str); 3] =
            [(2, "brotli"), (1, "zlib"), (3, "zstd")];
        let mut algs = ALGORITHMS.map(|(code, _)| code);

        // SAFETY: `ctx` is the live SSL_CTX owned by the builder, and `algs` is a
        // stack array that OpenSSL copies out of (set1_ semantics) before returning.
        let rc = unsafe { SSL_CTX_set1_cert_comp_preference(ctx, algs.as_mut_ptr(), algs.len()) };
        if rc != 1 {
            // Not fatal: an uncompressed chain is correct, just larger.
            tracing::warn!(
                "TLS certificate compression unavailable (SSL_CTX_set1_cert_comp_preference \
                 returned {rc}); chains will be sent uncompressed"
            );
            return;
        }

        // Setting the preference alone is not enough on OpenSSL 3.5: the chain
        // must also be compressed into the context. Verified the hard way — with
        // only the preference set, and the call reporting success, pqcrypta.com
        // went on answering a zlib-offering client with a plain 3,435-byte
        // Certificate. Safe to call here: the certificate is loaded before this
        // point at every call site, except a default one `pqc.enable_signatures`
        // refuses, which leaves nothing to compress. Algorithm 0 compresses with
        // each one the preference kept.
        //
        // It returns 0 for two different reasons: the compression failed (an
        // error on OpenSSL's queue), or no chain came out smaller, in which
        // case OpenSSL keeps none and queues nothing. ML-DSA keys and
        // signatures are close to random and do not shrink. The queue is
        // emptied first, so what is on it afterwards is this call's.
        drop(openssl::error::ErrorStack::get());
        // SAFETY: `ctx` is the live SSL_CTX, its certificate, if it has one,
        // already loaded.
        let compressed = unsafe { SSL_CTX_compress_certs(ctx, 0) };
        let errors = openssl::error::ErrorStack::get();

        // Each algorithm's result for the context's chain, compressed afresh:
        // a length of 0 is an algorithm the library was built without
        let sizes: Vec<String> = ALGORITHMS
            .iter()
            .filter_map(|&(code, name)| {
                let mut data: *mut u8 = std::ptr::null_mut();
                let mut orig_len = 0usize;
                // SAFETY: `ctx` is the live SSL_CTX; the out-pointers are locals,
                // and a buffer OpenSSL allocates into `data` is freed below.
                let len = unsafe {
                    SSL_CTX_get1_compressed_cert(ctx, code, &raw mut data, &raw mut orig_len)
                };
                if !data.is_null() {
                    // SAFETY: allocated by OpenSSL for this call, used nowhere else
                    unsafe { openssl_sys::OPENSSL_free(data.cast()) };
                }
                (len > 0).then(|| format!("{name} {orig_len} to {len} bytes"))
            })
            .collect();
        // What the compression call queued, if it queued anything; the size
        // calls above put nothing on the queue that matters here
        drop(openssl::error::ErrorStack::get());

        if sizes.is_empty() {
            tracing::warn!(
                "TLS certificate compression offered, but this OpenSSL build has none of \
                 brotli, zlib and zstd; chains are sent uncompressed"
            );
        } else if compressed == 1 {
            tracing::info!(
                "TLS certificate compression enabled (RFC 8879): {}",
                sizes.join(", ")
            );
        } else if errors.errors().is_empty() {
            tracing::info!(
                "TLS certificate compression offered (RFC 8879), but no algorithm makes this \
                 chain smaller ({}); it is sent uncompressed",
                sizes.join(", ")
            );
        } else {
            tracing::warn!(
                "TLS certificate compression offered but the chain could not be compressed \
                 ({errors}); it is sent uncompressed"
            );
        }
    }

    /// TLS 1.2 suites when `tls.min_version` allows 1.2: ECDHE with a 256-bit
    /// AEAD only, the TLS 1.2 counterpart of the 1.3 suites set in
    /// `apply_pqc_groups`.
    const TLS12_CIPHERS: &str = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
                                 ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

    /// RFC 6066's server_name and status_request extension types
    const EXT_SERVER_NAME: std::os::raw::c_uint = 0;
    const EXT_STATUS_REQUEST: std::os::raw::c_uint = 5;

    /// `SSL_OP_NO_TX_CERTIFICATE_COMPRESSION`, `SSL_OP_BIT(32)`, which the
    /// `openssl` crate does not name: ignore the client's
    /// compress_certificate extension and send the chain uncompressed
    const SSL_OP_NO_TX_CERTIFICATE_COMPRESSION: u64 = 1 << 32;

    /// The body of the ClientHello's extension `ext`, inside OpenSSL's
    /// ClientHello callback
    fn client_hello_extension(
        ssl: &openssl::ssl::SslRef,
        ext: std::os::raw::c_uint,
    ) -> Option<&[u8]> {
        let mut out: *const u8 = std::ptr::null();
        let mut len = 0usize;
        // SAFETY: called from the ClientHello callback, while OpenSSL holds the
        // ClientHello; the out-pointers are locals
        let found = unsafe {
            openssl_sys::SSL_client_hello_get0_ext(ssl.as_ptr(), ext, &raw mut out, &raw mut len)
        };
        // SAFETY: on success `out` points at `len` bytes of the ClientHello,
        // which outlive the callback this borrow is confined to
        (found == 1 && !out.is_null()).then(|| unsafe { std::slice::from_raw_parts(out, len) })
    }

    /// The host name in a server_name extension's body (RFC 6066 section 3):
    /// a list's length, then entries of a type, a length and a name
    fn sni_host_name(body: &[u8]) -> Option<String> {
        let mut rest = body.get(2..)?;
        while let [kind, hi, lo, after @ ..] = rest {
            let len = usize::from(u16::from_be_bytes([*hi, *lo]));
            let name = after.get(..len)?;
            if *kind == 0 {
                return std::str::from_utf8(name).ok().map(str::to_ascii_lowercase);
            }
            rest = &after[len..];
        }
        None
    }

    /// Apply the provider's `[tls]` settings -- minimum version and client
    /// authentication -- to one context. Called for the default context and
    /// for every per-domain SNI context, because a handshake that switches
    /// context on SNI verifies against the context it switched to.
    fn apply_tls_settings(
        builder: &mut openssl::ssl::SslContextBuilder,
        pqc_provider: &PqcTlsProvider,
    ) -> Result<(), String> {
        // OCSP stapling (crate::ocsp): a client that asks for the status of
        // the certificate it is served gets the verified response, when the
        // service holds one for that certificate.
        builder
            .set_status_callback(|ssl| {
                if !crate::ocsp::has_staples() {
                    debug!("OCSP: a client asked for status; nothing is stapled yet");
                    return Ok(false);
                }
                let der = ssl.certificate().and_then(|cert| cert.to_der().ok());
                let staple = der.as_deref().and_then(crate::ocsp::staple_for);
                debug!(
                    "OCSP: a client asked for status of a {}-byte certificate: {}",
                    der.as_ref().map_or(0, Vec::len),
                    if staple.is_some() {
                        "stapled"
                    } else {
                        "no response held for it"
                    }
                );
                match staple {
                    Some(response) => {
                        ssl.set_ocsp_status(&response)?;
                        Ok(true)
                    }
                    None => Ok(false),
                }
            })
            .map_err(|e| format!("Failed to set the OCSP status callback: {}", e))?;
        // A client that asks for its certificate's status, and will be
        // served a certificate whose response is held, gets that connection's
        // chain uncompressed. OpenSSL sends a chain compressed in advance
        // (RFC 8879; `enable_cert_compression`) to any client that offers an
        // algorithm it has, and that message cannot carry a response made per
        // connection: the staple was dropped, without a word, for every client
        // that compresses (the Chromium browsers, rustls), while one that does
        // not got it. Decided here, before OpenSSL reads the client's
        // compress_certificate extension, for this connection alone; every
        // other connection keeps its compressed chain. Reported upstream as
        // https://github.com/openssl/openssl/issues/34248.
        builder.set_client_hello_callback(|ssl, _alert| {
            if client_hello_extension(ssl, EXT_STATUS_REQUEST).is_some()
                && crate::ocsp::staples_for_name(
                    client_hello_extension(ssl, EXT_SERVER_NAME)
                        .and_then(sni_host_name)
                        .as_deref(),
                )
            {
                // uint64_t SSL_set_options(SSL *s, uint64_t op);
                unsafe extern "C" {
                    fn SSL_set_options(s: *mut openssl_sys::SSL, op: u64) -> u64;
                }
                // SAFETY: `ssl` is the connection OpenSSL is handing this
                // callback, live for its duration; setting an option is a
                // plain store into it
                unsafe { SSL_set_options(ssl.as_ptr(), SSL_OP_NO_TX_CERTIFICATE_COMPRESSION) };
            }
            Ok(openssl::ssl::ClientHelloResponse::SUCCESS)
        });
        let settings = pqc_provider.tls_settings();
        // The process's session ticket keys (`ticket_keys`), on every context:
        // a ticket is sealed with the keys of the context a connection began
        // on, and opened by whichever is current when the client comes back,
        // which a reload in between has replaced
        {
            // long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg);
            // SSL_CTRL_SET_TLSEXT_TICKET_KEYS, which openssl-sys does not name
            const SSL_CTRL_SET_TLSEXT_TICKET_KEYS: std::os::raw::c_int = 59;
            let mut keys = super::ticket_keys(settings.ticket_lifetime_secs);
            // SAFETY: `builder` owns the live SSL_CTX, and OpenSSL copies the
            // 80 bytes `keys` holds before the call returns.
            let ok = unsafe {
                openssl_sys::SSL_CTX_ctrl(
                    builder.as_ptr(),
                    SSL_CTRL_SET_TLSEXT_TICKET_KEYS,
                    std::os::raw::c_long::try_from(keys.len()).expect("80 bytes"),
                    keys.as_mut_ptr().cast(),
                )
            };
            keys.fill(0);
            if ok != 1 {
                return Err("Failed to set the session ticket keys".to_string());
            }
        }
        if settings.max_early_data > 0 {
            // Every context, the SNI ones included: the one a connection ends
            // up on after the servername callback is the one it resumes on.
            builder
                .set_max_early_data(settings.max_early_data)
                .map_err(|e| format!("Failed to set max early data: {}", e))?;
            // What OpenSSL will read of early data is the lower of the ticket's
            // figure and this one (16384 by default), and a client sending more
            // than it is aborted; never below what the tickets advertise. Raw
            // FFI, as for certificate compression: openssl-sys does not bind it.
            // int SSL_CTX_set_recv_max_early_data(SSL_CTX *ctx, uint32_t recv_max_early_data);
            unsafe extern "C" {
                fn SSL_CTX_set_recv_max_early_data(
                    ctx: *mut openssl_sys::SSL_CTX,
                    recv_max_early_data: u32,
                ) -> std::os::raw::c_int;
            }
            // SAFETY: `builder` owns the live SSL_CTX; the call copies a u32.
            let ok = unsafe {
                SSL_CTX_set_recv_max_early_data(builder.as_ptr(), settings.max_early_data)
            };
            if ok != 1 {
                return Err("Failed to set recv max early data".to_string());
            }
        }
        let min = if settings.tls13_only {
            SslVersion::TLS1_3
        } else {
            SslVersion::TLS1_2
        };
        builder
            .set_min_proto_version(Some(min))
            .map_err(|e| format!("Failed to set TLS version: {}", e))?;
        if !settings.tls13_only {
            builder
                .set_cipher_list(TLS12_CIPHERS)
                .map_err(|e| format!("Failed to set TLS 1.2 cipher list: {}", e))?;
        }
        if settings.client_auth != ClientAuth::None {
            match &settings.client_ca {
                Some(path) => {
                    builder
                        .set_ca_file(path)
                        .map_err(|e| format!("Failed to load client CA {:?}: {}", path, e))?;
                    let names = openssl::x509::X509Name::load_client_ca_file(path)
                        .map_err(|e| format!("Failed to read client CA names {:?}: {}", path, e))?;
                    builder.set_client_ca_list(names);
                }
                None => builder
                    .set_default_verify_paths()
                    .map_err(|e| format!("Failed to load system roots for client auth: {}", e))?,
            }
            // Requested: ask, verify what is presented, but let a client with
            // none finish the handshake -- the route gate refuses it where one
            // is needed.
            builder.set_verify(if settings.client_auth == ClientAuth::Required {
                SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT
            } else {
                SslVerifyMode::PEER
            });
        }
        builder
            .set_session_id_context(&session_id_context(
                settings.client_auth,
                settings.client_ca.as_deref(),
            )?)
            .map_err(|e| format!("Failed to set the session ID context: {}", e))?;
        Ok(())
    }

    /// Create an OpenSSL SSL acceptor with SNI-based per-domain certificate selection.
    ///
    /// A server name no certificate covers, neither one of the SNI map's nor
    /// the default, is refused with `unrecognized_name` (RFC 6066 section 3),
    /// as the rustls listeners (QUIC, and TCP under `provider = "rustls"`)
    /// refuse it: answering it with the default certificate gave a client
    /// another host's certificate over TCP and a failed handshake over QUIC
    /// for the same name. A ClientHello without a
    /// server name, or with an address in it, gets the certificate naming the
    /// address, or the default cert (`default_cert_path` / `default_key_path`).
    ///
    /// The acceptor's servername callback reads from `sni_map` on every TLS handshake.
    /// Because `sni_map` is an `Arc<RwLock<...>>`, calling `reload_sni_map()` on a TLS
    /// reload immediately makes new certificates available to all in-progress and
    /// future handshakes without restarting the listener.
    ///
    /// Build the initial map with `build_sni_map()` and pass it here; keep a clone
    /// around so `reload_sni_map()` can update it when the TLS material reloads.
    pub fn create_pqc_acceptor_with_sni(
        default_cert_path: &Path,
        default_key_path: &Path,
        pqc_provider: &PqcTlsProvider,
        sni_map: PqcSniMap,
    ) -> Result<openssl::ssl::SslAcceptor, String> {
        use openssl::ssl::NameType;

        // Build the main acceptor with the default cert
        let mut builder = if pqc_provider.tls_settings().tls13_only {
            SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())
        } else {
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
        }
        .map_err(|e| format!("Failed to create SSL acceptor: {}", e))?;
        apply_tls_settings(&mut builder, pqc_provider)?;
        // The names the default certificate covers: a server name among them
        // is answered with it, whether or not the SNI map has a context for it
        let default_names = match refuse_ml_dsa_certificate(default_cert_path) {
            Ok(()) => {
                builder
                    .set_certificate_chain_file(default_cert_path)
                    .map_err(|e| format!("Failed to load default certificate chain: {}", e))?;
                builder
                    .set_private_key_file(default_key_path, SslFiletype::PEM)
                    .map_err(|e| format!("Failed to load default private key: {}", e))?;
                default_certificate_names(default_cert_path)?
            }
            // The other hosts are still served, as by the rustls resolver:
            // only a client the default certificate would answer is refused
            Err(e) => {
                warn!("Default certificate not loaded — {}", e);
                HashMap::new()
            }
        };
        apply_pqc_groups(&mut builder, pqc_provider);
        enable_cert_compression(builder.as_ptr());
        builder
            .set_alpn_protos(b"\x02h2\x08http/1.1")
            .map_err(|e| format!("Failed to set ALPN protos: {}", e))?;
        builder.set_alpn_select_callback(|_, client_protos| {
            select_application(client_protos, &TCP_APPLICATIONS_WIRE)
        });
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::SERVER);

        // SNI callback: read the live map on every handshake so certificates issued
        // by ACME after startup are picked up without restarting the listener.
        // `sni_map` is an Arc<RwLock<...>>; the read lock is held only long enough
        // to clone the Arc<SslContext>, keeping contention near zero. OpenSSL
        // calls it for a ClientHello without a server name too: a client
        // connecting by address, which gets the certificate naming the address.
        builder.set_servername_callback(move |ssl, alert| {
            let sni = ssl.servername(NameType::HOST_NAME).map(str::to_string);
            let ctx = sni_map.read().for_server_name(sni.as_deref());
            match ctx {
                Some(ctx) => ssl
                    .set_ssl_context(&ctx)
                    .map_err(|_| openssl::ssl::SniError::ALERT_FATAL)?,
                None if sni.as_deref().is_some_and(|name| {
                    !is_address_literal(name)
                        && crate::tls::covering_name(&default_names, name).is_none()
                }) =>
                {
                    *alert = openssl::ssl::SslAlert::UNRECOGNIZED_NAME;
                    return Err(openssl::ssl::SniError::ALERT_FATAL);
                }
                None => {}
            }
            Ok(())
        });

        Ok(builder.build())
    }

    /// An error if `pqc.enable_signatures` is false and `cert_path` holds a
    /// certificate for an ML-DSA key of any level, where the rustls listeners'
    /// `tls::load_certified_key` refuses ML-DSA-87 alone. The certificate is
    /// read rather than the key, which may be encrypted. A file that does not
    /// parse is left to the caller's own load to report.
    fn refuse_ml_dsa_certificate(cert_path: &Path) -> Result<(), String> {
        use openssl::pkey::KeyType;
        if crate::tls::ml_dsa_signing_enabled() {
            return Ok(());
        }
        let Some(key) = std::fs::read(cert_path)
            .ok()
            .and_then(|pem| openssl::x509::X509::from_pem(&pem).ok())
            .and_then(|leaf| leaf.public_key().ok())
        else {
            return Ok(());
        };
        if [KeyType::ML_DSA_44, KeyType::ML_DSA_65, KeyType::ML_DSA_87]
            .into_iter()
            .any(|ml_dsa| key.is_a(ml_dsa))
        {
            return Err(format!(
                "{:?} is an ML-DSA certificate but pqc.enable_signatures is false. \
                 Set it true to serve post-quantum certificate signatures, or \
                 point this host at a classical certificate.",
                cert_path
            ));
        }
        Ok(())
    }

    /// A domain's ML-DSA companion, `{domain}.mldsa.crt` / `.mldsa.key` beside
    /// `cert_path`, loaded into the same context as a second certificate.
    /// OpenSSL keeps one certificate per key type and signs with the first
    /// shared signature algorithm in the server's list (server preference,
    /// see `apply_pqc_groups`), whose classical algorithms come first: a
    /// client that can verify the primary chain gets it, one that accepts
    /// only ML-DSA gets this one.
    fn load_post_quantum_companion(
        builder: &mut openssl::ssl::SslContextBuilder,
        cert_path: &Path,
    ) {
        let Some(stem) = cert_path.file_stem().and_then(|s| s.to_str()) else {
            return;
        };
        let pq_cert =
            cert_path.with_file_name(format!("{stem}{}.crt", crate::tls::POST_QUANTUM_COMPANION));
        let pq_key = pq_cert.with_extension("key");
        if !pq_cert.exists() || !pq_key.exists() {
            return;
        }
        // pqc.enable_signatures = false: no ML-DSA certificate is served, on
        // this listener as on the rustls ones (`tls::ml_dsa_signing_enabled`)
        if !crate::tls::ml_dsa_signing_enabled() {
            return;
        }
        // The pair is tried in a context of its own first, and only a pair
        // that loads whole and matches goes into the domain's: loaded in
        // place, a certificate whose key then failed stayed installed,
        // without its key, in the context the domain is served from
        let load = |into: &mut openssl::ssl::SslContextBuilder| {
            into.set_certificate_chain_file(&pq_cert)
                .and_then(|()| into.set_private_key_file(&pq_key, SslFiletype::PEM))
                .and_then(|()| into.check_private_key())
        };
        let tried = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_server())
            .and_then(|mut scratch| load(&mut scratch));
        match tried.and_then(|()| load(builder)) {
            Ok(()) => info!("SNI: '{}' has an ML-DSA companion certificate", stem),
            Err(e) => warn!("SNI: '{}' companion {:?} not loaded — {}", stem, pq_cert, e),
        }
    }

    /// Build a standalone `SslContext` for a single domain — used by the SNI map.
    fn build_ssl_context(
        cert_path: &Path,
        key_path: &Path,
        pqc_provider: &PqcTlsProvider,
    ) -> Result<openssl::ssl::SslContext, String> {
        use openssl::ssl::SslMethod;
        let mut builder = openssl::ssl::SslContext::builder(SslMethod::tls_server())
            .map_err(|e| format!("Failed to create SslContext builder: {}", e))?;
        apply_tls_settings(&mut builder, pqc_provider)?;
        refuse_ml_dsa_certificate(cert_path)?;
        builder
            .set_certificate_chain_file(cert_path)
            .map_err(|e| format!("Failed to load cert {:?}: {}", cert_path, e))?;
        builder
            .set_private_key_file(key_path, SslFiletype::PEM)
            .map_err(|e| format!("Failed to load key {:?}: {}", key_path, e))?;
        load_post_quantum_companion(&mut builder, cert_path);
        apply_pqc_groups(&mut builder, pqc_provider);
        enable_cert_compression(builder.as_ptr());
        builder
            .set_alpn_protos(b"\x02h2\x08http/1.1")
            .map_err(|e| format!("Failed to set ALPN: {}", e))?;
        // ALPN select callback: prefer h2, accept http/1.1.
        // Required on every SslContext — without it OpenSSL does not negotiate any
        // protocol after an SNI context switch, causing HTTP 426 Upgrade Required.
        builder.set_alpn_select_callback(|_, client_protos| {
            select_application(client_protos, &TCP_APPLICATIONS_WIRE)
        });
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::SERVER);
        Ok(builder.build())
    }

    /// Build an SslContext that advertises HTTP/1.1 only — no h2 in ALPN.
    ///
    /// Used for `http11_only_hosts` so the browser cannot coalesce parallel
    /// `fetch()` streams onto one HTTP/2 TCP connection.
    fn build_ssl_context_http11_only(
        cert_path: &Path,
        key_path: &Path,
        pqc_provider: &PqcTlsProvider,
    ) -> Result<openssl::ssl::SslContext, String> {
        use openssl::ssl::SslMethod;
        let mut builder = openssl::ssl::SslContext::builder(SslMethod::tls_server())
            .map_err(|e| format!("Failed to create SslContext builder: {}", e))?;
        apply_tls_settings(&mut builder, pqc_provider)?;
        refuse_ml_dsa_certificate(cert_path)?;
        builder
            .set_certificate_chain_file(cert_path)
            .map_err(|e| format!("Failed to load cert {:?}: {}", cert_path, e))?;
        builder
            .set_private_key_file(key_path, SslFiletype::PEM)
            .map_err(|e| format!("Failed to load key {:?}: {}", key_path, e))?;
        load_post_quantum_companion(&mut builder, cert_path);
        apply_pqc_groups(&mut builder, pqc_provider);
        enable_cert_compression(builder.as_ptr());
        // HTTP/1.1 only — no h2 advertised
        builder
            .set_alpn_protos(b"\x08http/1.1")
            .map_err(|e| format!("Failed to set HTTP/1.1-only ALPN: {}", e))?;
        builder.set_alpn_select_callback(|_, client_protos| {
            select_application(client_protos, &[&b"http/1.1"[..]])
        });
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::SERVER);
        Ok(builder.build())
    }

    /// The server's signature algorithms, most preferred first: see
    /// `apply_pqc_groups`.
    pub const SERVER_SIGALGS: &str =
        "ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256:ecdsa_secp521r1_sha512:\
        ed25519:ed448:rsa_pss_rsae_sha384:rsa_pss_rsae_sha256:rsa_pss_rsae_sha512:\
        rsa_pss_pss_sha384:rsa_pss_pss_sha256:rsa_pss_pss_sha512:\
        rsa_pkcs1_sha384:rsa_pkcs1_sha256:rsa_pkcs1_sha512:mldsa87:mldsa65:mldsa44";

    /// Apply PQC group list and 256-bit-only TLS 1.3 cipher restriction to an SslContextBuilder.
    ///
    /// Named groups: post-quantum tuples by NIST level (ML-KEM-1024, then ML-KEM-768), then
    /// P-384, P-256 and X25519 in one tuple after the post-quantum ones; see
    /// `build_groups_string`. OpenSSL takes the first tuple holding a group the client supports
    /// and, within it, a group the client sent a key share for: a classical client completes in
    /// one round trip on its own share, and one that sent no share we accept is asked for P-384.
    /// RFC 8446 section 9.1: P-256 is the group every TLS 1.3 implementation must support, X25519
    /// one it should.
    ///
    /// Cipher suites: TLS_AES_256_GCM_SHA384 + TLS_CHACHA20_POLY1305_SHA256 only.
    /// TLS_AES_128_GCM_SHA256 is excluded (128-bit → 90% SSL Labs cipher strength score).
    /// Works for `SslAcceptorBuilder` too via `DerefMut`.
    fn apply_pqc_groups(
        builder: &mut openssl::ssl::SslContextBuilder,
        pqc_provider: &PqcTlsProvider,
    ) {
        // ── Key exchange: the groups `[pqc]` asks for ─────────────────────────
        // `groups_string` is built from preferred_kem, require_hybrid and
        // fallback_to_classical against the KEMs OpenSSL reports. It used to be
        // logged and then ignored: this applied a fixed "X25519MLKEM768:P-384",
        // so all three settings did nothing and the log described groups that
        // were never offered. Each name is kept only if the linked libssl
        // accepts it, so a group the probe binary knows and the library does
        // not is dropped rather than failing the whole list -- and no fallback
        // can quietly put back a classical group require_hybrid removed.
        // The classical groups, P-384, P-256 and X25519, share the last
        // tuple, so a client's own classical share is used. The list comes in
        // tuples ("/"); see `build_groups_string`.
        let configured = pqc_provider.groups_string();
        let mut accepted: Vec<String> = Vec::new();
        if pqc_provider.is_available() && !configured.is_empty() {
            for tuple in configured.split('/') {
                let mut kept: Vec<&str> = Vec::new();
                for group in tuple.split(':') {
                    if builder.set_groups_list(group).is_ok() {
                        kept.push(group);
                    } else {
                        info!(
                            "TLS group {} is not a TLS group in the linked OpenSSL; not offered",
                            group
                        );
                    }
                }
                if !kept.is_empty() {
                    accepted.push(kept.join(":"));
                }
            }
        }
        let groups = if accepted.is_empty() {
            crate::pqc_tls::CLASSICAL_TUPLE.to_string()
        } else {
            accepted.join("/")
        };
        match builder.set_groups_list(&groups) {
            Ok(()) => info!("TLS named groups configured: {}", groups),
            Err(e) => warn!("Failed to set TLS groups {}: {}", groups, e),
        }

        // ── The server's order, for suites and within a group tuple ──────────
        // AES-256-GCM first (CNSA 2.0), unless the client puts ChaCha20 at the
        // top of its list: PRIORITIZE_CHACHA serves a client without AES
        // hardware the cipher it is fast at. Within a group tuple, server
        // preference takes the tuple's order among the key shares a client
        // sent, the same rule the rustls listeners follow (kx_group_tuples).
        builder.set_options(
            openssl::ssl::SslOptions::CIPHER_SERVER_PREFERENCE
                | openssl::ssl::SslOptions::PRIORITIZE_CHACHA,
        );

        // ── Signature algorithms, classical first ────────────────────────────
        // With server preference, OpenSSL signs with the first algorithm in
        // this list the client also offers and a loaded certificate can make.
        // OpenSSL 3.5's default list puts ML-DSA first and its clients offer
        // it: a host with an ML-DSA companion would have sent every curl the
        // ML-DSA chain, which only clients holding our root verify. Classical
        // first, the companion goes to clients that accept nothing else.
        if let Err(e) = builder.set_sigalgs_list(SERVER_SIGALGS) {
            warn!(
                "Failed to set signature algorithms {}: {}",
                SERVER_SIGALGS, e
            );
        }

        // ── A+ Cipher Strength: 256-bit TLS 1.3 ciphers only ─────────────────
        // Remove TLS_AES_128_GCM_SHA256 (128-bit → 90% SSL Labs cipher strength).
        // Retain: TLS_AES_256_GCM_SHA384 (256-bit) + TLS_CHACHA20_POLY1305_SHA256 (256-bit).
        if let Err(e) =
            builder.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")
        {
            warn!("Failed to restrict TLS 1.3 ciphersuites to 256-bit: {}", e);
        } else {
            info!("TLS 1.3 cipher suites (256-bit only): TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
        }
    }

    unsafe extern "C" {
        /// OpenSSL 3.2+: name of the group used for key agreement on this
        /// connection, or NULL if key exchange has not happened yet.
        fn SSL_get0_group_name(ssl: *const openssl_sys::SSL) -> *const std::os::raw::c_char;
    }

    /// Read the key exchange group this handshake actually negotiated.
    ///
    /// `SSL_get0_group_name` is not bound by the `openssl` crate, so it is
    /// declared here directly. It has been exported since OpenSSL 3.2 and
    /// returns a pointer to static, NUL-terminated storage owned by the
    /// library (the `get0` in the name), so there is nothing to free.
    ///
    /// Returns `None` before a key exchange has happened, which is what
    /// OpenSSL signals with a NULL return.
    pub fn negotiated_group(ssl: &openssl::ssl::SslRef) -> Option<String> {
        // SAFETY: `ssl.as_ptr()` is a live `SSL*` for as long as the borrow of
        // `ssl` lasts, which covers this whole call. The returned pointer is
        // either NULL or static storage owned by OpenSSL; we copy out of it
        // before returning and never retain it.
        unsafe {
            let name = SSL_get0_group_name(ssl.as_ptr());
            if name.is_null() {
                return None;
            }
            std::ffi::CStr::from_ptr(name)
                .to_str()
                .ok()
                .map(|s| s.to_string())
        }
    }

    /// The session ID context every OpenSSL server context names (at most 32
    /// bytes, `SSL_MAX_SID_CTX_LENGTH`): a digest of the client-certificate
    /// settings, the mode and the CA's own bytes.
    ///
    /// A server that verifies clients (`SSL_VERIFY_PEER`, which requesting a
    /// certificate for one route sets on every listener) must name the context
    /// its sessions belong to, or OpenSSL refuses each resumption with
    /// `internal_error` (`SSL_R_SESSION_ID_CONTEXT_UNINITIALIZED`). None was named,
    /// so with an mTLS route every resumed TLS session over TCP failed. A session
    /// made under other client-certificate settings, another CA or none asked
    /// for, is not resumed into these: it is a full handshake instead.
    fn session_id_context(
        client_auth: ClientAuth,
        client_ca: Option<&Path>,
    ) -> Result<[u8; 32], String> {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(b"pqcrypta-proxy tls session context v1\0");
        digest.update([match client_auth {
            ClientAuth::None => 0u8,
            ClientAuth::Requested => 1,
            ClientAuth::Required => 2,
        }]);
        if let (ClientAuth::Requested | ClientAuth::Required, Some(path)) = (client_auth, client_ca)
        {
            let ca = std::fs::read(path)
                .map_err(|e| format!("Failed to read client CA {:?}: {}", path, e))?;
            digest.update(&ca);
        }
        Ok(digest.finalize().into())
    }

    #[cfg(test)]
    mod resumption_tests {
        use super::*;
        use openssl::pkey::PKey;
        use openssl::ssl::{Ssl, SslConnector, SslSessionCacheMode};
        use openssl::x509::X509;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_openssl::SslStream;

        /// A server_name extension's host name, lowercase; a list naming
        /// none, or cut short, has none
        #[test]
        fn the_host_name_is_read_from_server_name() {
            let ext = |entries: &[(u8, &[u8])]| {
                let mut list = Vec::new();
                for (kind, name) in entries {
                    list.push(*kind);
                    list.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
                    list.extend_from_slice(name);
                }
                let mut body = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
                body.extend(list);
                body
            };
            assert_eq!(
                sni_host_name(&ext(&[(0, b"Example.COM")])).as_deref(),
                Some("example.com")
            );
            assert_eq!(
                sni_host_name(&ext(&[(7, b"x"), (0, b"b.test")])).as_deref(),
                Some("b.test")
            );
            assert_eq!(sni_host_name(&ext(&[(7, b"x")])), None);
            assert_eq!(sni_host_name(&[0, 5, 0, 0, 9, b'a']), None, "cut short");
            assert_eq!(sni_host_name(&[]), None);
        }

        /// The listeners' own settings with a client certificate requested (an
        /// mTLS route anywhere in the config): a TLS 1.3 session resumes. It
        /// did not, with `internal_error`, until the context had a session ID
        /// context.
        #[tokio::test]
        async fn a_session_resumes_while_client_certificates_are_requested() {
            let dir = tempfile::tempdir().unwrap();
            let ca = rcgen::generate_simple_self_signed(vec!["operator ca".to_string()]).unwrap();
            let ca_path = dir.path().join("client-ca.pem");
            std::fs::write(&ca_path, ca.cert.pem()).unwrap();
            let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

            let tls = crate::config::TlsConfig {
                ca_cert_path: Some(ca_path.clone()),
                min_version: "1.3".to_string(),
                ..crate::config::TlsConfig::default()
            };
            let provider = PqcTlsProvider::new(&crate::config::PqcConfig::default())
                .with_tls_settings(&tls, ClientAuth::Requested);
            let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
            apply_tls_settings(&mut builder, &provider).unwrap();
            builder
                .set_certificate(&X509::from_pem(server.cert.pem().as_bytes()).unwrap())
                .unwrap();
            builder
                .set_private_key(
                    &PKey::private_key_from_pem(server.signing_key.serialize_pem().as_bytes())
                        .unwrap(),
                )
                .unwrap();
            builder.set_session_cache_mode(SslSessionCacheMode::SERVER);
            // OpenSSL resumes only a session whose server name matches, and
            // records the name only when SNI is acknowledged, which the
            // listeners' servername callback (the SNI map) does
            builder.set_servername_callback(|_, _| Ok(()));
            let acceptor = Arc::new(builder.build());

            let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            let connector = connector.build();

            let mut session: Option<openssl::ssl::SslSession> = None;
            for round in 0..2 {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let srv = tokio::spawn({
                    let acceptor = Arc::clone(&acceptor);
                    async move {
                        let ssl = Ssl::new(acceptor.context()).unwrap();
                        let mut tls = SslStream::new(ssl, server_io).unwrap();
                        std::pin::Pin::new(&mut tls).accept().await.unwrap();
                        let mut ping = [0u8; 4];
                        tls.read_exact(&mut ping).await.unwrap();
                        tls.write_all(b"pong").await.unwrap();
                        tls.shutdown().await.unwrap();
                    }
                });
                let mut ssl = connector
                    .configure()
                    .unwrap()
                    .into_ssl("localhost")
                    .unwrap();
                if let Some(previous) = &session {
                    // SAFETY: the session came from a connection to this acceptor.
                    #[allow(unsafe_code)]
                    unsafe {
                        ssl.set_session(previous).unwrap();
                    };
                }
                let mut cli = SslStream::new(ssl, client_io).unwrap();
                std::pin::Pin::new(&mut cli)
                    .connect()
                    .await
                    .expect("the handshake completes");
                cli.write_all(b"ping").await.unwrap();
                let mut pong = [0u8; 4];
                cli.read_exact(&mut pong).await.unwrap();
                assert_eq!(&pong, b"pong");
                if round == 1 {
                    assert!(cli.ssl().session_reused(), "the session was not resumed");
                }
                session = cli.ssl().session().map(|s| s.to_owned());
                // A clean close, as a browser's: OpenSSL marks the session of a
                // connection freed without one not resumable (ssl_clear_bad_session)
                cli.shutdown().await.ok();
                srv.await.unwrap();
            }
        }

        #[test]
        fn the_context_names_the_client_certificate_settings() {
            let dir = tempfile::tempdir().unwrap();
            let (a, b) = (dir.path().join("a.pem"), dir.path().join("b.pem"));
            std::fs::write(&a, "one CA").unwrap();
            std::fs::write(&b, "another CA").unwrap();
            let none = session_id_context(ClientAuth::None, Some(&a)).unwrap();
            assert_eq!(none, session_id_context(ClientAuth::None, None).unwrap());
            let requested_a = session_id_context(ClientAuth::Requested, Some(&a)).unwrap();
            assert_ne!(requested_a, none);
            assert_ne!(
                requested_a,
                session_id_context(ClientAuth::Requested, Some(&b)).unwrap()
            );
            assert_ne!(
                requested_a,
                session_id_context(ClientAuth::Required, Some(&a)).unwrap()
            );
        }
    }
}

/// Verify that the linked OpenSSL supports PQC TLS.
///
/// Asks the OpenSSL the listeners link (see [`linked`]), with the live `[pqc]`
/// config for the groups it builds. It used to run an `openssl` binary at a
/// configured path, `/usr/local/openssl-3.5` by default, so a host whose
/// binary sat elsewhere, or was another release, was reported on instead of
/// the library that served its handshakes. A startup check that reports on
/// something the server never uses is worse than no check: it trains
/// operators to ignore it.
///
/// # Example
/// ```ignore
/// match verify_pqc_support(&config.pqc) {
///     Ok(status) => println!("PQC supported: {:?}", status.available_kems),
///     Err(e) => println!("PQC not available: {}", e),
/// }
/// ```
pub fn verify_pqc_support(config: &PqcConfig) -> Result<PqcStatus, String> {
    let provider = PqcTlsProvider::new(config);
    let status = provider.status();

    if status.available {
        Ok(status)
    } else {
        Err(status.error.unwrap_or_else(|| "Unknown error".to_string()))
    }
}

#[cfg(test)]
mod tests {
    /// Every context built takes the process's ticket keys, the same ones
    /// until they have been in use for the ticket lifetime
    #[cfg(feature = "pqc")]
    #[test]
    fn contexts_share_their_ticket_keys() {
        let first = super::ticket_keys(3600);
        assert_eq!(
            super::ticket_keys(3600),
            first,
            "the same keys within their lifetime"
        );
        assert_ne!(first, [0u8; 80]);
    }

    use super::*;

    #[cfg(feature = "pqc")]
    #[test]
    fn tcp_takes_h2_then_http11_and_refuses_anything_else() {
        let list = |names: &[&str]| -> Vec<u8> {
            names
                .iter()
                .flat_map(|n| {
                    std::iter::once(u8::try_from(n.len()).expect("a short name")).chain(n.bytes())
                })
                .collect()
        };
        // Our order wins over the client's
        assert_eq!(
            select_application(&list(&["http/1.1", "h2"]), &TCP_APPLICATIONS_WIRE),
            Ok(&b"h2"[..])
        );
        assert_eq!(
            select_application(&list(&["http/1.1"]), &TCP_APPLICATIONS_WIRE),
            Ok(&b"http/1.1"[..])
        );
        // RFC 7301 section 3.2: none of ours offered is no_application_protocol
        for names in [&["h3"][..], &["webtransport"], &["acme-tls/1"]] {
            assert_eq!(
                select_application(&list(names), &TCP_APPLICATIONS_WIRE),
                Err(openssl::ssl::AlpnError::ALERT_FATAL)
            );
        }
        // A length that runs past the end offers nothing
        assert_eq!(
            select_application(&[9, b'h', b'2'], &TCP_APPLICATIONS_WIRE),
            Err(openssl::ssl::AlpnError::ALERT_FATAL)
        );
        assert_eq!(
            select_application(&list(&["h2"]), &[&b"http/1.1"[..]]),
            Err(openssl::ssl::AlpnError::ALERT_FATAL)
        );
    }

    /// Native ML-KEM is OpenSSL 3.5 or later, compared as numbers: 4.0 and
    /// later lines included, which the old substring test refused.
    #[test]
    fn native_mlkem_is_openssl_3_5_or_later() {
        for has in [
            "OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)",
            "OpenSSL 3.5.9 30 Sep 2026",
            "OpenSSL 3.6.0 1 Oct 2025",
            "OpenSSL 4.0.3 29 Sep 2026 (Library: OpenSSL 4.0.3 29 Sep 2026)",
            "OpenSSL 3.8.0-alpha1 1 Jan 2027",
            "OpenSSL 10.0.0 1 Jan 2040",
            // An old binary over a 3.5 library: the library provides the KEMs
            "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.5.5 27 Jan 2026)",
        ] {
            assert!(openssl_has_native_mlkem(has), "{has}");
        }
        for lacks in [
            "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)",
            "OpenSSL 3.4.1 11 Feb 2025",
            "OpenSSL 1.1.1w  11 Sep 2023",
            // A 3.5 binary over a 3.0 library
            "OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.0.13 30 Jan 2024)",
            // "3.5" elsewhere in the line is not a version
            "OpenSSL 3.0.15 3 Sep 2024 3.5",
            "LibreSSL 4.0.0",
            "",
        ] {
            assert!(!openssl_has_native_mlkem(lacks), "{lacks}");
        }
    }

    /// Post-quantum tuples by NIST level, hybrids first, the classical
    /// fallback last, P-384 ahead of P-256: a client that lists P-384 first
    /// still gets ML-KEM, and one with P-256 alone still connects.
    #[test]
    fn groups_come_in_tuples_strongest_first() {
        let all: Vec<String> = [
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "MLKEM768",
            "MLKEM1024",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let config = PqcConfig {
            additional_kems: vec!["MLKEM1024".into(), "MLKEM768".into()],
            ..PqcConfig::default()
        };
        let groups = PqcTlsProvider::build_groups_string(
            &config,
            &all,
            PqcKemAlgorithm::from_str("X25519MLKEM768"),
        );
        assert_eq!(
            groups,
            format!(
                "MLKEM1024:SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768:MLKEM768/{CLASSICAL_TUPLE}"
            )
        );

        // require_hybrid: no pure ML-KEM and no classical tuple
        let hybrid_only = PqcTlsProvider::build_groups_string(
            &PqcConfig {
                require_hybrid: true,
                ..config
            },
            &all,
            PqcKemAlgorithm::from_str("X25519MLKEM768"),
        );
        assert_eq!(
            hybrid_only,
            "SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768"
        );
    }

    /// Experimental groups follow standard ML-KEM and lead the classical
    /// fallback; under require_hybrid only their hybrids are offered.
    #[test]
    fn experimental_groups_sit_between_ml_kem_and_classical() {
        let all: Vec<String> = [
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "MLKEM768",
            "MLKEM1024",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let config = PqcConfig {
            additional_kems: vec!["MLKEM1024".into(), "MLKEM768".into()],
            experimental_groups: vec!["frodo1344shake".into(), "p384_frodo976shake".into()],
            ..PqcConfig::default()
        };
        let x25519 = PqcKemAlgorithm::from_str("X25519MLKEM768");
        // A FIPS build offers none of them: no experimental KEM is approved
        let experimental = |offered: &str| {
            if cfg!(feature = "fips") {
                String::new()
            } else {
                format!("{offered}/")
            }
        };
        assert_eq!(
            PqcTlsProvider::build_groups_string(&config, &all, x25519),
            format!(
                "MLKEM1024:SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768:MLKEM768/{}{CLASSICAL_TUPLE}",
                experimental("frodo1344shake:p384_frodo976shake")
            )
        );
        let hybrid_only = PqcConfig {
            require_hybrid: true,
            ..config
        };
        assert_eq!(
            PqcTlsProvider::build_groups_string(&hybrid_only, &all, x25519),
            format!(
                "SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768{}",
                if cfg!(feature = "fips") {
                    ""
                } else {
                    "/p384_frodo976shake"
                }
            )
        );
    }

    /// The one selection both transports offer from: every entry in the order
    /// listed, and under require_hybrid only the hybrids. The QUIC listener
    /// used to take every entry whatever require_hybrid said.
    #[test]
    fn offered_experimental_groups_follow_require_hybrid() {
        let config = PqcConfig {
            experimental_groups: vec![
                "frodo1344shake".into(),
                "p384_frodo976shake".into(),
                "hqc5".into(),
                "x25519_frodo640shake".into(),
            ],
            ..PqcConfig::default()
        };
        assert_eq!(
            offered_experimental_groups(&config),
            [
                "frodo1344shake",
                "p384_frodo976shake",
                "hqc5",
                "x25519_frodo640shake"
            ]
        );
        let hybrid_only = PqcConfig {
            require_hybrid: true,
            ..config
        };
        assert_eq!(
            offered_experimental_groups(&hybrid_only),
            ["p384_frodo976shake", "x25519_frodo640shake"]
        );
    }

    /// A group is offered where the linked library has it by its own name:
    /// pure ML-KEM-768 was counted wherever the X25519 hybrid was, since
    /// "X25519MLKEM768" contains "MLKEM768"
    #[test]
    fn a_group_is_available_by_its_own_name() {
        let hybrid_only = vec!["X25519MLKEM768".to_string()];
        let config = PqcConfig {
            additional_kems: vec!["MLKEM768".into()],
            ..PqcConfig::default()
        };
        let groups = PqcTlsProvider::build_groups_string(
            &config,
            &hybrid_only,
            PqcKemAlgorithm::from_str("X25519MLKEM768"),
        );
        let offered: Vec<&str> = groups.split([':', '/']).collect();
        assert!(!offered.contains(&"MLKEM768"), "{groups}");
        assert!(offered.contains(&"X25519MLKEM768"), "{groups}");
    }

    /// The linked library answers for itself: groups and a signature it has,
    /// and names it does not
    #[cfg(feature = "pqc")]
    #[test]
    fn the_linked_library_is_asked_directly() {
        assert!(
            openssl_has_native_mlkem(linked::version()),
            "{}",
            linked::version()
        );
        assert_eq!(
            linked::tls_groups(["X25519MLKEM768", "NotAGroup", "MLKEM1024"]),
            ["X25519MLKEM768", "MLKEM1024"]
        );
        assert!(linked::has_signature("ML-DSA-87"));
        assert!(!linked::has_signature("ML-DSA-0"));
    }

    #[test]
    fn experimental_groups_are_provider_names_only() {
        assert!(check_experimental_group("frodo976shake").is_ok());
        assert!(check_experimental_group("p521_hqc256").is_ok());
        for misplaced in [
            "MLKEM768",
            "X25519MLKEM768",
            "x25519",
            "secp384r1",
            "ffdhe2048",
        ] {
            assert!(check_experimental_group(misplaced).is_err(), "{misplaced}");
        }
        // No list syntax smuggled into the OpenSSL groups string
        for malformed in ["", "frodo976shake:hqc192", "frodo/hqc", "?frodo", "P-384"] {
            assert!(check_experimental_group(malformed).is_err(), "{malformed}");
        }
    }

    #[test]
    fn test_kem_algorithm_names() {
        assert_eq!(
            PqcKemAlgorithm::X25519MlKem768.openssl_name(),
            "X25519MLKEM768"
        );
        assert_eq!(PqcKemAlgorithm::MlKem1024.openssl_name(), "MLKEM1024");
    }

    #[test]
    fn test_kem_parsing() {
        assert_eq!(
            PqcKemAlgorithm::from_str("X25519MLKEM768"),
            Some(PqcKemAlgorithm::X25519MlKem768)
        );
        assert_eq!(
            PqcKemAlgorithm::from_str("ml-kem-1024"),
            Some(PqcKemAlgorithm::MlKem1024)
        );
    }

    #[test]
    fn test_security_levels() {
        assert_eq!(PqcKemAlgorithm::MlKem512.security_level(), 1);
        assert_eq!(PqcKemAlgorithm::X25519MlKem768.security_level(), 3);
        assert_eq!(PqcKemAlgorithm::MlKem1024.security_level(), 5);
    }

    #[test]
    fn test_hybrid_detection() {
        assert!(PqcKemAlgorithm::X25519MlKem768.is_hybrid());
        assert!(!PqcKemAlgorithm::MlKem768.is_hybrid());
    }

    /// A provider's statement of one group, for the plan's tests
    #[cfg(feature = "pqc")]
    fn stated(name: &str, id: u16, kem: bool, bits: u32) -> crate::provider_kx::ProviderGroup {
        crate::provider_kx::ProviderGroup {
            name: name.to_string(),
            id,
            algorithm: String::new(),
            internal: name.to_string(),
            kem,
            security_bits: bits,
            tls13: true,
            provider: String::new(),
        }
    }

    /// The names of a plan, tuple by tuple
    #[cfg(feature = "pqc")]
    fn names(plan: &[Vec<PlannedGroup>]) -> Vec<Vec<&str>> {
        plan.iter()
            .map(|tuple| tuple.iter().map(|g| g.name.as_str()).collect())
            .collect()
    }

    /// `expected` as a build offers it: in a FIPS build, the approved groups of
    /// [`statement`] alone ([`fips_allows`]), empty tuples dropped
    #[cfg(feature = "pqc")]
    fn as_built(expected: Vec<Vec<&str>>) -> Vec<Vec<&str>> {
        let stated = statement();
        let id = |name: &str| {
            stated
                .iter()
                .find(|g| g.name == name)
                .map(|g| g.id)
                .unwrap_or_else(|| panic!("{name} is not in the statement"))
        };
        expected
            .into_iter()
            .map(|tuple| {
                tuple
                    .into_iter()
                    .filter(|n| fips_allows(id(n)))
                    .collect::<Vec<_>>()
            })
            .filter(|tuple| !tuple.is_empty())
            .collect()
    }

    /// A statement shaped like OpenSSL 4.1's default provider and
    /// oqs-provider 0.12's: aliases, TLS 1.2-only and disabled groups among
    /// them, out of order
    #[cfg(feature = "pqc")]
    fn statement() -> Vec<crate::provider_kx::ProviderGroup> {
        let mut groups = vec![
            stated("X25519MLKEM768", 0x11EC, true, 192),
            stated("x25519", 0x001D, false, 128),
            stated("x448", 0x001E, false, 224),
            stated("secp256r1", 0x0017, false, 128),
            stated("P-256", 0x0017, false, 128),
            stated("secp384r1", 0x0018, false, 192),
            stated("secp521r1", 0x0019, false, 256),
            stated("ffdhe2048", 0x0100, false, 112),
            stated("MLKEM512", 0x0200, true, 128),
            stated("MLKEM768", 0x0201, true, 192),
            stated("MLKEM1024", 0x0202, true, 256),
            stated("brainpoolP256r1tls13", 0x001F, false, 128),
            stated("curveSM2MLKEM768", 0x11EE, true, 192),
            stated("SecP256r1MLKEM768", 0x11EB, true, 192),
            stated("SecP384r1MLKEM1024", 0x11ED, true, 256),
            stated("hqc5", 0xFE39, true, 256),
            stated("p384_frodo976shake", 0xFE42, true, 192),
            stated("frodo976shake", 0xFE2C, true, 192),
            stated("frodo1344shake", 0xFE31, true, 256),
            stated("x25519_mlkem512", 0x11EA, true, 128),
            stated("SecP256r1MLKEM512", 0x11E9, true, 128),
        ];
        let mut tls12 = stated("sect571r1", 0x000E, false, 256);
        tls12.tls13 = false;
        let mut disabled = stated("bikel1", 0xFE10, true, 128);
        disabled.tls13 = false;
        groups.extend([tls12, disabled]);
        groups
    }

    /// Every TLS 1.3 group once, in the tuples of the configured offer: the
    /// IANA ML-KEM groups by level (ML-KEM-1024 first, then hybrids, the
    /// named ones as listed, then pure ML-KEM), the other KEMs by level and
    /// hybrids first, the classical groups P-384, P-256, X25519 first and the
    /// rest strongest first. TLS 1.2-only and disabled groups are left out.
    #[cfg(feature = "pqc")]
    #[test]
    fn every_group_is_planned_once_in_tuples_of_comparable_strength() {
        let config = PqcConfig {
            offer_every_group: true,
            min_security_level: 1,
            ..PqcConfig::default()
        };
        let plan = plan_every_group(&statement(), &config);
        assert_eq!(
            names(&plan),
            as_built(vec![
                vec!["MLKEM1024", "SecP384r1MLKEM1024"],
                vec![
                    "X25519MLKEM768",
                    "SecP256r1MLKEM768",
                    "curveSM2MLKEM768",
                    "MLKEM768"
                ],
                vec!["x25519_mlkem512", "SecP256r1MLKEM512", "MLKEM512"],
                vec![
                    "frodo1344shake",
                    "hqc5",
                    "p384_frodo976shake",
                    "frodo976shake"
                ],
                vec![
                    "secp384r1",
                    "secp256r1",
                    "x25519",
                    "secp521r1",
                    "x448",
                    // ffdhe2048, stated, is not offered: see plan_every_group
                    "brainpoolP256r1tls13"
                ],
            ])
        );
    }

    /// The configured offer's settings shape the every-group offer as they
    /// shape the configured one
    #[cfg(feature = "pqc")]
    #[test]
    fn every_group_keeps_the_offers_settings() {
        let every = PqcConfig {
            offer_every_group: true,
            min_security_level: 1,
            ..PqcConfig::default()
        };
        // min_security_level holds the ML-KEM groups to it
        let level3 = plan_every_group(
            &statement(),
            &PqcConfig {
                min_security_level: 3,
                ..every.clone()
            },
        );
        assert!(!level3.concat().iter().any(|g| g.name.contains("512")));
        // experimental_groups lead their tuple, as listed
        let listed = plan_every_group(
            &statement(),
            &PqcConfig {
                experimental_groups: vec!["frodo976shake".into(), "hqc5".into()],
                ..every.clone()
            },
        );
        // (a FIPS build offers no experimental KEM: none is approved)
        let experimental = vec![
            "frodo976shake",
            "hqc5",
            "frodo1344shake",
            "p384_frodo976shake",
        ];
        assert_eq!(
            names(&listed)
                .into_iter()
                .find(|tuple| tuple.iter().any(|n| experimental.contains(n))),
            as_built(vec![experimental.clone()]).into_iter().next()
        );
        // require_hybrid: hybrids alone, no classical tuple
        let hybrid = plan_every_group(
            &statement(),
            &PqcConfig {
                require_hybrid: true,
                ..every.clone()
            },
        );
        assert_eq!(
            names(&hybrid),
            as_built(vec![
                vec!["SecP384r1MLKEM1024"],
                vec!["X25519MLKEM768", "SecP256r1MLKEM768", "curveSM2MLKEM768"],
                vec!["x25519_mlkem512", "SecP256r1MLKEM512"],
                vec!["p384_frodo976shake"],
            ])
        );
        // fallback_to_classical off: no classical tuple
        let no_classical = plan_every_group(
            &statement(),
            &PqcConfig {
                fallback_to_classical: false,
                ..every
            },
        );
        assert!(!no_classical
            .concat()
            .iter()
            .any(|g| g.name == "secp384r1" || g.name == "x448"));
    }

    /// The IANA ML-KEM groups, by code point
    #[test]
    fn the_standard_ml_kem_groups_are_the_registrys() {
        assert_eq!(standard_pq_group(0x11EC), Some((3, true)));
        assert_eq!(standard_pq_group(0x0202), Some((5, false)));
        assert_eq!(standard_pq_group(0x11EA), Some((1, true)));
        assert_eq!(standard_pq_group(0xFE31), None, "FrodoKEM is experimental");
        assert_eq!(standard_pq_group(0x001D), None);
        assert!(experimental_group_is_hybrid("bp512_mlkem1024"));
        assert!(!experimental_group_is_hybrid("hqc5"));
    }
}
