// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! TLS configuration with Post-Quantum Cryptography (PQC) support
//!
//! Supports:
//! - Standard TLS 1.3 with rustls
//! - Hybrid PQC key exchange via aws-lc-rs (X25519MLKEM768)
//! - Hot-reload of certificates
//! - mTLS for client authentication

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, UnixTime,
};
use rustls::server::ServerConfig as RustlsServerConfig;
use rustls::version::{TLS12, TLS13};
// L-1: Migrated from unmaintained rustls-pemfile to rustls-pki-types PEM parsing API
use rustls_pki_types::pem::PemObject;
use tracing::{debug, info, warn};

use crate::config::{ClientAuth, PqcConfig, TlsConfig};

// ── SNI-based per-domain certificate resolver ────────────────────────────────

/// File stem suffix of a domain's post-quantum companion certificate:
/// `{domain}.mldsa.crt` / `{domain}.mldsa.key` beside `{domain}.crt`.
pub const POST_QUANTUM_COMPANION: &str = ".mldsa";

/// A domain's certificates: the one most clients verify (an ACME chain), and
/// an ML-DSA one for a client that accepts nothing else.
#[derive(Debug, Clone)]
pub struct DomainCerts {
    pub primary: Arc<rustls::sign::CertifiedKey>,
    pub post_quantum: Option<Arc<rustls::sign::CertifiedKey>>,
}

/// Which of a domain's certificates a client gets.
///
/// The primary whenever its key can sign with a scheme the client offers,
/// the post-quantum companion only when it cannot and the companion can.
/// A client that accepts ML-DSA
/// and the primary's scheme too (OpenSSL 3.5 offers ML-DSA by default) keeps
/// getting the chain it can verify; a client that accepts only ML-DSA -- a
/// CNSA 2.0 client -- gets an ML-DSA-87 chain instead of no handshake.
pub fn choose_certified_key(
    certs: &DomainCerts,
    offered: &[rustls::SignatureScheme],
) -> Arc<rustls::sign::CertifiedKey> {
    match &certs.post_quantum {
        Some(pq)
            if certs.primary.key.choose_scheme(offered).is_none()
                && pq.key.choose_scheme(offered).is_some() =>
        {
            pq.clone()
        }
        _ => certs.primary.clone(),
    }
}

/// SNI-based per-domain certificate resolver.
///
/// Reads `{domain}.crt` / `{domain}.key` pairs from the certs directory, and a
/// post-quantum companion `{domain}.mldsa.crt` / `{domain}.mldsa.key` where
/// one exists (see [`choose_certified_key`]).
/// Thread-safe hot-reload via `reload()` — all listeners sharing the same
/// `Arc` immediately serve the refreshed certificate after a call to `reload()`.
#[derive(Debug)]
pub struct MultiDomainCertResolver {
    /// The certificates by domain, and the one for a client connecting by
    /// address, swapped together on reload
    certs: RwLock<LoadedCerts>,
    /// Directory containing `{domain}.crt` / `{domain}.key` files
    certs_dir: PathBuf,
    /// The domain whose certificate answers a ClientHello with no server name
    /// when no certificate names this host's addresses: `tls.cert_path`'s.
    /// See [`Self::for_primary`].
    default_domain: Option<String>,
    /// `tls.cert_path` and `tls.key_path`, loaded on every reload when the
    /// directory does not hold them as `{default_domain}.crt`/`.key`
    primary_pair: Option<(PathBuf, PathBuf)>,
    /// When the delegated credentials are next minted afresh, in seconds
    /// since the Unix epoch; `u64::MAX` while no certificate allows them
    delegation_due: AtomicU64,
    /// Set while one handshake mints them
    minting: AtomicBool,
}

/// One served certificate's end of validity ([`MultiDomainCertResolver::expiries`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CertificateExpiry {
    pub domain: String,
    /// `primary`, or `ml-dsa` for the domain's post-quantum companion
    pub kind: &'static str,
    /// The leaf's notBefore and notAfter, in seconds since the Unix epoch:
    /// with both, a renewal overdue for its lifetime shows (a six-day
    /// certificate renews days before its end, a 90-day one weeks)
    pub not_before: i64,
    pub not_after: i64,
}

/// A DER certificate's notBefore and notAfter, in seconds since the Unix epoch.
fn validity(der: &[u8]) -> Option<(i64, i64)> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    X509Certificate::from_der(der).ok().map(|(_, cert)| {
        let v = cert.validity();
        (v.not_before.timestamp(), v.not_after.timestamp())
    })
}

/// What a reload of the certs directory found.
#[derive(Debug, Default)]
struct LoadedCerts {
    /// domain → its certificates
    by_name: HashMap<String, DomainCerts>,
    /// The domain whose certificate also names this host's IP addresses
    /// (see [`address_domain`]), for a ClientHello with no server name
    by_address: Option<String>,
}

/// The IP addresses a DER certificate names in its subjectAltName (RFC 5280
/// iPAddress entries, which an ACME order with IP identifiers produces).
pub fn certificate_ip_addresses(der: &[u8]) -> Vec<std::net::IpAddr> {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Vec::new();
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    san.value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::IPAddress(octets) => match octets.len() {
                4 => <[u8; 4]>::try_from(*octets)
                    .ok()
                    .map(std::net::IpAddr::from),
                16 => <[u8; 16]>::try_from(*octets)
                    .ok()
                    .map(std::net::IpAddr::from),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// The DNS names a DER certificate names in its subjectAltName, lowercased
/// (`*.example.com` as written).
pub fn certificate_dns_names(der: &[u8]) -> Vec<String> {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Vec::new();
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    san.value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some(dns.to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

/// The IP addresses the leaf of a PEM certificate file names.
pub fn certificate_file_ip_addresses(cert_path: &Path) -> Vec<std::net::IpAddr> {
    match CertificateDer::pem_file_iter(cert_path).map(|mut certs| certs.next()) {
        Ok(Some(Ok(leaf))) => certificate_ip_addresses(&leaf),
        _ => Vec::new(),
    }
}

/// The entry of `by_name` that serves the server name `sni`: its own, or
/// the wildcard one that covers it (`*.example.org` for `a.example.org`).
///
/// As RFC 9525 §6.3 has it, the wildcard is the whole left-most label and
/// stands for exactly one label, so `*.example.org` covers neither
/// `example.org` nor `a.b.example.org`; and none is taken for a name one
/// label below a top-level domain. Names compare without regard to case or
/// a trailing dot.
pub fn covering_name<'a, V, S: std::hash::BuildHasher>(
    by_name: &'a HashMap<String, V, S>,
    sni: &str,
) -> Option<&'a V> {
    covering(sni, |name| by_name.get(name))
}

/// Whether `names` (a certificate's DNS names, lowercase) covers the server
/// name `sni`, by [`covering_name`]'s rule
pub fn names_cover<S: std::hash::BuildHasher>(
    names: &std::collections::HashSet<String, S>,
    sni: &str,
) -> bool {
    covering(sni, |name| names.get(name)).is_some()
}

/// [`covering_name`]'s rule over any lookup: `sni` itself, else the one
/// wildcard that may cover it
fn covering<T>(sni: &str, lookup: impl Fn(&str) -> Option<T>) -> Option<T> {
    let name = sni.trim_end_matches('.').to_ascii_lowercase();
    if let Some(entry) = lookup(&name) {
        return Some(entry);
    }
    let (label, parent) = name.split_once('.')?;
    if label.is_empty() || label.contains('*') || !parent.contains('.') {
        return None;
    }
    lookup(&format!("*.{parent}"))
}

/// Which domain's certificate answers a client that connects by address,
/// from the domains whose certificates name an IP address.
///
/// Such a client sends no server name (RFC 6066 §3 has no form for an
/// address) and verifies the certificate against the address it dialled
/// (RFC 9525 §6.4 matches it to an iPAddress entry), as a DNS over HTTPS
/// client given a name server's address does. One certificate is expected,
/// the host's name server's, which names all its addresses; with more, the
/// first by name is chosen, so every listener and every reload choose alike.
pub fn address_domain(mut candidates: Vec<String>) -> Option<String> {
    candidates.sort();
    if candidates.len() > 1 {
        warn!(
            "Several certificates name IP addresses ({}): '{}' answers clients that connect by address",
            candidates.join(", "),
            candidates[0]
        );
    }
    candidates.into_iter().next()
}

// ── Delegated credentials (RFC 9345) ─────────────────────────────────────────

/// The DelegationUsage extension (RFC 9345 §4.2): clients take delegated
/// credentials only under a certificate that carries it.
pub const DELEGATION_USAGE: &str = "1.3.6.1.4.1.44363.44";

/// How long each delegated credential the proxy mints is valid for.
pub const DELEGATED_CREDENTIAL_VALIDITY: Duration = Duration::from_hours(24);

/// How long the proxy serves a delegated credential before it mints the
/// next: none is served with less than 18 hours left, so a client whose
/// clock runs that far ahead still accepts it.
pub const DELEGATED_CREDENTIAL_REFRESH: Duration = Duration::from_hours(6);

/// How soon minting is tried again after it failed for a certificate
pub const DELEGATED_CREDENTIAL_RETRY: Duration = Duration::from_mins(5);

/// The validity of a certificate that allows delegated credentials, one with
/// the DelegationUsage extension and the digitalSignature key usage
/// (RFC 9345 §4.2); `None` for any other.
pub fn delegation_validity(leaf: &[u8]) -> Option<(UnixTime, UnixTime)> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(leaf).ok()?;
    let delegates = cert
        .extensions()
        .iter()
        .any(|ext| ext.oid.to_id_string() == DELEGATION_USAGE);
    let signs = cert
        .key_usage()
        .ok()
        .flatten()
        .is_some_and(|usage| usage.value.digital_signature());
    if !(delegates && signs) {
        return None;
    }
    let at = |t: i64| {
        u64::try_from(t)
            .ok()
            .map(|secs| UnixTime::since_unix_epoch(Duration::from_secs(secs)))
    };
    let validity = cert.validity();
    Some((
        at(validity.not_before.timestamp())?,
        at(validity.not_after.timestamp())?,
    ))
}

/// Fresh delegated keys, one per scheme, in the order a handshake prefers
/// them: ML-DSA-87 (CNSA 2.0) and ML-DSA-65 for a client that verifies
/// post-quantum signatures, unless `pqc.enable_signatures` is off, then
/// ECDSA P-256 for every other. Each lives only in memory.
fn delegated_keys() -> anyhow::Result<Vec<Arc<dyn rustls::sign::SigningKey>>> {
    use aws_lc_rs::signature::{
        EcdsaKeyPair, PqdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ML_DSA_65_SIGNING,
        ML_DSA_87_SIGNING,
    };
    let provider = build_pqc_provider();
    let load = |pkcs8: &[u8]| {
        provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(pkcs8.to_vec().into()))
            .map_err(|e| anyhow::anyhow!("delegated key not loaded: {e}"))
    };
    let mut keys = Vec::new();
    if ml_dsa_signing_enabled() {
        for algorithm in [&ML_DSA_87_SIGNING, &ML_DSA_65_SIGNING] {
            let pair = PqdsaKeyPair::generate(algorithm)
                .map_err(|_| anyhow::anyhow!("ML-DSA delegated key not generated"))?;
            let pkcs8 = pair
                .to_pkcs8v1()
                .map_err(|_| anyhow::anyhow!("ML-DSA delegated key not encoded"))?;
            keys.push(load(pkcs8.as_ref())?);
        }
    }
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let p256 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| anyhow::anyhow!("P-256 delegated key not generated"))?;
    keys.push(load(p256.as_ref())?);
    Ok(keys)
}

/// `certified` with delegated credentials minted now, valid for
/// [`DELEGATED_CREDENTIAL_VALIDITY`], when its certificate allows them (see
/// [`delegation_validity`]); `Ok(None)` when it does not.
pub fn mint_delegated_credentials(
    certified: &rustls::sign::CertifiedKey,
) -> anyhow::Result<Option<rustls::sign::CertifiedKey>> {
    let Some((not_before, not_after)) = certified
        .cert
        .first()
        .and_then(|leaf| delegation_validity(leaf))
    else {
        return Ok(None);
    };
    let now = UnixTime::now();
    let mut delegating = certified.clone();
    delegating.delegated_credentials = delegated_keys()?
        .into_iter()
        .map(|key| {
            rustls::sign::DelegatedCredential::delegate(
                certified,
                key,
                not_before,
                not_after,
                now,
                DELEGATED_CREDENTIAL_VALIDITY,
            )
        })
        .collect::<Result<_, _>>()?;
    Ok(Some(delegating))
}

/// `certified`, with freshly minted delegated credentials when its
/// certificate allows them; as it was when minting fails, so that the
/// certificate's own key signs instead.
fn delegating(
    certified: Arc<rustls::sign::CertifiedKey>,
    domain: &str,
    failed: &std::sync::atomic::AtomicBool,
) -> Arc<rustls::sign::CertifiedKey> {
    match mint_delegated_credentials(&certified) {
        Ok(Some(minted)) => {
            let schemes: Vec<String> = minted
                .delegated_credentials
                .iter()
                .map(|dc| format!("{:?}", dc.scheme()))
                .collect();
            let expires = minted
                .delegated_credentials
                .first()
                .and_then(|dc| {
                    jiff::Timestamp::from_second(i64::try_from(dc.expires().as_secs()).ok()?).ok()
                })
                .map(|t| t.display_with_offset(jiff::tz::Offset::UTC).to_string())
                .unwrap_or_default();
            info!(
                "SNI resolver: '{}' delegates its certificate (RFC 9345): {} until {}",
                domain,
                schemes.join(", "),
                expires
            );
            Arc::new(minted)
        }
        Ok(None) => certified,
        Err(e) => {
            // The credentials it has are served until they expire (rustls
            // offers none past its expiry; the certificate key signs then),
            // and minting is tried again soon rather than at the next refresh
            warn!(
                "SNI resolver: '{}' delegated credentials not minted, its certificate key signs — {}",
                domain, e
            );
            failed.store(true, Ordering::Relaxed);
            certified
        }
    }
}

/// Whether either of a domain's certificates allows delegated credentials.
fn allows_delegation(certs: &DomainCerts) -> bool {
    std::iter::once(&certs.primary)
        .chain(certs.post_quantum.as_ref())
        .any(|ck| {
            ck.cert
                .first()
                .is_some_and(|leaf| delegation_validity(leaf).is_some())
        })
}

impl MultiDomainCertResolver {
    /// Build a resolver from all cert/key pairs found in `certs_dir`.
    pub fn new(certs_dir: &Path) -> anyhow::Result<Self> {
        Self::build(certs_dir, None, None)
    }

    fn build(
        certs_dir: &Path,
        default_domain: Option<String>,
        primary_pair: Option<(PathBuf, PathBuf)>,
    ) -> anyhow::Result<Self> {
        let resolver = Self {
            certs: RwLock::new(LoadedCerts::default()),
            certs_dir: certs_dir.to_path_buf(),
            default_domain,
            primary_pair,
            delegation_due: AtomicU64::new(u64::MAX),
            minting: AtomicBool::new(false),
        };
        resolver.reload()?;
        Ok(resolver)
    }

    /// A resolver over the directory of `cert_path`, the configured primary
    /// certificate, which also answers a ClientHello that names no server
    /// when no certificate in the directory names this host's addresses.
    ///
    /// A client connecting by address sends no server name (RFC 6066 §3 has
    /// no form for an IP address). It gets the certificate that names the
    /// address, where there is one (see [`address_domain`]), and otherwise
    /// the primary certificate, as from the OpenSSL TCP listener. Without
    /// either, every rustls handshake by address failed, HTTP/3 to an IP
    /// among them. A name the resolver holds no certificate for still ends
    /// the handshake.
    ///
    /// The primary pair itself is loaded whatever its files are called: one
    /// not named `{domain}.crt`/`.key` (the default `cert.pem` among them) is
    /// served under its file's name and every DNS name it carries that the
    /// directory has no certificate for, so every transport serves what
    /// `tls.cert_path` names.
    pub fn for_primary(cert_path: &Path, key_path: &Path) -> anyhow::Result<Self> {
        let certs_dir = cert_path
            .parent()
            .unwrap_or_else(|| Path::new("/etc/pqcrypta/certs"));
        let default_domain = cert_path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        Self::build(
            certs_dir,
            default_domain,
            Some((cert_path.to_path_buf(), key_path.to_path_buf())),
        )
    }

    /// Re-read every `*.crt` + `*.key` pair from the certs directory.
    /// Existing entries are replaced; domains whose files disappeared are
    /// removed. A domain whose files are there but do not load (a renewal
    /// read between the certificate's write and the key's) keeps the
    /// certificate it is serving; the write that completes the pair is a
    /// change of its own, and the reload that follows takes it.
    pub fn reload(&self) -> anyhow::Result<()> {
        // Set when a certificate's delegated credentials could not be minted
        let failed = std::sync::atomic::AtomicBool::new(false);
        let mut new_certs = HashMap::new();
        let mut naming_addresses = Vec::new();
        let serving = |domain: &str| self.certs.read().by_name.get(domain).cloned();

        let read_dir = std::fs::read_dir(&self.certs_dir).map_err(|e| {
            anyhow::anyhow!("Cannot read certs directory {:?}: {}", self.certs_dir, e)
        })?;

        for entry in read_dir.flatten() {
            let cert_path = entry.path();
            if cert_path.extension().and_then(|e| e.to_str()) != Some("crt") {
                continue;
            }
            let key_path = cert_path.with_extension("key");
            if !key_path.exists() {
                continue;
            }
            let domain = match cert_path.file_stem().and_then(|s| s.to_str()) {
                Some(d) => d.to_ascii_lowercase(),
                None => continue,
            };
            // A companion is loaded with its domain below, not as a domain
            if domain.ends_with(POST_QUANTUM_COMPANION) {
                continue;
            }
            let primary = match load_certified_key(&cert_path, &key_path) {
                Ok(ck) => delegating(Arc::new(ck), &domain, &failed),
                Err(e) => {
                    match serving(&domain) {
                        Some(kept) => {
                            warn!(
                                "SNI resolver: '{}' not loaded, the certificate in service stays — {}",
                                domain, e
                            );
                            if kept
                                .primary
                                .cert
                                .first()
                                .is_some_and(|leaf| !certificate_ip_addresses(leaf).is_empty())
                            {
                                naming_addresses.push(domain.clone());
                            }
                            new_certs.insert(domain, kept);
                        }
                        None => warn!("SNI resolver: skipping '{}' — {}", domain, e),
                    }
                    continue;
                }
            };
            let pq_cert = self
                .certs_dir
                .join(format!("{domain}{POST_QUANTUM_COMPANION}.crt"));
            let pq_key = pq_cert.with_extension("key");
            let post_quantum = if pq_cert.exists() && pq_key.exists() {
                match load_certified_key(&pq_cert, &pq_key) {
                    Ok(ck) => {
                        info!(
                            "SNI resolver: '{}' has an ML-DSA companion certificate",
                            domain
                        );
                        Some(delegating(Arc::new(ck), &domain, &failed))
                    }
                    Err(e) => {
                        let kept = serving(&domain).and_then(|certs| certs.post_quantum);
                        warn!(
                            "SNI resolver: '{}' companion not loaded{} — {}",
                            domain,
                            if kept.is_some() {
                                ", the one in service stays"
                            } else {
                                ""
                            },
                            e
                        );
                        kept
                    }
                }
            } else {
                None
            };
            debug!("SNI resolver loaded cert for '{}'", domain);
            if primary
                .cert
                .first()
                .is_some_and(|leaf| !certificate_ip_addresses(leaf).is_empty())
            {
                naming_addresses.push(domain.clone());
            }
            new_certs.insert(
                domain.clone(),
                DomainCerts {
                    primary,
                    post_quantum,
                },
            );
        }

        // The configured primary, where the directory does not hold it under
        // its own name: under its file's name, the default for a ClientHello
        // without a server name, and under each DNS name it carries that no
        // certificate of the directory's already answers
        if let (Some((cert_path, key_path)), Some(stem)) =
            (&self.primary_pair, &self.default_domain)
        {
            if !new_certs.contains_key(stem) {
                let loaded = match load_certified_key(cert_path, key_path) {
                    Ok(ck) => Some(DomainCerts {
                        primary: delegating(Arc::new(ck), stem, &failed),
                        post_quantum: None,
                    }),
                    Err(e) => {
                        warn!(
                            "SNI resolver: primary {} not loaded{} — {}",
                            cert_path.display(),
                            if serving(stem).is_some() {
                                ", the certificate in service stays"
                            } else {
                                ""
                            },
                            e
                        );
                        serving(stem)
                    }
                };
                if let Some(certs) = loaded {
                    let leaf = certs
                        .primary
                        .cert
                        .first()
                        .map(|c| c.as_ref().to_vec())
                        .unwrap_or_default();
                    if !certificate_ip_addresses(&leaf).is_empty() {
                        naming_addresses.push(stem.clone());
                    }
                    for name in certificate_dns_names(&leaf) {
                        new_certs.entry(name).or_insert_with(|| certs.clone());
                    }
                    new_certs.insert(stem.clone(), certs);
                }
            }
        }

        let by_address = address_domain(naming_addresses);
        info!(
            "SNI cert resolver reloaded: {} domains ({}){}",
            new_certs.len(),
            new_certs.keys().cloned().collect::<Vec<_>>().join(", "),
            by_address
                .as_deref()
                .map(|d| format!("; clients connecting by address get '{d}'"))
                .unwrap_or_default()
        );
        let delegates = new_certs.values().any(allows_delegation);
        *self.certs.write() = LoadedCerts {
            by_name: new_certs,
            by_address,
        };
        self.delegation_due.store(
            if failed.load(Ordering::Relaxed) {
                UnixTime::now()
                    .as_secs()
                    .saturating_add(DELEGATED_CREDENTIAL_RETRY.as_secs())
            } else {
                Self::next_delegation(delegates)
            },
            Ordering::Release,
        );
        Ok(())
    }

    /// When delegated credentials minted now are next due for minting.
    fn next_delegation(delegates: bool) -> u64 {
        if delegates {
            UnixTime::now()
                .as_secs()
                .saturating_add(DELEGATED_CREDENTIAL_REFRESH.as_secs())
        } else {
            u64::MAX
        }
    }

    /// Mint fresh delegated credentials for every certificate that allows
    /// them, once the current ones have been served for
    /// [`DELEGATED_CREDENTIAL_REFRESH`]. The handshake that finds them due
    /// mints them; handshakes meanwhile keep the current ones, which have
    /// hours left to run.
    fn refresh_delegated_credentials(&self) {
        if UnixTime::now().as_secs() < self.delegation_due.load(Ordering::Acquire)
            || self.minting.swap(true, Ordering::AcqRel)
        {
            return;
        }
        // A snapshot, so that no lock is held while minting
        let current = self.certs.read().by_name.clone();
        let failed = std::sync::atomic::AtomicBool::new(false);
        let minted: Vec<(String, DomainCerts, DomainCerts)> = current
            .into_iter()
            .filter(|(_, certs)| allows_delegation(certs))
            .map(|(domain, certs)| {
                let fresh = DomainCerts {
                    primary: delegating(certs.primary.clone(), &domain, &failed),
                    post_quantum: certs
                        .post_quantum
                        .clone()
                        .map(|pq| delegating(pq, &domain, &failed)),
                };
                (domain, certs, fresh)
            })
            .collect();
        let mut loaded = self.certs.write();
        for (domain, previous, fresh) in minted {
            // Unless a reload has replaced them, and minted its own, since
            if let Some(entry) = loaded.by_name.get_mut(&domain) {
                if Arc::ptr_eq(&entry.primary, &previous.primary) {
                    *entry = fresh;
                }
            }
        }
        let delegates = loaded.by_name.values().any(allows_delegation);
        drop(loaded);
        let due = if failed.load(Ordering::Relaxed) {
            UnixTime::now()
                .as_secs()
                .saturating_add(DELEGATED_CREDENTIAL_RETRY.as_secs())
        } else {
            Self::next_delegation(delegates)
        };
        self.delegation_due.store(due, Ordering::Release);
        self.minting.store(false, Ordering::Release);
    }
}

impl MultiDomainCertResolver {
    /// Every chain served now: each domain's and its post-quantum
    /// companion's (a chain several domains share, once).
    pub fn served_chains(&self) -> Vec<Vec<CertificateDer<'static>>> {
        let certs = self.certs.read();
        let mut seen = std::collections::HashSet::new();
        certs
            .by_name
            .values()
            .flat_map(|d| std::iter::once(&d.primary).chain(d.post_quantum.as_ref()))
            .filter(|key| {
                key.cert
                    .first()
                    .is_some_and(|ee| seen.insert(ee.as_ref().to_vec()))
            })
            .map(|key| key.cert.clone())
            .collect()
    }
}

impl MultiDomainCertResolver {
    /// When every certificate this resolver serves stops being valid, each
    /// domain's primary and its post-quantum companion, by domain: what
    /// `pqcrypta_certificate_not_after_seconds` exports, so a renewal that
    /// has not happened is seen before a client sees it.
    pub fn expiries(&self) -> Vec<CertificateExpiry> {
        let loaded = self.certs.read();
        let mut out: Vec<CertificateExpiry> = loaded
            .by_name
            .iter()
            .flat_map(|(domain, certs)| {
                std::iter::once(("primary", &certs.primary))
                    .chain(certs.post_quantum.as_ref().map(|k| ("ml-dsa", k)))
                    .filter_map(move |(kind, key)| {
                        let (not_before, not_after) = validity(key.cert.first()?)?;
                        Some(CertificateExpiry {
                            domain: domain.clone(),
                            kind,
                            not_before,
                            not_after,
                        })
                    })
            })
            .collect();
        out.sort_by(|a, b| (&a.domain, a.kind).cmp(&(&b.domain, b.kind)));
        out
    }
}

/// The TLS SignatureSchemes a certificate's own signature (its issuer's)
/// counts as, matched as OpenSSL matches `signature_algorithms_cert`: by the
/// hash and the key type, whatever the curve. Empty for a signature none
/// names.
fn certificate_signature_schemes(der: &[u8]) -> &'static [u16] {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return &[];
    };
    match cert.signature_algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.10045.4.3.2" => &[0x0403],
        "1.2.840.10045.4.3.3" => &[0x0503],
        "1.2.840.10045.4.3.4" => &[0x0603],
        "1.2.840.113549.1.1.11" => &[0x0401],
        "1.2.840.113549.1.1.12" => &[0x0501],
        "1.2.840.113549.1.1.13" => &[0x0601],
        "1.2.840.113549.1.1.10" => &[0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b],
        "1.3.101.112" => &[0x0807],
        "1.3.101.113" => &[0x0808],
        "2.16.840.1.101.3.4.3.17" => &[0x0904],
        "2.16.840.1.101.3.4.3.18" => &[0x0905],
        "2.16.840.1.101.3.4.3.19" => &[0x0906],
        _ => &[],
    }
}

impl MultiDomainCertResolver {
    /// Whether OpenSSL would refuse this ClientHello for its
    /// signature_algorithms_cert alone, where rustls serves it.
    ///
    /// RFC 8446 section 4.4.2.2: a server that cannot produce a chain signed
    /// only with the algorithms the client lists there "SHOULD continue the
    /// handshake by sending the client a certificate chain of its choice".
    /// rustls does; OpenSSL refuses (handshake_failure) when no certificate's
    /// own signature is on the list (openssl/openssl#32222), so one client got
    /// a handshake on the ECH (rustls) path and a refusal on the OpenSSL one.
    /// True when the hello
    /// carries the extension, some certificate this resolver serves for its
    /// name can sign with a scheme the client offers, and none of those has a
    /// signature on the list: the TCP listener then hands it to rustls.
    pub fn refused_for_cert_signatures(&self, record: &[u8]) -> bool {
        use crate::client_hello::{extension, server_name, u16_list};
        let Some(listed) = extension(record, 0x0032).and_then(u16_list) else {
            return false;
        };
        let offered: Vec<rustls::SignatureScheme> = extension(record, 0x000d)
            .and_then(u16_list)
            .unwrap_or_default()
            .into_iter()
            .map(rustls::SignatureScheme::from)
            .collect();
        let certs = self.certs.read();
        let domain = match server_name(record) {
            Some(sni) => covering_name(&certs.by_name, &sni),
            None => certs
                .by_address
                .as_deref()
                .or(self.default_domain.as_deref())
                .and_then(|d| certs.by_name.get(d)),
        };
        let Some(domain) = domain else {
            return false;
        };
        let signers: Vec<&Arc<rustls::sign::CertifiedKey>> = std::iter::once(&domain.primary)
            .chain(domain.post_quantum.as_ref())
            .filter(|key| key.key.choose_scheme(&offered).is_some())
            .collect();
        !signers.is_empty()
            && !signers.iter().any(|key| {
                key.cert.first().is_some_and(|leaf| {
                    certificate_signature_schemes(leaf)
                        .iter()
                        .any(|s| listed.contains(s))
                })
            })
    }

    /// Whether this resolver holds a minted RFC 9345 delegated credential
    /// matching the `delegated_credential` extension (`0x0022`) in the
    /// ClientHello `record`.
    ///
    /// Used by the OpenSSL TCP listener to hand eligible handshakes to the
    /// rustls acceptor so TCP and QUIC serve delegated credentials uniformly.
    pub fn serves_delegated_credential(&self, record: &[u8]) -> bool {
        use crate::client_hello::{extension, server_name, u16_list};
        let Some(dc_codes) = extension(record, 0x0022).and_then(u16_list) else {
            return false;
        };
        if dc_codes.is_empty() {
            return false;
        }
        let dc_schemes: Vec<rustls::SignatureScheme> = dc_codes
            .into_iter()
            .map(rustls::SignatureScheme::from)
            .collect();
        let offered: Vec<rustls::SignatureScheme> = extension(record, 0x000d)
            .and_then(u16_list)
            .unwrap_or_default()
            .into_iter()
            .map(rustls::SignatureScheme::from)
            .collect();
        self.refresh_delegated_credentials();
        let now = UnixTime::now().as_secs();
        let certs = self.certs.read();
        let domain = match server_name(record) {
            Some(sni) => covering_name(&certs.by_name, &sni),
            None => certs
                .by_address
                .as_deref()
                .or(self.default_domain.as_deref())
                .and_then(|d| certs.by_name.get(d)),
        };
        let Some(domain) = domain else {
            return false;
        };
        let key = choose_certified_key(domain, &offered);
        key.delegated_credentials.iter().any(|dc| {
            dc.expires().as_secs() > now
                && dc_schemes.contains(&dc.scheme())
                && offered.contains(&dc.algorithm())
        })
    }
}

impl rustls::server::ResolvesServerCert for MultiDomainCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.refresh_delegated_credentials();
        let certs = self.certs.read();
        let domain = match client_hello.server_name() {
            Some(sni) => covering_name(&certs.by_name, sni)?,
            None => {
                let by_address = certs.by_address.as_deref();
                certs
                    .by_name
                    .get(by_address.or(self.default_domain.as_deref())?)?
            }
        };
        Some(crate::ocsp::stapled(choose_certified_key(
            domain,
            client_hello.signature_schemes(),
        )))
    }
}

/// The ML-DSA (FIPS 204) parameter set a PKCS#8 private key is for, read from
/// its AlgorithmIdentifier: 44, 65 or 87, and None for any other key. The OIDs
/// are id-ml-dsa-44, -65 and -87 (2.16.840.1.101.3.4.3.17, .18 and .19), the
/// last arc compared whole, so SLH-DSA's and HashML-DSA's neighbours in the
/// same arc are none of them. The identifier sits inside PKCS#8's fixed-size
/// header, as `mldsa::is_ml_dsa_87_pkcs8` reads it.
pub(crate) fn ml_dsa_level_pkcs8(der: &[u8]) -> Option<u16> {
    const ARC: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    der[..der.len().min(32)]
        .windows(ARC.len() + 1)
        .find(|w| w[..ARC.len()] == ARC)
        .and_then(|w| match w[ARC.len()] {
            0x11 => Some(44),
            0x12 => Some(65),
            0x13 => Some(87),
            _ => None,
        })
}

/// Load a `CertifiedKey` from PEM cert and key files.
pub fn load_certified_key(
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<rustls::sign::CertifiedKey> {
    // Load certificate chain
    let cert_file = File::open(cert_path)
        .map_err(|e| anyhow::anyhow!("Cannot open cert {:?}: {}", cert_path, e))?;
    let mut reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("Cannot parse cert {:?}: {}", cert_path, e))?;
    if certs.is_empty() {
        return Err(anyhow::anyhow!("No certificates in {:?}", cert_path));
    }

    // Load private key (PKCS#8 first, then PKCS#1)
    let private_key = {
        let file = File::open(key_path)
            .map_err(|e| anyhow::anyhow!("Cannot open key {:?}: {}", key_path, e))?;
        let mut r = BufReader::new(file);
        if let Some(k) = PrivatePkcs8KeyDer::pem_reader_iter(&mut r).find_map(|r| r.ok()) {
            PrivateKeyDer::Pkcs8(k)
        } else {
            let file2 = File::open(key_path)
                .map_err(|e| anyhow::anyhow!("Cannot open key {:?}: {}", key_path, e))?;
            let mut r2 = BufReader::new(file2);
            PrivatePkcs1KeyDer::pem_reader_iter(&mut r2)
                .find_map(|r| r.ok())
                .map(PrivateKeyDer::Pkcs1)
                .ok_or_else(|| anyhow::anyhow!("No private key found in {:?}", key_path))?
        }
    };

    // `pqc.enable_signatures` off refuses an ML-DSA key of every parameter
    // set, on every listener this loader serves (QUIC and the rustls TCP
    // listeners), as the OpenSSL listener refuses one. ML-DSA-44 and -65 keys
    // go through the provider's own loader below, which takes them: refusing
    // ML-DSA-87 alone served those with the setting off.
    if let PrivateKeyDer::Pkcs8(ref k) = private_key {
        if let Some(level) = ml_dsa_level_pkcs8(k.secret_pkcs8_der()) {
            if !ml_dsa_signing_enabled() {
                return Err(anyhow::anyhow!(
                    "{:?} is an ML-DSA-{} key but pqc.enable_signatures is false. \
                     Set it true to serve post-quantum certificate signatures, or \
                     point this host at a classical key.",
                    key_path,
                    level
                ));
            }
        }
    }

    // ML-DSA-87 keys (FIPS 204) are not handled by the aws-lc-rs provider's
    // key loader — route them through the dedicated PQC signing key instead.
    // FIPS builds included: aws-lc-rs 1.18 has ML-DSA in its stable
    // signature module (it was `unstable`, which FIPS builds left out).
    #[cfg(feature = "pqc-signatures")]
    if let PrivateKeyDer::Pkcs8(ref k) = private_key {
        if mldsa::is_ml_dsa_87_pkcs8(k.secret_pkcs8_der()) {
            let signing_key = Arc::new(mldsa::MlDsa87SigningKey::load(k.secret_pkcs8_der())?);
            info!(
                "Loaded ML-DSA-87 (FIPS 204) certificate key from {:?}",
                key_path
            );
            return certified_pair(certs, signing_key, cert_path, key_path);
        }
    }

    // Load the signing key with the provider every listener is built on rather
    // than the process default. Nothing guarantees a default is installed:
    // with pqc.enabled false nothing installs one on purpose, and keys loaded
    // only because some earlier `ServerConfig::builder()` call happened to
    // install rustls's crate default as a side effect.
    let signing_key = build_pqc_provider()
        .key_provider
        .load_private_key(private_key)
        .map_err(|e| anyhow::anyhow!("Cannot load signing key from {:?}: {}", key_path, e))?;

    certified_pair(certs, signing_key, cert_path, key_path)
}

/// A certificate chain with its key, once the key is known to be the
/// certificate's: the two files are written one after the other, and a
/// handshake signed by another certificate's key is one no client accepts.
///
/// Only a key that is seen to differ is refused. A key that cannot give its
/// public half, or a certificate the comparison cannot read, is served as
/// loaded.
fn certified_pair(
    certs: Vec<CertificateDer<'static>>,
    signing_key: Arc<dyn rustls::sign::SigningKey>,
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<rustls::sign::CertifiedKey> {
    let certified = rustls::sign::CertifiedKey::new(certs, signing_key);
    match certified.keys_match() {
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
            Err(anyhow::anyhow!(
                "the key in {:?} is not the key of the certificate in {:?}",
                key_path,
                cert_path
            ))
        }
        Ok(()) => Ok(certified),
        Err(e) => {
            debug!(
                "{:?}: key not compared with its certificate ({})",
                cert_path, e
            );
            Ok(certified)
        }
    }
}

/// Runtime switch for `pqc.enable_signatures`, set once at startup.
///
/// The ML-DSA path sits inside the certificate loader, which the SNI resolver
/// calls per host without any view of the config, so the setting is published
/// here rather than threaded through every call site. Defaults to true so a
/// caller that never sets it (tests, tooling) keeps the compiled behaviour.
static ML_DSA_SIGNING_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// Apply `pqc.enable_signatures` before any certificate is loaded.
pub fn set_ml_dsa_signing_enabled(enabled: bool) {
    ML_DSA_SIGNING_ENABLED.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Whether ML-DSA certificate keys, of any parameter set, may be served.
pub fn ml_dsa_signing_enabled() -> bool {
    ML_DSA_SIGNING_ENABLED.load(std::sync::atomic::Ordering::Relaxed)
}

// ── ML-DSA-87 certificate signing (TLS signature scheme 0x0906) ──────────────

/// Server-side ML-DSA-87 (FIPS 204) certificate signing for TLS 1.3.
///
/// rustls knows the `ML_DSA_87` signature scheme codepoint but its aws-lc-rs
/// provider cannot load ML-DSA private keys, so this module supplies a custom
/// [`rustls::sign::SigningKey`] backed by aws-lc-rs's PQDSA implementation.
/// A handshake completes only when the client offers `mldsa87` (0x0906) in its
/// `signature_algorithms` extension (e.g. `openssl s_client -sigalgs mldsa87`).
#[cfg(feature = "pqc-signatures")]
mod mldsa {
    use std::sync::Arc;

    use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
    use rustls::pki_types::{AlgorithmIdentifier, SubjectPublicKeyInfoDer};
    use rustls::sign::{Signer, SigningKey};
    use rustls::{SignatureAlgorithm, SignatureScheme};

    /// DER encoding of OID 2.16.840.1.101.3.4.3.19 (id-ml-dsa-87)
    const ML_DSA_87_OID: [u8; 11] = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    ];

    /// ML-DSA-87 private-key seed length (FIPS 204)
    const SEED_LEN: usize = 32;

    /// ML-DSA-87 expanded private-key length (FIPS 204)
    const EXPANDED_KEY_LEN: usize = 4896;

    /// Detect an ML-DSA-87 PKCS#8 key by its AlgorithmIdentifier OID.
    /// The OID sits inside the fixed-size PKCS#8 header, so a windowed scan
    /// over the first bytes suffices without pulling in a DER parser.
    pub(super) fn is_ml_dsa_87_pkcs8(der: &[u8]) -> bool {
        der.len() > 32
            && der[..32]
                .windows(ML_DSA_87_OID.len())
                .any(|w| w == ML_DSA_87_OID)
    }

    /// Read one DER TLV at `buf[pos..]`; returns (tag, content_start, content_end).
    fn der_tlv(buf: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
        let tag = *buf.get(pos)?;
        let first_len = *buf.get(pos + 1)? as usize;
        let (len, hdr) = if first_len < 0x80 {
            (first_len, 2)
        } else {
            let n = first_len & 0x7f;
            if n == 0 || n > 4 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | *buf.get(pos + 2 + i)? as usize;
            }
            (len, 2 + n)
        };
        let start = pos + hdr;
        let end = start.checked_add(len)?;
        (end <= buf.len()).then_some((tag, start, end))
    }

    /// The private key a PKCS#8 file holds, in the CHOICE form it took.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum KeyMaterial<'a> {
        Seed(&'a [u8]),
        Expanded(&'a [u8]),
        /// What OpenSSL 3.5 writes: both, which must agree (RFC 9881 section 6)
        Both {
            seed: &'a [u8],
            expanded: &'a [u8],
        },
    }

    /// Extract the key material from the PKCS#8 privateKey field, handling
    /// all three CHOICE forms of RFC 9881: seed `[0]`, expandedKey OCTET
    /// STRING, and the `both` SEQUENCE.
    fn extract_key_material(pkcs8: &[u8]) -> Option<KeyMaterial<'_>> {
        // PKCS#8: SEQUENCE { version INTEGER, algorithm SEQUENCE, privateKey OCTET STRING }
        let (0x30, mut pos, outer_end) = der_tlv(pkcs8, 0)? else {
            return None;
        };
        let mut private_key: Option<&[u8]> = None;
        let mut field = 0;
        while pos < outer_end {
            let (tag, start, end) = der_tlv(pkcs8, pos)?;
            if field == 2 && tag == 0x04 {
                private_key = Some(&pkcs8[start..end]);
                break;
            }
            pos = end;
            field += 1;
        }
        let inner = private_key?;

        // Inner CHOICE
        let (tag, start, end) = der_tlv(inner, 0)?;
        match tag {
            // both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
            0x30 => {
                let (0x04, s, e) = der_tlv(inner, start)? else {
                    return None;
                };
                let (0x04, xs, xe) = der_tlv(inner, e)? else {
                    return None;
                };
                (e - s == SEED_LEN && xe - xs == EXPANDED_KEY_LEN && xe <= end).then_some(
                    KeyMaterial::Both {
                        seed: &inner[s..e],
                        expanded: &inner[xs..xe],
                    },
                )
            }
            // seed [0] IMPLICIT OCTET STRING
            0x80 => (end - start == SEED_LEN).then_some(KeyMaterial::Seed(&inner[start..end])),
            // expandedKey OCTET STRING (or bare 32-byte seed as OCTET STRING)
            0x04 => match end - start {
                SEED_LEN => Some(KeyMaterial::Seed(&inner[start..end])),
                EXPANDED_KEY_LEN => Some(KeyMaterial::Expanded(&inner[start..end])),
                _ => None,
            },
            _ => None,
        }
    }

    /// A rustls signing key backed by an ML-DSA-87 key pair.
    #[derive(Debug)]
    pub(super) struct MlDsa87SigningKey {
        keypair: Arc<PqdsaKeyPair>,
    }

    impl MlDsa87SigningKey {
        /// Load from PKCS#8 DER. Tries aws-lc-rs's own PKCS#8 parser first,
        /// then falls back to manual extraction of the seed / expanded key for
        /// CHOICE encodings it does not accept.
        pub(super) fn load(pkcs8: &[u8]) -> anyhow::Result<Self> {
            let rejected = |e| anyhow::anyhow!("ML-DSA-87 key rejected: {:?}", e);
            let material = extract_key_material(pkcs8);
            // A key in both forms is checked here, whichever parser would
            // otherwise take it: the seed is the key, and the expanded form
            // beside it must be what the seed expands to, or the file is not
            // one key (RFC 9881 section 6)
            let keypair = if let Some(KeyMaterial::Both { seed, expanded }) = material {
                use aws_lc_rs::encoding::AsRawBytes as _;
                let keypair =
                    PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(rejected)?;
                let derived = keypair
                    .private_key()
                    .as_raw_bytes()
                    .map_err(|e| anyhow::anyhow!("ML-DSA-87 key not expanded: {e:?}"))?;
                if !bool::from(subtle::ConstantTimeEq::ct_eq(derived.as_ref(), expanded)) {
                    return Err(anyhow::anyhow!(
                        "ML-DSA-87 key rejected: its expanded key is not what its seed expands to"
                    ));
                }
                keypair
            } else {
                PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, pkcs8).or_else(|_| match material {
                    Some(KeyMaterial::Seed(seed)) => {
                        PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(rejected)
                    }
                    Some(KeyMaterial::Expanded(expanded)) => {
                        PqdsaKeyPair::from_raw_private_key(&ML_DSA_87_SIGNING, expanded)
                            .map_err(rejected)
                    }
                    Some(KeyMaterial::Both { .. }) | None => Err(anyhow::anyhow!(
                        "Unrecognised ML-DSA-87 PKCS#8 private-key encoding"
                    )),
                })?
            };
            Ok(Self {
                keypair: Arc::new(keypair),
            })
        }
    }

    impl SigningKey for MlDsa87SigningKey {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            offered.contains(&SignatureScheme::ML_DSA_87).then(|| {
                Box::new(MlDsa87Signer {
                    keypair: Arc::clone(&self.keypair),
                }) as Box<dyn Signer>
            })
        }

        /// id-ml-dsa-87 with no parameters (RFC 9881 section 2) over the
        /// encoded public key, as the certificate carries it.
        fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
            Some(rustls::sign::public_key_to_spki(
                &AlgorithmIdentifier::from_slice(&ML_DSA_87_OID),
                self.keypair.public_key(),
            ))
        }

        fn algorithm(&self) -> SignatureAlgorithm {
            // No legacy TLS 1.2 SignatureAlgorithm codepoint exists for ML-DSA;
            // TLS 1.3 cipher-suite selection ignores this value.
            SignatureAlgorithm::Unknown(0x06)
        }
    }

    #[derive(Debug)]
    struct MlDsa87Signer {
        keypair: Arc<PqdsaKeyPair>,
    }

    impl Signer for MlDsa87Signer {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            let mut sig = vec![0u8; self.keypair.algorithm().signature_len()];
            let n = self
                .keypair
                .sign(message, &mut sig)
                .map_err(|_| rustls::Error::General("ML-DSA-87 signing failed".into()))?;
            sig.truncate(n);
            Ok(sig)
        }

        fn scheme(&self) -> SignatureScheme {
            SignatureScheme::ML_DSA_87
        }
    }

    #[cfg(test)]
    mod tests {
        use aws_lc_rs::signature::ML_DSA_87;
        use aws_lc_rs::signature::{KeyPair, UnparsedPublicKey};

        use super::*;

        #[test]
        fn pkcs8_roundtrip_sign_verify() {
            let generated = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
            let pkcs8 = generated.to_pkcs8v1().unwrap();
            assert!(is_ml_dsa_87_pkcs8(pkcs8.as_ref()));

            let key = MlDsa87SigningKey::load(pkcs8.as_ref()).unwrap();
            let signer = key
                .choose_scheme(&[SignatureScheme::ED25519, SignatureScheme::ML_DSA_87])
                .expect("ML_DSA_87 offered but not chosen");
            assert_eq!(signer.scheme(), SignatureScheme::ML_DSA_87);

            let msg = b"tls certificate verify test message";
            let sig = signer.sign(msg).unwrap();
            UnparsedPublicKey::new(&ML_DSA_87, generated.public_key().as_ref())
                .verify(msg, &sig)
                .expect("signature must verify");
        }

        #[test]
        fn refuses_without_mldsa_offer() {
            let generated = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
            let pkcs8 = generated.to_pkcs8v1().unwrap();
            let key = MlDsa87SigningKey::load(pkcs8.as_ref()).unwrap();
            assert!(key
                .choose_scheme(&[
                    SignatureScheme::ED25519,
                    SignatureScheme::ECDSA_NISTP256_SHA256
                ])
                .is_none());
        }

        /// The `both` form: accepted when its halves agree, refused when the
        /// expanded key is another's.
        #[test]
        fn a_both_form_key_must_agree_with_itself() {
            use aws_lc_rs::encoding::AsRawBytes as _;
            fn both(seed: &[u8], expanded: &[u8]) -> Vec<u8> {
                let octets = |content: &[u8]| {
                    let mut v = vec![0x04];
                    v.extend(der_len(content.len()));
                    v.extend_from_slice(content);
                    v
                };
                let mut inner_seq = octets(seed);
                inner_seq.extend(octets(expanded));
                let mut choice = vec![0x30];
                choice.extend(der_len(inner_seq.len()));
                choice.extend(inner_seq);
                let mut body = vec![0x02, 0x01, 0x00, 0x30, 0x0b];
                body.extend_from_slice(&ML_DSA_87_OID);
                body.extend(octets(&choice));
                let mut der = vec![0x30];
                der.extend(der_len(body.len()));
                der.extend(body);
                der
            }
            fn der_len(n: usize) -> Vec<u8> {
                if n < 0x80 {
                    vec![u8::try_from(n).unwrap()]
                } else {
                    let bytes = u32::try_from(n).unwrap().to_be_bytes();
                    let skip = bytes.iter().take_while(|b| **b == 0).count();
                    let mut v = vec![0x80 | u8::try_from(4 - skip).unwrap()];
                    v.extend_from_slice(&bytes[skip..]);
                    v
                }
            }
            let seed = [7u8; SEED_LEN];
            let expanded = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed)
                .unwrap()
                .private_key()
                .as_raw_bytes()
                .unwrap();
            let whole = both(&seed, expanded.as_ref());
            assert!(matches!(
                extract_key_material(&whole),
                Some(KeyMaterial::Both { .. })
            ));
            assert!(MlDsa87SigningKey::load(&whole).is_ok());

            let other = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[9u8; SEED_LEN])
                .unwrap()
                .private_key()
                .as_raw_bytes()
                .unwrap();
            let torn = both(&seed, other.as_ref());
            let refused = MlDsa87SigningKey::load(&torn).expect_err("halves disagree");
            assert!(
                refused.to_string().contains("not what its seed"),
                "{refused}"
            );
        }

        #[test]
        fn rejects_non_mldsa_pkcs8() {
            // Any small DER without the ML-DSA-87 OID must be rejected
            assert!(!is_ml_dsa_87_pkcs8(&[0x30, 0x03, 0x02, 0x01, 0x00]));
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────

/// TLS provider abstraction
pub struct TlsProvider {
    /// Current TLS server configuration (atomic swap for hot-reload)
    server_config: ArcSwap<quinn::crypto::rustls::QuicServerConfig>,
    /// TLS configuration from proxy config
    tls_config: RwLock<TlsConfig>,
    /// PQC configuration
    pqc_config: RwLock<PqcConfig>,
    /// Last certificate modification time (watches certs_dir mtime)
    last_cert_modified: RwLock<Option<SystemTime>>,
    /// PQC availability status
    pqc_available: RwLock<bool>,
    /// Whether clients are asked for a certificate; see `ProxyConfig::client_auth`.
    client_auth: ClientAuth,
    /// SNI cert resolver — shared across all listeners
    pub resolver: Arc<MultiDomainCertResolver>,
    /// The QUIC listener's application protocols, by ALPN
    applications: Vec<Vec<u8>>,
    /// Where each reload's outcome is recorded, once the audit log exists
    audit: std::sync::OnceLock<Arc<crate::audit_logger::AuditLogger>>,
    /// Reloads that succeeded (for the metrics)
    reloads: std::sync::atomic::AtomicU64,
}

/// The proxy's key exchange preference, in one place.
///
/// Both the live listener and the startup verification handshake call this, so the
/// attestation cannot describe a provider that differs from the one serving traffic.
/// Constructing them separately would let the two drift, and a banner that reports a
/// stack nothing uses is the failure this whole mechanism exists to prevent.
///
/// The hybrids sorted first, then the classical groups: P-384, P-521, P-256 and
/// X25519, which RFC 8446 section 9.1 has a TLS 1.3 server support (SHOULD).
/// The configuration behind [`TlsProvider::build_zero_rtt_reject_config`].
///
/// Free-standing and taking its own resolver so the behaviour can be exercised
/// against a throwaway certificate. A test that rebuilt this configuration
/// itself would be testing its own copy of the logic, and the two would drift
/// apart exactly when it mattered.
///
/// Offers early data and then declines it, which is the pair the conformance
/// suite's `q-zero-rtt-reject` needs: a client only sends 0-RTT if a ticket said
/// it could, and there is nothing to test unless that offer is then refused.
///
/// Two things had to be got right, and both were wrong first time.
///
/// **A ticketer prevents the offer.** rustls implements RFC 8446 §8.1 — 0-RTT is
/// permitted only with *stateful* resumption, where the server keeps the session
/// and the ticket refers to it. A ticketer means stateless resumption, and a
/// stateless ticket can be replayed by whoever captures it, so rustls will not
/// advertise early data beside one. It does not complain; it logs and omits the
/// extension, and the client then simply never offers 0-RTT. Leaving `ticketer`
/// at its default keeps rustls's server-side session store, which is the
/// stateful half of that choice. Production makes the opposite trade for the
/// opposite reasons: stateless resumption that survives a restart, PQC-protected
/// tickets, and no 0-RTT at all.
///
/// **A HelloRetryRequest does not reject it on the connection that matters.**
/// The first attempt here forced a retry by accepting only key-exchange groups
/// no client key-shares speculatively, since §4.2.10 rejects early data whenever
/// a retry is sent. It rejected nothing: clients cache the group the server
/// chose, so the *resumed* handshake — the only one carrying 0-RTT — key-shares
/// the right group first time and no retry happens. The refusal is now asked for
/// directly.
/// Offers early data and accepts it, for `q-zero-rtt-replay`.
///
/// The mirror of [`zero_rtt_reject_server_config`], and it shares that
/// function's hard-won constraint: rustls only advertises early data beside
/// *stateful* resumption (RFC 8446 §8.1), so the ticketer is left at its default
/// and not replaced with the stateless one production uses. Without that, no
/// ticket ever promises early data and no client ever offers any.
///
/// Accepting it is the point here. `q-zero-rtt-reject` measures what a client
/// does when its early data is refused; this port lets the early data through so
/// the exchange above it — a 425 (Too Early) and whatever the client does next —
/// can happen at all.
pub fn zero_rtt_accept_server_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(build_pqc_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| anyhow::anyhow!("failed to set protocol versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    config.alpn_protocols = vec![b"h3".to_vec()];
    crate::cert_compression::apply(&mut config);
    // Advertised in the ticket, and honoured rather than declined.
    config.max_early_data_size = u32::MAX;
    // A retry would refuse the early data this port exists to accept
    take_the_clients_share(&mut config);

    Ok(Arc::new(quic_server_config(config).map_err(|e| {
        anyhow::anyhow!("failed to build the 0-RTT QUIC config: {e}")
    })?))
}

/// The configuration behind `q-zero-rtt-reject`: early data offered in the
/// ticket and refused when it arrives, with the handshake otherwise as
/// ordinary as it can be.
///
/// **Offering it.** A client only sends early data if a previous session
/// ticket said it could. Production sets `max_early_data_size` to zero unless
/// 0-RTT is explicitly enabled -- a sound default, and one that would make this
/// test permanently unexercisable. Here it is opened up, and resumption is left
/// stateful: rustls advertises early data only beside it (RFC 8446 §8.1).
///
/// **Refusing it.** `refuse_early_data` (the rustls fork's) declines the offer
/// in EncryptedExtensions, so the client learns of the refusal exactly where
/// RFC 9001 §4.6.2 has it learn, and the handshake carries on.
///
/// **Nothing else.** The client's own key share is taken
/// ([`take_the_clients_share`]). Without that, a client whose first share is
/// not the group this server ranks best is sent a HelloRetryRequest, and the
/// retry, not this port, refuses its early data: the test then measures how
/// the client follows a retry, which `q-zero-rtt-hrr` asks on its own.
pub fn zero_rtt_reject_server_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(build_pqc_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| anyhow::anyhow!("failed to set protocol versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    config.alpn_protocols = vec![b"h3".to_vec()];
    crate::cert_compression::apply(&mut config);
    // Advertised in the ticket, so a client offers early data...
    config.max_early_data_size = u32::MAX;
    // ...and declined every time, which is what the test is about.
    config.refuse_early_data = true;
    take_the_clients_share(&mut config);

    Ok(Arc::new(quic_server_config(config).map_err(|e| {
        anyhow::anyhow!("failed to build the 0-RTT QUIC config: {e}")
    })?))
}

/// The configuration behind `q-zero-rtt-hrr`: early data offered in the ticket,
/// and every resumption answered with a HelloRetryRequest.
///
/// RFC 8446 §4.2.10 has early data rejected whenever a HelloRetryRequest is
/// sent, and §4.1.2 has the client's second ClientHello remove "early_data":
/// early data is not permitted after one. A client that keeps it is refused
/// with `illegal_parameter` (`EarlyDataAttemptedInSecondClientHello`).
///
/// The retry carries a cookie (`hello_retry_on_resumption`, the rustls
/// fork's), which asks nothing of the key exchange, so every client can follow
/// it: one that already sent a share for the group chosen is asked only to
/// return the cookie. Within that, the client's own share is taken, as on the
/// rejecting port, so the retry is the one thing this port changes.
pub fn zero_rtt_hello_retry_server_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(build_pqc_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| anyhow::anyhow!("failed to set protocol versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    config.alpn_protocols = vec![b"h3".to_vec()];
    crate::cert_compression::apply(&mut config);
    // Advertised in the ticket, so a client offers early data...
    config.max_early_data_size = u32::MAX;
    // ...and refused by the retry, before the server could take any
    config.hello_retry_on_resumption = true;
    config.refuse_early_data = true;
    take_the_clients_share(&mut config);

    Ok(Arc::new(quic_server_config(config).map_err(|e| {
        anyhow::anyhow!("failed to build the 0-RTT retry QUIC config: {e}")
    })?))
}

/// One tuple holding every group the provider offers, so a group the client
/// sent a share for is taken and no HelloRetryRequest is sent for a better one.
///
/// The 0-RTT ports need it since the rustls fork moved to 0.23.49 (#458), whose
/// servers rank the groups and retry a client that shared a group below the
/// best one it lists. ngtcp2 lists X25519MLKEM768 but shares X25519, so it was
/// retried, and the retry, not the port, refused its early data.
fn take_the_clients_share(config: &mut RustlsServerConfig) {
    config.kx_group_tuples = vec![config
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()];
}

/// A provider offering exactly one key-exchange group.
///
/// This is how the TLS tier of the conformance suite emits its anomalies. A
/// server that will negotiate only one group is not misbehaving — it is a
/// perfectly legal configuration — but it forces the client down a path that
/// production never does, and what the client does there is the measurement.
///
/// Two of them matter during the migration:
///
/// * **hybrid only.** A client that offered only classical groups must recover
///   through HelloRetryRequest, which costs it an extra round trip and is the
///   part of post-quantum deployment that breaks first. A client that never
///   listed the group at all cannot recover and must abandon cleanly rather
///   than hang.
/// * **classical only.** The mirror: a client that offered a hybrid is answered
///   with X25519. Whether it proceeds or refuses is a policy decision the RFCs
///   leave open, so the suite reports which was taken rather than grading it.
///
/// The cipher-suite preference is left exactly as `build_pqc_provider` sets it,
/// so the only variable between the production path and a test port is the
/// group. A test that changed two things at once would not measure either.
pub fn build_single_group_provider(
    group: rustls::NamedGroup,
) -> anyhow::Result<rustls::crypto::CryptoProvider> {
    // Built from the unmodified post-quantum provider, not from
    // `build_pqc_provider`, whose groups are the edge's production policy: a
    // test port offers its one group whatever that policy leaves out, and
    // inheriting it here once left `t-classical-only` with an empty group list. The port then refused to bind at all -- correctly, by
    // the guard below, but it meant the one test about classical downgrade was
    // the one test that could not run.
    //
    // The cipher-suite preference IS inherited, deliberately, so the only thing
    // that differs between a test port and production is the group.
    let mut provider = rustls_post_quantum::provider();
    negotiable_aeads(&mut provider);
    provider.kx_groups.retain(|g| g.name() == group);
    if provider.kx_groups.is_empty() {
        // Every caller names a group the post-quantum provider is expected to
        // carry. An empty list would build a server that can complete no
        // handshake at all, and every client would then "fail" a test that was
        // never emitted — the precise false accusation this suite exists to
        // avoid.
        anyhow::bail!(
            "the crypto provider does not carry {:?}; refusing to build a server with no key exchange",
            group
        );
    }
    Ok(provider)
}

/// A QUIC server config that will negotiate only `group`.
///
/// Used by the TLS tier's listeners. Shares the edge's own certificate
/// resolver, so a client meets the same certificate chain it would in
/// production and the only thing under test is the key exchange.
pub fn single_group_server_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    group: rustls::NamedGroup,
    impairment: Option<rustls::server::KeyShareImpairment>,
) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
    let provider = build_single_group_provider(group)?;
    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| anyhow::anyhow!("failed to set protocol versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    config.alpn_protocols = vec![b"h3".to_vec()];
    crate::cert_compression::apply(&mut config);
    // Only ever `Some` on a conformance port. `vendor/rustls-fixed` treats
    // `None` as ordinary conformant behaviour and never reaches the damaging
    // branch, so nothing here changes what a serving listener emits.
    config.key_share_impairment = impairment;

    Ok(Arc::new(quic_server_config(config).map_err(|e| {
        anyhow::anyhow!("failed to build the single-group QUIC config for {group:?}: {e}")
    })?))
}

/// The newest modification time of a directory and the files in it.
///
/// A directory's own time moves when an entry is created, renamed or
/// removed; a file written in place moves only the file's.
fn newest_mtime(dir: &Path) -> Option<SystemTime> {
    let modified = |path: &Path| std::fs::metadata(path).ok()?.modified().ok();
    let files = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| modified(&entry.path()));
    modified(dir).into_iter().chain(files).max()
}

/// The size of the chain the post-quantum port serves, as loaded.
///
/// Verdicts on that port describe the chain, and they once described it from
/// memory: "40 KB" survived the fixture being replaced by one well under half
/// that, and went on appearing in every result. Measured at load time, the
/// sentence cannot outlive the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSize {
    pub certificates: usize,
    pub der_bytes: usize,
}

impl std::fmt::Display for ChainSize {
    /// "2-certificate, 15,430-byte"
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let digits = self.der_bytes.to_string();
        let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                grouped.push(',');
            }
            grouped.push(c);
        }
        write!(f, "{}-certificate, {grouped}-byte", self.certificates)
    }
}

#[cfg(test)]
mod covering_name_tests {
    use std::collections::HashMap;

    use super::covering_name;

    /// RFC 9525 §6.3: the wildcard stands for exactly one left-most label.
    #[test]
    fn a_wildcard_covers_one_label() {
        let by_name: HashMap<String, &str> = [
            ("conformance.example.org", "base"),
            ("*.conformance.example.org", "wildcard"),
            ("*.org", "too broad"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let pick = |sni| covering_name(&by_name, sni).copied();
        assert_eq!(pick("conformance.example.org"), Some("base"));
        assert_eq!(pick("Conformance.Example.ORG."), Some("base"));
        assert_eq!(pick("0123abcd.conformance.example.org"), Some("wildcard"));
        assert_eq!(pick("ABC.conformance.example.org"), Some("wildcard"));
        assert_eq!(pick("a.b.conformance.example.org"), None);
        assert_eq!(pick("example.org"), None);
        assert_eq!(pick(".conformance.example.org"), None);
        assert_eq!(pick("*.conformance.example.org"), Some("wildcard"));
        assert_eq!(pick("x.*.conformance.example.org"), None);
    }
}

#[cfg(test)]
mod delegated_credential_tests {
    use std::sync::atomic::Ordering;

    use rustls::pki_types::{PrivateKeyDer, UnixTime};
    use rustls::SignatureScheme;

    use super::{
        build_pqc_provider, mint_delegated_credentials, MultiDomainCertResolver,
        DELEGATED_CREDENTIAL_REFRESH, DELEGATED_CREDENTIAL_VALIDITY,
    };

    /// A self-signed P-256 certificate for `name`, with or without the
    /// DelegationUsage extension and the digitalSignature key usage.
    fn certificate(
        name: &str,
        delegation_usage: bool,
        digital_signature: bool,
    ) -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        if digital_signature {
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        }
        if delegation_usage {
            // DelegationUsage ::= NULL (RFC 9345 §4.2)
            params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 44363, 44],
                vec![0x05, 0x00],
            )];
        }
        (params.self_signed(&key).unwrap(), key)
    }

    fn certified(cert: &rcgen::Certificate, key: &rcgen::KeyPair) -> rustls::sign::CertifiedKey {
        let signing = build_pqc_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .unwrap();
        rustls::sign::CertifiedKey::new(vec![cert.der().clone()], signing)
    }

    #[test]
    fn a_certificate_that_allows_delegation_gets_a_credential_per_scheme() {
        let (cert, key) = certificate("dc.example", true, true);
        let before = UnixTime::now().as_secs();
        let minted = mint_delegated_credentials(&certified(&cert, &key))
            .unwrap()
            .expect("credentials for a certificate that allows them");
        let schemes: Vec<SignatureScheme> = minted
            .delegated_credentials
            .iter()
            .map(|dc| dc.scheme())
            .collect();
        assert_eq!(
            schemes,
            [
                SignatureScheme::ML_DSA_87,
                SignatureScheme::ML_DSA_65,
                SignatureScheme::ECDSA_NISTP256_SHA256
            ]
        );
        for dc in &minted.delegated_credentials {
            assert_eq!(dc.algorithm(), SignatureScheme::ECDSA_NISTP256_SHA256);
            let expires = dc.expires().as_secs();
            assert!(expires >= before + DELEGATED_CREDENTIAL_VALIDITY.as_secs());
            assert!(expires <= UnixTime::now().as_secs() + DELEGATED_CREDENTIAL_VALIDITY.as_secs());
        }
    }

    #[test]
    fn a_certificate_without_delegation_usage_and_digital_signature_gets_none() {
        for (delegation_usage, digital_signature) in [(false, true), (true, false), (false, false)]
        {
            let (cert, key) = certificate("plain.example", delegation_usage, digital_signature);
            assert!(mint_delegated_credentials(&certified(&cert, &key))
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn the_resolver_mints_on_load_and_again_when_due() {
        let dir = tempfile::tempdir().unwrap();
        for (name, delegates) in [("dc.example", true), ("plain.example", false)] {
            let (cert, key) = certificate(name, delegates, true);
            std::fs::write(dir.path().join(format!("{name}.crt")), cert.pem()).unwrap();
            std::fs::write(dir.path().join(format!("{name}.key")), key.serialize_pem()).unwrap();
        }
        let resolver = MultiDomainCertResolver::new(dir.path()).unwrap();
        let credential = |resolver: &MultiDomainCertResolver, name: &str| {
            resolver.certs.read().by_name[name]
                .primary
                .delegated_credentials
                .iter()
                .map(|dc| dc.encoded().to_vec())
                .collect::<Vec<_>>()
        };
        let first = credential(&resolver, "dc.example");
        assert_eq!(first.len(), 3);
        assert_eq!(
            credential(&resolver, "plain.example"),
            Vec::<Vec<u8>>::new()
        );
        let due = resolver.delegation_due.load(Ordering::Acquire);
        assert!(due > UnixTime::now().as_secs());
        assert!(due <= UnixTime::now().as_secs() + DELEGATED_CREDENTIAL_REFRESH.as_secs());

        // not yet due: the same credentials
        resolver.refresh_delegated_credentials();
        assert_eq!(credential(&resolver, "dc.example"), first);

        // due: fresh keys, fresh credentials
        resolver.delegation_due.store(0, Ordering::Release);
        resolver.refresh_delegated_credentials();
        let second = credential(&resolver, "dc.example");
        assert_eq!(second.len(), 3);
        assert!(second.iter().zip(&first).all(|(a, b)| a != b));
        assert!(resolver.delegation_due.load(Ordering::Acquire) > UnixTime::now().as_secs());
        assert!(!resolver.minting.load(Ordering::Acquire));
        // the domain without delegation is untouched
        assert_eq!(
            credential(&resolver, "plain.example"),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn serves_delegated_credential_matches_extension_0x0022_and_certificate_capability() {
        use crate::client_hello::tests::{client_hello, list, sni};

        let dir = tempfile::tempdir().unwrap();
        for (name, delegates) in [("dc.example", true), ("plain.example", false)] {
            let (cert, key) = certificate(name, delegates, true);
            std::fs::write(dir.path().join(format!("{name}.crt")), cert.pem()).unwrap();
            std::fs::write(dir.path().join(format!("{name}.key")), key.serialize_pem()).unwrap();
        }
        let resolver = MultiDomainCertResolver::new(dir.path()).unwrap();

        // Delegating cert + extension 0x0022 naming ECDSA P-256 -> routes to rustls
        let dc_p256 = client_hello(&[
            (0x0000, sni("dc.example")),
            (0x000d, list(&[0x0403])),
            (0x0022, list(&[0x0403])),
        ]);
        assert!(resolver.serves_delegated_credential(&dc_p256));

        // Delegating cert + extension 0x0022 naming ML-DSA-87 -> routes to rustls
        let dc_mldsa = client_hello(&[
            (0x0000, sni("dc.example")),
            (0x000d, list(&[0x0403, 0x0906])),
            (0x0022, list(&[0x0906])),
        ]);
        assert!(resolver.serves_delegated_credential(&dc_mldsa));

        // Non-delegating cert + extension 0x0022 -> stays on OpenSSL
        let plain_dc = client_hello(&[
            (0x0000, sni("plain.example")),
            (0x000d, list(&[0x0403])),
            (0x0022, list(&[0x0403])),
        ]);
        assert!(!resolver.serves_delegated_credential(&plain_dc));

        // Delegating cert without extension 0x0022 -> stays on OpenSSL
        let no_ext = client_hello(&[(0x0000, sni("dc.example")), (0x000d, list(&[0x0403]))]);
        assert!(!resolver.serves_delegated_credential(&no_ext));

        // Delegating cert + extension 0x0022 with only an unminted scheme (Ed25519)
        let unminted = client_hello(&[
            (0x0000, sni("dc.example")),
            (0x000d, list(&[0x0403])),
            (0x0022, list(&[0x0807])),
        ]);
        assert!(!resolver.serves_delegated_credential(&unminted));

        // Client signature_algorithms (0x000d) omits the parent cert's signature scheme
        let parent_unaccepted = client_hello(&[
            (0x0000, sni("dc.example")),
            (0x000d, list(&[0x0807])),
            (0x0022, list(&[0x0403])),
        ]);
        assert!(!resolver.serves_delegated_credential(&parent_unaccepted));
    }

    #[test]
    fn stapled_key_preserves_delegated_credentials_and_handshakes_on_both_configs() {
        use std::sync::Arc;

        use rustls::pki_types::ServerName;
        use rustls::{ClientConfig, ClientConnection, RootCertStore};

        use crate::config::{ClientAuth, PqcConfig, TlsConfig};
        use crate::startup_verify::pump_handshake;

        let (cert, key) = certificate("dc.example", true, true);
        let minted = mint_delegated_credentials(&certified(&cert, &key))
            .unwrap()
            .expect("delegated credentials minted");
        let stapled = crate::ocsp::stapled(Arc::new(minted.clone()));
        assert_eq!(
            stapled.delegated_credentials.len(),
            minted.delegated_credentials.len()
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dc.example.crt"), cert.pem()).unwrap();
        std::fs::write(dir.path().join("dc.example.key"), key.serialize_pem()).unwrap();
        let resolver = Arc::new(MultiDomainCertResolver::new(dir.path()).unwrap());

        let tls = TlsConfig {
            min_version: "1.3".to_string(),
            ..TlsConfig::default()
        };
        let pqc = PqcConfig::default();

        let quic_cfg = super::TlsProvider::create_rustls_config_with_resolver(
            &tls,
            &pqc,
            true,
            ClientAuth::None,
            Arc::clone(&resolver),
            &[b"h3".to_vec()],
        )
        .unwrap();

        let policy =
            super::ServerTlsPolicy::from_config(&tls, &pqc, true, ClientAuth::None).unwrap();
        let mut tcp_cfg = policy.builder().unwrap().with_cert_resolver(resolver);
        policy.apply_group_tuples(&mut tcp_cfg);
        tcp_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        for server_cfg in [quic_cfg, tcp_cfg] {
            let mut roots = RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let client_cfg = ClientConfig::builder_with_provider(Arc::new(build_pqc_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut client = ClientConnection::new(
                Arc::new(client_cfg),
                ServerName::try_from("dc.example").unwrap().to_owned(),
            )
            .unwrap();
            let mut server = rustls::ServerConnection::new(Arc::new(server_cfg)).unwrap();
            pump_handshake(&mut client, &mut server).unwrap();
        }
    }
}

#[cfg(test)]
mod ml_dsa_level_tests {
    use super::ml_dsa_level_pkcs8;

    /// Each parameter set read from a key aws-lc-rs writes, and a classical
    /// key read as none
    #[test]
    fn a_pkcs8_key_names_its_ml_dsa_parameter_set() {
        use aws_lc_rs::signature::{
            EcdsaKeyPair, PqdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ML_DSA_44_SIGNING,
            ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
        };
        for (algorithm, level) in [
            (&ML_DSA_44_SIGNING, 44),
            (&ML_DSA_65_SIGNING, 65),
            (&ML_DSA_87_SIGNING, 87),
        ] {
            let pkcs8 = PqdsaKeyPair::generate(algorithm)
                .and_then(|pair| pair.to_pkcs8v1())
                .expect("ML-DSA key");
            assert_eq!(ml_dsa_level_pkcs8(pkcs8.as_ref()), Some(level));
        }
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let p256 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("P-256 key");
        assert_eq!(ml_dsa_level_pkcs8(p256.as_ref()), None);
        assert_eq!(ml_dsa_level_pkcs8(&[]), None);
    }
}

#[cfg(test)]
mod chain_size_tests {
    use super::{CertificateDer, ChainSize, PemObject};

    #[test]
    fn groups_bytes_in_thousands() {
        let size = |certificates, der_bytes| {
            ChainSize {
                certificates,
                der_bytes,
            }
            .to_string()
        };
        assert_eq!(size(2, 15_430), "2-certificate, 15,430-byte");
        assert_eq!(size(3, 999), "3-certificate, 999-byte");
        assert_eq!(size(1, 1_000), "1-certificate, 1,000-byte");
        assert_eq!(size(4, 1_234_567), "4-certificate, 1,234,567-byte");
    }

    /// The deployed fixture, when this box has it: the size a verdict quotes
    /// is the one on disk. FIPS builds too: aws-lc-rs 1.18 signs ML-DSA-87
    /// there, so the fixture's key loads under `--all-features` as well.
    #[test]
    fn measures_the_fixture_it_loads() {
        let cert = std::path::Path::new("/etc/pqcrypta/pqc-certs/conformance/fullchain.pem");
        let key = std::path::Path::new("/etc/pqcrypta/pqc-certs/conformance/server.key");
        if !cert.exists() || !key.exists() {
            return;
        }
        let (_, size) = super::pq_chain_server_config(cert, key).expect("fixture loads");
        let pem = std::fs::read(cert).expect("fixture readable");
        let der: Vec<_> = CertificateDer::pem_reader_iter(&mut &pem[..])
            .collect::<Result<_, _>>()
            .expect("fixture parses");
        assert_eq!(size.certificates, der.len());
        assert_eq!(size.der_bytes, der.iter().map(|c| c.len()).sum::<usize>());
    }
}

#[cfg(test)]
mod server_policy_tests {
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore};

    use super::{
        build_pqc_provider, is_post_quantum_group, quic_server_config, server_provider,
        RustlsServerConfig, ServerTlsPolicy,
    };
    #[cfg(feature = "pqc")]
    use super::{group_tuples, is_experimental_group};
    use crate::config::{ClientAuth, PqcConfig, TlsConfig};
    use crate::startup_verify::{pump_handshake, self_signed_pair, VERIFY_SNI};

    fn tls(min_version: &str) -> TlsConfig {
        TlsConfig {
            min_version: min_version.to_string(),
            ..TlsConfig::default()
        }
    }

    /// Handshake a client against `policy` in memory and report what was
    /// agreed. The client offers the hybrid and every classical group, as
    /// OpenSSL 3.5 and current browsers do, so the server's policy is what
    /// decides.
    fn negotiate(
        policy: &ServerTlsPolicy,
        client_versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> anyhow::Result<(NamedGroup, ProtocolVersion)> {
        negotiate_offering(policy, client_versions, None)
    }

    /// `negotiate` with a client that offers `client_groups`, in that order,
    /// when given: rustls's client (since 0.23.49) sends key shares for its
    /// first post-quantum and its first classical group.
    fn negotiate_offering(
        policy: &ServerTlsPolicy,
        client_versions: &[&'static rustls::SupportedProtocolVersion],
        client_groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    ) -> anyhow::Result<(NamedGroup, ProtocolVersion)> {
        let (cert, key) = self_signed_pair()?;
        let mut server = policy
            .builder()?
            .with_single_cert(vec![cert.clone()], key)?;
        policy.apply_group_tuples(&mut server);
        let mut roots = RootCertStore::empty();
        roots.add(cert)?;
        let mut client_provider = rustls_post_quantum::provider();
        if let Some(groups) = client_groups {
            client_provider.kx_groups = groups;
        }
        let client = ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_protocol_versions(client_versions)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = ClientConnection::new(
            Arc::new(client),
            ServerName::try_from(VERIFY_SNI)?.to_owned(),
        )?;
        let mut server = rustls::ServerConnection::new(Arc::new(server))?;
        pump_handshake(&mut client, &mut server)?;
        Ok((
            client
                .negotiated_key_exchange_group()
                .ok_or_else(|| anyhow::anyhow!("no group"))?
                .name(),
            client
                .protocol_version()
                .ok_or_else(|| anyhow::anyhow!("no version"))?,
        ))
    }

    const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    /// A client that lists P-384 first and sends its key share for it, then
    /// X25519MLKEM768, still gets X25519MLKEM768 (asked for with a
    /// HelloRetryRequest): the post-quantum tuple comes first. One listing
    /// SecP384r1MLKEM1024 gets that over X25519MLKEM768. Without the tuples,
    /// rustls took the client's first group and the first client got P-384.
    #[test]
    fn post_quantum_wins_whatever_the_client_lists_first() {
        use rustls::crypto::aws_lc_rs::kx_group::{SECP384R1, SECP384R1MLKEM1024, X25519MLKEM768};
        let policy = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        let tuples = super::group_tuples(&policy.provider);
        assert_eq!(
            tuples.first(),
            Some(&vec![NamedGroup::secp384r1MLKEM1024]),
            "{tuples:?}"
        );
        assert!(tuples
            .last()
            .unwrap()
            .iter()
            .all(|g| !is_post_quantum_group(*g)));

        let (group, _) =
            negotiate_offering(&policy, TLS13, Some(vec![SECP384R1, X25519MLKEM768])).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);

        let (group, _) = negotiate_offering(
            &policy,
            TLS13,
            Some(vec![X25519MLKEM768, SECP384R1MLKEM1024, SECP384R1]),
        )
        .unwrap();
        assert_eq!(group, NamedGroup::secp384r1MLKEM1024);

        // A browser's offer: its X25519MLKEM768 share is used, no retry needed
        let (group, _) =
            negotiate_offering(&policy, TLS13, Some(vec![X25519MLKEM768, SECP384R1])).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);

        // A client with no ML-KEM still gets the classical fallback
        let (group, _) = negotiate_offering(&policy, TLS13, Some(vec![SECP384R1])).unwrap();
        assert_eq!(group, NamedGroup::secp384r1);
    }

    /// A client that offers only curveSM2MLKEM768 (an SM2 deployment) gets it,
    /// in the level-3 tuple beside the other 768 hybrids, and one that also
    /// offers X25519MLKEM768 with its share gets that, as before.
    #[cfg(not(feature = "fips"))]
    #[test]
    fn an_sm2_client_gets_curve_sm2_mlkem768() {
        use rustls::crypto::aws_lc_rs::kx_group::{CURVESM2MLKEM768, X25519MLKEM768};
        let policy = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        let tuples = super::group_tuples(&policy.provider);
        assert!(
            tuples
                .iter()
                .any(|t| t.contains(&NamedGroup::curveSM2MLKEM768)
                    && t.contains(&NamedGroup::X25519MLKEM768)),
            "{tuples:?}"
        );
        let (group, _) = negotiate_offering(&policy, TLS13, Some(vec![CURVESM2MLKEM768])).unwrap();
        assert_eq!(group, NamedGroup::curveSM2MLKEM768);
        let (group, _) =
            negotiate_offering(&policy, TLS13, Some(vec![X25519MLKEM768, CURVESM2MLKEM768]))
                .unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    /// A FIPS build does not offer curveSM2MLKEM768 (SM2 first, not approved).
    ///
    /// A client that offers only it finds no group, and one that also offers
    /// X25519MLKEM768 gets that.
    #[cfg(feature = "fips")]
    #[test]
    fn a_fips_build_offers_no_sm2() {
        use rustls::crypto::aws_lc_rs::kx_group::{CURVESM2MLKEM768, X25519MLKEM768};
        let policy = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        let tuples = super::group_tuples(&policy.provider);
        assert!(
            !tuples
                .iter()
                .flatten()
                .any(|g| *g == NamedGroup::curveSM2MLKEM768),
            "{tuples:?}"
        );
        assert!(negotiate_offering(&policy, TLS13, Some(vec![CURVESM2MLKEM768])).is_err());
        let (group, _) =
            negotiate_offering(&policy, TLS13, Some(vec![X25519MLKEM768, CURVESM2MLKEM768]))
                .unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    /// The code points a FIPS build offers are the FIPS module's approved groups.
    ///
    /// Wherever rustls implements the group.
    #[cfg(feature = "fips")]
    #[test]
    fn the_approved_groups_are_the_fips_modules() {
        for g in rustls::crypto::aws_lc_rs::ALL_KX_GROUPS {
            assert_eq!(
                crate::pqc_tls::fips_approved_group(u16::from(g.name())),
                g.fips(),
                "{:?}",
                g.name()
            );
        }
    }

    /// What a FIPS build counts as approved, in every build
    #[test]
    fn fips_approved_groups() {
        use crate::pqc_tls::fips_approved_group as approved;
        for id in [
            0x0017u16, 0x0018, 0x0019, 0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED,
        ] {
            assert!(approved(id), "0x{id:04X}");
        }
        // X25519, X448, curveSM2, its hybrid, brainpoolP256r1tls13, and
        // oqs-provider's X25519MLKEM512 and SecP256r1MLKEM512
        for id in [0x001Du16, 0x001E, 0x0029, 0x11EE, 0x001F, 0x11EA, 0x11E9] {
            assert!(!approved(id), "0x{id:04X}");
        }
    }

    /// With pure ML-KEM-1024 offered, a CNSA 2.0 client -- ML-KEM-1024 listed
    /// first, its key share for it -- gets ML-KEM-1024, not the hybrid.
    #[test]
    fn a_cnsa_client_gets_pure_ml_kem_1024() {
        use rustls::crypto::aws_lc_rs::kx_group::{MLKEM1024, SECP384R1MLKEM1024, X25519MLKEM768};
        let pqc = PqcConfig {
            additional_kems: vec!["MLKEM1024".into(), "MLKEM768".into()],
            ..PqcConfig::default()
        };
        let policy =
            ServerTlsPolicy::from_config(&tls("1.3"), &pqc, true, ClientAuth::None).unwrap();
        let tuples = super::group_tuples(&policy.provider);
        assert_eq!(
            tuples.first(),
            Some(&vec![NamedGroup::MLKEM1024, NamedGroup::secp384r1MLKEM1024]),
            "{tuples:?}"
        );
        let (group, _) = negotiate_offering(
            &policy,
            TLS13,
            Some(vec![MLKEM1024, SECP384R1MLKEM1024, X25519MLKEM768]),
        )
        .unwrap();
        assert_eq!(group, NamedGroup::MLKEM1024);
    }

    /// A configuration rebuilt by a reload opens the tickets the one before
    /// it issued, and one that offers other application protocols does not
    #[test]
    fn a_rebuilt_configuration_opens_the_tickets_before_it() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let ck = rcgen::generate_simple_self_signed(vec!["t.invalid".to_string()]).unwrap();
        let tls = TlsConfig {
            pqc_session_tickets: true,
            session_ticket_lifetime_secs: 4321,
            ..tls("1.3")
        };
        let policy =
            ServerTlsPolicy::from_config(&tls, &PqcConfig::default(), true, ClientAuth::None)
                .unwrap();
        let build = |protocols: &[&[u8]]| {
            let mut config = policy
                .builder()
                .unwrap()
                .with_single_cert(
                    vec![CertificateDer::from(ck.cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
                )
                .unwrap();
            config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
            policy.apply_tickets(&mut config).unwrap();
            config
        };
        let before = build(&[b"h2", b"http/1.1"]);
        let ticket = before.ticketer.encrypt(b"a session").expect("a ticket");
        let rebuilt = build(&[b"h2", b"http/1.1"]);
        assert_eq!(
            rebuilt.ticketer.decrypt(&ticket).as_deref(),
            Some(&b"a session"[..])
        );
        let quic = build(&[b"h3"]);
        assert_eq!(quic.ticketer.decrypt(&ticket), None, "QUIC's are its own");
    }

    /// With 0-RTT on, TCP tickets allow early data and rustls resumption stays
    /// stateful even under `pqc_session_tickets`: rustls writes no early-data
    /// allowance into a stateless ticket, so 0-RTT would do nothing.
    #[test]
    fn zero_rtt_keeps_rustls_resumption_stateful() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let ck = rcgen::generate_simple_self_signed(vec!["t.invalid".to_string()]).unwrap();
        let build = |enable_0rtt: bool, pqc_session_tickets: bool| {
            let tls = TlsConfig {
                enable_0rtt,
                pqc_session_tickets,
                ..tls("1.3")
            };
            let policy =
                ServerTlsPolicy::from_config(&tls, &PqcConfig::default(), true, ClientAuth::None)
                    .unwrap();
            let mut config = policy
                .builder()
                .unwrap()
                .with_single_cert(
                    vec![CertificateDer::from(ck.cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
                )
                .unwrap();
            policy.apply_tickets(&mut config).unwrap();
            policy.apply_tcp_early_data(&mut config);
            config
        };
        let on = build(true, true);
        assert!(
            !on.ticketer.enabled(),
            "stateful, so early data can be accepted"
        );
        assert_eq!(on.max_early_data_size, 16_384);
        let sealed = build(false, true);
        assert!(
            sealed.ticketer.enabled(),
            "ML-KEM-sealed tickets when 0-RTT is off"
        );
        assert_eq!(sealed.max_early_data_size, 0);
    }

    #[test]
    fn groups_follow_pqc_enabled() {
        let on: Vec<_> = server_provider(true, &PqcConfig::default())
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        let off: Vec<_> = server_provider(false, &PqcConfig::default())
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(on.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(off.iter().all(|g| !is_post_quantum_group(*g)), "{off:?}");
        assert_eq!(off.first(), Some(&NamedGroup::secp384r1));
        // Turning PQC off removes the hybrid and nothing else.
        let on_classical: Vec<_> = on
            .iter()
            .copied()
            .filter(|g| !is_post_quantum_group(*g))
            .collect();
        assert_eq!(on_classical, off);
        // X25519 is offered (RFC 8446 section 9.1, SHOULD), the last classical
        // group, but not by a FIPS build (`pqc_tls::fips_approved_group`)
        let last = if cfg!(feature = "fips") {
            NamedGroup::secp256r1
        } else {
            NamedGroup::X25519
        };
        assert_eq!(off.last(), Some(&last));
    }

    /// The handshake agrees AES-256-GCM or ChaCha20 on every rustls
    /// listener, and a QUIC configuration still builds: its Initial packets
    /// take AES-128-GCM on their own.
    #[test]
    fn no_aes_128_is_negotiated_and_quic_still_builds() {
        let provider = build_pqc_provider();
        // TLS 1.3's: AES-256-GCM first, then ChaCha20 where the build has it
        // (not under FIPS)
        let tls13: Vec<_> = provider
            .cipher_suites
            .iter()
            .filter(|cs| cs.tls13().is_some())
            .map(|cs| cs.suite())
            .collect();
        assert_eq!(
            tls13.first(),
            Some(&rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        assert!(
            tls13.iter().all(|s| matches!(
                s,
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            )),
            "{tls13:?}"
        );
        let mut config = RustlsServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(TLS13)
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        config.alpn_protocols = vec![b"h3".to_vec()];
        assert!(quic_server_config(config).is_ok());
    }

    /// The experimental groups the linked OpenSSL's providers carry are
    /// offered, in a tuple of their own after ML-KEM and before the classical
    /// groups, as the OpenSSL listener offers them; a name no provider carries
    /// is left out.
    #[cfg(feature = "pqc")]
    #[test]
    fn experimental_groups_take_their_own_tuple() {
        let carried: Vec<String> = crate::provider_kx::provider_groups()
            .iter()
            .filter(|g| {
                g.kem && g.tls13 && matches!(NamedGroup::from(g.id), NamedGroup::Unknown(_))
            })
            .map(|g| g.name.clone())
            .collect();
        // Those a build may offer: all, or in a FIPS build none, as no
        // provider's KEM is the FIPS module's (`pqc_tls::fips_approved_group`)
        let stated = crate::provider_kx::provider_groups();
        let allowed = carried
            .iter()
            .filter(|name| {
                stated
                    .iter()
                    .any(|g| g.name == **name && crate::pqc_tls::fips_allows(g.id))
            })
            .count();
        let pqc = PqcConfig {
            experimental_groups: carried
                .iter()
                .cloned()
                .chain(["no_such_group".to_string()])
                .collect(),
            ..PqcConfig::default()
        };
        let provider = server_provider(true, &pqc);
        let offered: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        let experimental: Vec<NamedGroup> = offered
            .iter()
            .copied()
            .filter(|g| is_experimental_group(*g))
            .collect();
        assert_eq!(experimental.len(), allowed, "{offered:?}");
        let tuples = group_tuples(&provider);
        if !experimental.is_empty() {
            let at = tuples
                .iter()
                .position(|t| t.iter().all(|g| is_experimental_group(*g)))
                .expect("a tuple of their own");
            assert!(tuples[..at]
                .iter()
                .flatten()
                .all(|g| is_post_quantum_group(*g)));
            assert!(tuples[at + 1..]
                .iter()
                .flatten()
                .all(|g| !is_post_quantum_group(*g)));
        }
    }

    /// Under `offer_every_group` the rustls listeners offer every TLS 1.3
    /// group the providers state but RFC 7919's finite-field ones, each once,
    /// in exactly the tuples of the plan the OpenSSL listener's groups string
    /// is written from.
    #[cfg(feature = "pqc")]
    #[test]
    fn every_group_is_offered_in_the_plans_tuples() {
        let pqc = PqcConfig {
            offer_every_group: true,
            min_security_level: 1,
            ..PqcConfig::default()
        };
        let planned: Vec<Vec<u16>> = crate::pqc_tls::every_group_tuples(&pqc)
            .iter()
            .map(|tuple| tuple.iter().map(|g| g.id).collect())
            .collect();
        let provider = server_provider(true, &pqc);
        let tuples: Vec<Vec<u16>> = group_tuples(&provider)
            .iter()
            .map(|tuple| tuple.iter().map(|g| u16::from(*g)).collect())
            .collect();
        assert_eq!(tuples, planned, "QUIC's tuples are the plan's");
        let mut stated: Vec<u16> = crate::provider_kx::provider_groups()
            .iter()
            .filter(|g| {
                g.tls13 && !crate::pqc_tls::is_ffdhe(g.id) && crate::pqc_tls::fips_allows(g.id)
            })
            .map(|g| g.id)
            .collect();
        stated.sort_unstable();
        stated.dedup();
        let mut offered = planned.concat();
        offered.sort_unstable();
        assert_eq!(
            offered, stated,
            "every group the providers state but the finite-field ones (a FIPS build's \
             approved ones), once"
        );
    }

    /// An OpenSSL client offering one group, its key share in it, completes a
    /// handshake with a rustls listener in every group of the plan: the
    /// groups rustls does not implement run through the providers with
    /// OpenSSL's own encodings (a finite-field share padded to the prime,
    /// curveSM2's point), so a client meets the same groups over QUIC as
    /// over the OpenSSL listener.
    #[cfg(feature = "pqc")]
    #[test]
    fn an_openssl_client_completes_a_handshake_in_every_offered_group() {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
        use std::time::Duration;
        let pqc = PqcConfig {
            offer_every_group: true,
            min_security_level: 1,
            ..PqcConfig::default()
        };
        let policy = ServerTlsPolicy::from_config(&tls("1.3"), &pqc, true, ClientAuth::None)
            .expect("a policy");
        let (cert, key) = self_signed_pair().expect("a certificate");
        let mut server = policy
            .builder()
            .expect("a builder")
            .with_single_cert(vec![cert], key)
            .expect("a configuration");
        policy.apply_group_tuples(&mut server);
        let server = Arc::new(server);
        let mut failed = Vec::new();
        for group in crate::pqc_tls::every_group_tuples(&pqc).concat() {
            let (client_end, mut server_end) =
                std::os::unix::net::UnixStream::pair().expect("a socket pair");
            for end in [&client_end, &server_end] {
                end.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            }
            let config = server.clone();
            let accepted = std::thread::spawn(move || -> Option<u16> {
                let mut conn = rustls::ServerConnection::new(config).ok()?;
                while conn.is_handshaking() {
                    conn.complete_io(&mut server_end).ok()?;
                }
                conn.negotiated_key_exchange_group()
                    .map(|g| u16::from(g.name()))
            });
            let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            connector
                .set_groups_list(&group.name)
                .unwrap_or_else(|e| panic!("OpenSSL takes {}: {e}", group.name));
            let connected = connector
                .build()
                .configure()
                .unwrap()
                .verify_hostname(false)
                .connect(VERIFY_SNI, client_end);
            let negotiated = accepted.join().expect("the server thread");
            if connected.is_err() || negotiated != Some(group.id) {
                failed.push(format!(
                    "{} (0x{:04x}): {negotiated:?}",
                    group.name, group.id
                ));
            }
        }
        assert!(failed.is_empty(), "no handshake in {failed:?}");
    }

    fn groups(pqc: &PqcConfig) -> Vec<NamedGroup> {
        server_provider(true, pqc)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect()
    }

    /// Every hybrid the build implements is offered, the preferred one first,
    /// and no pure ML-KEM group unless preferred_kem names it.
    #[test]
    fn every_hybrid_is_offered_preferred_first() {
        let g = groups(&PqcConfig::default());
        assert_eq!(g.first(), Some(&NamedGroup::X25519MLKEM768), "{g:?}");
        for hybrid in [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1MLKEM1024,
        ] {
            assert!(g.contains(&hybrid), "{hybrid:?} missing from {g:?}");
        }
        assert!(!g.contains(&NamedGroup::MLKEM768) && !g.contains(&NamedGroup::MLKEM1024));

        let g = groups(&PqcConfig {
            preferred_kem: "SecP384r1MLKEM1024".into(),
            ..PqcConfig::default()
        });
        assert_eq!(g.first(), Some(&NamedGroup::secp384r1MLKEM1024), "{g:?}");

        let g = groups(&PqcConfig {
            preferred_kem: "ML-KEM-1024".into(),
            ..PqcConfig::default()
        });
        assert_eq!(g.first(), Some(&NamedGroup::MLKEM1024), "{g:?}");
    }

    /// require_hybrid: hybrids only -- no classical group, no pure ML-KEM
    /// even when preferred. fallback_to_classical false: no classical group.
    #[test]
    fn require_hybrid_and_fallback_shape_the_offer() {
        let g = groups(&PqcConfig {
            require_hybrid: true,
            preferred_kem: "MLKEM1024".into(),
            ..PqcConfig::default()
        });
        assert!(g.iter().all(|n| is_post_quantum_group(*n)), "{g:?}");
        assert!(!g.contains(&NamedGroup::MLKEM1024), "{g:?}");

        let g = groups(&PqcConfig {
            fallback_to_classical: false,
            ..PqcConfig::default()
        });
        assert!(g.iter().all(|n| is_post_quantum_group(*n)), "{g:?}");

        let g = groups(&PqcConfig::default());
        assert!(g.contains(&NamedGroup::secp384r1) && g.contains(&NamedGroup::secp256r1));
    }

    /// min_security_level drops post-quantum groups below the NIST level;
    /// additional_kems orders the offer after preferred_kem and may name a
    /// pure ML-KEM group. Both were read by nothing before.
    #[test]
    fn min_security_level_and_additional_kems() {
        let g = groups(&PqcConfig {
            min_security_level: 5,
            preferred_kem: "SecP384r1MLKEM1024".into(),
            ..PqcConfig::default()
        });
        let pq: Vec<_> = g
            .iter()
            .copied()
            .filter(|n| is_post_quantum_group(*n))
            .collect();
        assert_eq!(pq, vec![NamedGroup::secp384r1MLKEM1024], "{g:?}");

        let g = groups(&PqcConfig {
            additional_kems: vec!["SecP384r1MLKEM1024".into(), "MLKEM1024".into()],
            ..PqcConfig::default()
        });
        assert_eq!(
            &g[..3],
            &[
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp384r1MLKEM1024,
                NamedGroup::MLKEM1024
            ],
            "{g:?}"
        );
        assert!(g.contains(&NamedGroup::secp256r1MLKEM768));

        // ML-KEM-512 is level 1: named and allowed only with the minimum at 1.
        let named512 = |min| {
            groups(&PqcConfig {
                additional_kems: vec!["MLKEM512".into()],
                min_security_level: min,
                ..PqcConfig::default()
            })
        };
        assert!(!named512(3).contains(&NamedGroup::MLKEM512));
        assert!(named512(1).contains(&NamedGroup::MLKEM512));
    }

    /// SecP384r1MLKEM1024 -- added to the vendored rustls -- completes a
    /// handshake end to end.
    #[test]
    fn secp384r1_mlkem1024_negotiates() {
        let policy = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        let (cert, key) = self_signed_pair().unwrap();
        let server = policy
            .builder()
            .unwrap()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client_provider = rustls_post_quantum::provider();
        client_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024];
        let client = ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_protocol_versions(TLS13)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = ClientConnection::new(
            Arc::new(client),
            ServerName::try_from(VERIFY_SNI).unwrap().to_owned(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        pump_handshake(&mut client, &mut server).unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp384r1MLKEM1024
        );
    }

    #[test]
    fn pqc_enabled_negotiates_the_hybrid() {
        let policy = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        assert!(policy.post_quantum);
        let (group, _) = negotiate(&policy, TLS13).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    /// The defect this policy exists for: with pqc.enabled false the QUIC and
    /// rustls TCP listeners still negotiated X25519MLKEM768 with any client
    /// that offered it.
    #[test]
    fn pqc_disabled_negotiates_classical_even_when_the_client_offers_the_hybrid() {
        let policy = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            false,
            ClientAuth::None,
        )
        .unwrap();
        assert!(!policy.post_quantum);
        // A browser's offer, named: X25519MLKEM768 and X25519 shared, P-256 and
        // P-384 offered (rustls's own client shares P-384 since 0.23.49)
        use rustls::crypto::aws_lc_rs::kx_group;
        let (group, _) = negotiate_offering(
            &policy,
            TLS13,
            Some(vec![
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ]),
        )
        .unwrap();
        assert!(!is_post_quantum_group(group), "{group:?}");
        // One classical tuple: the client's own X25519 share is used, as the
        // OpenSSL listener uses it, rather than a HelloRetryRequest for
        // secp384r1, which a client sharing X25519 (Safari 18 and earlier)
        // paid for in a round trip. A FIPS build offers no X25519
        // (`pqc_tls::fips_approved_group`, on both listeners): it asks for
        // secp384r1, the tuple's first.
        let expected = if cfg!(feature = "fips") {
            NamedGroup::secp384r1
        } else {
            NamedGroup::X25519
        };
        assert_eq!(group, expected);
    }

    #[test]
    fn min_version_1_3_refuses_tls_1_2() {
        let policy = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        assert!(policy.tls13_only());
        assert!(negotiate(&policy, TLS12).is_err());
    }

    #[test]
    fn min_version_1_2_accepts_tls_1_2() {
        let policy = ServerTlsPolicy::from_config(
            &tls("1.2"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        assert!(!policy.tls13_only());
        let (group, version) = negotiate(&policy, TLS12).unwrap();
        assert_eq!(version, ProtocolVersion::TLSv1_2);
        // ML-KEM is TLS 1.3 only, so a 1.2 handshake is classical.
        assert!(!is_post_quantum_group(group));
    }

    /// `tls.enable_0rtt` on the QUIC listener.
    ///
    /// It set 16384, the TCP figure, and RFC 9001 §4.6.1 allows only
    /// 0xffffffff: rustls refuses to start a QUIC session on anything else, and
    /// noq unwraps that refusal, so the first HTTP/3 connection after turning
    /// 0-RTT on panicked the listener. Asserted at the call that failed.
    #[test]
    fn quic_zero_rtt_uses_the_only_value_quic_allows() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec![VERIFY_SNI.to_string()]).unwrap();
        std::fs::write(
            dir.path().join(format!("{VERIFY_SNI}.crt")),
            cert.cert.pem(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join(format!("{VERIFY_SNI}.key")),
            cert.signing_key.serialize_pem(),
        )
        .unwrap();
        let resolver = Arc::new(super::MultiDomainCertResolver::new(dir.path()).unwrap());
        for enable_0rtt in [true, false] {
            let server = super::TlsProvider::create_rustls_config_with_resolver(
                &TlsConfig {
                    enable_0rtt,
                    ..tls("1.3")
                },
                &crate::config::PqcConfig::default(),
                true,
                ClientAuth::None,
                resolver.clone(),
                &[b"h3".to_vec()],
            )
            .unwrap();
            assert_eq!(
                server.max_early_data_size,
                if enable_0rtt { u32::MAX } else { 0 }
            );
            // As the listener builds it: the QUIC config names the Initial
            // packets' suite, and its conversion makes every check a QUIC
            // connection makes (the early data limit among them)
            super::quic_server_config(server)
                .expect("rustls accepts the configuration for a QUIC session");
        }
    }

    /// The QUIC listener's config, built the way the listener builds it, over
    /// a TLS handshake: the rustls `ServerConfig` QUIC wraps is where the group
    /// is chosen, so this is the HTTP/3 half of the defect.
    #[test]
    fn quic_config_honours_pqc_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec![VERIFY_SNI.to_string()]).unwrap();
        std::fs::write(
            dir.path().join(format!("{VERIFY_SNI}.crt")),
            cert.cert.pem(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join(format!("{VERIFY_SNI}.key")),
            cert.signing_key.serialize_pem(),
        )
        .unwrap();
        let resolver = Arc::new(super::MultiDomainCertResolver::new(dir.path()).unwrap());
        let der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());

        for enabled in [true, false] {
            let pqc = crate::config::PqcConfig {
                enabled,
                ..crate::config::PqcConfig::default()
            };
            let server = super::TlsProvider::create_rustls_config_with_resolver(
                &tls("1.3"),
                &pqc,
                true,
                ClientAuth::None,
                resolver.clone(),
                &[b"h3".to_vec()],
            )
            .unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(der.clone()).unwrap();
            let client =
                ClientConfig::builder_with_provider(Arc::new(rustls_post_quantum::provider()))
                    .with_protocol_versions(TLS13)
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            let mut client = ClientConnection::new(
                Arc::new(client),
                ServerName::try_from(VERIFY_SNI).unwrap().to_owned(),
            )
            .unwrap();
            let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
            pump_handshake(&mut client, &mut server).unwrap();
            let group = client.negotiated_key_exchange_group().unwrap().name();
            assert_eq!(
                is_post_quantum_group(group),
                enabled,
                "pqc.enabled = {enabled}: {group:?}"
            );
        }
    }

    /// A certs directory holding a self-signed pair per `(file name, subject
    /// alternative names)`, and each certificate's DER in the same order.
    fn certs_dir(
        pairs: &[(&str, &[&str])],
    ) -> (
        tempfile::TempDir,
        Vec<rustls::pki_types::CertificateDer<'static>>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut ders = Vec::new();
        for (name, names) in pairs {
            let cert = rcgen::generate_simple_self_signed(
                names.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            )
            .unwrap();
            std::fs::write(dir.path().join(format!("{name}.crt")), cert.cert.pem()).unwrap();
            std::fs::write(
                dir.path().join(format!("{name}.key")),
                cert.signing_key.serialize_pem(),
            )
            .unwrap();
            ders.push(rustls::pki_types::CertificateDer::from(
                cert.cert.der().to_vec(),
            ));
        }
        (dir, ders)
    }

    /// A handshake with no server name in the ClientHello, verified against
    /// `verify_as`, and the certificate the client received.
    fn handshake_without_server_name(
        resolver: super::MultiDomainCertResolver,
        ders: &[rustls::pki_types::CertificateDer<'static>],
        verify_as: ServerName<'static>,
    ) -> anyhow::Result<rustls::pki_types::CertificateDer<'static>> {
        let server = super::TlsProvider::create_rustls_config_with_resolver(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
            Arc::new(resolver),
            &[b"h3".to_vec()],
        )
        .unwrap();
        let mut roots = RootCertStore::empty();
        for der in ders {
            roots.add(der.clone()).unwrap();
        }
        let mut client =
            ClientConfig::builder_with_provider(Arc::new(rustls_post_quantum::provider()))
                .with_protocol_versions(TLS13)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        // rustls sends no server name for an address anyway
        client.enable_sni = false;
        let mut client = ClientConnection::new(Arc::new(client), verify_as).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        pump_handshake(&mut client, &mut server)?;
        assert!(server.server_name().is_none(), "no server name was sent");
        Ok(client.peer_certificates().unwrap()[0].clone().into_owned())
    }

    /// A handshake naming `name`, and the certificate the client received
    fn handshake_named(
        resolver: super::MultiDomainCertResolver,
        ders: &[rustls::pki_types::CertificateDer<'static>],
        name: &str,
    ) -> anyhow::Result<rustls::pki_types::CertificateDer<'static>> {
        let server = super::TlsProvider::create_rustls_config_with_resolver(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
            Arc::new(resolver),
            &[b"h3".to_vec()],
        )
        .unwrap();
        let mut roots = RootCertStore::empty();
        for der in ders {
            roots.add(der.clone()).unwrap();
        }
        let client = ClientConfig::builder_with_provider(Arc::new(rustls_post_quantum::provider()))
            .with_protocol_versions(TLS13)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = ClientConnection::new(
            Arc::new(client),
            ServerName::try_from(name.to_string()).unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        pump_handshake(&mut client, &mut server)?;
        Ok(client.peer_certificates().unwrap()[0].clone().into_owned())
    }

    /// A primary named as the configuration's default is (`cert.pem` and
    /// `key.pem`, not `{domain}.crt`) is served on every transport under
    /// every name it carries; a domain the directory holds keeps its own
    #[test]
    fn a_primary_named_anything_is_served_under_its_names() {
        let (dir, mut ders) = certs_dir(&[("other.example", &["other.example"])]);
        let primary = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "*.example.test".to_string(),
        ])
        .unwrap();
        std::fs::write(dir.path().join("cert.pem"), primary.cert.pem()).unwrap();
        std::fs::write(
            dir.path().join("key.pem"),
            primary.signing_key.serialize_pem(),
        )
        .unwrap();
        ders.push(rustls::pki_types::CertificateDer::from(
            primary.cert.der().to_vec(),
        ));
        let resolver = || {
            super::MultiDomainCertResolver::for_primary(
                &dir.path().join("cert.pem"),
                &dir.path().join("key.pem"),
            )
            .unwrap()
        };
        assert_eq!(
            handshake_named(resolver(), &ders, "localhost").unwrap(),
            ders[1]
        );
        assert_eq!(
            handshake_named(resolver(), &ders, "a.example.test").unwrap(),
            ders[1]
        );
        assert_eq!(
            handshake_named(resolver(), &ders, "other.example").unwrap(),
            ders[0]
        );
        assert!(handshake_named(resolver(), &ders, "unknown.example").is_err());
        // Without a server name, the primary
        assert_eq!(
            handshake_without_server_name(
                resolver(),
                &ders,
                ServerName::try_from("localhost").unwrap()
            )
            .unwrap(),
            ders[1]
        );
        // The directory alone, as before, has no certificate for it
        assert!(handshake_named(
            super::MultiDomainCertResolver::new(dir.path()).unwrap(),
            &ders,
            "localhost"
        )
        .is_err());
    }

    /// A client connecting by address sends no server name and verifies the
    /// certificate against the address (a DNS over HTTPS client given a name
    /// server's IP). It gets the certificate naming the address, though the
    /// primary is another.
    #[test]
    fn a_client_connecting_by_address_gets_the_certificate_naming_the_address() {
        let (dir, ders) = certs_dir(&[
            ("primary.example", &["primary.example"]),
            ("ns.example", &["ns.example", "127.0.0.1", "::1"]),
        ]);
        let resolver = super::MultiDomainCertResolver::for_primary(
            &dir.path().join("primary.example.crt"),
            &dir.path().join("primary.example.key"),
        )
        .unwrap();
        for address in [
            std::net::IpAddr::from([127, 0, 0, 1]),
            std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
        ] {
            let resolver = super::MultiDomainCertResolver::for_primary(
                &dir.path().join("primary.example.crt"),
                &dir.path().join("primary.example.key"),
            )
            .unwrap();
            let got = handshake_without_server_name(resolver, &ders, ServerName::from(address))
                .unwrap_or_else(|e| panic!("by {address}: {e}"));
            assert_eq!(got, ders[1], "by {address}");
        }
        // A name still gets its own certificate
        assert!(resolver
            .certs
            .read()
            .by_name
            .contains_key("primary.example"));
        assert_eq!(
            resolver.certs.read().by_address.as_deref(),
            Some("ns.example")
        );
        assert_eq!(
            super::certificate_file_ip_addresses(&dir.path().join("ns.example.crt")),
            vec![
                std::net::IpAddr::from([127, 0, 0, 1]),
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
            ]
        );
    }

    /// With no certificate naming an address, a ClientHello without a server
    /// name gets the primary certificate, as from the OpenSSL TCP listener.
    /// Without a primary the handshake fails, as every HTTP/3 connection by
    /// address did.
    #[test]
    fn a_client_hello_without_a_server_name_gets_the_primary_certificate() {
        let (dir, ders) = certs_dir(&[
            ("primary.example", &["primary.example"]),
            ("other.example", &["other.example"]),
        ]);
        let primary = super::MultiDomainCertResolver::for_primary(
            &dir.path().join("primary.example.crt"),
            &dir.path().join("primary.example.key"),
        )
        .unwrap();
        let primary_name = ServerName::try_from("primary.example").unwrap();
        assert_eq!(
            handshake_without_server_name(primary, &ders, primary_name.clone()).unwrap(),
            ders[0]
        );
        let no_primary = super::MultiDomainCertResolver::new(dir.path()).unwrap();
        assert!(handshake_without_server_name(no_primary, &ders, primary_name).is_err());
    }

    /// Several certificates naming addresses: the first by name answers, the
    /// same on every reload.
    /// The key of another certificate is refused when the pair is loaded,
    /// not found out by every client's handshake.
    #[test]
    fn a_key_that_is_not_the_certificates_is_refused() {
        let (dir, _) = certs_dir(&[
            ("one.example", &["one.example"]),
            ("two.example", &["two.example"]),
        ]);
        let pair = |cert: &str, key: &str| {
            super::load_certified_key(
                &dir.path().join(format!("{cert}.crt")),
                &dir.path().join(format!("{key}.key")),
            )
        };
        assert!(pair("one.example", "one.example").is_ok());
        let refused = pair("one.example", "two.example").unwrap_err().to_string();
        assert!(refused.contains("is not the key of the certificate"));
    }

    /// A renewal is two writes. Read between them, the domain keeps the
    /// certificate it is serving, and takes the new one once the pair is whole.
    #[test]
    fn a_reload_keeps_the_certificate_in_service_until_the_pair_is_whole() {
        let (dir, ders) = certs_dir(&[("site.example", &["site.example"])]);
        let resolver = super::MultiDomainCertResolver::new(dir.path()).unwrap();
        let served = |resolver: &super::MultiDomainCertResolver| {
            resolver.certs.read().by_name["site.example"].primary.cert[0].clone()
        };
        assert_eq!(served(&resolver), ders[0]);

        let renewed = rcgen::generate_simple_self_signed(vec!["site.example".to_string()]).unwrap();
        let crt = dir.path().join("site.example.crt");
        let key = dir.path().join("site.example.key");
        std::fs::write(&crt, renewed.cert.pem()).unwrap();
        resolver.reload().unwrap();
        assert_eq!(served(&resolver), ders[0]);

        std::fs::write(&key, renewed.signing_key.serialize_pem()).unwrap();
        resolver.reload().unwrap();
        assert_eq!(served(&resolver).as_ref(), renewed.cert.der().as_ref());

        // A domain whose files are gone is gone.
        std::fs::remove_file(&crt).unwrap();
        resolver.reload().unwrap();
        assert!(resolver.certs.read().by_name.is_empty());
    }

    /// A file written in place moves its own time and not its directory's.
    #[test]
    fn the_watch_follows_a_file_written_in_place() {
        let (dir, _) = certs_dir(&[("site.example", &["site.example"])]);
        let before = super::newest_mtime(dir.path()).unwrap();
        let later = before + std::time::Duration::from_secs(30);
        let file = std::fs::File::options()
            .write(true)
            .open(dir.path().join("site.example.key"))
            .unwrap();
        file.set_modified(later).unwrap();
        assert_eq!(super::newest_mtime(dir.path()), Some(later));
        assert_eq!(super::newest_mtime(&dir.path().join("absent")), None);
    }

    #[test]
    fn the_address_certificate_is_the_first_by_name() {
        assert_eq!(
            super::address_domain(vec!["ns2.example".into(), "ns1.example".into()]).as_deref(),
            Some("ns1.example")
        );
        assert_eq!(super::address_domain(Vec::new()), None);
    }

    /// Asked for without the CA that issues them, client certificates are a
    /// configuration error.
    #[test]
    fn client_certificates_need_the_ca_that_issues_them() {
        let refused = super::TlsProvider::load_client_ca(&None).unwrap_err();
        assert!(refused.to_string().contains("tls.ca_cert_path"));
    }

    /// `require_client_cert` refuses a client that presents none. The rustls
    /// TCP listeners used to build with no client authentication at all.
    #[test]
    fn require_client_cert_refuses_a_client_without_one() {
        let ca = rcgen::generate_simple_self_signed(vec!["client-ca.invalid".to_string()]).unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, ca.cert.pem().as_bytes()).unwrap();
        let config = TlsConfig {
            require_client_cert: true,
            ca_cert_path: Some(file.path().to_path_buf()),
            ..tls("1.3")
        };
        let policy = ServerTlsPolicy::from_config(
            &config,
            &PqcConfig::default(),
            true,
            ClientAuth::Required,
        )
        .unwrap();
        assert!(policy.client_verifier.is_some());
        assert!(negotiate(&policy, TLS13).is_err());
        // Requested -- some routes need one -- lets the same client finish the
        // handshake, for the route gate to refuse where it must.
        let requested = ServerTlsPolicy::from_config(
            &config,
            &PqcConfig::default(),
            true,
            ClientAuth::Requested,
        )
        .unwrap();
        assert!(requested.client_verifier.is_some());
        assert!(negotiate(&requested, TLS13).is_ok());
        // And without the setting the same client is served.
        let open = ServerTlsPolicy::from_config(
            &tls("1.3"),
            &PqcConfig::default(),
            true,
            ClientAuth::None,
        )
        .unwrap();
        assert!(negotiate(&open, TLS13).is_ok());
    }
}

/// A config that serves the post-quantum certificate chain, for the one
/// conformance port whose subject is the certificate rather than the key
/// exchange.
///
/// Ordinary key exchange, ordinary ALPN, ordinary everything else: what differs
/// is an ML-DSA-87 chain (`conformance.pq_chain_cert`) in place of the edge's
/// own, sent compressed under RFC 8879 when the client offers a codec this
/// build also has.
///
/// Fails loudly when the chain is missing rather than falling back to the
/// ordinary resolver. A port that silently served the classical chain would
/// report every client as handling a post-quantum one.
pub fn pq_chain_server_config(
    cert: &Path,
    key: &Path,
) -> anyhow::Result<(Arc<quinn::crypto::rustls::QuicServerConfig>, ChainSize)> {
    let key = load_certified_key(cert, key)
        .with_context(|| format!("loading the post-quantum chain from {}", cert.display()))?;
    let size = ChainSize {
        certificates: key.cert.len(),
        der_bytes: key.cert.iter().map(|c| c.len()).sum(),
    };

    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(build_pqc_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| anyhow::anyhow!("failed to set protocol versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleChain(Arc::new(key))));

    config.alpn_protocols = vec![b"h3".to_vec()];
    crate::cert_compression::apply(&mut config);

    Ok((
        Arc::new(
            quic_server_config(config).map_err(|e| {
                anyhow::anyhow!("failed to build the post-quantum QUIC config: {e}")
            })?,
        ),
        size,
    ))
}

/// The admin API's TLS under `[admin] require_mtls`.
///
/// TLS 1.3, every hybrid group preferred, and a client certificate from
/// `client_ca` required of every connection. One certificate for every name:
/// the admin API is reached by address as often as by name, and without SNI
/// the per-domain resolver would have nothing to answer with.
pub fn admin_server_config(
    cert: &Path,
    key: &Path,
    client_ca: &Path,
) -> anyhow::Result<RustlsServerConfig> {
    let tls = TlsConfig {
        min_version: "1.3".to_string(),
        ca_cert_path: Some(client_ca.to_path_buf()),
        pqc_session_tickets: false,
        ..TlsConfig::default()
    };
    let policy =
        ServerTlsPolicy::from_config(&tls, &PqcConfig::default(), true, ClientAuth::Required)?;
    let key = load_certified_key(cert, key)
        .with_context(|| format!("loading the admin certificate from {}", cert.display()))?;
    let mut config = policy
        .builder()?
        .with_cert_resolver(Arc::new(SingleChain(Arc::new(key))));
    policy.apply_group_tuples(&mut config);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// One chain for every name, because this port is about the chain.
///
/// The SNI resolver would answer with whatever certificate matches the name the
/// client sent, which on a conformance port is the ordinary one — the opposite
/// of what this test needs.
#[derive(Debug)]
struct SingleChain(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleChain {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(crate::ocsp::stapled(self.0.clone()))
    }
}

pub fn build_pqc_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls_post_quantum::provider();
    provider.kx_groups.sort_by_key(|g| match g.name() {
        rustls::NamedGroup::X25519MLKEM768 => 0u8,
        rustls::NamedGroup::secp384r1 => 1,
        rustls::NamedGroup::secp521r1 => 2,
        rustls::NamedGroup::secp256r1 => 3,
        rustls::NamedGroup::X25519 => 4,
        _ => 5,
    });

    negotiable_aeads(&mut provider);

    provider
}

/// The suites a handshake may agree: AES-256-GCM, then ChaCha20-Poly1305,
/// as the OpenSSL listener's for HTTP/1.1 and HTTP/2 (CNSA 2.0 asks for
/// AES-256; ChaCha20 serves a client without AES hardware).
///
/// TLS_AES_128_GCM_SHA256 is not among them. QUIC protects its Initial
/// packets with AES-128-GCM whatever the handshake agrees (RFC 9001 section
/// 5.2), and its config names that suite on its own (`quic_initial`, the
/// rustls fork's; [`quic_server_config`]), so the handshake's choice and the
/// Initial packets' are separate. It was kept in the list on the belief that
/// QUIC could not do without it, and ranked last: a QUIC client offering only
/// AES-128 got it, where TCP refused it. Upstream rustls (since 0.23.48)
/// asks for it among the provider's suites, so the fork carries the field.
fn negotiable_aeads(provider: &mut rustls::crypto::CryptoProvider) {
    provider.cipher_suites.retain(|cs| {
        matches!(
            cs.suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        ) || cs.tls13().is_none()
    });
    provider.cipher_suites.sort_by_key(|cs| match cs.suite() {
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => 0u8,
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 1,
        _ => 2,
    });
}

/// TLS_AES_128_GCM_SHA256, for a QUIC config's Initial packets alone
/// (RFC 9001 section 5.2): never among the suites a handshake agrees
/// ([`negotiable_aeads`]).
fn quic_initial_suite() -> anyhow::Result<&'static rustls::Tls13CipherSuite> {
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .ok_or_else(|| anyhow::anyhow!("TLS_AES_128_GCM_SHA256 is not a TLS 1.3 suite"))
}

/// A QUIC server configuration from `config`.
///
/// Initial packets are protected with TLS_AES_128_GCM_SHA256, as RFC 9001
/// section 5.2 fixes, named on its own (`quic_initial`), and the handshake
/// agrees one of `config`'s suites ([`negotiable_aeads`]). The conversion
/// makes every check a connection would (TLS 1.3, the Initial suite, an early
/// data limit of 0 or 2^32-1), so a config that fails them is refused here,
/// not at its first connection.
pub fn quic_server_config(
    mut config: RustlsServerConfig,
) -> anyhow::Result<quinn::crypto::rustls::QuicServerConfig> {
    config.quic_initial = Some(quic_initial_suite()?);
    quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config))
        .map_err(|e| anyhow::anyhow!("failed to build the QUIC config: {e}"))
}

/// A QUIC client configuration from `config`.
///
/// As [`quic_server_config`]: Initial packets take TLS_AES_128_GCM_SHA256 on
/// their own, so a client built from [`build_pqc_provider`] offers
/// AES-256-GCM and ChaCha20 alone.
pub fn quic_client_config(
    mut config: rustls::ClientConfig,
) -> anyhow::Result<quinn::crypto::rustls::QuicClientConfig> {
    config.quic_initial = Some(quic_initial_suite()?);
    quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
        .map_err(|e| anyhow::anyhow!("failed to build the QUIC client config: {e}"))
}

/// True for a group whose key exchange includes ML-KEM, alone or in a hybrid.
///
/// Read off the name rather than listed, so a hybrid added to rustls later is
/// classified without anyone remembering to add it here.
pub fn is_post_quantum_group(group: rustls::NamedGroup) -> bool {
    format!("{group:?}").to_ascii_uppercase().contains("MLKEM")
}

/// True for a post-quantum group named as [`group_name`] names it.
///
/// ML-KEM, in a hybrid or alone (ML-KEM-1024 is CNSA 2.0's), or one of the
/// providers' key-encapsulation groups (FrodoKEM, HQC). What a handshake
/// negotiated is reported by name; this reads it.
pub fn is_post_quantum_group_name(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let named = rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .map(|g| g.name())
        .any(|g| is_post_quantum_group(g) && group_name(g).eq_ignore_ascii_case(name));
    #[cfg(feature = "pqc")]
    let named = named || crate::provider_kx::is_kem_named(name);
    named
}

/// True for a hybrid: ML-KEM combined with an elliptic-curve exchange, so a
/// break of either alone is not enough. curveSM2MLKEM768 is one: matching
/// X25519 and SECP alone read it as pure ML-KEM, which is offered only when
/// named, so the hybrid was silently left out.
fn is_hybrid_group(group: rustls::NamedGroup) -> bool {
    let name = format!("{group:?}").to_ascii_uppercase();
    name.contains("MLKEM")
        && ["X25519", "X448", "SECP", "SM2"]
            .iter()
            .any(|curve| name.contains(curve))
}

/// The server provider for a listener: every group this build implements,
/// shaped by `[pqc]`, with [`build_pqc_provider`]'s cipher order.
///
/// - `pqc.enabled` false (or the provider unavailable): the classical groups
///   alone.
/// - Otherwise every hybrid -- X25519MLKEM768, SecP256r1MLKEM768 and
///   SecP384r1MLKEM1024 -- led by `preferred_kem` and then `additional_kems`
///   in the order listed. A pure ML-KEM group is offered only when one of
///   those names it, and never under `require_hybrid`. A post-quantum group
///   below `min_security_level` is not offered.
/// - The classical fallback stays unless `require_hybrid` is set or
///   `fallback_to_classical` is false.
///
/// Classical means secp384r1, secp256r1 and X25519, one tuple, as on the
/// OpenSSL listener, so both transports take the same groups in the same
/// order and a classical client's own key share is used. RFC 8446 section 9.1
/// has every TLS 1.3 implementation support secp256r1 (MUST) and X25519
/// (SHOULD); QUIC stacks such as picotls offer nothing classical but
/// secp256r1.
///
/// Before this read `[pqc]` at all, `preferred_kem`, `require_hybrid` and
/// `fallback_to_classical` shaped a group list the OpenSSL listener logged and
/// never applied, and this provider ignored them.
///
/// Which group a handshake uses is decided by [`group_tuples`], applied to
/// every listener's configuration by [`ServerTlsPolicy::apply_group_tuples`]:
/// left to rustls, the first group in the client's list that the server also
/// offers wins, and a client listing a classical group first got it.
pub fn server_provider(post_quantum: bool, pqc: &PqcConfig) -> CryptoProvider {
    let mut provider = build_pqc_provider();
    let norm = |s: &str| s.to_ascii_lowercase().replace(['-', '_'], "");
    // preferred_kem, then additional_kems as listed: the groups the
    // configuration names, which lead the offer in that order.
    let named: Vec<String> = std::iter::once(&pqc.preferred_kem)
        .chain(pqc.additional_kems.iter())
        .map(|k| norm(k))
        .filter(|k| !k.is_empty())
        .collect();
    let named_at = |g: rustls::NamedGroup| named.iter().position(|n| *n == norm(&format!("{g:?}")));
    let level = |g: rustls::NamedGroup| {
        crate::pqc_tls::PqcKemAlgorithm::from_str(&format!("{g:?}"))
            .map_or(0, |k| k.security_level())
    };
    let keep_classical = !post_quantum || (pqc.fallback_to_classical && !pqc.require_hybrid);

    // Every group the providers carry, in the order the OpenSSL listener
    // offers them (one plan, `crate::pqc_tls::every_group_tuples`): rustls's
    // own implementation where it has one, the provider's through
    // `provider_kx` where it does not
    #[cfg(feature = "pqc")]
    if post_quantum && pqc.offer_every_group {
        provider.kx_groups = crate::pqc_tls::every_group_tuples(pqc)
            .into_iter()
            .flatten()
            .filter_map(|g| {
                rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
                    .iter()
                    .copied()
                    .find(|native| u16::from(native.name()) == g.id)
                    .or_else(|| crate::provider_kx::group(&g.name))
            })
            .collect();
        return provider;
    }

    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> =
        rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
            .iter()
            .copied()
            .filter(|g| {
                let name = g.name();
                // A FIPS build offers the approved groups alone, as the
                // OpenSSL listener's offer does (`pqc_tls::fips_allows`)
                if !crate::pqc_tls::fips_allows(u16::from(name)) {
                    return false;
                }
                if !is_post_quantum_group(name) {
                    return keep_classical;
                }
                post_quantum
                    && level(name) >= pqc.min_security_level
                    && (is_hybrid_group(name) || (named_at(name).is_some() && !pqc.require_hybrid))
            })
            .collect();
    // The experimental KEMs the OpenSSL listener offers -- the same selection,
    // so require_hybrid keeps only their hybrids here too -- from the same
    // provider, after the standard groups and ahead of the classical ones,
    // where that listener puts them
    #[cfg(feature = "pqc")]
    if post_quantum {
        groups.extend(
            crate::provider_kx::groups(crate::pqc_tls::offered_experimental_groups(pqc))
                .into_iter()
                .filter(|g| crate::pqc_tls::fips_allows(u16::from(g.name()))),
        );
    }
    groups.sort_by_key(|g| {
        let name = g.name();
        match named_at(name) {
            Some(i) => i,
            None if name == rustls::NamedGroup::X25519MLKEM768 => 100,
            None if is_hybrid_group(name) => 101,
            None if is_post_quantum_group(name) => 102,
            None if is_experimental_group(name) => 103,
            None if name == rustls::NamedGroup::secp384r1 => 104,
            None if name == rustls::NamedGroup::X25519 => 106,
            None => 105,
        }
    });
    provider.kx_groups = groups;
    provider
}

/// A negotiated group as a handshake's facts name it.
///
/// A provider's group by the provider's name (`frodo1344shake`,
/// `brainpoolP256r1tls13`, as the OpenSSL listener names it), where rustls
/// has only `Unknown(id)`; any other by its rustls name.
pub fn group_name(group: rustls::NamedGroup) -> String {
    #[cfg(feature = "pqc")]
    if let Some(name) = crate::provider_kx::kem_name(group) {
        return name.to_string();
    }
    format!("{group:?}")
}

/// One of the experimental KEMs a provider of the linked OpenSSL carries
/// (`crate::provider_kx`).
fn is_experimental_group(group: rustls::NamedGroup) -> bool {
    #[cfg(feature = "pqc")]
    {
        crate::provider_kx::is_provider_group(group)
    }
    #[cfg(not(feature = "pqc"))]
    {
        let _ = group;
        false
    }
}

/// The provider's groups in tuples of comparable strength, for
/// `ServerConfig::kx_group_tuples` (vendored rustls).
///
/// Post-quantum groups by NIST level, strongest first, hybrids ahead of pure
/// ML-KEM within a level, then the classical groups. The OpenSSL listener's
/// groups come in the same tuples (`PqcTlsProvider::build_groups_string`).
///
/// The server takes the first tuple holding a group the client supports, so a
/// client that supports ML-KEM gets it even when it lists a classical group
/// first, and a client that lists ML-KEM-1024 gets that, as CNSA 2.0 asks a
/// server to prefer. Within a tuple, a group the client sent a key share for
/// wins, so browsers (an X25519MLKEM768 share, no ML-KEM-1024 listed) need no
/// retry.
pub fn group_tuples(provider: &CryptoProvider) -> Vec<Vec<rustls::NamedGroup>> {
    // The IANA ML-KEM groups by code point, so a provider's (X25519MLKEM512,
    // which rustls knows only as Unknown) sits in its tier as the OpenSSL
    // listener's plan puts it
    let standard = |g: rustls::NamedGroup| crate::pqc_tls::standard_pq_group(u16::from(g));
    let names: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    let mut tuples = Vec::new();
    for tier in [5u8, 3, 1] {
        let mut groups: Vec<rustls::NamedGroup> = names
            .iter()
            .copied()
            .filter(|g| standard(*g).is_some_and(|(level, _)| level == tier))
            .collect();
        // Hybrids first, except pure ML-KEM-1024, which leads (see
        // `PqcTlsProvider::build_groups_string`: the CNSA 2.0 TLS profile)
        groups.sort_by_key(|g| match (*g, standard(*g)) {
            (rustls::NamedGroup::MLKEM1024, _) => 0,
            (_, Some((_, true))) => 1,
            _ => 2,
        });
        if !groups.is_empty() {
            tuples.push(groups);
        }
    }
    // The experimental KEMs in a tuple of their own, as the OpenSSL
    // listener's groups string has them
    let experimental: Vec<rustls::NamedGroup> = names
        .iter()
        .copied()
        .filter(|g| standard(*g).is_none() && is_experimental_group(*g))
        .collect();
    if !experimental.is_empty() {
        tuples.push(experimental);
    }
    let classical: Vec<rustls::NamedGroup> = names
        .iter()
        .copied()
        .filter(|g| standard(*g).is_none() && !is_experimental_group(*g))
        .collect();
    if !classical.is_empty() {
        tuples.push(classical);
    }
    tuples
}

static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&TLS13];
static TLS12_AND_TLS13: &[&rustls::SupportedProtocolVersion] = &[&TLS12, &TLS13];

/// What every rustls listener's TLS is built from: the key-exchange groups,
/// protocol versions, client authentication and session tickets the
/// configuration asks for.
///
/// Each listener used to decide these for itself, and they decided
/// differently. The QUIC listener offered X25519MLKEM768 whether or not
/// `pqc.enabled` was set. The rustls TCP listeners took rustls's crate
/// defaults, which prefer the hybrid as well, accept TLS 1.2 whatever
/// `tls.min_version` says, never ask for a client certificate and issue no
/// PQC-sealed tickets. The OpenSSL listener fixed TLS 1.3 and never asked for
/// a client certificate either. A setting honoured on one transport and
/// ignored on the next is one nobody can rely on, and for `require_client_cert`
/// that is a hole rather than a surprise: the startup probe could report mTLS
/// as not enforced, but nothing enforced it.
pub struct ServerTlsPolicy {
    /// Groups and cipher suites; see [`server_provider`].
    pub provider: Arc<CryptoProvider>,
    /// From `tls.min_version`: TLS 1.3 alone, or 1.2 and 1.3.
    pub versions: &'static [&'static rustls::SupportedProtocolVersion],
    /// From [`ClientAuth`] and `tls.ca_cert_path`.
    pub client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    /// Whether the provider offers an ML-KEM group.
    pub post_quantum: bool,
    /// See [`group_tuples`].
    group_tuples: Vec<Vec<rustls::NamedGroup>>,
    pqc_session_tickets: bool,
    session_ticket_lifetime_secs: u32,
    /// `tls.enable_0rtt`: resumption then stays stateful; see `apply_tickets`.
    zero_rtt: bool,
    session_cache_entries: usize,
    /// Early data a TCP session ticket allows: `tls.zero_rtt_max_early_data`
    /// when `tls.enable_0rtt`, otherwise none. QUIC sets its own; see
    /// `create_rustls_config_with_resolver`.
    tcp_max_early_data: u32,
}

impl std::fmt::Debug for ServerTlsPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTlsPolicy")
            .field(
                "groups",
                &self
                    .provider
                    .kx_groups
                    .iter()
                    .map(|g| g.name())
                    .collect::<Vec<_>>(),
            )
            .field("tls13_only", &self.tls13_only())
            .field("client_auth", &self.client_verifier.is_some())
            .field("pqc_session_tickets", &self.pqc_session_tickets)
            .finish_non_exhaustive()
    }
}

impl ServerTlsPolicy {
    /// Build the policy. `post_quantum` is `pqc.enabled`, and false as well
    /// when the post-quantum provider is unavailable; `client_auth` is
    /// `ProxyConfig::client_auth`.
    pub fn from_config(
        tls: &TlsConfig,
        pqc: &PqcConfig,
        post_quantum: bool,
        client_auth: ClientAuth,
    ) -> anyhow::Result<Self> {
        let provider = Arc::new(server_provider(post_quantum, pqc));
        if provider.kx_groups.is_empty() {
            return Err(anyhow::anyhow!(
                "[pqc] leaves no key exchange group to offer: pqc.enabled is false but \
                 no classical group is available"
            ));
        }
        let versions = if tls.min_version == "1.3" {
            TLS13_ONLY
        } else {
            TLS12_AND_TLS13
        };
        let client_verifier = if client_auth == ClientAuth::None {
            None
        } else {
            let roots = TlsProvider::load_client_ca(&tls.ca_cert_path)?;
            let builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            );
            // Requested: a client without a certificate still completes the
            // handshake, and the route gate refuses it where one is needed.
            let builder = if client_auth == ClientAuth::Requested {
                builder.allow_unauthenticated()
            } else {
                builder
            };
            Some(
                builder
                    .build()
                    .map_err(|e| anyhow::anyhow!("Failed to create client verifier: {}", e))?,
            )
        };
        Ok(Self {
            post_quantum: provider
                .kx_groups
                .iter()
                .any(|g| is_post_quantum_group(g.name())),
            group_tuples: group_tuples(&provider),
            provider,
            versions,
            client_verifier,
            pqc_session_tickets: tls.pqc_session_tickets,
            session_ticket_lifetime_secs: tls.session_ticket_lifetime_secs,
            zero_rtt: tls.enable_0rtt,
            session_cache_entries: tls.session_cache_entries,
            tcp_max_early_data: if tls.enable_0rtt {
                tls.zero_rtt_max_early_data
            } else {
                0
            },
        })
    }

    /// The key-exchange group tuples on a listener's configuration; see
    /// [`group_tuples`].
    pub fn apply_group_tuples(&self, config: &mut RustlsServerConfig) {
        config.kx_group_tuples = self.group_tuples.clone();
    }

    /// Early data on a TCP listener's configuration. TCP tickets advertised
    /// none whatever `tls.enable_0rtt` said; the listeners now serve it
    /// (`crate::early_data`), so the tickets offer it.
    pub fn apply_tcp_early_data(&self, config: &mut RustlsServerConfig) {
        config.max_early_data_size = self.tcp_max_early_data;
    }

    /// True when TLS 1.2 is refused.
    pub fn tls13_only(&self) -> bool {
        !self
            .versions
            .iter()
            .any(|v| v.version == rustls::ProtocolVersion::TLSv1_2)
    }

    /// A `ServerConfig` builder carrying the provider, versions and client
    /// authentication, ready for a certificate or resolver.
    pub fn builder(
        &self,
    ) -> anyhow::Result<rustls::ConfigBuilder<RustlsServerConfig, rustls::server::WantsServerCert>>
    {
        let with_versions = RustlsServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(self.versions)
            .map_err(|e| anyhow::anyhow!("Failed to set protocol versions: {}", e))?;
        Ok(match &self.client_verifier {
            Some(v) => with_versions.with_client_cert_verifier(v.clone()),
            None => with_versions.with_no_client_auth(),
        })
    }

    /// Install the ML-KEM-1024 session ticketer when `tls.pqc_session_tickets`
    /// asks for it. Refuses rather than falls back: an operator who asked for
    /// PQC-protected resumption must not silently get none.
    ///
    /// With `tls.enable_0rtt` on, resumption stays stateful whatever
    /// `pqc_session_tickets` says: rustls puts no early-data allowance in a
    /// stateless ticket and accepts early data only from a session it can use
    /// once, so 0-RTT with ML-KEM-sealed tickets was a setting that did nothing
    /// on every rustls listener, QUIC included. A stateful ticket carries
    /// nothing to seal, which is what the sealed tickets exist to achieve.
    ///
    /// The session cache and the ticketer outlive the configuration: one of
    /// each for every set of application protocols a configuration offers
    /// (TCP's h2 and http/1.1, HTTP/1.1 alone, QUIC's h3) and its size or key
    /// lifetime, shared by every configuration built with them and kept while
    /// one is in use. A configuration rebuilt by a TLS reload (an ECH key
    /// rotated, a certificate renewed) resumes the sessions and opens the
    /// tickets the one before it issued; each build made its own, and every
    /// reload ended every client's resumption.
    pub fn apply_tickets(&self, config: &mut RustlsServerConfig) -> anyhow::Result<()> {
        let protocols = config.alpn_protocols.clone();
        let entries = self.session_cache_entries.max(1);
        config.session_storage = shared(&SESSION_CACHES, (entries, protocols.clone()), || {
            Ok::<_, anyhow::Error>(rustls::server::ServerSessionMemoryCache::new(entries))
        })?;
        if self.pqc_session_tickets && self.zero_rtt {
            info!(
                "0-RTT on: rustls resumption is stateful and single-use rather than \
                 pqc_session_tickets; a stateful ticket carries no session secret to seal"
            );
            return Ok(());
        }
        if self.pqc_session_tickets {
            let lifetime = self.session_ticket_lifetime_secs;
            config.ticketer = shared(&TICKETERS, (lifetime, protocols), || {
                crate::pqc_tickets::PqcTicketer::new(lifetime)
                    .map(Arc::new)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "pqc_session_tickets is enabled but the ticketer could not start: {}",
                            e
                        )
                    })
            })?;
        }
        Ok(())
    }
}

/// Resumption state shared by the configurations built with the same
/// setting and application protocols ([`ServerTlsPolicy::apply_tickets`]),
/// held weakly: it goes with the last configuration that uses it.
type SharedByProtocols<K, T> = std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<(K, Vec<Vec<u8>>), std::sync::Weak<T>>>,
>;

static SESSION_CACHES: SharedByProtocols<usize, rustls::server::ServerSessionMemoryCache> =
    std::sync::LazyLock::new(Default::default);

static TICKETERS: SharedByProtocols<u32, crate::pqc_tickets::PqcTicketer> =
    std::sync::LazyLock::new(Default::default);

/// The one in `table` for `key` while it is in use, or a new one from `make`.
fn shared<K, T>(
    table: &SharedByProtocols<K, T>,
    key: (K, Vec<Vec<u8>>),
    make: impl FnOnce() -> anyhow::Result<Arc<T>>,
) -> anyhow::Result<Arc<T>>
where
    K: Eq + std::hash::Hash,
{
    let mut table = table.lock();
    table.retain(|_, held| held.strong_count() > 0);
    if let Some(live) = table.get(&key).and_then(std::sync::Weak::upgrade) {
        return Ok(live);
    }
    let made = make()?;
    table.insert(key, Arc::downgrade(&made));
    Ok(made)
}

impl TlsProvider {
    /// Create a new TLS provider with initial configuration
    pub fn new(
        tls_config: &TlsConfig,
        pqc_config: &PqcConfig,
        client_auth: ClientAuth,
        applications: Vec<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        // Check PQC availability
        let pqc_available = if pqc_config.enabled {
            Self::check_pqc_availability(pqc_config)
        } else {
            false
        };

        if pqc_config.enabled && !pqc_available {
            warn!("PQC requested but not available - falling back to classical TLS");
        }

        // Build per-domain SNI resolver from the certs directory
        let certs_dir = tls_config
            .cert_path
            .parent()
            .unwrap_or_else(|| Path::new("/etc/pqcrypta/certs"));
        let resolver = Arc::new(MultiDomainCertResolver::for_primary(
            &tls_config.cert_path,
            &tls_config.key_path,
        )?);

        // Create initial QUIC server config using the resolver
        let rustls_config = Self::create_rustls_config_with_resolver(
            tls_config,
            pqc_config,
            pqc_available,
            client_auth,
            Arc::clone(&resolver),
            &applications,
        )?;
        let quic_config = quic_server_config(rustls_config)
            .map_err(|e| anyhow::anyhow!("Failed to create QUIC server config: {}", e))?;

        // Watch the certs + ECH configs directory mtimes for change detection
        let cert_modified = Self::combined_watched_mtime(certs_dir);

        Ok(Self {
            server_config: ArcSwap::new(Arc::new(quic_config)),
            tls_config: RwLock::new(tls_config.clone()),
            pqc_config: RwLock::new(pqc_config.clone()),
            last_cert_modified: RwLock::new(cert_modified),
            pqc_available: RwLock::new(pqc_available),
            client_auth,
            resolver,
            applications,
            audit: std::sync::OnceLock::new(),
            reloads: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Get current QUIC server configuration
    pub fn get_quic_server_config(&self) -> Arc<quinn::crypto::rustls::QuicServerConfig> {
        self.server_config.load_full()
    }

    /// A QUIC server configuration that offers 0-RTT and then always refuses it.
    ///
    /// For the conformance suite's `q-zero-rtt-reject`, which needs a client to
    /// genuinely attempt early data and genuinely have it rejected, and nothing
    /// else: see [`zero_rtt_reject_server_config`].
    ///
    /// Not for production traffic: it permits early data on a proxy that does
    /// not deduplicate replays.
    pub fn build_zero_rtt_reject_config(
        &self,
    ) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
        zero_rtt_reject_server_config(self.resolver.clone())
    }

    /// The retrying counterpart, for `q-zero-rtt-hrr`: see
    /// [`zero_rtt_hello_retry_server_config`].
    pub fn build_zero_rtt_hello_retry_config(
        &self,
    ) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
        zero_rtt_hello_retry_server_config(self.resolver.clone())
    }

    /// The accepting counterpart, for `q-zero-rtt-replay`.
    pub fn build_zero_rtt_accept_config(
        &self,
    ) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
        zero_rtt_accept_server_config(self.resolver.clone())
    }

    /// A config that will negotiate only `group`, for the TLS conformance tier.
    pub fn build_single_group_config(
        &self,
        group: rustls::NamedGroup,
        impairment: Option<rustls::server::KeyShareImpairment>,
    ) -> anyhow::Result<Arc<quinn::crypto::rustls::QuicServerConfig>> {
        single_group_server_config(self.resolver.clone(), group, impairment)
    }

    /// A config serving the post-quantum certificate chain, for
    /// `t-cert-compression-pq`.
    pub fn build_pq_chain_config(
        &self,
        cert: &Path,
        key: &Path,
    ) -> anyhow::Result<(Arc<quinn::crypto::rustls::QuicServerConfig>, ChainSize)> {
        pq_chain_server_config(cert, key)
    }

    /// Check if PQC is available and enabled
    pub fn is_pqc_enabled(&self) -> bool {
        *self.pqc_available.read()
    }

    /// Reload TLS certificates — refreshes the shared SNI resolver then rebuilds QUIC config.
    /// Called when ACME issues a new cert or the certs directory changes.
    /// Record each reload's outcome in the audit log.
    pub fn set_audit_logger(&self, logger: Arc<crate::audit_logger::AuditLogger>) {
        let _ = self.audit.set(logger);
    }

    /// Reload the certificates and ECH configs from disk, for every listener,
    /// whatever asked for it: a change on disk, an ACME renewal, a
    /// configuration reload or the admin API.
    pub fn reload_certificates(&self) -> anyhow::Result<()> {
        let reloaded = self.reload_tls_material();
        if reloaded.is_ok() {
            self.reloads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::ocsp::certificates_changed();
        }
        if let Some(audit) = self.audit.get() {
            audit.log(crate::audit_logger::AuditEvent::TlsReload {
                success: reloaded.is_ok(),
            });
        }
        reloaded
    }

    /// Certificate reloads that succeeded since start.
    pub fn certificate_reloads(&self) -> u64 {
        self.reloads.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn reload_tls_material(&self) -> anyhow::Result<()> {
        let tls_config = self.tls_config.read().clone();
        let pqc_config = self.pqc_config.read().clone();
        let pqc_available = *self.pqc_available.read();

        // What the files said before they were read: a write that lands while
        // they are being loaded is newer than this, and is the next reload.
        let certs_dir = tls_config
            .cert_path
            .parent()
            .unwrap_or_else(|| Path::new("/etc/pqcrypta/certs"));
        let read_as_of = Self::combined_watched_mtime(certs_dir);

        // Reload all per-domain certs from disk into the shared resolver.
        // HTTP listeners that hold Arc::clone(&resolver) see the new certs immediately.
        self.resolver.reload()?;

        // Rebuild the QUIC server config with the refreshed resolver
        let rustls_config = Self::create_rustls_config_with_resolver(
            &tls_config,
            &pqc_config,
            pqc_available,
            self.client_auth,
            Arc::clone(&self.resolver),
            &self.applications,
        )?;
        let quic_config = quic_server_config(rustls_config)
            .map_err(|e| anyhow::anyhow!("Failed to create QUIC server config: {}", e))?;

        self.server_config.store(Arc::new(quic_config));
        // Every QUIC listener installs it on its endpoint, and every TCP
        // listener rebuilds its own, when this moves.
        crate::ech_config::note_reload();

        *self.last_cert_modified.write() = read_as_of;

        info!("TLS material reloaded (certificates and ECH configs); every listener installs it");
        Ok(())
    }

    /// Check if certificates (or ECH configs — see `ech_config::ECH_CONFIG_DIR`,
    /// rotated independently by `ech-keygen`) need reloading, by watching
    /// both directories' mtimes.
    pub fn needs_reload(&self) -> bool {
        let tls_config = self.tls_config.read();
        let certs_dir = tls_config
            .cert_path
            .parent()
            .unwrap_or_else(|| Path::new("/etc/pqcrypta/certs"));
        let current_modified = Self::combined_watched_mtime(certs_dir);

        let last_modified = *self.last_cert_modified.read();

        match (current_modified, last_modified) {
            (Some(current), Some(last)) => current > last,
            (Some(_), None) => true,
            _ => false,
        }
    }

    /// The newest modification time among the certs directory, the ECH
    /// configs directory and the files in each: any of them changing is a
    /// reason to rebuild the TLS config.
    fn combined_watched_mtime(certs_dir: &Path) -> Option<SystemTime> {
        newest_mtime(certs_dir).max(newest_mtime(Path::new(crate::ech_config::ECH_CONFIG_DIR)))
    }

    /// Update configuration (for hot-reload)
    pub fn update_config(
        &self,
        tls_config: &TlsConfig,
        pqc_config: &PqcConfig,
    ) -> anyhow::Result<()> {
        // Update stored configs
        *self.tls_config.write() = tls_config.clone();
        *self.pqc_config.write() = pqc_config.clone();

        // Re-check PQC availability
        let pqc_available = if pqc_config.enabled {
            Self::check_pqc_availability(pqc_config)
        } else {
            false
        };
        *self.pqc_available.write() = pqc_available;

        // Reload certificates with new config
        self.reload_certificates()
    }

    /// Whether the provider the listeners are built from holds a post-quantum
    /// group for `[pqc]` as configured: asked of the provider itself, which
    /// is what a handshake will be offered from.
    ///
    /// Also installs the process's default provider. Code that builds a
    /// rustls configuration without naming a provider (an HTTP client, a
    /// test) finds this one, whichever cryptography features its
    /// dependencies turned on.
    fn check_pqc_availability(pqc_config: &PqcConfig) -> bool {
        let _ = rustls_post_quantum::provider().install_default();
        let groups: Vec<_> = server_provider(true, pqc_config)
            .kx_groups
            .iter()
            .map(|group| group.name())
            .filter(|group| is_post_quantum_group(*group))
            .collect();
        if groups.is_empty() {
            warn!("[pqc] leaves the TLS provider no post-quantum group to offer");
        } else {
            info!("Post-quantum key exchange groups available: {groups:?}");
        }
        !groups.is_empty()
    }

    /// Create rustls server configuration using the shared SNI cert resolver.
    ///
    /// `applications` are the QUIC listener's application protocols by ALPN
    /// (`ProxyConfig::quic_applications`): a client that offers none of them
    /// is refused with no_application_protocol (RFC 9001 section 8.1).
    pub(crate) fn create_rustls_config_with_resolver(
        tls_config: &TlsConfig,
        pqc_config: &PqcConfig,
        pqc_available: bool,
        client_auth: ClientAuth,
        resolver: Arc<MultiDomainCertResolver>,
        applications: &[Vec<u8>],
    ) -> anyhow::Result<RustlsServerConfig> {
        // Groups, versions, client authentication and tickets come from the one
        // policy every rustls listener builds from -- see ServerTlsPolicy.
        //
        // The handshake agrees AES-256-GCM or ChaCha20 (`negotiable_aeads`);
        // QUIC's Initial packets take TLS_AES_128_GCM_SHA256 on their own
        // (`quic_server_config`, RFC 9001 section 5.2).
        let policy = ServerTlsPolicy::from_config(
            tls_config,
            pqc_config,
            pqc_config.enabled && pqc_available,
            client_auth,
        )?;
        info!(
            "TLS (QUIC/HTTP3) cipher suites: {} — named groups: {:?}",
            policy.provider.cipher_suites.len(),
            policy
                .provider
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>()
        );
        if policy.tls13_only() {
            info!("TLS min_version = 1.3 — disabling TLS 1.2");
        } else {
            info!("TLS min_version = 1.2 — allowing TLS 1.2 and 1.3");
        }

        let mut config = policy.builder()?.with_cert_resolver(resolver);
        // The protocols first: the resumption state is shared by them
        config.alpn_protocols = applications.to_vec();
        policy.apply_tickets(&mut config)?;
        policy.apply_group_tuples(&mut config);

        info!(
            "QUIC application protocols: {:?}",
            applications
                .iter()
                .map(|p| String::from_utf8_lossy(p))
                .collect::<Vec<_>>()
        );

        // Encrypted Client Hello (ECH) - optional, loaded from disk (rotated
        // by ech-keygen/ech-rotate.timer). Absent -> normal non-ECH TLS,
        // exactly as before this existed.
        config.ech = crate::ech_config::load();
        crate::cert_compression::apply(&mut config);

        // Configure 0-RTT (early data)
        // L-5: 0-RTT is a replay-attack risk. The proxy forwards early data to
        // backends without deduplication. Only enable on routes whose backends
        // are safe to receive replayed requests, and restrict to idempotent methods
        // via `tls.zero_rtt_safe_methods` (default: GET, HEAD only).
        if tls_config.enable_0rtt {
            // This configuration is the QUIC listener's, and RFC 9001 §4.6.1
            // allows exactly one non-zero value here: 0xffffffff, with QUIC's
            // own flow control bounding what is sent. It was 16384, the TCP
            // figure, and a client MUST treat any other value in a ticket as
            // PROTOCOL_VIOLATION -- so turning 0-RTT on would have failed every
            // resumption rather than enable one.
            //
            // Requests that arrive in 0-RTT are served before the handshake
            // completes and marked `x-tls-early-data`, which is what the route
            // gate's 425 answers are decided on.
            config.max_early_data_size = u32::MAX;
            warn!(
                "⚠️  0-RTT (early data) ENABLED — replay-attack risk. \
                 Safe HTTP methods: {:?}. \
                 Non-idempotent requests (POST/PUT/DELETE/PATCH) forwarded via 0-RTT \
                 may be delivered TWICE to backends with no indication. \
                 Ensure routes serving non-GET/HEAD traffic have `allow_0rtt = false` \
                 (the default). Set `tls.zero_rtt_safe_methods` if your backends \
                 implement idempotency-key deduplication.",
                tls_config.zero_rtt_safe_methods
            );
        } else {
            // Disable 0-RTT for security
            config.max_early_data_size = 0;
            info!("0-RTT disabled (secure default)");
        }

        // What the listener will choose from, as configured: the tuples, not a
        // fixed "X25519MLKEM768, NIST Level 3" written before the groups
        // followed [pqc] at all.
        if pqc_config.enabled && pqc_available {
            info!(
                "🛡️  Post-quantum key exchange active; group tuples, most preferred first: {:?}",
                config.kx_group_tuples
            );
        } else if pqc_config.enabled {
            warn!("PQC requested but not available - using classical key exchange");
        }

        Ok(config)
    }

    /// Load certificates from PEM file.
    // L-1: Uses rustls-pki-types PEM API (replaces unmaintained rustls-pemfile)
    fn load_certificates(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
        let file = File::open(path)
            .map_err(|e| anyhow::anyhow!("Failed to open certificate file {:?}: {}", path, e))?;
        let mut reader = BufReader::new(file);

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("Failed to parse certificates from {:?}: {}", path, e))?;

        if certs.is_empty() {
            return Err(anyhow::anyhow!("No certificates found in {:?}", path));
        }

        Ok(certs)
    }

    /// The CA that issues client certificates (`tls.ca_cert_path`).
    ///
    /// A listener that asks for client certificates verifies them against
    /// this and nothing else: there is no default set of issuers.
    fn load_client_ca(path: &Option<std::path::PathBuf>) -> anyhow::Result<rustls::RootCertStore> {
        let ca_path = path.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "client certificates are asked for but tls.ca_cert_path is not set. \
                 Provide the CA that issues them."
            )
        })?;
        let mut root_store = rustls::RootCertStore::empty();
        for cert in Self::load_certificates(ca_path)? {
            root_store
                .add(cert)
                .map_err(|e| anyhow::anyhow!("Failed to add CA certificate: {}", e))?;
        }
        info!("Loaded {} client CA certificates", root_store.len());
        Ok(root_store)
    }

    /// Get certificate information for admin API
    pub fn get_cert_info(&self) -> CertificateInfo {
        let tls_config = self.tls_config.read();
        let last_modified = *self.last_cert_modified.read();

        CertificateInfo {
            cert_path: tls_config.cert_path.to_string_lossy().to_string(),
            key_path: tls_config.key_path.to_string_lossy().to_string(),
            pqc_enabled: *self.pqc_available.read(),
            pqc_provider: self.pqc_config.read().provider,
            alpn_protocols: self
                .applications
                .iter()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect(),
            last_reloaded: last_modified
                .and_then(|t| jiff::Timestamp::try_from(t).ok())
                .map(|t| t.display_with_offset(jiff::tz::Offset::UTC).to_string()),
        }
    }
}

/// Certificate information for admin API
#[derive(Debug, Clone, serde::Serialize)]
pub struct CertificateInfo {
    pub cert_path: String,
    pub key_path: String,
    pub pqc_enabled: bool,
    pub pqc_provider: crate::config::PqcProvider,
    pub alpn_protocols: Vec<String>,
    pub last_reloaded: Option<String>,
}

// Note: PQC key exchange functionality is provided by pqc_tls::PqcKemAlgorithm
