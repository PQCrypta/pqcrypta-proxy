// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Startup verification of the cryptographic runtime.
//!
//! # Why this exists
//!
//! Until this module, the proxy announced "POST-QUANTUM CRYPTOGRAPHY ENABLED" on the
//! strength of shelling out to an `openssl` binary and reading its version and KEM
//! list. That subprocess is not the cryptography this proxy serves: inbound TLS is
//! terminated by rustls with the aws-lc-rs provider, and the ML-KEM hybrid group comes
//! from `rustls_post_quantum::provider()` linked into this executable. The banner could
//! therefore report PQC as enabled on a host where the serving stack offered none, or —
//! as measured on 2026-08-14 — report an OpenSSL version having no bearing on the
//! handshake, on three hosts that loaded three different libcryptos and all negotiated
//! X25519MLKEM768 regardless.
//!
//! An operator reading that banner is being told the security boundary they deployed.
//! Getting it from the wrong component is worse than printing nothing, because it
//! forecloses the question.
//!
//! # The rule
//!
//! **Assert the capability, never the configuration.** Every line this module reports
//! as `verified` is the observed result of a real TLS 1.3 handshake performed against
//! the proxy's own `ServerConfig` during startup. Anything that cannot be probed that
//! cheaply is labelled `configured` and is never allowed to masquerade as a measurement.
//!
//! The handshake runs entirely in memory — no socket, no port, no listener — so it is
//! deterministic, cannot be blocked by a firewall, cannot collide with a port already in
//! use, and costs a few milliseconds. It exercises the same `CryptoProvider`, the same
//! key exchange groups in the same preference order, and the same protocol-version
//! restriction that live traffic will use.

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use tracing::{error, info, warn};

/// The hostname used for the in-memory verification handshake.
///
/// `.invalid` is reserved by RFC 2606 and can never resolve, so this name cannot
/// collide with a real certificate or be mistaken for a deployment domain if it
/// appears in a log.
pub(crate) const VERIFY_SNI: &str = "startup-verify.invalid";

/// Whether a handshake on `group` was post-quantum: ML-KEM, in a hybrid or
/// alone, or one of the providers' key-encapsulation groups
/// ([`crate::tls::is_post_quantum_group_name`]).
///
/// This listed four hybrids and nothing else, written when no pure ML-KEM
/// group was offered. The listeners offer ML-KEM-1024 first now (CNSA 2.0's
/// choice), the verification handshake took it, and the banner reported
/// "FAILED — classical group" for a level-5 post-quantum exchange.
fn is_post_quantum(group: &str) -> bool {
    crate::tls::is_post_quantum_group_name(group)
}

/// What the runtime actually did, as opposed to what it was asked to do.
#[derive(Debug, Clone, Default)]
pub struct VerifiedRuntime {
    /// The key exchange group a real handshake selected.
    pub kx_group: Option<String>,
    /// Whether that group provides post-quantum security.
    pub is_post_quantum: bool,
    /// The protocol version a real handshake selected.
    pub tls_version: Option<String>,
    /// The cipher suite a real handshake selected.
    pub cipher_suite: Option<String>,
    /// Every group the provider offers, in the order it will offer them. Configured,
    /// not verified — only the first acceptable one is exercised by the handshake.
    pub offered_groups: Vec<String>,
    /// Why verification failed, when it did.
    pub error: Option<String>,
}

impl VerifiedRuntime {
    /// Whether the handshake completed at all.
    pub fn succeeded(&self) -> bool {
        self.error.is_none() && self.kx_group.is_some()
    }
}

/// Perform the verification handshake against the proxy's own server configuration.
///
/// Takes the live `ServerConfig` rather than rebuilding one, so the thing verified is
/// the thing that serves. The certificate resolver is the only part not exercised: the
/// client presents `VERIFY_SNI`, for which no real certificate exists, so a throwaway
/// self-signed pair is supplied through a dedicated config that shares the caller's
/// crypto provider and protocol versions.
pub fn verify_runtime(provider: Arc<CryptoProvider>, tls13_only: bool) -> VerifiedRuntime {
    let offered_groups = provider
        .kx_groups
        .iter()
        .map(|g| crate::tls::group_name(g.name()))
        .collect::<Vec<_>>();

    match run_handshake(provider, tls13_only) {
        Ok((group, version, suite)) => {
            let is_pq = is_post_quantum(&group);
            VerifiedRuntime {
                is_post_quantum: is_pq,
                kx_group: Some(group),
                tls_version: Some(version),
                cipher_suite: Some(suite),
                offered_groups,
                error: None,
            }
        }
        Err(e) => VerifiedRuntime {
            offered_groups,
            error: Some(format!("{e:#}")),
            ..Default::default()
        },
    }
}

/// Drive a complete TLS handshake between two in-memory endpoints.
///
/// Returns the negotiated (key exchange group, protocol version, cipher suite).
fn run_handshake(
    provider: Arc<CryptoProvider>,
    tls13_only: bool,
) -> Result<(String, String, String)> {
    let (cert, key) = self_signed_pair().context("generating the verification certificate")?;

    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12, &rustls::version::TLS13]
    };

    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .context("server: protocol versions rejected by the provider")?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .context("server: verification certificate rejected")?;

    // The client trusts exactly the throwaway certificate and nothing else, so this
    // cannot accidentally succeed against anything but its own counterpart.
    let mut roots = RootCertStore::empty();
    roots
        .add(cert)
        .context("client: could not trust the verification certificate")?;

    let client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("client: protocol versions rejected by the provider")?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let server_name = ServerName::try_from(VERIFY_SNI)?.to_owned();
    let mut client = ClientConnection::new(Arc::new(client_config), server_name)
        .context("client: connection setup")?;
    let mut server =
        ServerConnection::new(Arc::new(server_config)).context("server: connection setup")?;

    pump_handshake(&mut client, &mut server)?;

    let group = client
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .ok_or_else(|| anyhow!("handshake completed but reported no key exchange group"))?;
    let version = client
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let suite = client
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "unknown".to_string());

    Ok((group, version, suite))
}

/// Move a client and server through their handshake in memory: bytes from
/// whichever side wants to write, until neither is handshaking.
///
/// Shared by the startup verification and the TLS policy tests, so both drive a
/// handshake the same way.
pub(crate) fn pump_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<()> {
    // Pump bytes between the two until neither wants to send. Bounded so a provider bug
    // cannot spin startup forever: a TLS 1.3 handshake needs a handful of flights, and
    // anything beyond this is a malfunction rather than a slow negotiation.
    const MAX_FLIGHTS: usize = 16;
    let mut buf = Vec::with_capacity(16 * 1024);
    for _ in 0..MAX_FLIGHTS {
        let client_sent = if client.wants_write() {
            buf.clear();
            client.write_tls(&mut buf)?;
            server.read_tls(&mut buf.as_slice())?;
            server.process_new_packets()?;
            true
        } else {
            false
        };
        let server_sent = if server.wants_write() {
            buf.clear();
            server.write_tls(&mut buf)?;
            client.read_tls(&mut buf.as_slice())?;
            client.process_new_packets()?;
            true
        } else {
            false
        };
        let moved = client_sent || server_sent;

        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        if !moved {
            return Err(anyhow!(
                "handshake stalled: neither endpoint had data to send while both were \
                 still handshaking"
            ));
        }
    }

    if client.is_handshaking() {
        return Err(anyhow!(
            "handshake did not complete within {MAX_FLIGHTS} flights"
        ));
    }

    Ok(())
}

/// A throwaway certificate for the verification handshake.
///
/// Generated per start and never written to disk: it exists for the duration of one
/// in-memory handshake and is not an identity the proxy ever presents to a peer.
pub(crate) fn self_signed_pair() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec![VERIFY_SNI.to_string()])?;
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der())
        .map_err(|e| anyhow!("serialising the verification key: {e}"))?;
    Ok((der, key))
}

/// Where a reported fact came from.
///
/// Three states, not two. The distinction between "we made this happen and watched the
/// result" and "we read this out of the running process" and "someone typed this in a
/// file" is the entire value of the banner, and collapsing the middle case into either
/// neighbour loses real information: an observed libcrypto path is a fact about this
/// process, but nothing exercised it, so it cannot carry the weight of a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Something was made to happen and the outcome was measured.
    Verified,
    /// Read from the running process, but not exercised.
    Observed,
    /// Declared in configuration. Says nothing about what the process does.
    Configured,
}

impl Provenance {
    fn tag(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Observed => "OBSERVED",
            Self::Configured => "CONFIGURED",
        }
    }
}

/// One reported fact, with its provenance.
#[derive(Debug, Clone)]
pub struct Row {
    pub name: String,
    pub value: String,
    pub provenance: Provenance,
}

impl Row {
    pub fn verified(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            provenance: Provenance::Verified,
        }
    }
    pub fn observed(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            provenance: Provenance::Observed,
        }
    }
    pub fn configured(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            provenance: Provenance::Configured,
        }
    }
    pub fn flag(name: impl Into<String>, on: bool, p: Provenance) -> Self {
        Self {
            name: name.into(),
            value: if on { "ENABLED" } else { "disabled" }.to_string(),
            provenance: p,
        }
    }
}

/// A named group of rows.
pub struct Section {
    pub title: &'static str,
    pub rows: Vec<Row>,
}

/// Print the security runtime the operator actually deployed.
///
/// Sectioned, and every row carries its provenance. A reader must be able to tell at a
/// glance which claims were measured, which were merely read, and which were only
/// declared — those three have very different worth during an incident, and a banner
/// that blurs them is worse than no banner because it forecloses the question.
pub fn render_banner(sections: &[Section]) {
    let rule_of = |n: usize, v: usize| "─".repeat(n + v + 16);
    info!("");
    info!(
        "PQCrypta Proxy {} — Security Runtime Attestation",
        env!("CARGO_PKG_VERSION")
    );
    // Column widths are computed across every row of every section rather than fixed,
    // so the provenance tags line up in one column no matter how long a group list or
    // a library path turns out to be. A tag knocked out of alignment by one long value
    // is the difference between a table that can be skimmed and one that must be read.
    let name_w = sections
        .iter()
        .flat_map(|s| s.rows.iter())
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(20)
        .max(20);
    let value_w = sections
        .iter()
        .flat_map(|s| s.rows.iter())
        .map(|r| r.value.chars().count())
        .max()
        .unwrap_or(24)
        .max(24);

    let rule = rule_of(name_w, value_w);
    info!("{rule}");
    for section in sections {
        if section.rows.is_empty() {
            continue;
        }
        info!("{}", section.title);
        emit_rows(section, name_w, value_w);
        info!("{rule}");
    }
}

/// One section's rows on their own, after the banner: a probe that runs once
/// the process has started (the connection-rate limit, after its grace).
pub fn render_rows(section: &Section) {
    let name_w = section
        .rows
        .iter()
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(20)
        .max(20);
    let value_w = section
        .rows
        .iter()
        .map(|r| r.value.chars().count())
        .max()
        .unwrap_or(24)
        .max(24);
    info!("{}", section.title);
    emit_rows(section, name_w, value_w);
}

/// A section's rows, aligned to the widths given, as text and as fields.
fn emit_rows(section: &Section, name_w: usize, value_w: usize) {
    for row in &section.rows {
        // Warn rather than info for anything that failed verification, so the one
        // line that matters is not the same colour as the thirty that are fine.
        let text = format!(
            "  {:<name_w$} {:<value_w$} [{}]",
            row.name,
            row.value,
            row.provenance.tag()
        );
        // The aligned text is the message; the same facts also go out as
        // structured fields. Under the JSON log format the table is just a string
        // per line and `[VERIFIED]` is buried inside it, so a SIEM cannot assert
        // on any of it — which makes an artifact whose entire purpose is to attest
        // a security boundary unqueryable exactly where it would be relied on.
        // Emitting both costs nothing: the human reads the message, the collector
        // reads the fields.
        if row.provenance == Provenance::Verified && row.value.contains("FAILED") {
            warn!(
                attestation = true,
                section = %section.title,
                capability = %row.name,
                value = %row.value,
                provenance = %row.provenance.tag(),
                "{text}"
            );
        } else {
            info!(
                attestation = true,
                section = %section.title,
                capability = %row.name,
                value = %row.value,
                provenance = %row.provenance.tag(),
                "{text}"
            );
        }
    }
}

/// The explicit expected-versus-observed comparison for the key exchange.
///
/// Rendered separately from the row list because it is the one claim the whole feature
/// exists to make, and because a comparison reads as a comparison only when both sides
/// are on the page. An operator should not have to know that `X25519MLKEM768` is the
/// post-quantum one in order to read the result.
pub fn render_kx_verification(runtime: &VerifiedRuntime, expected_pq: bool) {
    let rule = "─".repeat(66);
    info!("PQC HANDSHAKE VERIFICATION");
    info!(
        "  {:<22} {}",
        "Expected",
        if expected_pq {
            "a post-quantum hybrid group"
        } else {
            "any group the provider prefers"
        }
    );
    match (&runtime.kx_group, &runtime.error) {
        (Some(group), _) => {
            info!("  {:<22} {}", "Observed", group);
            info!(
                "  {:<22} {}",
                "Method", "in-memory TLS 1.3 handshake, this provider"
            );
            if !expected_pq || runtime.is_post_quantum {
                info!("  {:<22} {}", "Status", "PASS");
            } else {
                warn!(
                    "  {:<22} {}",
                    "Status", "FAIL — negotiated group is not post-quantum"
                );
            }
        }
        (None, Some(err)) => {
            warn!("  {:<22} {}", "Observed", "handshake did not complete");
            warn!("  {:<22} {}", "Status", "FAIL");
            warn!("  {:<22} {}", "Reason", err);
        }
        (None, None) => {
            warn!("  {:<22} {}", "Observed", "not probed");
            warn!("  {:<22} {}", "Status", "UNKNOWN");
        }
    }
    info!("{rule}");
}

/// The dynamic cryptographic runtime: what this process actually mapped.
///
/// The `load-bearing` row says which TLS libcrypto terminates. With the `pqc`
/// feature and `pqc.enabled` the TCP listeners are OpenSSL's, built on the
/// libcrypto named here (OpenSSL 4.0.3 with liboqs on the nodes), and rustls
/// terminates QUIC and the ECH offers the TCP listener hands it; otherwise rustls
/// terminates everything and OpenSSL is auxiliary, which is said only when the
/// rustls verification handshake succeeded.
///
/// `openssl_terminates_tcp` is whether the TCP listeners are OpenSSL's (built with
/// `pqc` and `pqc.enabled`): then OpenSSL terminates TLS over TCP and rustls QUIC
/// (and the ECH offers the TCP listener hands it), and the post-bind probe of the
/// TCP port is what verifies OpenSSL's side.
pub fn dynamic_runtime_section(runtime: &VerifiedRuntime, openssl_terminates_tcp: bool) -> Section {
    let mut rows = Vec::new();
    match mapped_openssl() {
        Some(path) => {
            rows.push(Row::observed("libcrypto", path));
            if let Some(v) = openssl_version_string() {
                rows.push(Row::observed("version", v));
            }
            if openssl_terminates_tcp {
                rows.push(Row::configured("role", "terminates TLS over TCP"));
                rows.push(Row::configured(
                    "load-bearing for TLS",
                    "YES — TLS over TCP; rustls terminates QUIC and ECH",
                ));
            } else {
                rows.push(Row::observed("role", "auxiliary"));
                rows.push(Row {
                    name: "load-bearing for TLS".into(),
                    value: if runtime.succeeded() {
                        "NO — rustls terminates inbound TLS".into()
                    } else {
                        "UNKNOWN — TLS not verified this start".into()
                    },
                    provenance: if runtime.succeeded() {
                        Provenance::Verified
                    } else {
                        Provenance::Observed
                    },
                });
            }
        }
        None => {
            rows.push(Row::observed("libcrypto", "not mapped by this process"));
        }
    }
    Section {
        title: "DYNAMIC CRYPTO RUNTIME",
        rows,
    }
}

/// The OpenSSL version string, as the library this process loaded says it
/// (`OpenSSL_version(OPENSSL_VERSION)`), its name and version alone.
///
/// Asked of the loaded library rather than an `openssl` binary: the CLI on PATH is
/// frequently a different build from the library the process loaded, and reporting
/// one while using the other is how the previous banner came to describe a component
/// that had nothing to do with the handshake. It used to be scanned out of the mapped
/// file's bytes for "OpenSSL 3", which an OpenSSL 4 never matched.
#[cfg(feature = "pqc")]
pub(crate) fn openssl_version_string() -> Option<String> {
    let text = openssl::version::version();
    let named: Vec<&str> = text.split_whitespace().take(2).collect();
    (named.len() == 2).then(|| named.join(" "))
}

#[cfg(not(feature = "pqc"))]
pub(crate) fn openssl_version_string() -> Option<String> {
    None
}

/// Enforce `pqc_required` against what was actually measured.
///
/// Fails closed, and only on evidence. Three outcomes are refused: a verified handshake
/// that chose a classical group, a verification that could not be completed at all, and
/// a verification that was never attempted — because "we did not check" is not grounds
/// to claim a post-quantum boundary, and an operator who set `pqc_required = true` has
/// said they would rather not start than find out later.
pub fn enforce_pqc_policy(runtime: &VerifiedRuntime, pqc_required: bool) -> Result<()> {
    if !pqc_required {
        if runtime.succeeded() && !runtime.is_post_quantum {
            warn!(
                "Key exchange verified as {} — not post-quantum. pqc_required is false, \
                 so startup continues.",
                runtime.kx_group.as_deref().unwrap_or("unknown")
            );
        }
        return Ok(());
    }

    if let Some(err) = &runtime.error {
        error!("FATAL: pqc_required = true but the runtime could not be verified.");
        return Err(anyhow!(
            "PQC required, but the startup verification handshake failed: {err}"
        ));
    }

    match &runtime.kx_group {
        Some(group) if runtime.is_post_quantum => {
            info!("PQC policy satisfied: {group} verified by startup handshake");
            Ok(())
        }
        Some(group) => {
            error!("FATAL: pqc_required = true but the active provider negotiated {group}.");
            Err(anyhow!(
                "PQC required, but the verification handshake negotiated {group}, which \
                 provides no post-quantum security. Offered groups were: {}",
                runtime.offered_groups.join(", ")
            ))
        }
        None => Err(anyhow!(
            "PQC required, but no verification result is available"
        )),
    }
}

/// The OpenSSL this process actually mapped, read from its own memory map.
///
/// `ldd` answers for the caller's environment, not the service's — a distinction that
/// produced a wrong conclusion about this very proxy on 2026-08-14. `/proc/self/maps`
/// is the only source that describes the running process.
#[cfg(target_os = "linux")]
pub fn mapped_openssl() -> Option<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines()
        .filter_map(|l| l.split_whitespace().last())
        .find(|p| p.contains("libcrypto.so"))
        .map(|p| p.to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn mapped_openssl() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> Arc<CryptoProvider> {
        let mut p = rustls_post_quantum::provider();
        p.kx_groups.sort_by_key(|g| match g.name() {
            rustls::NamedGroup::X25519MLKEM768 => 0u8,
            rustls::NamedGroup::secp384r1 => 1,
            _ => 2,
        });
        Arc::new(p)
    }

    /// The whole point: a real handshake, and the group it chose.
    #[test]
    fn verification_handshake_completes_and_reports_a_group() {
        let r = verify_runtime(provider(), true);
        assert!(r.succeeded(), "handshake failed: {:?}", r.error);
        assert_eq!(r.tls_version.as_deref(), Some("TLSv1_3"));
        assert!(
            r.kx_group.is_some(),
            "a completed handshake must report its key exchange group"
        );
    }

    /// With X25519MLKEM768 first in the provider's preference order, a handshake
    /// between two endpoints that both use that provider must select it. If this
    /// fails, the proxy is not doing post-quantum key exchange no matter what any
    /// configuration file says.
    #[test]
    fn preferred_group_is_post_quantum_when_the_provider_offers_it() {
        let r = verify_runtime(provider(), true);
        assert!(r.succeeded(), "handshake failed: {:?}", r.error);
        assert!(
            r.is_post_quantum,
            "expected a post-quantum group, negotiated {:?}",
            r.kx_group
        );
    }

    /// The regression this whole mechanism exists to catch: a provider that no longer
    /// offers a post-quantum group.
    ///
    /// Nobody edits a config to cause this. It arrives when a dependency changes its
    /// default backend, or a build flag is dropped, or a vendored fork is rebased —
    /// the configuration still says `enabled = true` and the handshake quietly
    /// negotiates X25519. Asserting on a capability table would not notice, because
    /// the table would still list ML-KEM as supported by the crate. Only running the
    /// handshake and reading what came back does.
    ///
    /// Built by stripping the hybrids out of the real provider, so this exercises the
    /// same code path a degraded deployment would, end to end.
    #[test]
    fn a_provider_without_hybrids_is_detected_and_refused() {
        let mut classical = rustls_post_quantum::provider();
        classical
            .kx_groups
            .retain(|g| !is_post_quantum(&format!("{:?}", g.name())));
        assert!(
            !classical.kx_groups.is_empty(),
            "test needs at least one classical group to negotiate"
        );

        let r = verify_runtime(Arc::new(classical), true);
        assert!(
            r.succeeded(),
            "the handshake itself must still succeed — the point is that it succeeds \
             with the wrong group, which is exactly why config inspection misses it"
        );
        assert!(
            !r.is_post_quantum,
            "a provider with no hybrids must not report post-quantum, got {:?}",
            r.kx_group
        );
        assert!(
            enforce_pqc_policy(&r, true).is_err(),
            "pqc_required must refuse to start when the verified group is classical"
        );
        assert!(
            enforce_pqc_policy(&r, false).is_ok(),
            "without pqc_required the same host must still be allowed to start"
        );
    }

    /// A post-quantum exchange counts, hybrid or pure ML-KEM; a classical group
    /// must never satisfy the policy, and a misspelling must not either.
    #[test]
    fn post_quantum_groups_and_only_they_count() {
        assert!(is_post_quantum("X25519MLKEM768"));
        assert!(is_post_quantum("x25519mlkem768"));
        assert!(is_post_quantum(" SecP256r1MLKEM768 "));
        assert!(is_post_quantum("MLKEM1024"));
        assert!(!is_post_quantum("X25519MLKEM"));
        assert!(!is_post_quantum("X25519"));
        assert!(!is_post_quantum("secp384r1"));
        assert!(!is_post_quantum("MLKEM"));
        assert!(!is_post_quantum(""));
    }

    /// `pqc_required` must refuse to start on a classical group, on a failed
    /// verification, and on no verification at all — never on the absence of evidence
    /// interpreted favourably.
    #[test]
    fn pqc_required_fails_closed_on_every_negative_outcome() {
        let classical = VerifiedRuntime {
            kx_group: Some("secp384r1".into()),
            is_post_quantum: false,
            ..Default::default()
        };
        assert!(enforce_pqc_policy(&classical, true).is_err());
        assert!(enforce_pqc_policy(&classical, false).is_ok());

        let failed = VerifiedRuntime {
            error: Some("provider exploded".into()),
            ..Default::default()
        };
        assert!(enforce_pqc_policy(&failed, true).is_err());
        assert!(enforce_pqc_policy(&failed, false).is_ok());

        let never_ran = VerifiedRuntime::default();
        assert!(enforce_pqc_policy(&never_ran, true).is_err());

        let good = VerifiedRuntime {
            kx_group: Some("X25519MLKEM768".into()),
            is_post_quantum: true,
            ..Default::default()
        };
        assert!(enforce_pqc_policy(&good, true).is_ok());
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Post-bind probes
// ═════════════════════════════════════════════════════════════════════════════

/// Probe the *listener that is actually bound*, not just the provider it was built
/// from.
///
/// The in-memory handshake proves the crypto provider negotiates a post-quantum group.
/// It cannot prove that the socket an operator's clients will reach was built from that
/// provider — a listener assembled down a different code path, or handed a different
/// config, would still pass. This closes that gap by completing a real TLS handshake
/// over a real TCP connection to the bound port.
///
/// # Why this probe sends no HTTP request
///
/// It stops at the TLS handshake deliberately. Issuing a request would run the WAF, the
/// rate limiter, the access log and the metrics counters against the proxy's own
/// address, and this host runs a fail2ban jail over that access log. A startup
/// self-test that contributes to a ban decision, consumes a rate-limit budget, or
/// writes 4xx lines that later read as an attack is worse than no self-test. Anything
/// that needs a request — WAF blocking, mTLS rejection, rate-limit thresholds — needs
/// a probe identity the defences can exempt, and that exemption is a bypass primitive
/// which has to be designed rather than improvised.
pub fn probe_bound_listener(
    addr: std::net::SocketAddr,
    sni: &str,
    provider: Arc<CryptoProvider>,
    tls13_only: bool,
    proxy_trusted: &[ipnet::IpNet],
) -> VerifiedRuntime {
    let offered_groups = provider
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect::<Vec<_>>();

    match connect_and_read_params(addr, sni, provider, tls13_only, proxy_trusted) {
        Ok((group, version, suite)) => VerifiedRuntime {
            is_post_quantum: is_post_quantum(&group),
            kx_group: Some(group),
            tls_version: Some(version),
            cipher_suite: Some(suite),
            offered_groups,
            error: None,
        },
        Err(e) => VerifiedRuntime {
            offered_groups,
            error: Some(format!("{e:#}")),
            ..Default::default()
        },
    }
}

/// A probe client's connection to the bound listener at `addr`, named
/// `sni`, its TLS not begun: retried while the listener comes up. A wildcard
/// route host (`*.example.com`) is probed as one name it covers, which a
/// client can ask for, where the wildcard itself is no server name at all.
///
/// Where the probe's own address is one the listener reads a PROXY header
/// from (`server.proxy_protocol_trusted`), the connection opens with a PROXY
/// v2 LOCAL header, the form a load balancer's own health check takes: the
/// listener refuses a connection from a trusted address that brings no
/// header, and LOCAL names no client, so the probe is the listener's peer as
/// it is.
fn probe_client(
    addr: std::net::SocketAddr,
    sni: &str,
    provider: Arc<CryptoProvider>,
    tls13_only: bool,
    proxy_trusted: &[ipnet::IpNet],
) -> Result<(ClientConnection, std::net::TcpStream)> {
    use std::net::TcpStream;
    use std::time::Duration;

    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12, &rustls::version::TLS13]
    };

    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("probe client: protocol versions rejected")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ProbeVerifier))
        .with_no_client_auth();

    let sni = match sni.strip_prefix("*.") {
        Some(covered) => format!("startup-probe.{covered}"),
        None => sni.to_string(),
    };
    let server_name = ServerName::try_from(sni)?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .context("probe client: connection setup")?;

    // Short and absolute: this runs on the startup path, and a listener that cannot
    // complete a loopback handshake in two seconds has already failed the test.
    let timeout = Duration::from_secs(2);

    // Retry, because `tokio::spawn` returns before the task it spawned has bound. The
    // first version of this probe fired immediately after the listeners were spawned
    // and reported "Connection refused" against a proxy that was in fact about to
    // serve perfectly — a self-test that cries wolf is worse than none, because the
    // next person to see it will start ignoring the section.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let sock = loop {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => break s,
            Err(e) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(150));
                let _ = e;
            }
            Err(e) => {
                return Err(anyhow!(
                    "connecting to the bound listener at {addr}: {e} (still refusing after 5s \
                     — the listener did not come up)"
                ))
            }
        }
    };
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let from = sock.local_addr()?.ip();
    if proxy_trusted.iter().any(|net| net.contains(&from)) {
        use std::io::Write as _;
        (&sock)
            .write_all(&crate::http_listener::proxy_protocol::V2_LOCAL)
            .context("probe: the PROXY header")?;
    }
    Ok((conn, sock))
}

fn connect_and_read_params(
    addr: std::net::SocketAddr,
    sni: &str,
    provider: Arc<CryptoProvider>,
    tls13_only: bool,
    proxy_trusted: &[ipnet::IpNet],
) -> Result<(String, String, String)> {
    use std::io::Write;

    let (mut conn, mut sock) = probe_client(addr, sni, provider, tls13_only, proxy_trusted)?;
    while conn.is_handshaking() {
        if conn.wants_write() {
            conn.write_tls(&mut sock).context("probe: write")?;
            sock.flush().ok();
        }
        if conn.is_handshaking() && conn.wants_read() {
            let n = conn.read_tls(&mut sock).context("probe: read")?;
            if n == 0 {
                return Err(anyhow!(
                    "listener closed the connection during the handshake"
                ));
            }
            conn.process_new_packets()
                .context("probe: handshake rejected by the listener")?;
        }
    }

    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .ok_or_else(|| anyhow!("listener completed a handshake but reported no group"))?;
    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".into());
    let suite = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "unknown".into());

    // Close cleanly so the listener does not log an aborted connection for what was a
    // successful test.
    conn.send_close_notify();
    if conn.wants_write() {
        let _ = conn.write_tls(&mut sock);
    }

    Ok((group, version, suite))
}

/// Accepts any certificate, for probing this process's own listener over loopback.
///
/// This probe asks "what cryptographic parameters did my own socket negotiate", not
/// "is this peer who it claims to be". Identity is not in question: the connection is
/// to 127.0.0.1, to a port this process just bound, and nothing is sent over it. Full
/// verification would instead make the probe fail on any host whose certificate is
/// self-signed or issued for a name that does not resolve to loopback — turning a
/// working PQC listener into a reported failure, which is the opposite of the point.
///
/// It is confined to this module, used only by [`probe_bound_listener`], and must
/// never be reachable from configuration. If a future caller wants it for a
/// non-loopback address, that caller is wrong.
#[derive(Debug)]
struct ProbeVerifier;

impl rustls::client::danger::ServerCertVerifier for ProbeVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // Our provider rather than the process default, which nothing
        // guarantees is installed; with none, this probe offered no schemes
        // and every handshake it attempted failed.
        crate::tls::build_pqc_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Turn a post-bind probe result into attestation rows.
pub fn bound_listener_section(probe: &VerifiedRuntime, addr: std::net::SocketAddr) -> Section {
    let mut rows = vec![Row::observed("Probed endpoint", addr.to_string())];
    match (&probe.kx_group, &probe.error) {
        (Some(group), _) => {
            rows.push(Row::verified("Listener reachable", "yes"));
            rows.push(Row::verified("Listener group", group.clone()));
            rows.push(Row {
                name: "Listener PQC".into(),
                value: if probe.is_post_quantum {
                    "PASS".into()
                } else {
                    "FAILED — classical group".into()
                },
                provenance: Provenance::Verified,
            });
            if let Some(v) = &probe.tls_version {
                rows.push(Row::verified("Listener TLS version", v.clone()));
            }
        }
        (None, Some(err)) => {
            rows.push(Row {
                name: "Listener reachable".into(),
                value: "FAILED".into(),
                provenance: Provenance::Verified,
            });
            rows.push(Row::observed("Probe error", err.clone()));
        }
        (None, None) => rows.push(Row::observed("Listener probe", "not attempted")),
    }
    Section {
        title: "BOUND TLS LISTENER (post-bind probe)",
        rows,
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Enforcement probes: WAF, mTLS, rate limiting
// ═════════════════════════════════════════════════════════════════════════════

/// The source address every enforcement probe presents.
///
/// RFC 5737 TEST-NET-1, reserved for documentation and guaranteed never to appear as a
/// real client. This choice is the whole safety argument for these probes, and it
/// replaces the header-token exemption that seemed obvious at first:
///
/// * **No exemption exists, so no bypass primitive exists.** The rules run against the
///   probe exactly as they run against an attacker — there is no branch in the
///   enforcement path that a leaked token could take. A mechanism that lets a request
///   skip the WAF is a liability forever; not needing one is free.
/// * **Side effects land somewhere harmless.** These rules deliberately mutate state —
///   `evaluate` adds to the blocklist and increments suspicious-pattern counters, which
///   is part of the decision, not the rendering. Pointing that at 192.0.2.x means a
///   blocklist entry no client can ever collide with, and a rate-limit bucket that is
///   nobody's budget.
/// * **It is the only address that works at all.** `is_trusted_ip()` short-circuits
///   `evaluate()` to `Allow` for loopback, so a probe from 127.0.0.1 would sail through
///   every rule and report "the WAF did not block" — a false failure that would have
///   made the header-token design test precisely nothing.
///
/// Nothing is sent over a network for these, so there is no access-log line and no
/// fail2ban input either.
const PROBE_SOURCE_WAF: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
const PROBE_SOURCE_RATELIMIT: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));

/// Whether `ip` is one of the addresses the startup probes act as: what the
/// rules do to them (a WAF block, a rate-limit block) is the probe's own
/// doing, and the audit log says so.
pub fn is_probe_source(ip: &str) -> bool {
    [
        PROBE_SOURCE_WAF,
        PROBE_SOURCE_RATELIMIT,
        PROBE_SOURCE_REQRATE,
    ]
    .iter()
    .any(|source| source.to_string() == ip)
}

/// Remove what the probes left in the live security state (blocks, counters,
/// rate buckets on their own addresses), once they have measured.
pub fn forget_probes(engine: &crate::security::SecurityState) {
    for source in [
        PROBE_SOURCE_WAF,
        PROBE_SOURCE_RATELIMIT,
        PROBE_SOURCE_REQRATE,
    ] {
        engine.forget(source);
    }
}

/// The outcome of probing one enforcement control.
#[derive(Debug)]
pub enum ProbeOutcome {
    /// The control ran and did what it is configured to do.
    Enforced(String),
    /// The control ran and did not enforce. This is a finding.
    NotEnforced(String),
    /// The control is switched off in configuration. Not a failure.
    NotConfigured,
    /// The probe itself could not run.
    Inconclusive(String),
    /// The control is not in force yet, by design, and is probed once it is:
    /// the result is its own line, later.
    Deferred(String),
}

impl ProbeOutcome {
    fn row(self, name: &str) -> Row {
        match self {
            Self::Enforced(detail) => Row::verified(name, format!("ENFORCED — {detail}")),
            Self::NotEnforced(detail) => Row {
                name: name.into(),
                value: format!("FAILED — {detail}"),
                provenance: Provenance::Verified,
            },
            Self::NotConfigured => Row::configured(name, "not configured"),
            Self::Inconclusive(why) => Row::observed(name, format!("inconclusive — {why}")),
            Self::Deferred(why) => Row::observed(name, format!("deferred — {why}")),
        }
    }
}

/// A request the WAF should have no reason to object to.
///
/// It names its host, as every HTTP/1.1 request must: without one CRS's
/// 920280 ("Request Missing a Host Header") refused the control on every
/// node that runs CRS, and the banner read "inconclusive" from the day CRS
/// was turned on.
///
/// The first version of these probes sent an empty header map, and every request —
/// including a bare `GET /` — came back `WafBlock`, because this WAF rejects requests
/// with no User-Agent. That made the WAF probe pass for entirely the wrong reason: it
/// was not detecting the attack payloads at all, it was rejecting the absence of a
/// header, and it would have reported ENFORCED against a ruleset that could not spot a
/// single injection.
fn probe_headers() -> http::HeaderMap {
    let mut h = http::HeaderMap::new();
    h.insert(
        http::header::USER_AGENT,
        http::HeaderValue::from_static(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/140.0 Safari/537.36",
        ),
    );
    h.insert(http::header::ACCEPT, http::HeaderValue::from_static("*/*"));
    h.insert(
        http::header::HOST,
        http::HeaderValue::from_static("localhost"),
    );
    h
}

/// Does the WAF actually block an attack, or does it block everything?
///
/// A probe that only sends attacks cannot tell those two apart, and this one could not:
/// its attacks were blocked, but so was a benign request, so the "2/2 patterns blocked"
/// it reported was evidence of nothing. The differential is the whole test — a control
/// request that must be allowed, then attacks that must not be, with the same headers
/// and the same source. Only the difference between the two is attributable to attack
/// detection.
///
/// Returns `Inconclusive` rather than a verdict when the control is refused, because at
/// that point the probe genuinely cannot separate a working ruleset from a blanket deny,
/// and saying so is more useful than guessing.
pub fn probe_waf(
    config: &crate::config::ProxyConfig,
    engine: &crate::security::SecurityState,
) -> ProbeOutcome {
    use crate::security::{RequestPolicy, SecurityDecision, SecurityRequestView};

    if !config.waf.enabled {
        return ProbeOutcome::NotConfigured;
    }

    let headers = probe_headers();
    let policy = RequestPolicy::default();
    let view = |path: &'static str, query: &'static str| SecurityRequestView {
        ip: PROBE_SOURCE_WAF,
        peer_port: None,
        method: "GET",
        path,
        query,
        headers: &headers,
        body: None,
        version: None,
        authority: None,
        raw_path: None,
    };

    // Control first, and before any attack has had the chance to get this source
    // blocklisted — the order matters, because an auto-block triggered by the attacks
    // would make the control fail for a reason that has nothing to do with the control.
    match engine.evaluate(&view("/", ""), &policy) {
        SecurityDecision::Allow => {}
        other => {
            return ProbeOutcome::Inconclusive(format!(
                "control request was refused ({other:?}) — cannot distinguish attack \
                 detection from a blanket deny"
            ))
        }
    }

    let cases: &[(&str, &str, &str)] = &[
        ("path traversal", "/../../../../etc/passwd", ""),
        ("sql injection", "/search", "q=1%27%20OR%20%271%27%3D%271"),
    ];

    let mut blocked = Vec::new();
    let mut allowed = Vec::new();
    for (label, path, query) in cases {
        match engine.evaluate(&view(path, query), &policy) {
            SecurityDecision::Allow => allowed.push(label.to_string()),
            SecurityDecision::WafBlock { rule } => blocked.push(format!("{label} ({rule})")),
            other => blocked.push(format!("{label} ({other:?})")),
        }
    }

    match (blocked.len(), allowed.len()) {
        (n, 0) if n > 0 => {
            ProbeOutcome::Enforced(format!("control allowed, {n}/{n} attacks blocked"))
        }
        (0, _) => ProbeOutcome::NotEnforced(
            "control allowed but no attack pattern was blocked".to_string(),
        ),
        (b, a) => ProbeOutcome::NotEnforced(format!(
            "blocked {b}, allowed {a} ({}) — partial coverage",
            allowed.join(", ")
        )),
    }
}

/// A third synthetic source, so the request-limiter probe starts from a clean bucket
/// rather than one the connection-limiter probe has already drained.
const PROBE_SOURCE_REQRATE: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 3));

/// Do the rate limiters actually deny past their thresholds — both of them?
///
/// Returns `(connection, request)`, because they are two controls and a single verdict
/// cannot describe them.
///
/// Probing only through `evaluate()` tests whichever threshold is lower and leaves the
/// other unverified. Reporting a single "rate limiting: ENFORCED" would let an
/// unreachable limiter stand — and one did: `connection_rate_exceeded()` used to count
/// every request, so the request limiter could never be reached through `evaluate()`.
///
/// So the connection limiter is probed through `evaluate()` with a new source port on
/// every attempt (each attempt is a new connection), and the request limiter is
/// exercised directly, through the same per-IP governor bucket `evaluate()` consults,
/// on a source of its own.
pub async fn probe_rate_limits(
    config: &crate::config::ProxyConfig,
    engine: &crate::security::SecurityState,
) -> (ProbeOutcome, ProbeOutcome) {
    if !config.rate_limiting.enabled {
        return (ProbeOutcome::NotConfigured, ProbeOutcome::NotConfigured);
    }

    // ── Connection limiter, through the full decision path ───────────────────
    //
    // Not while the startup grace holds it off: every connection would pass, by
    // design, and the probe would report the limit as not enforced. Until
    // 0.17.1 it did, at every start. It is probed when the grace ends
    // (`probe_connection_rate_after_grace`), against the same live engine.
    let connection = match engine.connection_rate_grace_remaining() {
        Some(left) => ProbeOutcome::Deferred(format!(
            "the startup grace holds it off for {} s more; probed when it ends",
            left.as_secs_f64().ceil()
        )),
        None => probe_connection_rate(&config.rate_limiting, engine),
    };

    // ── Request limiter, exercised directly ──────────────────────────────────
    //
    // Same per-IP governor bucket `evaluate()` checks, reached without going through
    // the connection limiter that would otherwise answer first. Its own source, so the
    // bucket is untouched.
    let rps = config.rate_limiting.requests_per_second;
    let req_ceiling = config
        .rate_limiting
        .burst_size
        .saturating_add(rps)
        .saturating_add(50)
        .clamp(10, 5000);
    let bucket = engine.get_ip_rate_limiter(PROBE_SOURCE_REQRATE);
    let mut request = ProbeOutcome::NotEnforced(format!(
        "{req_ceiling} consecutive checks against one bucket were all allowed"
    ));
    for attempt in 1..=req_ceiling {
        if bucket.check().is_err() {
            request = ProbeOutcome::Enforced(format!(
                "request rate denied at {attempt} (limit {rps}/s, burst {})",
                config.rate_limiting.burst_size
            ));
            break;
        }
    }

    (connection, request)
}

/// The connection limiter, through the full decision path: a new source port
/// on every attempt, each attempt a new connection, until it denies one.
fn probe_connection_rate(
    rate: &crate::config::RateLimitConfig,
    engine: &crate::security::SecurityState,
) -> ProbeOutcome {
    use crate::security::{RequestPolicy, SecurityDecision, SecurityRequestView};

    if !rate.connection_rate_limit {
        return ProbeOutcome::NotConfigured;
    }
    let headers = probe_headers();
    let policy = RequestPolicy::default();
    let conn_ceiling = rate
        .connections_per_second
        .saturating_mul(3)
        .clamp(10, 2000);
    let mut connection = ProbeOutcome::NotEnforced(format!(
        "{conn_ceiling} consecutive connections from one source were all allowed"
    ));
    for attempt in 1..=conn_ceiling {
        let view = SecurityRequestView {
            ip: PROBE_SOURCE_RATELIMIT,
            peer_port: u16::try_from(attempt).ok(),
            method: "GET",
            path: "/",
            query: "",
            headers: &headers,
            body: None,
            version: None,
            authority: None,
            raw_path: None,
        };
        match engine.evaluate(&view, &policy) {
            SecurityDecision::RateLimited { limit, kind, .. } => {
                connection = ProbeOutcome::Enforced(format!(
                    "{} denied at connection {attempt} (limit {limit}/s)",
                    kind.as_str()
                ));
                break;
            }
            SecurityDecision::Allow => continue,
            other => {
                connection = ProbeOutcome::Inconclusive(format!(
                    "request {attempt} denied by another control ({other:?})"
                ));
                break;
            }
        }
    }
    connection
}

/// The connection-rate limit's probe, once the startup grace has ended.
///
/// Against the live engine, from its own TEST-NET-1 source, whose traces it
/// removes after, and reported as its own attestation line. Run in a task of
/// its own, so nothing waits for it.
pub async fn probe_connection_rate_after_grace(
    rate: crate::config::RateLimitConfig,
    engine: crate::security::SecurityState,
) {
    if !rate.enabled {
        return;
    }
    if let Some(left) = engine.connection_rate_grace_remaining() {
        tokio::time::sleep(left + std::time::Duration::from_millis(100)).await;
    }
    let outcome = probe_connection_rate(&rate, &engine);
    engine.forget(PROBE_SOURCE_RATELIMIT);
    render_rows(&Section {
        title: "ENFORCEMENT, after the startup grace (TEST-NET-1 source, no network I/O)",
        rows: vec![outcome.row("Connection rate limit")],
    });
}

/// Is mutual TLS actually required, or only written down?
///
/// Reported from configuration when it is off, because "off" is a deliberate state and
/// not a failure. When it is on, the honest test is a handshake without a client
/// certificate against the bound listener — which is a TLS-layer rejection and involves
/// no HTTP request, no WAF, no rate limiter and no access log.
pub fn probe_mtls(
    require_client_cert: bool,
    addr: std::net::SocketAddr,
    sni: &str,
    provider: Arc<CryptoProvider>,
    tls13_only: bool,
    proxy_trusted: &[ipnet::IpNet],
) -> ProbeOutcome {
    if !require_client_cert {
        return ProbeOutcome::NotConfigured;
    }
    // A probe client offers no client certificate, so a listener that demands one must
    // refuse it: its verdict is read after the client's last flight (the
    // empty Certificate), which in TLS 1.3 follows the end of the client's
    // handshake. A probe that cannot reach or name the listener is
    // inconclusive.
    let (mut conn, mut sock) = match probe_client(addr, sni, provider, tls13_only, proxy_trusted) {
        Ok(pair) => pair,
        Err(e) => {
            return ProbeOutcome::Inconclusive(format!(
                "the probe could not reach the listener: {}",
                e.to_string().lines().next().unwrap_or("no connection")
            ))
        }
    };
    match mtls_verdict(&mut conn, &mut sock) {
        Ok(MtlsVerdict::Refused(why)) => ProbeOutcome::Enforced(format!(
            "a handshake without a client certificate was refused ({why})"
        )),
        Ok(MtlsVerdict::Accepted) => ProbeOutcome::NotEnforced(
            "a handshake without a client certificate was accepted".to_string(),
        ),
        Err(e) => ProbeOutcome::Inconclusive(format!("the probe failed: {e}")),
    }
}

/// What a listener made of a client without a certificate.
enum MtlsVerdict {
    /// An alert, or the connection closed
    Refused(String),
    /// The exchange went on, and nothing refused it in the time a refusal
    /// takes
    Accepted,
}

/// Run the handshake on `conn` over `sock` and write the client's whole
/// flight, then wait for the listener's verdict.
fn mtls_verdict(
    conn: &mut ClientConnection,
    sock: &mut std::net::TcpStream,
) -> Result<MtlsVerdict> {
    use std::io::Write;
    use std::time::Duration;

    let refused = |e: &rustls::Error| MtlsVerdict::Refused(e.to_string());
    let mut reads_after_handshake = 0;
    loop {
        while conn.wants_write() {
            conn.write_tls(sock).context("probe: write")?;
            sock.flush().ok();
        }
        if !conn.is_handshaking() {
            if reads_after_handshake == 0 {
                // A refusal takes a round trip after the client's flight:
                // waited for this long, its absence is an acceptance
                sock.set_read_timeout(Some(Duration::from_secs(1)))?;
            }
            reads_after_handshake += 1;
            if reads_after_handshake > 8 {
                return Ok(MtlsVerdict::Accepted);
            }
        }
        match conn.read_tls(sock) {
            Ok(0) => {
                return Ok(MtlsVerdict::Refused(
                    "the listener closed the connection".into(),
                ))
            }
            Ok(_) => {
                if let Err(e) = conn.process_new_packets() {
                    return Ok(refused(&e));
                }
            }
            Err(e)
                if !conn.is_handshaking()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
            {
                return Ok(MtlsVerdict::Accepted)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Ok(MtlsVerdict::Refused(format!(
                    "the connection was reset ({e})"
                )))
            }
            Err(e) => return Err(anyhow!("probe: read: {e}")),
        }
    }
}

/// Assemble the enforcement section.
pub fn enforcement_section(
    waf: ProbeOutcome,
    conn_rate: ProbeOutcome,
    req_rate: ProbeOutcome,
    mtls: ProbeOutcome,
) -> Section {
    Section {
        title: "ENFORCEMENT (probed against TEST-NET-1 sources, no network I/O)",
        rows: vec![
            waf.row("WAF blocking"),
            conn_rate.row("Connection rate limit"),
            req_rate.row("Request rate limit"),
            mtls.row("mTLS"),
        ],
    }
}

#[cfg(test)]
mod rate_probe_tests {
    use super::*;
    use std::time::Duration;

    fn limited() -> crate::config::ProxyConfig {
        let mut config = crate::config::ProxyConfig::default();
        config.rate_limiting.enabled = true;
        config.rate_limiting.connection_rate_limit = true;
        config.rate_limiting.connections_per_second = 50;
        config
    }

    /// Inside the startup grace the connection limiter passes everything, by
    /// design: the probe defers rather than report it not enforced, as it did
    /// at every start until 0.17.1.
    #[tokio::test]
    async fn the_connection_probe_waits_for_the_startup_grace() {
        let config = limited();
        let engine = crate::security::SecurityState::new(&config)
            .with_startup_grace(Duration::from_secs(60));
        let (connection, request) = probe_rate_limits(&config, &engine).await;
        assert!(
            matches!(connection, ProbeOutcome::Deferred(_)),
            "{connection:?}"
        );
        assert!(matches!(request, ProbeOutcome::Enforced(_)), "{request:?}");
    }

    #[tokio::test]
    async fn after_the_grace_the_connection_limit_is_probed_and_enforced() {
        let config = limited();
        let engine =
            crate::security::SecurityState::new(&config).with_startup_grace(Duration::ZERO);
        assert!(engine.connection_rate_grace_remaining().is_none());
        let (connection, _) = probe_rate_limits(&config, &engine).await;
        assert!(
            matches!(connection, ProbeOutcome::Enforced(_)),
            "{connection:?}"
        );
    }

    #[tokio::test]
    async fn a_connection_limit_switched_off_is_not_configured() {
        let mut config = limited();
        config.rate_limiting.connection_rate_limit = false;
        let engine = crate::security::SecurityState::new(&config);
        let (connection, _) = probe_rate_limits(&config, &engine).await;
        assert!(
            matches!(connection, ProbeOutcome::NotConfigured),
            "{connection:?}"
        );
    }
}

#[cfg(test)]
mod mtls_probe_tests {
    use super::*;

    /// A TLS 1.3 listener on loopback that asks every client for a
    /// certificate (`require`) or none, served for one connection
    fn listener(require: bool) -> std::net::SocketAddr {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap();
        let builder = if require {
            let ca = rcgen::generate_simple_self_signed(vec!["client-ca".to_string()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.cert.der().clone()).unwrap();
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .unwrap(),
            )
        } else {
            builder.with_no_client_auth()
        };
        let config = Arc::new(
            builder
                .with_single_cert(
                    vec![server.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(
                            server.signing_key.serialize_der(),
                        ),
                    ),
                )
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            // Serve until the client goes or the handshake is refused
            while conn.complete_io(&mut sock).is_ok() {
                if !conn.is_handshaking() {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    break;
                }
            }
        });
        addr
    }

    /// Enforced mTLS reads as enforced (the refusal comes after the end of
    /// the client's TLS 1.3 handshake), none as not enforced, and a
    /// listener the probe cannot reach as inconclusive
    #[test]
    fn the_mtls_probe_reads_the_listeners_verdict() {
        let provider = || Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let enforced = probe_mtls(true, listener(true), "localhost", provider(), true, &[]);
        assert!(
            matches!(enforced, ProbeOutcome::Enforced(_)),
            "{enforced:?}"
        );
        let open = probe_mtls(true, listener(false), "localhost", provider(), true, &[]);
        assert!(matches!(open, ProbeOutcome::NotEnforced(_)), "{open:?}");
        let gone = {
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = free.local_addr().unwrap();
            drop(free);
            addr
        };
        let unreachable = probe_mtls(true, gone, "localhost", provider(), true, &[]);
        assert!(
            matches!(unreachable, ProbeOutcome::Inconclusive(_)),
            "{unreachable:?}"
        );
    }
}
