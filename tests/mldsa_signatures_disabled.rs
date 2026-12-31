// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `pqc.enable_signatures = false` on the OpenSSL TCP listener: a host's own
//! ML-DSA certificate is refused, as the rustls listeners refuse an ML-DSA-87
//! one.
//!
//! A test binary of its own, with one test: the switch is process-wide, and
//! other tests load ML-DSA certificates.
#![cfg(all(feature = "pqc", unix))]

use std::os::unix::net::UnixStream;
use std::path::Path;

use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{KeyType, PKey};
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509NameBuilder, X509};
use pqcrypta_proxy::config::ProxyConfig;
use pqcrypta_proxy::pqc_tls::{openssl_pqc, PqcTlsProvider};
use pqcrypta_proxy::tls::set_ml_dsa_signing_enabled;

/// `{name}.crt` and `{name}.key` in `dir`, for an ECDSA P-256 key
fn write_classical(dir: &Path, name: &str) {
    let cert = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("certificate");
    std::fs::write(dir.join(format!("{name}.crt")), cert.cert.pem()).expect("crt");
    std::fs::write(
        dir.join(format!("{name}.key")),
        cert.signing_key.serialize_pem(),
    )
    .expect("key");
}

/// `{name}.crt` and `{name}.key` in `dir`, for an ML-DSA key. The certificate
/// is signed with an ECDSA key: only the host's own key matters here.
fn write_ml_dsa(dir: &Path, name: &str, key_type: KeyType) {
    let mut seed = [0u8; 32];
    openssl::rand::rand_bytes(&mut seed).expect("seed");
    let key = PKey::private_key_from_seed(None, key_type, None, &seed).expect("ML-DSA key");
    let issuer = rcgen::KeyPair::generate().expect("issuer key");
    let issuer = PKey::private_key_from_pem(issuer.serialize_pem().as_bytes()).expect("issuer key");

    let mut subject = X509NameBuilder::new().expect("name");
    subject
        .append_entry_by_text("CN", name)
        .expect("common name");
    let subject = subject.build();
    let mut cert = X509::builder().expect("certificate builder");
    cert.set_version(2).expect("version");
    cert.set_subject_name(&subject).expect("subject");
    cert.set_issuer_name(&subject).expect("issuer");
    cert.set_not_before(&Asn1Time::days_from_now(0).expect("time"))
        .expect("not before");
    cert.set_not_after(&Asn1Time::days_from_now(1).expect("time"))
        .expect("not after");
    cert.set_pubkey(&key).expect("public key");
    let san = SubjectAlternativeName::new()
        .dns(name)
        .build(&cert.x509v3_context(None, None))
        .expect("subjectAltName");
    cert.append_extension(san).expect("subjectAltName");
    cert.sign(&issuer, MessageDigest::sha256())
        .expect("signature");

    std::fs::write(
        dir.join(format!("{name}.crt")),
        cert.build().to_pem().expect("pem"),
    )
    .expect("crt");
    std::fs::write(
        dir.join(format!("{name}.key")),
        key.private_key_to_pem_pkcs8().expect("pem"),
    )
    .expect("key");
}

/// The acceptor a listener would build over `dir`, with `default`'s pair as
/// `tls.cert_path` and `h1.pq.test` limited to HTTP/1.1
fn acceptor(dir: &Path, default: &str) -> SslAcceptor {
    let mut config = ProxyConfig::default();
    // Classical groups only: the test needs no ML-KEM openssl binary
    config.pqc.enabled = false;
    let provider =
        PqcTlsProvider::new(&config.pqc).with_tls_settings(&config.tls, config.client_auth());
    let sni_map = openssl_pqc::build_sni_map(dir, &provider, &["h1.pq.test".to_string()]);
    openssl_pqc::create_pqc_acceptor_with_sni(
        &dir.join(format!("{default}.crt")),
        &dir.join(format!("{default}.key")),
        &provider,
        sni_map,
    )
    .expect("acceptor")
}

/// The certificate a client asking for `sni` is served, if the handshake
/// completes
fn served(acceptor: &SslAcceptor, sni: Option<&str>) -> Option<Vec<u8>> {
    let (server_end, client_end) = UnixStream::pair().expect("socket pair");
    let acceptor = acceptor.clone();
    let server = std::thread::spawn(move || acceptor.accept(server_end).is_ok());
    let mut connector = SslConnector::builder(SslMethod::tls_client()).expect("connector");
    connector.set_verify(SslVerifyMode::NONE);
    let received = connector
        .build()
        .configure()
        .expect("client configuration")
        .use_server_name_indication(sni.is_some())
        .verify_hostname(false)
        .connect(sni.unwrap_or("none.test"), client_end)
        .ok()
        .and_then(|stream| stream.ssl().peer_certificate())
        .map(|cert| cert.to_der().expect("der"));
    server.join().expect("server thread");
    received
}

#[test]
fn an_ml_dsa_certificate_is_refused_with_signatures_disabled() {
    let dir = tempfile::tempdir().expect("temp dir");
    write_classical(dir.path(), "classic.test");
    write_ml_dsa(dir.path(), "pq.test", KeyType::ML_DSA_87);
    write_ml_dsa(dir.path(), "pq65.test", KeyType::ML_DSA_65);
    write_ml_dsa(dir.path(), "h1.pq.test", KeyType::ML_DSA_87);
    let own = |name: &str| {
        let pem = std::fs::read(dir.path().join(format!("{name}.crt"))).expect("crt");
        Some(X509::from_pem(&pem).expect("pem").to_der().expect("der"))
    };
    let ml_dsa_hosts = ["pq.test", "pq65.test", "h1.pq.test"];

    // Allowed: every host is served its own certificate
    set_ml_dsa_signing_enabled(true);
    let allowed = acceptor(dir.path(), "classic.test");
    for host in ml_dsa_hosts.into_iter().chain(["classic.test"]) {
        assert_eq!(served(&allowed, Some(host)), own(host), "{host} allowed");
    }

    // Refused: the ML-DSA hosts stop serving, the classical one does not
    set_ml_dsa_signing_enabled(false);
    let refused = acceptor(dir.path(), "classic.test");
    for host in ml_dsa_hosts {
        assert_eq!(served(&refused, Some(host)), None, "{host} refused");
    }
    assert_eq!(served(&refused, Some("classic.test")), own("classic.test"));
    assert_eq!(served(&refused, None), own("classic.test"));

    // The default certificate itself: refused, and the other hosts stay
    let refused_default = acceptor(dir.path(), "pq.test");
    assert_eq!(served(&refused_default, Some("pq.test")), None);
    assert_eq!(served(&refused_default, None), None);
    assert_eq!(
        served(&refused_default, Some("classic.test")),
        own("classic.test")
    );
}
