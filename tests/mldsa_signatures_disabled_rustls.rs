// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `pqc.enable_signatures = false` on the listeners `tls::load_certified_key`
//! serves (QUIC, and TCP over rustls): an ML-DSA key of every parameter set is
//! refused, as the OpenSSL listener refuses one, and with the setting on none
//! is refused for being ML-DSA.
//!
//! A test binary of its own, with one test: the switch is process-wide.

use std::path::Path;

use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING};
use base64::Engine as _;
use pqcrypta_proxy::tls::{load_certified_key, set_ml_dsa_signing_enabled};

/// `{name}.crt`, a classical certificate, and `{name}.key`, an ML-DSA key:
/// the refusal is the key's, read before the two are compared
fn write(dir: &Path, name: &str, algorithm: &'static aws_lc_rs::signature::PqdsaSigningAlgorithm) {
    let cert = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("certificate");
    std::fs::write(dir.join(format!("{name}.crt")), cert.cert.pem()).expect("crt");
    let pkcs8 = PqdsaKeyPair::generate(algorithm)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("ML-DSA key");
    let body = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        lines.join("\n")
    );
    std::fs::write(dir.join(format!("{name}.key")), pem).expect("key");
}

#[test]
fn every_ml_dsa_parameter_set_is_refused_with_signatures_disabled() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sets = [
        ("ml-dsa-44.test", &ML_DSA_44_SIGNING, 44),
        ("ml-dsa-65.test", &ML_DSA_65_SIGNING, 65),
        ("ml-dsa-87.test", &ML_DSA_87_SIGNING, 87),
    ];
    for (name, algorithm, _) in sets {
        write(dir.path(), name, algorithm);
    }
    let load = |name: &str| {
        load_certified_key(
            &dir.path().join(format!("{name}.crt")),
            &dir.path().join(format!("{name}.key")),
        )
    };
    let refusal = "pqc.enable_signatures is false";

    set_ml_dsa_signing_enabled(false);
    for (name, _, level) in sets {
        let error = load(name)
            .err()
            .unwrap_or_else(|| panic!("{name} loaded"))
            .to_string();
        assert!(error.contains(refusal), "{name}: {error}");
        assert!(
            error.contains(&format!("ML-DSA-{level} key")),
            "{name}: {error}"
        );
    }

    // On: whatever happens next (these keys are not their certificates'),
    // none is refused for being ML-DSA
    set_ml_dsa_signing_enabled(true);
    for (name, _, _) in sets {
        if let Err(error) = load(name) {
            assert!(!error.to_string().contains(refusal), "{name}: {error}");
        }
    }
}
