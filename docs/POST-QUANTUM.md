# Post-quantum cryptography

The proxy's post-quantum key exchange and certificates. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Post-Quantum Cryptography

PQCrypta Proxy supports hybrid PQC key exchange using rustls-post-quantum (X25519MLKEM768).

### Supported KEMs

| Algorithm | Security Level | Description |
|-----------|---------------|-------------|
| `X25519MLKEM768` | NIST Level 3 | Hybrid X25519 + ML-KEM-768 — **recommended default** (FIPS 203) |
| `SecP256r1MLKEM768` | NIST Level 3 | Hybrid P-256 + ML-KEM-768 (FIPS 203) |
| `SecP384r1MLKEM1024` | NIST Level 5 | Hybrid P-384 + ML-KEM-1024 (FIPS 203) |
| `curveSM2MLKEM768` | NIST Level 3 | Hybrid curveSM2 + ML-KEM-768 (draft-yang-tls-hybrid-sm2-mlkem, 0x11EE): rustls through the vendored fork's `sm2` feature, OpenSSL from 4.0. Interoperates with OpenSSL 4.0.3 in both directions (`examples/kx-interop.rs`) |
| `X448MLKEM1024` | NIST Level 5 | Hybrid X448 + ML-KEM-1024 (FIPS 203) |
| `mlkem512` | NIST Level 1 | Pure ML-KEM-512 (FIPS 203) |
| `mlkem768` | NIST Level 3 | Pure ML-KEM-768 (FIPS 203) |
| `mlkem1024` | NIST Level 5 | Pure ML-KEM-1024 (FIPS 203) |
| `kyber768` ⚠️ | NIST Level 3 | **Deprecated** — pre-NIST round-3 draft, not FIPS 203. Requires `--features legacy-pqc` at build time. Not interoperable with ML-KEM peers. Do not use for new deployments. |
| `x25519_kyber768` ⚠️ | NIST Level 3 | **Deprecated** — pre-NIST round-3 draft hybrid, not FIPS 203. Requires `--features legacy-pqc` at build time. |

> **Only FIPS 203-compliant algorithms are built by default.** `kyber768` and `x25519_kyber768` (pre-standardisation Kyber drafts) are excluded from all default builds. To enable them only for backward-compatible migration periods, compile with `cargo build --release --features legacy-pqc`. A deprecation warning is logged at startup whenever a legacy algorithm is selected.

### ML-DSA-87 Server Certificates (FIPS 204)

With the default `pqc-signatures` feature, the SNI certificate resolver serves **ML-DSA-87-signed X.509 certificates** for domains whose key file contains an ML-DSA-87 PKCS#8 private key (OID `2.16.840.1.101.3.4.3.19`). Drop `{domain}.crt` (full PQ chain) and `{domain}.key` into the certs directory alongside the classical pairs — detection is automatic per domain, on the same TCP :443 and QUIC listeners.

- The TLS 1.3 `CertificateVerify` is signed with ML-DSA-87 (TLS signature scheme `mldsa87`, codepoint `0x0906`) via aws-lc-rs
- All three PKCS#8 CHOICE encodings from draft-ietf-lamps-dilithium-certificates are accepted: `seed [0]`, `expandedKey`, and the seed+expanded `both` form OpenSSL 3.5 writes
- Clients that do not offer `mldsa87` in `signature_algorithms` are refused (no silent classical fallback on that SNI)
- Combined with `-groups X25519MLKEM768` this yields a fully post-quantum handshake: PQ key exchange + PQ certificate signature

```bash
# Connect with OpenSSL 3.5+
openssl s_client -connect pqc.pqcrypta.com:443 -sigalgs mldsa87 \
    -groups X25519MLKEM768 -CAfile root-ca.crt
```

### Delegated Credentials (RFC 9345)

A delegated credential is a short-lived key that a certificate's own key has signed for: the handshake is signed with it, so the certificate's key can stay offline and a compromised credential expires within a day. The SNI certificate resolver mints them for any certificate that allows delegation, one with the DelegationUsage extension (`1.3.6.1.4.1.44363.44`) and the `digitalSignature` key usage, which clients require before they accept one.

- Three per certificate, in the order a handshake prefers them: ML-DSA-87 (CNSA 2.0) and ML-DSA-65, unless `pqc.enable_signatures` is off, then ECDSA P-256. A client gets the first whose scheme it lists in its `delegated_credential` extension and whose signature it can verify (the certificate signed it with a scheme in the client's `signature_algorithms`); every other client gets the certificate's own signature
- Each is valid for 24 hours and replaced after six, so none is served with less than 18 hours left. The delegated keys are generated in memory and never written anywhere
- The credential rides on the end-entity entry of `Certificate`, and the delegated key signs `CertificateVerify` under the scheme the credential names. TLS 1.3 only, as RFC 9345 requires; served wherever rustls terminates TLS, which is QUIC (HTTP/3) here. The OpenSSL TCP listener does not implement them
- The vendored rustls implements the extension on both sides: `DelegatedCredential::delegate` signs a credential (RFC 9345 §4), the server sends one only to a client that offered it, and its client aborts with `unexpected_message` on one it never asked for (§4.1.1)

No public CA issues the DelegationUsage extension, so `scripts/delegated-credential-cert.sh` issues the certificate from a private CA for a test host (`delegated-credential.conformance.pqcrypta.com`) and renews it weekly through `delegated-credential-cert.timer`; the proxy picks it up on its TLS reload and mints the credentials itself. The unit runs it as the proxy's account, which keeps its own certificates, with the private CA in the unit's state directory (`/var/lib/pqcrypta-delegation-ca`), the file system otherwise read-only and only the admin API on loopback reachable.

```bash
cp scripts/delegated-credential-cert.sh /usr/local/bin/pqcrypta-delegated-credential-cert
cp scripts/delegated-credential-cert.{service,timer} /etc/systemd/system/
systemctl enable --now delegated-credential-cert.timer
```

### Configuration

```toml
[pqc]
enabled = true
provider = "auto"              # OpenSSL on TCP; ECH offers, and hellos OpenSSL would refuse for their signature_algorithms_cert, to rustls; "rustls" or "openssl" picks one
preferred_kem = "X25519MLKEM768"
fallback_to_classical = true   # offer P-384, P-256, X25519 so non-ML-KEM clients can connect
require_pqc_provider = true    # refuse to start if our own PQC provider is broken
experimental_groups = ["frodo1344shake", "hqc5"]  # OQS provider groups, TCP and QUIC
offer_every_group = true       # every TLS 1.3 group the providers carry, TCP and QUIC
```

`offer_every_group` offers every TLS 1.3 key-exchange group the loaded OpenSSL providers state they carry (their `TLS-GROUP` capability, read at startup, so the offer follows the library rather than a table): every IANA ML-KEM group of every level from `min_security_level`, hybrids and pure; every other KEM a provider adds and its hybrids (FrodoKEM, HQC, BIKE; `experimental_groups` lead that tuple as listed); and every classical group, X448, P-521, the brainpool TLS 1.3 curves, the RFC 7919 finite-field groups and curveSM2 after P-384, P-256 and X25519. The tuples are the configured offer's, so the order of preference is unchanged: a client that supports a standard ML-KEM group gets one, and every client gets the strongest group it offers. What changes is that no client a library could serve is turned away for its choice of group, so what a client is measured as negotiating is its own preference. Over QUIC the groups rustls does not implement run through the same providers (`provider_kx`): KEMs through `EVP_PKEY` encapsulation, key agreement through `EVP_PKEY` derivation with OpenSSL's encodings (a finite-field share padded to the prime), and the listeners are tested against an OpenSSL client in every group. TLS 1.2 groups are never offered: they apply only where TLS 1.2 is.

These two were one flag until they were split, and the split matters because they answer different questions.

These settings shape the groups on **every** listener, TCP and QUIC alike. With PQC enabled the offer is every hybrid the TLS stack implements — X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 on both OpenSSL and rustls (the last added to the vendored rustls), and curveSM2MLKEM768 on rustls and on OpenSSL 4.0 or later — with `preferred_kem` first. The OpenSSL list is checked name by name against the linked library, and a KEM with no TLS group codepoint (X448MLKEM1024 in OpenSSL 3.5) is left out rather than failing the list. A pure ML-KEM group is offered only when `preferred_kem` names it, and never under `require_hybrid`. The classical fallback is one tuple, P-384, P-256 and X25519, on every listener: a classical client's own key share is used, so a client with no ML-KEM (Safari 18 and earlier) completes in one round trip, and one that sent no share the server accepts is asked for P-384. RFC 8446 §9.1 has every TLS 1.3 implementation support P-256 (MUST) and X25519 (SHOULD); QUIC stacks such as picotls offer nothing classical but P-256. With `pqc.enabled = false` only the classical groups are offered.

`experimental_groups` names key-exchange groups that a loaded OpenSSL provider adds and IANA has not assigned — the OQS provider's FrodoKEM, HQC and the like, by their OpenSSL names. Every listener offers them in a tuple of their own, after the standard ML-KEM tuples and before the classical fallback: a client that offers ML-KEM still gets ML-KEM, and one that offers only these and a classical group gets post-quantum. No browser offers them, so nothing changes for visitors; an OQS client, or a scanner that asks group by group, sees them. OpenSSL negotiates them on TCP. Over QUIC, rustls takes them from the same providers: `provider_kx` lists the groups each loaded provider advertises in its `TLS-GROUP` capabilities, and a handshake that selects one encapsulates to the client's key share with that provider's KEM through OpenSSL's `EVP_PKEY` encapsulation API, so both transports take the same groups in the same order. Each name is checked against the loaded providers like the rest; under `require_hybrid` only the hybrids (named for their classical half, `p384_frodo976shake`) are offered, on both transports, from the one selection both listeners make, and `min_security_level` does not apply. Standard and classical names are refused at startup, since they have their own settings and their own place in the order. pqcrypta.com offers FrodoKEM-1344 and FrodoKEM-976 (SHAKE), the conservative LWE KEMs its own engines implement, and HQC-256 and HQC-192 (`hqc5`, `hqc3`), the code-based KEM NIST selected in 2025, which its hqc-128/192/256 engines implement: each level's FrodoKEM, then its HQC. HQC comes from liboqs 0.16, whose implementation is the official one of the 2025-08-22 specification, not the PQClean code CVE-2025-48946 concerned.

Until 2026-09-24 the OpenSSL listener logged the group list these settings produced and applied a fixed `X25519MLKEM768:P-384`, and the QUIC listener ignored them — so `preferred_kem`, `require_hybrid` and `fallback_to_classical` did nothing, and `pqc.enabled = false` still negotiated the hybrid on HTTP/3.

`fallback_to_classical` is **client compatibility**: whether the classical fallback is offered alongside the hybrid PQC groups. With it off, a client with no ML-KEM support cannot complete a handshake at all — on this deployment that measurably includes curl built against quictls, third-party uptime monitoring and several crawlers, all of which reach the site today over P-384. It is a live lockout, not a posture setting. `require_hybrid = true` states the same lockout deliberately.

`require_pqc_provider` is **our own posture**: what happens when PQC is enabled and its provider cannot be used. It defaults to refusing to start. Previously the only way to fail closed here was to turn off `fallback_to_classical`, which also cut off every non-PQC client — so the safe choice carried a price nobody wanted to pay, and the unsafe one was the default.

Whichever setting removes the classical group, the proxy now logs a warning saying so. It used to warn for `require_hybrid` and stay silent for `fallback_to_classical = false`, so the more obscure route to a client lockout was also the quieter one.

> **Important**: PQC support is read from the OpenSSL the proxy links, not from a binary: at startup it asks that library for its version and offers each post-quantum group to a scratch context, the call the listeners make, so the answer is about the library that serves the handshakes. With `require_pqc_provider = true` (the default) a library without ML-KEM stops startup; with it false the proxy falls back to a standard rustls listener that accepts TLS 1.2 and does not negotiate X25519MLKEM768. It used to run an `openssl` binary named by `openssl_path` and `openssl_lib_path`, `/usr/local/openssl-3.5` by default, which spoke for that build rather than the linked one, and a host without the path refused to start under the default `require_pqc_provider` unless it named its own. Both settings are gone; a configuration that still sets them is told they are ignored.

**OpenSSL 4.x.** The deployment's TCP listener links OpenSSL 4.1.1, with
liboqs 0.17.0 and oqs-provider (its main branch at 9850e3e4b7; 0.12.0 does not
build against liboqs 0.17) for the FrodoKEM and HQC groups, from its own prefix,
`/usr/local/openssl-4.1.1`. That provider withdraws SecP256r1MLKEM512 on
OpenSSL 4, so the listener no longer offers it. 4.0 is what adds curveSM2MLKEM768 to
TCP (QUIC has it through the vendored rustls). 4.0's library soname is
`libssl.so.4`, so the binary carries the prefix as `DT_RPATH`
(`RUSTFLAGS="-C link-arg=-Wl,--disable-new-dtags,-rpath,/usr/local/openssl-4.1.1/lib64"`
with `OPENSSL_DIR` pointing at the prefix) and loads it whatever
`LD_LIBRARY_PATH` says. That leaves the system's OpenSSL 3, and everything
else linked against it, as it was. The `openssl` crate has to be 0.10.81 or
later: 4.0 made many X509 functions take and return const pointers, and older
releases do not compile against it.
