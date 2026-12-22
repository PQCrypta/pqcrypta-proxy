# Cryptography

What the proxy uses, where it comes from, and what it does by default. Every
setting named here is in [CONFIG.md](CONFIG.md).

## Libraries, not our own primitives

The proxy implements no cryptographic primitive. It calls libraries built to
provide them, all free software:

| Library | Licence | Used for |
|---------|---------|----------|
| [rustls](https://github.com/rustls/rustls) with the [aws-lc-rs](https://github.com/aws/aws-lc-rs) provider (AWS-LC) | Apache-2.0 / ISC / MIT | TLS on QUIC always, and on TCP under `pqc.provider = "rustls"`; ML-KEM, ML-DSA, AES-GCM, ChaCha20-Poly1305, HKDF, the random number generator |
| [OpenSSL](https://www.openssl.org/) 3.5 or later | Apache-2.0 | TLS on TCP under `pqc.provider = "auto"` (the default) or `"openssl"`; OCSP |
| [RustCrypto](https://github.com/RustCrypto) `hpke`, `ml-kem`, `x-wing`, `sha2`, `hmac`, `subtle` | MIT / Apache-2.0 | HPKE for Encrypted Client Hello, SHA-2, HMAC, constant-time comparison |
| [liboqs](https://github.com/open-quantum-safe/liboqs) through [oqs-provider](https://github.com/open-quantum-safe/oqs-provider), when loaded | MIT | Additional post-quantum groups (`pqc.experimental_groups`); never loaded by default |

`vendor/rustls-fixed` adds server-side Encrypted Client Hello to rustls: it
reconstructs the inner ClientHello and calls rustls's own HPKE to open it.
`vendor/pqcrypta-hpke-pq` is an adapter that puts RustCrypto's post-quantum
HPKE suites behind rustls's HPKE trait; its tests open the HPKE working
group's published test vectors. Neither implements a primitive.

The `fips` build feature links AWS-LC's FIPS 140-3 module instead, and both
listeners, rustls (QUIC, TCP) and OpenSSL (TCP), offer only the key exchange
groups FIPS 140-3 approves: the NIST curves, ML-KEM, and the hybrids whose
first component is approved (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024; SP 800-56C rev 2). X25519, X448, the brainpool curves,
the SM2 groups and the experimental KEMs are left out, so a client without
ML-KEM gets P-384 or P-256.

## Defaults

| What | Default | Settings |
|------|---------|----------|
| Protocol | TLS 1.3 only. QUIC is TLS 1.3 by definition | `tls.min_version` (`"1.2"` adds TLS 1.2) |
| Cipher suites, TLS 1.3 | AES-256-GCM, then ChaCha20-Poly1305 (not under `fips`) | |
| Cipher suites, TLS 1.2 (only with `min_version = "1.2"`) | ECDHE with AES-256-GCM or ChaCha20-Poly1305 | |
| Key exchange | Hybrid ML-KEM (FIPS 203): X25519MLKEM768 preferred, SecP256r1MLKEM768 and SecP384r1MLKEM1024 offered; P-384, P-256 and X25519 for clients without ML-KEM | `pqc.preferred_kem`, `pqc.additional_kems`, `pqc.require_hybrid`, `pqc.fallback_to_classical`, `pqc.min_security_level`, `pqc.downgrade_action` |
| Server certificates | The operator's keys: ECDSA, Ed25519, RSA, or ML-DSA-87 (FIPS 204) per host name | `pqc.enable_signatures` |
| Session tickets | Sealed per ticket under an ML-KEM-1024 encapsulation, AES-256-GCM, keys rotated | `tls.pqc_session_tickets` |
| 0-RTT early data | Off; when on, replay protection `strict` and a 425 per route | `tls.enable_0rtt`, `tls.zero_rtt_replay_protection` |
| Encrypted Client Hello | HPKE configs X-Wing (ML-KEM-768 with X25519) first, then DHKEM(X25519); keys rotated | `scripts/ech-rotate.sh`, `ech-keygen` |

QUIC Initial packets are protected with AES-128-GCM under keys derived from
the connection ID, as RFC 9001 §5.2 requires of every QUIC endpoint. They
carry the handshake's first flight; everything after it is under the
negotiated suite, which AES-128-GCM never is: the QUIC configuration names the
Initial packets' suite on its own (`quic_initial`, the rustls fork's). A TLS
handshake message split across packet number spaces ends the connection
(RFC 9001 §4.1.3).

## Key lengths

Every default meets NIST's minimums through 2030 and beyond: 256-bit AEAD
keys, ML-KEM at NIST level 3 or 5, elliptic curves of 256 bits or more.

Shorter keys are refused by the libraries, whatever the configuration:

- AWS-LC (rustls) does not load an RSA private key shorter than 2048 bits.
- OpenSSL 3.5 and later run at security level 2 by default: no RSA or DH key
  under 2048 bits, no elliptic curve under 224 bits, no SHA-1 signature.
- Client and backend certificates are verified by webpki, which accepts RSA
  from 2048 bits.

To disable the classical groups entirely, set `pqc.require_hybrid = true`
(every key exchange includes ML-KEM) or `pqc.downgrade_action = "block"`
(a connection whose key exchange is classical is refused).
`pqc.min_security_level` removes ML-KEM groups below a NIST level.

## Forward secrecy

Every key exchange is ephemeral: TLS 1.3 always, and the only TLS 1.2 suites
the proxy offers are ECDHE. A resumed session depends on the ticket key that
sealed its ticket until that key is rotated (`pqc_tickets.rs` describes the
bound).

## Random numbers

Every key, nonce and token the proxy makes (the generated admin token,
signing nonces, challenge secrets, request and session IDs, DNS message IDs,
WebSocket keys) is drawn from AWS-LC's generator, through `secure_random.rs`:
a CTR-DRBG (NIST SP 800-90A) seeded and reseeded from the operating system.
TLS, QUIC and HPKE draw from the same generator inside rustls and AWS-LC, or
from OpenSSL's own. The `rand` crate is kept for choices that protect
nothing (a load-balancing pick, a sampling roll); clippy refuses
`rand::random` and `rand::fill` (`clippy.toml`), so a secret cannot be drawn
from it by accident.

## Secrets and passwords

The proxy stores no user passwords: it authenticates no end user by
password. Its own secrets (the admin token, HMAC keys, the JWT key, the
challenge secret, the ACME EAB key) are given to it, never written by it into
its configuration: as systemd credentials, encrypted at rest under the host's
key or TPM, or as files only its user can read (`secret_source.rs`). The
admin token, the metrics token and the admin and route HMAC keys are refused
under 32 characters, and a JWT key shorter than its hash. Tokens and
signatures are compared in constant time. A signed request carries a timestamp and a nonce,
and each nonce is accepted once.

## Legacy algorithms, where a protocol requires them

None of these protects anything; each is a value a protocol defines.

| Algorithm | Where | Why it is safe there |
|-----------|-------|----------------------|
| SHA-1 | OCSP `CertID` (RFC 6960 §4.1.1) | It names the certificate in a request. Responders that follow the lightweight profile (RFC 5019) answer only SHA-1 `CertID`s. The response's signature is verified, with the responder's own algorithm, before a response is stapled |
| SHA-1 | WebSocket `Sec-WebSocket-Accept` (RFC 6455 §4.2.2) | It shows the server read the handshake; it authenticates nothing |
| MD5 | JA3 fingerprints | The JA3 format is the MD5 of a ClientHello's fields: a label. A client chooses its own ClientHello, so a collision gains it nothing it could not do directly. JA4, used beside it, hashes with SHA-256 |

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
