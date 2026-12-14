# Certificates

ACME certificate automation and OCSP stapling. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## ACME Certificate Automation

Automatic Let's Encrypt certificate provisioning and renewal. Issues one **individual certificate per domain** — each domain gets its own `{domain}.crt` / `{domain}.key` pair written atomically (write-to-`.tmp`-then-rename) to prevent corruption on concurrent renewal. With `use_ecdsa`, keys are ECDSA P-384 by default (`ecdsa_curve = "P-256"` for smaller certificates).

SNI-based cert selection is handled by `MultiDomainCertResolver` (rustls/QUIC) and `create_pqc_acceptor_with_sni` (OpenSSL/TCP), both loading all cert pairs from the certs directory at startup and on every ACME renewal. A server name gets its own certificate, or the wildcard one that covers it (`*.example.com.crt` for `a.example.com`): the wildcard is the whole left-most label and stands for exactly one label (RFC 9525 §6.3).

### Certificates for IP addresses

A domain's certificate can also name IP addresses (`ip_addresses`, RFC 8738 identifiers): the order carries them beside the domain, under the CA's profile for addresses (`ip_profile`; Let's Encrypt issues them only under `shortlived`, 160-hour certificates), and the HTTP-01 challenge is answered on port 80 of each address. A client that connects by address sends no server name (RFC 6066 has no form for one) and verifies the certificate against the address it dialled (RFC 9525 §6.4); both TLS stacks give such a ClientHello the certificate that names the host's addresses, and fall back to `tls.cert_path` where none does. A ClientHello whose server name is an address, bare or bracketed, is answered the same way: RFC 6066 allows none there, but GnuTLS clients such as kdig send one, and rustls (the QUIC listener) ignores it. A name server's DNS over HTTPS reached by its IP — as `dnspython`'s `dns.query.https()` reaches it, verifying the address — is the case this exists for: with a certificate naming only `ns1.example.com`, that client aborts the handshake.

### How It Works

1. **Each check** reads each domain's cert file, and asks the CA for its suggested renewal window (ARI, RFC 9773: one unauthenticated GET, repeated only after the CA's Retry-After)
2. **Renewal triggers** per-domain at a point in that window (a hash of the serial picks it, so certificates spread over the window); without ARI, `renewal_days` before expiry or a third of the lifetime before, whichever is less (~day 60 of a 90-day cert, ~hour 107 of a 160-hour one). A certificate whose names or addresses differ from the configuration is reissued at once
3. **ACME protocol** runs only during actual renewal; the order names the certificate it `replaces` (RFC 9773 §5), which Let's Encrypt exempts from its rate limits. The next check comes at `check_interval_hours`, or sooner when a renewal falls due first
4. **HTTP-01 challenges** served on port 80 before HTTPS redirect kicks in
5. **Exponential backoff** on challenge polling (2s → 4s → 8s → 16s cap)
6. **Hot reload** — ACME notifies the TLS provider immediately after each cert is written; no restart required

### Configuration

```toml
[acme]
enabled = true
domains = ["example.com", "api.example.com"]
email = "admin@example.com"
directory_url = "https://acme-v02.api.letsencrypt.org/directory"  # Production
# directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"  # Staging
# directory_ca = "/etc/pqcrypta/acme/private-ca.pem"  # a private ACME CA's root (step-ca)
challenge_type = "http-01"
certs_path = "/etc/pqcrypta/certs"
account_path = "/etc/pqcrypta/acme/account.json"
renewal_days = 30           # Without ARI: 30 days before expiry, or a third of the lifetime if less
check_interval_hours = 24   # Once daily, sooner when a renewal falls due first
use_ecdsa = true            # ECDSA, P-384 unless ecdsa_curve = "P-256"
accept_tos = true

# A domain's certificate can also name its host's addresses (RFC 8738): a
# client connecting by address authenticates it, and gets it when it sends
# no server name. The domain must be in `domains`.
ip_addresses = { "api.example.com" = ["192.0.2.10", "2001:db8::10"] }  # its public addresses
ip_profile = "shortlived"   # Let's Encrypt issues addresses only under this profile

# DNS challenges instead of HTTP-01 (challenge_type = "dns-01"), and for any
# wildcard in `domains` ("*.example.com") whatever challenge_type says
# [acme.dns_update]
# server = "127.0.0.1:53"                     # takes the UPDATE (primary, or a forwarding secondary)
# key_name = "acme-node1"                     # TSIG key, as that server knows it
# algorithm = "hmac-sha256"                   # or "hmac-sha512"
# secret_file = "/etc/pqcrypta/acme/dns-update.key"   # its secret, base64, 0600
# propagation_timeout_secs = 120              # every name server must serve the record by then

# External Account Binding (required by ZeroSSL, optional for Let's Encrypt)
# eab_kid = "your-kid"
# eab_hmac_key = "your-hmac-key"
```

### Challenge Types

| Type | Description | Requirements |
|------|-------------|--------------|
| `http-01` | HTTP validation on port 80 | Port 80 accessible, served by redirect server |
| `dns-01` | A TXT record, published by DNS UPDATE (RFC 2136) signed with TSIG (RFC 8945, HMAC-SHA256 or -SHA512), waited for at every name server of its zone, removed after validation; dns-account-01 (draft-ietf-acme-dns-account-label, one record name per ACME account, so several nodes validate one name at once) where the CA offers it | `[acme.dns_update]`: a server that takes the update (the zone's primary, or a secondary that forwards it, as Knot DNS does) and a TSIG key |

An IP address identifier is always validated by HTTP-01, whatever `challenge_type` says: RFC 8738 §7 allows no DNS challenge for one. A wildcard (`*.example.com` in `domains`) is always validated by a DNS challenge, the only kind a CA offers for one, so a configuration with a wildcard and no `[acme.dns_update]` is refused at load.

### Supported CAs

| CA | Directory URL |
|----|---------------|
| Let's Encrypt | `https://acme-v02.api.letsencrypt.org/directory` |
| Let's Encrypt Staging | `https://acme-staging-v02.api.letsencrypt.org/directory` |
| ZeroSSL | `https://acme.zerossl.com/v2/DV90` (requires EAB) |
| Buypass | `https://api.buypass.com/acme/directory` |
| Google Trust Services | `https://dv.acme-v02.api.pki.goog/directory` |

## OCSP Stapling

For every certificate chain the proxy serves, the end-entity certificate's
responder (Authority Information Access) is asked for its status. A response
is believed only when OpenSSL verifies it: signed by the issuer, or by a
responder the issuer certified for OCSP signing; about this certificate; and
current (`thisUpdate`/`nextUpdate`, five minutes of clock skew). A *good*
response is stapled, by the rustls listeners (QUIC, plain TCP) and the OpenSSL
ones alike, to clients that ask for it, until its `nextUpdate`; it is fetched
again halfway through its validity (and no later than
`refresh_before_expiry_secs` before its end). A *revoked* answer is logged as an
error and nothing is stapled. A TLS reload makes the service look at the served
chains again at once.

A certificate that names no responder has nothing to staple: Let's Encrypt and
Google Trust Services retired OCSP, and their certificates carry none. The
status endpoint lists each certificate with its responder, its status, whether
it is stapled now, and whether it requires stapling (TLS Feature
`status_request`, RFC 7633). Verification uses OpenSSL, so stapling needs the
`pqc` feature (a default build has it).

### Configuration

```toml
[ocsp]
enabled = true
cache_duration_secs = 3600  # 1 hour cache
refresh_before_expiry_secs = 300  # Refresh 5 min before expiry
timeout_secs = 10
max_retries = 3
```

### Status Monitoring

```bash
# Check OCSP status
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/ocsp

# Force refresh
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/ocsp/refresh
```
