# Roadmap

What the project intends to do, and not do, over the next year (to the end
of 2027). It is revised as plans change, by pull request, and reviewed at
least every quarter.

## Will do

**People**
- Add a second maintainer with access to merge, release and answer
  vulnerability reports ([GOVERNANCE.md](GOVERNANCE.md#continuity)), and
  review each other's changes before they merge.

**Assurance**
- Raise test coverage of the proxy's own code to 80% of lines, then 90% of
  lines and 80% of branches, as CI's Coverage job measures it; the listeners,
  the admin API and the command line first, where most of the uncovered code
  is.
- Reproducible release builds: a binary any builder can make bit-for-bit
  from the tagged source, checked in CI.
- Carry the OpenSSF Best Practices badge to silver and the OSPS Baseline to
  level 3.

**Protocols**
- Follow the IETF drafts the proxy implements as they advance: Media over
  QUIC transport, WebTransport over HTTP/3 and over QUIC, QUIC multipath and
  ACK frequency, and take each to its RFC.
- Post-quantum TLS as the standards settle: pure ML-KEM groups and ML-DSA
  certificates where clients accept them, and post-quantum Encrypted Client
  Hello configurations as the default.

**Upstream**
- Return the changes the vendored forks carry (noq, h3, hyper, rustls,
  wtransport, n0-qlog, zentinel-modsec) to their projects, and drop each fork
  once its upstream release has them: [docs/UPSTREAM.md](docs/UPSTREAM.md)
  lists each change and where it stands.

**Operators**
- Localisable end-user pages (the challenge page), with the operator's own
  translations.

## Will not do

- Serve TLS older than 1.2, or turn on plain HTTP for clients by default:
  port 80 redirects to HTTPS and answers ACME challenges unless an operator
  configures otherwise.
- Add a scripting runtime (Lua, JavaScript, WebAssembly plugins) to the
  request path.
- Implement cryptographic primitives: they come from AWS-LC, OpenSSL and
  RustCrypto ([docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)).
- Depend on software that is not free and open source.
- Keep backward compatibility for configuration that weakens security: a
  setting found unsafe is refused at load, with the replacement named in the
  release notes.
