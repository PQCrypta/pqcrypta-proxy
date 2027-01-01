# Changelog

## [0.37.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.36.6...v0.37.0) (2027-01-01)


### Features

* **crawler-verify:** say when each operator's list was last fetched ([7380a56](https://github.com/PQCrypta/pqcrypta-proxy/commit/7380a56b6af4e9fe6abdef50c6e826e4d42dae1f))
* **http1:** refuse a request that carries both Content-Length and Transfer-Encoding, or a head line ended by a bare LF (RFC 9112 sections 6.1 and 2.2) ([7380a56](https://github.com/PQCrypta/pqcrypta-proxy/commit/7380a56b6af4e9fe6abdef50c6e826e4d42dae1f))
* **pqc:** end-to-end HNDL exposure telemetry and shadow PQC enforcement simulator ([#426](https://github.com/PQCrypta/pqcrypta-proxy/issues/426)) ([0486ec7](https://github.com/PQCrypta/pqcrypta-proxy/commit/0486ec740851678c723fc94bcebeeaca7f518580))
* **quic:** opt-in transport-aware origin steering with guardrails ([#428](https://github.com/PQCrypta/pqcrypta-proxy/issues/428)) ([1abde0b](https://github.com/PQCrypta/pqcrypta-proxy/commit/1abde0b6eaeb64caa04658877b666124712fe336))
* **security:** AI signals, canary decoys and Web Bot Auth at the edge ([#433](https://github.com/PQCrypta/pqcrypta-proxy/issues/433)) ([684561b](https://github.com/PQCrypta/pqcrypta-proxy/commit/684561bf95593e25030e7189baa6ad6b32e10417))
* **security:** authenticated QUIC security gossip mesh ([#427](https://github.com/PQCrypta/pqcrypta-proxy/issues/427)) ([d61fba2](https://github.com/PQCrypta/pqcrypta-proxy/commit/d61fba2320eaa61167b87c13b7ff26bf51e35611))
* **security:** refuted crawler names refused, argument-scoped WAF exclusions, shared egress spared automatic blocks ([#450](https://github.com/PQCrypta/pqcrypta-proxy/issues/450)) ([133de7a](https://github.com/PQCrypta/pqcrypta-proxy/commit/133de7a27bb0746683057baad8e09a8a773f5a5f))
* **security:** Web Bot Auth verified as the draft profiles it; SAIL and published crawler lists ([#434](https://github.com/PQCrypta/pqcrypta-proxy/issues/434)) ([3b12b9e](https://github.com/PQCrypta/pqcrypta-proxy/commit/3b12b9e2684603f9e6fde39f89d368e5965aea10))
* **tls:** a FIPS build offers only FIPS-approved key exchange groups, on both listeners ([#459](https://github.com/PQCrypta/pqcrypta-proxy/issues/459)) ([d6f4cce](https://github.com/PQCrypta/pqcrypta-proxy/commit/d6f4cce28411cffafd0c02efe1cf3c4272ec7246))


### Bug Fixes

* **build:** OpenSSL 4.1.1 in CI, the release binaries and the container image ([#460](https://github.com/PQCrypta/pqcrypta-proxy/issues/460)) ([98d5b39](https://github.com/PQCrypta/pqcrypta-proxy/commit/98d5b39f0e4e599d98cdbedfae52d1f7002b5d40))
* **conformance:** a close this endpoint makes is the client's violation, and the 0-RTT ports change one thing each ([#462](https://github.com/PQCrypta/pqcrypta-proxy/issues/462)) ([7a9126a](https://github.com/PQCrypta/pqcrypta-proxy/commit/7a9126aaa10791ba0064fcb27006d2eb16773dc2))
* **conformance:** judge h-datagram-setting-invalid only where the client implements HTTP Datagrams (oracle /5) ([#482](https://github.com/PQCrypta/pqcrypta-proxy/issues/482)) ([60f1e23](https://github.com/PQCrypta/pqcrypta-proxy/commit/60f1e233e4aa6580cdafbc24d83a338d0214d2a7))
* **http3:** a response abandoned part-way is reset, not finished ([#479](https://github.com/PQCrypta/pqcrypta-proxy/issues/479)) ([93bee7e](https://github.com/PQCrypta/pqcrypta-proxy/commit/93bee7eb3fe694ac53aacc60c22c4b2077334f3c))
* **quic:** a server probes an unvalidated address only where its budget holds a probe ([#486](https://github.com/PQCrypta/pqcrypta-proxy/issues/486)) ([9ec0139](https://github.com/PQCrypta/pqcrypta-proxy/commit/9ec0139966e17927c6f56d77c2e4d883e3fa92bf))
* **quic:** a server sends an unvalidated address no byte past three times what it received ([#485](https://github.com/PQCrypta/pqcrypta-proxy/issues/485)) ([f92620e](https://github.com/PQCrypta/pqcrypta-proxy/commit/f92620ec5fb312c9110f1e8bfcd6882f4db1c7d8))
* **scripts:** the log reader counts a decoy as a refused request, and reads each line once ([17f68c8](https://github.com/PQCrypta/pqcrypta-proxy/commit/17f68c85e07b5cff9ea228846333ae96b2e41d03))
* **scripts:** the log reader's ban leaves an operator's release standing for a day ([7c53ddf](https://github.com/PQCrypta/pqcrypta-proxy/commit/7c53ddf02075cfa8e9df26249d5db4d9b6b63875))
* **security:** a client on the person's own machine wearing a crawler's name is unverifiable, not a spoofer ([#449](https://github.com/PQCrypta/pqcrypta-proxy/issues/449)) ([b59143d](https://github.com/PQCrypta/pqcrypta-proxy/commit/b59143d732b522bd8c24dc137df9492dcbd7dc34))
* **security:** a validation run writes no state, and the state files others read are readable whatever the umask ([f68f2f0](https://github.com/PQCrypta/pqcrypta-proxy/commit/f68f2f075b56fb611d776126868b58a619b6289b))
* **tls:** pqc.enable_signatures = false refuses an ML-DSA key of every parameter set on the rustls listeners ([#483](https://github.com/PQCrypta/pqcrypta-proxy/issues/483)) ([3006273](https://github.com/PQCrypta/pqcrypta-proxy/commit/3006273e7913de8f3b92a0d4c96c1e47625abfe7))
* **tls:** pqc.enable_signatures = false refuses ML-DSA certificates on the OpenSSL listener too ([#461](https://github.com/PQCrypta/pqcrypta-proxy/issues/461)) ([0ddc750](https://github.com/PQCrypta/pqcrypta-proxy/commit/0ddc750b9c6edb37d7a544ac807761f69584284a))
* **tls:** rustls fork on 0.23.49; QUIC keeps each handshake message in one packet number space ([#458](https://github.com/PQCrypta/pqcrypta-proxy/issues/458)) ([1ca6d9e](https://github.com/PQCrypta/pqcrypta-proxy/commit/1ca6d9ee3b79d53b705ba138392213c7c2a5295a))
* **web-bot-auth:** a Signature-Agent member is its JWK Set's URL, fetched as given and identifying the agent (draft-ietf-webbotauth-httpsig-protocol-01) ([7380a56](https://github.com/PQCrypta/pqcrypta-proxy/commit/7380a56b6af4e9fe6abdef50c6e826e4d42dae1f))

## [0.36.6](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.36.5...v0.36.6) (2026-12-16)


### Bug Fixes

* **quic:** noq at upstream 8c7e447c, and RFC 10069's rules on what a peer may send ([#429](https://github.com/PQCrypta/pqcrypta-proxy/issues/429)) ([b1cc1b8](https://github.com/PQCrypta/pqcrypta-proxy/commit/b1cc1b83dfc3f3392b2dd8f3c6926489cbc8d7c7))

## [0.36.5](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.36.4...v0.36.5) (2026-12-15)


### Bug Fixes

* **h3:** an answer the proxy gives itself takes the request body first, so a malformed request is refused ([#422](https://github.com/PQCrypta/pqcrypta-proxy/issues/422)) ([3b5cf64](https://github.com/PQCrypta/pqcrypta-proxy/commit/3b5cf64d4634b1a9f877eb01dc1420d8773e6131))

## [0.36.4](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.36.3...v0.36.4) (2026-12-14)


### Bug Fixes

* route limits answer every verdict on both listeners, Retry-After rounds up, cache purges match their fields, MASQUE takes bracketed IPv6, ech-keygen stops at 256 IDs ([#417](https://github.com/PQCrypta/pqcrypta-proxy/issues/417)) ([ac2e342](https://github.com/PQCrypta/pqcrypta-proxy/commit/ac2e34269929f8a8f5857225d9fd238cf83d71cb))

## [0.36.3](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.36.2...v0.36.3) (2026-12-14)


### Bug Fixes

* **tls:** offer_every_group leaves out the RFC 7919 finite-field groups; the README a landing page ([#402](https://github.com/PQCrypta/pqcrypta-proxy/issues/402)) ([c52cfae](https://github.com/PQCrypta/pqcrypta-proxy/commit/c52cfae80d3882d0dd7ddcac05f48c7ee0e8dc8e))

## [0.36.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.36.1...v0.36.2) (2026-12-13)


### Bug Fixes

* **quic:** a valid address-validation token is not refused as too far in past ([#399](https://github.com/PQCrypta/pqcrypta-proxy/issues/399)) ([aacdb78](https://github.com/PQCrypta/pqcrypta-proxy/commit/aacdb7869467780a8932c470584240edc7723118))

## [0.36.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.36.0...v0.36.1) (2026-12-13)


### Bug Fixes

* **startup:** the rate-limit probe's own block is logged at debug ([#397](https://github.com/PQCrypta/pqcrypta-proxy/issues/397)) ([71b8eb2](https://github.com/PQCrypta/pqcrypta-proxy/commit/71b8eb25d632c9e7d08136beb0eb3b8b3d0ffdaa))

## [0.36.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.35.0...v0.36.0) (2026-12-13)


### Features

* **config:** a route's redirect may name an https URL on a host server.redirect_hosts lists ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **quic:** log a stalled request body's connection state ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **waf:** honour ctl:auditEngine in the audit log ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **waf:** SecArgumentsLimit and SecRequestBodyJsonDepthLimit ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))


### Bug Fixes

* **acme:** leave a CT log that declines this submitter ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **backend:** reuse an HTTP/1.1 connection only within the keep-alive its backend announces ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **logs:** an unrouted path is an ordinary 404, and refusals are timed in the access log ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **quic:** log peer-caused transport errors as peer violations ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **security:** one block per address, not one per connection in flight ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **startup:** the WAF probe's control names its host, and pure ML-KEM counts as post-quantum ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **waf:** judge a request whose body never arrived on its head, and name the parser's reason in a body error ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **waf:** read the multipart boundary as RFC 9110 reads a parameter ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))
* **wt-quic:** a client that leaves before its client indication is not refused ([337ccb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/337ccb70775e0ac4047c58ad7005706c813607c2))

## [0.35.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.34.1...v0.35.0) (2026-12-11)


### Features

* **quic:** ask for a Retry only while unvalidated handshakes pile up ([ab2a24a](https://github.com/PQCrypta/pqcrypta-proxy/commit/ab2a24afaf3cdf34101f279afc5a9825b9b10204))


### Bug Fixes

* **deps:** serde 1.0.230 in every lockfile, 1.0.229 being yanked ([ab2a24a](https://github.com/PQCrypta/pqcrypta-proxy/commit/ab2a24afaf3cdf34101f279afc5a9825b9b10204))

## [0.34.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.34.0...v0.34.1) (2026-12-07)


### Bug Fixes

* **deps:** serde_json 1.0.157 in every lockfile (RUSTSEC-2026-0649, RUSTSEC-2026-0650) ([#391](https://github.com/PQCrypta/pqcrypta-proxy/issues/391)) ([781f8d7](https://github.com/PQCrypta/pqcrypta-proxy/commit/781f8d7164a452dfaeb889a854fd6b7bacc3771f))
* **moq:** a subscription's fill ends at the Largest Object it was answered with ([#390](https://github.com/PQCrypta/pqcrypta-proxy/issues/390)) ([6ea45de](https://github.com/PQCrypta/pqcrypta-proxy/commit/6ea45de7393edd0c3201a439c122b48cc8ab8ac6))
* **moq:** serve a relative Location Filter in a draft-22 FETCH ([1ef4ae4](https://github.com/PQCrypta/pqcrypta-proxy/commit/1ef4ae428a1b2eb46a303163e54a5ee54e45bd93))
* **webtransport:** a session error ends the session with its code even as its handler finishes ([1ef4ae4](https://github.com/PQCrypta/pqcrypta-proxy/commit/1ef4ae428a1b2eb46a303163e54a5ee54e45bd93))

## [0.34.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.33.0...v0.34.0) (2026-12-07)


### Features

* **moq:** SUBSCRIBE_TRACKS reaches namespace publishers, paused upstreams resume on demand, cancel-safe reads, an open namespace for end-to-end tests ([#381](https://github.com/PQCrypta/pqcrypta-proxy/issues/381)) ([2e5e0e0](https://github.com/PQCrypta/pqcrypta-proxy/commit/2e5e0e0a59b93e0bb7ab8fe6dd1fc023ee41e1fd))

## [0.33.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.32.0...v0.33.0) (2026-12-06)


### Features

* **acme:** directory_ca trusts a private or internally hosted ACME CA ([19cf9d9](https://github.com/PQCrypta/pqcrypta-proxy/commit/19cf9d9ba5c789f40e2206f9a2c9693c99b65ee0))


### Bug Fixes

* **moq:** a relative Location Filter in FILL_PARAMETERS is served, as joining a track at its current group sends it ([#377](https://github.com/PQCrypta/pqcrypta-proxy/issues/377)) ([e083401](https://github.com/PQCrypta/pqcrypta-proxy/commit/e0834014b07ddef036b75c3403bc617633ef0fb7))
* **ratelimit:** a route limit's pattern chooses the paths it holds, and a limit that would hold nothing is refused at load ([19cf9d9](https://github.com/PQCrypta/pqcrypta-proxy/commit/19cf9d9ba5c789f40e2206f9a2c9693c99b65ee0))
* **release:** a release is published last, once its tag is signed and an independent rebuild has reproduced its binary ([19cf9d9](https://github.com/PQCrypta/pqcrypta-proxy/commit/19cf9d9ba5c789f40e2206f9a2c9693c99b65ee0))
* **release:** reproducible builds, every embedded build date taken from SOURCE_DATE_EPOCH ([3d1d4b2](https://github.com/PQCrypta/pqcrypta-proxy/commit/3d1d4b2bbb5555fecc53772dfa25a2558fa5d275))
* **tls:** an OCSP staple reaches a TCP client that offers certificate compression ([3d1d4b2](https://github.com/PQCrypta/pqcrypta-proxy/commit/3d1d4b2bbb5555fecc53772dfa25a2558fa5d275))

## [0.32.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.31.2...v0.32.0) (2026-12-06)


### Features

* **challenge:** the interstitial in the browser's language, from operator translations (security.challenge.translations), with Vary: Accept-Language ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **conformance:** h3-conformance --jobs drives tests at once, and --ca trusts a private CA for the suite's pages ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **release:** each release attaches a CycloneDX bill of materials attested against its binary, is tagged with a signed tag, and is rebuilt independently to the same bytes ([3830e51](https://github.com/PQCrypta/pqcrypta-proxy/commit/3830e5129d89c90b1f3a4813505fb2ea2beb68ed))
* **security:** crawler_ranges_cache names where the published crawler ranges are cached ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **security:** trust_loopback; zero_trust_mode requires it off, and every listener's connection-limit exemption follows it ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))


### Bug Fixes

* **admin:** /acme/renew and /ocsp/refresh answer a cooldown with 429 and Retry-After, and an unconfigured service with 503 ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **admin:** every admin API request body refuses fields it does not define ([3830e51](https://github.com/PQCrypta/pqcrypta-proxy/commit/3830e5129d89c90b1f3a4813505fb2ea2beb68ed))
* **cli:** --test-certificates creates its directory, readable by its owner alone ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **conformance:** h3-conformance drives a suite whose pages are on a port of their own ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **pentests:** every finding is recorded and counted, and the old-TLS, SSTI, file-upload, gRPC, SRI and timing tests test what they name ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **proxy:** a backend's 101 to a request that asked for no upgrade is a 502, and its connection is not reused ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **startup:** the attestation's probes send a PROXY v2 LOCAL header where loopback is a trusted PROXY source ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))
* **tls:** HTTP/3 and the rustls TCP listener serve the configured primary certificate whatever its files are named, under every name it carries ([fe72525](https://github.com/PQCrypta/pqcrypta-proxy/commit/fe725255084fe11d085f1a28a683911e73cbe8d6))

## [0.31.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.31.1...v0.31.2) (2026-12-06)


### Bug Fixes

* **admin:** the canary action has a route of its own and reads its body with the JSON extractor, as application/json with known fields only ([41e762e](https://github.com/PQCrypta/pqcrypta-proxy/commit/41e762e40ce9e0d2298a88856622d4c6cecbae61))
* **security:** every key, nonce and token is drawn from AWS-LC's DRBG (secure_random); rand is kept for choices that protect nothing ([41e762e](https://github.com/PQCrypta/pqcrypta-proxy/commit/41e762e40ce9e0d2298a88856622d4c6cecbae61))

## [0.31.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.31.0...v0.31.1) (2026-12-04)


### Bug Fixes

* **compression:** check dcb streams with brotli-decompressor 6.4.2, which reads a dictionary copy that runs on into the window ([dbd1d45](https://github.com/PQCrypta/pqcrypta-proxy/commit/dbd1d4515e6f3c484800b44c5b8817bd67d5c66a))
* **quic:** a connection closed in the Initial space is not handshake-confirmed, and answers an Initial sent again before validation with another CONNECTION_CLOSE ([dbd1d45](https://github.com/PQCrypta/pqcrypta-proxy/commit/dbd1d4515e6f3c484800b44c5b8817bd67d5c66a))

## [0.31.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.30.2...v0.31.0) (2026-12-03)


### Features

* **masque:** CONNECT-IP (RFC 9484) over the [masque] allowlist ([ce9eeff](https://github.com/PQCrypta/pqcrypta-proxy/commit/ce9eeff16d52e990931e6671597b8336bf3d4b16))
* **metrics:** multipath QUIC path events at GET /metrics/paths ([ce9eeff](https://github.com/PQCrypta/pqcrypta-proxy/commit/ce9eeff16d52e990931e6671597b8336bf3d4b16))


### Bug Fixes

* **http3:** a CONNECT the listener does not terminate is answered 501 at once ([ce9eeff](https://github.com/PQCrypta/pqcrypta-proxy/commit/ce9eeff16d52e990931e6671597b8336bf3d4b16))

## [0.30.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.30.1...v0.30.2) (2026-12-02)


### Bug Fixes

* **webtransport:** the health operation is a GET, and a refusal with no body reaches the session as JSON ([b2b3b08](https://github.com/PQCrypta/pqcrypta-proxy/commit/b2b3b083b09770f7bce637a206cd679ce030b8e8))
* **webtransport:** the WAF reads a session's operation with the headers the session was opened with ([b2b3b08](https://github.com/PQCrypta/pqcrypta-proxy/commit/b2b3b083b09770f7bce637a206cd679ce030b8e8))

## [0.30.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.30.0...v0.30.1) (2026-12-02)


### Bug Fixes

* **webtransport:** an operation on a route that names a backend pool goes to a member of it ([0bae9d3](https://github.com/PQCrypta/pqcrypta-proxy/commit/0bae9d31253a26bf77bbd395722039ccf29ee40a))

## [0.30.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.29.0...v0.30.0) (2026-12-02)


### Features

* **headers:** Reporting-Endpoints, the W3C Reporting API's named endpoints ([e033f60](https://github.com/PQCrypta/pqcrypta-proxy/commit/e033f609c13124fcfd1462440490623c42af4144))


### Bug Fixes

* **deps:** pin-project-lite 0.2.19, 0.2.18 having been yanked ([e033f60](https://github.com/PQCrypta/pqcrypta-proxy/commit/e033f609c13124fcfd1462440490623c42af4144))
* **webtransport:** the WAF reads a session's operation as the JSON request it is forwarded as ([e033f60](https://github.com/PQCrypta/pqcrypta-proxy/commit/e033f609c13124fcfd1462440490623c42af4144))

## [0.29.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.28.1...v0.29.0) (2026-12-02)


### Features

* **compression:** one response pipeline for both listeners, with zstd and dictionary compression ([#347](https://github.com/PQCrypta/pqcrypta-proxy/issues/347)) ([0477ed3](https://github.com/PQCrypta/pqcrypta-proxy/commit/0477ed3a4920e1447fa596cc4a86c1f71959d9c1))

## [0.28.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.28.0...v0.28.1) (2026-11-30)


### Bug Fixes

* **tls:** a server name no certificate covers is refused over TCP, as over QUIC ([#345](https://github.com/PQCrypta/pqcrypta-proxy/issues/345)) ([855f26f](https://github.com/PQCrypta/pqcrypta-proxy/commit/855f26fe4e4150daf539ddd45d52fac34bde56e9))

## [0.28.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.27.1...v0.28.0) (2026-11-30)


### Features

* **pqc:** offer every TLS 1.3 group the providers carry, on TCP and QUIC ([#331](https://github.com/PQCrypta/pqcrypta-proxy/issues/331)) ([e9a70e1](https://github.com/PQCrypta/pqcrypta-proxy/commit/e9a70e1cb2f27be0134b3db9ac44c4059922b3be))


### Bug Fixes

* **pqc:** provider KEM key shares in the TLS encoding OpenSSL uses ([#331](https://github.com/PQCrypta/pqcrypta-proxy/issues/331)) ([1dc02ff](https://github.com/PQCrypta/pqcrypta-proxy/commit/1dc02ffeb6bfe1ef45924aa03e4d32977335f6ba))

## [0.27.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.27.0...v0.27.1) (2026-11-29)


### Bug Fixes

* **openssl:** session tickets survive TLS reloads ([#329](https://github.com/PQCrypta/pqcrypta-proxy/issues/329)) ([86d3e29](https://github.com/PQCrypta/pqcrypta-proxy/commit/86d3e29451f56dd6e9d6cb229b5cc7328ea5cd8d))

## [0.27.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.26.4...v0.27.0) (2026-11-29)


### Features

* **moq:** the upstream link uses the platform's post-quantum QUIC client ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))


### Bug Fixes

* **admin:** POST /reload without a body reloads the configuration; the mTLS admin listener takes its inherited socket and a client certificate is a credential; refusals are counted until a request is authenticated whole ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **backends:** a retried request keeps its Host; an HTTP/3 backend that sends GOAWAY is left for a new connection; HTTP/3 backends take their Initial suite on their own; a backend's TLS is rebuilt when its settings or files change; a response read whole is bounded in size and time ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **cache:** a lifetime too long to represent is 2^31 seconds, and a response with a field the cache cannot read is not stored ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **challenge:** the salt is signed with the challenge, and an expiry is never past the challenge lifetime ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **config:** environment overlays merge as values; zero-trust mode is validated on every load, pools included ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **conformance:** per-peer tables are bounded; black-holed datagrams are counted per peer; reordering ports send one datagram per transmit; q-retry watches each peer once; version negotiation is judged per peer; QPACK tests need room for their entries; client exits are recorded for catalogue tests ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **cors:** Vary keeps the backend's fields ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **crawler:** crawler verification lookups and their table are bounded ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **delegated-credentials:** a renewal run as the certificates' owner writes them itself ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **ech:** a node whose name does not resolve fails alone ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **fingerprint:** a ClientHello split over records is fingerprinted whole; both layers classify alike and refuse scanners on every transport; the suspicious rate is counted per window ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **http3:** an event stream's response carries the headers every response does ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **http3:** what remains of a request body after its answer is drained within set bounds ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **limits:** a request body is read against a pace on every listener (security.body_timeout_secs, body_min_rate) ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **limits:** IPv6 clients are grouped by /64 when unset; client-chosen keys have a table of their own; a route's own rate limit is its requests' bucket ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **listeners:** a handshake behind a load balancer is attributed to the client the PROXY header names ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **logs:** quotes and backslashes in quoted access-log fields are escaped; detect_bots_from_logs reads the Host at its place and handles IPv6 ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **moq:** a new group is asked for on the relay's subscription, once; the cache count follows every object out of the cache; an unanswered FETCH lets its sink go ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **moq:** object deltas never go negative; request updates are held to MAX_REQUEST_UPDATES and the rate limits; a fill's filters are held to a request's ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **openssl:** the SNI map's names are lowercased and a domain that fails to load keeps its context; an ML-DSA companion is loaded only with signatures on and only as a matching pair ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **pqc:** a handshake that agrees an experimental post-quantum group is post-quantum ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **redirect:** the plain-HTTP redirect names only a host it serves ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **security:** a verified crawler's first burst is not an abuse block ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **shadow:** mirrored requests read their body as every buffered body is read, and are bounded in number ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **speedtest:** a session's streams end with it and a command has a deadline; usage and meters are bounded per network ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **startup:** the mTLS probe reads the listener's verdict and says when it could not run ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **strip-json:** strip_response_json_fields applies to every JSON response on every listener ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **tls:** the session cache and ticketer survive TLS reloads; a reloaded configuration's TLS settings reach every TCP listener ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **waf:** scanner-probe path rules read the canonical path; every Content-Encoding line is decoded; multipart parts are read as a parser reads them ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **websocket:** a tunnel holds its connection's place and an exchange in flight until it ends ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **webtransport:** a peer's stream reaches its session when it opens; flow-control limits are sent only when they rise; a CONNECT stream that ends inside a capsule is reset ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))
* **webtransport:** stream and datagram requests are held to the address's block, rate limit and the route gate; an origin's entry leaves with its last session ([bf65a4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf65a4ef45711a7cf91b382fc77ed8156cd8e2ac))

## [0.26.4](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.26.3...v0.26.4) (2026-11-29)


### Bug Fixes

* **telemetry:** a cascade impairment's step count is bounded ([933c70a](https://github.com/PQCrypta/pqcrypta-proxy/commit/933c70abad302d1a7969b84c0a11fa087164615b))

## [0.26.3](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.26.2...v0.26.3) (2026-11-29)


### Security

* [GHSA-v682-4ff3-5pjm](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-v682-4ff3-5pjm): The response cache stored a 304 Not Modified and served it to requests that held no copy (all versions before 0.26.3).
* [GHSA-xfc5-32cw-xrqq](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-xfc5-32cw-xrqq): CRS skipped the body of a request without a Content-Length once it reached max_body_scan_bytes (all versions before 0.26.3).

### Bug Fixes

* **cache:** a 304 is never stored ([bce8c55](https://github.com/PQCrypta/pqcrypta-proxy/commit/bce8c553525a77b7aa4f2fe65e9384b02044ea13))
* **waf:** CRS reads the whole body however it was framed ([552842c](https://github.com/PQCrypta/pqcrypta-proxy/commit/552842cb986a90833968259cc705502e27005833))

## [0.26.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.26.1...v0.26.2) (2026-11-29)


### Security

* [GHSA-572v-6rjh-r9j9](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-572v-6rjh-r9j9): Forwarding headers a client sent about itself were passed to backends (all versions before 0.26.2).
* [GHSA-8gjp-crm8-qg5w](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-8gjp-crm8-qg5w): 0-RTT replay protection could be skipped by a ClientHello split across TCP segments (all versions before 0.26.2).
* [GHSA-86jw-h76p-26gg](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-86jw-h76p-26gg): A percent-encoded spelling of a path could be routed past the guard of the route that names it (all versions before 0.26.2).

### Bug Fixes

* **routing:** the path routed, limited and judged is the name the origin serves; forwarding fields a client claims stay with the client ([48be282](https://github.com/PQCrypta/pqcrypta-proxy/commit/48be282b5281dd27605f006e99e14f710f374ba7))

## [0.26.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.26.0...v0.26.1) (2026-11-29)


### Bug Fixes

* **config:** a reload that could not read the config file is retried when its owner or mode changes ([f3b0a0a](https://github.com/PQCrypta/pqcrypta-proxy/commit/f3b0a0aa8bdc1b3cfd0d86ccae436b1d8eddeec6))

## [0.26.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.25.0...v0.26.0) (2026-11-28)


### Security

* [GHSA-c6c9-wxf2-mh63](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-c6c9-wxf2-mh63): Over TCP, a signed route's request body reached the backend before its Content-Digest was checked (versions 0.18.0 to 0.25.0).

### Features

* **pqc:** the key-exchange policy in every QUIC application's own terms ([02b3533](https://github.com/PQCrypta/pqcrypta-proxy/commit/02b3533461c92d7fc59b744b7209d6c7ffff18da))


### Bug Fixes

* **admin:** the public /health says only that the node is up ([02b3533](https://github.com/PQCrypta/pqcrypta-proxy/commit/02b3533461c92d7fc59b744b7209d6c7ffff18da))
* **route_gate:** a signed request's body is verified whole before any of it is forwarded, on every transport ([02b3533](https://github.com/PQCrypta/pqcrypta-proxy/commit/02b3533461c92d7fc59b744b7209d6c7ffff18da))

## [0.25.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.24.3...v0.25.0) (2026-11-28)


### Features

* **quic:** one admission for every application a QUIC connection negotiates ([619bbc1](https://github.com/PQCrypta/pqcrypta-proxy/commit/619bbc12d8d8807501027c9097285291aac08d94))
* **webtransport:** WebTransport over QUIC (draft-vvv-webtransport-quic, ALPN wq-vvv-01) ([619bbc1](https://github.com/PQCrypta/pqcrypta-proxy/commit/619bbc12d8d8807501027c9097285291aac08d94))

## [0.24.3](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.24.2...v0.24.3) (2026-11-26)


### Bug Fixes

* **conformance:** q-multipath keeps the connection on which the client opened a path ([b92a443](https://github.com/PQCrypta/pqcrypta-proxy/commit/b92a44316bb71295f0ec3242815edce5b9f2064f))

## [0.24.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.24.1...v0.24.2) (2026-11-26)


### Bug Fixes

* **conformance:** q-multipath judges RFC 10069's negotiation, and names a client on a draft codepoint ([04c985a](https://github.com/PQCrypta/pqcrypta-proxy/commit/04c985ae713df9ea9bb10ae0568febfb3844c3c5))

## [0.24.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.24.0...v0.24.1) (2026-11-26)


### Bug Fixes

* **moq:** an upstream that refuses a FETCH leaves its range Unknown; a fill to the end of a group asks for it as the draft does ([a214707](https://github.com/PQCrypta/pqcrypta-proxy/commit/a21470791495029caadddc4fcae9e1abfa820027))

## [0.24.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.23.1...v0.24.0) (2026-11-25)

### Bug Fixes

* **moq:** a session closed with a draft-23 code is named as sent on draft 22 ([888bf48](https://github.com/PQCrypta/pqcrypta-proxy/commit/888bf48))

### Tests

* **moq:** another implementation's relay as the upstream, live, with draft-22 and draft-23 subscribers; run against moqtail 0.19.0 (docs/MOQ.md) ([7312f5c](https://github.com/PQCrypta/pqcrypta-proxy/commit/7312f5c))

This is 0.24.0 rather than 0.23.2: the release was computed while v0.23.1 had no tag, so earlier features were counted again. Nothing else changed since 0.23.1.

## [0.23.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.23.0...v0.23.1) (2026-11-25)


### Bug Fixes

* **deploy:** the post-deploy gate opens the proxy's own WebTransport sessions on every node the site lists ([44b1262](https://github.com/PQCrypta/pqcrypta-proxy/commit/44b12628722ec4f3553b23ea1ffdea3b32434b04))
* **quic:** the speed test and the telemetry wall are served with no route on every port, as on 4433 before 0.23.0 ([7bac12f](https://github.com/PQCrypta/pqcrypta-proxy/commit/7bac12f62bd23c3f80dbd0409e0a019a785aa24a))

## [0.23.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.22.4...v0.23.0) (2026-11-25)


### Features

* **quic:** the QUIC listener serves webtransport_port; one WebTransport implementation ([fbfebde](https://github.com/PQCrypta/pqcrypta-proxy/commit/fbfebdeb10848142a56a5e71d937522327c9a411))

## [0.22.4](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.22.3...v0.22.4) (2026-11-25)


### Bug Fixes

* **webtransport:** one admission for every entrance: Origin, per-client and per-origin caps ([a10dd2d](https://github.com/PQCrypta/pqcrypta-proxy/commit/a10dd2ddced503698797a3c087953d3ff8e336ab))

## [0.22.3](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.22.2...v0.22.3) (2026-11-24)


### Bug Fixes

* **moq:** a silent publisher of a namespace does not hold a FETCH ([e19aff5](https://github.com/PQCrypta/pqcrypta-proxy/commit/e19aff54b5ae666e1323fcabecf51a824143c7f1))

## [0.22.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.22.1...v0.22.2) (2026-11-24)


### Bug Fixes

* **moq:** a FETCH past the cache is filled through the namespace's publisher ([2ef26fd](https://github.com/PQCrypta/pqcrypta-proxy/commit/2ef26fd3dfb8615bbc7b489f71a234a9a008f02c))

## [0.22.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.22.0...v0.22.1) (2026-11-24)


### Bug Fixes

* **webtransport:** WT_CLOSE_SESSION's message is at most 1024 bytes of UTF-8, and stream data after it resets the CONNECT stream with H3_MESSAGE_ERROR (draft-ietf-webtrans-http3-17 section 6); the session's end waits a moment for the peer's FIN, which follows at once ([9bf8053](https://github.com/PQCrypta/pqcrypta-proxy/commit/9bf8053311d8c0eac79917926f6d1dd1bde56868))

## [0.22.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.21.4...v0.22.0) (2026-11-24)

WebTransport over HTTP/3 as draft-ietf-webtrans-http3-17 has it, on the QUIC listener: its settings, its session rules, and per-session flow control with the CONNECT stream's capsules.


### Features

* **webtransport:** draft 17's session rules at the listener: SETTINGS_WT_ENABLED, no request before the client's SETTINGS, one session without flow control, and a browser's Origin verified at /moq ([e695536](https://github.com/PQCrypta/pqcrypta-proxy/commit/e695536da5ab231eeab15add16aaa804a5986a58))
* **webtransport:** every :protocol token reaches the listener, and the h3 fork speaks WebTransport draft 17's settings ([416c5ff](https://github.com/PQCrypta/pqcrypta-proxy/commit/416c5ffad0352689925e439c6f978a9409e23b57))
* **webtransport:** per-session flow control and the CONNECT stream's capsules (draft-ietf-webtrans-http3-17 sections 5 and 6) ([ce174bc](https://github.com/PQCrypta/pqcrypta-proxy/commit/ce174bc9297c479f5e682305d7ba105e93df4924))

## [0.21.4](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.21.3...v0.21.4) (2026-11-24)


### Bug Fixes

* **webtransport:** a WebTransport stream that arrives alone is accepted at once ([d89dcfa](https://github.com/PQCrypta/pqcrypta-proxy/commit/d89dcfafbf6bb6c6892c68f2629ae9a99d3b6bcb))

## [0.21.3](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.21.2...v0.21.3) (2026-11-24)


### Bug Fixes

* **moq:** a session's end is not a CLOSED_CONTROL_STREAM error ([2c1669f](https://github.com/PQCrypta/pqcrypta-proxy/commit/2c1669f89d45a87a1b36b73007c532e138d280f1))
* **webtransport:** a stream whose first data comes after its header reaches its session ([555847e](https://github.com/PQCrypta/pqcrypta-proxy/commit/555847e92ff61b6c03744a781057f18cedc09130))

## [0.21.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.21.1...v0.21.2) (2026-11-23)


### Bug Fixes

* **moq:** a session's cleanup runs however it ends, a WebTransport session's end is its own, and each session ends with one log line ([#284](https://github.com/PQCrypta/pqcrypta-proxy/pull/284))

## [0.21.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.21.0...v0.21.1) (2026-11-23)


### Bug Fixes

* **moq:** serve native QUIC sessions whatever 0-RTT did ([b172984](https://github.com/PQCrypta/pqcrypta-proxy/commit/b172984d480857ddeaeab424318c52c71b7e1dd8))

## [0.21.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.20.0...v0.21.0) (2026-11-23)


### Features

* **security:** blocklist_files, further synced lists held with blocked_ips.json ([62221f5](https://github.com/PQCrypta/pqcrypta-proxy/commit/62221f516a06c782edd3fe78d077d91aef0b0408))
* **security:** fingerprint bans in synced lists; WAF verdicts carry the JA4 ([8ce9c62](https://github.com/PQCrypta/pqcrypta-proxy/commit/8ce9c62114266dc319e4868358e639e02a8c034c))


### Bug Fixes

* **admin:** --admin reads only [admin], --moq-token only [moq] ([e942f7c](https://github.com/PQCrypta/pqcrypta-proxy/commit/e942f7c5aa0864d20dc7ba7e4f77c14c1e7cf2ba))
* **canary:** a cohort gives the canary its share of the clients exactly ([7e21b8c](https://github.com/PQCrypta/pqcrypta-proxy/commit/7e21b8c4ebeb264efdf0fbbc1f83ee4d1f0b697b))
* **canary:** the cohort key maps to its placement ([2e7ee0e](https://github.com/PQCrypta/pqcrypta-proxy/commit/2e7ee0ea2cd57a663d57df6b3bdea0e38c0bc299))
* **ech:** a reload the proxy refuses is logged with the reason, not ended silently by set -e ([532aa91](https://github.com/PQCrypta/pqcrypta-proxy/commit/532aa9115b8b2f3c476f71795d384884b0e54b8f))
* **pentests:** the integrity preflight counts a tester the fail2ban allowlist names by host name ([cb3fbbf](https://github.com/PQCrypta/pqcrypta-proxy/commit/cb3fbbf1e611b0a0d0c2ca13ca77c2b8da4c5f84))
* **waf:** a verified crawler's own address skips the user-agent identity rules ([ce02830](https://github.com/PQCrypta/pqcrypta-proxy/commit/ce028309aae58c2943eb9000006f8699eac9719b))

## [0.20.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.19.1...v0.20.0) (2026-11-23)


### Features

* **moq:** Media over QUIC relay (draft-ietf-moq-transport 23 and 22) ([e5fe7bb](https://github.com/PQCrypta/pqcrypta-proxy/commit/e5fe7bb3f89468a6a1c9caa597a5d634ea20f0e5))
* **quic:** RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset) ([0e1a457](https://github.com/PQCrypta/pqcrypta-proxy/commit/0e1a457ff4c4cb4d29013c1175f67de48f4465f0))


### Bug Fixes

* **metrics:** QUIC connections are counted by the application they negotiate; DNS over QUIC is its own protocol ([f6793d5](https://github.com/PQCrypta/pqcrypta-proxy/commit/f6793d516399768605662e697d1a009a39a0b353))
* **quic:** answer a refused ClientHello that spans two Initial packets ([7d33c4d](https://github.com/PQCrypta/pqcrypta-proxy/commit/7d33c4d5ec0282b2ae4773f7aeb42fdbbaf869de))
* **webtransport:** end sessions with WT_CLOSE_SESSION, carry application error codes, reset with RESET_STREAM_AT ([8b21ad7](https://github.com/PQCrypta/pqcrypta-proxy/commit/8b21ad7fba454686bb5399c5e743bd4293cd1de8))

## [0.19.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.19.0...v0.19.1) (2026-11-22)


### Bug Fixes

* **deps:** url 2.5.9 (RUSTSEC-2026-0592, a stack overflow in Url::origin on nested blob: URLs) ([4f84442](https://github.com/PQCrypta/pqcrypta-proxy/commit/4f844420895396ed8065ea94a93f05e091649ad7))
* **security:** the challenge page names its own icon, so a browser asks for nothing its policy refuses ([8e8cd13](https://github.com/PQCrypta/pqcrypta-proxy/commit/8e8cd13fba036410182c2d04ae9bb801fb5b8ee2))
* **tls:** a ClientHello OpenSSL would refuse for its signature_algorithms_cert is served by rustls, which sends a chain of its choice (RFC 8446 section 4.4.2.2) ([bf9c736](https://github.com/PQCrypta/pqcrypta-proxy/commit/bf9c736840a4bdb7d0c2dbd6152b4b8983e09307))

## [0.19.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.18.0...v0.19.0) (2026-11-22)


### Features

* --test-certificates writes self-signed ECDSA P-256 and ML-DSA-87 certificates for testing ([deeaf66](https://github.com/PQCrypta/pqcrypta-proxy/commit/deeaf66e7fb7c0a8a921a8c24ae2212df6e09a3e))
* **metrics:** requests by country and declared body size, and each served certificate's expiry ([deeaf66](https://github.com/PQCrypta/pqcrypta-proxy/commit/deeaf66e7fb7c0a8a921a8c24ae2212df6e09a3e))
* **security:** a proof-of-work challenge in place of a heuristic block for page loads ([security.challenge], [routes.security] challenge) ([deeaf66](https://github.com/PQCrypta/pqcrypta-proxy/commit/deeaf66e7fb7c0a8a921a8c24ae2212df6e09a3e))
* **waf:** an exclusion may name the host it applies on ([99d3226](https://github.com/PQCrypta/pqcrypta-proxy/commit/99d32260c96faeaf562d81e975dc6bef586f7b7e))


### Bug Fixes

* **config:** a manual reload reads and parses the file on the blocking pool ([99d3226](https://github.com/PQCrypta/pqcrypta-proxy/commit/99d32260c96faeaf562d81e975dc6bef586f7b7e))
* **config:** a reload that moves the CRS watch no longer deadlocks with the watcher ([99d3226](https://github.com/PQCrypta/pqcrypta-proxy/commit/99d32260c96faeaf562d81e975dc6bef586f7b7e))
* **fingerprint:** the built-in table holds only observed fingerprints ([deeaf66](https://github.com/PQCrypta/pqcrypta-proxy/commit/deeaf66e7fb7c0a8a921a8c24ae2212df6e09a3e))
* **speedtest:** the stream limit fits the page's QUIC upload pool, and transfers draw their allowance as the bytes move ([99d3226](https://github.com/PQCrypta/pqcrypta-proxy/commit/99d32260c96faeaf562d81e975dc6bef586f7b7e))
* **tls:** one server_name reader before the handshake, read as rustls reads it for the handshake ([28f21b5](https://github.com/PQCrypta/pqcrypta-proxy/commit/28f21b5c6aa14e948114ecac1cf59b5223285936))
* **waf:** %uXXXX in t:urlDecodeUni through ModSecurity's Unicode map (code page 20127), else the low byte ([bb01bf8](https://github.com/PQCrypta/pqcrypta-proxy/commit/bb01bf80486128588973ecf20a740c4aebac6344))
* **waf:** a body CRS reads is inspected off the async worker from 16 KiB, its cost following its arguments, not its bytes ([af51eb6](https://github.com/PQCrypta/pqcrypta-proxy/commit/af51eb64d1377e318f962bda064539991ef24249))
* **waf:** braced byte escapes (\x{e2}) are bytes, as in PCRE without UTF mode ([470dbd2](https://github.com/PQCrypta/pqcrypta-proxy/commit/470dbd205ce9ef9e27aae6c39e19d4bbca2abd04))
* **waf:** key-selection regexes compiled once and matched as ModSecurity v3 does (bytes, ASCII case folding), never cloned per value ([a0ce085](https://github.com/PQCrypta/pqcrypta-proxy/commit/a0ce085fdfd8d55f517a025b86916627dc14ddc0))
* **waf:** macros expand any variable (%{ARGS._method}); crs_conformance: the server's HTTP/1 framing (CR/LF in a field refused, chunked de-chunked, no length no body) ([76b984a](https://github.com/PQCrypta/pqcrypta-proxy/commit/76b984a41c98af00b373bf085ec978f00c96a320))
* **waf:** multiMatch runs the operator at every transformation stage, as ModSecurity ([c8f743d](https://github.com/PQCrypta/pqcrypta-proxy/commit/c8f743d7c46e7f174ab96cfa4a38676b18826dc6))
* **waf:** rule messages as ModSecurity logs them; the CRS corpus's every stage and expectation ([5ada641](https://github.com/PQCrypta/pqcrypta-proxy/commit/5ada6414e1b36277263059cdce863d69738d82b3))
* **waf:** t:normalizePath(Win) and t:escapeSeqDecode ported from libmodsecurity v3 ([172f9ec](https://github.com/PQCrypta/pqcrypta-proxy/commit/172f9ec6b276ec3e35bf4fa167c8792e738602ca))

## [0.18.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.17.3...v0.18.0) (2026-11-21)


### Features

* **waf:** the OWASP Core Rule Set beside the native rules ([waf.crs]) ([e076ffd](https://github.com/PQCrypta/pqcrypta-proxy/commit/e076ffd99aae45d22779b6a2b14f4924ad450bc5))


### Bug Fixes

* **config:** the watcher follows the CRS directory across reloads (a rule set turned on after start was not watched) ([26aae60](https://github.com/PQCrypta/pqcrypta-proxy/commit/26aae60f28f72f32d85b44d03639520990255213))
* **load-balancer:** reserve capacity atomically; canary rollback on responses ([63c7ca9](https://github.com/PQCrypta/pqcrypta-proxy/commit/63c7ca98d53cd4260d28d79166699de96ddf1c01))
* **pentests:** the integrity preflight queries with the sealed DB credential and checks every API instance ([8fecea8](https://github.com/PQCrypta/pqcrypta-proxy/commit/8fecea8cf296d4592fd5151e6eb895870cf61e1b))
* **rate-limit:** rolling windows in Redis and on each node ([1d294df](https://github.com/PQCrypta/pqcrypta-proxy/commit/1d294df7bda585d39c63704fdd2452963c96f758))
* **waf:** `@rx` matched as PCRE matches for ModSecurity: bytes, ASCII classes and case, DOTALL ([b3ed78d](https://github.com/PQCrypta/pqcrypta-proxy/commit/b3ed78de2efc22f761f97a08ab80f41d69a7abc4))
* **waf:** bytes that are not UTF-8 kept as themselves, so `@validateUtf8Encoding` and `@validateByteRange` judge the request's bytes ([47c23b7](https://github.com/PQCrypta/pqcrypta-proxy/commit/47c23b793c04e64735ad6c89c1384995a3b290af))
* **waf:** CRS verdicts name the variables that matched (names, never values); ctl:ruleRemoveTargetById takes a regular expression ([5077f6c](https://github.com/PQCrypta/pqcrypta-proxy/commit/5077f6c5a86118c47c916759efb177c98fab8874))
* **waf:** ctl:ruleRemoveTargetByTag in the CRS engine (CRS 941010's XSS path exclusion) ([5ca1238](https://github.com/PQCrypta/pqcrypta-proxy/commit/5ca1238fce7e71fd20427dfcf04500ac978e0d2c))
* **waf:** regular-expression selections compare keys case-insensitively (CRS 922110 never fired) ([9c92ab3](https://github.com/PQCrypta/pqcrypta-proxy/commit/9c92ab3d47f783c9dc6bd8b60a4959b726819355))
* **waf:** request bodies as ModSecurity reads them (XML in the XML collection, REQUEST_BODY after URLENCODED/JSON or when forced, REQBODY_PROCESSOR from the head), ctl:forceRequestBodyVariable, ctl:ruleRemoveByTag, UNIQUE_ID ([9518f23](https://github.com/PQCrypta/pqcrypta-proxy/commit/9518f23b0b0a8e9256e8aba190aa925f93bc3914))
* **waf:** REQUEST_URI, REQUEST_FILENAME and REQUEST_BASENAME URI-decoded, as libmodsecurity v3 sets them ([9eb3d35](https://github.com/PQCrypta/pqcrypta-proxy/commit/9eb3d356d058786f808574b3bfc3012ffacfff83))
* **waf:** the multipart processor as libmodsecurity v3's (strict checks, MULTIPART_* flags, FILES_SIZES, FILES_COMBINED_SIZE, bytes not text) ([de7b726](https://github.com/PQCrypta/pqcrypta-proxy/commit/de7b7261abd317a280db302c767800ec7c392922))
* **waf:** URL decoding as ModSecurity's (+ to a space, non-strict escapes, on bytes) ([61f2181](https://github.com/PQCrypta/pqcrypta-proxy/commit/61f218183f66366f1a52350f5bcd39be5bee0758))

## [0.17.3](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.17.2...v0.17.3) (2026-11-18)


### Bug Fixes

* **tls:** name a session ID context, so a session resumes while client certificates are requested ([0500a9d](https://github.com/PQCrypta/pqcrypta-proxy/commit/0500a9d2918b24c26bb6b57625e1e3df3bd0c6d0))

## [0.17.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.17.1...v0.17.2) (2026-11-18)


### Bug Fixes

* **scripts:** the config drift check refuses a copy that holds a secret's value, not one without the token placeholder ([1d55fd6](https://github.com/PQCrypta/pqcrypta-proxy/commit/1d55fd620b3eac0eb723e05e9e711a3339a53750))

## [0.17.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.17.0...v0.17.1) (2026-11-18)


### Bug Fixes

* **startup:** probe the connection-rate limit once the startup grace has ended ([4553029](https://github.com/PQCrypta/pqcrypta-proxy/commit/4553029755e23164563f56c157af1f039c9416c9))

## [0.17.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.16.0...v0.17.0) (2026-11-18)


### Security

* [GHSA-xp2j-wp95-2j2f](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-xp2j-wp95-2j2f): A generated admin API token was written to standard error and the log (versions 0.3.0 to 0.16.0).
* [GHSA-p42p-5q6x-h4h9](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-p42p-5q6x-h4h9): Extended CONNECT requests on HTTP/3 and WebTransport sessions bypassed route gates, per-route limits and route policy (versions 0.3.0 to 0.16.0).
* [GHSA-96wm-f558-px7v](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-96wm-f558-px7v): A signed request could be accepted again after its HMAC nonce was forgotten (versions 0.3.0 to 0.16.0).

### Features

* `--admin METHOD PATH`, a signed request to this node's admin API ([772ae8c](https://github.com/PQCrypta/pqcrypta-proxy/commit/772ae8c39b85a8b9a8462ffbe3cea8188e97d563))
* **admin:** `metrics_token`, a token that reads the metrics alone, unsigned ([34e5d4e](https://github.com/PQCrypta/pqcrypta-proxy/commit/34e5d4e5becf68fdf348f2c5e70ad8395834530e))
* per-route JA4 allowlist; an mTLS route answers 421 over HTTP/3 without a certificate ([4b9b66e](https://github.com/PQCrypta/pqcrypta-proxy/commit/4b9b66e1f1b4bba5de906934746c97fd18aab664))
* secret settings named by systemd credential or file, so the configuration holds no secret ([fcb6cce](https://github.com/PQCrypta/pqcrypta-proxy/commit/fcb6ccee70b58390f57cecd176b896622b21a78c))


### Bug Fixes

* every request path meets its route's gates and policy; decoding within the body budget; secrets erased and kept off logs ([df82f79](https://github.com/PQCrypta/pqcrypta-proxy/commit/df82f790961077395b26acda1bd0fb1543f73740))

## [0.16.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.15.0...v0.16.0) (2026-11-17)


### Features

* **cache:** read HTTP dates in all three forms RFC 9110 lists ([e421953](https://github.com/PQCrypta/pqcrypta-proxy/commit/e4219539d5be0b91739adf9f3f461c756df01987))


### Bug Fixes

* **deps:** replace chrono, now unmaintained (RUSTSEC-2026-0543), with jiff ([b954df6](https://github.com/PQCrypta/pqcrypta-proxy/commit/b954df6f3c2990a79ff18616abf0140d8640833d))

## [0.15.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.14.1...v0.15.0) (2026-11-16)


### Features

* **release:** signed build provenance for the binary, and the image published to GHCR ([2721ad2](https://github.com/PQCrypta/pqcrypta-proxy/commit/2721ad23360cb5709672a018e26c608738d1809e))

## [0.14.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.14.0...v0.14.1) (2026-11-16)


### Bug Fixes

* JWT rate-limit settings checked at load, and jsonwebtoken 12 ([7424508](https://github.com/PQCrypta/pqcrypta-proxy/commit/7424508d53992fe5c2b7d891742499ed908aae71))

## [0.14.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.13.3...v0.14.0) (2026-11-16)


### Security

* [GHSA-6vmf-v85f-vxrc](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-6vmf-v85f-vxrc): WebTransport streams that withheld their end grew the proxy's memory until it was killed (versions 0.2.1 to 0.13.3); reported in #223.

### Features

* backend health probed in the background, by HTTP where a path is set ([84913a3](https://github.com/PQCrypta/pqcrypta-proxy/commit/84913a3c305c4ef450e646b2440d245c1bc9fa1a))
* settings and features do what their documents say ([543dffc](https://github.com/PQCrypta/pqcrypta-proxy/commit/543dffc7815aa082b5e42c79424d826ba8912e59))


### Bug Fixes

* a build without the pqc feature links no OpenSSL ([048ba90](https://github.com/PQCrypta/pqcrypta-proxy/commit/048ba90c906b8228b0a31e526605ab9a81b5575f))
* every setting has one default, and the documents state it from the code ([ff8923d](https://github.com/PQCrypta/pqcrypta-proxy/commit/ff8923df0948334aba06005ee0d40b06a2f7eeb6))
* WebTransport stream reads count against the session's share and the body budget ([cb2eb6a](https://github.com/PQCrypta/pqcrypta-proxy/commit/cb2eb6abdc9c2a6d7e32af69a8d6d03dbb5ed145))

## [0.13.3](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.13.2...v0.13.3) (2026-11-14)


### Bug Fixes

* --watch-config can be turned off; the help and module docs describe the proxy plainly ([2d98f8b](https://github.com/PQCrypta/pqcrypta-proxy/commit/2d98f8b29b729494643ea6ae6a1f3aee2752995c))

## [0.13.2](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.13.1...v0.13.2) (2026-11-14)


### Bug Fixes

* a connection opened just before shutdown has its first request answered ([e6906d9](https://github.com/PQCrypta/pqcrypta-proxy/commit/e6906d97b15400792928c7191b274ff3d84c06fc))
* the socket unit opens its sockets once the host firewall has its rules ([4d2a746](https://github.com/PQCrypta/pqcrypta-proxy/commit/4d2a74667ec62ca76730877e403a84bd9f19be13))

## [0.13.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.13.0...v0.13.1) (2026-11-14)


### Bug Fixes

* the connection-rate limit waits ten seconds after the process starts before it counts ([37bd766](https://github.com/PQCrypta/pqcrypta-proxy/commit/37bd76603f0c1d8acf5dd2761ac55b168b259f1b))
* the socket unit stands apart from the service, so its sockets outlive a restart ([b28675c](https://github.com/PQCrypta/pqcrypta-proxy/commit/b28675c42ff351bb508e09d7183eb1e426428ff7))

## [0.13.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.12.1...v0.13.0) (2026-11-14)


### Features

* listening sockets from the service manager (systemd socket activation), so a restart refuses no connection ([ab86104](https://github.com/PQCrypta/pqcrypta-proxy/commit/ab8610462aee2c8514d8e6ab37ecb6d3332eacb2))


### Bug Fixes

* a redirect route joins the rest of the path to its target at a segment boundary ([70a67c6](https://github.com/PQCrypta/pqcrypta-proxy/commit/70a67c63afa9a02addc98c3288122cda2a7645e2))
* HTTP/3 idle close and header resolution beside the accept loop; ClientHello peek paced by the kernel; peer-driven log lines below warning ([09b33ab](https://github.com/PQCrypta/pqcrypta-proxy/commit/09b33ab32ebe5fc041b11ec12147fcf7ce6050f9))
* scripts/deploy.sh installs a given binary on each node, validated, with the previous kept and put back on failure ([b691732](https://github.com/PQCrypta/pqcrypta-proxy/commit/b691732afc8e0689dc1b684deed5160bddfd8d5e))

## [0.12.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.12.0...v0.12.1) (2026-11-13)


### Bug Fixes

* require_hybrid shapes the QUIC listener's experimental groups as it does TCP's ([331af4d](https://github.com/PQCrypta/pqcrypta-proxy/commit/331af4d17346ad186789f614f0f73c1ba07717f9))
* the delegated-credential script runs the OpenSSL the proxy links ([d8cf2b1](https://github.com/PQCrypta/pqcrypta-proxy/commit/d8cf2b1b9589b89a0e65b1f39882de99b2669b14))

## [0.12.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.11.1...v0.12.0) (2026-11-13)


### Features

* QUIC offers the TCP listener's groups and suites ([5516fbc](https://github.com/PQCrypta/pqcrypta-proxy/commit/5516fbc8d2ecbcc96a07ce29e2ea1d3694446ff6))

## [0.11.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.11.0...v0.11.1) (2026-11-13)


### Security

* [GHSA-2x5f-g7rf-883h](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-2x5f-g7rf-883h): Tables keyed by client-chosen values grew without bound or cost a full pass per new key (all versions before 0.11.1).

### Bug Fixes

* bound every table a client can add to; decline early data the replay guard cannot vouch for ([d3bbf13](https://github.com/PQCrypta/pqcrypta-proxy/commit/d3bbf13068b482da8c2c8cdeaf4b0511b0c2f128)), closes [#184](https://github.com/PQCrypta/pqcrypta-proxy/issues/184)

## [0.11.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.10.0...v0.11.0) (2026-11-13)


### Features

* TLS over TCP compresses certificates with brotli, zlib or zstd, whichever the client asks for and the OpenSSL build has, and logs what each makes of the chain ([93d7bc8](https://github.com/PQCrypta/pqcrypta-proxy/commit/93d7bc8addd29affe9f0d32ff37d2ef0395077a9))


### Bug Fixes

* a post-quantum group counts as available only under its own name ([9b82fac](https://github.com/PQCrypta/pqcrypta-proxy/commit/9b82fac3ab743eccd12904f35d9ea9e02f17aae7))
* an opened ECH ClientHelloInner must carry encrypted_client_hello of type inner and offer TLS 1.3 alone, and one that breaks a rule ends the handshake (RFC 9849 section 7.1) ([2d25565](https://github.com/PQCrypta/pqcrypta-proxy/commit/2d255651a9d18d3bc75d89704be4c3eb91797ad7))
* ECH ech_outer_extensions are expanded in one ordered pass over the outer hello, each named once, never encrypted_client_hello (RFC 9849 section 5.1) ([2d25565](https://github.com/PQCrypta/pqcrypta-proxy/commit/2d255651a9d18d3bc75d89704be4c3eb91797ad7))
* PQC support, the post-quantum groups offered and ML-DSA availability are read from the linked OpenSSL, not from an openssl binary at a configured path ([9b82fac](https://github.com/PQCrypta/pqcrypta-proxy/commit/9b82fac3ab743eccd12904f35d9ea9e02f17aae7))


### Build System

* CI, the release binary and the container build OpenSSL 4.0.3, checked against its SHA-256, with zlib, brotli and zstd; the binary and image link it all statically ([93d7bc8](https://github.com/PQCrypta/pqcrypta-proxy/commit/93d7bc8))


### Code Refactoring

* pqc.openssl_path and pqc.openssl_lib_path are removed, as nothing runs an OpenSSL binary (a configuration that sets them is told they are ignored); PqcCapabilities::detect and verify_openssl_provider take no configuration ([9b82fac](https://github.com/PQCrypta/pqcrypta-proxy/commit/9b82fac))


### Documentation

* accept_ch names current client hints and asks only for hints something reads ([93d7bc8](https://github.com/PQCrypta/pqcrypta-proxy/commit/93d7bc8))


## [0.10.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.9.0...v0.10.0) (2026-11-12)


### Features

* telemetry impairments act on a stream's real data (delay, jitter, bandwidth, disconnect), and loss drops real packets on the session's path ([82b6026](https://github.com/PQCrypta/pqcrypta-proxy/commit/82b60261d31055ce85b607ecce1fc74f0ce74a1a))
* telemetry streams carry real payload, stamped, so the client measures throughput and arrival delay from what it receives ([82b6026](https://github.com/PQCrypta/pqcrypta-proxy/commit/82b60261d31055ce85b607ecce1fc74f0ce74a1a))
* the telemetry stats stream reports the packets QUIC lost and its congestion events ([82b6026](https://github.com/PQCrypta/pqcrypta-proxy/commit/82b60261d31055ce85b607ecce1fc74f0ce74a1a))


### Bug Fixes

* a telemetry session draws on the speed test's download allowance, pauses while its page is hidden, and ends every task it started when it ends ([82b6026](https://github.com/PQCrypta/pqcrypta-proxy/commit/82b60261d31055ce85b607ecce1fc74f0ce74a1a))

## [0.9.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.8.0...v0.9.0) (2026-11-12)


### Features

* ACME reissues a certificate whose key file is not its own ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* compression negotiates Accept-Encoding by weight with the proxy's preference among equals, and honours no-transform ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* OpenSSL allocates through mimalloc, the proxy's allocator ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* otel.trusted_parents: trace context continued from those peers, linked from all others ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* pqcrypta_memory_* metrics: pressure level, working set, limits, stall, refused and shed connections ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* sd_notify readiness, reload, stopping and watchdog; packaged unit Type=notify-reload with WatchdogSec and the deployed unit's hardening ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* shed load as the process's own memory runs short: no caching, smaller cache and request-body budget, idle connections closed, new connections from exempt addresses only when critical ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* the release builds and runs the container image ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* the response to a credentialed cross-site request is sent uncompressed ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))


### Bug Fixes

* a reload applies new rate limits to every key and to the node's own quota ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* adaptive rate-limit baseline keeps time-decayed weighted moments, one sample a second; the global baseline measures requests per second ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* conformance listeners admit connections as the other listeners do ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* connection limits count an IPv6 client per /64 ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* ech-keygen writes each config atomically; the TSIG secret is wiped on drop ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* ML-DSA keys holding seed and expanded key are checked for agreement ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* startup probes leave nothing in the live security state; their audit records are marked startup_probe ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))
* UDP GRO is a noq-udp setting, not an environment variable written at run time ([10eaa2f](https://github.com/PQCrypta/pqcrypta-proxy/commit/10eaa2fbab4703fc9bf42753acc60a5bd49c68a3))

## [0.8.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.7.0...v0.8.0) (2026-11-12)


### Features

* **admin:** GET /pools, and drain, undrain, healthy and unhealthy per pool member ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **audit:** a bounded writer thread holding the file, reopened after rotation; events from every subsystem ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **backends:** http2, http3 and unix backends on ordinary routes ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **fingerprint:** replay and drift detection, with log or block actions ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **http3:** RFC 9218 priorities schedule responses on their streams, PRIORITY_UPDATE included ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **load-balancer:** capacity on every algorithm, a request queue, slow start, a half-open breaker and draining ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **metrics:** gauges read from their sources at scrape time; per-backend latency, errors, load and idle connections ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **ocsp:** responses verified with OpenSSL and stapled by both TLS stacks, for every served certificate ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **passthrough:** TLS passthrough is a switch inside every HTTPS accept path ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **pqc:** downgrade_action allow, log or block on every listener ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **rate-limit:** the asn key resolves through the ASN database ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **security:** request bodies decoded before inspection, read whole by the WAF, and counted against a memory budget ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **websocket:** WebSockets over HTTP/1.1, HTTP/2 extended CONNECT (RFC 8441) and HTTP/3 extended CONNECT (RFC 9220), with the backend's answer verified ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **webtransport:** sessions on the HTTP/3 port, beside ordinary requests on the same connection, served by the one session implementation the WebTransport port uses ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))


### Bug Fixes

* **backends:** a backend's certificate is always verified ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **speedtest:** an unused reservation goes back to the window it was taken from ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))
* **tls:** delegated credentials are minted again soon after a failed attempt ([be6ac0d](https://github.com/PQCrypta/pqcrypta-proxy/commit/be6ac0db08327b5d0899d799e29d142b6d6b104e))

## [0.7.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.6.0...v0.7.0) (2026-11-12)


### Security

* [GHSA-932f-949c-8mmf](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/GHSA-932f-949c-8mmf): Unique failing HTTP/3 paths grew the per-endpoint error table without bound (versions 0.3.0 to 0.6.0); reported in #184.

### Features

* **masque:** allowed_clients names the clients a CONNECT-UDP session is relayed for ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **server:** max_connections and max_connections_per_ip bound the connections open on every listener ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))


### Bug Fixes

* **cache:** freshness follows RFC 9111 for requests with credentials, max-age=0, Expires and conditional requests ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **cache:** the cache is bounded by size with S3-FIFO eviction, swept for expired entries, and consulted behind the route's gates ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **compression:** partial content is sent as the origin encoded it ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **http3:** an extended CONNECT passes the security rules and is written to the access log ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **http3:** Early Hints are compiled once per set of matching rules ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **metrics:** the failing-path table keeps the paths that fail most, to a fixed size ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **quic:** a handshake is held to tls.handshake_timeout_secs ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **rate-limit:** a key the client writes is counted beside its address's bucket, and a fingerprint bucket is kept per network ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **routing:** every layer reads a request's host one way, and a request that names two hosts is answered 400 ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **security:** an error page is exempt from the blocklist and location rules only, by its canonical path ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **server:** a TCP connection with nothing in flight closes after max_idle_timeout_secs, and shutdown does not wait on a silent peer ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **tls:** a certificate is served with its own key, a reload keeps the certificate in service for a pair that does not load, and the watch follows files written in place ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **tls:** client certificates are verified against tls.ca_cert_path and nothing else ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **waf:** header values are inspected the way bodies are, read lossily ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))
* **webtransport:** a session passes the security rules, its streams are read to a limit, and its requests go to its own route's backend ([f7ac1ac](https://github.com/PQCrypta/pqcrypta-proxy/commit/f7ac1ac180f64a0ae2b06c3da3a9ae27aa128df3))

## [0.6.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.5.0...v0.6.0) (2026-11-11)


### Features

* pentest_bypass_ips takes host names, resolved through a validating resolver ([ff960dd](https://github.com/PQCrypta/pqcrypta-proxy/commit/ff960dda0c263e9bfce8658b428c4840c874bc7c))
* **quic:** QUIC stack on upstream noq main, wtransport 0.7.2+, axum 0.8, toml 1.2 ([e10b9a8](https://github.com/PQCrypta/pqcrypta-proxy/commit/e10b9a8adf19a856d6116cfbd42be9cdea7667da))
* **speedtest:** the session's QUIC counters as the server sees them ([06a556c](https://github.com/PQCrypta/pqcrypta-proxy/commit/06a556c362db73a104513e123e5f4aa75dbdb621))


### Bug Fixes

* a rejected WebTransport request ends both halves; the oversized field section test sizes past the client's own limit ([62e7d0f](https://github.com/PQCrypta/pqcrypta-proxy/commit/62e7d0f3a30e2b36a83adceb6407dd980ae617f6))
* clippy on all targets -- the held-body check as if let, the dynamic-table harness asserts its answer, a test's redundant clone ([810f263](https://github.com/PQCrypta/pqcrypta-proxy/commit/810f263960863239d42e8beb8736145c891be450))
* **conformance:** a connection the probe could not reach does not replace one whose ending was seen ([f5c1fb0](https://github.com/PQCrypta/pqcrypta-proxy/commit/f5c1fb076d26f1fe4c16958efd3d052ea19cea65))
* **conformance:** a stopped request stream is the refusal the oversized section test asks for ([57d961f](https://github.com/PQCrypta/pqcrypta-proxy/commit/57d961fe8eb3e2dc69b85a310f83cc22ea19a88c))
* **conformance:** abandon the stateless-reset connection once the client has caught up, not mid-burst ([0719bf7](https://github.com/PQCrypta/pqcrypta-proxy/commit/0719bf70401e5fa9f5fef148c1f4716a32390b58))
* **conformance:** silence after an oversized section is inconclusive, not "decoded it" ([bd7e63f](https://github.com/PQCrypta/pqcrypta-proxy/commit/bd7e63f979a1e88c42f43cb56c60fd5241589ccd))
* **conformance:** the oversized section test holds the body back, so a refusal has a stream to stop ([dd8007a](https://github.com/PQCrypta/pqcrypta-proxy/commit/dd8007a5398a96edf2b2b0bc4a326088600bb5ea))
* **conformance:** the oversized section test reaches quic-go's 10 MiB limit ([d0f8d8c](https://github.com/PQCrypta/pqcrypta-proxy/commit/d0f8d8c0cb4e4cc2df4e23a10334d0daca6881d0))
* **conformance:** the oversized section test reads 2^62-1 as no limit, and says why a connection close fails ([5287d6b](https://github.com/PQCrypta/pqcrypta-proxy/commit/5287d6bd952ff282825cfd450d8b8d49ba8bec0b))
* **conformance:** the Stateless Reset test probes with a PATH_CHALLENGE, so silence after the reset means recognition ([10cb3cd](https://github.com/PQCrypta/pqcrypta-proxy/commit/10cb3cd2c73a0a3e2de3ff0e13fecf0cc2c051b9))
* **deps:** one version of every crate cargo-deny bans, and its skips match the graph ([102d1bc](https://github.com/PQCrypta/pqcrypta-proxy/commit/102d1bcd3f08cff0bc72a7369067c6e47124e01e))
* **deps:** the OpenSSL license stays allowed: aws-lc-fips-sys under the fips feature ([953b1ef](https://github.com/PQCrypta/pqcrypta-proxy/commit/953b1ef581e8fa224744cab95c31c8b1b26bdfc8))
* **h3-get:** let a refusal reach the server before the connection closes; noq gains Connection::is_settled ([261cb4c](https://github.com/PQCrypta/pqcrypta-proxy/commit/261cb4c3fa614035f1222cc896d42d4d43e29f4e))
* **h3-get:** settle's bound reads the first path's RTT, as noq's multipath API has it ([5beb60b](https://github.com/PQCrypta/pqcrypta-proxy/commit/5beb60be83e19545a641cd77b43c64851cea4203))
* **h3:** bound field sections and buffered frames; no HeaderMap panic (QPACK header accordions) ([5fcae48](https://github.com/PQCrypta/pqcrypta-proxy/commit/5fcae48b423e0b702606270c71b3fe41436cbd27))
* **quic:** BBRv3 knows when the sender ran dry, so a flow of small packets is not taken for the path's bandwidth ([70fb25a](https://github.com/PQCrypta/pqcrypta-proxy/commit/70fb25a2af5f0c236aa63f619f6e5309a8b5c124))
* **quic:** BBRv3 paces the connection at its own rate (noq [#785](https://github.com/n0-computer/noq/pull/785)) ([d86cf4d](https://github.com/PQCrypta/pqcrypta-proxy/commit/d86cf4d3ad9b316614e580a1dc268a59440f59eb))
* **speedtest:** route analysis in under 3 s; the path MTU from QUIC's own discovery ([8f650b5](https://github.com/PQCrypta/pqcrypta-proxy/commit/8f650b54d9e8c3e5ac104eb75322684a5adc0c42))
* the regression gate holds the tester to the API's whitelist too, over both address families ([8ebad51](https://github.com/PQCrypta/pqcrypta-proxy/commit/8ebad51db61d01b9c06c7907ddaa7d52fb1f3f1b))
* **wtransport:** drop StreamBiRemoteH3::stop, unused since reject(); the fork's CI job fails on warnings ([906b41f](https://github.com/PQCrypta/pqcrypta-proxy/commit/906b41f03f089c8efe49318947c327144cbf98f0))

## [0.5.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.4.1...v0.5.0) (2026-11-03)


### Features

* **acme:** certificates for IP addresses, renewal by ARI, CT logs from the log list ([481c7d0](https://github.com/PQCrypta/pqcrypta-proxy/commit/481c7d0bcd6cc90a2c65b1acc525204d1eba79bb))
* **acme:** certificates for IP addresses, renewal by ARI, CT logs from the log list ([38ac27c](https://github.com/PQCrypta/pqcrypta-proxy/commit/38ac27c6c3e8fc97d15319160614e207b1273b2e))
* **acme:** dns-01 and dns-account-01 by TSIG-signed DNS UPDATE ([8566013](https://github.com/PQCrypta/pqcrypta-proxy/commit/8566013c656bf1b45b817fa0b46063b81ed1ae1e))
* **acme:** dns-01 and dns-account-01 by TSIG-signed DNS UPDATE ([79015cd](https://github.com/PQCrypta/pqcrypta-proxy/commit/79015cd60307c967c8d5d19046506d9e68681b31))


### Bug Fixes

* **deps:** crypto-bigint 0.7.6 (RUSTSEC-2026-0387), inout 0.2.5 (0.2.3 yanked) ([20b3474](https://github.com/PQCrypta/pqcrypta-proxy/commit/20b3474e6ac944222a5e397ec30354060ff51cd1))
* **h3:** the GREASE frame goes ahead of the response, not last on the stream ([def5204](https://github.com/PQCrypta/pqcrypta-proxy/commit/def52043274385a77ce55e293f5004b377b7d398))
* **h3:** the GREASE frame goes ahead of the response, not last on the stream ([8e7fa4c](https://github.com/PQCrypta/pqcrypta-proxy/commit/8e7fa4c377b9101bb842073f1f2b57653cb85199))
* name_end is a test-only import in doh.rs (release builds deny unused imports) ([cba161e](https://github.com/PQCrypta/pqcrypta-proxy/commit/cba161e4f617bcbde75681a9dd6b432e43517eba))
* **tls:** an address sent as the server name gets the certificate naming the address ([3b998ea](https://github.com/PQCrypta/pqcrypta-proxy/commit/3b998ea7fdbeb32dd3cb2768d6c7bd40c10fcee8))
* **tls:** an address sent as the server name gets the certificate naming the address ([20fc4e6](https://github.com/PQCrypta/pqcrypta-proxy/commit/20fc4e6f40d58ecf613c2fe1a4fd3de0ca846646))

## [0.4.1](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.4.0...v0.4.1) (2026-10-23)


### Bug Fixes

* **deps:** ctutils 0.4.5 (RUSTSEC-2026-0385) ([2ce9390](https://github.com/PQCrypta/pqcrypta-proxy/commit/2ce9390af697074d535d7d5a68819f0594b7bfc3))

## [0.4.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.3.0...v0.4.0) (2026-10-23)


### Features

* **doh:** DNS over HTTPS gateway for a name server on this host ([a5fb93b](https://github.com/PQCrypta/pqcrypta-proxy/commit/a5fb93bcb9c2ecdbf858d9f172127b4efbec4904))


### Bug Fixes

* **routing:** IPv6 literal hosts get their route's policy ([912285c](https://github.com/PQCrypta/pqcrypta-proxy/commit/912285c548d0dba671ae4be94ffa8c8c70f0ac1c))
* **routing:** match a bracketed IPv6 host with a port over TCP ([99d2fa6](https://github.com/PQCrypta/pqcrypta-proxy/commit/99d2fa6b648fe520ca58147d85cfb751bdb64217))
* **tls:** answer a ClientHello with no server name with the primary certificate ([aa9a475](https://github.com/PQCrypta/pqcrypta-proxy/commit/aa9a4751f7a5087e96d3affecbe8d7cc4d54c0eb))

## [0.3.0](https://github.com/PQCrypta/pqcrypta-proxy/compare/v0.2.2...v0.3.0) (2026-10-19)


### Features

* **acme:** migrate instant-acme 0.7 -&gt; 0.8 ([2f5d1c8](https://github.com/PQCrypta/pqcrypta-proxy/commit/2f5d1c8a275c249fec31f5838e8be7d8b6efd903))
* **admin:** cache purge, and one cache instead of five ([f2fb376](https://github.com/PQCrypta/pqcrypta-proxy/commit/f2fb37648c61bf8c6d5aff3dbb384271a80725bc))
* **bot-detect:** honeypot edge feed + bot_ip_tracking replay ([526d962](https://github.com/PQCrypta/pqcrypta-proxy/commit/526d96204cbc0fbc3efe859923001b543a60c9d7))
* **config:** make enable_signatures, worker_threads, enable_ipv6, ([7751f1a](https://github.com/PQCrypta/pqcrypta-proxy/commit/7751f1a4636e850aa62638085db1874d87f6f138))
* **conformance:** 27 live listeners, and four verdict bugs found by running them ([fd99671](https://github.com/PQCrypta/pqcrypta-proxy/commit/fd99671558412cd23a6533e1ca4f719cb5397121))
* **conformance:** all 14 HTTP/3 anomalies, and three more of my own bugs ([15fd66c](https://github.com/PQCrypta/pqcrypta-proxy/commit/15fd66cc6e77624aae74128a0b208aeebb9da815))
* **conformance:** catalogue, verdicts and frame writer for the client suite ([4c8044c](https://github.com/PQCrypta/pqcrypta-proxy/commit/4c8044cb644e213cbb66bcef3146062a616f0b64))
* **conformance:** h3-conformance, a CI driver that drives your client ([cff4104](https://github.com/PQCrypta/pqcrypta-proxy/commit/cff41046b6d9bb26207178123a276385d663433e))
* **conformance:** reports, sessions that actually correlate, and a fifth verdict class ([a5808fc](https://github.com/PQCrypta/pqcrypta-proxy/commit/a5808fc8539c9398b05514fe636190cf7f92bc73))
* **conformance:** six QUIC-layer tests, and an honest outcome for tests that did not run ([722a875](https://github.com/PQCrypta/pqcrypta-proxy/commit/722a87547e35a2df309137de3c19958460b9297c))
* **early-hints:** exact-path matching for per-page 103 preloads ([1551e11](https://github.com/PQCrypta/pqcrypta-proxy/commit/1551e1115db6939038ccb22727b16ffcbb417216))
* **fingerprints:** distribute the GeoIP databases with the JA3 database ([a8d0978](https://github.com/PQCrypta/pqcrypta-proxy/commit/a8d0978ade7d340f1240e3069bf21ff0ca99b259))
* **geoip:** refresh the GeoLite2 masters, and sync to the path each node reads ([a951324](https://github.com/PQCrypta/pqcrypta-proxy/commit/a951324ecc32500853a5b1418fe6f473254985e9))
* **limits:** enforce connection rate, pool caps and connect timeout ([0a57aa8](https://github.com/PQCrypta/pqcrypta-proxy/commit/0a57aa838816edbf8e0104a2a4e7744f0c691b08))
* **logging:** make [logging] file real, with size-based rotation ([1a3d239](https://github.com/PQCrypta/pqcrypta-proxy/commit/1a3d2398948b01f2ee16808868d2ffb0f9f29673))
* **quic:** full multipath via noq, server-side ECH, configurable Retry ([d75c6f4](https://github.com/PQCrypta/pqcrypta-proxy/commit/d75c6f4f4422acb3b2d697c503bb69b6f8538be8))
* **quic:** implement QUIC v2 (RFC 9369) in the noq fork, advertise v1+v2 ([08aed32](https://github.com/PQCrypta/pqcrypta-proxy/commit/08aed3214b06b54c82e2880a50e30a7ec081303c))
* **quic:** make the multipath path budget configurable ([42cbe73](https://github.com/PQCrypta/pqcrypta-proxy/commit/42cbe73d001f1636af202c16858fe62c700ebecf))
* **routes:** apply remove_headers, and make the body-size override real ([3e93012](https://github.com/PQCrypta/pqcrypta-proxy/commit/3e93012d72e232f31f8a9ba8851d51196e7f526f))
* **security:** fingerprint QUIC clients, expose ECH, share security state ([5191ce9](https://github.com/PQCrypta/pqcrypta-proxy/commit/5191ce91ff354deb375b124d9f5b4efd8d1cf3ba))
* **security:** resolve per-route policy before the security checks run ([21a321a](https://github.com/PQCrypta/pqcrypta-proxy/commit/21a321a3e08244be0e36f013d37b241bac176fad))
* **startup:** probe the bound listener, and emit the attestation as fields ([eee6262](https://github.com/PQCrypta/pqcrypta-proxy/commit/eee6262977389150096c3656a18d66a24a478e31))
* **startup:** probe WAF, rate limiting and mTLS enforcement ([b0fa941](https://github.com/PQCrypta/pqcrypta-proxy/commit/b0fa941694b02f70170a7fd6666eb2e84d165eaf))
* **startup:** verify the cryptographic runtime instead of describing it ([2101c24](https://github.com/PQCrypta/pqcrypta-proxy/commit/2101c2484b84c4f4a0d9066e4b7426ed1259b1d2))
* **tls:** real ML-KEM-1024 session tickets ([dad03ba](https://github.com/PQCrypta/pqcrypta-proxy/commit/dad03ba118071a60e35458b9c8a80035f0e7ebd9))
* **tls:** serve ML-DSA-87 (FIPS 204) server certificates per SNI ([0a525f9](https://github.com/PQCrypta/pqcrypta-proxy/commit/0a525f947226e644b4cb6623b67529f88cc699b5))
* **webtransport:** advertise v1+v2 on the WebTransport endpoint ([2a77339](https://github.com/PQCrypta/pqcrypta-proxy/commit/2a77339ea76e7c0921d84b6f894d3ad56e9c7ad7))


### Bug Fixes

* **cache:** bypass response cache for Range requests on h1/h2 path ([7af88f7](https://github.com/PQCrypta/pqcrypta-proxy/commit/7af88f7d0fd2b26d2baeb8f21304e42f49def1fa))
* **cache:** never store a response carrying a CSP nonce ([1ba6205](https://github.com/PQCrypta/pqcrypta-proxy/commit/1ba620519c5f0cfa736693884cd2a1be7c1cbe30))
* **config:** make every PQC and timeout flag do what it says ([2f92ba5](https://github.com/PQCrypta/pqcrypta-proxy/commit/2f92ba5e2810f9571199f5ff48a008c9a9287545))
* **conformance:** verify every expected_code against the published RFC text ([ac6f197](https://github.com/PQCrypta/pqcrypta-proxy/commit/ac6f1970bed3ed983204b198c9919ad2b5ddc465))
* **conformance:** verify the seven unbuilt QUIC tests, and record how each was checked ([f6f73d8](https://github.com/PQCrypta/pqcrypta-proxy/commit/f6f73d86786fc801763b0f76a2e5d12c905b6a03))
* **deny:** restore itertools/redox_syscall skips (needed under CI --all-features) ([496909c](https://github.com/PQCrypta/pqcrypta-proxy/commit/496909cb8ccf34f44d3d56c991c21a551b39bb7c))
* **deps:** update crossbeam-epoch 0.9.18 -&gt; 0.9.20 (RUSTSEC-2026-0204) ([f154273](https://github.com/PQCrypta/pqcrypta-proxy/commit/f1542734145f826b9160436cd7e4955afadb5fb3))
* **fingerprints:** stop the weekly refresh from deleting curated JA3 entries ([ebf95cb](https://github.com/PQCrypta/pqcrypta-proxy/commit/ebf95cb6f81ca3525fa6113b905c216fe6bbc9a8))
* **fingerprint:** the JA3 database now decides something ([205f507](https://github.com/PQCrypta/pqcrypta-proxy/commit/205f50795c79de5d319712b6d1afdb03bcbdea1b))
* **geoip:** anchor the placeholder-credential check to the directives ([fb3f50b](https://github.com/PQCrypta/pqcrypta-proxy/commit/fb3f50b3fd4c50cd673f8bcc3f5cc06521d53e31))
* **head:** stop synthesizing content-length: 0 on HEAD responses ([0392cee](https://github.com/PQCrypta/pqcrypta-proxy/commit/0392cee1772addc82624e4e396be1b9ae060259d))
* **logging,waf:** stop benign h3 closes logging as errors; honour pentest bypass ([370d500](https://github.com/PQCrypta/pqcrypta-proxy/commit/370d500ef6331238c5742dd4477d93ba06fef12e))
* **logging:** make [logging] level and format actually control logging ([6cc1933](https://github.com/PQCrypta/pqcrypta-proxy/commit/6cc19336295c348ad9d69b86ef6e791690aa242f))
* **net:** canonicalize IPv4-mapped peer addresses at accept boundary ([ee72eb7](https://github.com/PQCrypta/pqcrypta-proxy/commit/ee72eb7714d4f58ef9421abdf8dc12ec598feb55))
* **ocsp:** stop warning hourly about certificates with no responder ([3f085ce](https://github.com/PQCrypta/pqcrypta-proxy/commit/3f085ce465f06ce1cdf7383ce1407b17c39ce7d6))
* **security:** enforce WAF on the HTTP/3 path ([e75d469](https://github.com/PQCrypta/pqcrypta-proxy/commit/e75d469b7fcb35b9e6b2a8755e0bc6bf91060f3b))
* **security:** reconcile the synced blocklist so unblocks actually take effect ([4411b32](https://github.com/PQCrypta/pqcrypta-proxy/commit/4411b32bc1a800b89388be7d824b24f4756527a8))
* **startup:** share the live SecurityState, and probe both rate limiters ([35ce06e](https://github.com/PQCrypta/pqcrypta-proxy/commit/35ce06e73914764f0bda154af77fe1d290d3b435))
* **tls:** gate ML-DSA certificate support out of fips builds ([0fbee2d](https://github.com/PQCrypta/pqcrypta-proxy/commit/0fbee2d4e4a603340383b10dc2a0e023823aee86))
* **waf:** exempt public download endpoints from scanner-UA block; enforce backend request timeout ([e4bfb3e](https://github.com/PQCrypta/pqcrypta-proxy/commit/e4bfb3eca5f83f290e4e60101ea6e89c137c4e7a))
* **waf:** stop truncating request bodies over 64KB during body scanning ([a38752a](https://github.com/PQCrypta/pqcrypta-proxy/commit/a38752a90eb0d43c3dbfb98534fb49ea967d6ddb))
