# Security policy

## Reporting a vulnerability

Report it privately, through GitHub's
[private vulnerability reporting](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories/new)
for this repository, or by email to contact@pqcrypta.com. Please do not open a
public issue for it: a report in the open reaches everyone running the proxy
before a fix does. The maintainers listed in [GOVERNANCE.md](GOVERNANCE.md)
receive both.

A useful report names the version or commit, the configuration the finding
needs (or that it needs none), what a client sends, and what the proxy does
with it. A reproduction against a local build is welcome; please do not test
against hosts you do not operate.

## Coordinated disclosure

| Step | Within |
|------|--------|
| Acknowledgement of the report | 3 days |
| Assessment: reproduced or not, severity (CVSS 4.0), affected versions, shared with the reporter | 7 days |
| A released fix, for a critical or high severity finding | 14 days |
| A released fix, for a medium or low severity finding | 60 days |
| Public advisory | When the fix is released, and in any case 90 days after the report |

The fix is developed in a private fork of the advisory, released, and then
published as a GitHub security advisory that names the affected and fixed
versions and credits the reporter, unless they ask not to be named. The
reporter is told before publication and may publish their own write-up once
the advisory is out. If a fix cannot meet its date, the reporter is told why
and when it will land.

## Advisories

Every vulnerability fixed is published as a
[GitHub security advisory](https://github.com/PQCrypta/pqcrypta-proxy/security/advisories),
with a CVE requested through GitHub. The fixing release's notes, on its
[release page](https://github.com/PQCrypta/pqcrypta-proxy/releases) and in
[CHANGELOG.md](CHANGELOG.md), list it under **Security**.

A known vulnerability in a dependency that does not affect the proxy (the
code is not reached, or a fork carries the fix) is accounted for in an
[OpenVEX](https://openvex.dev) document in `.vex/`, named in the release
notes, with the reason it does not apply. None is needed today: no dependency
of the proxy has a known vulnerability.

## Supported versions and upgrades

The latest release is supported; fixes are made on `main` and released as
the next version, and a release stops receiving fixes when the next one is
published. Releases follow Semantic Versioning: a change that needs anything
of an operator is marked **BREAKING CHANGES** in its notes, with what to do.
To upgrade, run the new binary with `--validate` against the configuration
first, then replace the binary ([README](README.md#upgrading)).

Releases are tagged `v<version>` and listed under
[Releases](https://github.com/PQCrypta/pqcrypta-proxy/releases), with the
binary and container image (`ghcr.io/pqcrypta/pqcrypta-proxy`) they publish,
each with signed build provenance and a software bill of materials; the
README's [Release binary](README.md#release-binary) and
[Docker](README.md#docker) sections show how to verify them.

## Dependency and code scanning

Every change, and every day, is checked; a finding fails the check and the
change does not merge or release until it is resolved:

- **Dependencies (SCA):** any RustSec advisory of any severity, an unsound,
  unmaintained or yanked crate, a licence outside `deny.toml`'s list, or a
  crate from a source it does not allow (cargo-deny, cargo-audit of every
  lockfile and of the vendored forks as their upstream releases). A finding is
  fixed by updating the dependency, or, where it does not affect the proxy,
  by an ignore in `deny.toml` with its reason and an OpenVEX statement.
- **Code (SAST):** any CodeQL alert of any severity, any clippy warning, any
  zizmor finding in the workflows. An alert is fixed, never dismissed as
  "won't fix"; a false positive is resolved by changing the code so the
  analysis can see why it is safe.

## How the proxy is built to be secure

[docs/ASSURANCE-CASE.md](docs/ASSURANCE-CASE.md) states the security
requirements, the threat model and the trust boundaries, and argues that they
are met; [docs/SECURE-DESIGN.md](docs/SECURE-DESIGN.md) sets out the design
principles and, for each kind of mistake a reverse proxy is known for, what
counters it; [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) the algorithms,
libraries, defaults and key lengths; [docs/SECURITY.md](docs/SECURITY.md) how
to run it hardened.
