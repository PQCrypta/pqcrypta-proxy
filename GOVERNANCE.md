# Governance

How decisions are made in this project, who makes them, and who holds
access to what.

## Model

PQCrypta Proxy is maintainer-led. The maintainers decide what is merged and
released, guided by [ROADMAP.md](ROADMAP.md), by the standards in
[CONTRIBUTING.md](CONTRIBUTING.md), and by the discussion on each proposal.

Anyone may propose a change: as an issue, in Discussions, or as a pull
request. A proposal is decided on its pull request or issue, in public; the
reasons for accepting or declining it are written there. A change to this
governance, the licence or the security policy is proposed and decided the
same way, as a pull request against the file that states it.

## Roles

| Role | Who | Responsibilities |
|------|-----|------------------|
| Maintainer | [@PQCrypta](https://github.com/PQCrypta) | Reviews and merges pull requests; cuts releases (merges the Release Please PR); triages issues; answers vulnerability reports and publishes advisories ([SECURITY.md](SECURITY.md)); keeps the CI, the release pipeline and the repository settings; moderates under the [Code of Conduct](CODE_OF_CONDUCT.md) |
| Security contact | The maintainers | Receives private reports (GitHub private vulnerability reporting, contact@pqcrypta.com) and runs the process in [SECURITY.md](SECURITY.md) |
| Contributor | Anyone | Proposes changes that meet [CONTRIBUTING.md](CONTRIBUTING.md), signed off under the Developer Certificate of Origin; reports bugs; reviews others' pull requests |

## Access to sensitive resources

| Resource | Who has access |
|----------|----------------|
| Repository administration: settings, branch protection, collaborators | @PQCrypta |
| Private vulnerability reports and draft security advisories | @PQCrypta |
| Merging to `main` | @PQCrypta, through pull requests with the required checks passing |
| Releases on GitHub and the image at `ghcr.io/pqcrypta/pqcrypta-proxy` | The release workflow (`.github/workflows/release-please.yml`), started by merging the release PR |
| Signing of releases | No key exists to hold: each release is signed by the release workflow's own short-lived Sigstore identity |
| GitHub Actions secrets | None are stored. Each job gets the workflow token with the permissions it declares, read-only by default |

The list changes only by a pull request to this file, made when the access
changes.

## Granting access

Write or higher access is given to a person, never to a team by default, and
only:

- after a record of reviewed contributions to this repository;
- with two-factor authentication on their GitHub account, using an
  authenticator app, a passkey or a security key;
- at the lowest role that does the work (Triage before Write, Write before
  Maintain, Maintain before Admin);
- by the maintainers' agreement, recorded as a pull request to the table
  above.

Access no longer used is removed, and the table updated, in the same way.

## Secrets and credentials

- Nothing secret is committed. gitleaks checks every push and pull request,
  and GitHub's secret scanning with push protection is on; a credential that
  reaches the repository is revoked and replaced, not only removed.
- The CI holds no long-lived secrets: releases are signed keylessly and
  pushed with the workflow's own token.
- Maintainers keep their GitHub credentials under two-factor authentication
  and use fine-grained tokens with an expiry for automation, revoked when the
  task ends.
- A deployment's own secrets (the admin token, HMAC keys) are the operator's:
  the proxy reads them as systemd credentials or files and never logs them
  ([docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md#secrets-and-passwords)).

## Continuity

The code, its history, the CI and the release pipeline all live in this
public repository, and every release is built by its workflow, not on a
maintainer's machine, so the project can be continued from the repository
alone. One maintainer holds administrator access today; a second
maintainer with access to merge, release and answer reports is the first
item of [ROADMAP.md](ROADMAP.md).
