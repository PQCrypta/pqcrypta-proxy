# Contributing to PQCrypta Proxy

Thank you for helping. This file says how to report a problem, how a change
is made and reviewed, and what a change must meet to be merged.

## Reporting

- **A bug or a feature request:** open a
  [GitHub issue](https://github.com/PQCrypta/pqcrypta-proxy/issues). Name the
  version (`pqcrypta-proxy --version`), the configuration it needs, what you
  did and what happened. Issues are answered, and they stay public and
  searchable.
- **A question or an idea to discuss:**
  [Discussions](https://github.com/PQCrypta/pqcrypta-proxy/discussions).
- **A vulnerability:** never in a public issue. Report it privately, as
  [SECURITY.md](SECURITY.md) describes.

## Code of conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md)
(Contributor Covenant 3.0). How the project is run, and who decides, is in
[GOVERNANCE.md](GOVERNANCE.md); where it is going, in [ROADMAP.md](ROADMAP.md).

## Small tasks to start with

Issues labelled
[good first issue](https://github.com/PQCrypta/pqcrypta-proxy/labels/good%20first%20issue)
are scoped for someone new to the code: each names the files involved and
what done looks like. Comment on one to take it.

## Building and testing

- Rust: the toolchain [`rust-toolchain.toml`](rust-toolchain.toml) pins,
  which [rustup](https://rustup.rs/) installs on the first `cargo` command
  in the repository.
- OpenSSL 3.5 or later with its development headers (CI builds against
  4.0.3, as `.github/actions/setup-openssl-linux` does), or build with
  `--no-default-features --features "metrics admin-api geoip acme"` for
  rustls alone.

```bash
git clone https://github.com/PQCrypta/pqcrypta-proxy.git
cd pqcrypta-proxy
cargo build
cargo test                       # unit, integration and documentation tests
cargo test --features "pqc pqc-signatures metrics admin-api geoip acme legacy-pqc fips"
                                 # what CI runs on Linux: every feature a build ships with
cargo run -- --config config/example-config.toml --validate
```

The distributed rate limiter's tests start a `redis-server` of their own
when one is installed, and are skipped when it is not
(`PQCRYPTA_REQUIRE_REDIS=1` makes a missing one a failure, as in CI).

CI runs the whole suite on every push and pull request, on Linux and macOS,
and measures coverage of it; ClusterFuzzLite runs the fuzz targets a change
reaches, and each one for an hour a day.

## Making a change

1. Fork the repository and branch from `main`.
2. Make the change, with its tests and documentation (below), and sign off
   each commit (below).
3. Run what CI runs:
   ```bash
   cargo fmt -p pqcrypta-proxy -- --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test --features "pqc pqc-signatures metrics admin-api geoip acme legacy-pqc fips"
   ```
4. Open a pull request against `main`. Describe what changes and why, and
   link the issue it addresses. A maintainer reviews it (below), and it
   merges once every check below passes.

### Sign-off

Every commit is signed off: a `Signed-off-by: Name <email>` line, which
`git commit -s` adds, certifying the
[Developer Certificate of Origin](https://developercertificate.org/), that
you wrote the change or otherwise have the right to submit it under the
project's licence. The sign-off's address is the commit's author address;
its name is yours, whatever name git records. CI refuses a pull request with
a commit not signed off by its author (merge commits aside), and GitHub
requires the sign-off on commits made in its web editor.

### Commit messages

[Conventional Commits](https://www.conventionalcommits.org/): `feat(scope):`,
`fix(scope):`, `docs:`, `test:`, `refactor:`, `ci:`, `chore:`. Release
Please reads them: a `feat` makes the next release a minor one, a `fix` a
patch, and each one's subject becomes a line of the release notes in
[CHANGELOG.md](CHANGELOG.md), so write the subject for someone deciding
whether to upgrade.

```
feat(quic): connection migration for WebTransport sessions
fix(tls): a certificate reloaded mid-handshake is served whole
```

## What a change must meet

### Tests

Every change that adds or changes behaviour comes with tests that exercise
it, and a bug fix comes with a test that fails without the fix. A pull
request without them is not merged. Unit tests sit beside the code
(`#[cfg(test)]`), end-to-end tests in `tests/`. A test makes its own secrets
and nonces (`secure_random`) rather than fixing them in the source, so that
it shows the code verifies whatever it is given.

### Fuzzing

Release builds abort on a panic, so a parser that panics on a client's bytes
ends the process. `fuzz/` holds coverage-guided targets (cargo-fuzz) for each
family of parsers a client or a peer reaches; their entry points are
`src/fuzzing.rs`, compiled only under `cfg(fuzzing)`, and their seeds are in
`fuzz/seeds/<target>/`. A parser added where client bytes arrive gets an
entry there and a target. With a nightly toolchain and
`cargo install cargo-fuzz`:

```bash
cd fuzz
# new cases go to the first directory (corpus/, ignored); seeds/ is read only
cargo +nightly fuzz run client_hello corpus/client_hello seeds/client_hello -- -max_total_time=60
```

ClusterFuzzLite runs every target under AddressSanitizer on pull requests
that touch the code it reaches, and for an hour each day.

### Code

The style guides are the [Rust Style Guide](https://doc.rust-lang.org/style-guide/)
as rustfmt applies it, the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/),
and Clippy's lints; for shell, [ShellCheck](https://www.shellcheck.net/)'s;
for GitHub Actions workflows, zizmor's. CI enforces each of them.

- rustfmt, and clippy with `all`, `pedantic` and `nursery` at warning level,
  every warning an error in CI ([`Cargo.toml`](Cargo.toml) `[lints]`,
  [`clippy.toml`](clippy.toml)).
- No `unsafe` outside a C or kernel boundary, and each `unsafe` block states
  why it is sound in a `// SAFETY:` comment.
- Errors carry context (`anyhow::Context`) rather than `expect` on a path a
  client can reach; log with `tracing`.
- A key, nonce or token comes from `secure_random`; `rand::random_range` is
  for choices that protect nothing.
- Every input from a client is bounded: in size, in time, and in the room it
  takes in any table it adds to (`bounded.rs`).
- Secrets are never logged and never committed. Compare them in constant
  time.
- [docs/SECURE-DESIGN.md](docs/SECURE-DESIGN.md) lists the mistakes a
  reverse proxy is known for and what counters each; a change near one keeps
  its countermeasure.

### Dependencies

A dependency is added only when the standard library and the crates already
in use cannot do the work. It must be maintained, under a licence
`deny.toml` allows, from crates.io (a git or path source needs a vendored fork
with a `VENDORED.md` that says what it changes and how to move it to a new
upstream release). Cargo fetches them; `Cargo.lock` pins every version and
checksum. Dependabot proposes updates a week after they are published; CI
checks every dependency against RustSec's advisories, the licences and the
sources on each change and every day (SECURITY.md, "Dependency and code
scanning"), and the release carries a CycloneDX bill of materials.

### Documentation

A new or changed setting is documented in [docs/CONFIG.md](docs/CONFIG.md)
(`tests/docs.rs` holds its defaults, and the README's lists of options,
admin routes and modules, to the code), and a feature in the
[README](README.md).

### Checks every pull request passes

rustfmt; clippy, for all features and each feature set; tests on Linux and
macOS; the integration tests; each vendored fork's tests; cargo-deny and
cargo-audit; CodeQL; the REUSE licensing check; coverage; the fuzz targets
the change reaches; and secret scanning.

## Review

Every pull request is reviewed before it merges. The reviewer checks that
the change:

- does what its description says, and nothing it does not say;
- has tests that would fail without it, and a fuzz target for a new parser of
  client bytes;
- keeps each countermeasure in [docs/SECURE-DESIGN.md](docs/SECURE-DESIGN.md)
  it touches, bounds every new input, and holds no lock across an `.await`;
- adds no dependency outside the policy above, and no `unsafe` without its
  `SAFETY` comment;
- updates the documentation it makes untrue, and writes commit subjects for
  the release notes;
- passes every check.

A reviewer approves, or asks for changes with the reason; the discussion
stays on the pull request. Changes to the security policy, the release
pipeline or `GOVERNANCE.md` are reviewed against the assurance case
([docs/ASSURANCE-CASE.md](docs/ASSURANCE-CASE.md)).

## Licensing

The proxy is licensed under either of the [Apache License 2.0](LICENSE-APACHE)
or the [MIT license](LICENSE-MIT), at your option. Unless you say otherwise,
a contribution you submit is licensed the same way, without any additional
terms. Each source file states its copyright and licence in an SPDX header,
and [REUSE.toml](REUSE.toml) covers the files that cannot carry one; a change
to a fork under `vendor/` stays under that fork's upstream licence. A new
file gets its header with
`reuse annotate --copyright "PQCrypta <contact@pqcrypta.com>" --license "MIT OR Apache-2.0" <file>`.
