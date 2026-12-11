# Contributing to Zion Edge Gateway

We welcome contributions from the community to help improve Zion Edge Gateway.

## How to Contribute

We welcome many forms of contributions, including:
- Bug reports and feature requests
- Code contributions (bug fixes, performance optimizations, new features)
- Documentation improvements

### Reporting Bugs
If you find a bug, please create an issue containing:
1. Your Zion configuration file (`zion.toml`).
2. The operating system, architecture, and Rust version used.
3. Steps to reproduce the unexpected behavior.

### Feature Requests
Before spending time on a large PR, we strongly suggest opening a feature request issue to discuss your proposed changes with the maintainers. Since Zion focuses on minimizing allocations, architectural changes must be justified.

## Development Workflow

1. Fork the repository and create a branch from `master`.
2. Install the project git hooks once per clone:
   ```bash
   bash scripts/install-hooks.sh
   ```
   This sets `core.hooksPath` to `.githooks/`, which auto-injects the DCO
   `Signed-off-by` trailer, runs `cargo check` + `cargo test` on commit,
   and verifies version SSOT on push. See [Developer Certificate of Origin](#developer-certificate-of-origin-dco).
3. Build the project natively:
   ```bash
   cargo build
   ```
4. Run the test suite:
   ```bash
   cargo test
   ```
   The tests that boot the real binary need `openssl` and `curl`; without them they print
   `SKIP:` and pass. CI sets `ZION_TEST_STRICT=1`, which turns every such skip into a failure,
   so set it too when you want to be sure the whole suite ran: `ZION_TEST_STRICT=1 cargo test`.
   A new test that may have to skip calls `common::skip(reason)` (in `tests/common/mod.rs`),
   not a bare `eprintln!`.
5. Ensure no warnings are reported. These are the commands CI runs (stable Rust; CI also
   runs clippy once per feature: `acme`, `auth`, `http3`, `tui`, `init`, …):
   ```bash
   cargo clippy --locked --all-targets -- -D warnings
   cargo clippy --locked --all-targets --all-features -- -D warnings
   cargo fmt --all -- --check
   ```
   `--all-targets` matters: without it the tests, benches and examples are not linted, and
   CI fails on what a plain `cargo clippy` did not show.
6. If your PR touches the request processing path (`src/dispatch.rs`, `src/waf.rs`, `src/proxy.rs`), please run the benchmarks:
   ```bash
   MODE=full bash benchmarks/baseline/run-baseline.sh
   ```

### Code Style Guidelines

- Avoid allocating memory (e.g., `String`, `Vec`) in request/response processing unless necessary. Use `std::borrow::Cow` or `bytes::BytesMut` instead.
- If `unsafe` is used, it must be accompanied by `// SAFETY:` explanatory comments.

## Developer Certificate of Origin (DCO)

All commits must be signed off per the [Developer Certificate of Origin](https://developercertificate.org/). This certifies that you wrote the contribution or otherwise have the right to submit it under the project's license.

If you ran `scripts/install-hooks.sh`, the `prepare-commit-msg` hook adds the trailer for you and `commit-msg` rejects any commit that ends up without one. Otherwise, sign manually:

```bash
git commit -s -m "Your commit message"
```

The trailer is a single line at the end of the commit message:

```
Signed-off-by: Your Name <your.email@example.com>
```

The CI workflow at `.github/workflows/dco.yml` rejects pull requests with any commit missing the sign-off. To fix existing commits in a branch:

```bash
git rebase --signoff <base-branch>
git push --force-with-lease
```

No CLA is required — DCO is sufficient. Project license is Apache 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Version SSOT (maintainers)

`Cargo.toml` is the single source of truth for the project version. Every other version reference (`Cargo.lock`, `deploy/helm/zion/Chart.yaml` `appVersion`, `CITATION.cff`, `vX.Y.Z` mentions in `README.md` and `docs/security/supply-chain.md`) must match it. `CITATION.cff` also carries the day of the release, which must be the one of the `CHANGELOG.md` section.

To cut a release:

```bash
scripts/bump-version.sh 0.1.11   # propagate the bump to every site
# add a CHANGELOG.md entry for 0.1.11
git commit -s -m "chore(release): v0.1.11"
git tag -s v0.1.11 -m "v0.1.11"
git push && git push --tags
```

The `pre-push` hook and `.github/workflows/version-sync.yml` will refuse any drift. To verify by hand:

```bash
scripts/check-version-sync.sh
```

## Pull Request Process

1. Provide a clear description explaining the changes.
2. Link related GitHub Issues.
3. Ensure every commit is signed off (DCO).
4. Wait for the CI pipeline to pass.

### What blocks a merge

`master` is protected: a PR merges when it is up to date with `master` and every one of these checks is green (Dependabot's auto-merge waits for the same list, so a bump that fails `cargo-vet`, `cargo-audit` or `cargo-deny` never merges):

| Check | What it is |
|---|---|
| `CI Success` | The roll-up of `ci.yml`: rustfmt (and the rule that every `allow(dead_code)` says why), clippy on ten feature flavours, tests (default and all features), tests on macOS and Windows, MSRV, rustdoc, Helm chart, sovereign generator tests |
| `integration tests (zion + backend on real sockets)` | The end-to-end suite: the real binary against a real backend |
| `cargo-deny (advisories / bans / licenses / sources)`, `cargo-audit (advisories)`, `cargo-vet`, `pip-audit (python advisories)` | The supply chain |
| `CodeQL (rust)`, `CodeQL (actions)`, `gitleaks` | Static analysis and secrets |
| `dco-check`, `version-sync`, `readme-stats-sync` | Sign-off, one version everywhere, the generated numbers in the README |
| `WAF corpus (detection + 0% false-positive gate)`, `equivalence` | The WAF's recall ratchet and 0 % false positives, and the config importers against real nginx/caddy/traefik. They start on every PR and run for real only when it touches what they guard; otherwise the job is skipped, which counts as passed |

Some gates run only when a PR touches the code they guard and are not required, because a path-filtered workflow that does not start would block the merge forever: `tls-conformance` (BoGo), `reload-under-load`, `acme-soak`, the sanitizers in `concurrency` and `stability-soak`, and the `cargo-fuzz` build. They report on the PR; read them when they run. To make one required, do what `waf-corpus` and `equivalence` do: no `paths` filter on the trigger, a `scope` job that asks `scripts/pr-touches.sh`, and the real job `needs` it with `if: needs.scope.outputs.run == 'true'`.

Two scheduled workflows watch the project rather than a PR: `perf-regression` (weekly: master against the last release, CPU per request, both of two rounds must agree) and `cron-watchdog` (opens an issue when a scheduled workflow fails or stops running).
