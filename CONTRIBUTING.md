# Contributing

[![CI](https://github.com/camercu/litmask/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/camercu/litmask/actions/workflows/ci.yml)

## First-time setup

The dev environment is pinned through Nix. One command does the rest:

```sh
nix-shell --run 'just setup'
```

`just setup` is idempotent; safe to re-run any time tool versions or
hook configs drift.

**Prerequisites:** Nix (install from <https://nixos.org/download>). The
script will refuse to run without `nix-shell` on `$PATH`.

`just setup` performs, inside a nix-shell:

1. Regenerates `rust-toolchain.toml` from `.tool-versions` (the
   canonical source for the pinned Rust channel).
2. Materializes the pinned Rust toolchain via `rust-overlay` when the
   nix-shell is entered (an immutable toolchain matching CI, built from
   `rust-toolchain.toml` — no `rustup`).
3. Verifies every tool in `.tool-versions` matches the active
   environment (`just check-tool-versions`).
4. Installs git hooks via `pre-commit install`.

After setup, prefer running every dev command inside `nix-shell` so
PATH resolves to the pinned tool versions; the hook layer wraps its
own invocations in `nix-shell --run` so they stay consistent
regardless.

## Everyday workflow

| Command                 | What it does                                                              |
| ----------------------- | ------------------------------------------------------------------------- |
| `just`                  | Lists every recipe.                                                       |
| `just fmt`              | Rustfmt + taplo across the workspace.                                     |
| `just lint`             | fmt-check, clippy, typos, taplo, markdownlint, cargo-deny.                |
| `just test`             | `cargo nextest run` + doctests.                                           |
| `just test-examples`    | Builds and runs every example under `litmask/examples/`.                  |
| `just check-no-default` | Verifies `--no-default-features --features alloc` (no_std + alloc) build. |
| `just doc`              | Rustdoc with `-D warnings`.                                               |
| `just ci`               | The local gate. Overlaps CI heavily but is not identical — see below.     |
| `just ci-full`          | `just ci` plus the non-gating `just ci-coverage` summary.                 |

`just ci` and the GitHub canonical gate are not the same step list, so
a green `just ci` is strong evidence, not a guarantee CI passes. The
canonical gate is the `ci-github` recipe, which sits next to `ci` in the
justfile with the deltas and their reasons on it — read those two
recipes rather than a copy of them here.

Adding a new example file under `litmask/examples/` wires it into
`just test-examples`, which discovers by glob. The strings-scrub test
does **not** discover by glob: `litmask/tests/example_scrub.rs` keeps
hand-maintained `EXAMPLES` / `EXCEPTIONS` arrays, and a sync test in
that file fails if they drift from the directory — so a new example
needs an entry there too, and you will get a red test rather than
silence if you forget.

## Git hooks

Three tiers, wired into the local clone by `just setup`:

| Hook         | Stage      | What runs (recipe)                                              |
| ------------ | ---------- | --------------------------------------------------------------- |
| `pre-commit` | every commit | `just pre-commit` — fmt-check, lint-typos, lint-taplo, lint-markdown, `cargo check` |
| `pre-push`   | every push   | `just pre-push` — `just lint test test-examples check-no-default doc` (a subset of `just ci`) |
| `commit-msg` | every commit | `cog verify` against Conventional Commits                       |

Push hooks are deliberately a fast subset, not a mirror: `pre-push`
trades lanes for push latency, and its recipe body is the list of what
it does run. Anything it skips can still go red in CI after a green
push; run `just ci` when that matters.

If a hook fails because tool versions drifted (e.g., after a
`.tool-versions` bump), re-run `just setup`.

## Tool pinning

`.tool-versions` is the single source of truth:

- `shell.nix` supplies every pinned tool, by one of two routes. Most come
  from a `nixpkgs` revision whose ports match `.tool-versions`; bumping
  one of those means bumping `.tool-versions` AND finding a `nixpkgs`
  revision that ships the new version. `cargo-llvm-cov` and
  `cargo-semver-checks` instead come from upstream release binaries
  declared in `shell.nix`, because the pinned revision ships older
  versions than `.tool-versions` needs; bumping one of those means
  replacing its per-platform hashes there. Nothing is `cargo install`ed.
- The shell carries two Rust toolchains. The `.tool-versions` `rust` pin
  is primary and on `PATH`, so everything builds at the MSRV. The
  `rust-nightly` pin is off `PATH` — two toolchains cannot share it,
  both ship `cargo` and `rustc` — and is reached through
  `$RUST_NIGHTLY_BIN`, which `just fuzz` puts in front for its own
  command. There is no rustup here, so `cargo +nightly` will not work.
- `rust-toolchain.toml` is **auto-generated** from `.tool-versions`
  by `just setup`. Do not edit it by hand; edit `.tool-versions` and
  re-run setup.
- `just check-tool-versions` enforces equality across every channel.
  Adding a new pin to `.tool-versions` without a matching case in
  `check-tool-versions` now fails loudly.

## Commit messages

Conventional Commits, enforced by:

- The `commit-msg` git hook (locally).
- The `commit-check` CI job (on every push **and** every PR).

The release pipeline parses the commit log to drive version bumps
and CHANGELOG.md sections (see `cog.toml`); deviating from the
convention drops your commit from the next release.

## CI surface

| Job                   | Toolchain         | Failure mode                                              |
| --------------------- | ----------------- | --------------------------------------------------------- |
| Canonical gate        | `.tool-versions`  | Blocks PR merge.                                          |
| Latest stable advisory | latest stable    | Blocks PR merge — drives `.tool-versions` bumps.          |
| Semver check          | latest stable     | Advisory (`continue-on-error`); stable, not the MSRV pin.  |
| Fuzz (10s budget)     | nightly           | Blocks PR merge.                                          |
| Commit check          | n/a              | Blocks PR merge / push.                                   |
| Release check         | latest stable    | Blocks PR merge; a red run on `main` also blocks the release. |
| MSRV                  | `rust-version`    | Blocks PR merge — builds on the declared MSRV toolchain.  |
| Dependency advisories | `.tool-versions`  | Scheduled daily, not on PRs — see below.                  |

Dependabot opens weekly update PRs. `.github/dependabot.yml` lists the
ecosystems it covers.

`.github/workflows/audit.yml` re-runs `just lint-deny` on a weekly cron
(and on `workflow_dispatch`). It exists because the RustSec database and
crates.io yank state change without any commit here: an unchanged
`Cargo.lock` that passed yesterday can fail today. Push/PR triggers alone
surface that on whichever unrelated PR runs next, misattributing the
failure to it.

## Release

[cocogitto](https://docs.cocogitto.io/) cuts releases in
`.github/workflows/release.yml`:

1. Every push to `main` runs CI; on success `release.yml` fires
   (workflow_run trigger gated on `conclusion == 'success'`). A
   Dependabot merge dispatches CI from `dependabot-merge.yml`, which
   releases the same way.
2. `just release` (`scripts/release.sh`) releases only when a commit
   since the last `v*` tag changed a file that a published crate
   ships. A `Cargo.lock`-only change counts when it changes a
   published crate's non-dev dependency tree. Before 1.0.0 a
   breaking change bumps the minor version.
3. `cog bump` runs `just set-version`, which rewrites every
   `version =` line in `Cargo.toml` and updates both lockfiles
   (`Cargo.lock`, `litmask/fuzz/Cargo.lock`). It then prepends to
   `CHANGELOG.md`, commits `chore(version): v<version>`, and tags
   `v<version>`.
4. Later jobs check the packages (`cargo publish --workspace
   --dry-run`), push the commit and tag, publish every workspace
   crate to crates.io (`scripts/publish-crates.sh`), and cut a
   GitHub Release. No job both builds code and holds a write token.

`just test-release` runs the whole flow against throwaway
repositories. To preview the next version on a clean tree:

```sh
cog bump --auto --dry-run
```

A failed run after the tag push is retried by dispatching
`release.yml` with the tag; each publish step skips what already
exists.

**GitHub setup requirement:** the publish jobs use the `release`
environment, which holds the `CARGO_REGISTRY_TOKEN` secret. The push
job pushes commits and tags directly to `main`, so branch protection
must permit pushes from `github-actions[bot]`.

## Reporting issues

File an issue at <https://github.com/camercu/litmask/issues>. For
security-sensitive findings, do not file a public issue; reach out
via the channel listed in `SECURITY.md` (once present).
