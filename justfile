set shell := ["bash", "-euo", "pipefail", "-c"]

warnings := "-D warnings"
stable_toolchain := "+stable"

# cargo driver. Defaults to plain `cargo`; set RTK_CARGO="rtk cargo" (see the
# `ci-rtk` target) to route the compile-heavy recipes through rtk for
# token-compressed output. Only used where rtk compresses the subcommand and the
# output is for reading — recipes whose output is consumed (coverage lcov,
# tool-version parsing) stay on plain cargo.
cargo := env("RTK_CARGO", "cargo")

unexport GIT_DIR
unexport GIT_WORK_TREE
unexport GIT_INDEX_FILE

default:
    @just --list

# ── Formatting ──────────────────────────────────────────────

fmt: fmt-rust fmt-taplo

fmt-rust:
    cargo fmt --all

# Format every TOML file in the workspace via taplo. Mirrors fmt-rust
# so a single `just fmt` keeps both Rust and TOML aligned.
fmt-taplo:
    {{just_executable()}} _git-files '*.toml' | xargs -0 -r taplo format

# Repo files matching `glob`, NUL-separated: tracked plus untracked but
# not ignored. Linters' own globbing ignores .git/info/exclude and so
# walks local working dirs such as .scratch/. `xargs -r` on the consumer
# side: an empty list must not run the tool bare, which globs again.
_git-files glob:
    @git ls-files -z --cached --others --exclude-standard -- '{{glob}}'

fmt-check:
    cargo fmt --all --check

# ── Cleaning ───────────────────────────────────────────────

clean: _profraw-purge
    cargo clean
    # The nested `benches/` and `litmask/fuzz/` workspaces are separate,
    # so root `cargo clean` can't reach their target dirs; the build
    # fixtures are generated. Remove all three. (Fuzz `corpus/` and
    # `artifacts/` are deliberately kept — accumulated inputs and crash
    # reproducers are not throwaway build state.)
    rm -rf benches/target benches/build-fixtures litmask/fuzz/target
    # cargo-mutants output tree (results + its scratch build dir). Stale
    # state here has produced phantom 0-caught runs, so purge it too.
    rm -rf mutants.out mutants.out.old

# ── Linting ─────────────────────────────────────────────────

# Ordered cheap→expensive for fail-fast: the sub-second static checks
# (typos/taplo/markdown/actions/machete, then the index-backed deny) run
# before the two-pass clippy compile, so a typo or lockfile issue fails in
# ~1s instead of after a full workspace clippy build.
lint: fmt-check lint-typos lint-taplo lint-markdown lint-actions lint-machete lint-deny lint-clippy lint-tracked-ignored lint-fuzz-lock lint-hook-env

# The fuzz workspace carries its own lockfile and depends on
# litmask-internal by path, so the version recorded there follows the
# workspace version and goes stale on every release bump. `--locked`
# reports that drift as an error here, rather than leaving it for the
# next `just fuzz` to rewrite under whoever runs it. `cargo metadata`
# resolves without building. Plain `cargo`, not {{cargo}}: rtk masks
# the exit code this check is made of.
lint-fuzz-lock:
    cargo metadata --manifest-path litmask/fuzz/Cargo.toml --locked --format-version 1 > /dev/null

# A file that is both tracked and matched by .gitignore reads as two
# different things at once: git keeps serving the committed copy, while
# every tool that consults .gitignore (typos, cargo package, release
# tooling) skips it or refuses to run. Both answers are defensible, so
# the disagreement surfaces as a tool-specific surprise rather than an
# error. This makes it an error.
lint-tracked-ignored:
    #!/usr/bin/env bash
    set -euo pipefail
    offenders=$(git ls-files -ci --exclude-standard)
    if [ -n "$offenders" ]; then
        echo "tracked files matched by .gitignore:" >&2
        echo "$offenders" | sed 's/^/  /' >&2
        echo "Move them where no rule matches, or stop tracking them." >&2
        exit 1
    fi

lint-clippy:
    {{cargo}} clippy --all-targets --workspace -- {{warnings}}
    # Second pass under --all-features: feature-gated modules (the
    # `serde` proc-macro derives, `machine-id` paths) are not
    # compiled by the default-feature pass above, so without this they
    # escape clippy entirely. Examples are excluded (`--lib --tests
    # --bins`) for the same seal-tier reason as `test-all-features`: no
    # single env config compiles every example's `init!` form.
    {{cargo}} clippy --all-features --workspace --lib --tests --bins -- {{warnings}}

# Intentionally non-blocking: no `-D warnings`. Stable clippy gains/changes
# lints between releases, so denying here would fail the pinned-toolchain
# gate on lints we don't control. Runs in a continue-on-error CI lane.
lint-clippy-stable:
    cargo {{stable_toolchain}} clippy --all-targets --workspace

lint-typos:
    typos

# Check that every TOML file in the workspace is formatted by taplo.
# Runs in `just lint` and `just ci`; surfaces drift before it slips
# into a review.
lint-taplo:
    {{just_executable()}} _git-files '*.toml' | xargs -0 -r taplo format --check

# Lint Markdown structure (headings, lists, fenced-code languages).
# Config + ignores live in `.markdownlint-cli2.yaml`.
lint-markdown:
    {{just_executable()}} _git-files '*.md' | xargs -0 -r markdownlint-cli2

# Lint GitHub Actions workflows (syntax, expression typos, shell issues
# in `run:` blocks via shellcheck). Catches workflow bugs that otherwise
# only surface on a pushed CI run.
lint-actions:
    actionlint

# Git hooks export GIT_DIR / GIT_WORK_TREE / GIT_INDEX_FILE. `cargo deny`
# refreshes its advisory DB with `git -C <db> reset --hard` + `fetch`; with
# those vars set the commands hit this repo instead, resetting HEAD to the
# advisory DB's FETCH_HEAD and discarding unpushed commits mid-push. The
# `unexport` lines at the top scrub them; this proves they stay scrubbed.
lint-hook-env:
    GIT_DIR=/nonexistent GIT_WORK_TREE=/nonexistent GIT_INDEX_FILE=/nonexistent just _probe-git-env

[private]
_probe-git-env:
    test -z "${GIT_DIR:-}${GIT_WORK_TREE:-}${GIT_INDEX_FILE:-}"

lint-deny:
    cargo deny check advisories licenses bans sources

# Flags dependencies declared in a Cargo.toml but never used in that
# crate's source (e.g. a `blake3` that survived a refactor). Static,
# so it needs no compile; complements `lint-deny` (which checks bans /
# licenses / advisories, not unused deps).
lint-machete:
    cargo-machete

# ── Testing ─────────────────────────────────────────────────

# Two passes because nextest does not yet support doc-tests upstream;
# `cargo test --doc` covers them, `nextest` covers unit + integration
# tests with parallel execution + better output.
test: test-unit test-doc

test-unit:
    {{cargo}} nextest run --workspace

test-doc:
    {{cargo}} test --workspace --doc

# litmask-macros' unit tests on its default features. test-all-features
# turns on `unstable-serde`, which changes what mask_all records for a
# plain serde derive, so a test that holds only with it on would pass
# there and fail here.
test-macros-default:
    {{cargo}} nextest run -p litmask-macros --lib

# Unit tests only — integration tests and examples import std-gated
# types (FileProvider, EnvVarProvider) that don't compile under
# no-default-features.
test-no-default:
    {{cargo}} nextest run -p litmask -p litmask-internal --no-default-features --features alloc --lib

# Carries a second, non-obvious job beyond its name: because it runs on
# DEFAULT features plus machine-id, it is the lane that exercises
# litmask's integration suite under ChaCha20-Poly1305. `test-all-features`
# runs the same test names but resolves `CURRENT_CIPHER` to `Aes256Gcm`
# (aes-gcm wins when both cipher features are active), so this recipe is
# NOT redundant with it despite the name-level overlap — deleting it
# would drop chacha coverage of the integration tests from `just ci`.
#
# Examples are excluded (`--lib --tests --bins`) for the seal-tier
# reason documented on `test-all-features`: the machine_id_provider
# example's `init!(bind_to_machine)` only compiles against a `machine`
# seal, and this recipe runs under whatever tier the ambient env sealed
# (usually `embedded`). The example is exercised by
# `tests/example_scrub.rs` / `tests/machine_tier_e2e.rs` instead.
test-machine-id:
    {{cargo}} nextest run -p litmask --features machine-id --lib --tests --bins

# Scoped to litmask + litmask-internal: `--workspace` would unify
# features with litmask-cli (which activates both ciphers), defeating
# the single-cipher property this recipe exists to test — with both on,
# `CURRENT_CIPHER` is `Aes256Gcm` (aes-gcm wins; see
# litmask-internal/src/aead.rs), so the chacha-only paths never compile.
# `test-serde-chacha` is its mirror under the default cipher.
test-aes-gcm: (_test-single-cipher "aes-gcm")

# Mirror of `test-aes-gcm` under the DEFAULT cipher. Both feature sets
# that enable `unstable-serde` elsewhere (`test-aes-gcm` and
# `--all-features`) resolve to `Aes256Gcm`, because aes-gcm wins whenever
# both cipher features are active — so without this recipe the serde
# derives, and their doctests, are never exercised under
# ChaCha20-Poly1305, the cipher a default `cargo add litmask` gets.
test-serde-chacha: (_test-single-cipher "chacha20-poly1305")

# Shared body of the two single-cipher lanes: exactly one cipher, plus
# `unstable-serde` so the masked-name blob (which is cipher-specific) is
# decrypted under it. Private (`_` prefix hides it from `just --list`) —
# the two named recipes above are the interface, and each documents why
# its cipher needs its own lane.
_test-single-cipher cipher:
    {{cargo}} nextest run -p litmask -p litmask-internal --no-default-features --features std,{{cipher}},unstable-serde
    cargo test -p litmask -p litmask-internal --doc --no-default-features --features std,{{cipher}},unstable-serde

# The workspace test lane: the only recipe in `just ci` that runs the
# test suites of litmask-build, litmask-macros and litmask-cli. Other
# steps do reach those crates — `lint`, `build` and `doc` compile them
# workspace-wide, `test-doc` runs their doctests — but this is the only
# one executing their unit and integration tests. That, not the cipher
# matrix, is why it must stay in the gate.
#
# The name says both cipher features are compiled in, and they are, but
# do not read that as dual-cipher coverage: `CURRENT_CIPHER` resolves to
# `Aes256Gcm` whenever aes-gcm is active, so every seal/unseal, blob and
# serde path here runs AES only — the chacha arms of `with_cipher!` are
# compiled but reached solely by
# `litmask-internal/tests/cipher_selection.rs`, which names
# `CipherId::ChaCha20Poly1305` explicitly. The higher-level chacha paths
# are covered by `test-machine-id` and `test-serde-chacha` instead. What
# this lane does catch is a test helper hardcoding a cipher that
# disagrees with the resolved `CURRENT_CIPHER`.
#
# Examples are excluded (`--lib --tests --bins`) by necessity, not
# oversight: the seal tier is fixed per-build from env presence and
# `init!` forms are compile-time cross-checked against it, while the
# examples deliberately span tiers — `file_provider` / `weak_mask_demo`'s
# `init!(provider)` needs an `external` seal (LITMASK_UNLOCK_KEY set),
# `machine_id_provider`'s `init!(bind_to_machine)` needs a `machine`
# seal (LITMASK_MACHINE_ID set), and the plain examples' lazy `mask!`
# needs an `embedded` seal. No single env configuration compiles all,
# so a unified all-features example build cannot exist. Each example is
# instead built and scrubbed with tailored features + env by
# `litmask/tests/example_scrub.rs`, and run by `just test-examples`.
test-all-features:
    {{cargo}} nextest run --workspace --all-features --lib --tests --bins

# Latest-stable sanity check. Skips the trybuild compile_fixtures
# harness because rustc's diagnostic text drifts between minor
# releases and the snapshots are byte-exact against the
# `.tool-versions` toolchain (1.88.0 today). The canonical-gate job
# runs everything, including the fixtures, on the pinned toolchain.
test-stable:
    cargo {{stable_toolchain}} nextest run --workspace -E 'not test(compile_fixtures)'
    cargo {{stable_toolchain}} test --workspace --doc

# Build and run every in-repo example end-to-end. Mints
# LITMASK_UNLOCK_KEY material with `litmask keygen` for the External-tier
# examples. Examples are discovered by globbing `litmask/examples/*.rs` so
# adding a new example file is the only step needed to wire it in.
test-examples:
    ./scripts/test-examples.sh

# ── Coverage ────────────────────────────────────────────────

# Coverage instrumentation bakes a per-file covmap into each object.
# Deleting a source file or example orphans its covmap inside
# target/llvm-cov-target (cached binaries + incremental codegen units);
# `cargo llvm-cov clean` does NOT purge those, so the dead file lingers
# as a phantom 0%-covered row and deflates the totals. Wipe the coverage
# build dir so every report reflects only the current source set.
_cov-purge:
    rm -rf target/llvm-cov-target

# Instrumented child processes (rustc expanding the instrumented
# proc-macro, example/CLI binaries spawned by e2e tests) can lose
# LLVM_PROFILE_FILE and fall back to LLVM's default profile name,
# dropping `default_*.profraw` into their cwd (workspace root, crate
# dirs) instead of under target/. Sweep after every coverage recipe
# (and in `clean`) so the fallout never lingers in the tree.
_profraw-purge:
    find . -name '*.profraw' -not -path '*/target/*' -delete

coverage *flags: _cov-purge && _profraw-purge
    cargo llvm-cov nextest --workspace --all-features {{flags}}

alias cov := coverage

coverage-html: (coverage "--html")
alias cov-html := coverage-html

coverage-lcov: (coverage "--lcov --output-path target/llvm-cov/lcov.info")
alias cov-lcov := coverage-lcov

# ── Mutation testing ────────────────────────────────────────

# Mutation testing (cargo-mutants): perturb the source (flip a
# comparison, delete a statement, swap a return) and re-run the suite. A
# surviving mutant = a behavior no test would catch — an efficacy gap
# coverage can't see. Slow (rebuild + retest per mutant) and on-demand —
# not in `just ci`. Runs the nextest suite per mutant. Examples are kept
# out of the build via `additional_cargo_args = ["--tests"]` in
# `.cargo/mutants.toml` (a target selector, so it stops examples
# *compiling*) — no single env config compiles every example's `init!`
# form, so a whole-workspace mutant build including examples would
# `compile_error!` on the unmutated baseline. Pass flags through to scope
# a run, e.g. `just mutants --file litmask-internal/src/kdf.rs` or
# `just mutants -p litmask`.
mutants *flags:
    cargo mutants --test-tool nextest --all-features {{flags}}

# Fail-closed integrity check for `.cargo/mutants.toml`: the mutation
# lane's filters must never be able to rot silently (an over-broad
# `exclude_re` once matched EVERY mutant via an unescaped `||`, so runs
# reported clean having tested nothing). All checks are relative /
# structural — no committed absolute counts — so ordinary refactoring
# (files shrinking, spawning, renaming) never trips them:
#   1. Every workspace crate still yields >=1 discovered mutant
#      (catches a catastrophic `exclude_globs`).
#   2. Each `exclude_re` entry matches 1..=8 mutants of the unfiltered
#      list: 0 = stale (function renamed/removed — delete the entry),
#      >8 = over-broad (eating a subsystem, the `||` class).
# Runs automatically before `mutants-diff`; run manually after any
# config edit. Baseline vitality needs no check here: nextest exits
# nonzero when zero tests run, which fails cargo-mutants' baseline.
mutants-verify:
    #!/usr/bin/env python3
    import json, re, subprocess, sys, tomllib

    def run(*args):
        p = subprocess.run(args, capture_output=True, text=True)
        if p.returncode != 0:
            sys.exit(f"mutants-verify: `{' '.join(args)}` failed:\n{p.stderr}")
        return p.stdout

    def mutant_list(*flags):
        # `--colors=never` (not the ambient default): CI exports
        # CARGO_TERM_COLOR=always, and colored `--list` output buries ANSI
        # escapes *inside* each mutant description, so every `exclude_re`
        # silently matched nothing and the whole lane failed closed.
        out = run("cargo", "mutants", "--list", "--colors=never", *flags)
        return [line for line in out.splitlines() if line.strip()]

    failures = []

    # 1. Per-crate discovery (workspace members from cargo metadata, so a
    #    new crate is covered without touching this recipe).
    meta = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1"))
    crate_dirs = {
        pkg["name"]: pkg["manifest_path"].removesuffix("/Cargo.toml").split("/")[-1]
        for pkg in meta["packages"]
    }
    filtered = mutant_list()
    for name, dir_ in sorted(crate_dirs.items()):
        if not any(line.startswith(f"{dir_}/") for line in filtered):
            failures.append(
                f"crate `{name}` yields no mutants under the config — "
                "an exclude_glob is eating it"
            )

    # 2. Per-entry exclude_re bounds, matched against the unfiltered list.
    #    (Python `re` stands in for cargo-mutants' Rust regex engine; the
    #    entries use only the shared subset: literals, escapes, (?:...).)
    config = tomllib.load(open(".cargo/mutants.toml", "rb"))
    unfiltered = mutant_list("--no-config")
    for entry in config.get("exclude_re", []):
        n = sum(1 for line in unfiltered if re.search(entry, line))
        if n == 0:
            failures.append(
                f"exclude_re {entry!r} matches nothing — stale after a "
                "rename/removal; delete or update it"
            )
        elif n > 8:
            failures.append(
                f"exclude_re {entry!r} matches {n} mutants — over-broad "
                "(each entry should suppress one specific equivalent)"
            )

    if failures:
        sys.exit("mutants-verify FAILED:\n  - " + "\n  - ".join(failures))
    print(
        f"mutants-verify OK: {len(filtered)} mutants discovered across "
        f"{len(crate_dirs)} crates; {len(config.get('exclude_re', []))} "
        "exclusions all within bounds"
    )

# Diff-scoped mutation: mutate only the lines changed vs a base ref
# (default: the merge-base with `origin/main`), so new or changed code
# gets an efficacy check without a whole-crate run. The sustainable
# ratchet — runs per PR in CI (advisory) and locally before a push. An
# empty diff is a clean no-op.
#
# `--test-workspace` (unlike the whole-crate `mutants` recipe): a mutant
# survives only if NO test in the workspace kills it. That is the correct,
# trust-earning definition for CI — `litmask-macros` and `litmask-build`
# are exercised *downstream* (trybuild / a consumer's build.rs), not by
# their own suites, so a package-scoped diff run would report those
# already-covered mutants as false survivors. Diff-scoping keeps the
# per-mutant workspace-rebuild cost bounded to the handful of changed
# lines, so the correct definition stays tractable here even though it is
# impractical for a whole-crate run.
mutants-diff base="origin/main": mutants-verify
    #!/usr/bin/env bash
    set -euo pipefail
    diff="$(mktemp)"
    trap 'rm -f "$diff"' EXIT
    git diff --merge-base "{{base}}" -- '*.rs' > "$diff"
    if [ ! -s "$diff" ]; then
        echo "mutants-diff: no Rust changes vs {{base}} — nothing to mutate"
        exit 0
    fi
    cargo mutants --test-tool nextest --all-features --test-workspace=true --in-diff "$diff"

# ── Building / checking ─────────────────────────────────────

build:
    {{cargo}} build --workspace --all-targets

# Generate cargo's built-in timing report for crate compilation.
# Opens target/cargo-timings/cargo-timing.html showing per-crate
# compile durations, parallelism, and the critical path.
build-timings:
    {{cargo}} build --workspace --all-targets --timings

# ── Benchmarking ────────────────────────────────────────────

# Runtime benchmarks (divan) in the nested `benches/` workspace. Mints
# an unlock key, seals the fixture under the External tier with it, and
# re-supplies the same key at runtime via EnvVarProvider. Build + run
# share one env so the release-profile reseal still matches the runtime
# key. The roundtrip test runs first so a bad seal fails loudly before
# any timing number is trusted. Not part of `just ci` — run on demand.
bench:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p target/bench
    key="$(cargo run -q -p litmask-cli -- keygen)"
    LITMASK_UNLOCK_KEY="$key" cargo test --manifest-path benches/litmask-bench/Cargo.toml
    # Persist the divan table (no stable JSON output, so capture verbatim)
    # for `just bench-doc` to fold into docs/BENCHMARKS.md.
    LITMASK_UNLOCK_KEY="$key" cargo bench --manifest-path benches/litmask-bench/Cargo.toml \
        | tee target/bench/runtime.log

# Build-time benchmarks (hyperfine). Regenerates the masked_N / plain_N
# fixture crates, then times clean and incremental builds across
# N=10/100/1000 and the dev + release profiles, exporting JSON per
# (scenario, profile) to target/bench-build/. Clean builds include
# compiling the litmask dep tree (total adoption cost); incremental
# touches only the leaf source (isolates build.rs + proc-macro). Embedded
# tier, so no key is needed — the fixtures are only compiled, never run.
# Not part of `just ci` — run on demand. Requires hyperfine, which the
# nix shell provides at the `.tool-versions` pin.
bench-build:
    #!/usr/bin/env bash
    set -euo pipefail
    ./scripts/gen-build-fixtures.sh
    mkdir -p target/bench-build
    base=benches/build-fixtures
    for profile in dev release; do
        flag=""; [ "$profile" = release ] && flag="--release"
        # Clean: each timed run is a full from-scratch build. `--runs 3`
        # keeps the (slow, dep-recompiling) clean matrix bounded.
        hyperfine --warmup 0 --runs 3 \
            -L mode masked,plain -L n 10,100,1000 \
            --command-name "{mode}_{n}" \
            --prepare "cargo clean --manifest-path $base/{mode}_{n}/Cargo.toml" \
            --export-json "target/bench-build/clean-$profile.json" \
            "cargo build $flag --manifest-path $base/{mode}_{n}/Cargo.toml"
        # Incremental: `--setup` compiles deps once; `--prepare` touches
        # the leaf so each timed run re-expands + recompiles only it.
        hyperfine --warmup 1 --runs 5 \
            -L mode masked,plain -L n 10,100,1000 \
            --command-name "{mode}_{n}" \
            --setup "cargo build $flag --manifest-path $base/{mode}_{n}/Cargo.toml" \
            --prepare "touch $base/{mode}_{n}/src/main.rs" \
            --export-json "target/bench-build/incremental-$profile.json" \
            "cargo build $flag --manifest-path $base/{mode}_{n}/Cargo.toml"
    done
    echo "build-bench JSON written to target/bench-build/"

# Regenerate docs/BENCHMARKS.md from the latest `just bench` +
# `just bench-build` artifacts, stamping a provenance header. The doc is
# generated, never hand-edited; run the two benches first so the numbers
# are current.
bench-doc:
    ./scripts/gen-benchmarks.sh

# Verify the runtime crate compiles with `--no-default-features --features alloc`
# (the no_std + alloc configuration). `test-no-default` runs unit tests under
# the same feature set; this recipe is a faster compile-only gate.
#
# Own target dir because this is the one recipe carrying a `RUSTFLAGS`
# override: sharing `target/` with the unflagged `test-no-default` (same
# feature set) made each run invalidate the other's artifacts, so both
# rebuilt from scratch every time. Separate dirs let both caches persist.
#
# Not folded into `test-no-default` by moving `RUSTFLAGS` onto it, though
# a `cargo check` is otherwise subsumed by a `cargo test` on the same
# feature set: this recipe is in `pre-push` and `test-no-default` is not,
# so the merge would trade a compile-only push gate for a test-running
# one. Considered and declined 2026-07-29.
check-no-default:
    RUSTFLAGS="{{warnings}}" CARGO_TARGET_DIR=target/check-no-default \
        cargo check -p litmask --no-default-features --features alloc

# Cross-compile the runtime crate to a bare-metal embedded target
# (§2.10.1–§2.10.6). The `thumbv7m-none-eabi` triple has no `std`
# and no allocator, so this fails fast if any `std::` reference
# leaks into `--no-default-features --features alloc` builds. The second
# check adds `unstable-stack`: the `mask_stack!` guard types (`MaskStr` /
# `MaskBytes` / `MaskCStr`) must stay `core`/`alloc`-only — `MaskCStr`
# borrows `core::ffi::CStr`, so it works without `std`, unlike the heap
# `mask!(c"...")`.
check-no-std:
    cargo check --target thumbv7m-none-eabi -p litmask --no-default-features --features alloc
    cargo check --target thumbv7m-none-eabi -p litmask --no-default-features --features alloc,unstable-stack

# `cargo check` only (no linking) so no cross-linker is required.
check-cross:
    cargo check --target x86_64-pc-windows-gnu -p litmask -p litmask-internal
    cargo check --target aarch64-apple-darwin -p litmask -p litmask-internal

# Proves `rust-version` in Cargo.toml is not a claim nobody tests.
#
# Takes the MSRV from cargo metadata, never from `.tool-versions`: the
# point is to catch those two drifting apart. While they agree, the
# canonical gate already compiles everything on the MSRV and this adds
# nothing; the day someone raises the pinned toolchain for a newer lint
# or language feature, this is what still holds the published floor.
#
# Selecting the toolchain is the caller's job (CI installs the MSRV one;
# the nix shell pins it via `.tool-versions`), so this refuses to run
# under any other rustc rather than silently checking the wrong version
# and reporting it as an MSRV pass. Plain `cargo` for the metadata read
# — {{cargo}} may route through rtk, which reshapes the output.
#
# `--locked` because MSRV is a property of the committed lockfile: a
# resolution that only works after cargo picks newer deps is not a floor
# consumers can rely on. `--all-features` because the dep that raises its
# own MSRV is usually behind an optional feature — `aes` arrives only
# through `aes-gcm`, so a default-feature check compiles right past it.
#
# No `--all-targets`: the examples each `init!` a specific seal tier, and
# an all-features build seals one that most of them reject at compile
# time. Their MSRV is covered by the canonical gate, which builds them on
# the pinned toolchain under realistic feature sets.
check-msrv:
    #!/usr/bin/env bash
    set -euo pipefail
    # Every crate inherits `rust-version.workspace = true`, so the first
    # match is the workspace value.
    msrv=$(cargo metadata --format-version 1 --no-deps \
        | grep -o '"rust_version":"[^"]*"' | head -1 | cut -d'"' -f4)
    if [ -z "${msrv}" ]; then
        echo "error: no rust-version declared in Cargo.toml" >&2
        exit 1
    fi
    active=$(rustc --version | awk '{print $2}')
    case "${active}" in
        "${msrv}"|"${msrv}".*) ;;
        *)
            echo "error: active rustc ${active} is not the declared MSRV ${msrv}" >&2
            echo "       install it and re-run under that toolchain" >&2
            exit 1
            ;;
    esac
    echo "checking workspace on MSRV ${msrv} (rustc ${active})"
    {{cargo}} check --workspace --all-features --locked

# `+stable`, not a bare `cargo`: `rust-toolchain.toml` pins this directory
# to the MSRV, and that pin wins over whatever toolchain CI installed as
# default. The `+` form sets RUSTUP_TOOLCHAIN, which also reaches the
# nested rustdoc builds cargo-semver-checks spawns for itself.
semver-check:
    cargo {{stable_toolchain}} semver-checks check-release --workspace

# Nightly dependency-fingerprint scrub. Verifies the docs/DEPLOYMENT.md
# hardening recipe still strips dep / litmask source-path strings from
# `.rodata`. Nightly-only (uses unstable `-Zlocation-detail` /
# `-Zfmt-debug`), so it lives in its own CI lane, not the stable gate.
scrub-hardened:
    ./scripts/scrub-hardened.sh

# ── Documentation ───────────────────────────────────────────

# `--all-features` so every feature-gated symbol (`MachineIdProvider`
# under `machine-id`, the `aes-gcm` cipher path, etc.) is documented and
# every intra-doc link resolves. Mirrors the
# `[package.metadata.docs.rs] all-features = true` declared in each
# member crate's Cargo.toml, so local `just doc` output matches what
# docs.rs would render.
doc:
    RUSTDOCFLAGS="{{warnings}}" cargo doc --workspace --no-deps --all-features

# ── Tool versions ───────────────────────────────────────────

check-tool-versions:
    #!/usr/bin/env bash
    set -euo pipefail
    drift=0
    while read -r name version; do
        case "$name" in
            rust)          actual=$(rustc --version | awk '{print $2}') ;;
            just)          actual=$(just --version | awk '{print $2}') ;;
            cargo-deny)    actual=$(cargo-deny --version | awk '{print $2}') ;;
            cargo-machete) actual=$(cargo-machete --version | awk '{print $1}') ;;
            cargo-nextest) actual=$(cargo nextest --version | head -1 | awk '{print $2}') ;;
            typos-cli)     actual=$(typos --version | awk '{print $2}') ;;
            taplo-cli)     actual=$(taplo --version | awk '{print $2}') ;;
            markdownlint-cli2) actual=$(markdownlint-cli2 --version 2>&1 | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 | sed 's/^v//') ;;
            actionlint)    actual=$(actionlint --version | head -1) ;;
            cargo-llvm-cov) actual=$(cargo llvm-cov --version | awk '{print $2}') ;;
            cargo-mutants) actual=$(cargo mutants --version | awk '{print $2}') ;;
            cargo-semver-checks) actual=$(cargo semver-checks --version | awk '{print $2}') ;;
            cargo-fuzz) actual=$(cargo fuzz --version 2>/dev/null | awk '{print $2}') ;;
            # Matched on the store path, not `rustc --version`: rust-overlay
            # names a nightly by its publish date while rustc reports the
            # commit date a day earlier. Empty when the variable is unset,
            # which reports as drift — the intended answer for a shell
            # entered before the pin existed.
            rust-nightly)
                actual=$(basename "$(dirname "${RUST_NIGHTLY_BIN:-/nonexistent}")" \
                    | sed -n 's/.*nightly-\([0-9][0-9-]*\)$/\1/p') ;;
            hyperfine) actual=$(hyperfine --version | awk '{print $2}') ;;
            cocogitto)     actual=$(cog --version | awk '{print $2}') ;;
            nodejs)        actual=$(node --version | sed 's/^v//') ;;
            *)
                # Loud failure: a new entry in `.tool-versions` without
                # a matching case here would otherwise drift silently.
                printf '  %-14s unrecognized (add a case to check-tool-versions)\n' "$name"
                drift=1
                continue
                ;;
        esac
        if [ "$actual" != "$version" ]; then
            printf '  %-14s pinned=%s  actual=%s\n' "$name" "$version" "$actual"
            drift=1
        fi
    done < <(grep -v '^#' .tool-versions | grep -v '^$')
    # `rust-toolchain.toml` is read by rust-overlay in shell.nix to
    # build the dev toolchain, so its `channel` must agree with
    # `.tool-versions`' rust line — otherwise local builds and CI use
    # different toolchains.
    if [ -f rust-toolchain.toml ]; then
        rt_channel=$(grep -E '^channel\s*=' rust-toolchain.toml | head -1 | sed -E 's/^channel\s*=\s*"([^"]+)".*/\1/')
        tv_rust=$(grep -E '^rust\s' .tool-versions | awk '{print $2}')
        if [ -n "$rt_channel" ] && [ "$rt_channel" != "$tv_rust" ]; then
            printf '  %-14s .tool-versions=%s  rust-toolchain.toml=%s\n' \
                'rust (channel)' "$tv_rust" "$rt_channel"
            drift=1
        fi
    fi
    if [ "$drift" -eq 1 ]; then
        echo "tool versions have drifted from .tool-versions"
        exit 1
    else
        echo "all tool versions match .tool-versions"
    fi

# ── Setup ───────────────────────────────────────────────────

setup:
    ./scripts/setup-dev.sh

# ── Hooks ───────────────────────────────────────────────────

# Fast checks run on every git commit via pre-commit. Mirrors the
# fast tier of `just lint` (fmt + typos + taplo + markdown); the heavier
# checks (clippy, deny, tests) live in `just pre-push`.
pre-commit: fmt-check lint-typos lint-taplo lint-markdown
    {{cargo}} check --all-targets --workspace --quiet

# Slower checks run on every git push via pre-commit. A fast subset of
# `just ci`, not a full mirror: it trades the cross, no_std,
# single-cipher and workspace lanes for push latency, so those can still
# go red in CI after a green push. The recipe body below is the list of
# what it does run — enumerating the skipped ones here as well only
# created a second list to keep in sync, and it drifted.
# No blanket `RUSTFLAGS="-D warnings"` here on purpose: it forced every
# step to recompile under a cache key the interactive `cargo build`/`test`
# never uses, so the gate rebuilt the workspace from scratch instead of
# reusing dev artifacts. rustc-warning denial is preserved by `lint`
# (clippy runs `-D warnings` over `--all-targets` and `--all-features`) and
# by `check-no-default` (which carries the flag for the one feature set
# clippy does not cover). `RUSTDOCFLAGS` stays for doc/doctest warnings.
pre-push:
    RUSTDOCFLAGS="{{warnings}}" just lint test test-examples check-no-default doc

# ── CI ──────────────────────────────────────────────────────

# Agent-facing CI: same steps as `ci`, but routes the compile-heavy recipes
# (clippy/nextest/test/build/check) through rtk for token-compressed output.
# Prefer this over `ci` when an agent runs the suite. Same pass/fail semantics.
ci-rtk:
    RTK_CARGO="rtk cargo" just ci

# `just ci` plus the non-gating coverage summary, for when the coverage
# number is actually wanted.
ci-full: ci ci-coverage

# Pass `timed` (see `ci-timed`) to print per-step wall-clock timings.
# The step list lives here once; `ci-timed` reuses it via dependency.
#
# Coverage is deliberately NOT part of this gate. `ci-coverage` is
# best-effort and non-gating (no threshold — see its own comment), but
# instrumenting the workspace cost ~122s and, even backgrounded at half
# jobs, stole enough cores to add ~71s of wall time to the foreground
# lanes (134s with it, 63s without, measured on a 14-core M4 Pro). The
# uninstrumented `test-all-features` step covers the same test set — it
# is the only lane exercising litmask-build / litmask-macros /
# litmask-cli, which coverage had been carrying. Run `just ci-coverage`
# on demand, or `just ci-full` for both; GitHub CI runs it as its own step.
ci mode="":
    #!/usr/bin/env bash
    set -euo pipefail
    timed=""; [ "{{mode}}" = "timed" ] && timed=1
    step() {
        if [ -z "$timed" ]; then just "$1"; return; fi
        local start=$(date +%s)
        just "$1"
        printf '%4ds  %s\n' "$(( $(date +%s) - start ))" "$1"
    }
    ci_start=$(date +%s)
    step fmt-check
    step lint
    step test-all-features
    step test-doc
    step test-examples
    step build
    step doc
    step test-no-default
    step test-macros-default
    step check-no-default
    step test-aes-gcm
    step test-serde-chacha
    step test-machine-id
    step check-no-std
    step check-cross
    if [ -n "$timed" ]; then
        printf '\nTotal: %ds\n' "$(( $(date +%s) - ci_start ))"
    fi

# `ci` with per-step wall-clock timings (per step + total).
ci-timed: (ci "timed")

# The GitHub canonical gate. The workflow invokes this one recipe rather
# than listing lanes itself, so the two gates cannot silently drift: both
# lists live here, adjacent, where a reader changing one sees the other.
#
# It is deliberately NOT the same list as `ci`, and the deltas are small:
#   - `test-unit` (here, not in `ci`) runs the workspace on DEFAULT
#     features, so ChaCha20-Poly1305. Locally that role falls to
#     `test-all-features`, which resolves to AES.
#   - `ci-coverage` (here, not in `ci`) is too slow to gate locally:
#     instrumenting the workspace stole enough cores to add ~71s of wall
#     time even backgrounded. Run `just ci-full` on demand.
#   - `test-all-features` and `test-machine-id` (in `ci`, not here) have
#     never run on the runners; `test-machine-id` depends on a host
#     machine-id token, so adding it is a change to verify, not assume.
# A green `just ci` is therefore strong evidence, not a guarantee.
ci-github:
    just fmt-check
    just lint
    just test-unit
    just test-doc
    just test-no-default
    just test-aes-gcm
    just test-serde-chacha
    just test-examples
    just build
    just check-no-default
    just check-no-std
    just check-cross
    just doc
    just ci-coverage

# Best-effort coverage summary. Prints to stdout but does not fail CI
# pre-1.0 (no minimum threshold set).
# Examples are excluded (`--lib --tests --bins`): the `machine_id_provider`
# example uses `init!(bind_to_machine)`, whose build-time form↔tier cross-check
# rejects every seal but `machine`. A generic `--all-features` build seals
# `embedded` (no `LITMASK_MACHINE_ID`), so compiling the example would
# `compile_error!`. Its masking + round-trip behavior is covered by
# `tests/example_scrub.rs` and `tests/machine_tier_e2e.rs` instead.
ci-coverage: && _profraw-purge
    cargo llvm-cov nextest --workspace --all-features --lib --tests --bins

# Stable-channel best-effort sanity check; runs in a continue-on-error
# CI job so toolchain regressions surface without blocking PR merge.
ci-stable: lint-clippy-stable test-stable

# ── Fuzz ───────────────────────────────────────────────────

# Run cargo-fuzz targets. Default 10s per target.
#
# cargo-fuzz needs a nightly rustc for its `-Z` sanitizer flags, but the
# shell keeps the MSRV-pinned stable toolchain on PATH so every other
# recipe builds at the floor litmask publishes. shell.nix installs both
# and points `RUST_NIGHTLY_BIN` at the nightly one; putting it in front
# of PATH here switches toolchains for this command only. No `+nightly`:
# that spelling needs rustup, which the nix shell deliberately omits.
#
# Two corpus directories: libFuzzer writes newly discovered inputs into
# the first and only reads the rest, so the tracked seeds under
# fuzz/seeds/ stay byte-exact while fuzz/corpus/ absorbs the generated
# ones. fuzz/corpus/ is gitignored; fuzz/seeds/ is not.
fuzz duration="10":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "${RUST_NIGHTLY_BIN:-}" ]; then
        echo "just fuzz: RUST_NIGHTLY_BIN is unset — run inside the nix shell" >&2
        exit 1
    fi
    export PATH="${RUST_NIGHTLY_BIN}:${PATH}"
    cd litmask
    cargo fuzz run parse_format_template \
        fuzz/corpus/parse_format_template \
        fuzz/seeds/parse_format_template \
        -- -max_total_time={{duration}}

# ── Release ─────────────────────────────────────────────────

# Bump the version from the commits since the last tag, commit it with the
# changelog, and tag it. Pushes and publishes nothing:
# .github/workflows/release.yml runs this once after a successful CI run on
# main, then checks the result (`cargo publish --workspace --dry-run`) and
# pushes and publishes it in later jobs. cocogitto reads cog.toml and calls
# `set-version` before its bump commit. When nothing since the last tag
# needs a release, this leaves HEAD alone and exits 0.
#
# A release is due only when a published crate changed: a file one of them
# packages, or a Cargo.lock change to the normal or build dependencies they
# compile. A dev-dependency bump releases nothing. Once a release is due,
# every commit type in the range counts toward the bump.
#
# Two cases where `cog bump --auto` alone is wrong, both pinned by
# `just test-release`:
# - Before 1.0.0 it bumps a breaking change by the commit's type, so `fix!`
#   gives a patch release and `refactor!` gives none. A breaking change must
#   bump the minor version.
# - With no tag it starts from 0.0.0 and would lower the Cargo.toml version.
#   The last tag must therefore match Cargo.toml before any bump.
release:
    ./scripts/release.sh

# Run `just release` against commit sequences in a scratch repository and
# check the tags it cuts, then the publish scripts against stubs.
test-release:
    ./scripts/test-release.sh

# Set the workspace version: every line of the root Cargo.toml that starts
# with `version =`, which is [workspace.package] and the requirement of
# each intra-workspace dependency. Then relock the workspace and the fuzz
# crate, which depends on it by path. `just test-release` checks that the
# bump rewrites exactly those lines.
set-version version:
    sed -i.bak -E 's/^version = ".*"/version = "{{version}}"/' Cargo.toml
    rm Cargo.toml.bak
    cargo update --workspace
    cargo update --manifest-path litmask/fuzz/Cargo.toml --workspace
