//! Shared helpers for integration tests under `litmask/tests/`.
//!
//! Cargo treats `tests/common/mod.rs` specially: it is NOT compiled as
//! its own test binary, only `pub use`-able from sibling tests via
//! `mod common;`. Keep helpers focused on assertions and on
//! invocations that the integration tests share.

#![allow(dead_code)] // Some helpers are used by only a subset of integration tests.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use litmask::{KeyError, KeyProvider, UnlockKey, UnlockMaterial};
use litmask_internal::{EXTERNAL_UNLOCK_DERIVATION_CONTEXT, KEY_LEN, derive_external_unlock_key};

/// Substrings whose presence in any compiled example binary indicates
/// that internal library identifiers or operational tooling vocabulary
/// has leaked into user-facing plaintext. Matched case-insensitively.
///
/// Treat this list as a regression net rather than proof of
/// leak-freedom: the canonical positive signal is the
/// high-entropy-fixture strings check (e.g., a masked quote-fixture
/// substring being absent from `strings` output). Extend the list
/// when new identifiable terms enter the codebase.
pub const FORBIDDEN_SUBSTRINGS: &[&str] = &[
    "litmask",
    "blake3",
    "mask_key",
    "unlock_key",
    "ChaCha20-Poly1305",
    "AEAD encryption",
    "OUT_DIR",
    "locator_b64",
    // Both `weak_mask` and `tamper` would identify a binary as
    // litmask-related if they surfaced through panic-message text
    // or a leaked identifier. The binary's own basename is filtered
    // out before matching (see `filter_binary_basename`) so
    // `weak_mask_demo` does not false-fire on `weak_mask`.
    "weak_mask",
    "tamper",
];

/// Workspace root, derived from `CARGO_MANIFEST_DIR` (set by cargo for
/// every test invocation). The litmask crate lives one level beneath
/// the workspace, so the parent of the manifest dir is the root.
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env_var("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

// ── External-tier fixture helpers ───────────────────────────
// Shared by `external_tier_e2e` and `keygen_external_roundtrip`, which
// both build and run the `tests/external_fixture/` crate.

/// The `cargo` binary, honoring `$CARGO` when the harness sets it.
pub fn cargo() -> std::ffi::OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

/// Manifest of the External-tier fixture crate — a one-crate workspace
/// (empty `[workspace]` table) so sealing it does not reseal this
/// workspace's own embedded build in the shared target dir.
pub fn fixture_manifest() -> PathBuf {
    workspace_root().join("litmask/tests/external_fixture/Cargo.toml")
}

/// Canary plaintext the external fixture masks. Single source of truth
/// for the test side — MUST equal the literal masked in
/// `tests/external_fixture/src/main.rs`.
pub const CANARY: &str = "external-tier-roundtrip-canary-9f3a2c";

/// Env var both the build seal and the runtime `EnvVarProvider::default()`
/// read for the external fixture.
pub const MATERIAL_VAR: &str = "LITMASK_UNLOCK_KEY";

/// `cargo build` (debug) for a standalone fixture crate, pinned to the
/// fixture's own `target/` even when `CARGO_TARGET_DIR` is set. Fixtures
/// seal under env vars, so sharing a target dir would reseal litmask's own
/// build there; the pin is also where [`build_fixture`] finds the binary.
///
/// Each test binary gets its own subdir. Nextest runs binaries in
/// parallel; cargo's lock serializes builds but not build-then-run, so
/// two binaries sealing one fixture under different env could relink it
/// between the other's build and run.
pub fn fixture_build_command(manifest: &Path) -> Command {
    fixture_cargo("build", manifest, env!("CARGO_CRATE_NAME"))
}

/// `cargo <subcommand>` for the fixture at `manifest`, pinned to the
/// target subdir `subdir`. Tests in one binary that reseal the same
/// fixture under different env need distinct subdirs for the same
/// build-then-run reason as [`fixture_build_command`].
pub fn fixture_cargo(subcommand: &str, manifest: &Path, subdir: &str) -> Command {
    let mut cmd = Command::new(cargo());
    cmd.args([subcommand, "--manifest-path"])
        .arg(manifest)
        .arg("--target-dir")
        .arg(fixture_target_dir(manifest, subdir));
    cmd
}

fn fixture_target_dir(manifest: &Path, subdir: &str) -> PathBuf {
    manifest
        .parent()
        .expect("fixture manifest has a parent dir")
        .join("target")
        .join(subdir)
}

/// Build the fixture at `manifest` with `env` set; return binary `bin`.
pub fn build_fixture(manifest: &Path, bin: &str, env: &[(&str, &str)]) -> PathBuf {
    let mut cmd = fixture_build_command(manifest);
    cmd.envs(env.iter().copied());
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("invoke cargo build for {}: {e}", manifest.display()));
    assert!(
        status.success(),
        "fixture {} failed to build",
        manifest.display()
    );
    let path = fixture_target_dir(manifest, env!("CARGO_CRATE_NAME"))
        .join("debug")
        .join(bin);
    assert!(
        path.exists(),
        "expected fixture binary at {}",
        path.display()
    );
    path
}

/// Build the external fixture sealed under `material`; return the produced
/// binary path.
pub fn build_sealed_fixture(material: &str) -> PathBuf {
    build_fixture(
        &fixture_manifest(),
        "litmask_external_fixture",
        &[(MATERIAL_VAR, material)],
    )
}

/// Run the sealed fixture with `material` supplied via the env channel;
/// return `(success, stdout)`.
pub fn run_fixture(bin: &Path, material: &str) -> (bool, String) {
    let out = Command::new(bin)
        .env(MATERIAL_VAR, material)
        .output()
        .expect("run the external fixture binary");
    let stdout = String::from_utf8(out.stdout).expect("fixture stdout is UTF-8");
    (out.status.success(), stdout)
}

/// Cargo build profiles available to integration tests.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    Debug,
    /// Stripped-symbols release profile — the recommended deployment
    /// configuration. Used by the dirty-word scrub.
    Release,
}

impl Profile {
    fn dir(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
        }
    }

    fn cargo_flags(self) -> &'static [&'static str] {
        match self {
            Self::Debug => &[],
            Self::Release => &["--release"],
        }
    }
}

/// The workspace's target dir as cargo resolves it (`CARGO_TARGET_DIR`,
/// `build.target-dir`, or the default `target/`), so example paths follow
/// wherever `build_example` actually wrote.
pub fn target_dir() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let out = Command::new(cargo())
            .args(["metadata", "--no-deps", "--format-version", "1"])
            .current_dir(workspace_root())
            .output()
            .expect("invoke cargo metadata");
        assert!(out.status.success(), "cargo metadata failed");
        let meta: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("cargo metadata emits JSON");
        PathBuf::from(
            meta["target_directory"]
                .as_str()
                .expect("cargo metadata has target_directory"),
        )
    })
    .clone()
}

/// Path to an example binary under the given profile.
pub fn example_path(name: &str, profile: Profile) -> PathBuf {
    target_dir().join(profile.dir()).join("examples").join(name)
}

/// Build one example by name in the given profile, panicking with a
/// useful message on failure.
///
/// Memoized per `(name, profile, features)` for the lifetime of the
/// test process: subsequent calls with the same key are no-ops.
/// Cargo's own fingerprint cache already skips a recompile for an
/// up-to-date binary, but each `cargo build` invocation still pays
/// ~100–500ms of startup (process spawn + manifest parse +
/// dep-graph walk). The `example_scrub` integration test builds
/// every example at least once across the run; memoizing here
/// shaves a few seconds off the wall time without changing
/// semantics — within one test-binary process, building an example
/// the second time guarantees nothing has changed since the first.
pub fn build_example(name: &str, profile: Profile) {
    build_example_with_features(name, profile, &[]);
}

/// `build_example` with an explicit feature list, passed verbatim
/// to `cargo build --features <...>`. Used by the `machine_id_provider`
/// scrub, which must enable `machine-id` even when the surrounding test
/// runner was launched with default features only (the example's
/// `required-features = ["machine-id"]` would otherwise silently skip
/// the build).
///
/// Concurrency: cargo's own fingerprint cache serializes builds
/// against the workspace's lock files, but two parallel `cargo
/// build --example X` invocations against the same target can race
/// such that the second returns before the first has finished
/// writing the output binary. The integration tests run in parallel
/// (`cargo test`'s default), so two tests both calling
/// `build_example("X", _)` first would otherwise see the second
/// caller's `assert!(path.exists())` fail because cargo hasn't
/// flushed the binary yet. Hold the memoization mutex for the
/// duration of the cargo invocation so the second caller blocks
/// until the first call's cargo write completes. Serial across all
/// example builds is acceptable — there are <10 examples and each
/// cargo build is a cache-hit no-op after the first build per
/// (name, profile, features) triple.
pub fn build_example_with_features(name: &str, profile: Profile, features: &[&str]) {
    build_example_with_features_and_env(name, profile, features, &[]);
}

/// `build_example_with_features` plus build-time environment variables,
/// passed verbatim to the `cargo build` invocation. Used by the
/// `machine_id_provider` scrub: `init!(bind_to_machine)` only compiles against
/// a `machine`-tier seal, which the build script produces only when
/// `LITMASK_MACHINE_ID` is set, so that env var must be present at build
/// time even though the scrub never runs the resulting binary.
pub fn build_example_with_features_and_env(
    name: &str,
    profile: Profile,
    features: &[&str],
    env: &[(&str, &str)],
) {
    /// `(example_name, profile, sorted_feature_list, env_pairs)`
    /// identifying a single example-build invocation. Aliased so the
    /// static below stays under clippy's `type_complexity` threshold.
    type BuildKey = (String, Profile, Vec<String>, Vec<(String, String)>);
    static BUILT: OnceLock<Mutex<HashSet<BuildKey>>> = OnceLock::new();
    let built = BUILT.get_or_init(|| Mutex::new(HashSet::new()));
    let feature_key: Vec<String> = features.iter().map(|s| (*s).to_string()).collect();
    let env_key: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let mut guard = built
        .lock()
        .expect("build_example memoization mutex poisoned");
    if !guard.insert((name.to_string(), profile, feature_key, env_key)) {
        return;
    }

    let mut cmd = Command::new(cargo());
    cmd.arg("build");
    cmd.args(profile.cargo_flags());
    if !features.is_empty() {
        cmd.args(["--features", &features.join(",")]);
    }
    cmd.args(["--example", name]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.current_dir(workspace_root());
    let status = cmd.status().expect("invoke cargo");
    assert!(
        status.success(),
        "cargo build {flags:?} --features {features:?} --example {name} failed (exit={status:?})",
        flags = profile.cargo_flags(),
    );
    // `guard` drops at end of scope, releasing the mutex AFTER the
    // build artifact exists on disk — that's the load-bearing
    // ordering this function enforces.
    drop(guard);
}

/// The `litmask` CLI binary, built once per test process. Tests run the
/// binary, not `cargo run`, so its stdout, stderr, and exit status are
/// the CLI's own: cargo's compiler warnings, which `--quiet` does not
/// hide, and its build failures stay out of them.
pub fn cli_binary() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let status = Command::new(cargo())
            .args(["build", "--quiet", "-p", "litmask-cli", "--bin", "litmask"])
            .current_dir(workspace_root())
            .status()
            .expect("invoke `cargo build -p litmask-cli`");
        assert!(status.success(), "cargo build -p litmask-cli failed");
        target_dir()
            .join("debug")
            .join(format!("litmask{}", std::env::consts::EXE_SUFFIX))
    })
    .clone()
}

/// Source the host machine id the way a `machine`-tier build is meant
/// to: by invoking the canonical `litmask show-machine-id` CLI rather
/// than calling `machine_uid::get()` directly. The CLI is the single
/// supported way a consumer captures the id into `LITMASK_MACHINE_ID`,
/// so tests seal through the same path the docs prescribe — if the CLI
/// ever post-processes the id (e.g. a self-checking token), the seal and
/// the runtime stay in lock-step automatically.
///
/// Returns `None` when the host has no machine id (the CLI exits
/// `UNAVAILABLE`/69 with empty stdout): containers, OpenBSD, and
/// `/etc/machine-id`-less Linux (§1.6.5). Callers skip cleanly rather
/// than fail.
pub fn machine_id_via_cli() -> Option<String> {
    let output = Command::new(cli_binary())
        .arg("show-machine-id")
        .output()
        .expect("invoke `litmask show-machine-id`");
    if !output.status.success() {
        return None;
    }
    let id = String::from_utf8(output.stdout)
        .expect("show-machine-id stdout is UTF-8")
        .trim()
        .to_owned();
    if id.is_empty() { None } else { Some(id) }
}

/// Run `strings` on `binary` and return its stdout as UTF-8. Asserts
/// the tool is on PATH and exited cleanly.
pub fn strings_of(binary: &Path) -> String {
    let output = Command::new("strings")
        .arg(binary)
        .output()
        .expect("strings(1) must be available on PATH");
    assert!(
        output.status.success(),
        "strings(1) failed on {} (exit={:?})",
        binary.display(),
        output.status
    );
    String::from_utf8(output.stdout).expect("strings output is UTF-8")
}

/// Assert that none of the [`FORBIDDEN_SUBSTRINGS`] appear in
/// `binary`'s `strings` output, case-insensitively. Delegates to
/// [`assert_no_dirty_words_except`] with an empty allow-list — i.e.
/// every forbidden substring is treated as a leak.
pub fn assert_no_dirty_words(binary: &Path) {
    assert_no_dirty_words_except(binary, &[]);
}

/// [`assert_no_dirty_words`] with a per-binary allow-list. Listed
/// substrings (lowercased before comparison) are stripped from the
/// scrub haystack before the [`FORBIDDEN_SUBSTRINGS`] match, so a
/// transitive-dep crate name that inevitably embeds itself in its
/// own symbol table (e.g. `blake3_*` function names from the
/// `blake3` crate when `machine-id` is enabled) doesn't false-fire on
/// the forbidden list.
///
/// Two classes of substrings are ALSO stripped, unconditionally:
///
/// - Rust source-file locations of the form `<crate>/src/<path>.rs`,
///   emitted by `core::panic::Location::caller()` at every panic
///   site. Unavoidable on stable Rust without the nightly-only
///   `-Z location-detail=none` flag.
/// - The binary's own basename (e.g. `weak_mask_demo`), which the
///   linker embeds in the build-id section. Without this filter,
///   adding `weak_mask` to the forbidden list false-fires on
///   `weak_mask_demo`'s own filename.
///
/// Reports every hit in a single panic message so callers see all
/// leaks at once instead of fixing one and re-running.
pub fn assert_no_dirty_words_except(binary: &Path, allow: &[&str]) {
    let output = strings_of(binary);
    let filtered = filter_source_locations(&output);
    let filtered = filter_binary_basename(&filtered, binary);
    let mut haystack = filtered.to_ascii_lowercase();
    for allowed in allow {
        // Replace rather than remove so byte-offsets-in-context for
        // any subsequent match still point at the original source
        // position — useful when a future allow entry happens to
        // contain a forbidden substring.
        haystack = haystack.replace(&allowed.to_ascii_lowercase(), "");
    }

    let hits: Vec<&str> = FORBIDDEN_SUBSTRINGS
        .iter()
        .copied()
        .filter(|word| haystack.contains(&word.to_ascii_lowercase()))
        .collect();

    assert!(
        hits.is_empty(),
        "{} leaked library plaintext into the binary; found case-insensitive matches for: {:?} (allow-list: {:?})",
        binary.display(),
        hits,
        allow,
    );
}

/// Strip the binary's own filename (without extension) from the
/// haystack. Linkers embed the executable name in the build-id /
/// note section, which would otherwise false-fire any forbidden
/// substring that overlaps with an example name.
fn filter_binary_basename(input: &str, binary: &Path) -> String {
    let Some(name) = binary.file_stem().and_then(|s| s.to_str()) else {
        return input.to_owned();
    };
    input.replace(name, "")
}

/// Strip substrings that look like Rust source-file locations of the
/// form `<crate>/src/<path>.rs`. These are emitted by
/// `core::panic::Location::caller()` at every panic site and cannot
/// be removed on stable Rust 1.88 (the unstable
/// `-Z location-detail=none` flag would do it on nightly).
fn filter_source_locations(input: &str) -> String {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = PATTERN.get_or_init(|| {
        regex::Regex::new(r"[A-Za-z][A-Za-z0-9_-]*(?:/[A-Za-z0-9_./-]+)+\.rs")
            .expect("source-location regex compiles")
    });
    re.replace_all(input, "").into_owned()
}

/// Assert each fixture `needle` is scrubbed from `binary`: present in
/// the example's source (positive control — a renamed fixture fails
/// loudly here instead of leaving the absence assertion vacuous) and
/// absent from the binary's `strings(1)` output, which is scanned
/// once for the whole needle list.
pub fn assert_fixtures_scrubbed(example: &str, binary: &Path, needles: &[&str]) {
    let source_path = workspace_root().join(format!("litmask/examples/{example}.rs"));
    let source = std::fs::read_to_string(&source_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", source_path.display()));
    let haystack = strings_of(binary);
    for needle in needles {
        assert!(
            source.contains(needle),
            "fixture {needle:?} not found in {} — the needle list is stale and asserts nothing",
            source_path.display(),
        );
        assert!(
            !haystack.contains(needle),
            "fixture substring {needle:?} leaked into {}",
            binary.display(),
        );
    }
}

/// Assert that `needle` does NOT appear in `binary`'s `strings`
/// output. Case-sensitive by design — used for test fixtures that are
/// intentionally chosen to be lexically unusual (e.g., public-domain
/// quotations).
pub fn assert_substring_absent(binary: &Path, needle: &str) {
    let output = strings_of(binary);
    assert!(
        !output.contains(needle),
        "fixture substring {needle:?} leaked into {}",
        binary.display(),
    );
}

fn env_var(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} not set"))
}

/// Run `f` while suppressing the default panic hook and return the
/// panic payload (downcast to `String` or `&'static str`) if it
/// unwound. Returns `None` when `f` completed normally.
///
/// Both panic kinds reach the same downcast cascade: `panic!("x")`
/// captures as `&'static str`; `panic!("x={}", x)` captures as
/// `String`. Replaces the duplicated take-hook + catch-unwind +
/// downcast block that otherwise needs to live next to every test
/// asserting a specific panic message.
pub fn catch_panic_msg<F>(f: F) -> Option<String>
where
    F: FnOnce() + std::panic::UnwindSafe,
{
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let outcome = std::panic::catch_unwind(f);
    std::panic::set_hook(prev_hook);
    let payload = outcome.err()?;
    payload.downcast_ref::<String>().cloned().or_else(|| {
        payload
            .downcast_ref::<&'static str>()
            .map(|s| (*s).to_string())
    })
}

/// Like [`catch_panic_msg`], but panics if `f` returned normally.
/// Use when the test unconditionally expects a panic.
pub fn assert_panic_msg<F>(f: F) -> String
where
    F: FnOnce() + std::panic::UnwindSafe,
{
    catch_panic_msg(f).expect("expected closure to panic, but it returned normally")
}

/// External-tier `KeyProvider` over fixed in-process material, so
/// integration tests get deterministic init without depending on
/// `LITMASK_UNLOCK_KEY` in the test environment. Pair it with a wrapper
/// sealed under [`external_seal_key`] of the same material.
pub struct MaterialProvider(pub &'static [u8]);

impl KeyProvider for MaterialProvider {
    fn unlock_key(&self) -> Result<UnlockKey, KeyError> {
        Ok(UnlockKey::derive(UnlockMaterial::new(self.0)?))
    }
}

/// The `unlock_key` `litmask_build::emit()` seals an External-tier
/// wrapper under for `material`.
pub fn external_seal_key(material: &[u8]) -> [u8; KEY_LEN] {
    derive_external_unlock_key(
        EXTERNAL_UNLOCK_DERIVATION_CONTEXT,
        UnlockMaterial::new(material).expect("test material is non-empty"),
    )
}
