//! A key channel that is set but not valid UTF-8 must fail the build.
//! `std::env::var(..).ok()` reads such a value as unset, which would
//! seal the keyless Embedded tier: a masking crate with no `init!`
//! (this fixture) would then ship decryptable by anyone, with no error.
//!
//! Unix-only: the test builds the bad value from raw bytes. Windows can
//! still produce one (unpaired UTF-16 surrogates); `material_var` rejects
//! any `VarError::NotUnicode`, whichever platform raised it.
#![cfg(unix)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

mod common;
use common::workspace_root;

const FIXTURE_PACKAGE: &str = "litmask_lazy_higher_tier_fixture";

fn manifest() -> PathBuf {
    workspace_root().join("litmask/tests/lazy_higher_tier_fixture/Cargo.toml")
}

/// Build the fixture in target subdir `subdir` with `var` set to
/// `value` (unset when `None`); return `(success, stderr)`.
fn build(subdir: &str, var: &str, value: Option<&[u8]>) -> (bool, String) {
    let mut cmd = common::fixture_cargo("build", &manifest(), subdir);
    cmd.env_remove("LITMASK_UNLOCK_KEY")
        .env_remove("LITMASK_MACHINE_ID");
    if let Some(value) = value {
        cmd.env(var, OsStr::from_bytes(value));
    }
    let out = cmd
        .output()
        .expect("invoke cargo build for the lazy-higher-tier fixture");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Drop the fixture's own artifacts, build script run included, so the
/// next build runs `build.rs` whatever an earlier run left behind.
fn clean(subdir: &str) {
    let status = common::fixture_cargo("clean", &manifest(), subdir)
        .args(["-p", FIXTURE_PACKAGE])
        .status()
        .expect("invoke cargo clean for the lazy-higher-tier fixture");
    assert!(status.success(), "cargo clean -p {FIXTURE_PACKAGE} failed");
}

const NON_UTF8: &[u8] = b"material-\xff";

fn assert_fresh_build_rejects(var: &str) {
    let subdir = format!("fresh-{var}");
    clean(&subdir);
    let (ok, stderr) = build(&subdir, var, Some(NON_UTF8));
    assert!(!ok, "a non-UTF-8 {var} must not seal; stderr: {stderr}");
    assert!(
        stderr.contains(&format!("{var} is set but not valid UTF-8")),
        "stderr: {stderr}"
    );
}

#[test]
fn non_utf8_unlock_key_fails_the_build() {
    assert_fresh_build_rejects("LITMASK_UNLOCK_KEY");
}

#[test]
fn non_utf8_machine_id_fails_the_build() {
    assert_fresh_build_rejects("LITMASK_MACHINE_ID");
}

/// Known limitation, documented in `DEPLOYMENT.md` ("Governing a
/// dependency graph") and `THREAT_MODEL.md`: cargo reads a non-UTF-8
/// `rerun-if-env-changed` value as unset, so after an unset build it
/// skips `build.rs` and keeps the Embedded seal. If this starts failing,
/// cargo now reruns: delete the doc caveats and assert rejection here.
#[test]
fn cargo_skips_rerun_when_unset_becomes_non_utf8() {
    let subdir = "unset-then-non-utf8";
    clean(subdir);
    let (ok, stderr) = build(subdir, "LITMASK_UNLOCK_KEY", None);
    assert!(ok, "unset build must succeed; stderr: {stderr}");
    let (ok, stderr) = build(subdir, "LITMASK_UNLOCK_KEY", Some(NON_UTF8));
    assert!(
        ok && !stderr.contains("not valid UTF-8"),
        "cargo reran build.rs for an unset -> non-UTF-8 change; the documented \
         limitation is gone. stderr: {stderr}"
    );
}
