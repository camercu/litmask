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

mod common;
use common::workspace_root;

fn build_with(var: &str) -> (bool, String) {
    let manifest = workspace_root().join("litmask/tests/lazy_higher_tier_fixture/Cargo.toml");
    let out = common::fixture_build_command(&manifest)
        .env_remove("LITMASK_UNLOCK_KEY")
        .env_remove("LITMASK_MACHINE_ID")
        .env(var, OsStr::from_bytes(b"material-\xff"))
        .output()
        .expect("invoke cargo build for the lazy-higher-tier fixture");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn non_utf8_unlock_key_fails_the_build() {
    let (ok, stderr) = build_with("LITMASK_UNLOCK_KEY");
    assert!(
        !ok,
        "a non-UTF-8 LITMASK_UNLOCK_KEY must not seal; stderr: {stderr}"
    );
    assert!(
        stderr.contains("LITMASK_UNLOCK_KEY is set but not valid UTF-8"),
        "stderr: {stderr}"
    );
}

#[test]
fn non_utf8_machine_id_fails_the_build() {
    let (ok, stderr) = build_with("LITMASK_MACHINE_ID");
    assert!(
        !ok,
        "a non-UTF-8 LITMASK_MACHINE_ID must not seal; stderr: {stderr}"
    );
    assert!(
        stderr.contains("LITMASK_MACHINE_ID is set but not valid UTF-8"),
        "stderr: {stderr}"
    );
}
