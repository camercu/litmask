//! Seed and key artifacts are owner-only on Unix, whatever the umask or a
//! file left by an earlier build allowed.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use litmask_internal::{KEY_ARTIFACT, SEED_ARTIFACT};

const CHILD: &str = "LITMASK_TEST_EMIT_CHILD";

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn secret_artifacts_are_owner_only() {
    if std::env::var_os(CHILD).is_some() {
        litmask_build::emit();
        return;
    }

    let target = tempfile::tempdir().unwrap();
    let profile = target.path().join("debug");
    let out = profile.join("build/pkg/out");
    std::fs::create_dir_all(&out).unwrap();
    // A key left world-readable by an earlier build must not stay that way.
    let stale_key = out.join(KEY_ARTIFACT);
    std::fs::write(&stale_key, [0u8; 32]).unwrap();
    std::fs::set_permissions(&stale_key, std::fs::Permissions::from_mode(0o644)).unwrap();

    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "secret_artifacts_are_owner_only"])
        .env(CHILD, "1")
        .env("OUT_DIR", &out)
        .env("PROFILE", "debug")
        .env("CARGO_PKG_NAME", "modes")
        .env("CARGO_PKG_VERSION", "1.0.0")
        .env_remove("LITMASK_RNG_SEED")
        .env_remove("LITMASK_UNLOCK_KEY")
        .env_remove("LITMASK_MACHINE_ID")
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());

    for path in [
        out.join(SEED_ARTIFACT),
        out.join(KEY_ARTIFACT),
        profile.join(SEED_ARTIFACT),
    ] {
        assert_eq!(mode(&path), 0o600, "{}", path.display());
    }
}
