//! Build-script invocations sharing a seed must still isolate their artifacts.

use std::path::Path;
use std::process::{Command, Stdio};

use litmask_internal::{KEY_ARTIFACT, KEY_LEN, NONCE_LEN, SEED_ARTIFACT, WRAPPER_ARTIFACT};

#[test]
fn pinned_seed_separates_packages_and_seal_factors() {
    const CHILD: &str = "LITMASK_TEST_EMIT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        litmask_build::emit();
        return;
    }

    let target = tempfile::tempdir().unwrap();
    let build_version = |name: &str,
                         package: &str,
                         version: &str,
                         material: Option<&str>,
                         machine_id: Option<&str>| {
        let out = target.path().join("release/build").join(name).join("out");
        std::fs::create_dir_all(&out).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "pinned_seed_separates_packages_and_seal_factors"])
            .env(CHILD, "1")
            .env("OUT_DIR", &out)
            .env("PROFILE", "release")
            .env("CARGO_PKG_NAME", package)
            .env("CARGO_PKG_VERSION", version)
            .env(
                "LITMASK_RNG_SEED",
                litmask_internal::base64url::encode(&[0xA9; 32]),
            )
            .env_remove("LITMASK_UNLOCK_KEY")
            .env_remove("LITMASK_MACHINE_ID");
        if let Some(material) = material {
            command.env("LITMASK_UNLOCK_KEY", material);
        }
        if let Some(machine_id) = machine_id {
            command.env(
                "LITMASK_MACHINE_ID",
                litmask_internal::encode_machine_id_token(machine_id),
            );
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        out
    };
    let build = |name: &str, package: &str, material: Option<&str>, machine_id: Option<&str>| {
        build_version(name, package, "1.0.0", material, machine_id)
    };

    let artifacts = |out: &Path| {
        (
            std::fs::read(out.join(KEY_ARTIFACT)).unwrap(),
            std::fs::read(out.join(WRAPPER_ARTIFACT)).unwrap(),
        )
    };
    let distinct = |first: &Path, second: &Path| {
        let (first_key, first_wrapper) = artifacts(first);
        let (second_key, second_wrapper) = artifacts(second);
        assert!(
            first_key != second_key,
            "{first:?} and {second:?} share a key"
        );
        assert_ne!(first_wrapper[..NONCE_LEN], second_wrapper[..NONCE_LEN]);
    };

    let embedded = build("embedded", "app", None, None);
    let dependency = build("dependency", "dep", None, None);
    let upgraded = build_version("upgraded", "app", "2.0.0", None, None);
    let external = build("external", "app", Some("first secret"), None);
    let rotated = build("rotated", "app", Some("other secret"), None);
    let machine = build("machine", "app", None, Some("first-host"));
    let moved = build("moved", "app", None, Some("other-host"));
    let two_factor = build(
        "two-factor",
        "app",
        Some("first secret"),
        Some("first-host"),
    );
    let repeated = build(
        "repeated",
        "app",
        Some("first secret\n"),
        Some("first-host"),
    );

    distinct(&embedded, &dependency);
    distinct(&embedded, &upgraded);
    distinct(&embedded, &external);
    distinct(&external, &rotated);
    distinct(&machine, &moved);
    distinct(&machine, &two_factor);
    distinct(&external, &two_factor);
    assert_eq!(artifacts(&two_factor), artifacts(&repeated));
}

#[test]
fn concurrent_debug_builds_agree_on_the_repaired_root_seed() {
    let target = tempfile::tempdir().unwrap();
    let profile = target.path().join("debug");
    std::fs::create_dir_all(&profile).unwrap();
    let root = profile.join(SEED_ARTIFACT);
    std::fs::File::create(&root)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let builds: Vec<_> = (0..8)
        .map(|slot| {
            let out = profile.join("build").join(slot.to_string()).join("out");
            std::fs::create_dir_all(&out).unwrap();
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "pinned_seed_separates_packages_and_seal_factors"])
                .env("LITMASK_TEST_EMIT_CHILD", "1")
                .env("OUT_DIR", &out)
                .env("PROFILE", "debug")
                .env("CARGO_PKG_NAME", "parallel-package")
                .env("CARGO_PKG_VERSION", "1.0.0")
                .env_remove("LITMASK_RNG_SEED")
                .env_remove("LITMASK_UNLOCK_KEY")
                .env_remove("LITMASK_MACHINE_ID")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            (out, child)
        })
        .collect();

    let seeds: Vec<_> = builds
        .into_iter()
        .map(|(out, mut child)| {
            assert!(child.wait().unwrap().success());
            std::fs::read(out.join(SEED_ARTIFACT)).unwrap()
        })
        .collect();
    assert_eq!(std::fs::metadata(root).unwrap().len(), KEY_LEN as u64);
    assert!(
        seeds.iter().all(|seed| seed == &seeds[0]),
        "concurrent build scripts derived different artifact seeds from one profile",
    );
}
