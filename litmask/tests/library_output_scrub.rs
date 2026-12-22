//! Masked plaintext must not reach any compiled output of a library:
//! `.rlib`, `.rmeta`, or a Rust `dylib`, which ships crate metadata.
//! Binary scrubs alone miss values that rustc keeps only in metadata,
//! such as a `const` item's value.
//!
//! The fixture crate is generated under the workspace target dir.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::{cargo, target_dir, workspace_root};

const CRATE: &str = "litmask_library_scrub";
const ENV: &str = "LITMASK_LIBRARY_SCRUB_ENV";
const OPTIONAL_ENV: &str = "LITMASK_LIBRARY_SCRUB_OPTIONAL";

const MARKERS: [&str; 17] = [
    "literal-marker-5c1d",
    "format-marker-8e2a",
    "file-str-marker-3f9b",
    "file-bytes-marker-71c0",
    "env-marker-a4d6",
    "optional-env-marker-0b57",
    "concat-file-marker-e93c",
    "direct-format-arg-marker-2b8e",
    "all-write-arg-marker-6d13",
    "all-named-arg-marker-9a44",
    "all-panic-arg-marker-c071",
    "all-assert-msg-arg-marker-15fe",
    "all-assert-cond-marker-8c2d",
    "all-assert-eq-marker-47b9",
    "all-assert-bare-marker-d3a0",
    "all-nested-arg-marker-0e6f",
    "all-concat-arg-marker-5a17",
];

const LIB_RS: &str = r#"pub fn literal() -> String { litmask::mask!("literal-marker-5c1d") }
pub fn formatted(n: u8) -> String { litmask::mask_format!("format-marker-8e2a {}", n) }
pub fn file_str() -> String { litmask::mask_include_str!("str.txt") }
pub fn file_bytes() -> Vec<u8> { litmask::mask_include_bytes!("bytes.txt") }
pub fn env() -> String { litmask::mask_env!("LITMASK_LIBRARY_SCRUB_ENV") }
pub fn optional_env() -> Option<String> {
    litmask::mask_option_env!("LITMASK_LIBRARY_SCRUB_OPTIONAL")
}
pub fn concat() -> String { litmask::mask_concat!(include_str!("concat.txt"), "-") }
pub fn direct_format_arg() -> String {
    litmask::mask_format!("{}", "direct-format-arg-marker-2b8e")
}

// Every literal under strict mask_all is masked or fails the build, so
// none of these may reach an output.
#[litmask::mask_all(strict)]
pub mod all {
    use std::fmt::Write as _;

    pub fn write_arg(out: &mut String) -> std::fmt::Result {
        writeln!(out, "{}", "all-write-arg-marker-6d13")
    }
    pub fn named_arg() -> String {
        format!("{x}", x = "all-named-arg-marker-9a44")
    }
    pub fn panic_arg(fail: bool) {
        if fail {
            panic!("{}", "all-panic-arg-marker-c071");
        }
    }
    pub fn asserts(v: &str) {
        assert!(v != "all-assert-cond-marker-8c2d", "{}", "all-assert-msg-arg-marker-15fe");
        assert_eq!(v, "all-assert-eq-marker-47b9");
        assert!(v.is_empty() || v != "all-assert-bare-marker-d3a0");
    }
    pub fn nested_arg() -> String {
        format!("{}", format!("{}", "all-nested-arg-marker-0e6f"))
    }
    pub fn concat_arg() -> String {
        format!("{}", concat!("all-concat-arg-", "marker-5a17"))
    }
}
"#;

fn write_fixture(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[workspace]\n\n[package]\nname = \"{CRATE}\"\nversion = \"0.0.0\"\n\
             edition = \"2024\"\npublish = false\n\n\
             [lib]\ncrate-type = [\"rlib\", \"dylib\"]\n\n\
             [dependencies]\nlitmask = {{ path = '{}' }}\n\n\
             [build-dependencies]\nlitmask-build = {{ path = '{}' }}\n",
            workspace_root().join("litmask").display(),
            workspace_root().join("litmask-build").display(),
        ),
    )
    .unwrap();
    fs::write(
        root.join("build.rs"),
        "fn main() { litmask_build::emit(); }\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), LIB_RS).unwrap();
    fs::write(root.join("src/str.txt"), MARKERS[2]).unwrap();
    fs::write(root.join("src/bytes.txt"), MARKERS[3]).unwrap();
    fs::write(root.join("src/concat.txt"), MARKERS[6]).unwrap();
}

/// Every file cargo produced for the fixture crate in `profile`.
fn outputs(profile_dir: &Path) -> Vec<PathBuf> {
    let stem = CRATE;
    let mut found = Vec::new();
    for dir in [profile_dir.to_path_buf(), profile_dir.join("deps")] {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_file() && name.contains(stem) {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn library_outputs_hold_no_masked_plaintext() {
    let base = target_dir().join("litmask-library-scrub");
    let root = base.join("crate");
    let target = base.join("target");
    write_fixture(&root);

    // Drop the fixture's earlier outputs so the scan sees only this build.
    let clean = Command::new(cargo())
        .args(["clean", "--quiet", "-p", CRATE, "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .status()
        .unwrap();
    assert!(clean.success(), "cargo clean failed");

    for profile in ["debug", "release"] {
        let mut cmd = Command::new(cargo());
        cmd.args(["build", "--quiet", "--manifest-path"])
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            .env_remove("LITMASK_UNLOCK_KEY")
            .env_remove("LITMASK_MACHINE_ID")
            .env_remove("LITMASK_RNG_SEED")
            .env(ENV, MARKERS[4])
            .env(OPTIONAL_ENV, MARKERS[5]);
        if profile == "release" {
            cmd.arg("--release");
        }
        assert!(cmd.status().unwrap().success(), "{profile} build failed");

        let files = outputs(&target.join(profile));
        let has = |ext: &str| {
            files
                .iter()
                .any(|f| f.extension().is_some_and(|e| e == ext))
        };
        // The rlib carries the crate metadata; cargo writes a separate
        // `.rmeta` only for some crate-type mixes, and it is scanned if present.
        assert!(has("rlib"), "{profile} produced no rlib: {files:?}");
        assert!(
            files.iter().any(|f| f
                .extension()
                .is_some_and(|e| e == std::env::consts::DLL_EXTENSION)),
            "{profile} produced no Rust dylib: {files:?}"
        );
        let mut leaks = Vec::new();
        for file in &files {
            let bytes = fs::read(file).unwrap();
            for marker in MARKERS {
                if bytes.windows(marker.len()).any(|w| w == marker.as_bytes()) {
                    leaks.push(format!("{marker} in {}", file.display()));
                }
            }
        }
        assert!(leaks.is_empty(), "{profile} leaks:\n{}", leaks.join("\n"));
    }
}
