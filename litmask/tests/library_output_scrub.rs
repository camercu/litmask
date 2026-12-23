//! Masked plaintext must not reach any compiled output: a library's
//! `.rlib`, `.rmeta`, object files, or Rust `dylib` (which ships crate
//! metadata), nor a binary built with the documented release profile.
//! Binary scrubs alone miss values rustc keeps only in metadata, such as
//! a `const` item's value.
//!
//! Two marker classes:
//! - Literal markers come from masked expressions and input macros. No
//!   output may hold them.
//! - Name markers are identifiers and `#[serde(...)]` attribute text
//!   that the masking derives hide from runtime output. Rust writes
//!   every item name and attribute into crate metadata, so a library's
//!   own outputs keep them whatever litmask does (`docs/THREAT_MODEL.md`); only
//!   the binary is checked for these.
//!
//! The fixture crates are generated under the workspace target dir.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::{cargo, target_dir, workspace_root};

const CRATE: &str = "litmask_library_scrub";
const APP: &str = "litmask_library_scrub_app";
const ENV: &str = "LITMASK_LIBRARY_SCRUB_ENV";
const OPTIONAL_ENV: &str = "LITMASK_LIBRARY_SCRUB_OPTIONAL";

const LITERAL_MARKERS: [&str; 24] = [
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
    "all-debug-assert-cond-marker-29e4",
    "all-debug-assert-msg-marker-f610",
    "all-debug-assert-eq-marker-7bd3",
    "all-assert-mask-cond-marker-3c81",
    "direct-paren-arg-marker-61b4",
    "direct-group-arg-marker-ac07",
    "all-mask-format-if-marker-58e1",
];

const NAME_MARKERS: [&str; 13] = [
    "serde-container-marker-7f31",
    "serde-field-marker-a2c8",
    "serde-alias-marker-4e90",
    "serde_ident_marker_b6d2",
    "serde-variant-marker-1c5e",
    "serde_variant_ident_marker_e07d",
    "debug_ident_marker_58ab",
    "DebugTypeMarker62cf",
    "swap_field_marker_d41e",
    "SwapTypeMarker8b07",
    "swap-rename-marker-c3f5",
    "CfgAttrTypeMarker0d9a",
    "cfg_attr_field_marker_e27c",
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
// A `macro_rules!` body is kept in crate metadata as source, so the
// literal is passed in from outside it.
macro_rules! forward {
    ($e:expr) => {
        litmask::mask_format!("{}", $e)
    };
}
pub fn direct_format_arg() -> String {
    litmask::mask_format!("{}{}", "direct-format-arg-marker-2b8e", ("direct-paren-arg-marker-61b4"))
        + &forward!("direct-group-arg-marker-ac07")
}

#[allow(non_camel_case_types)]
pub mod serde_types {
    #[derive(litmask::MaskSerialize, litmask::MaskDeserialize, litmask::MaskDebug)]
    #[serde(deny_unknown_fields, rename = "serde-container-marker-7f31")]
    pub struct Config {
        #[serde(rename = "serde-field-marker-a2c8", alias = "serde-alias-marker-4e90")]
        pub renamed: u8,
        pub serde_ident_marker_b6d2: u8,
    }

    #[derive(litmask::MaskSerialize, litmask::MaskDeserialize, litmask::MaskDebug)]
    pub enum Event {
        #[serde(rename = "serde-variant-marker-1c5e")]
        Renamed { value: u8 },
        serde_variant_ident_marker_e07d { value: u8 },
    }

    #[derive(litmask::MaskDebug)]
    pub struct DebugTypeMarker62cf {
        pub debug_ident_marker_58ab: u8,
    }
}

#[litmask::mask_all(strict)]
pub mod swapped {
    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    pub struct SwapTypeMarker8b07 {
        #[serde(rename = "swap-rename-marker-c3f5")]
        pub renamed: u8,
        pub swap_field_marker_d41e: u8,
    }

    #[cfg_attr(all(), derive(Debug))]
    pub struct CfgAttrTypeMarker0d9a {
        pub cfg_attr_field_marker_e27c: u8,
    }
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
        debug_assert!(v != "all-debug-assert-cond-marker-29e4");
        debug_assert!(!v.is_empty(), "{}", "all-debug-assert-msg-marker-f610");
        debug_assert_ne!(v, "all-debug-assert-eq-marker-7bd3");
        assert!(v != litmask::mask!("all-assert-mask-cond-marker-3c81"));
    }
    pub fn nested_arg() -> String {
        format!("{}", format!("{}", "all-nested-arg-marker-0e6f"))
    }
    pub fn mask_format_if(b: bool) -> String {
        litmask::mask_format!("{}", if b { "all-mask-format-if-marker-58e1" } else { "x" })
    }
    pub fn concat_arg() -> String {
        format!("{}", concat!("all-concat-arg-", "marker-5a17"))
    }
}
"#;

/// Uses every library function and derived impl, with inputs only from
/// argv, so the release binary keeps the code that would carry a leak.
const APP_RS: &str = r#"use litmask_library_scrub::{serde_types::*, swapped::SwapTypeMarker8b07, *};

fn main() {
    let input = std::env::args().nth(1).unwrap_or_default();
    let n = input.len() as u8;
    let mut out = String::new();
    all::write_arg(&mut out).unwrap();
    out += &all::named_arg();
    out += &all::nested_arg();
    out += &all::concat_arg();
    out += &all::mask_format_if(n == 3);
    all::panic_arg(n == 255);
    all::asserts(&input);
    let config: Result<Config, _> = serde_json::from_str(&input);
    let event: Result<Event, _> = serde_json::from_str(&input);
    let swap: Result<SwapTypeMarker8b07, _> = serde_json::from_str(&input);
    println!("{out}{}{}{}{}{}{:?}{:?}", literal(), formatted(n), file_str(), env(),
        concat(), file_bytes(), optional_env());
    println!("{}{:?}{:?}{:?}", direct_format_arg(), config, event, swap);
    if let Ok(c) = config { println!("{}", serde_json::to_string(&c).unwrap()); }
    if let Ok(e) = event { println!("{}", serde_json::to_string(&e).unwrap()); }
    if let Ok(s) = swap { println!("{}", serde_json::to_string(&s).unwrap()); }
    println!("{:?}", DebugTypeMarker62cf { debug_ident_marker_58ab: n });
    println!("{:?}", swapped::CfgAttrTypeMarker0d9a { cfg_attr_field_marker_e27c: n });
}
"#;

/// Write the fixture library. `crate_types` set → that `[lib]`
/// crate-type list; unset → cargo's default rlib.
fn write_library(root: &Path, crate_types: Option<&str>) {
    let lib_section = crate_types.map_or(String::new(), |types| {
        format!("[lib]\ncrate-type = [{types}]\n\n")
    });
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[workspace]\n\n[package]\nname = \"{CRATE}\"\nversion = \"0.0.0\"\n\
             edition = \"2024\"\npublish = false\n\n{lib_section}\
             [dependencies]\nlitmask = {{ path = '{}', features = [\"unstable-serde\"] }}\n\
             serde = {{ version = \"1\", features = [\"derive\"] }}\n\n\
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
    fs::write(root.join("src/str.txt"), LITERAL_MARKERS[2]).unwrap();
    fs::write(root.join("src/bytes.txt"), LITERAL_MARKERS[3]).unwrap();
    fs::write(root.join("src/concat.txt"), LITERAL_MARKERS[6]).unwrap();
}

/// Write the app over an rlib-only copy of the library: a Rust dylib
/// links the unwind runtime, which `panic = "abort"` rejects.
fn write_app(app: &Path, app_lib: &Path) {
    write_library(app_lib, None);
    // The release profile DEPLOYMENT.md recommends.
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        format!(
            "[workspace]\n\n[package]\nname = \"{APP}\"\nversion = \"0.0.0\"\n\
             edition = \"2024\"\npublish = false\n\n\
             [dependencies]\n{CRATE} = {{ path = '{}' }}\nserde_json = \"1\"\n\n\
             [profile.release]\nstrip = \"symbols\"\ndebug = false\n\
             panic = \"abort\"\nlto = true\n",
            app_lib.display(),
        ),
    )
    .unwrap();
    fs::write(app.join("src/main.rs"), APP_RS).unwrap();
}

fn cargo_in(manifest_dir: &Path, target: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(cargo());
    cmd.args(args)
        .arg("--manifest-path")
        .arg(manifest_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(target)
        .env_remove("LITMASK_UNLOCK_KEY")
        .env_remove("LITMASK_MACHINE_ID")
        .env_remove("LITMASK_RNG_SEED")
        .env(ENV, LITERAL_MARKERS[4])
        .env(OPTIONAL_ENV, LITERAL_MARKERS[5]);
    cmd
}

/// Every file cargo produced for the fixture library under `profile_dir`,
/// at any depth. Cargo's layout of intermediate files changes between
/// releases: `deps/` through 1.99, `build/<package>/<hash>/` from 1.100.
fn library_outputs(profile_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![profile_dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().contains(CRATE))
            {
                found.push(path);
            }
        }
    }
    found
}

fn leaks(files: &[PathBuf], markers: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for file in files {
        let bytes = fs::read(file).unwrap();
        for marker in markers {
            if bytes.windows(marker.len()).any(|w| w == marker.as_bytes()) {
                found.push(format!("{marker} in {}", file.display()));
            }
        }
    }
    found
}

#[test]
fn compiled_outputs_hold_no_masked_plaintext() {
    let base = target_dir().join("litmask-library-scrub");
    let (lib, target) = (base.join("crate"), base.join("target"));
    let (app, app_target) = (base.join("app"), base.join("app-target"));
    write_library(&lib, Some("\"rlib\", \"dylib\""));
    write_app(&app, &base.join("app-lib"));

    // Drop earlier outputs so the scan sees only this build.
    for (dir, target, package) in [(&lib, &target, CRATE), (&app, &app_target, APP)] {
        let status = cargo_in(dir, target, &["clean", "--quiet", "-p", package])
            .status()
            .unwrap();
        assert!(status.success(), "cargo clean -p {package} failed");
    }

    let mut found = Vec::new();
    for profile in ["debug", "release"] {
        let mut args = vec!["build", "--quiet"];
        if profile == "release" {
            args.push("--release");
        }
        let status = cargo_in(&lib, &target, &args).status().unwrap();
        assert!(status.success(), "{profile} library build failed");

        let files = library_outputs(&target.join(profile));
        let has = |ext: &str| {
            files
                .iter()
                .any(|f| f.extension().is_some_and(|e| e == ext))
        };
        // The rlib carries the crate metadata; cargo writes a separate
        // `.rmeta` only for some crate-type mixes, and it is scanned if present.
        assert!(has("rlib"), "{profile} produced no rlib: {files:?}");
        assert!(
            has(std::env::consts::DLL_EXTENSION),
            "{profile} produced no Rust dylib: {files:?}"
        );
        found.extend(leaks(&files, &LITERAL_MARKERS));
    }

    let status = cargo_in(&app, &app_target, &["build", "--quiet", "--release"])
        .status()
        .unwrap();
    assert!(status.success(), "release app build failed");
    let bin = app_target
        .join("release")
        .join(format!("{APP}{}", std::env::consts::EXE_SUFFIX));
    let all_markers: Vec<&str> = LITERAL_MARKERS
        .iter()
        .chain(&NAME_MARKERS)
        .copied()
        .collect();
    found.extend(leaks(&[bin], &all_markers));

    assert!(found.is_empty(), "plaintext leaks:\n{}", found.join("\n"));
}
