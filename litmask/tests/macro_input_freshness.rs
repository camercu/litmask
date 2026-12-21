//! Input macros read files and environment variables inside the proc
//! macro, where rustc cannot see them. Without explicit tracking, cargo
//! reuses the previous build after a file or variable changes and the
//! binary keeps decrypting the old value.
//!
//! The fixture crate is generated under the workspace target dir so the
//! test can rewrite its inputs between incremental builds.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::{cargo, target_dir, workspace_root};

const REQUIRED: &str = "LITMASK_FRESHNESS_REQUIRED";
const OPTIONAL: &str = "LITMASK_FRESHNESS_OPTIONAL";
const NESTED: &str = "LITMASK_FRESHNESS_NESTED";
fn bin() -> String {
    format!("litmask_input_freshness{}", std::env::consts::EXE_SUFFIX)
}

const MAIN_RS: &str = r#"fn main() {
    println!("{}", litmask::mask_include_str!("string.txt"));
    println!("{}", String::from_utf8(litmask::mask_include_bytes!("bytes.txt")).unwrap());
    println!("{}", litmask::mask_env!("LITMASK_FRESHNESS_REQUIRED"));
    println!("{:?}", litmask::mask_option_env!("LITMASK_FRESHNESS_OPTIONAL"));
    println!(
        "{}",
        litmask::mask_concat!(include_str!("nested.txt"), ":", env!("LITMASK_FRESHNESS_NESTED"))
    );
}
"#;

struct Fixture {
    root: PathBuf,
    target: PathBuf,
}

impl Fixture {
    fn create() -> Self {
        let base = target_dir().join("litmask-input-freshness");
        let root = base.join("crate");
        fs::create_dir_all(root.join("src")).unwrap();
        let litmask = workspace_root().join("litmask");
        let build = workspace_root().join("litmask-build");
        fs::write(
            root.join("Cargo.toml"),
            format!(
                "[workspace]\n\n[package]\nname = \"litmask_input_freshness\"\n\
                 version = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n\
                 [dependencies]\nlitmask = {{ path = '{}' }}\n\n\
                 [build-dependencies]\nlitmask-build = {{ path = '{}' }}\n",
                litmask.display(),
                build.display(),
            ),
        )
        .unwrap();
        fs::write(
            root.join("build.rs"),
            "fn main() { litmask_build::emit(); }\n",
        )
        .unwrap();
        fs::write(root.join("src/main.rs"), MAIN_RS).unwrap();
        Self {
            root,
            target: base.join("target"),
        }
    }

    fn write_input(&self, name: &str, value: &str) {
        fs::write(self.root.join("src").join(name), value).unwrap();
    }

    fn command(&self, subcommand: &str, env: &[(&str, &str)]) -> Command {
        let mut cmd = Command::new(cargo());
        cmd.args([subcommand, "--quiet", "--manifest-path"])
            .arg(self.root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&self.target)
            .env_remove("LITMASK_UNLOCK_KEY")
            .env_remove("LITMASK_MACHINE_ID")
            .env_remove("LITMASK_RNG_SEED")
            .env_remove(REQUIRED)
            .env_remove(OPTIONAL)
            .env_remove(NESTED)
            .envs(env.iter().copied());
        cmd
    }

    fn run(&self, env: &[(&str, &str)]) -> Vec<String> {
        let out = self.command("run", env).output().unwrap();
        assert!(
            out.status.success(),
            "fixture run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn build_release(&self, env: &[(&str, &str)]) -> PathBuf {
        let status = self
            .command("build", env)
            .arg("--release")
            .status()
            .unwrap();
        assert!(status.success(), "release fixture build failed");
        self.target.join("release").join(bin())
    }
}

fn assert_absent(binary: &Path, needles: &[&str]) {
    let bytes = fs::read(binary).unwrap();
    for needle in needles {
        assert!(
            !bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes()),
            "{needle:?} is in {}",
            binary.display()
        );
    }
}

#[test]
fn input_macros_rebuild_when_their_inputs_change() {
    let fixture = Fixture::create();
    fixture.write_input("string.txt", "string-one");
    fixture.write_input("bytes.txt", "bytes-one");
    fixture.write_input("nested.txt", "nested-file-one");
    let mut env = vec![(REQUIRED, "required-one"), (NESTED, "nested-env-one")];
    let mut expected = vec![
        "string-one",
        "bytes-one",
        "required-one",
        "None",
        "nested-file-one:nested-env-one",
    ];
    assert_eq!(fixture.run(&env), expected);

    fixture.write_input("string.txt", "string-two");
    expected[0] = "string-two";
    assert_eq!(fixture.run(&env), expected, "include_str file changed");

    fixture.write_input("bytes.txt", "bytes-two");
    expected[1] = "bytes-two";
    assert_eq!(fixture.run(&env), expected, "include_bytes file changed");

    env[0].1 = "required-two";
    expected[2] = "required-two";
    assert_eq!(fixture.run(&env), expected, "required env changed");

    env.push((OPTIONAL, "optional-set"));
    expected[3] = "Some(\"optional-set\")";
    assert_eq!(fixture.run(&env), expected, "optional env became set");

    env.pop();
    expected[3] = "None";
    assert_eq!(fixture.run(&env), expected, "optional env became unset");

    fixture.write_input("nested.txt", "nested-file-two");
    expected[4] = "nested-file-two:nested-env-one";
    assert_eq!(fixture.run(&env), expected, "nested include_str changed");

    env[1].1 = "nested-env-two";
    expected[4] = "nested-file-two:nested-env-two";
    assert_eq!(fixture.run(&env), expected, "nested env changed");

    // Tracking must not leave the plaintext inputs or the variable names
    // in either profile's binary.
    let secrets = [
        "string-two",
        "bytes-two",
        "required-two",
        "nested-file-two",
        "nested-env-two",
        REQUIRED,
        OPTIONAL,
        NESTED,
    ];
    let debug = fixture.target.join("debug").join(bin());
    assert_absent(&debug, &secrets);
    assert_absent(&fixture.build_release(&env), &secrets);
}
