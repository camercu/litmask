//! Per-placeholder `write_fmt` / `format_args!` rejects specs that
//! cannot apply to the supplied argument type. Hex (`{:x}`) requires
//! `LowerHex`, which `&str` does not implement — the failure
//! originates inside the generated per-placeholder write, locking
//! the contract that we do per-placeholder type validation. The
//! argument is a variable: a string literal argument is masked, and the
//! masked type's printed name varies with enabled features.

use litmask::mask_format;

fn main() {
    let text = "not a number";
    let _ = mask_format!("{:x}", text);
}
