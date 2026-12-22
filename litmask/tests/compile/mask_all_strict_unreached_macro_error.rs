//! A macro the walker does not rewrite keeps its literals as plaintext:
//! a `const` initializer macro, and a `macro_rules!` body. A const
//! value also lands in crate metadata. `#[mask_all(strict)]` rejects
//! both (pinned by the paired `.stderr` snapshot).

use litmask::mask_all;

#[mask_all(strict)]
mod fixture {
    pub const GREETING: &str = concat!("good", "bye");

    macro_rules! farewell {
        () => {
            "bye"
        };
    }

    pub fn bye() -> &'static str {
        farewell!()
    }
}

fn main() {
    let _ = (fixture::GREETING, fixture::bye());
}
