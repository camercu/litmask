//! `dbg!` prints its argument's source text, so a string literal there
//! stays plaintext even inside `mask!`, and a user macro may do the same.
//! `#[mask_all(strict)]` rejects them with the `echo_macro` and
//! `unrecognized_macro` tags (pinned by the paired `.stderr` snapshot).

use litmask::mask_all;

macro_rules! ensure {
    ($cond:expr) => {
        if !$cond {
            panic!("{}", stringify!($cond));
        }
    };
}

#[mask_all(strict)]
mod fixture {
    pub fn debug() {
        dbg!("echoed");
        dbg!(litmask::mask!("echoed masked"));
        ensure!(litmask::mask!("ensured").is_empty());
    }
}

fn main() {
    fixture::debug();
}
