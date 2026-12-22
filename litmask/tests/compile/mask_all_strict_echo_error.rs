//! `dbg!` prints its argument's source text, so a string literal there
//! stays plaintext even if masked. `#[mask_all(strict)]` rejects it with
//! the `echo_macro` tag (pinned by the paired `.stderr` snapshot).

use litmask::mask_all;

#[mask_all(strict)]
mod fixture {
    pub fn debug() {
        dbg!("echoed");
    }
}

fn main() {
    fixture::debug();
}
