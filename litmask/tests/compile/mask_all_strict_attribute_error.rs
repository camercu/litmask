//! An attribute macro may turn the doc comments of the item it is on
//! into runtime data, so `#[mask_all(strict)]` rejects them, except
//! on an item marked `#[unmasked_attrs]` (pinned by the paired
//! `.stderr` snapshot).

use litmask::mask_all;

#[mask_all(strict)]
mod fixture {
    /// Rejected.
    #[rstest::rstest]
    fn documented() {}

    /// Kept as written.
    #[litmask::unmasked_attrs]
    #[rstest::rstest]
    fn exempt() {}
}

fn main() {}
