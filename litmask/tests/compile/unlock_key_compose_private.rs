//! `UnlockKey::compose` is crate-private: outside the crate every key
//! comes from `UnlockKey::derive`, never the Machine-tier key a build
//! composes with, so a public `compose` could only produce keys that
//! open no wrapper.

use litmask::{UnlockKey, UnlockMaterial};

fn main() {
    let m = UnlockKey::derive(UnlockMaterial::new(b"machine").unwrap());
    let e = UnlockKey::derive(UnlockMaterial::new(b"external").unwrap());
    let _ = UnlockKey::compose(&m, &e);
}
