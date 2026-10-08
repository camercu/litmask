//! Governed masking (ADR-0001 UC3), idempotency contract: installing the
//! governor twice is a no-op — the first governor wins and stays, so a
//! second `__govern_external` (even with a wrong key) returns Ok without
//! re-deriving or replacing it.
//!
//! Its own test binary because the governor is process-global
//! install-once: co-locating this with `governed_masking.rs` in one
//! process would make the two tests fight over a single install and turn
//! the outcome order-dependent. A separate integration file gets a fresh
//! process, so this test installs the governor itself and then re-installs.

#![cfg(feature = "std")]

mod common;

use litmask::__internal::{__decrypt, __govern_external};
use litmask_internal::test_util::{build_blob, build_wrapper};
use litmask_internal::{KEY_LEN, NONCE_LEN};

use common::{MaterialProvider, external_seal_key};

/// External material the whole graph is uniformly sealed under.
const MATERIAL: &[u8] = b"uniform-seal material";

#[test]
fn repeat_govern_is_idempotent() {
    let unlock = external_seal_key(MATERIAL);
    let host_mask = [0x11u8; KEY_LEN];
    let lib_mask = [0x22u8; KEY_LEN];
    let host_wrapper = build_wrapper(&unlock, &host_mask, &[0xA0u8; KEY_LEN]);
    let lib_wrapper = build_wrapper(&unlock, &lib_mask, &[0xB0u8; KEY_LEN]);
    let lib_blob = build_blob(&lib_mask, &[7u8; NONCE_LEN], b"transitive-secret");

    // Install the governor with the correct key.
    __govern_external(MaterialProvider(MATERIAL), &host_wrapper).expect("install governor");

    // A second install with a deliberately wrong key must be a no-op: it
    // returns Ok and leaves the first governor in place, so the transitive
    // wrapper still unlocks through the original (correct) key.
    __govern_external(MaterialProvider(b"wrong material"), &host_wrapper)
        .expect("repeat govern is Ok");
    assert_eq!(
        __decrypt(&lib_blob, &lib_wrapper, "external"),
        b"transitive-secret"
    );
}
