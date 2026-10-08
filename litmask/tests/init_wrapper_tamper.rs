//! Verifies that init-time AEAD authentication failure surfaces as
//! `Err(InitError::Decryption)` rather than panicking. Lives in its own
//! integration-test binary so the process-global mask-key store starts
//! empty; a binary that already cached this wrapper (via a `mask!()` or a
//! govern `init!`) would short-circuit `__init_with_wrapper`'s
//! already-cached early return before the tampered path runs.

mod common;

use litmask::__internal::__init_with_wrapper;
use litmask::InitError;
use litmask_internal::test_util::build_wrapper;
use litmask_internal::{KEY_LEN, NONCE_LEN};

/// Self-contained External material — the wrapper is sealed under its
/// derived key and the provider derives the same key, so the only cause
/// of failure is the tamper.
const MATERIAL: &[u8] = b"tamper-test material";

#[test]
fn init_returns_decryption_error_on_tampered_wrapper() {
    // A valid wrapper (`nonce || AEAD(version || mask_key)`) sealed under
    // MATERIAL's derived key, with one byte inside the AEAD body flipped (past the
    // cleartext nonce). The header still parses, so AEAD authentication is
    // what fails under the correct key — the very signal Decryption is
    // meant to surface. Offset is tied to NONCE_LEN so it can't drift into
    // the cleartext nonce if the nonce length ever changes.
    let mut tampered = build_wrapper(
        &common::external_seal_key(MATERIAL),
        &[0x22u8; KEY_LEN],
        &[0x33u8; KEY_LEN],
    );
    tampered[NONCE_LEN + 8] ^= 0x01;

    let provider = common::MaterialProvider(MATERIAL);

    let result = __init_with_wrapper(provider, &tampered);
    assert!(
        matches!(result, Err(InitError::Decryption)),
        "expected Err(InitError::Decryption), got {result:?}"
    );
}
