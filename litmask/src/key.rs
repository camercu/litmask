//! Symmetric-key newtypes.
//!
//! [`UnlockKey`] is the public-facing unlock key supplied by a
//! [`crate::KeyProvider`]. [`MaskKey`] is the runtime-only decrypted
//! mask key held in the process-global mask-key cache. Both zero their
//! contents on drop.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::internal::{KEY_LEN, UnlockMaterial};

/// The runtime-supplied key that decrypts the embedded `mask_key`
/// wrapper.
///
/// `Clone` is intentionally not implemented; duplicating a
/// zero-on-drop secret should be opt-in and obvious at the call site.
///
/// Equality comparison is constant-time (branchless XOR-chunk
/// accumulation) to prevent timing side-channels.
///
/// Every seal tier seals under a KDF output and no litmask tool emits
/// one, so a caller holds material, never a finished key: the only public
/// constructor is [`UnlockKey::derive`].
///
/// # Examples
///
/// ```
/// use litmask::{UnlockKey, UnlockMaterial};
///
/// let key = UnlockKey::derive(UnlockMaterial::new(b"operator secret")?);
/// assert_eq!(format!("{key:?}"), "UnlockKey([REDACTED])");
/// # Ok::<(), litmask::EmptyMaterial>(())
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnlockKey([u8; KEY_LEN]);

// KEY_LEN (32) divides evenly into 4 × u64 chunks.
const _: () = assert!(KEY_LEN % 8 == 0);

impl PartialEq for UnlockKey {
    fn eq(&self, other: &Self) -> bool {
        // XOR each 8-byte chunk, saturating-add the results. Any
        // differing byte produces a non-zero chunk that can never
        // wrap back to zero through saturating addition.
        self.0
            .chunks_exact(8)
            .zip(other.0.chunks_exact(8))
            .fold(0u64, |acc, (a, b)| {
                let a = u64::from_ne_bytes(a.try_into().unwrap());
                let b = u64::from_ne_bytes(b.try_into().unwrap());
                acc.saturating_add(a ^ b)
            })
            == 0
    }
}

impl Eq for UnlockKey {}

impl UnlockKey {
    /// Wrap an already-derived 32-byte key, e.g. from `EmbeddedProvider`
    /// (nonce-derived) and `MachineIdProvider`. Crate-private: no litmask
    /// tool emits a derived key, so outside callers hold material, not
    /// keys, and go through the KDF ([`UnlockKey::derive`]).
    pub(crate) fn from_raw(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Derive the 32-byte `unlock_key` from validated external material
    /// via `KDF("litmask-unlock-v1", material)` — the single derivation
    /// §2.2 mandates for every external factor (env, file, custom
    /// provider). The seal side (`litmask-build`) chains the identical
    /// KDF, so build and runtime agree.
    ///
    /// The material is the `LITMASK_UNLOCK_KEY` value the build was sealed
    /// with, after the single-trailing-newline trim. For `litmask keygen`
    /// output that is the 43-character text itself, not its base64url
    /// decoding (pinned by `tests/keygen_external_roundtrip.rs`).
    ///
    /// Takes an [`UnlockMaterial`], so the non-empty guarantee and the
    /// single-trailing-newline normalization are already applied at its
    /// construction — this derivation cannot be handed an empty secret,
    /// and every channel converges on one secret without re-trimming.
    ///
    /// `weak_mask!()` keeps the BLAKE3 context literal out of
    /// `strings(1)` in user binaries; it MUST decode to
    /// `litmask_internal::EXTERNAL_UNLOCK_DERIVATION_CONTEXT` (pinned by
    /// the `derive_weak_mask_literal_matches_const` test).
    #[must_use]
    pub fn derive(material: UnlockMaterial<'_>) -> Self {
        Self(crate::internal::derive_external_unlock_key(
            crate::weak_mask!("litmask-unlock-v1"),
            material,
        ))
    }

    /// Compose the machine factor's finished key with the external
    /// factor's finished key into the two-factor `unlock_key` —
    /// `KDF("litmask-2fa-v1", len(machine) ‖ machine ‖ len(external) ‖
    /// external)` (§2.3). Machine-first by construction; the seal side
    /// (`litmask-build`) runs the identical computation, so build and
    /// runtime agree.
    ///
    /// Takes two `UnlockKey`s, never byte slices: the type pins the
    /// anti-footgun invariant that nothing but a fully-derived key enters
    /// composition, so the verbatim/derived split cannot reappear.
    ///
    /// `weak_mask!()` keeps the BLAKE3 context literal out of
    /// `strings(1)` in user binaries; it MUST decode to
    /// `litmask_internal::TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT` (pinned by
    /// the `compose_weak_mask_literal_matches_const` test).
    // Only the `machine-id` governor calls it; compiled in every feature
    // set so its unit tests and the visibility trybuild fixture see one
    // signature.
    #[cfg_attr(not(feature = "machine-id"), allow(dead_code))]
    #[must_use]
    pub(crate) fn compose(machine: &Self, external: &Self) -> Self {
        Self(crate::internal::derive_two_factor_unlock_key(
            crate::weak_mask!("litmask-2fa-v1"),
            &machine.0,
            &external.0,
        ))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print key material, even in Debug output.
        f.write_str("UnlockKey([REDACTED])")
    }
}

/// The decrypted mask key. Held in the process-global mask-key cache for
/// the program's lifetime; never re-decrypted. Crate-internal only.
#[derive(Zeroize, ZeroizeOnDrop)]
#[doc(hidden)]
pub struct MaskKey([u8; KEY_LEN]);

impl MaskKey {
    pub(crate) fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for MaskKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MaskKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn derive_matches_external_unlock_kdf() {
        use crate::internal::{EXTERNAL_UNLOCK_DERIVATION_CONTEXT, derive_external_unlock_key};
        let material = UnlockMaterial::new(b"operator-supplied secret of arbitrary length")
            .expect("non-empty");
        let key = UnlockKey::derive(material);
        assert_eq!(
            key.as_bytes(),
            &derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, material)
        );
    }

    #[test]
    fn derive_accepts_arbitrary_length_material() {
        // Any-length material is the point of the External tier — no
        // 32-byte/base64url constraint, the KDF normalizes it.
        let short = UnlockKey::derive(UnlockMaterial::new(b"x").expect("non-empty"));
        let long = UnlockKey::derive(UnlockMaterial::new(&[0x5au8; 1024]).expect("non-empty"));
        assert_ne!(short, long);
    }

    /// Pin the literal-vs-const drift: `UnlockKey::derive` inlines
    /// `weak_mask!("litmask-unlock-v1")` so the BLAKE3 context bytes are
    /// obfuscated in user binaries, while `litmask-build` seals the
    /// external wrapper using `EXTERNAL_UNLOCK_DERIVATION_CONTEXT`
    /// directly. The two MUST decode to the same string or every
    /// external build fails to unlock at runtime.
    #[test]
    fn derive_weak_mask_literal_matches_const() {
        assert_eq!(
            crate::weak_mask!("litmask-unlock-v1"),
            crate::internal::EXTERNAL_UNLOCK_DERIVATION_CONTEXT
        );
    }

    /// `compose` must equal the internal two-factor KDF over the two
    /// keys' raw bytes — the same computation `litmask-build` seals the
    /// two-factor wrapper under. A divergence here means every two-factor
    /// build fails to unlock at runtime.
    #[test]
    fn compose_matches_two_factor_unlock_kdf() {
        use crate::internal::{TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT, derive_two_factor_unlock_key};
        let machine = UnlockKey([0x11u8; KEY_LEN]);
        let external = UnlockKey([0x22u8; KEY_LEN]);
        let composed = UnlockKey::compose(&machine, &external);
        assert_eq!(
            composed.as_bytes(),
            &derive_two_factor_unlock_key(
                TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT,
                &[0x11u8; KEY_LEN],
                &[0x22u8; KEY_LEN],
            )
        );
    }

    /// Machine-first order is fixed by construction: composing (m, e)
    /// must differ from (e, m) so the runtime never opens a wrapper the
    /// build sealed in the opposite order.
    #[test]
    fn compose_is_order_sensitive() {
        let m = UnlockKey([0x11u8; KEY_LEN]);
        let e = UnlockKey([0x22u8; KEY_LEN]);
        assert_ne!(UnlockKey::compose(&m, &e), UnlockKey::compose(&e, &m));
    }

    /// Pin the literal-vs-const drift: `UnlockKey::compose` inlines
    /// `weak_mask!("litmask-2fa-v1")` so the BLAKE3 context bytes are
    /// obfuscated in user binaries, while `litmask-build` seals the
    /// two-factor wrapper using `TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT`
    /// directly. The two MUST decode to the same string.
    #[test]
    fn compose_weak_mask_literal_matches_const() {
        assert_eq!(
            crate::weak_mask!("litmask-2fa-v1"),
            crate::internal::TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT
        );
    }

    #[test]
    fn equal_keys_are_equal() {
        let a = UnlockKey([0x42u8; KEY_LEN]);
        let b = UnlockKey([0x42u8; KEY_LEN]);
        assert_eq!(a, b);
    }

    #[test]
    fn different_keys_are_not_equal() {
        let a = UnlockKey([0x42u8; KEY_LEN]);
        let b = UnlockKey([0x43u8; KEY_LEN]);
        assert_ne!(a, b);
    }

    #[test]
    fn single_bit_difference_detected() {
        let a = UnlockKey([0x00u8; KEY_LEN]);
        let mut bytes = [0x00u8; KEY_LEN];
        bytes[KEY_LEN - 1] = 0x01;
        let b = UnlockKey(bytes);
        assert_ne!(a, b);
    }

    #[test]
    fn debug_does_not_print_key_material() {
        let bytes = [0xCAu8; KEY_LEN];
        let key = UnlockKey(bytes);
        let dbg = format!("{key:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("ca"));
        assert!(!dbg.contains("CA"));
    }

    #[test]
    fn debug_mask_key_does_not_print_key_material() {
        let bytes = [0xCAu8; KEY_LEN];
        let key = MaskKey(bytes);
        let dbg = format!("{key:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("ca"));
    }

    proptest::proptest! {
        #[test]
        fn proptest_partial_eq_matches_iff_bytes_equal(
            a in proptest::array::uniform32(proptest::num::u8::ANY),
            b in proptest::array::uniform32(proptest::num::u8::ANY),
        ) {
            let ka = UnlockKey(a);
            let kb = UnlockKey(b);
            proptest::prop_assert_eq!(ka == kb, a == b);
        }
    }
}
