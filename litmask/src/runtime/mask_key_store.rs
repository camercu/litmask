//! Process-global mask-key store, keyed by the complete wrapper.
//!
//! Every masking crate in a host binary carries its own wrapper (and so
//! its own mask key). Cache hits must identify the exact wrapper that
//! was authenticated, even when two wrappers carry the same nonce.
//!
//! ## `&'static` contract
//!
//! [`get_or_init`] returns `&'static MaskKey`: the decrypted key is
//! leaked once per wrapper. Like the former single cell, a mask key
//! lives for the whole process — the primary threat model is the binary
//! at rest, not process memory — so the leak is bounded (one key per
//! masking crate) and never reclaimed. Returning `&'static` keeps the
//! per-call `mask!()` decrypt path allocation- and refcount-free.
//!
//! Output zeroization (spec §2.15) adds narrow memory-remanence hygiene
//! for decrypted *outputs*, but the mask key is deliberately
//! process-resident here — which is also why output zeroization cannot
//! prevent re-derivation from a memory dump (the resident key plus the
//! `.rodata` blobs suffice).
//!
//! ## `no_std` scope
//!
//! Under `std`, entries live in a `Mutex<HashMap>`. Under `no_std`
//! (`alloc` only) the store keeps a single set-once cell — i.e. **one
//! masking crate per `no_std` binary** — a deliberate constraint:
//! `unsafe` is forbidden workspace-wide (ruling out a lock-free map) and
//! a `no_std` mutex is a dependency not yet justified by a real embedded
//! multi-masking-crate need (YAGNI). Lifting it later is a localized
//! change here (a `spin`/`critical-section` `Mutex<BTreeMap>`). A second
//! masking crate (distinct wrapper) is detected and refused with a
//! debug diagnostic ([`crate::diagnostics::extra_masking_crate_no_std`])
//! rather than silently fed the first crate's key.

use crate::internal::WRAPPER_LEN;
use crate::key::MaskKey;

type Wrapper = [u8; WRAPPER_LEN];

#[cfg(feature = "std")]
static CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<Wrapper, &'static MaskKey>>,
> = std::sync::OnceLock::new();

#[cfg(not(feature = "std"))]
static CACHE: super::cell::OnceCell<(Wrapper, MaskKey)> = super::cell::OnceCell::new();

/// The cached mask key for `wrapper`, deriving and inserting it via
/// `derive` on first use. The returned reference is process-lifetime
/// (see the `&'static` contract above).
pub(super) fn get_or_init(wrapper: &Wrapper, derive: impl FnOnce() -> MaskKey) -> &'static MaskKey {
    #[cfg(feature = "std")]
    {
        let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        if let Some(key) = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(wrapper)
            .copied()
        {
            return key;
        }

        // Custom providers can read cached wrappers while deriving an
        // uncached key. Publish only the winner if another thread races.
        let key = derive();
        let mut map = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry(*wrapper)
            .or_insert_with(|| alloc::boxed::Box::leak(alloc::boxed::Box::new(key)))
    }
    #[cfg(not(feature = "std"))]
    {
        let entry = CACHE.get_or_init(|| (*wrapper, derive()));
        if &entry.0 != wrapper {
            crate::diagnostics::extra_masking_crate_no_std();
        }
        &entry.1
    }
}

/// Drop all cached mask keys so the next [`get_or_init`] re-runs the
/// full first-use unlock. Test/bench hook (see
/// [`crate::test_util::reset_mask_key_cache`]): the per-wrapper keys are
/// `Box::leak`ed `&'static`, so clearing only removes the map entries —
/// the leaked key memory is not reclaimed. That bounded per-clear leak
/// is acceptable for the test/bench scope this hook serves and never
/// reachable in a normal build (the `test-util` feature is off).
#[cfg(feature = "test-util")]
pub(super) fn clear() {
    if let Some(map) = CACHE.get() {
        map.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// Whether the wrapper's mask key is already cached — the per-wrapper
/// analogue of the old single-cell `is_set`, gating the init seams'
/// idempotent early return.
pub(super) fn contains(wrapper: &Wrapper) -> bool {
    #[cfg(feature = "std")]
    {
        CACHE.get().is_some_and(|m| {
            m.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(wrapper)
        })
    }
    #[cfg(not(feature = "std"))]
    {
        CACHE.get().is_some_and(|entry| &entry.0 == wrapper)
    }
}

#[cfg(all(test, feature = "std", feature = "test-util"))]
mod tests {
    use super::*;
    use crate::internal::KEY_LEN;

    // `clear()` must drop cached entries so a later `get_or_init` re-runs
    // the derive closure — the property the first-use benchmark relies on
    // to re-measure the one-time unlock per sample. A unique wrapper keeps
    // this independent of any other entry in the process-global cache.
    #[test]
    fn clear_drops_cached_entries_so_next_get_reinits() {
        let wrapper = [0xC1; WRAPPER_LEN];
        let mut derived = 0;
        get_or_init(&wrapper, || {
            derived += 1;
            MaskKey::new([0x00; KEY_LEN])
        });
        assert!(contains(&wrapper));

        clear();
        assert!(!contains(&wrapper));

        get_or_init(&wrapper, || {
            derived += 1;
            MaskKey::new([0x00; KEY_LEN])
        });
        assert_eq!(derived, 2, "derive closure must run again after clear");
    }
}
