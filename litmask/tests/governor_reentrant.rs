//! A governing provider can use a wrapper that has already been unlocked.

#![cfg(feature = "std")]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use litmask::__internal::{__decrypt, __govern_external};
use litmask::{KeyError, KeyProvider, UnlockKey};
use litmask_internal::test_util::{build_blob, build_wrapper};
use litmask_internal::{KEY_LEN, NONCE_LEN, WRAPPER_LEN};

use common::{MaterialProvider, external_seal_key};

const MATERIAL: &[u8] = b"provider reentrancy fixture";

struct Provider {
    host_wrapper: [u8; WRAPPER_LEN],
    host_blob: Vec<u8>,
    called: AtomicBool,
}

impl KeyProvider for Provider {
    fn unlock_key(&self) -> Result<UnlockKey, KeyError> {
        if self.called.swap(true, Ordering::Relaxed) {
            assert_eq!(
                __decrypt(&self.host_blob, &self.host_wrapper, "external"),
                b"cached host literal",
            );
        }
        MaterialProvider(MATERIAL).unlock_key()
    }
}

#[test]
fn lazy_provider_can_read_a_cached_host_literal() {
    let unlock = external_seal_key(MATERIAL);
    let host_key = [0x11; KEY_LEN];
    let host_wrapper = build_wrapper(&unlock, &host_key, &[0x12; KEY_LEN]);
    let host_blob = build_blob(&host_key, &[0x13; NONCE_LEN], b"cached host literal");
    let library_key = [0x21; KEY_LEN];
    let library_wrapper = build_wrapper(&unlock, &library_key, &[0x22; KEY_LEN]);
    let library_blob = build_blob(&library_key, &[0x23; NONCE_LEN], b"library literal");
    let provider = Provider {
        host_wrapper,
        host_blob,
        called: AtomicBool::new(false),
    };

    let (finished, decrypted) = mpsc::channel();
    std::thread::spawn(move || {
        __govern_external(provider, &host_wrapper).unwrap();
        finished
            .send(__decrypt(&library_blob, &library_wrapper, "external"))
            .unwrap();
    });
    assert_eq!(
        decrypted
            .recv_timeout(Duration::from_secs(5))
            .expect("the lazy provider could not finish its cache lookup"),
        b"library literal",
    );
}
