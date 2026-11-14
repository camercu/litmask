//! Key derivation: machine-id key and weak-mask key.

use crate::{KEY_LEN, MachineId, NONCE_LEN, WRAPPER_LEN, wrapper_nonce};

/// Derive the build artifact seed from the root seed and the ordered,
/// length-prefixed build identity and seal inputs.
#[must_use]
pub fn derive_artifact_seed(root: &[u8; KEY_LEN], fields: &[&[u8]]) -> [u8; KEY_LEN] {
    let mut hash = blake3::Hasher::new_keyed(root);
    hash.update(b"litmask-artifact-seed-v1");
    for field in fields {
        hash.update(&(field.len() as u64).to_le_bytes());
        hash.update(field);
    }
    *hash.finalize().as_bytes()
}

/// BLAKE3 `derive_key` domain separator for the machine-id key
/// derivation. The runtime `MachineIdProvider` and the build-time
/// machine seal (`litmask-build::emit`) both derive under this context,
/// so a `machine`-tier binary opens against the machine id recomputed
/// on the target host.
///
/// The runtime caller passes this value through `weak_mask!()` so the
/// literal does not land in user binaries; build / CLI sides pass the
/// const directly. The two MUST match byte-for-byte or build ↔ runtime
/// derivations diverge.
///
/// The `-v1` suffix reserves a rotation path. Changing this constant is
/// a BREAKING change: every previously sealed binary fails to decrypt
/// under the new context. Treat as a major-version event.
pub const MACHINE_ID_DERIVATION_CONTEXT: &str = "litmask-machine-id-v1";

/// BLAKE3 `derive_key` domain separator for the machine-id **salt**.
///
/// The machine salt is no longer user-supplied: it is derived from the
/// public wrapper nonce as `BLAKE3::derive_key(this, wrapper_nonce)`, so
/// two products sealed on the same host but with different builds (hence
/// different nonces) recover distinct machine keys without the consumer
/// choosing a salt. Domain-separated from
/// [`MACHINE_ID_DERIVATION_CONTEXT`] so the salt derivation and the key
/// derivation never collide.
///
/// Like the machine context, the runtime caller passes this through
/// `weak_mask!()`; build / CLI sides pass the const directly. The
/// `-v1` suffix reserves a rotation path; changing it is BREAKING.
pub const MACHINE_ID_SALT_DERIVATION_CONTEXT: &str = "litmask-machine-id-salt-v1";

/// Length of the derived weak-mask key: bit-rotated nonce
/// expansion (32) + BLAKE3 keyed hash (32) = 64 bytes.
pub const WEAK_XOR_KEY_LEN: usize = KEY_LEN + KEY_LEN;

/// BLAKE3 `derive_key` domain separator for the Embedded-tier
/// `unlock_key`.
///
/// The Embedded tier is the keyless obfuscation floor: the `unlock_key`
/// is recomputed — at build and at runtime — from the public wrapper
/// nonce alone, so an Embedded-tier binary opens with no stored key
/// material. This makes the floor honestly recoverable from the
/// artifact (the nonce ships in cleartext); the Embedded tier buys
/// `strings(1)` resistance, not secrecy.
///
/// The `-v1` suffix reserves a rotation path. Changing this constant is
/// a BREAKING change: every Embedded-tier wrapper sealed under the old
/// context fails to decrypt under the new one.
pub const EMBEDDED_UNLOCK_DERIVATION_CONTEXT: &str = "litmask-embedded-v1";

/// Derive the Embedded-tier `unlock_key` from the wrapper nonce.
///
/// `BLAKE3::derive_key(context, wrapper_nonce)`. The nonce is
/// fixed-width (`NONCE_LEN`), so no length prefix is needed to avoid
/// concatenation ambiguity. Build and runtime call this with the same
/// nonce to reach the identical key with nothing stored between them.
///
/// `context` is taken as a parameter — rather than read from the const
/// internally — so the runtime caller (`EmbeddedProvider`) can pass
/// it through `weak_mask!()`, keeping the literal out of `strings(1)`
/// output. The build/CLI side passes [`EMBEDDED_UNLOCK_DERIVATION_CONTEXT`]
/// directly. The two MUST match byte-for-byte or build ↔ runtime
/// derivations diverge; the drift is pinned by a unit test in
/// `litmask::provider::embedded`. Mirrors [`derive_machine_id_key`].
#[must_use]
pub fn derive_embedded_unlock_key(context: &str, wrapper_nonce: &[u8; NONCE_LEN]) -> [u8; KEY_LEN] {
    blake3::derive_key(context, wrapper_nonce)
}

/// BLAKE3 `derive_key` domain separator for the External-tier
/// `unlock_key`.
///
/// The External tier sources its key material from a runtime channel
/// (env var, file, or operator-supplied expression). The framework
/// never trusts that material as a key directly — it always runs it
/// through `BLAKE3::derive_key` under this context, so any byte string
/// (regardless of length or entropy shape) normalizes to a 32-byte
/// `unlock_key`. Build and runtime MUST use this same context or
/// sealed wrappers fail to open.
///
/// The `-v1` suffix reserves a rotation path. Changing this constant is
/// a BREAKING change: every External-tier wrapper sealed under the old
/// context fails to decrypt under the new one.
pub const EXTERNAL_UNLOCK_DERIVATION_CONTEXT: &str = "litmask-unlock-v1";

/// Derive the External-tier `unlock_key` from validated key material.
///
/// `BLAKE3::derive_key(context, material.as_bytes())`. Unlike the
/// Embedded path, the material is arbitrary-length operator input, so
/// the derivation normalizes it to a fixed 32-byte key. Build and
/// runtime call this with the same material to reach the identical key.
/// Domain-separated from [`derive_embedded_unlock_key`] and
/// [`derive_machine_id_key`] by its distinct context.
///
/// Takes an [`UnlockMaterial`], not raw bytes: normalization (the
/// single-trailing-newline strip) and the non-empty guarantee live in
/// [`UnlockMaterial::new`], the one construction site every external
/// channel (env var, key file, build seal) passes through — so the
/// at-most-one-newline and non-empty invariants cannot drift between
/// them, and an empty seal is unrepresentable here rather than rejected
/// piecemeal by each caller.
#[must_use]
pub fn derive_external_unlock_key(context: &str, material: UnlockMaterial<'_>) -> [u8; KEY_LEN] {
    blake3::derive_key(context, material.as_bytes())
}

/// Strip a single trailing line ending (`\r\n` or `\n`) from external
/// key material.
///
/// Text channels disagree on trailing newlines: editors append one
/// when saving a key file, while an environment variable carrying the
/// same secret has none. Without normalization the two channels derive
/// different `unlock_key`s and decryption silently fails. Both the
/// runtime providers (`EnvVarProvider`, `FileProvider`) and the build
/// seal (`litmask-build::emit`) call this so all three reach
/// byte-identical material. Only one newline is removed (a second is
/// part of the secret) and only a newline — trailing spaces/tabs are
/// preserved, since a raw secret may legitimately end in one.
#[must_use]
pub fn strip_trailing_newline(material: &[u8]) -> &[u8] {
    if let Some(stripped) = material.strip_suffix(b"\r\n") {
        stripped
    } else if let Some(stripped) = material.strip_suffix(b"\n") {
        stripped
    } else {
        material
    }
}

/// External unlock material that is guaranteed non-empty and normalized
/// (at most one trailing newline stripped). Constructed once at each
/// external channel's edge via [`UnlockMaterial::new`]; the type then
/// carries the guarantee to [`derive_external_unlock_key`], so no
/// downstream code re-checks or re-normalizes and an empty secret cannot
/// reach the KDF.
///
/// Borrows its bytes so the caller's zeroizing buffer stays the single
/// owner of the plaintext secret.
#[derive(Clone, Copy)]
pub struct UnlockMaterial<'a>(&'a [u8]);

/// Raw external material that was empty as the KDF would see it — empty
/// after the single-trailing-newline strip. An unpopulated secret (a CI
/// variable that expanded to `""`, a touched-but-empty key file, a lone
/// editor newline) produces this. The build seal treats it as a fatal
/// misconfiguration; the runtime providers map it to a named key error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmptyMaterial;

impl core::fmt::Display for EmptyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("external unlock material is empty")
    }
}

impl core::error::Error for EmptyMaterial {}

impl<'a> UnlockMaterial<'a> {
    /// Validate and normalize raw external material: strip at most one
    /// trailing newline, then reject the empty result. The strip lives
    /// here — the single site — so build and runtime derive over
    /// byte-identical material without either repeating it (a second
    /// strip would remove a newline that is part of the secret).
    ///
    /// # Errors
    ///
    /// Returns [`EmptyMaterial`] when the material is empty after the
    /// strip — an unpopulated secret, which no valid seal can match.
    pub fn new(raw: &'a [u8]) -> Result<Self, EmptyMaterial> {
        let normalized = strip_trailing_newline(raw);
        if normalized.is_empty() {
            return Err(EmptyMaterial);
        }
        Ok(Self(normalized))
    }

    /// The normalized, guaranteed-non-empty material bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0
    }
}

/// Derive the Machine-tier 32-byte `unlock_key` from the host machine
/// id and the build's wrapper nonce.
///
/// Used by both `MachineIdProvider` (runtime) and the build-time machine
/// seal (`litmask-build::emit`). The runtime caller passes `context` and
/// `salt_context` through `weak_mask!()` so neither literal appears in
/// user binaries; the build / CLI side passes
/// [`MACHINE_ID_DERIVATION_CONTEXT`] and
/// [`MACHINE_ID_SALT_DERIVATION_CONTEXT`] directly. Both pairs MUST match
/// byte-for-byte or build ↔ runtime derivations diverge.
///
/// The salt is **not** caller-supplied: it is `BLAKE3::derive_key(
/// salt_context, wrapper_nonce)`, binding the machine key to the
/// per-build nonce. The key itself is `BLAKE3::derive_key(context,
/// len(machine_id) || machine_id || salt)`, where `len` is an 8-byte
/// little-endian length prefix. Length-prefixing `machine_id` prevents
/// concatenation ambiguity with the trailing salt; the 8-byte width
/// matches the call-site nonce's `file` prefix
/// ([`nonce_for_call_site`](crate::nonce_for_call_site)) so the crate
/// uses one length-prefix convention throughout.
///
/// The output is a finished `unlock_key`: single-factor machine seals
/// use it verbatim, and two-factor composition (§2.3) takes it as one
/// compose input.
#[must_use]
pub fn derive_machine_id_key(
    context: &str,
    salt_context: &str,
    machine_id: &MachineId<'_>,
    wrapper_nonce: &[u8; NONCE_LEN],
) -> [u8; KEY_LEN] {
    let id = machine_id.as_bytes();
    let salt = blake3::derive_key(salt_context, wrapper_nonce);
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(&(id.len() as u64).to_le_bytes());
    hasher.update(id);
    hasher.update(&salt);
    *hasher.finalize().as_bytes()
}

/// BLAKE3 `derive_key` domain separator for the two-factor
/// (`machine_id + <external>`) composed `unlock_key`.
///
/// The `MachineExternal` tier composes the machine factor's finished
/// `unlock_key` with the external factor's finished `unlock_key` under
/// this context (§2.3). The distinct `-2fa-` segment guarantees a
/// two-factor key can never collide with a single-factor one even on
/// identical input bytes — domain-separated from every
/// `derive_*_unlock_key` context above.
///
/// The `-v1` suffix reserves a rotation path. Changing this constant is
/// a BREAKING change: every two-factor wrapper sealed under the old
/// context fails to decrypt under the new one.
pub const TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT: &str = "litmask-2fa-v1";

/// Compose the machine and external factors' finished `unlock_key`s into
/// the two-factor `unlock_key`.
///
/// `BLAKE3::derive_key(context, len(machine) ‖ machine ‖ len(external) ‖
/// external)`, where each `len` is an 8-byte little-endian length prefix
/// — the crate-wide length-prefix convention (see
/// [`derive_machine_id_key`] / [`nonce_for_call_site`](crate::nonce_for_call_site)).
/// Order is fixed by construction (machine first), so there is no
/// argument-order surface to get wrong; the length prefixes remove any
/// concatenation ambiguity between the two 32-byte inputs.
///
/// Both inputs are already finished `unlock_key`s — the machine factor
/// via [`derive_machine_id_key`], the external factor via
/// [`derive_external_unlock_key`] — so this is a pure mixing step over
/// two fixed-width keys, never raw material. The build seals under this
/// exact computation; the runtime governor's `compose` wraps it via
/// `weak_mask!()` so the context literal stays out of `strings(1)`. The
/// two MUST match byte-for-byte or build ↔ runtime derivations diverge.
#[must_use]
pub fn derive_two_factor_unlock_key(
    context: &str,
    machine_key: &[u8; KEY_LEN],
    external_key: &[u8; KEY_LEN],
) -> [u8; KEY_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(&(machine_key.len() as u64).to_le_bytes());
    hasher.update(machine_key);
    hasher.update(&(external_key.len() as u64).to_le_bytes());
    hasher.update(external_key);
    *hasher.finalize().as_bytes()
}

/// Derive the weak-mask key used by `weak_mask!` from the wrapper nonce.
///
/// Returns `rotated(32) || BLAKE3::keyed_hash(rotated, nonce)(32)`:
/// 64 bytes total. The first half expands the 12-byte nonce into 32
/// bytes via position-dependent bit rotation; the second half
/// stretches it through BLAKE3 keyed mode. No string literals are
/// used — domain separation comes from BLAKE3's keyed-mode IV.
/// Keying on the cleartext wrapper nonce (rather than the sealed
/// `mask_key`) lets `weak_mask!` decode before any unlock, when no key
/// material has been recovered yet.
#[must_use]
pub fn derive_weak_xor_key(wrapper: &[u8; WRAPPER_LEN]) -> [u8; WEAK_XOR_KEY_LEN] {
    let nonce: &[u8] = wrapper_nonce(wrapper);
    let mut rotated = [0u8; KEY_LEN];
    for i in 0..KEY_LEN {
        // `u8::rotate_left` already reduces its amount mod 8, so the raw
        // byte index is the position-dependent rotation schedule; an
        // explicit `% 8` would be redundant.
        #[allow(clippy::cast_possible_truncation)]
        let amount = i as u32;
        rotated[i] = nonce[i % NONCE_LEN].rotate_left(amount);
    }
    let hashed = blake3::keyed_hash(&rotated, nonce);
    let mut out = [0u8; WEAK_XOR_KEY_LEN];
    out[..KEY_LEN].copy_from_slice(&rotated);
    out[KEY_LEN..].copy_from_slice(hashed.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A validated [`MachineId`] from test bytes (all fixtures are ASCII,
    /// so the UTF-8 conversion is infallible here).
    fn mid(raw: &[u8]) -> MachineId<'_> {
        MachineId::new(core::str::from_utf8(raw).expect("utf8 test id")).expect("non-empty test id")
    }

    /// Helper: derive the machine key under the canonical contexts so the
    /// tests below pin behavior (salt-source, id-source, nonce-source),
    /// not the literal context strings.
    fn machine_key(machine_id: &[u8], nonce: &[u8; NONCE_LEN]) -> [u8; KEY_LEN] {
        derive_machine_id_key(
            MACHINE_ID_DERIVATION_CONTEXT,
            MACHINE_ID_SALT_DERIVATION_CONTEXT,
            &mid(machine_id),
            nonce,
        )
    }

    #[test]
    fn derive_machine_id_key_is_deterministic() {
        let nonce = [0x07u8; NONCE_LEN];
        assert_eq!(
            machine_key(b"host-1", &nonce),
            machine_key(b"host-1", &nonce)
        );
    }

    /// The salt is nonce-derived, so the same host id under different
    /// build nonces recovers distinct keys — the per-build binding that
    /// replaces the old user-supplied salt.
    #[test]
    fn derive_machine_id_key_differs_across_nonces() {
        let machine_id = b"fixed-test-machine-id";
        let nonce_a = [0x01u8; NONCE_LEN];
        let nonce_b = [0x02u8; NONCE_LEN];
        assert_ne!(
            machine_key(machine_id, &nonce_a),
            machine_key(machine_id, &nonce_b)
        );
    }

    #[test]
    fn derive_machine_id_key_differs_across_machine_ids() {
        let nonce = [0x09u8; NONCE_LEN];
        assert_ne!(
            machine_key(b"host-A", &nonce),
            machine_key(b"host-B", &nonce)
        );
    }

    #[test]
    fn derive_machine_id_key_returns_full_32_bytes() {
        let key = machine_key(b"any-host", &[0x11u8; NONCE_LEN]);
        assert_eq!(key.len(), KEY_LEN);
        assert!(key.iter().any(|&b| b != 0));
    }

    #[test]
    fn derive_machine_id_key_no_concatenation_ambiguity() {
        let nonce = [0x22u8; NONCE_LEN];
        let a = machine_key(b"ab", &nonce);
        let b = machine_key(b"abc", &nonce);
        assert_ne!(a, b);
    }

    /// The salt context must domain-separate from the key context: the
    /// salt derivation and the key derivation read the same nonce bytes,
    /// so a context collision would let the salt equal a key (or vice
    /// versa). Swapping the two contexts must change the output.
    #[test]
    fn derive_machine_id_key_salt_context_is_domain_separated() {
        let machine_id = b"host-z";
        let nonce = [0x33u8; NONCE_LEN];
        let canonical = machine_key(machine_id, &nonce);
        let swapped = derive_machine_id_key(
            MACHINE_ID_SALT_DERIVATION_CONTEXT,
            MACHINE_ID_DERIVATION_CONTEXT,
            &mid(machine_id),
            &nonce,
        );
        assert_ne!(canonical, swapped);
    }

    #[test]
    fn derive_embedded_unlock_key_is_deterministic() {
        let nonce = [0x07u8; NONCE_LEN];
        assert_eq!(
            derive_embedded_unlock_key(EMBEDDED_UNLOCK_DERIVATION_CONTEXT, &nonce),
            derive_embedded_unlock_key(EMBEDDED_UNLOCK_DERIVATION_CONTEXT, &nonce)
        );
    }

    #[test]
    fn derive_embedded_unlock_key_differs_across_nonces() {
        let a =
            derive_embedded_unlock_key(EMBEDDED_UNLOCK_DERIVATION_CONTEXT, &[0x01u8; NONCE_LEN]);
        let b =
            derive_embedded_unlock_key(EMBEDDED_UNLOCK_DERIVATION_CONTEXT, &[0x02u8; NONCE_LEN]);
        assert_ne!(a, b);
    }

    #[test]
    fn derive_embedded_unlock_key_returns_full_32_bytes() {
        let key =
            derive_embedded_unlock_key(EMBEDDED_UNLOCK_DERIVATION_CONTEXT, &[0x09u8; NONCE_LEN]);
        assert_eq!(key.len(), KEY_LEN);
        assert!(key.iter().any(|&b| b != 0));
    }

    /// The Embedded-tier context must domain-separate from the
    /// machine-id context: the same input bytes under a different
    /// `derive_key` context must not collide, so a key minted for one
    /// tier can never be reused for another.
    #[test]
    fn derive_embedded_unlock_key_domain_separated_from_machine_context() {
        let bytes = [0x11u8; NONCE_LEN];
        let embedded = derive_embedded_unlock_key(EMBEDDED_UNLOCK_DERIVATION_CONTEXT, &bytes);
        let machine = derive_machine_id_key(
            MACHINE_ID_DERIVATION_CONTEXT,
            MACHINE_ID_SALT_DERIVATION_CONTEXT,
            &mid(&bytes),
            &bytes,
        );
        assert_ne!(embedded, machine);
    }

    /// Non-empty material for terse test call sites.
    fn mat(raw: &[u8]) -> UnlockMaterial<'_> {
        UnlockMaterial::new(raw).expect("non-empty test material")
    }

    #[test]
    fn derive_external_unlock_key_is_deterministic() {
        let material = b"operator-supplied-secret";
        assert_eq!(
            derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(material)),
            derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(material))
        );
    }

    #[test]
    fn derive_external_unlock_key_differs_across_material() {
        let a = derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(b"material-A"));
        let b = derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(b"material-B"));
        assert_ne!(a, b);
    }

    #[test]
    fn derive_external_unlock_key_accepts_arbitrary_length_material() {
        let short = derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(b"x"));
        let long =
            derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(&[0x5au8; 1024]));
        assert_eq!(short.len(), KEY_LEN);
        assert_eq!(long.len(), KEY_LEN);
        assert!(long.iter().any(|&b| b != 0));
    }

    /// The newline-normalization invariant lives in [`UnlockMaterial::new`],
    /// the single construction site every external channel (env, file,
    /// build seal) passes through: material carrying an editor-appended
    /// `\n` or `\r\n` derives the same key as the bare secret. Only one
    /// newline is removed — a second is part of the secret.
    #[test]
    fn unlock_material_normalizes_one_trailing_newline() {
        let bare = derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(b"secret"));
        assert_eq!(
            derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(b"secret\n")),
            bare,
        );
        assert_eq!(
            derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(b"secret\r\n")),
            bare,
        );
        assert_ne!(
            derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(b"secret\n\n")),
            bare,
        );
    }

    #[test]
    fn derive_two_factor_unlock_key_is_deterministic() {
        let m = [0x11u8; KEY_LEN];
        let e = [0x22u8; KEY_LEN];
        assert_eq!(
            derive_two_factor_unlock_key(TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT, &m, &e),
            derive_two_factor_unlock_key(TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT, &m, &e),
        );
    }

    /// Order is fixed by construction (machine first). Swapping the two
    /// factors must change the output, or a build sealing `machine ‖
    /// external` could be opened by a runtime composing `external ‖
    /// machine` — the order-significance the 2fa context exists to pin.
    #[test]
    fn derive_two_factor_unlock_key_is_order_sensitive() {
        let m = [0x11u8; KEY_LEN];
        let e = [0x22u8; KEY_LEN];
        assert_ne!(
            derive_two_factor_unlock_key(TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT, &m, &e),
            derive_two_factor_unlock_key(TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT, &e, &m),
        );
    }

    #[test]
    fn derive_two_factor_unlock_key_differs_across_each_factor() {
        let base = derive_two_factor_unlock_key(
            TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT,
            &[0x11u8; KEY_LEN],
            &[0x22u8; KEY_LEN],
        );
        let other_machine = derive_two_factor_unlock_key(
            TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT,
            &[0x33u8; KEY_LEN],
            &[0x22u8; KEY_LEN],
        );
        let other_external = derive_two_factor_unlock_key(
            TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT,
            &[0x11u8; KEY_LEN],
            &[0x44u8; KEY_LEN],
        );
        assert_ne!(base, other_machine);
        assert_ne!(base, other_external);
    }

    /// The two-factor context must domain-separate from every
    /// single-factor context: composing two keys whose bytes happen to
    /// equal a single-factor derivation's inputs must never collide with
    /// that single-factor key. Pin it against the machine context (the
    /// nearest neighbor, since the machine key is one compose input).
    #[test]
    fn derive_two_factor_unlock_key_domain_separated_from_single_factor() {
        let m = [0x11u8; KEY_LEN];
        let e = [0x22u8; KEY_LEN];
        let two_factor = derive_two_factor_unlock_key(TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT, &m, &e);
        // Same bytes fed through the machine single-factor derivation.
        let nonce = [0x11u8; NONCE_LEN];
        let machine = derive_machine_id_key(
            MACHINE_ID_DERIVATION_CONTEXT,
            MACHINE_ID_SALT_DERIVATION_CONTEXT,
            &mid(&m),
            &nonce,
        );
        assert_ne!(two_factor, machine);
    }

    #[test]
    fn derive_two_factor_unlock_key_returns_full_32_bytes() {
        let key = derive_two_factor_unlock_key(
            TWO_FACTOR_UNLOCK_DERIVATION_CONTEXT,
            &[0x11u8; KEY_LEN],
            &[0x22u8; KEY_LEN],
        );
        assert_eq!(key.len(), KEY_LEN);
        assert!(key.iter().any(|&b| b != 0));
    }

    #[test]
    fn strip_trailing_newline_removes_single_lf() {
        assert_eq!(strip_trailing_newline(b"secret\n"), b"secret");
    }

    #[test]
    fn strip_trailing_newline_removes_single_crlf() {
        assert_eq!(strip_trailing_newline(b"secret\r\n"), b"secret");
    }

    #[test]
    fn strip_trailing_newline_leaves_at_most_one() {
        // Only the editor-appended newline is removed; a second trailing
        // newline is part of the secret and must survive.
        assert_eq!(strip_trailing_newline(b"secret\n\n"), b"secret\n");
    }

    #[test]
    fn strip_trailing_newline_preserves_no_newline_and_inner_newlines() {
        assert_eq!(strip_trailing_newline(b"secret"), b"secret");
        assert_eq!(strip_trailing_newline(b"a\nb"), b"a\nb");
    }

    #[test]
    fn strip_trailing_newline_preserves_trailing_non_newline_whitespace() {
        // Raw secrets may legitimately end in a space or tab — only a
        // newline is treated as the editor footgun.
        assert_eq!(strip_trailing_newline(b"secret "), b"secret ");
        assert_eq!(strip_trailing_newline(b""), b"");
    }

    /// [`UnlockMaterial::new`] rejects material that is empty *as the KDF
    /// sees it* — after the at-most-one-newline strip. Locks the
    /// build↔runtime agreement on what unpopulated material is, so a
    /// divergence (which would make seals un-openable) is a test failure,
    /// not a silent field bug.
    #[test]
    fn unlock_material_new_rejects_empty_after_strip() {
        assert_eq!(UnlockMaterial::new(b"").err(), Some(EmptyMaterial));
        assert_eq!(UnlockMaterial::new(b"\n").err(), Some(EmptyMaterial));
        assert_eq!(UnlockMaterial::new(b"\r\n").err(), Some(EmptyMaterial));
    }

    #[test]
    fn unlock_material_new_accepts_non_empty_and_normalizes() {
        // Only one newline is stripped, so a second is real material.
        assert_eq!(mat(b"\n\n").as_bytes(), b"\n");
        // Trailing spaces/tabs are real material, matching the strip.
        assert_eq!(mat(b" ").as_bytes(), b" ");
        assert_eq!(mat(b"secret\n").as_bytes(), b"secret");
        assert_eq!(mat(b"secret").as_bytes(), b"secret");
    }

    /// The External-tier context must domain-separate from both the
    /// embedded and machine-id contexts: identical input bytes hashed
    /// under a different `derive_key` context must never collide, so a
    /// key minted for one tier can never be reused for another.
    #[test]
    fn derive_external_unlock_key_domain_separated_from_other_contexts() {
        let bytes = [0x11u8; NONCE_LEN];
        let external = derive_external_unlock_key(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, mat(&bytes));
        let embedded = derive_embedded_unlock_key(EMBEDDED_UNLOCK_DERIVATION_CONTEXT, &bytes);
        let machine = derive_machine_id_key(
            MACHINE_ID_DERIVATION_CONTEXT,
            MACHINE_ID_SALT_DERIVATION_CONTEXT,
            &mid(&bytes),
            &bytes,
        );
        assert_ne!(external, embedded);
        assert_ne!(external, machine);
    }

    /// Golden vector: pins the External-tier `unlock_key` for fixed
    /// material. Build seal and runtime both call this KDF, so the
    /// integration tests stay green when both drift together; only a
    /// fixed vector catches a changed context string or hash mode, which
    /// would strand every wrapper already sealed. Unlike the weak-mask
    /// vector, these bytes come from an independent BLAKE3 (Python
    /// `blake3`, `derive_key_context="litmask-unlock-v1"`), so the
    /// context is a literal here, not the constant under test.
    #[test]
    fn derive_external_unlock_key_golden_vector() {
        let expected: [u8; KEY_LEN] = [
            93, 243, 82, 16, 91, 198, 47, 81, 3, 20, 148, 177, 114, 206, 217, 85, 201, 203, 164,
            63, 200, 93, 21, 199, 66, 59, 45, 200, 140, 43, 24, 186,
        ];
        assert_eq!(
            derive_external_unlock_key("litmask-unlock-v1", mat(b"operator-supplied-secret")),
            expected
        );
        assert_eq!(EXTERNAL_UNLOCK_DERIVATION_CONTEXT, "litmask-unlock-v1");
    }

    /// Fixed wrapper nonce for the weak-mask key vectors below.
    /// Distinct ascending bytes so a wrong nonce index or rotation amount
    /// produces a visibly different key.
    fn weak_xor_wrapper(nonce: [u8; NONCE_LEN]) -> [u8; WRAPPER_LEN] {
        let mut wrapper = [0u8; WRAPPER_LEN];
        wrapper[..NONCE_LEN].copy_from_slice(&nonce);
        wrapper
    }

    /// Golden vector: pins the exact 64-byte weak-mask key for a
    /// fixed wrapper nonce. The key is a build↔runtime compatibility
    /// contract — a `weak_mask!` payload sealed at build time only unmasks
    /// if the runtime derives a byte-identical key — so any drift in the
    /// rotation schedule, nonce indexing, or hash composition is BREAKING,
    /// and this vector makes it loud. Bytes are captured from the trusted
    /// implementation (BLAKE3 `keyed_hash` is not hand-computable), so this
    /// is a regression pin, not an independent re-derivation.
    #[test]
    fn derive_weak_xor_key_golden_vector() {
        let wrapper = weak_xor_wrapper([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        // First 32 bytes = position-rotated nonce; last 32 = BLAKE3
        // keyed_hash(rotated, nonce).
        let expected: [u8; WEAK_XOR_KEY_LEN] = [
            1, 4, 12, 32, 80, 192, 193, 4, 9, 20, 44, 96, 16, 64, 192, 2, 5, 12, 28, 64, 144, 65,
            194, 6, 1, 4, 12, 32, 80, 192, 193, 4, 93, 156, 10, 6, 166, 190, 16, 209, 207, 166,
            217, 223, 105, 247, 227, 21, 113, 157, 82, 219, 15, 10, 241, 181, 255, 96, 174, 217,
            211, 199, 131, 121,
        ];
        assert_eq!(derive_weak_xor_key(&wrapper), expected);
    }

    /// Only the wrapper nonce feeds the weak-mask key, so a different nonce must
    /// change it — guarding the nonce-indexing beyond the golden pin.
    #[test]
    fn derive_weak_xor_key_depends_on_nonce() {
        let a = weak_xor_wrapper([0x01u8; NONCE_LEN]);
        let b = weak_xor_wrapper([0x02u8; NONCE_LEN]);
        assert_ne!(derive_weak_xor_key(&a), derive_weak_xor_key(&b));
    }

    /// `EmptyMaterial`'s Display is a user-facing error surface; pin its
    /// exact text so a silent message change (or a no-op impl) is caught.
    #[test]
    fn empty_material_display_is_stable() {
        assert_eq!(
            alloc::format!("{EmptyMaterial}"),
            "external unlock material is empty"
        );
    }
}
