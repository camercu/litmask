//! [`EnvVarProvider`] — reads `unlock_key` from a configurable
//! environment variable. The default reads `LITMASK_UNLOCK_KEY`.

use std::env::VarError;

use crate::internal::{NotUnicode, material_var};

use crate::error::KeyError;
use crate::key::UnlockKey;
use crate::provider::KeyProvider;

/// Reads `unlock_key` from a configurable environment variable.
///
/// # Examples
///
/// ```ignore
/// let provider = litmask::EnvVarProvider::new("MY_APP_KEY");
/// litmask::init!(provider)?;
/// ```
///
/// The snippet is `ignore`d rather than compiled: `init!(provider)` is
/// the External form and only compiles against an externally-sealed
/// build, whereas litmask's own doctests build at the Embedded tier.
#[derive(Debug)]
pub struct EnvVarProvider {
    name: &'static str,
}

impl EnvVarProvider {
    /// Construct a provider reading the named environment variable.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self { name }
    }

    /// The environment variable name this provider was configured with.
    #[must_use]
    pub const fn var_name(&self) -> &'static str {
        self.name
    }
}

impl Default for EnvVarProvider {
    /// Reads from `LITMASK_UNLOCK_KEY`. The variable name itself is
    /// obfuscated against the per-build wrapper header bytes via the
    /// public [`crate::weak_mask!`] macro, so the literal does not
    /// appear in `.rodata` of user binaries.
    fn default() -> Self {
        Self::new(crate::weak_mask!("LITMASK_UNLOCK_KEY"))
    }
}

impl KeyProvider for EnvVarProvider {
    fn unlock_key(&self) -> Result<UnlockKey, KeyError> {
        parse_env_value(std::env::var(self.name))
    }
}

/// Pure parser for an environment-variable read: maps it to the
/// canonical [`KeyError`] surface. [`material_var`] classifies the read
/// the same way the build seal does and wraps the value so its buffer
/// wipes on drop. Unset produces [`KeyError::NotFound`]; set but not
/// UTF-8 produces [`KeyError::InvalidFormat`] (the build refuses to seal
/// such a value); a value that is empty after the trailing-newline trim produces
/// [`KeyError::InvalidFormat`] (an unpopulated secret can never open a
/// valid seal — `emit()` refuses to seal empty material, §1.6.3); any
/// other `Some(value)` is normalized into an [`UnlockKey`] via
/// [`UnlockKey::derive`] over the raw bytes (no encoding, no other
/// length constraint). `UnlockKey::derive` removes an editor-appended
/// trailing newline as part of the derivation, so the env and file
/// channels agree on one secret without trimming here.
///
/// Extracted as a free fn so tests cover the mapping without mutating
/// process-wide environment state (the workspace lint
/// `forbid(unsafe_code)` blocks the `unsafe { std::env::set_var(...) }`
/// pattern that env-mutation tests would otherwise require).
fn parse_env_value(read: Result<alloc::string::String, VarError>) -> Result<UnlockKey, KeyError> {
    match material_var(read) {
        Ok(None) => Err(KeyError::NotFound),
        Ok(Some(s)) => super::derive_nonempty_material(s.as_bytes()),
        Err(NotUnicode) => Err(KeyError::InvalidFormat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::UnlockKey;
    use alloc::string::{String, ToString};

    #[test]
    fn debug_shows_var_name() {
        let p = EnvVarProvider::new("MY_KEY");
        let dbg = alloc::format!("{p:?}");
        assert!(dbg.contains("MY_KEY"), "Debug must show the var name");
    }

    #[test]
    fn default_reads_litmask_unlock_key() {
        let p = EnvVarProvider::default();
        assert_eq!(p.var_name(), "LITMASK_UNLOCK_KEY");
    }

    #[test]
    fn parse_env_value_unset_yields_not_found() {
        assert!(matches!(
            parse_env_value(Err(VarError::NotPresent)),
            Err(KeyError::NotFound)
        ));
    }

    /// Set but not UTF-8 is malformed material, not an unset variable:
    /// `NotFound` would send the operator looking for a missing secret.
    #[cfg(unix)]
    #[test]
    fn parse_env_value_non_utf8_yields_invalid_format() {
        use std::os::unix::ffi::OsStringExt;
        let raw = std::ffi::OsString::from_vec(alloc::vec![b'k', 0xff]);
        assert!(matches!(
            parse_env_value(Err(VarError::NotUnicode(raw))),
            Err(KeyError::InvalidFormat)
        ));
    }

    #[test]
    fn parse_env_value_derives_key_from_material() {
        // Any value is accepted as raw material and normalized through
        // UnlockKey::derive — no base64url decode, no 32-byte length
        // check. The framework's KDF does the normalizing.
        let key = parse_env_value(Ok("any operator secret".to_string())).expect("derives");
        assert_eq!(
            key,
            UnlockKey::derive(
                crate::internal::UnlockMaterial::new(b"any operator secret").expect("non-empty")
            )
        );
    }

    /// An unpopulated secret expands to an empty string. Build-side
    /// `emit()` refuses to seal empty material (§1.6.3), so empty here
    /// can never open any valid seal — name the misconfiguration
    /// instead of surfacing it later as a generic decrypt failure.
    #[test]
    fn parse_env_value_empty_material_yields_invalid_format() {
        assert!(matches!(
            parse_env_value(Ok(String::new())),
            Err(KeyError::InvalidFormat)
        ));
    }

    /// "Empty" means what the KDF sees: a lone newline trims to nothing.
    #[test]
    fn parse_env_value_newline_only_material_yields_invalid_format() {
        assert!(matches!(
            parse_env_value(Ok("\n".to_string())),
            Err(KeyError::InvalidFormat)
        ));
    }

    #[test]
    fn parse_env_value_strips_one_trailing_newline() {
        // An env value carrying a trailing newline derives the same key
        // as the bare secret, so the env and file channels agree on the
        // material for one shared secret.
        let bare = parse_env_value(Ok("secret".to_string())).expect("derives");
        let newlined = parse_env_value(Ok("secret\n".to_string())).expect("derives");
        assert_eq!(bare, newlined);
    }
}
