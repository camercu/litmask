//! The one reading of an unlock-material environment variable, shared by
//! the build seal (`litmask-build`) and the runtime `EnvVarProvider`.
//! Both must turn the same variable into the same bytes or the wrapper
//! never opens; taking `std::env::var`'s result as input keeps both on
//! that one (UTF-8) read path, and this fn makes the one decision about
//! a value that is set but not UTF-8.

use std::env::VarError;
use std::string::String;

use zeroize::Zeroizing;

/// The variable is set, but its value is not valid UTF-8. Never read as
/// unset: on the build side that would silently seal the keyless
/// Embedded tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotUnicode;

/// Classify `std::env::var(name)`: `Ok(None)` when unset, `Ok(Some(..))`
/// with the value when set, `Err(NotUnicode)` when set but not UTF-8.
/// The rejected bytes are wiped before returning.
///
/// # Errors
///
/// [`NotUnicode`] when the variable holds non-UTF-8 bytes.
pub fn material_var(
    read: Result<String, VarError>,
) -> Result<Option<Zeroizing<String>>, NotUnicode> {
    match read {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(raw)) => {
            drop(Zeroizing::new(raw.into_encoded_bytes()));
            Err(NotUnicode)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn unset_is_none() {
        assert_eq!(material_var(Err(VarError::NotPresent)), Ok(None));
    }

    #[test]
    fn set_value_passes_through() {
        let got = material_var(Ok(String::from("material"))).unwrap().unwrap();
        assert_eq!(got.as_str(), "material");
    }

    /// An empty value is set, not unset: the callers' non-empty guards
    /// own that diagnosis.
    #[test]
    fn empty_value_is_set() {
        let got = material_var(Ok(String::new())).unwrap().unwrap();
        assert!(got.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_is_not_unicode_not_unset() {
        use std::os::unix::ffi::OsStringExt;
        let raw = OsString::from_vec(std::vec![b'k', 0xff]);
        assert_eq!(
            material_var(Err(VarError::NotUnicode(raw))),
            Err(NotUnicode)
        );
    }
}
