//! `mask_include_bytes!` proc-macro: read a file as raw bytes at
//! proc-macro time, AEAD-encrypt the contents, and expand to a
//! runtime decrypt call returning `Vec<u8>`. Path resolution
//! mirrors `mask_include_str!` — relative to the source file
//! containing the invocation, like stdlib `include_bytes!`.

use std::fs;

use proc_macro::TokenStream;

use crate::common::{Inputs, mask_bytes, read_lit_str_path};

const MACRO_NAME: &str = "mask_include_bytes";

pub(crate) fn expand(input: TokenStream) -> TokenStream {
    // Closure (not bare `fs::read`) is load-bearing — see the note in
    // `mask_include_str` for the higher-ranked-lifetime reason.
    match read_lit_str_path(input, MACRO_NAME, |p| fs::read(p)) {
        Ok((path_lit, content)) => {
            let mut inputs = Inputs::default();
            inputs.file(&path_lit);
            inputs.around(mask_bytes(path_lit.span(), content)).into()
        }
        Err(e) => e.to_compile_error().into(),
    }
}
