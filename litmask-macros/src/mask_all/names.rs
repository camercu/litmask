//! Name matching. rustc reads a raw identifier `r#x` as the name `x`,
//! so a match on the written text would miss `#[derive(r#Debug)]` or
//! `r#assert!`. Every comparison of a written name in `mask_all` goes
//! through here.

use syn::ext::IdentExt as _;

/// The name `ident` denotes: its text without a `r#` prefix.
pub(super) fn name(ident: &proc_macro2::Ident) -> String {
    ident.unraw().to_string()
}

/// Whether `path` is the single name `wanted`.
pub(super) fn path_is(path: &syn::Path, wanted: &str) -> bool {
    path.get_ident().is_some_and(|ident| name(ident) == wanted)
}

/// The name of the last segment of `path`.
pub(super) fn last_name(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|seg| name(&seg.ident))
}
