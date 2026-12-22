//! Name matching. rustc reads a raw identifier `r#x` as the name `x`,
//! so a match on the written text would miss `#[derive(r#Debug)]` or
//! `r#assert!`. Every comparison of a written name in `mask_all` goes
//! through here.

use syn::ext::IdentExt as _;

/// The name `ident` denotes: its text without a `r#` prefix. A raw
/// keyword keeps the prefix: `unsafe(..)` is keyword syntax, while
/// `r#unsafe` is an ordinary name a macro may be bound to.
pub(super) fn name(ident: &proc_macro2::Ident) -> String {
    let unraw = ident.unraw().to_string();
    if *ident != unraw && is_keyword(&unraw) {
        ident.to_string()
    } else {
        unraw
    }
}

/// Rust's strict and reserved keywords that a raw identifier may spell.
fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "abstract"
            | "as"
            | "async"
            | "await"
            | "become"
            | "box"
            | "break"
            | "const"
            | "continue"
            | "do"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "final"
            | "fn"
            | "for"
            | "gen"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "macro"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "override"
            | "priv"
            | "pub"
            | "ref"
            | "return"
            | "static"
            | "struct"
            | "trait"
            | "true"
            | "try"
            | "type"
            | "typeof"
            | "unsafe"
            | "unsized"
            | "use"
            | "virtual"
            | "where"
            | "while"
            | "yield"
    )
}

/// Whether `path` is the single name `wanted`.
pub(super) fn path_is(path: &syn::Path, wanted: &str) -> bool {
    path.get_ident().is_some_and(|ident| name(ident) == wanted)
}

/// Whether `path` names the built-in attribute `wanted`: bare, or
/// through std or core (`core::prelude::v1::derive`).
pub(super) fn is_builtin(path: &syn::Path, wanted: &str) -> bool {
    path_is(path, wanted)
        || (path
            .segments
            .first()
            .is_some_and(|seg| matches!(name(&seg.ident).as_str(), "std" | "core"))
            && last_name(path).is_some_and(|last| last == wanted))
}

/// Whether `path` is a bare name, or a path through one of `crates`.
/// A known name counts only from the crate that defines it: another
/// crate's `pm::Hash` derive may do anything.
pub(super) fn from_crates(path: &syn::Path, crates: &[&str]) -> bool {
    path.segments.len() == 1
        || path
            .segments
            .first()
            .is_some_and(|seg| crates.contains(&name(&seg.ident).as_str()))
}

/// The name of the last segment of `path`.
pub(super) fn last_name(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|seg| name(&seg.ident))
}
