//! Macro-classification logic for `#[mask_all]`.
//!
//! Pure function over `syn::Macro` — no walker state, no side
//! effects. The walker calls [`classify_macro`] once per macro
//! invocation; tests can construct arbitrary `syn::Macro` values and
//! assert the family directly.

use proc_macro2::TokenStream as TokenStream2;

/// Recognized macro families. Returned by [`classify_macro`] for each
/// macro invocation encountered during the walk. The classification
/// depends on the macro's path (its last segment, when the path is bare
/// or through std, core, alloc, or litmask) and, for the assert family, on the
/// argument count (the no-message form takes a different path from
/// the custom-message form).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MacroFamily {
    /// `mask!`, `unmasked!`, `weak_mask!` — explicit user
    /// choice; never rewritten, never warned.
    SkipExplicit,
    /// `compile_error!`, `cfg!`, `line!`, `column!`, `module_path!`:
    /// no runtime string literal to mask. Left alone with no warning.
    SkipDiagnostic,
    /// `format!` — rewritten to `mask_format!`. `mask_format!` too, so
    /// literals in its argument expressions are masked.
    Format,
    /// `println!`, `eprintln!`, `print!`, `eprint!` — wrapped via
    /// `mask_format!` and re-emitted with a `"{}"` placeholder for the
    /// formatted result.
    Output,
    /// `write!`, `writeln!` — like [`Output`] but the writer occupies
    /// the first argument; the template starts at argument index 1.
    Write,
    /// `panic!`, `todo!`, `unimplemented!`, `unreachable!` — wrapped
    /// via `mask_format!`, preserving the unwinding behavior.
    Panic,
    /// `assert!` with a custom-message argument, or `assert_eq!` /
    /// `assert_ne!` with the equivalent custom-message form. The
    /// condition (and values, for the equality variants) stay
    /// positional; the message is masked. `head_arity` is 1 for
    /// `assert!` (just the condition) and 2 for the equality
    /// asserts (both operands). Covers the `debug_assert` forms too.
    AssertWithMessage { head_arity: usize },
    /// One of the stdlib compile-time-resolving macros rewritten to
    /// its dedicated `mask_*!` counterpart in `litmask`:
    /// `include_str!` → `mask_include_str!`, `include_bytes!` →
    /// `mask_include_bytes!`, `concat!` → `mask_concat!`, `env!` →
    /// `mask_env!`, `option_env!` → `mask_option_env!`, `file!()` →
    /// `mask_file!()`. The macro path is swapped; the argument
    /// tokens flow through unchanged.
    RewriteToMasked { masked_name: &'static str },
    /// `assert!` / `assert_eq!` / `assert_ne!` without a message. The
    /// operands are ordinary runtime expressions, so their literals are
    /// masked like any other.
    AssertNoMessage,
    /// `dbg!` / `stringify!`: they emit their argument's source text, so
    /// a string literal there stays plaintext even if masked. Each one is
    /// a recorded skip.
    Echo,
    /// Anything not recognized above. Literal arguments fall through
    /// unmasked and the walker emits a warning per literal so the
    /// user is alerted.
    UserDefined,
}

/// Whether `name` is a macro through which the user has already chosen
/// how to treat its literals: litmask's own masking macros (each masks
/// its literal arguments), `unmasked!`, and `weak_mask!`. `mask_format!`
/// is matched before this, so its argument expressions are walked. A
/// new litmask macro missing here fails closed: strict rejects it. The
/// match is by name, so another crate's macro of the same name is
/// trusted too.
fn is_explicit(name: &str) -> bool {
    matches!(
        name,
        "mask"
            | "mask_concat"
            | "mask_env"
            | "mask_file"
            | "mask_include_bytes"
            | "mask_include_str"
            | "mask_option_env"
            | "mask_stack"
            // The print, write, and panic wrappers pass their template
            // and arguments to `mask_format!`, which masks literals.
            | "mask_eprint"
            | "mask_eprintln"
            | "mask_panic"
            | "mask_print"
            | "mask_println"
            | "mask_todo"
            | "mask_unimplemented"
            | "mask_unreachable"
            | "mask_write"
            | "mask_writeln"
            | "unmasked"
            | "weak_mask"
    )
}

/// Whether the macro named `name` turns its tokens into text.
pub(super) fn is_echo(name: &str) -> bool {
    matches!(name, "dbg" | "stringify")
}

/// Classify a macro invocation by its path. A path through `std`,
/// `core`, `alloc`, or `litmask` (`std::format!`, `::core::panic!`) is
/// matched by its last segment, like the unqualified form; any other
/// qualified path is a user macro. A bare name is trusted as written.
pub(super) fn classify_macro(mac: &syn::Macro) -> MacroFamily {
    let Some(name) = macro_last_segment(mac) else {
        return MacroFamily::UserDefined;
    };
    // A qualified path names one of the macros below only from a crate
    // that defines them: `crate::mask!` is a user macro.
    if !super::names::from_crates(&mac.path, &["std", "core", "alloc", "litmask"]) {
        return MacroFamily::UserDefined;
    }
    match name.as_str() {
        name if is_echo(name) => MacroFamily::Echo,
        "compile_error" | "cfg" | "line" | "column" | "module_path" => MacroFamily::SkipDiagnostic,
        // The `debug_assert` family classifies like `assert`: debug
        // binaries ship, and a release profile can enable debug
        // assertions. Where the body is compiled out, so is the blob.
        "assert" | "debug_assert" => {
            // assert!(cond) — no message; assert!(cond, msg, ...) — with.
            if count_top_level_args(&mac.tokens) >= 2 {
                MacroFamily::AssertWithMessage { head_arity: 1 }
            } else {
                MacroFamily::AssertNoMessage
            }
        }
        "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne" => {
            // assert_eq!(a, b) — no message; assert_eq!(a, b, msg, ...) — with.
            if count_top_level_args(&mac.tokens) >= 3 {
                MacroFamily::AssertWithMessage { head_arity: 2 }
            } else {
                MacroFamily::AssertNoMessage
            }
        }
        "format" | "mask_format" => MacroFamily::Format,
        name if is_explicit(name) => MacroFamily::SkipExplicit,
        "println" | "eprintln" | "print" | "eprint" => MacroFamily::Output,
        "write" | "writeln" => MacroFamily::Write,
        "panic" | "todo" | "unimplemented" | "unreachable" => MacroFamily::Panic,
        // `format` matched its own arm above, so the shared counterpart
        // table only reaches here for the six §2.3.2 rewrite macros.
        name => match crate::common::masked_counterpart(name) {
            Some(masked_name) => MacroFamily::RewriteToMasked { masked_name },
            None => MacroFamily::UserDefined,
        },
    }
}

/// The macro's name without a raw-identifier prefix: `r#stringify!`
/// is `stringify!`.
fn macro_last_segment(mac: &syn::Macro) -> Option<String> {
    super::names::last_name(&mac.path)
}

/// Whether the macro named `name` (unraw) writes any of its tokens,
/// attributes included, into a string: the echo macros, and the
/// asserts, which put their condition's source in the panic message.
pub(super) fn writes_tokens_as_text(name: &str) -> bool {
    is_echo(name) || matches!(name, "assert" | "debug_assert")
}

/// [`writes_tokens_as_text`] for an invocation.
pub(super) fn macro_writes_tokens_as_text(mac: &syn::Macro) -> bool {
    macro_last_segment(mac).is_some_and(|name| writes_tokens_as_text(&name))
}

/// Count top-level comma-separated arguments in a macro body.
/// Commas inside parenthesized or bracketed sub-expressions are
/// not counted as separators because `Punctuated::<Expr, _>::parse_terminated`
/// honors expression nesting. Returns 0 if the body is empty or
/// fails to parse as a comma-separated argument list.
fn count_top_level_args(tokens: &TokenStream2) -> usize {
    use syn::parse::Parser as _;
    let parser = |input: syn::parse::ParseStream| -> syn::Result<usize> {
        let punct: syn::punctuated::Punctuated<syn::Expr, syn::Token![,]> =
            syn::punctuated::Punctuated::parse_terminated(input)?;
        Ok(punct.len())
    };
    parser.parse2(tokens.clone()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    fn mac(src: proc_macro2::TokenStream) -> syn::Macro {
        syn::parse2::<syn::ExprMacro>(src).expect("parse macro").mac
    }

    #[test]
    fn explicit_litmask_macros_classify_as_skip_explicit() {
        for name in ["mask", "unmasked", "weak_mask"] {
            let ident = syn::Ident::new(name, proc_macro2::Span::call_site());
            let m = mac(quote! { #ident!("x") });
            assert_eq!(
                classify_macro(&m),
                MacroFamily::SkipExplicit,
                "{name}! must skip-explicit"
            );
        }
    }

    #[test]
    fn litmask_masking_macros_are_explicit() {
        // They mask their own literal arguments.
        for name in [
            "mask_stack",
            "mask_concat",
            "mask_env",
            "mask_option_env",
            "mask_include_str",
            "mask_include_bytes",
            "mask_file",
        ] {
            let ident = syn::Ident::new(name, proc_macro2::Span::call_site());
            assert_eq!(
                classify_macro(&mac(quote! { ::litmask::#ident!("x") })),
                MacroFamily::SkipExplicit,
                "{name}"
            );
        }
    }

    #[test]
    fn other_mask_prefixed_macros_are_not_trusted() {
        // A user's redaction helper may pass its literal through as is.
        assert_eq!(
            classify_macro(&mac(quote! { mask_email!("x") })),
            MacroFamily::UserDefined
        );
    }

    #[test]
    fn mask_format_classifies_like_format() {
        // Its arguments are ordinary expressions that may hold literals.
        assert_eq!(
            classify_macro(&mac(quote! { mask_format!("{}", x) })),
            MacroFamily::Format
        );
    }

    #[test]
    fn debug_assert_family_classifies_like_assert() {
        // A release profile can enable debug assertions, and debug
        // binaries ship too, so their literals need masking as well.
        for (src, family) in [
            (quote! { debug_assert!(x) }, MacroFamily::AssertNoMessage),
            (
                quote! { debug_assert!(x, "msg") },
                MacroFamily::AssertWithMessage { head_arity: 1 },
            ),
            (
                quote! { debug_assert_eq!(a, b) },
                MacroFamily::AssertNoMessage,
            ),
            (
                quote! { debug_assert_eq!(a, b, "msg") },
                MacroFamily::AssertWithMessage { head_arity: 2 },
            ),
            (
                quote! { debug_assert_ne!(a, b, "msg") },
                MacroFamily::AssertWithMessage { head_arity: 2 },
            ),
        ] {
            assert_eq!(classify_macro(&mac(src)), family);
        }
    }

    #[test]
    fn assert_classifies_on_arg_count() {
        // assert!(cond) → walk the operand; assert!(cond, msg) → rewrite the msg.
        assert_eq!(
            classify_macro(&mac(quote! { assert!(x) })),
            MacroFamily::AssertNoMessage
        );
        assert_eq!(
            classify_macro(&mac(quote! { assert!(x, "msg") })),
            MacroFamily::AssertWithMessage { head_arity: 1 }
        );
    }

    #[test]
    fn assert_eq_ne_route_through_head_arity_two() {
        assert_eq!(
            classify_macro(&mac(quote! { assert_eq!(a, b) })),
            MacroFamily::AssertNoMessage
        );
        assert_eq!(
            classify_macro(&mac(quote! { assert_eq!(a, b, "msg") })),
            MacroFamily::AssertWithMessage { head_arity: 2 }
        );
        assert_eq!(
            classify_macro(&mac(quote! { assert_ne!(a, b, "msg") })),
            MacroFamily::AssertWithMessage { head_arity: 2 }
        );
    }

    #[test]
    fn stdlib_rewrite_macros_carry_masked_name() {
        let cases = [
            ("include_str", "mask_include_str"),
            ("include_bytes", "mask_include_bytes"),
            ("concat", "mask_concat"),
            ("env", "mask_env"),
            ("option_env", "mask_option_env"),
            ("file", "mask_file"),
        ];
        for (stdlib, masked) in cases {
            let ident = syn::Ident::new(stdlib, proc_macro2::Span::call_site());
            let m = mac(quote! { #ident!("x") });
            assert_eq!(
                classify_macro(&m),
                MacroFamily::RewriteToMasked {
                    masked_name: masked
                },
            );
        }
    }

    #[test]
    fn qualified_paths_match_on_last_segment() {
        // std::format!, core::dbg!, ::std::panic! must classify as
        // their unqualified counterparts so users can write either form.
        assert_eq!(
            classify_macro(&mac(quote! { std::format!("x") })),
            MacroFamily::Format,
        );
        assert_eq!(
            classify_macro(&mac(quote! { core::dbg!(x) })),
            MacroFamily::Echo,
        );
        assert_eq!(
            classify_macro(&mac(quote! { ::std::panic!("boom") })),
            MacroFamily::Panic,
        );
    }

    #[test]
    fn source_echoing_macros_classify_as_echo() {
        for src in [quote! { dbg!("x") }, quote! { stringify!("x") }] {
            assert_eq!(classify_macro(&mac(src)), MacroFamily::Echo);
        }
    }

    #[test]
    fn unknown_macros_classify_as_user_defined() {
        assert_eq!(
            classify_macro(&mac(quote! { my_macro!("x") })),
            MacroFamily::UserDefined,
        );
    }
}
