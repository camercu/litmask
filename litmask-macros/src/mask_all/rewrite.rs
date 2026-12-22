//! The rewrite mechanics for `#[mask_all]`: pure token transforms that
//! turn a recognized macro invocation or a bare literal into its masked
//! form. These carry no walker state — the [`super::MaskAllWalker`]
//! decides *when* to rewrite (context, skip tracking); this module
//! decides *how*.

use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};

use syn::{Expr, ExprLit, Lit};

/// Build the rewritten expression for a macro whose template parsed as
/// a `LitStr`. `shape` controls the outer form:
/// - `RewriteShape::Replace`: the entire invocation becomes a single
///   `mask_format!(...)` call (used for `format!`).
/// - `RewriteShape::Wrap`: the invocation becomes a block that binds
///   the masked string and calls the original macro with the head
///   positions followed by `"{}", __s` (used for output / write /
///   panic / assert).
pub(super) fn build_rewrite(
    em: &syn::ExprMacro,
    head_and_rest: HeadAndTemplate,
    shape: RewriteShape,
) -> Expr {
    let HeadAndTemplate {
        heads,
        template,
        args,
    } = head_and_rest;
    let template_and_args = quote! { #template #(, #args)* };
    // The path as written: `::core::panic!` must stay core's.
    let macro_path = &em.mac.path;
    match shape {
        RewriteShape::Replace => syn::parse_quote! {
            ::litmask::mask_format!(#template_and_args)
        },
        // The masked message stays a message argument, so the macro
        // still evaluates it lazily (an assert only on failure) and
        // after its head (the `write!` writer).
        RewriteShape::Wrap => syn::parse_quote! {
            #macro_path!(#(#heads,)* "{}", ::litmask::mask_format!(#template_and_args))
        },
    }
}

#[derive(Clone, Copy)]
pub(super) enum RewriteShape {
    /// Replace the entire invocation with a `mask_format!(...)` call.
    Replace,
    /// Wrap as `<macro>!(<head>, "{}", mask_format!(...))`.
    Wrap,
}

pub(super) struct HeadAndTemplate {
    /// The args before the template: the writer of `write!`, the
    /// condition or operands of an assert. Empty when the template is
    /// the first argument (`format!`, `println!`, `panic!`).
    heads: Vec<Expr>,
    template: syn::LitStr,
    /// Format args after the template; `name = value` parses as an
    /// assignment expression.
    args: Vec<Expr>,
}

impl HeadAndTemplate {
    /// Every expression the invocation evaluates. The walker visits
    /// them like any other expression: a macro body is opaque tokens to
    /// `syn`, so literals here would otherwise stay unmasked.
    pub(super) fn exprs_mut(&mut self) -> impl Iterator<Item = &mut Expr> {
        self.heads.iter_mut().chain(self.args.iter_mut())
    }
}

/// Outcome of classifying a "head, template, args..." macro body. The
/// three variants are mutually exclusive and cover every shape
/// `rewrite_or_warn` must distinguish.
pub(super) enum TemplateParse {
    /// The arg at index `head_arity` is a `LitStr`. Carries the head
    /// tokens and template-and-args tail, ready for [`build_rewrite`].
    Literal(HeadAndTemplate),
    /// A template arg is present at the expected position but is not a
    /// string literal (e.g. `format!(concat!(...), ...)` or
    /// `assert!(cond, my_err)`). Warned per §2.3.2.2–§2.3.2.4.
    NonLiteral,
    /// Empty body (`panic!()`), too few args, or a malformed body
    /// without a string literal. Nothing the walker could have masked;
    /// left untouched with no warning so rustc surfaces any genuine
    /// error from the original invocation.
    Absent,
    /// The head args with no template after them: `writeln!(w)` or
    /// `writeln!(w,)`. The heads still run, so the walker masks them.
    HeadsOnly(Vec<Expr>),
}

/// Classify a macro body as `head_args[..head_arity], template, rest`
/// in a single parse pass. Walking the body once answers the three
/// questions `rewrite_or_warn` needs — rewritable literal template,
/// warnable non-literal template, or nothing maskable — without
/// re-parsing the same token stream twice.
pub(super) fn classify_template(tokens: &TokenStream2, head_arity: usize) -> TemplateParse {
    use syn::parse::Parser as _;
    let parser = move |input: syn::parse::ParseStream| -> syn::Result<TemplateParse> {
        let mut heads: Vec<Expr> = Vec::with_capacity(head_arity);
        for _ in 0..head_arity {
            heads.push(input.parse()?);
            if input.is_empty() {
                break;
            }
            input.parse::<syn::Token![,]>()?;
        }
        // No template arg at all (`panic!()`, `writeln!(w)`).
        if input.is_empty() {
            return Ok(if heads.is_empty() {
                TemplateParse::Absent
            } else {
                TemplateParse::HeadsOnly(heads)
            });
        }
        // Peek the template position: a non-`LitStr` here is the
        // warnable case, not a parse error. Drain the rest so the
        // outer `parse2` sees a fully-consumed stream (an early
        // return with tokens left would surface as a parse error
        // and misclassify as `Absent`).
        if input.fork().parse::<syn::LitStr>().is_err() {
            let _rest: TokenStream2 = input.parse()?;
            return Ok(TemplateParse::NonLiteral);
        }
        let template: syn::LitStr = input.parse()?;
        let args = if input.is_empty() {
            Vec::new()
        } else {
            input.parse::<syn::Token![,]>()?;
            syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated(input)?
                .into_iter()
                .collect()
        };
        Ok(TemplateParse::Literal(HeadAndTemplate {
            heads,
            template,
            args,
        }))
    };
    // A parse error means too few head args, a malformed body, or a
    // body this parse does not model, such as the 2015/2018-edition
    // `panic!("s".to_string())`. With a string literal in it, the
    // literal would pass through unmasked, so it is a skip.
    parser.parse2(tokens.clone()).unwrap_or_else(|_| {
        if string_literal_spans(tokens).is_empty() {
            TemplateParse::Absent
        } else {
            TemplateParse::NonLiteral
        }
    })
}

/// Replace the macro path of `em` with `::litmask::<masked_name>`,
/// preserving its argument tokens. Used by the `RewriteToMasked`
/// family to swap stdlib compile-time macros (`include_str!`,
/// `concat!`, `env!`, etc.) for their dedicated litmask
/// counterparts.
pub(super) fn rewrite_to_masked(em: &syn::ExprMacro, masked_name: &str) -> Expr {
    let masked_ident = format_ident!("{masked_name}");
    let path: syn::Path = syn::parse_quote! { ::litmask::#masked_ident };
    Expr::Macro(syn::ExprMacro {
        attrs: em.attrs.clone(),
        mac: syn::Macro {
            path,
            bang_token: em.mac.bang_token,
            delimiter: em.mac.delimiter.clone(),
            tokens: em.mac.tokens.clone(),
        },
    })
}

/// Return `Some(mask!(literal))` if `expr` is a bare string / byte
/// string / C string literal expression; otherwise `None`. Numeric,
/// boolean, char, and other literal kinds are out of scope and
/// produce neither a rewrite nor a warning.
pub(super) fn maybe_rewrite_string_literal(expr: &Expr) -> Option<Expr> {
    let Expr::Lit(ExprLit { lit, .. }) = expr else {
        return None;
    };
    let tokens: TokenStream2 = match lit {
        Lit::Str(s) => quote! { ::litmask::mask!(#s) },
        Lit::ByteStr(s) => quote! { ::litmask::mask!(#s) },
        Lit::CStr(s) => quote! { ::litmask::mask!(#s) },
        _ => return None,
    };
    Some(syn::parse2(tokens).expect("emitted mask!(literal) parses as Expr"))
}

/// Collect the spans of every string-shaped literal token-tree in
/// `tokens`, recursing into groups (parens / brackets / braces).
/// Used to emit one `UnrecognizedMacro` skip per string literal
/// argument to a user-defined macro, each carrying the literal's
/// own source location.
///
/// Each `TokenTree::Literal` is routed through `syn::parse2::<Lit>`
/// so raw forms (`r"..."`, `br"..."`, `cr"..."`) classify uniformly
/// with their quoted counterparts. The literal's own span is
/// preserved through the parse so the resulting [`super::SkipRecord`]
/// points at the literal, not at the macro path.
pub(super) fn string_literal_spans(tokens: &TokenStream2) -> Vec<proc_macro2::Span> {
    let mut out = Vec::new();
    collect_string_literal_spans(tokens, false, &mut out);
    out
}

/// [`string_literal_spans`] for a macro the user marked
/// `#[unmasked_attrs]`: literals in its attribute groups are left out.
pub(super) fn literal_spans_outside_attributes(tokens: &TokenStream2) -> Vec<proc_macro2::Span> {
    let mut out = Vec::new();
    collect_string_literal_spans(tokens, true, &mut out);
    out
}

/// Every string-shaped literal token, `mask!` arguments included: a
/// macro the walker does not evaluate may echo its tokens as text.
/// With `skip_attributes`, literals in attribute groups (`#[name ..]`,
/// `#![name ..]`) are left out at any depth, except inside a macro that
/// writes its tokens as text, such as `stringify!` or `assert!`.
fn collect_string_literal_spans(
    tokens: &TokenStream2,
    skip_attributes: bool,
    out: &mut Vec<proc_macro2::Span>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let is_bang = |tt: &TokenTree| matches!(tt, TokenTree::Punct(p) if p.as_char() == '!');
    let mut after_pound = false;
    let mut after_hash = false;
    let mut after_echo_name = false;
    let mut echo_call = false;
    for tt in tokens.clone() {
        let attribute_group = after_pound;
        let echo_group = echo_call;
        echo_call = after_echo_name && is_bang(&tt);
        after_echo_name = matches!(&tt, TokenTree::Ident(i)
            if super::classify::writes_tokens_as_text(&super::names::name(i)));
        // `#[` or `#![`, not `#!![`.
        let prev_hash = after_hash;
        after_hash = matches!(&tt, TokenTree::Punct(p) if p.as_char() == '#');
        after_pound = after_hash || (prev_hash && is_bang(&tt));
        match tt {
            TokenTree::Literal(lit) => {
                let span = lit.span();
                let ts = TokenStream2::from(TokenTree::Literal(lit));
                if let Ok(parsed) = syn::parse2::<Lit>(ts)
                    && matches!(parsed, Lit::Str(_) | Lit::ByteStr(_) | Lit::CStr(_))
                {
                    out.push(span);
                }
            }
            TokenTree::Group(g) => {
                let attribute = attribute_group
                    && g.delimiter() == Delimiter::Bracket
                    && matches!(g.stream().into_iter().next(), Some(TokenTree::Ident(_)));
                if !(skip_attributes && attribute) {
                    collect_string_literal_spans(&g.stream(), skip_attributes && !echo_group, out);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    #[test]
    fn maybe_rewrite_masks_only_string_shaped_literals() {
        // str / byte-str / c-str rewrite to a `mask!` call; other literal
        // kinds and non-literals do not.
        for src in [quote!("s"), quote!(b"s"), quote!(c"s")] {
            let expr: Expr = syn::parse2(src.clone()).expect("literal expr");
            let rewritten = maybe_rewrite_string_literal(&expr)
                .unwrap_or_else(|| panic!("{src} should rewrite"));
            assert!(
                quote!(#rewritten).to_string().contains("mask !"),
                "rewrite wraps in mask!: {src}"
            );
        }
        assert!(maybe_rewrite_string_literal(&parse_quote!(42)).is_none());
        assert!(maybe_rewrite_string_literal(&parse_quote!(true)).is_none());
        assert!(maybe_rewrite_string_literal(&parse_quote!('c')).is_none());
        // A non-literal expression is never rewritten.
        assert!(maybe_rewrite_string_literal(&parse_quote!(foo())).is_none());
    }

    #[test]
    fn string_literal_spans_finds_string_literals_including_nested_groups() {
        // Two string literals among mixed args; numbers/idents are ignored.
        assert_eq!(string_literal_spans(&quote!("a", 1, "b", foo)).len(), 2);
        assert_eq!(string_literal_spans(&quote!(1, 2, 3)).len(), 0);
        // Recurses into parens / brackets / braces (kills the Group arm).
        assert_eq!(
            string_literal_spans(&quote!(("x"), ["y"], { "z" })).len(),
            3
        );
        // Raw and byte/c string forms classify as string-shaped too.
        assert_eq!(
            string_literal_spans(&quote!(r"raw", b"bytes", c"cstr")).len(),
            3
        );
    }
}
