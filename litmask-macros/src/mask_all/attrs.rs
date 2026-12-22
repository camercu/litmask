//! Which attribute literals under `#[mask_all]` may reach runtime output.
//!
//! The walker never rewrites attributes: an attribute value must stay a
//! literal. But a derive or attribute macro can turn attribute text
//! into runtime data, such as thiserror's `#[error("...")]` or clap's
//! `#[arg(help = "...")]`. Those literals are skips. Attributes rustc
//! consumes at compile time are not.

use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::{Attribute, Meta, Path, Token};

/// What an item's derives and attributes imply for the attributes on
/// it and inside it. The default fits an item with neither.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct AttrContext {
    /// The item, or one around it, carries `#[unmasked_attrs]`, or the
    /// type opted out of derive-swapping with `#[unmasked_derive]`: the
    /// user chose to keep its attribute text, so it is not checked.
    pub(super) exempt: bool,
    /// Its serde derives are litmask's masking ones, which mask
    /// `#[serde(rename = "...")]` text themselves.
    pub(super) serde_masked: bool,
    /// It has a derive that may read doc comments, such as clap's
    /// `Parser`, which turns them into help text.
    pub(super) docs_reach_runtime: bool,
}

/// Marker attribute that exempts one item, and everything inside it,
/// from attribute-literal checks. `#[mask_all]` strips it; outside a
/// `#[mask_all]` module the `unmasked_attrs` attribute macro is a no-op.
pub(super) const ATTRS_OPT_OUT: &str = "unmasked_attrs";

/// True when `attr` is the bare-path marker `name`, matched on the last
/// segment so `#[litmask::name]` counts too.
pub(super) fn is_marker(attr: &Attribute, name: &str) -> bool {
    matches!(attr.meta, Meta::Path(_))
        && attr
            .path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == name)
}

/// Strip the marker `name` from `attrs`, returning whether it was there.
pub(super) fn take_marker(attrs: &mut Vec<Attribute>, name: &str) -> bool {
    let before = attrs.len();
    attrs.retain(|attr| !is_marker(attr, name));
    attrs.len() != before
}

impl AttrContext {
    /// Fold in an item's own attributes: an unknown attribute macro on
    /// it, such as pyo3's `#[pyfunction]`, may read its doc comments.
    pub(super) fn with_item_attrs(mut self, attrs: &[Attribute]) -> Self {
        let mut metas = Vec::new();
        for attr in attrs {
            effective_metas(&attr.meta, &mut metas);
        }
        if metas
            .iter()
            .any(|meta| kind(meta.path()) == AttrKind::Runtime && !is_doc_blind_macro(meta.path()))
        {
            self.docs_reach_runtime = true;
        }
        self
    }

    /// Context for a struct, enum, or union after derive-swapping.
    pub(super) fn for_type(attrs: &[Attribute], opted_out: bool) -> Self {
        if opted_out {
            return Self {
                exempt: true,
                ..Self::default()
            };
        }
        let names: Vec<String> = derive_paths(attrs)
            .iter()
            .filter_map(|path| path.segments.last().map(|seg| seg.ident.to_string()))
            .collect();
        let has = |wanted: &[&str]| names.iter().any(|n| wanted.contains(&n.as_str()));
        Self {
            exempt: false,
            serde_masked: has(&["MaskSerialize", "MaskDeserialize"])
                && !has(&["Serialize", "Deserialize"]),
            docs_reach_runtime: names
                .iter()
                .any(|n| !DOC_BLIND_DERIVES.contains(&n.as_str())),
        }
    }
}

/// Derives known not to read doc comments: the standard library's,
/// serde's, and litmask's.
/// Attribute macros known not to turn doc comments into runtime data,
/// matched by their written path. Literals in their arguments are still
/// checked: `tracing::instrument(name = "..")` embeds its name.
const DOC_BLIND_ATTRIBUTE_MACROS: &[&str] = &[
    "async_trait",
    "async_trait::async_trait",
    "instrument",
    "tokio::main",
    "tokio::test",
    "tracing::instrument",
];

fn is_doc_blind_macro(path: &Path) -> bool {
    let written = path
        .segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    DOC_BLIND_ATTRIBUTE_MACROS.contains(&written.as_str())
}

const DOC_BLIND_DERIVES: &[&str] = &[
    "Debug",
    "Clone",
    "Copy",
    "PartialEq",
    "Eq",
    "Hash",
    "PartialOrd",
    "Ord",
    "Default",
    "Serialize",
    "Deserialize",
    "MaskDebug",
    "MaskSerialize",
    "MaskDeserialize",
];

/// Attributes rustc or a tool consumes at compile time. Their literals
/// do not become runtime data. Names reach crate metadata or symbol
/// tables (`export_name`, `deprecated`), like other item names.
const COMPILE_TIME: &[&str] = &[
    "allow",
    "automatically_derived",
    "bench",
    "cfg",
    "cold",
    "collapse_debuginfo",
    "coverage",
    "deny",
    "deprecated",
    "expect",
    "export_name",
    "forbid",
    "global_allocator",
    "ignore",
    "inline",
    "instruction_set",
    "link",
    "link_name",
    "link_ordinal",
    "link_section",
    "macro_export",
    "macro_use",
    "mask_all",
    "must_use",
    "no_link",
    "no_mangle",
    "non_exhaustive",
    "panic_handler",
    "path",
    "proc_macro",
    "proc_macro_attribute",
    "proc_macro_derive",
    "repr",
    "should_panic",
    "target_feature",
    "test",
    "track_caller",
    "unmasked_attrs",
    "unmasked_derive",
    "unsafe",
    "used",
    "warn",
];

/// Tool namespaces whose attributes are compile-time only.
const COMPILE_TIME_TOOLS: &[&str] = &["clippy", "diagnostic", "rustdoc", "rustfmt"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrKind {
    CompileTime,
    Doc,
    Serde,
    Derive,
    /// Unknown: a derive helper or attribute macro may turn its
    /// literals into runtime data. An unparsable `cfg_attr` lands here.
    Runtime,
}

fn kind(path: &Path) -> AttrKind {
    let Some(first) = path.segments.first().map(|seg| seg.ident.to_string()) else {
        return AttrKind::Runtime;
    };
    if path.segments.len() > 1 {
        return if COMPILE_TIME_TOOLS.contains(&first.as_str()) {
            AttrKind::CompileTime
        } else {
            AttrKind::Runtime
        };
    }
    match first.as_str() {
        "doc" => AttrKind::Doc,
        "serde" => AttrKind::Serde,
        "derive" => AttrKind::Derive,
        name if COMPILE_TIME.contains(&name) => AttrKind::CompileTime,
        _ => AttrKind::Runtime,
    }
}

/// The attributes `meta` applies: itself, or for `cfg_attr` the
/// attributes after its predicate, recursively.
fn effective_metas(meta: &Meta, out: &mut Vec<Meta>) {
    if let Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
        && let Ok(metas) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
    {
        for nested in metas.iter().skip(1) {
            effective_metas(nested, out);
        }
        return;
    }
    out.push(meta.clone());
}

fn derive_paths(attrs: &[Attribute]) -> Vec<Path> {
    let mut metas = Vec::new();
    for attr in attrs {
        effective_metas(&attr.meta, &mut metas);
    }
    metas
        .iter()
        .filter_map(|meta| match meta {
            Meta::List(list) if list.path.is_ident("derive") => list
                .parse_args_with(Punctuated::<Path, Token![,]>::parse_terminated)
                .ok(),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Spans of the string literals in `attr` that may reach runtime
/// output, given the context of the item it is on.
pub(super) fn runtime_literal_spans(attr: &Attribute, ctx: AttrContext) -> Vec<Span> {
    if ctx.exempt {
        return Vec::new();
    }
    let mut metas = Vec::new();
    effective_metas(&attr.meta, &mut metas);
    metas
        .iter()
        .filter(|meta| match kind(meta.path()) {
            AttrKind::CompileTime | AttrKind::Derive => false,
            AttrKind::Doc => ctx.docs_reach_runtime,
            AttrKind::Serde => !ctx.serde_masked,
            AttrKind::Runtime => true,
        })
        .flat_map(|meta| super::rewrite::string_literal_spans(&meta.to_token_stream()))
        .collect()
}

/// Spans of plain `Serialize` / `Deserialize` derives left after
/// derive-swapping: their impls embed the type's names as plaintext.
pub(super) fn plain_serde_derive_spans(attrs: &[Attribute]) -> Vec<Span> {
    derive_paths(attrs)
        .iter()
        .filter(|path| {
            path.segments
                .last()
                .is_some_and(|seg| seg.ident == "Serialize" || seg.ident == "Deserialize")
        })
        .map(syn::spanned::Spanned::span)
        .collect()
}

/// Which attribute groups in a macro's tokens can be left out when
/// collecting its literals.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum InertAttrs {
    /// None: the macro may do anything with its tokens.
    None,
    /// Attributes rustc consumes at compile time.
    CompileTime,
    /// Those and doc comments.
    CompileTimeAndDoc,
}

impl InertAttrs {
    pub(super) fn covers(self, path: &Path) -> bool {
        let kind = kind(path);
        match self {
            Self::None => false,
            Self::CompileTime => kind == AttrKind::CompileTime,
            Self::CompileTimeAndDoc => matches!(kind, AttrKind::CompileTime | AttrKind::Doc),
        }
    }
}

/// The inert attributes of an item-position macro named `name`. Only
/// macros with known semantics get any: `thread_local!` emits statics
/// with their attributes as written, and a `macro_rules!` definition's
/// body becomes items whose attributes rustc consumes, unless the body
/// also carries a derive or attribute that may read its doc comments.
/// Any other macro may reinterpret an attribute's literal.
pub(super) fn inert_attrs_for_item_macro(name: &str, tokens: &TokenStream2) -> InertAttrs {
    match name {
        "macro_rules" if tokens_may_read_docs(tokens) => InertAttrs::CompileTime,
        "thread_local" | "macro_rules" => InertAttrs::CompileTimeAndDoc,
        _ => InertAttrs::None,
    }
}

/// Whether `tokens` hold an attribute that may turn doc comments into
/// runtime data: a derive outside [`DOC_BLIND_DERIVES`] or an unknown
/// attribute.
fn tokens_may_read_docs(tokens: &TokenStream2) -> bool {
    use proc_macro2::{Delimiter, TokenTree};
    let mut after_pound = false;
    for tt in tokens.clone() {
        let attribute_group = after_pound;
        after_pound = matches!(&tt, TokenTree::Punct(p) if p.as_char() == '#')
            || (after_pound && matches!(&tt, TokenTree::Punct(p) if p.as_char() == '!'));
        let TokenTree::Group(group) = tt else {
            continue;
        };
        if attribute_group && group.delimiter() == Delimiter::Bracket {
            // An attribute that does not parse, such as a `$a` fragment,
            // may be any derive.
            let Ok(meta) = syn::parse2::<Meta>(group.stream()) else {
                return true;
            };
            let mut metas = Vec::new();
            effective_metas(&meta, &mut metas);
            if metas.iter().any(meta_may_read_docs) {
                return true;
            }
        } else if tokens_may_read_docs(&group.stream()) {
            return true;
        }
    }
    false
}

fn meta_may_read_docs(meta: &Meta) -> bool {
    match kind(meta.path()) {
        AttrKind::Runtime => true,
        AttrKind::Derive => match meta {
            Meta::List(list) => list
                .parse_args_with(Punctuated::<Path, Token![,]>::parse_terminated)
                .map_or(true, |paths| {
                    paths.iter().any(|path| {
                        path.segments.last().is_none_or(|seg| {
                            !DOC_BLIND_DERIVES.contains(&seg.ident.to_string().as_str())
                        })
                    })
                }),
            _ => true,
        },
        AttrKind::CompileTime | AttrKind::Doc | AttrKind::Serde => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    fn attrs(mut src: proc_macro2::TokenStream) -> Vec<Attribute> {
        src.extend(quote! { struct S; });
        let item: syn::DeriveInput = syn::parse2(src).expect("parses");
        item.attrs
    }

    fn flagged(src: proc_macro2::TokenStream, ctx: AttrContext) -> usize {
        attrs(src)
            .iter()
            .map(|a| runtime_literal_spans(a, ctx).len())
            .sum()
    }

    #[test]
    fn compile_time_attributes_are_not_flagged() {
        let src = quote! {
            #[cfg(feature = "x")]
            #[allow(dead_code, reason = "r")]
            #[must_use = "m"]
            #[deprecated(note = "d")]
            #[repr(C)]
            #[unsafe(export_name = "e")]
            #[diagnostic::on_unimplemented(message = "u")]
            #[rustfmt::skip]
            #[should_panic(expected = "p")]
            #[derive(Debug)]
        };
        assert_eq!(flagged(src, AttrContext::default()), 0);
    }

    #[test]
    fn runtime_attribute_literals_are_flagged() {
        let src = quote! {
            #[error("e {0}")]
            #[arg(help = "h", long = "l")]
            #[tracing::instrument(name = "i")]
        };
        assert_eq!(flagged(src, AttrContext::default()), 4);
    }

    #[test]
    fn cfg_attr_is_checked_by_its_attributes() {
        let src = quote! {
            #[cfg_attr(feature = "x", error("e"), allow(dead_code))]
            #[cfg_attr(unix, cfg_attr(test, must_use = "m"))]
        };
        assert_eq!(flagged(src, AttrContext::default()), 1);
    }

    #[test]
    fn doc_and_serde_depend_on_the_type() {
        let src = quote! { #[doc = "d"] #[serde(rename = "r")] };
        let plain = AttrContext::default();
        assert_eq!(
            flagged(src.clone(), plain),
            1,
            "serde without masked derives"
        );
        let masked = AttrContext {
            serde_masked: true,
            ..plain
        };
        assert_eq!(flagged(src.clone(), masked), 0);
        let docs = AttrContext {
            serde_masked: true,
            docs_reach_runtime: true,
            ..plain
        };
        assert_eq!(flagged(src.clone(), docs), 1, "doc read by a derive");
        let exempt = AttrContext {
            exempt: true,
            ..docs
        };
        assert_eq!(flagged(quote! { #[error("e")] #[doc = "d"] }, exempt), 0);
    }

    #[test]
    fn type_context_follows_its_derives() {
        let ctx = |src| AttrContext::for_type(&attrs(src), false);
        assert_eq!(
            ctx(quote! { #[derive(Clone, ::litmask::MaskDebug, serde::Serialize)] }),
            AttrContext::default()
        );
        assert_eq!(
            ctx(quote! { #[derive(::litmask::MaskSerialize, ::litmask::MaskDeserialize)] }),
            AttrContext {
                serde_masked: true,
                ..AttrContext::default()
            }
        );
        assert_eq!(
            ctx(quote! { #[cfg_attr(unix, derive(clap::Parser))] }),
            AttrContext {
                docs_reach_runtime: true,
                ..AttrContext::default()
            }
        );
        assert_eq!(
            ctx(quote! { #[derive(::litmask::MaskSerialize, Deserialize)] }),
            AttrContext::default(),
            "a plain serde derive leaves serde attributes unmasked"
        );
        assert!(AttrContext::for_type(&[], true).exempt);
    }

    #[test]
    fn plain_serde_derives_are_found() {
        let found = |src| plain_serde_derive_spans(&attrs(src)).len();
        assert_eq!(
            found(quote! { #[derive(Debug, serde::Serialize, Deserialize)] }),
            2
        );
        assert_eq!(found(quote! { #[cfg_attr(unix, derive(Serialize))] }), 1);
        assert_eq!(found(quote! { #[derive(::litmask::MaskSerialize)] }), 0);
    }

    #[test]
    fn item_macro_inert_attributes() {
        let none = quote!();
        assert_eq!(
            inert_attrs_for_item_macro("thread_local", &none),
            InertAttrs::CompileTimeAndDoc
        );
        assert_eq!(
            inert_attrs_for_item_macro(
                "macro_rules",
                &quote!({
                    #[doc = "d"]
                    #[derive(Debug)]
                    struct S;
                })
            ),
            InertAttrs::CompileTimeAndDoc
        );
        for body in [
            quote!({
                #[derive(clap::Parser)]
                struct S;
            }),
            quote!({
                #[cfg_attr(unix, derive(Parser))]
                struct S;
            }),
            quote!({
                #[pyfunction]
                fn f() {}
            }),
        ] {
            assert_eq!(
                inert_attrs_for_item_macro("macro_rules", &body),
                InertAttrs::CompileTime,
                "{body}"
            );
        }
        assert_eq!(inert_attrs_for_item_macro("leaky", &none), InertAttrs::None);
        let path = |src| syn::parse2::<Path>(src).unwrap();
        assert!(InertAttrs::CompileTime.covers(&path(quote!(rustfmt::skip))));
        assert!(!InertAttrs::CompileTime.covers(&path(quote!(doc))));
        assert!(InertAttrs::CompileTimeAndDoc.covers(&path(quote!(doc))));
        assert!(!InertAttrs::CompileTimeAndDoc.covers(&path(quote!(error))));
        assert!(!InertAttrs::None.covers(&path(quote!(cfg))));
    }
}
