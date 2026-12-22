//! Which attribute literals under `#[mask_all]` may reach runtime output.
//!
//! The walker never rewrites attributes: an attribute value must stay a
//! literal. But a derive or attribute macro can turn attribute text
//! into runtime data, such as thiserror's `#[error("...")]` or clap's
//! `#[arg(help = "...")]`. Those literals are skips. Attributes rustc
//! consumes at compile time are not.

use proc_macro2::Span;
use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::{Attribute, Meta, Path, Token};

use super::names;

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
    /// It, or an item around it, has a derive or attribute macro litmask
    /// does not know, which may read its attributes: clap's `Parser`
    /// turns doc comments into help text, and a schema derive reads
    /// `#[serde(rename = "...")]`.
    pub(super) unknown_reader: bool,
}

/// Marker attribute that exempts one item, and everything inside it,
/// from attribute-literal checks. `#[mask_all]` strips it; outside a
/// `#[mask_all]` module the `unmasked_attrs` attribute macro is a no-op.
pub(super) const ATTRS_OPT_OUT: &str = "unmasked_attrs";

/// True when `attr` is the bare-path marker `name`, matched on the last
/// segment so `#[litmask::name]` counts too.
pub(super) fn is_marker(attr: &Attribute, name: &str) -> bool {
    matches!(attr.meta, Meta::Path(_)) && names::last_name(attr.path()).is_some_and(|n| n == name)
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
            self.unknown_reader = true;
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
        let paths = derive_paths(attrs);
        // A known derive counts only bare or from the crate defining it.
        let known = |path: &Path, wanted: &[&str], crates: &[&str]| {
            names::from_crates(path, crates)
                && names::last_name(path).is_some_and(|n| wanted.contains(&n.as_str()))
        };
        let has_masked_serde = paths
            .iter()
            .any(|p| known(p, &["MaskSerialize", "MaskDeserialize"], &["litmask"]));
        let has_plain_serde = paths
            .iter()
            .any(|p| names::last_name(p).is_some_and(|n| n == "Serialize" || n == "Deserialize"));
        Self {
            exempt: false,
            serde_masked: has_masked_serde && !has_plain_serde,
            unknown_reader: paths.iter().any(|p| {
                !known(
                    p,
                    DOC_BLIND_DERIVES,
                    &["std", "core", "alloc", "serde", "litmask"],
                )
            }),
        }
    }
}

/// Attribute macros known not to turn doc comments or serde attributes
/// into runtime data,
/// matched by their full written path: a bare name may be an alias of
/// any macro. Literals in their arguments are still checked:
/// `tracing::instrument(name = "..")` embeds its name.
const DOC_BLIND_ATTRIBUTE_MACROS: &[&str] = &[
    "async_trait::async_trait",
    "tokio::main",
    "tokio::test",
    "tracing::instrument",
];

fn is_doc_blind_macro(path: &Path) -> bool {
    let written = path
        .segments
        .iter()
        .map(|seg| names::name(&seg.ident))
        .collect::<Vec<_>>()
        .join("::");
    DOC_BLIND_ATTRIBUTE_MACROS.contains(&written.as_str())
}

/// Derives known not to read doc comments: the standard library's,
/// serde's, and litmask's.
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
    let Some(first) = path.segments.first().map(|seg| names::name(&seg.ident)) else {
        return AttrKind::Runtime;
    };
    if names::is_builtin(path, "derive") {
        return AttrKind::Derive;
    }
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
        && names::is_builtin(&list.path, "cfg_attr")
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
            Meta::List(list) if names::is_builtin(&list.path, "derive") => list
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
            AttrKind::Doc => ctx.unknown_reader,
            AttrKind::Serde => !ctx.serde_masked || ctx.unknown_reader,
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
            names::last_name(path).is_some_and(|n| n == "Serialize" || n == "Deserialize")
        })
        .map(syn::spanned::Spanned::span)
        .collect()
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
            unknown_reader: true,
            ..plain
        };
        assert_eq!(
            flagged(src.clone(), docs),
            2,
            "doc and serde text read by an unknown derive"
        );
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
                unknown_reader: true,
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
}
