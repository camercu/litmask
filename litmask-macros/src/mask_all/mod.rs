//! `#[mask_all]` proc-macro attribute: walks the AST of an attributed
//! module and rewrites string-shaped literals into the appropriate
//! `mask!` / `mask_format!` form so that the plaintext never lands in the
//! compiled binary.
//!
//! The walker tracks a small context bitset that gates rewriting:
//!
//! - Inside a pattern (match arm, `if let`, `while let`): skip.
//! - Inside a `const` / `static` initializer: skip — `mask!()`
//!   returns a runtime `String` and cannot be evaluated at compile
//!   time.
//! - Inside attribute arguments: never rewritten. `syn` parses a
//!   `#[name = value]` value as an expression, so the walker skips
//!   attributes explicitly.
//! - Inside `mask!` / `unmasked!` / `weak_mask!`: skip; the user has
//!   already made an explicit choice. `mask_format!` arguments are
//!   walked like `format!`'s.
//! - Inside `dbg!` / `stringify!`: skip with a warning; they emit the
//!   literal's source text, which masking cannot hide.
//! - Inside a recognized macro's writer, assert operands, or format
//!   arguments: walked like any expression. `syn` sees a macro body as
//!   opaque tokens, so these are parsed and visited explicitly.
//!
//! Every skip that prevents a literal from being masked emits a
//! ghost-deprecation warning so the user can grep cargo's output for
//! unintentional plaintext exposure.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::spanned::Spanned;
use syn::visit_mut::{self, VisitMut};
use syn::{Expr, Item, ItemConst, ItemStatic, Lit, Pat, Stmt, parse_macro_input};

use crate::common::{FailTag, compile_error};

mod attrs;
mod classify;
mod derives;
mod names;
mod rewrite;
mod skip;

use attrs::AttrContext;
use classify::{MacroFamily, classify_macro};
use rewrite::{
    RewriteShape, TemplateParse, build_rewrite, classify_template, maybe_rewrite_string_literal,
    rewrite_to_masked, string_literal_spans,
};
use skip::{SkipReason, SkipRecord};

const MACRO_NAME: &str = "mask_all";

/// Implementation of the `#[proc_macro_attribute] mask_all` entry
/// point. The attribute applies only to module items; other targets
/// produce a typed compile error naming the constraint.
///
/// Attribute argument grammar: `#[mask_all]` (empty) or
/// `#[mask_all(strict)]`. Strict mode (§2.3.3.1) upgrades the
/// ghost-deprecation skip warnings to hard `compile_error!` items so
/// every unmasked literal forces an explicit `unmasked!()` opt-out.
pub(crate) fn expand(attr: TokenStream, item: TokenStream) -> TokenStream {
    let strict = match parse_attr_strict(attr.into()) {
        Ok(s) => s,
        Err(err) => return err.to_compile_error().into(),
    };
    let parsed = parse_macro_input!(item as Item);
    let Item::Mod(mut module) = parsed else {
        return compile_error(
            parsed.span(),
            MACRO_NAME,
            FailTag::InvalidArg,
            "applies only to module items (e.g. `#[mask_all] mod foo { ... }`)",
        )
        .to_compile_error()
        .into();
    };
    process_module(
        &mut module,
        Run { strict, emit: true },
        AttrContext::default(),
    );
    quote! { #module }.into()
}

/// Parse the attribute argument list. Accepts an empty arg list or
/// the bare `strict` keyword; any other token shape yields a typed
/// compile error so the user sees a specific diagnostic instead of
/// silent acceptance of an unknown flag.
fn parse_attr_strict(attr: TokenStream2) -> syn::Result<bool> {
    use syn::parse::Parser as _;
    let parser = |input: syn::parse::ParseStream| -> syn::Result<bool> {
        if input.is_empty() {
            return Ok(false);
        }
        let ident: syn::Ident = input.parse()?;
        if ident == "strict" && input.is_empty() {
            return Ok(true);
        }
        Err(compile_error(
            ident.span(),
            MACRO_NAME,
            FailTag::InvalidArg,
            "only `strict` is supported (e.g. `#[mask_all(strict)]`)",
        ))
    };
    parser.parse2(attr)
}

/// Settings shared by every module of one `#[mask_all]` expansion.
#[derive(Clone, Copy, Default)]
struct Run {
    /// `#[mask_all(strict)]` (§2.3.3.1): every skip becomes a hard
    /// `compile_error!` instead of a ghost-deprecation warning.
    strict: bool,
    /// Append each module's diagnostic items to it. Unit tests turn
    /// this off: rendering a skip resolves its span through
    /// `proc_macro::Span`, which panics outside a proc-macro call.
    emit: bool,
}

/// Walk and rewrite one module's items with a fresh `MaskAllWalker`,
/// then, with [`Run::emit`], append that module's diagnostic items
/// (deprecation anchors or `compile_error!` calls under strict) to its
/// own item list. Each nested module gets its own walker and its own
/// skip anchor namespace; pooling all skips at the outer module would
/// shift diagnostic paths up one level for every nested literal. The
/// strict flag applies to every descendant module.
///
/// Returns every skip in `m` and its descendant modules, in walk
/// order. `inherited`: the attribute context of the item `m` is, or
/// the default for the module `#[mask_all]` is applied to.
///
/// The module's own attributes are checked here. A module without
/// content cannot reach this point, since rustc rejects `mod foo;` in
/// proc-macro input.
fn process_module(m: &mut syn::ItemMod, run: Run, inherited: AttrContext) -> Vec<SkipRecord> {
    let mut ctx = inherited;
    ctx.exempt |= attrs::take_marker(&mut m.attrs, attrs::ATTRS_OPT_OUT);
    let ctx = ctx.with_item_attrs(&m.attrs);
    let Some((_, items)) = m.content.as_mut() else {
        return Vec::new();
    };
    let mut walker = MaskAllWalker::for_module(run, ctx);
    for attr in &mut m.attrs {
        walker.visit_attribute_mut(attr);
    }
    for item in items.iter_mut() {
        walker.visit_item_mut(item);
    }
    if run.emit {
        items.extend(skip::diagnostic_items(&walker.skipped, run.strict));
    }
    walker.skipped.append(&mut walker.nested_skips);
    walker.skipped
}

/// The attributes of an item that can carry them.
fn item_attrs_mut(item: &mut Item) -> Option<&mut Vec<syn::Attribute>> {
    match item {
        Item::Const(i) => Some(&mut i.attrs),
        Item::Enum(i) => Some(&mut i.attrs),
        Item::ExternCrate(i) => Some(&mut i.attrs),
        Item::Fn(i) => Some(&mut i.attrs),
        Item::ForeignMod(i) => Some(&mut i.attrs),
        Item::Impl(i) => Some(&mut i.attrs),
        Item::Macro(i) => Some(&mut i.attrs),
        Item::Mod(i) => Some(&mut i.attrs),
        Item::Static(i) => Some(&mut i.attrs),
        Item::Struct(i) => Some(&mut i.attrs),
        Item::Trait(i) => Some(&mut i.attrs),
        Item::TraitAlias(i) => Some(&mut i.attrs),
        Item::Type(i) => Some(&mut i.attrs),
        Item::Union(i) => Some(&mut i.attrs),
        Item::Use(i) => Some(&mut i.attrs),
        _ => None,
    }
}

/// Context for an impl or trait member: its container's, with the
/// member's own marker and attributes folded in.
fn member_context(outer: AttrContext, attrs: Option<&mut Vec<syn::Attribute>>) -> AttrContext {
    let mut ctx = AttrContext {
        serde_masked: false,
        ..outer
    };
    if let Some(attrs) = attrs {
        ctx.exempt |= attrs::take_marker(attrs, attrs::ATTRS_OPT_OUT);
        ctx = ctx.with_item_attrs(attrs);
    }
    ctx
}

/// AST walker that rewrites eligible literal expressions to
/// `mask!(literal)`. Each `*_depth` field is bumped on entry to a
/// skip context and decremented on exit. Counters rather than
/// booleans handle nested cases (e.g., `dbg!(mask!(...))` — outer
/// `dbg!` already suppresses, inner `mask!` independently suppresses)
/// without re-entering rewrite mode in the middle.
// Field names share the `_depth` suffix by intent: each is a
// stack-depth counter for the same nesting model. Clippy's
// `struct_field_names` heuristic flags this as a "same postfix"
// smell; the suffix is load-bearing here for naming consistency.
#[allow(clippy::struct_field_names)]
#[derive(Default)]
struct MaskAllWalker {
    /// Depth inside a `SkipExplicit` (`mask!` /
    /// `unmasked!` / `weak_mask!`) or `SkipDiagnostic`
    /// (`compile_error!` / `cfg!` / `line!` / `column!` /
    /// `module_path!`) macro. Children inside these
    /// are not rewritten.
    skip_macro_depth: usize,
    /// Depth inside a `const` initializer expression.
    const_depth: usize,
    /// Depth inside a `static` initializer expression.
    static_depth: usize,
    /// Depth inside a `Pat` (match arm pattern, `if let`,
    /// `while let`, `let` LHS pattern).
    pattern_depth: usize,
    /// Depth inside an expression a recognized macro evaluates (an
    /// assert operand, a format argument), outside any nested block,
    /// match arm, or closure. A literal there becomes `&*mask!(..)`: the temporary
    /// lives to the end of the macro's statement, and the borrow keeps
    /// the literal's `&str` / `&[u8]` / `&CStr` shape for comparisons
    /// and patterns such as `starts_with`.
    operand_depth: usize,
    /// What the enclosing type's derives imply for attribute literals.
    attr_ctx: AttrContext,
    run: Run,
    /// Skip reasons collected for each literal the walker passed
    /// over without rewriting. Translated to ghost-deprecation
    /// items (or `compile_error!` items under `strict`) in
    /// [`skip::diagnostic_items`] after the walk completes.
    skipped: Vec<SkipRecord>,
    /// Skips in nested modules, emitted there (see [`process_module`]).
    nested_skips: Vec<SkipRecord>,
}

impl MaskAllWalker {
    fn visit_const_expr(&mut self, expr: &mut Expr) {
        self.in_const_if(true, |w| w.visit_expr_mut(expr));
    }

    fn in_const_if(&mut self, is_const: bool, visit: impl FnOnce(&mut Self)) {
        self.const_depth += usize::from(is_const);
        visit(self);
        self.const_depth -= usize::from(is_const);
    }

    fn take_context_depths(&mut self) -> [usize; 4] {
        [
            std::mem::take(&mut self.const_depth),
            std::mem::take(&mut self.static_depth),
            std::mem::take(&mut self.pattern_depth),
            std::mem::take(&mut self.operand_depth),
        ]
    }

    fn restore_context_depths(&mut self, depths: [usize; 4]) {
        [
            self.const_depth,
            self.static_depth,
            self.pattern_depth,
            self.operand_depth,
        ] = depths;
    }

    /// A walker for one module's items under the module's context.
    fn for_module(run: Run, attr_ctx: AttrContext) -> Self {
        Self {
            attr_ctx,
            run,
            ..Self::default()
        }
    }

    /// True when the walker is in a position where emitting a
    /// `SkipReason` warning is meaningful: outside skip-list macros
    /// and outside any pattern / const / static context that would
    /// have its own dedicated reason.
    fn in_warnable_context(&self) -> bool {
        self.skip_macro_depth == 0 && self.current_skip_reason().is_none()
    }

    /// Current skip reason for warning emission. Returns `None` when
    /// no skip-context is active. The priority order (pattern →
    /// const → static) is most-local-context-first: when a pattern
    /// literal appears inside a `const` initializer, the pattern
    /// position is the proximate cause and gives the more useful
    /// warning.
    fn current_skip_reason(&self) -> Option<SkipReason> {
        if self.pattern_depth > 0 {
            Some(SkipReason::PatternPosition)
        } else if self.const_depth > 0 {
            Some(SkipReason::ConstInitializer)
        } else if self.static_depth > 0 {
            Some(SkipReason::StaticInitializer)
        } else {
            None
        }
    }

    /// Record a skip for each string literal in `mac`, a macro no
    /// rewrite reaches. `syn` sees a macro body as opaque tokens, so
    /// without this its literals would pass through unmasked and unflagged.
    fn record_macro_literals(&mut self, mac: &syn::Macro, reason: SkipReason) {
        self.record_literals(mac, reason, self.attr_ctx.exempt);
    }

    /// Record a skip for each literal in `mac`'s tokens, leaving out
    /// attribute groups with `skip_attributes`, unless `mac` is one
    /// whose literals the user already chose how to treat. None are left
    /// out of a macro that writes its tokens as text, such as `assert!`.
    fn record_literals(&mut self, mac: &syn::Macro, reason: SkipReason, skip_attributes: bool) {
        let family = classify_macro(mac);
        if matches!(
            family,
            MacroFamily::SkipExplicit | MacroFamily::SkipDiagnostic
        ) {
            return;
        }
        let spans = if skip_attributes && !classify::macro_writes_tokens_as_text(mac) {
            rewrite::literal_spans_outside_attributes(&mac.tokens)
        } else {
            string_literal_spans(&mac.tokens)
        };
        for lit_span in spans {
            self.skipped.push(SkipRecord::from_span(reason, lit_span));
        }
    }

    fn visit_operand(&mut self, expr: &mut Expr) {
        self.operand_depth += 1;
        self.visit_expr_mut(expr);
        self.operand_depth -= 1;
    }

    /// [`Self::record_macro_literals`] for a macro in item position.
    /// Where an attribute in its tokens ends up is unknown, so its
    /// literals count too, unless the item is marked `#[unmasked_attrs]`.
    fn record_item_macro_literals(&mut self, mac: &syn::Macro) {
        self.record_literals(mac, SkipReason::UnrecognizedMacro, self.attr_ctx.exempt);
    }

    /// Single dispatch for macro-family rewrites. Returns the
    /// rewritten `Expr` if any family applies; otherwise `None`.
    /// Side effect: appends a `SkipReason::UnrecognizedMacro` to
    /// `self.skipped` for each string-literal argument of a
    /// user-defined macro.
    fn try_rewrite_macro(&mut self, expr: &Expr) -> Option<Expr> {
        let Expr::Macro(em) = expr else { return None };
        match classify_macro(&em.mac) {
            MacroFamily::RewriteToMasked { masked_name } => {
                Some(rewrite_to_masked(em, masked_name))
            }
            MacroFamily::Format => self.rewrite_or_warn(em, 0, RewriteShape::Replace),
            MacroFamily::Output | MacroFamily::Panic => {
                self.rewrite_or_warn(em, 0, RewriteShape::Wrap)
            }
            MacroFamily::Write => self.rewrite_or_warn(em, 1, RewriteShape::Wrap),
            MacroFamily::AssertWithMessage { head_arity } => {
                self.rewrite_or_warn(em, head_arity, RewriteShape::Wrap)
            }
            MacroFamily::UserDefined => {
                let exempt = self.attr_ctx.exempt;
                self.record_literals(&em.mac, SkipReason::UnrecognizedMacro, exempt);
                None
            }
            MacroFamily::AssertNoMessage => self.walk_macro_args(em),
            MacroFamily::Echo => {
                for lit_span in string_literal_spans(&em.mac.tokens) {
                    self.skipped
                        .push(SkipRecord::from_span(SkipReason::EchoMacro, lit_span));
                }
                None
            }
            MacroFamily::SkipExplicit | MacroFamily::SkipDiagnostic => None,
        }
    }

    /// Visit each comma-separated expression argument of `em` like any
    /// other expression and re-emit the call with its own path. A body
    /// that does not parse as expressions is left for rustc to report.
    fn walk_macro_args(&mut self, em: &syn::ExprMacro) -> Option<Expr> {
        use syn::parse::Parser as _;
        let Ok(args) = syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated
            .parse2(em.mac.tokens.clone())
        else {
            self.record_macro_literals(&em.mac, SkipReason::UnrecognizedMacro);
            return None;
        };
        // Bare `assert!(cond)` panics with "assertion failed: <cond source
        // text>", so a literal in `cond` reaches the binary through that
        // text even once masked. Supply the same message, masked.
        let name = names::last_name(&em.mac.path)?;
        let message = ((name == "assert" || name == "debug_assert")
            && args.len() == 1
            && !string_literal_spans(&quote! { #args }).is_empty())
        .then(|| {
            let cond = &args[0];
            syn::LitStr::new(
                &format!("assertion failed: {}", quote! { #cond }),
                cond.span(),
            )
        });
        // Drop a trailing comma so the message appends cleanly.
        let mut args: syn::punctuated::Punctuated<Expr, syn::Token![,]> =
            args.into_iter().collect();
        for arg in &mut args {
            self.visit_operand(arg);
        }
        let mut rewritten = em.clone();
        rewritten.mac.tokens = if let Some(message) = message {
            quote! { #args, "{}", ::litmask::mask!(#message) }
        } else {
            quote! { #args }
        };
        Some(Expr::Macro(rewritten))
    }

    /// Rewrite a "head, template, args..." macro, or record a skip.
    /// Classifies the body in a single pass via [`classify_template`]:
    /// - `Literal`: emit the `mask_format!`-based rewrite.
    /// - `NonLiteral`: the template arg exists but is not a `LitStr`
    ///   (e.g., `format!(concat!(...), ...)`); record a
    ///   `NonLiteralTemplate` skip so the macro warns in non-strict
    ///   mode and hard-errors under `#[mask_all(strict)]`
    ///   (§2.3.2.2–§2.3.2.4, §2.3.3.1).
    /// - `Absent`: empty body, too few args, or a malformed body
    ///   without a string literal — nothing the walker could have
    ///   masked, left untouched with no warning so rustc surfaces any
    ///   genuine error from the original invocation. A body that does
    ///   not parse but holds a string literal is `NonLiteral`.
    fn rewrite_or_warn(
        &mut self,
        em: &syn::ExprMacro,
        head_arity: usize,
        shape: RewriteShape,
    ) -> Option<Expr> {
        match classify_template(&em.mac.tokens, head_arity) {
            TemplateParse::Literal(mut head_and_rest) => {
                for expr in head_and_rest.exprs_mut() {
                    self.visit_operand(expr);
                }
                Some(build_rewrite(em, head_and_rest, shape))
            }
            TemplateParse::NonLiteral => {
                self.skipped.push(SkipRecord::from_span(
                    SkipReason::NonLiteralTemplate,
                    em.mac.path.span(),
                ));
                None
            }
            TemplateParse::Absent => None,
            TemplateParse::HeadsOnly(mut heads) => {
                for expr in &mut heads {
                    self.visit_operand(expr);
                }
                let mut rewritten = em.clone();
                rewritten.mac.tokens = quote! { #(#heads),* };
                Some(Expr::Macro(rewritten))
            }
        }
    }
}

impl MaskAllWalker {
    fn visit_stmt_inner(&mut self, stmt: &mut Stmt) {
        // Recurse first so the rewrite operates on already-walked
        // children if any.
        visit_mut::visit_stmt_mut(self, stmt);

        // Statement-position macro invocations (`println!(...);`,
        // `format!(...);` as a statement, etc.) parse as `Stmt::Macro`,
        // NOT `Stmt::Expr(Expr::Macro)`. `visit_expr_mut` never sees
        // them. Promote known macro families to a block expression
        // here.
        let Stmt::Macro(stmt_mac) = stmt else { return };
        if !self.in_warnable_context() {
            if let Some(reason) = self.current_skip_reason() {
                self.record_macro_literals(&stmt_mac.mac, reason);
            }
            return;
        }
        // Synthesize an Expr::Macro from the Stmt::Macro and run it
        // through the same rewrite pipeline used by visit_expr_mut.
        // The original statement's semicolon token (or absence
        // thereof) is preserved on the rewritten Stmt::Expr so the
        // expression-statement vs trailing-expression distinction is
        // honored.
        let synthetic_expr = Expr::Macro(syn::ExprMacro {
            attrs: stmt_mac.attrs.clone(),
            mac: stmt_mac.mac.clone(),
        });
        if let Some(rewritten) = self.try_rewrite_macro(&synthetic_expr) {
            *stmt = Stmt::Expr(rewritten, stmt_mac.semi_token);
        }
    }
}

impl VisitMut for MaskAllWalker {
    fn visit_item_mut(&mut self, item: &mut Item) {
        // Swap a type's plain `#[derive(Serialize/Deserialize/Debug)]`
        // for litmask's masking derives so the container / field /
        // variant names don't re-enter `.rodata` as cleartext — the
        // leak the literal-rewrite pass cannot reach. A type carrying
        // the `#[unmasked_derive]` opt-out keeps its plain derives;
        // the marker is stripped either way. Serde swapping is gated
        // on `unstable-serde` because the masking serde derives only
        // exist under that feature. Recursion (literal masking) still
        // descends into the item afterward, opt-out or not.
        let serde_enabled = cfg!(feature = "unstable-serde");
        let marked = item_attrs_mut(item)
            .is_some_and(|attrs| attrs::take_marker(attrs, attrs::ATTRS_OPT_OUT));
        let type_attrs = match item {
            Item::Struct(s) => Some(&mut s.attrs),
            Item::Enum(e) => Some(&mut e.attrs),
            _ => None,
        };
        // The attribute context covers the item's own attributes and
        // those inside it. A nested item keeps the exemption, and the
        // doc rule: an attribute macro receives every item inside the
        // one it is on.
        let mut ctx = type_attrs.map_or(AttrContext::default(), |attrs| {
            let opted_out = derives::swap_item_derives(attrs, serde_enabled);
            if !opted_out {
                for span in attrs::plain_serde_derive_spans(attrs) {
                    self.skipped
                        .push(SkipRecord::from_span(SkipReason::PlainDerive, span));
                }
            }
            AttrContext::for_type(attrs, opted_out)
        });
        if let Some(attrs) = item_attrs_mut(item) {
            ctx = ctx.with_item_attrs(attrs);
        }
        ctx.exempt |= marked || self.attr_ctx.exempt;
        ctx.unknown_reader |= self.attr_ctx.unknown_reader;
        let outer = std::mem::replace(&mut self.attr_ctx, ctx);
        // An item is its own evaluation context: a fn nested in a
        // `const fn` body or a `const` initializer runs at runtime.
        let depths = self.take_context_depths();
        visit_mut::visit_item_mut(self, item);
        self.restore_context_depths(depths);
        self.attr_ctx = outer;
    }

    // An impl or trait item inherits its container's context: pyo3's
    // `#[pymethods]` on an impl reads the docs of its methods.

    fn visit_impl_item_mut(&mut self, item: &mut syn::ImplItem) {
        let attrs = match item {
            syn::ImplItem::Const(i) => Some(&mut i.attrs),
            syn::ImplItem::Fn(i) => Some(&mut i.attrs),
            syn::ImplItem::Type(i) => Some(&mut i.attrs),
            syn::ImplItem::Macro(i) => Some(&mut i.attrs),
            _ => None,
        };
        let outer = self.attr_ctx;
        self.attr_ctx = member_context(outer, attrs);
        visit_mut::visit_impl_item_mut(self, item);
        self.attr_ctx = outer;
    }

    fn visit_trait_item_mut(&mut self, item: &mut syn::TraitItem) {
        let attrs = match item {
            syn::TraitItem::Const(i) => Some(&mut i.attrs),
            syn::TraitItem::Fn(i) => Some(&mut i.attrs),
            syn::TraitItem::Type(i) => Some(&mut i.attrs),
            syn::TraitItem::Macro(i) => Some(&mut i.attrs),
            _ => None,
        };
        let outer = self.attr_ctx;
        self.attr_ctx = member_context(outer, attrs);
        visit_mut::visit_trait_item_mut(self, item);
        self.attr_ctx = outer;
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        // Recurse first so inner expressions are processed bottom-up.
        visit_mut::visit_expr_mut(self, expr);

        if self.in_warnable_context() {
            if let Some(rewritten) = self.try_rewrite_macro(expr) {
                *expr = rewritten;
                return;
            }
        } else if let (Expr::Macro(em), Some(reason)) = (&*expr, self.current_skip_reason()) {
            self.record_macro_literals(&em.mac, reason);
            return;
        }

        let Some(rewritten) = maybe_rewrite_string_literal(expr) else {
            return;
        };
        if let Some(reason) = self.current_skip_reason() {
            self.skipped
                .push(SkipRecord::from_span(reason, expr.span()));
        } else if self.skip_macro_depth == 0 {
            *expr = if self.operand_depth > 0 {
                syn::parse_quote! { &*#rewritten }
            } else {
                rewritten
            };
        }
    }

    // An attribute value is not a runtime expression: `#[doc = "..."]`
    // must stay a literal, and a `mask!` call there fails to compile.
    // A literal that a derive or attribute macro may turn into runtime
    // data is a skip instead.
    fn visit_attribute_mut(&mut self, attr: &mut syn::Attribute) {
        for span in attrs::runtime_literal_spans(attr, self.attr_ctx) {
            self.skipped
                .push(SkipRecord::from_span(SkipReason::AttributeLiteral, span));
        }
    }

    // A block, match arm, or closure inside an operand ends the
    // operand's statement scope: a temporary made there would not
    // outlive its use.
    fn visit_block_mut(&mut self, block: &mut syn::Block) {
        let depth = std::mem::take(&mut self.operand_depth);
        visit_mut::visit_block_mut(self, block);
        self.operand_depth = depth;
    }

    fn visit_arm_mut(&mut self, arm: &mut syn::Arm) {
        let depth = std::mem::take(&mut self.operand_depth);
        visit_mut::visit_arm_mut(self, arm);
        self.operand_depth = depth;
    }

    fn visit_expr_closure_mut(&mut self, closure: &mut syn::ExprClosure) {
        let depth = std::mem::take(&mut self.operand_depth);
        visit_mut::visit_expr_closure_mut(self, closure);
        self.operand_depth = depth;
    }

    fn visit_expr_macro_mut(&mut self, mac: &mut syn::ExprMacro) {
        let family = classify_macro(&mac.mac);
        let bump = matches!(
            family,
            MacroFamily::SkipExplicit | MacroFamily::SkipDiagnostic
        );
        if bump {
            self.skip_macro_depth += 1;
        }
        visit_mut::visit_expr_macro_mut(self, mac);
        if bump {
            self.skip_macro_depth -= 1;
        }
    }

    fn visit_item_mod_mut(&mut self, m: &mut syn::ItemMod) {
        // Inline `mod inner { ... }` items (e.g. nested inside a
        // function body or a block) get their own sub-walker so the
        // inner mod's skip anchors land in `inner::__litmask_skips`
        // rather than pooling at the outer mod's namespace. Do not
        // recurse via `visit_mut::visit_item_mod_mut(self, m)` — that
        // would re-pool everything into `self.skipped`. Strict mode
        // propagates: an outer `#[mask_all(strict)]` constrains every
        // descendant module the same way.
        let mut skips = process_module(m, self.run, self.attr_ctx);
        self.nested_skips.append(&mut skips);
    }

    fn visit_item_const_mut(&mut self, item: &mut ItemConst) {
        self.const_depth += 1;
        visit_mut::visit_item_const_mut(self, item);
        self.const_depth -= 1;
    }

    // A `const fn` body and a `const { }` block are const contexts:
    // `mask!()` cannot run there, so their literals are skips.

    fn visit_item_fn_mut(&mut self, item: &mut syn::ItemFn) {
        self.in_const_if(item.sig.constness.is_some(), |w| {
            visit_mut::visit_item_fn_mut(w, item);
        });
    }

    fn visit_impl_item_fn_mut(&mut self, item: &mut syn::ImplItemFn) {
        self.in_const_if(item.sig.constness.is_some(), |w| {
            visit_mut::visit_impl_item_fn_mut(w, item);
        });
    }

    fn visit_trait_item_fn_mut(&mut self, item: &mut syn::TraitItemFn) {
        self.in_const_if(item.sig.constness.is_some(), |w| {
            visit_mut::visit_trait_item_fn_mut(w, item);
        });
    }

    // Associated consts, const parameter defaults, array lengths, const
    // generic arguments, and enum discriminants are const contexts too.
    // A type is never a pattern or an operand, even inside one
    // (`let a: [u8; N]`).

    fn visit_type_mut(&mut self, ty: &mut syn::Type) {
        let pattern = std::mem::take(&mut self.pattern_depth);
        let operand = std::mem::take(&mut self.operand_depth);
        visit_mut::visit_type_mut(self, ty);
        self.pattern_depth = pattern;
        self.operand_depth = operand;
    }

    fn visit_impl_item_const_mut(&mut self, item: &mut syn::ImplItemConst) {
        self.in_const_if(true, |w| visit_mut::visit_impl_item_const_mut(w, item));
    }

    fn visit_trait_item_const_mut(&mut self, item: &mut syn::TraitItemConst) {
        self.in_const_if(true, |w| visit_mut::visit_trait_item_const_mut(w, item));
    }

    fn visit_const_param_mut(&mut self, param: &mut syn::ConstParam) {
        self.in_const_if(true, |w| visit_mut::visit_const_param_mut(w, param));
    }

    fn visit_type_array_mut(&mut self, array: &mut syn::TypeArray) {
        self.visit_type_mut(&mut array.elem);
        self.visit_const_expr(&mut array.len);
    }

    fn visit_expr_repeat_mut(&mut self, repeat: &mut syn::ExprRepeat) {
        for attr in &mut repeat.attrs {
            self.visit_attribute_mut(attr);
        }
        self.visit_expr_mut(&mut repeat.expr);
        self.visit_const_expr(&mut repeat.len);
    }

    fn visit_generic_argument_mut(&mut self, arg: &mut syn::GenericArgument) {
        if let syn::GenericArgument::Const(expr) = arg {
            self.visit_const_expr(expr);
        } else {
            visit_mut::visit_generic_argument_mut(self, arg);
        }
    }

    fn visit_variant_mut(&mut self, variant: &mut syn::Variant) {
        for attr in &mut variant.attrs {
            self.visit_attribute_mut(attr);
        }
        self.visit_fields_mut(&mut variant.fields);
        if let Some((_, expr)) = &mut variant.discriminant {
            self.visit_const_expr(expr);
        }
    }

    fn visit_expr_const_mut(&mut self, block: &mut syn::ExprConst) {
        self.const_depth += 1;
        visit_mut::visit_expr_const_mut(self, block);
        self.const_depth -= 1;
    }

    fn visit_item_static_mut(&mut self, item: &mut ItemStatic) {
        self.static_depth += 1;
        visit_mut::visit_item_static_mut(self, item);
        self.static_depth -= 1;
    }

    fn visit_stmt_mut(&mut self, stmt: &mut Stmt) {
        // `#[unmasked_attrs]` on a statement macro such as
        // `thread_local!` in a fn body: rustc rejects an attribute macro
        // there, so the marker must not be left in place.
        let marked = match stmt {
            Stmt::Macro(m) => attrs::take_marker(&mut m.attrs, attrs::ATTRS_OPT_OUT),
            _ => false,
        };
        let outer = self.attr_ctx;
        self.attr_ctx.exempt |= marked;
        self.visit_stmt_inner(stmt);
        self.attr_ctx = outer;
    }

    fn visit_foreign_item_mut(&mut self, item: &mut syn::ForeignItem) {
        let attrs = match item {
            syn::ForeignItem::Fn(i) => Some(&mut i.attrs),
            syn::ForeignItem::Static(i) => Some(&mut i.attrs),
            syn::ForeignItem::Type(i) => Some(&mut i.attrs),
            syn::ForeignItem::Macro(i) => Some(&mut i.attrs),
            _ => None,
        };
        let outer = self.attr_ctx;
        self.attr_ctx = member_context(outer, attrs);
        visit_mut::visit_foreign_item_mut(self, item);
        self.attr_ctx = outer;
    }

    fn visit_pat_mut(&mut self, pat: &mut Pat) {
        // Record pattern literals separately from expression
        // literals: in syn 2, `Pat::Lit` carries a `Lit` directly
        // (not wrapped in `Expr::Lit`), so `visit_expr_mut` never
        // sees these. Walk before recording so nested patterns
        // (e.g., `Some("...")`) reach this arm at every depth.
        self.pattern_depth += 1;
        visit_mut::visit_pat_mut(self, pat);
        self.pattern_depth -= 1;
        match pat {
            Pat::Lit(pat_lit)
                if matches!(pat_lit.lit, Lit::Str(_) | Lit::ByteStr(_) | Lit::CStr(_)) =>
            {
                self.skipped.push(SkipRecord::from_span(
                    SkipReason::PatternPosition,
                    pat_lit.lit.span(),
                ));
            }
            Pat::Macro(pat_mac) => {
                self.record_macro_literals(&pat_mac.mac, SkipReason::PatternPosition);
            }
            _ => {}
        }
    }

    // Macros outside expression and statement position (items, impl /
    // trait / foreign items, types) are never rewritten: `macro_rules!`
    // bodies, `thread_local!`, and the like. Their literals are skips.

    fn visit_item_macro_mut(&mut self, mac: &mut syn::ItemMacro) {
        self.record_item_macro_literals(&mac.mac);
        visit_mut::visit_item_macro_mut(self, mac);
    }

    fn visit_impl_item_macro_mut(&mut self, mac: &mut syn::ImplItemMacro) {
        self.record_item_macro_literals(&mac.mac);
        visit_mut::visit_impl_item_macro_mut(self, mac);
    }

    fn visit_trait_item_macro_mut(&mut self, mac: &mut syn::TraitItemMacro) {
        self.record_item_macro_literals(&mac.mac);
        visit_mut::visit_trait_item_macro_mut(self, mac);
    }

    fn visit_foreign_item_macro_mut(&mut self, mac: &mut syn::ForeignItemMacro) {
        self.record_item_macro_literals(&mac.mac);
        visit_mut::visit_foreign_item_macro_mut(self, mac);
    }

    fn visit_type_macro_mut(&mut self, mac: &mut syn::TypeMacro) {
        self.record_macro_literals(&mac.mac, SkipReason::UnrecognizedMacro);
        visit_mut::visit_type_macro_mut(self, mac);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    /// Drive the walker over a module body and return the rewritten items
    /// as a string. A masked string literal renders as
    /// `:: litmask :: mask ! ("...")`; a skipped one stays bare.
    /// Diagnostic items are not emitted (see [`Run::emit`]).
    fn process(body: &proc_macro2::TokenStream, strict: bool) -> String {
        let mut module: syn::ItemMod = syn::parse2(quote!(mod m { #body })).expect("parse module");
        process_module(
            &mut module,
            Run {
                strict,
                emit: false,
            },
            AttrContext::default(),
        );
        let (_, items) = module.content.expect("inline module has content");
        quote!(#(#items)*).to_string()
    }

    /// Drive the walker and return the reasons it recorded for every
    /// skipped literal, in walk order. Recording a skip is pure (the span
    /// is resolved to file/line only at diagnostic-render time), so this
    /// never touches `proc_macro::Span` and stays panic-free in a unit
    /// test — the seam that makes the skip-context classification testable.
    fn skip_reasons(body: &proc_macro2::TokenStream) -> Vec<skip::SkipReason> {
        let mut module: syn::ItemMod = syn::parse2(quote!(mod m { #body })).expect("parse module");
        process_module(&mut module, Run::default(), AttrContext::default())
            .into_iter()
            .map(SkipRecord::reason)
            .collect()
    }

    #[test]
    fn parse_attr_strict_accepts_only_empty_or_the_strict_keyword() {
        assert!(!parse_attr_strict(quote!()).unwrap());
        assert!(parse_attr_strict(quote!(strict)).unwrap());
        // `strict` must be the sole token: a trailing token is an error,
        // not a silent accept (the `ident == "strict" && is_empty` guard).
        assert!(parse_attr_strict(quote!(strict extra)).is_err());
        assert!(parse_attr_strict(quote!(loose)).is_err());
    }

    #[test]
    fn masks_expression_literals_outside_skip_contexts() {
        let out = process(&quote! { fn f() { let _ = "plain"; } }, false);
        assert!(
            out.contains(r#"mask ! ("plain")"#),
            "plain literal masked: {out}"
        );
    }

    #[test]
    fn const_and_static_depth_is_restored_so_following_code_is_masked() {
        // Non-string const/static initializers keep the walker out of the
        // skip-diagnostic path (recording a skip resolves a proc_macro
        // span, which panics in a unit test) while still bumping and
        // restoring the depth counters. The later fn literal must be
        // masked: a `-=` -> `+=`/`/=` mutant that fails to restore the
        // counter leaks the skip context forward, so "after" is pushed as
        // a skip (panicking) instead of masked — either way this fails on
        // the mutant and passes on the real walker.
        let out = process(
            &quote! {
                const C: u8 = 5;
                static S: u8 = 6;
                fn f() { let _ = "after"; }
            },
            false,
        );
        assert!(
            out.contains(r#"mask ! ("after")"#),
            "post-const/static literal masked: {out}"
        );
    }

    #[test]
    fn const_and_static_string_initializers_record_their_skip_reason() {
        // A string expression inside a const / static initializer is left
        // unmasked and recorded with the matching reason. This pins
        // `current_skip_reason`'s const/static arms: a `> -> <` mutant
        // makes the (unsigned) depth check unsatisfiable, so the reason
        // flips to `None` and the literal is masked instead of recorded.
        assert_eq!(
            skip_reasons(&quote! { const C: &str = "c"; }),
            vec![skip::SkipReason::ConstInitializer],
        );
        assert_eq!(
            skip_reasons(&quote! { static S: &str = "s"; }),
            vec![skip::SkipReason::StaticInitializer],
        );
    }

    #[test]
    fn pattern_position_string_literals_record_their_skip_reason() {
        // A string literal in a match pattern is a `Pat::Lit`, recorded by
        // `visit_pat_mut` (not the expression path) with `PatternPosition`.
        // Stubbing that visitor to `()` drops the record entirely.
        assert_eq!(
            skip_reasons(&quote! { fn f(x: &str) { match x { "p" => {} _ => {} } } }),
            vec![skip::SkipReason::PatternPosition],
        );
    }

    #[test]
    fn rewritable_macros_are_rewritten_in_a_warnable_context() {
        // A `println!` in ordinary (warnable) code is rewritten to the
        // masked `mask_format!` form. `in_warnable_context` gates this, so
        // a `-> false` / `&& -> ||` / `== -> !=` mutant that misreports the
        // context leaves the macro (and its literal) un-rewritten.
        let out = process(&quote! { fn f() { println!("hi {}", 1); } }, false);
        // The Output family wraps the call, masking the template into a
        // `mask_format!` binding: its presence proves the rewrite fired.
        assert!(
            out.contains("mask_format"),
            "println in warnable context is rewritten: {out}"
        );
    }

    #[test]
    fn rewritable_macros_are_left_alone_in_a_non_warnable_context() {
        // The same `println!` inside a const initializer is NOT rewritten:
        // `in_warnable_context` is false there (const_depth > 0). A
        // `-> true` or `&& -> ||` mutant would misreport the context and
        // rewrite the macro, so `mask_format` would appear.
        let out = process(&quote! { const C: () = { println!("x"); }; }, false);
        assert!(
            !out.contains("mask_format"),
            "macro in const context is left alone: {out}"
        );
    }

    #[test]
    fn plain_derives_are_swapped_on_both_structs_and_enums() {
        // visit_item_mut swaps `#[derive(Debug)]` for `MaskDebug` on both
        // structs and enums; deleting either match arm leaves the plain
        // derive, so the masking derive path is absent from the output.
        let struct_out = process(&quote! { #[derive(Debug)] struct S { secret: u8 } }, false);
        assert!(
            struct_out.contains("MaskDebug"),
            "struct derive swapped: {struct_out}"
        );
        let enum_out = process(&quote! { #[derive(Debug)] enum E { V(u8) } }, false);
        assert!(
            enum_out.contains("MaskDebug"),
            "enum derive swapped: {enum_out}"
        );
    }

    #[test]
    fn skip_macro_expression_restores_depth_for_the_following_literal() {
        // `mask!(...)` as an expression bumps skip_macro_depth while it is
        // visited and restores it after; a later bare literal must still be
        // masked. A `+=` -> `-=` bump mutant underflows (panics); an
        // unbalanced `-=` -> `+=` unbump leaks the skip context so "after"
        // is left bare. Either way this fails on the mutant.
        let out = process(
            &quote! {
                fn f() {
                    let _ = mask!("a");
                    let _ = "after";
                }
            },
            false,
        );
        assert!(
            out.contains(r#"mask ! ("after")"#),
            "literal after a mask! expression is masked: {out}"
        );
    }

    /// Literals inside a recognized macro's head and format args are
    /// masked like any expression: left bare they are runtime plaintext.
    #[test]
    fn literals_in_macro_heads_and_args_are_masked() {
        let out = process(
            &quote! {
                fn f(out: &mut String, v: &str) {
                    writeln!(out, "{}", format!("{}", "nested")).unwrap();
                    assert!(v != "cond", "{}", concat!("a", "b"));
                    assert_eq!(v, "operand");
                }
            },
            false,
        );
        for lit in ["nested", "cond", "operand"] {
            assert!(out.contains(&format!("mask ! (\"{lit}\")")), "{lit}: {out}");
        }
        assert!(out.contains("mask_concat !"), "nested concat!: {out}");
    }

    /// Bare `assert!` puts its condition's source text in the panic
    /// message; a literal there gets the same message, masked.
    #[test]
    fn bare_debug_assert_with_a_literal_gets_a_masked_message() {
        let out = process(
            &quote! { fn f(v: &str) { debug_assert!(v != "secret"); } },
            false,
        );
        assert!(
            out.contains(r#"mask ! ("assertion failed: v != \"secret\"")"#),
            "{out}"
        );
        assert!(out.contains("debug_assert !"), "{out}");
    }

    #[test]
    fn bare_assert_with_a_literal_gets_a_masked_message() {
        let out = process(&quote! { fn f(v: &str) { assert!(v != "secret"); } }, false);
        assert!(
            out.contains(r#"mask ! ("assertion failed: v != \"secret\"")"#),
            "{out}"
        );
        let plain = process(&quote! { fn f(v: bool) { assert!(v); } }, false);
        assert!(!plain.contains("assertion failed"), "{plain}");
    }

    #[test]
    fn const_fn_bodies_and_const_blocks_are_const_contexts() {
        use skip::SkipReason::ConstInitializer;
        assert_eq!(
            skip_reasons(&quote! {
                pub const fn f(x: u8) -> u8 { if x == 0 { panic!("p") } x }
                pub struct T;
                impl T { pub const fn g() -> &'static str { "g" } }
                pub fn h() { const { assert!(true, "a") }; let _ = "runtime"; }
            }),
            [ConstInitializer, ConstInitializer, ConstInitializer]
        );
    }

    #[test]
    fn associated_consts_lengths_const_arguments_and_discriminants_are_const_contexts() {
        use skip::SkipReason::ConstInitializer;
        assert_eq!(
            skip_reasons(&quote! {
                pub fn f() {
                    let _a = [0u8; "abcd".len()];
                    let _b: [u8; "ab".len()] = [0; 2];
                    let _c = "runtime";
                }
                pub struct G<const N: usize>;
                pub fn g() -> G<{ "abc".len() }> { G }
                #[repr(usize)]
                pub enum E { A = "x".len() }
                pub struct T;
                impl T { pub const N: &'static str = "n"; }
                pub trait Tr { const D: &'static str = "d"; }
                pub struct H<const N: usize = { "ab".len() }>;
            }),
            [ConstInitializer; 7]
        );
    }

    #[test]
    fn items_nested_in_const_contexts_are_masked() {
        let body = quote! {
            pub const fn f() -> u8 {
                fn g() { let _ = "in const fn"; }
                struct T;
                impl T { fn h() { let _ = "in impl"; } }
                0
            }
            const C: () = { fn i() { let _ = "in const"; } };
            static S: () = { fn j() { let _ = "in static"; } };
        };
        assert_eq!(skip_reasons(&body), []);
        let out = process(&body, false);
        for lit in ["in const fn", "in impl", "in const", "in static"] {
            assert!(out.contains(&format!("mask ! (\"{lit}\")")), "{lit}: {out}");
        }
    }

    #[test]
    fn macros_in_skip_contexts_record_their_literals() {
        use skip::SkipReason::{ConstInitializer, PatternPosition, StaticInitializer};
        let cases = [
            (
                quote! { const X: &str = concat!("s"); },
                vec![ConstInitializer],
            ),
            (
                quote! { static S: &str = include_str!("f"); },
                vec![StaticInitializer],
            ),
            (
                quote! { const C: () = { my!("s"); }; },
                vec![ConstInitializer],
            ),
            (
                quote! { fn f(x: &str) { match x { my!("s") => {} _ => {} } } },
                vec![PatternPosition],
            ),
            (quote! { const C: () = assert!(true); }, vec![]),
            (quote! { const C: &str = unmasked!("s"); }, vec![]),
        ];
        for (body, want) in cases {
            assert_eq!(skip_reasons(&body), want, "{body}");
        }
    }

    #[test]
    fn macros_outside_expressions_record_their_literals() {
        use skip::SkipReason::UnrecognizedMacro;
        let cases = [
            (
                quote! { macro_rules! m { () => { "s" } } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { thread_local! { static X: String = String::from("s"); } },
                vec![UnrecognizedMacro],
            ),
            (quote! { impl T { my!("s"); } }, vec![UnrecognizedMacro]),
            (quote! { trait T { my!("s"); } }, vec![UnrecognizedMacro]),
            (quote! { type T = my!("s"); }, vec![UnrecognizedMacro]),
            (quote! { extern "C" { my!("s"); } }, vec![UnrecognizedMacro]),
            // The body may echo its tokens, so even a masked literal counts.
            (
                quote! { macro_rules! m { () => { ::litmask::mask!("s") } } },
                vec![UnrecognizedMacro],
            ),
            (quote! { compile_error!("s"); }, vec![]),
            // Where an attribute in macro tokens ends up is unknown, so
            // its literals count too, doc comments included.
            (
                quote! { thread_local! { #[doc = "Per-thread."] static C: u8 = 0; } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { macro_rules! m { () => { #[cfg(feature = "x")] fn g() {} } } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { macro_rules! m { () => { mod x { #![doc = "d"] } } } },
                vec![UnrecognizedMacro],
            ),
            // `#[unmasked_attrs]` on the macro item keeps its attribute
            // text as written, and nothing else.
            (
                quote! {
                    #[unmasked_attrs]
                    macro_rules! m {
                        ($doc:literal) => { #[doc = $doc] #[doc = "d"] #[cfg(feature = "x")] fn g() {} };
                    }
                },
                vec![],
            ),
            (
                quote! { #[unmasked_attrs] thread_local! { #[doc = "d"] static C: u8 = 0; } },
                vec![],
            ),
            (
                quote! { #[unmasked_attrs] macro_rules! m { () => { #[doc = "d"] "s" } } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { impl T { #[unmasked_attrs] my! { #[doc = "d"] } } },
                vec![],
            ),
            // The marker covers attributes in macros called in the body,
            // except in one that turns its tokens into text.
            (
                quote! {
                    #[unmasked_attrs]
                    macro_rules! m { () => { const S: &str = stringify!(#[doc = "x"]); } }
                },
                vec![UnrecognizedMacro],
            ),
            (
                quote! {
                    #[unmasked_attrs]
                    thread_local! { #[pm::arg_attr(#[cfg(feature = "x")])] static A: u8 = 0; }
                },
                vec![],
            ),
            // A user macro may reinterpret an attribute's literal.
            (quote! { leaky! { #[doc = "d"] } }, vec![UnrecognizedMacro]),
            (
                quote! { leaky! { #[cfg(feature = "f")] } },
                vec![UnrecognizedMacro],
            ),
        ];
        for (body, want) in cases {
            assert_eq!(skip_reasons(&body), want, "{body}");
        }
    }

    #[test]
    fn litmask_masking_macros_in_operands_are_not_flagged() {
        assert_eq!(
            skip_reasons(&quote! {
                fn f(v: &str) {
                    assert_eq!(v, &*litmask::mask_concat!("a", "b"));
                    println!("{}", litmask::mask_env!("HOME"));
                }
            }),
            []
        );
    }

    #[test]
    fn runtime_attribute_literals_record_a_skip() {
        use skip::SkipReason::{AttributeLiteral, PlainDerive};
        let cases = [
            (
                quote! {
                    #[derive(Debug, thiserror::Error)]
                    pub enum E {
                        /// Shown by derives that read docs.
                        #[error("boom")]
                        A,
                    }
                },
                vec![AttributeLiteral, AttributeLiteral],
            ),
            (
                quote! { #[tracing::instrument(name = "x")] pub fn f() {} },
                vec![AttributeLiteral],
            ),
            // A nested type's exemption ends with the type.
            (
                quote! {
                    pub fn f() {
                        #[unmasked_derive]
                        #[derive(clap::Parser)]
                        struct S;
                        #[my_attr("x")]
                        let _a = 1;
                    }
                },
                vec![AttributeLiteral],
            ),
            (
                quote! {
                    #[unmasked_derive]
                    #[derive(clap::Parser)]
                    pub struct S {
                        /// Help.
                        #[arg(help = "h")]
                        a: u8,
                    }
                },
                vec![],
            ),
            (
                quote! { #[doc = "Docs."] #[must_use = "m"] pub fn f() -> u8 { 0 } },
                vec![],
            ),
        ];
        for (body, want) in cases {
            assert_eq!(skip_reasons(&body), want, "{body}");
        }
        let serde = quote! {
            #[derive(serde::Serialize)]
            pub struct S { #[serde(rename = "r")] a: u8 }
        };
        let want = if cfg!(feature = "unstable-serde") {
            vec![]
        } else {
            vec![PlainDerive, AttributeLiteral]
        };
        assert_eq!(skip_reasons(&serde), want);
    }

    #[test]
    fn docs_under_attribute_macros_record_a_skip() {
        use skip::SkipReason::AttributeLiteral;
        let cases = [
            (
                quote! { #[pyfunction] #[doc = "d"] pub fn f() {} },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[pymethods] impl T { #[doc = "d"] pub fn f() {} } },
                vec![AttributeLiteral],
            ),
            (quote! { #[inline] #[doc = "d"] pub fn f() {} }, vec![]),
            // Attribute macros known not to read docs.
            (
                quote! { #[tokio::main] #[doc = "d"] pub async fn f() {} },
                vec![],
            ),
            (
                quote! { #[tokio::test] #[doc = "d"] async fn f() {} },
                vec![],
            ),
            (
                quote! { #[async_trait::async_trait] impl T for U { #[doc = "d"] fn f() {} } },
                vec![],
            ),
            // A bare name may be an alias of any macro.
            (
                quote! { #[async_trait] impl T for U { #[doc = "d"] fn f() {} } },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[instrument] #[doc = "d"] fn f() {} },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[tracing::instrument] #[doc = "d"] fn f() {} },
                vec![],
            ),
            (
                quote! { #[tracing::instrument(skip(a))] #[doc = "d"] fn f() {} },
                vec![],
            ),
            // Their literals are still checked.
            (
                quote! { #[tracing::instrument(name = "n")] #[doc = "d"] fn f() {} },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[other::main] #[doc = "d"] fn f() {} },
                vec![AttributeLiteral],
            ),
            // The macro receives the item nested in the function too.
            (
                quote! { #[pyfunction] pub fn f() { #[doc = "d"] fn g() {} } },
                vec![AttributeLiteral],
            ),
            (quote! { pub fn f() { #[doc = "d"] fn g() {} } }, vec![]),
        ];
        for (body, want) in cases {
            assert_eq!(skip_reasons(&body), want, "{body}");
        }
    }

    #[test]
    fn unmasked_attrs_reaches_every_macro_position() {
        use skip::SkipReason::{ConstInitializer, UnrecognizedMacro};
        let tl = quote! { thread_local! { #[doc = "d"] static C: u8 = 0; } };
        let cases = [
            // Statement position.
            (quote! { pub fn f() { #tl } }, vec![UnrecognizedMacro]),
            (quote! { #[unmasked_attrs] pub fn f() { #tl } }, vec![]),
            (quote! { pub fn f() { #[unmasked_attrs] #tl } }, vec![]),
            (
                quote! { pub fn f() { my!(#[doc = "d"]); } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { #[unmasked_attrs] pub fn f() { my!(#[doc = "d"]); } },
                vec![],
            ),
            // Inherited from a module.
            (
                quote! { #[unmasked_attrs] mod m { macro_rules! x { () => { #[doc = "d"] fn g() {} } } } },
                vec![],
            ),
            // Members of a trait or foreign block.
            (
                quote! { trait T { #[unmasked_attrs] my! { #[doc = "d"] } } },
                vec![],
            ),
            (
                quote! { extern "C" { #[unmasked_attrs] my! { #[doc = "d"] } } },
                vec![],
            ),
            (
                quote! { extern "C" { my! { #[doc = "d"] } } },
                vec![UnrecognizedMacro],
            ),
            // Only attribute-shaped groups, and never in an echo macro.
            (
                quote! { #[unmasked_attrs] pub fn a() { id!(stringify!(#[doc = "x"])); } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { #[unmasked_attrs] pub fn b() { tag!(#["x"]); } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { #[unmasked_attrs] pub fn c() { tag!(#!["x"]); } },
                vec![UnrecognizedMacro],
            ),
            // Const and static positions honor it too.
            (
                quote! { #[unmasked_attrs] pub const fn d() { my! { #[doc = "d"] } } },
                vec![],
            ),
            (
                quote! { pub const fn e() { #[unmasked_attrs] my! { #[doc = "d"] } } },
                vec![],
            ),
            (
                quote! { pub static S: () = { #[unmasked_attrs] my! { #[doc = "d"] } }; },
                vec![],
            ),
            (
                quote! { pub const fn e() { my! { #[doc = "d"] } } },
                vec![ConstInitializer],
            ),
            (
                quote! { #[unmasked_attrs] pub const S: &str = stringify!(#[doc = "x"]); },
                vec![ConstInitializer],
            ),
            // `assert!` writes its condition's source, attributes
            // included, into its panic message.
            (
                quote! { #[unmasked_attrs] pub const fn f() { assert!(#[allow(reason = "x")] true); } },
                vec![ConstInitializer],
            ),
            (
                quote! { pub const fn g() { #[unmasked_attrs] debug_assert!(#[allow(reason = "x")] true); } },
                vec![ConstInitializer],
            ),
            (
                quote! { #[unmasked_attrs] pub fn h() { id!(assert!(#[allow(reason = "x")] true)); } },
                vec![UnrecognizedMacro],
            ),
            // Raw identifiers name the same macros.
            (
                quote! { #[unmasked_attrs] pub fn i() { id!(r#stringify!(#[doc = "x"])); } },
                vec![UnrecognizedMacro],
            ),
            (
                quote! { #[unmasked_attrs] pub const S: &str = r#stringify!(#[doc = "x"]); },
                vec![ConstInitializer],
            ),
            // `#!!` does not start an attribute.
            (
                quote! { #[unmasked_attrs] pub fn j() { tag!(#!![x = "s"]); } },
                vec![UnrecognizedMacro],
            ),
            // Nested macro calls in a marked item, which keep their docs.
            (
                quote! {
                    #[unmasked_attrs]
                    macro_rules! m { () => { thread_local! { #[doc = "d"] static C: u8 = 0; } } }
                },
                vec![],
            ),
        ];
        for (body, want) in cases {
            assert_eq!(skip_reasons(&body), want, "{body}");
            let out = process(&body, true);
            assert!(!out.contains("unmasked_attrs"), "marker kept: {out}");
        }
    }

    #[test]
    fn raw_identifiers_name_the_same_macros_derives_and_attributes() {
        // rustc treats `r#x` and `x` as one name; so must every match.
        let out = process(&quote! { #[derive(r#Debug)] pub struct S; }, true);
        assert!(out.contains("MaskDebug"), "{out}");
        let out = process(&quote! { #[r#derive(Debug)] pub struct S; }, true);
        assert!(out.contains("MaskDebug"), "{out}");
        // So do the std and core paths of a built-in attribute.
        for attr in [
            quote!(#[core::prelude::v1::derive(Debug)]),
            quote!(#[::std::prelude::rust_2021::derive(Debug)]),
        ] {
            let out = process(&quote! { #attr pub struct S; }, true);
            assert!(out.contains("MaskDebug"), "{out}");
        }
        let out = process(&quote! { pub fn f(v: &str) { r#assert!(v != "x"); } }, true);
        assert!(
            out.contains("assertion failed"),
            "masked message added: {out}"
        );
        let out = process(
            &quote! { #[r#unmasked_attrs] #[x("s")] pub fn g() {} },
            true,
        );
        assert!(!out.contains("unmasked_attrs"), "{out}");
        assert_eq!(
            skip_reasons(&quote! {
                #[r#unmasked_attrs] #[x("s")] pub fn g() {}
                #[r#cfg(feature = "x")] pub fn h() {}
                #[r#allow(unused, reason = "x")] pub fn i() {}
            }),
            []
        );
        // A raw keyword is an ordinary name a macro may be bound to.
        assert_eq!(
            skip_reasons(&quote! {
                #[r#unsafe("x")] pub fn j() {}
                #[unsafe(export_name = "x")] pub fn k() {}
            }),
            [skip::SkipReason::AttributeLiteral]
        );
    }

    #[test]
    fn qualified_macro_paths_are_kept_and_checked() {
        use skip::SkipReason::UnrecognizedMacro;
        let out = process(&quote! { pub fn f() { ::core::panic!("x {}", 1); } }, true);
        assert!(out.contains(":: core :: panic !"), "path kept: {out}");
        let out = process(&quote! { pub fn f() { defmt::println!("x {}", 1); } }, true);
        assert!(!out.contains("mask_format"), "user macro left alone: {out}");
        // A path outside std, core, alloc, and litmask names a user macro.
        assert_eq!(
            skip_reasons(&quote! {
                pub fn g() {
                    let _ = crate::mask!("a");
                    let _ = crate::line!("b");
                    let _ = ::litmask::mask!("c");
                    let _ = std::line!();
                }
            }),
            [UnrecognizedMacro, UnrecognizedMacro]
        );
    }

    #[test]
    fn known_derives_count_only_bare_or_from_their_crate() {
        use skip::SkipReason::AttributeLiteral;
        let cases = [
            (
                quote! { #[derive(Hash)] #[doc = "d"] pub struct A; },
                vec![],
            ),
            (
                quote! { #[derive(core::hash::Hash)] #[doc = "d"] pub struct B; },
                vec![],
            ),
            (
                quote! { #[derive(serde::Serialize)] #[doc = "d"] pub struct C; },
                vec![],
            ),
            (
                quote! { #[derive(litmask::MaskDebug)] #[doc = "d"] pub struct D; },
                vec![],
            ),
            // Another crate's derive of a known name may read docs.
            (
                quote! { #[derive(pm::Hash)] #[doc = "d"] pub struct E; },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[derive(pm::MaskDebug)] #[doc = "d"] pub struct F; },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[derive(pm::MaskSerialize)] #[serde(rename = "x")] pub struct G; },
                vec![AttributeLiteral],
            ),
            // A built-in derive through core is still a derive.
            (
                quote! { #[core::prelude::v1::derive(Clone)] #[doc = "d"] pub struct H; },
                vec![],
            ),
        ];
        for (body, want) in cases {
            // Only the attribute checks: a plain serde derive also records
            // `plain_derive` unless `unstable-serde` swaps it.
            let got: Vec<_> = skip_reasons(&body)
                .into_iter()
                .filter(|reason| *reason == AttributeLiteral)
                .collect();
            assert_eq!(got, want, "{body}");
        }
    }

    #[test]
    fn qualified_paths_through_alloc_and_litmask_print_macros_are_known() {
        assert_eq!(
            skip_reasons(&quote! {
                pub fn f() {
                    let _ = alloc::format!("a {}", 1);
                    litmask::mask_println!("b {}", "c");
                    litmask::mask_write!(w, "d");
                    mask_panic!("e");
                }
            }),
            []
        );
        assert_eq!(
            skip_reasons(&quote! { pub fn g() { defmt::println!("x {}", 1); } }),
            [skip::SkipReason::UnrecognizedMacro]
        );
    }

    #[test]
    fn wrapper_macro_arguments_and_writers_are_walked() {
        for call in [
            quote!(litmask::mask_println!("t {}", f("x"))),
            quote!(mask_eprint!("t {}", f("x"))),
            quote!(mask_panic!("t {}", f("x"))),
            quote!(mask_todo!("t {}", f("x"))),
            quote!(mask_unimplemented!("t {}", f("x"))),
            quote!(mask_unreachable!("t {}", f("x"))),
            quote!(mask_write!(w(f("x")), "t")),
            quote!(mask_writeln!(w(f("x")))),
            // A writer with no template, std or litmask's, is walked too.
            quote!(writeln!(w(f("x")))),
            quote!(writeln!(w(f("x")),)),
            quote!(mask_writeln!(w(f("x")),)),
        ] {
            let out = process(&quote! { pub fn g() { #call; } }, true);
            assert!(out.contains("mask ! (\"x\")"), "{out}");
        }
        assert_eq!(
            skip_reasons(&quote! { pub fn h() { mask_println!("{}", stringify!("s")); } }),
            [skip::SkipReason::EchoMacro]
        );
    }

    #[test]
    fn module_attributes_are_checked() {
        use skip::SkipReason::AttributeLiteral;
        let cases = [
            (
                quote! { #[attr_macro("x")] mod a {} },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[doc_reader] #[doc = "d"] mod b {} },
                vec![AttributeLiteral],
            ),
            // An attribute macro on a module receives its items too.
            (
                quote! { #[pymodule] mod c { #[doc = "d"] pub fn f() {} } },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[doc = "d"] mod d { #[doc = "d"] pub fn f() {} } },
                vec![],
            ),
            (
                quote! { pub fn g() { #[x("s")] mod e {} } },
                vec![AttributeLiteral],
            ),
            (quote! { #[unmasked_attrs] #[x("s")] mod f {} }, vec![]),
        ];
        for (body, want) in cases {
            assert_eq!(skip_reasons(&body), want, "{body}");
        }
        // The module `#[mask_all]` is applied to.
        for (module, want) in [
            (
                quote! { #[pymodule] #[doc = "d"] mod m {} },
                vec![AttributeLiteral],
            ),
            (
                quote! { #[unmasked_attrs] #[x("s")] mod m { #[x("s")] fn f() {} } },
                vec![],
            ),
        ] {
            let mut module: syn::ItemMod = syn::parse2(module).unwrap();
            let skips = process_module(&mut module, Run::default(), AttrContext::default());
            let got: Vec<_> = skips.into_iter().map(SkipRecord::reason).collect();
            assert_eq!(got, want);
            assert!(!quote!(#module).to_string().contains("unmasked_attrs"));
        }
    }

    #[test]
    fn unmasked_attrs_exempts_an_item_and_its_contents() {
        use skip::SkipReason::AttributeLiteral;
        for body in [
            quote! {
                #[unmasked_attrs]
                #[tokio::main(flavor = "current_thread")]
                #[doc = "d"]
                pub fn f() { #[x("s")] let _a = 1; }
            },
            quote! { #[litmask::unmasked_attrs] impl T { #[x("s")] #[doc = "d"] fn f() {} } },
            quote! {
                #[unmasked_attrs]
                #[derive(Debug, thiserror::Error)]
                pub enum E {
                    #[doc = "d"]
                    #[error("e")]
                    A,
                }
            },
        ] {
            assert_eq!(skip_reasons(&body), [], "{body}");
            let out = process(&body, true);
            assert!(!out.contains("unmasked_attrs"), "marker kept: {out}");
        }
        // A module's exemption covers its items, in a function too.
        for (marker, want) in [
            (quote!(#[unmasked_attrs]), vec![]),
            (quote!(), vec![AttributeLiteral]),
        ] {
            for body in [
                quote! { #marker mod inner { #[x("s")] pub fn f() {} } },
                quote! { pub fn g() { #marker mod inner { #[x("s")] pub fn f() {} } } },
            ] {
                assert_eq!(skip_reasons(&body), want, "{body}");
            }
        }
        // Derive swapping is unaffected.
        let out = process(
            &quote! { #[unmasked_attrs] #[derive(Debug)] pub struct S; },
            true,
        );
        assert!(out.contains("MaskDebug"), "{out}");
        // The exemption ends with the item.
        assert_eq!(
            skip_reasons(&quote! {
                #[unmasked_attrs] pub fn f() {}
                #[x("s")] pub fn g() {}
            }),
            [skip::SkipReason::AttributeLiteral]
        );
    }

    #[test]
    fn attribute_values_are_not_rewritten() {
        let out = process(
            &quote! {
                #[doc = "d"]
                #[must_use = "m"]
                pub fn f() -> u8 { 0 }
            },
            false,
        );
        assert!(!out.contains("mask"), "{out}");
    }

    #[test]
    fn mask_format_arguments_are_walked() {
        let out = process(
            &quote! { fn f(b: bool) -> String { mask_format!("{}", if b { "s" } else { "t" }) } },
            false,
        );
        assert!(out.contains(r#"mask ! ("s")"#), "{out}");
        assert!(out.contains(r#"mask ! ("t")"#), "{out}");
    }

    #[test]
    fn echoing_macros_see_literals_inside_mask() {
        use skip::SkipReason::{EchoMacro, UnrecognizedMacro};
        assert_eq!(
            skip_reasons(&quote! { fn f(v: &str) { ens!(v != mask!("s")); } }),
            [UnrecognizedMacro]
        );
        assert_eq!(
            skip_reasons(
                &quote! { fn f() { dbg!(mask!("s")); let _ = stringify!(unmasked!("t")); } }
            ),
            [EchoMacro, EchoMacro]
        );
        assert_eq!(
            skip_reasons(&quote! { fn f() { let _ = stringify!(#[doc = "d"] fn g() {}); } }),
            [EchoMacro]
        );
        let out = process(
            &quote! { fn f(v: &str) { assert!(v != mask!("s")); } },
            false,
        );
        assert!(out.contains("assertion failed"), "{out}");
    }

    #[test]
    fn unparsable_templates_with_literals_record_a_skip() {
        // Editions 2015/2018 accept a non-format message expression.
        use skip::SkipReason::NonLiteralTemplate;
        assert_eq!(
            skip_reasons(&quote! {
                fn f(c: bool) {
                    panic!("s".to_string());
                    assert!(c, "t".to_owned());
                }
            }),
            [NonLiteralTemplate, NonLiteralTemplate]
        );
        assert_eq!(skip_reasons(&quote! { fn f() { panic!(); } }), []);
    }

    #[test]
    fn unparsable_assert_args_record_their_literals() {
        assert_eq!(
            skip_reasons(&quote! { fn f(x: u8) { assert!(x => "s"); } }),
            [skip::SkipReason::UnrecognizedMacro]
        );
    }

    #[test]
    fn echo_macro_literals_record_a_skip() {
        assert_eq!(
            skip_reasons(&quote! { fn f() { dbg!("x"); let _ = stringify!("y"); } }),
            [skip::SkipReason::EchoMacro, skip::SkipReason::EchoMacro]
        );
    }

    #[test]
    fn nested_inline_modules_are_recursed_into() {
        // A literal inside a nested inline `mod` is masked: `visit_item_mod_mut`
        // must recurse via its own sub-walker. Stubbing it to `()` leaves
        // the nested literal bare.
        let out = process(
            &quote! { mod inner { fn f() { let _ = "nested"; } } },
            false,
        );
        assert!(
            out.contains(r#"mask ! ("nested")"#),
            "nested-module literal masked: {out}"
        );
    }
}
