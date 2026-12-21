//! Rebuild tracking for the inputs a macro reads at expansion time.
//!
//! Stable proc macros cannot tell rustc which files and environment
//! variables they read, so cargo would reuse a stale build after one
//! changes. The builtin `include_bytes!` and `option_env!` do record
//! their inputs in rustc's dep-info. Naming them in an unused `const _`
//! records the dependency without codegen, so the input value does not
//! reach the binary. dep-info still stores each tracked variable's value
//! in plaintext under the build directory.

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
use quote::quote_spanned;
use syn::LitStr;

/// The inputs one expansion read, in the form the builtins accept.
#[derive(Default)]
pub(crate) struct Inputs(TokenStream);

impl Inputs {
    /// Record a file named by the caller's literal. Reusing the literal
    /// and its span makes rustc resolve the path exactly as the caller's
    /// own `include_bytes!` would.
    pub(crate) fn file(&mut self, path: &LitStr) {
        self.0.extend(quote_spanned! {path.span()=>
            const _: &[u8] = ::core::include_bytes!(#path);
        });
    }

    /// Record an environment variable, set or unset.
    pub(crate) fn env(&mut self, name: &LitStr) {
        self.0.extend(quote_spanned! {name.span()=>
            const _: ::core::option::Option<&str> = ::core::option_env!(#name);
        });
    }

    /// Wrap `expr` so the tracking items compile with it.
    pub(crate) fn around(self, expr: TokenStream) -> TokenStream {
        let Self(mut body) = self;
        body.extend(expr);
        TokenTree::Group(Group::new(Delimiter::Brace, body)).into()
    }
}
