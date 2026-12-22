//! Integration tests for `#[mask_all]`.
//!
//! The attribute walks the module's AST and rewrites bare string /
//! byte string / C string literal expressions to `mask!(literal)`,
//! plus a set of common macro families (`format!`, `println!` etc.,
//! `panic!` etc., `assert!` with custom message, `write!`/`writeln!`,
//! `include_str!`, `concat!`) to their masked equivalents. These
//! tests lock the round-trip — masked literals decrypt at runtime
//! to their plaintext — and the recursion contract — nested
//! modules, functions, blocks, and closures all get rewritten.

#![allow(dead_code)]
// Many fixture items are referenced only by the test bodies.
// `#[mask_all]` emits ghost-deprecation warnings for every skipped
// literal — the integration tests below intentionally exercise skip
// paths, so `-D warnings` (set by the workspace pre-push hook) would
// otherwise upgrade those warnings to errors. The warning *text* is
// locked separately in the trybuild fixtures under
// `tests/compile/mask_all_*_warning.rs` via `#[deny(deprecated)]`.
#![allow(deprecated)]

mod common;

use litmask::mask_all;

#[mask_all]
mod simple_bare_literal {
    pub fn fixture() -> String {
        let s = "iridium-falcon-7a2c9b";
        s.to_string()
    }
}

#[test]
fn bare_string_literal_round_trips_through_mask_all() {
    assert_eq!(simple_bare_literal::fixture(), "iridium-falcon-7a2c9b");
}

#[mask_all]
mod nested_function_with_block_and_closure {
    pub fn outer() -> String {
        let a = "platinum-koala-3e8f12";
        let block_val = {
            let b = "cinnabar-otter-6d4a91";
            format!("{a}+{b}")
        };
        let closure_val: String = (|| "carbon-marmot-9b1e57".to_string())();
        format!("{block_val}|{closure_val}")
    }
}

#[test]
fn mask_all_recurses_into_blocks_and_closures() {
    let s = nested_function_with_block_and_closure::outer();
    assert!(s.contains("platinum-koala-3e8f12"));
    assert!(s.contains("cinnabar-otter-6d4a91"));
    assert!(s.contains("carbon-marmot-9b1e57"));
}

#[mask_all]
mod nested_module {
    pub mod inner {
        pub fn lookup() -> String {
            let token = "graphite-toucan-4c7d28";
            token.to_string()
        }
    }
}

#[test]
fn mask_all_recurses_into_nested_modules() {
    assert_eq!(nested_module::inner::lookup(), "graphite-toucan-4c7d28");
}

#[mask_all]
mod respects_explicit_mask {
    use litmask::mask;
    pub fn fixture() -> String {
        let explicit: String = mask!("titanium-finch-2a6c40");
        let bare = "tungsten-ibis-1f9d63";
        format!("{explicit}|{bare}")
    }
}

#[test]
fn mask_all_does_not_double_mask_explicit_mask_invocation() {
    let s = respects_explicit_mask::fixture();
    assert!(s.contains("titanium-finch-2a6c40"));
    assert!(s.contains("tungsten-ibis-1f9d63"));
}

// ── Skip rules ─────────────────────────────────────────────────

#[mask_all]
mod pattern_position_left_unchanged {
    pub fn classify(x: &str) -> u32 {
        match x {
            "alpha" => 1,
            "beta" => 2,
            _ => 0,
        }
    }
}

#[test]
fn mask_all_skips_pattern_literals_match_arm() {
    // The pattern literals "alpha"/"beta" must NOT have been
    // rewritten — patterns can't accept `mask!()` expressions. RHS
    // values are integers so no rewriting risk on the arms.
    assert_eq!(pattern_position_left_unchanged::classify("alpha"), 1);
    assert_eq!(pattern_position_left_unchanged::classify("beta"), 2);
    assert_eq!(pattern_position_left_unchanged::classify("zzz"), 0);
}

#[mask_all]
mod if_let_pattern_left_unchanged {
    pub fn detect(input: Option<&str>) -> bool {
        if let Some("trigger") = input {
            return true;
        }
        false
    }
}

#[test]
fn mask_all_skips_pattern_literals_if_let() {
    assert!(if_let_pattern_left_unchanged::detect(Some("trigger")));
    assert!(!if_let_pattern_left_unchanged::detect(Some("other")));
    assert!(!if_let_pattern_left_unchanged::detect(None));
}

#[mask_all]
mod while_let_pattern_left_unchanged {
    pub fn count_until_sentinel<I: Iterator<Item = &'static str>>(iter: I) -> u32 {
        let mut n = 0;
        let mut it = iter.peekable();
        while let Some(&"STOP") = it.peek() {
            it.next();
            n += 1;
        }
        n
    }
}

#[test]
fn mask_all_skips_pattern_literals_while_let() {
    let items = vec!["STOP", "STOP", "go"];
    assert_eq!(
        while_let_pattern_left_unchanged::count_until_sentinel(items.into_iter()),
        2,
    );
}

// ── include_str! and concat! wrapping ──────────────────────────

#[mask_all]
mod include_str_wrapped {
    pub fn fixture() -> String {
        // `#[mask_all]` rewrites this `include_str!` to
        // `mask_include_str!`, which resolves the path relative to this
        // source file (stdlib `include_str!` semantics).
        include_str!("../examples/fixtures/mask_all_include_str.txt").to_string()
    }
}

#[test]
fn mask_all_wraps_include_str_in_mask() {
    let contents = include_str_wrapped::fixture();
    // The fixture file content (minus trailing newline normalization)
    // must round-trip through mask!() correctly.
    assert!(contents.contains("this-file-self-destructs-at-compile-time"));
}

#[mask_all]
mod concat_wrapped {
    pub fn fixture() -> String {
        concat!("rhodium-", "lemur-", "5c2a93-mask-all-macro").to_string()
    }
}

#[test]
fn mask_all_wraps_concat_in_mask() {
    assert_eq!(
        concat_wrapped::fixture(),
        "rhodium-lemur-5c2a93-mask-all-macro"
    );
}

// ── format! → mask_format! ─────────────────────────────────────────

#[mask_all]
mod format_macro_rewritten {
    pub fn fixture() -> String {
        let n = 42;
        format!("x={n}")
    }
}

#[test]
fn mask_all_rewrites_format_with_literal_template() {
    assert_eq!(format_macro_rewritten::fixture(), "x=42");
}

#[mask_all]
mod format_macro_named_args {
    pub fn fixture() -> String {
        format!("a={a} b={b}", a = 1, b = 2)
    }
}

#[test]
fn mask_all_rewrites_format_with_named_args() {
    assert_eq!(format_macro_named_args::fixture(), "a=1 b=2");
}

// ── Panic family ───────────────────────────────────────────────

#[mask_all]
mod panic_message_rewritten {
    pub fn fixture() {
        panic!("titanium-yak-3a8e57-mask-all-macro");
    }
}

#[test]
fn mask_all_panic_message_round_trips() {
    let msg = common::catch_panic_msg(panic_message_rewritten::fixture).expect("expected panic");
    assert!(
        msg.contains("titanium-yak-3a8e57-mask-all-macro"),
        "panic message lost the fixture text; got: {msg:?}",
    );
}

// ── User-defined macros left alone ─────────────────────────────

macro_rules! my_user_macro {
    ($s:literal) => {
        $s
    };
}

#[mask_all]
mod user_macro_masked {
    pub fn fixture() -> &'static str {
        // `my_user_macro!` is user-defined; mask_all must leave its
        // literal argument intact (would otherwise type-mismatch the
        // `&'static str` return — `mask!()` returns `String`).
        my_user_macro!("hafnium-quokka-4d3e72-mask-all-macro")
    }
}

#[test]
fn mask_all_leaves_user_macro_literal_args_intact() {
    assert_eq!(
        user_macro_masked::fixture(),
        "hafnium-quokka-4d3e72-mask-all-macro",
    );
}

// ── write!/writeln! ────────────────────────────────────────────

#[mask_all]
mod write_macro_rewritten {
    use std::fmt::Write as _;
    pub fn fixture() -> String {
        let mut buf = String::new();
        write!(buf, "x={n}", n = 7).unwrap();
        buf
    }
}

#[test]
fn mask_all_rewrites_write_with_literal_template() {
    assert_eq!(write_macro_rewritten::fixture(), "x=7");
}

#[mask_all]
mod writeln_macro_rewritten {
    use std::fmt::Write as _;
    pub fn fixture() -> String {
        let mut buf = String::new();
        writeln!(buf, "tag={t}", t = "value").unwrap();
        buf
    }
}

#[test]
fn mask_all_rewrites_writeln_with_literal_template() {
    assert_eq!(writeln_macro_rewritten::fixture(), "tag=value\n");
}

// ── assert family with custom message ──────────────────────────

#[mask_all]
mod assert_with_message_rewritten {
    pub fn fixture_passing() {
        let x = 5;
        assert!(x > 0, "x must be positive, got x={x}");
    }

    pub fn fixture_failing() {
        let x = 5;
        let y = 6;
        assert_eq!(x, y, "expected equal, got x={x} y={y}");
    }
}

#[test]
fn mask_all_assert_with_message_round_trips_passing() {
    // No panic expected — assert!'s condition holds.
    assert_with_message_rewritten::fixture_passing();
}

#[test]
fn mask_all_assert_eq_with_message_panics_with_message() {
    let msg = common::catch_panic_msg(assert_with_message_rewritten::fixture_failing)
        .expect("expected panic");
    assert!(
        msg.contains("expected equal, got x=5 y=6"),
        "panic message lost the custom-message text; got: {msg:?}",
    );
}

// ── qualified macro paths ──────────────────────────────────────

#[mask_all]
mod qualified_macro_path_recognized {
    pub fn fixture() -> String {
        // `std::format!` resolves to the same builtin; the last-
        // segment match in `classify_macro` recognizes it as the
        // format family.
        std::format!("ytterbium-pika-2f9c83={n}", n = 11)
    }
}

#[test]
fn mask_all_recognizes_qualified_format_path() {
    assert_eq!(
        qualified_macro_path_recognized::fixture(),
        "ytterbium-pika-2f9c83=11",
    );
}

#[mask_all]
mod const_and_static_initializers {
    pub const SLUG: &str = "compile-time-only";
    pub static GREETING: &str = "static-also-compile-time";

    pub fn fixture() -> (String, String) {
        // Bare runtime literal — DOES get masked.
        let runtime = "runtime-eligible";
        (SLUG.to_string(), format!("{GREETING}+{runtime}"))
    }
}

#[test]
fn mask_all_skips_const_and_static_initializers() {
    let (slug, greeting) = const_and_static_initializers::fixture();
    // const/static round-trip unchanged (would not even compile if
    // `mask!()` had been substituted — `mask!()` is not const).
    assert_eq!(slug, "compile-time-only");
    assert!(greeting.contains("static-also-compile-time"));
    assert!(greeting.contains("runtime-eligible"));
}

// ── Byte-string + c-string coverage ────────────────────────────

#[mask_all]
mod byte_string_literal_round_trip {
    pub fn fixture() -> Vec<u8> {
        // After `#[mask_all]` rewrites `b"..."` → `mask!(b"...")`,
        // the tail expression evaluates directly to an owned
        // `Vec<u8>` and matches the return type without any
        // `.to_vec()` round-trip.
        b"chromium-bobcat-1c5e92"
    }
}

#[test]
fn mask_all_rewrites_byte_string_literals() {
    assert_eq!(
        byte_string_literal_round_trip::fixture(),
        b"chromium-bobcat-1c5e92".to_vec(),
    );
}

#[mask_all]
mod c_string_literal_round_trip {
    use std::ffi::CString;
    pub fn fixture() -> CString {
        // After `#[mask_all]` rewrites `c"..."` → `mask!(c"...")`,
        // the expression evaluates to an owned `CString`, no
        // intermediate borrow needed.
        c"radium-quetzal-8e3a51".to_owned()
    }
}

#[test]
fn mask_all_rewrites_c_string_literals() {
    let s = c_string_literal_round_trip::fixture();
    assert_eq!(s.to_bytes(), b"radium-quetzal-8e3a51");
}

// ── assert_ne! with custom message ─────────────────────────────

#[mask_all]
mod assert_ne_with_message_rewritten {
    pub fn fixture_failing() {
        let x = 5;
        let y = 5;
        assert_ne!(x, y, "expected unequal, got x={x} y={y}");
    }
}

#[test]
fn mask_all_assert_ne_with_message_panics_with_message() {
    let msg = common::catch_panic_msg(assert_ne_with_message_rewritten::fixture_failing)
        .expect("expected panic");
    assert!(
        msg.contains("expected unequal, got x=5 y=5"),
        "panic message lost the custom-message text; got: {msg:?}",
    );
}

// ── Output family (eprintln!, print!, eprint!) ─────────────────

#[mask_all]
mod eprintln_macro_rewritten {
    pub fn fixture() {
        eprintln!("zirconium-marten-1b8d47={n}", n = 3);
    }
}

// Compilation + no-panic only; binary-absence pinned in
// example_scrub::mask_all_eprintln_print_eprint_templates_absent_from_binary.
#[test]
fn mask_all_rewrites_eprintln_with_literal_template() {
    eprintln_macro_rewritten::fixture();
}

#[mask_all]
mod print_macro_rewritten {
    pub fn fixture() {
        print!("vanadium-civet-4a2e83={n}", n = 5);
    }
}

// Compilation + no-panic only; binary-absence pinned in
// example_scrub::mask_all_eprintln_print_eprint_templates_absent_from_binary.
#[test]
fn mask_all_rewrites_print_with_literal_template() {
    print_macro_rewritten::fixture();
}

#[mask_all]
mod eprint_macro_rewritten {
    pub fn fixture() {
        eprint!("niobium-coati-7c5f29={n}", n = 7);
    }
}

// Compilation + no-panic only; binary-absence pinned in
// example_scrub::mask_all_eprintln_print_eprint_templates_absent_from_binary.
#[test]
fn mask_all_rewrites_eprint_with_literal_template() {
    eprint_macro_rewritten::fixture();
}

// ── Panic family (todo!, unimplemented!, unreachable!) ─────────

#[mask_all]
mod todo_macro_rewritten {
    pub fn fixture() {
        todo!("hafnium-aardvark-8d4e62: feature gating in progress");
    }
}

#[test]
fn mask_all_todo_message_round_trips() {
    let msg = common::catch_panic_msg(todo_macro_rewritten::fixture).expect("expected panic");
    assert!(
        msg.contains("hafnium-aardvark-8d4e62"),
        "todo! panic lost the fixture text; got: {msg:?}",
    );
}

#[mask_all]
mod unimplemented_macro_rewritten {
    pub fn fixture() {
        unimplemented!("tantalum-shrew-2a9f51: experimental path");
    }
}

#[test]
fn mask_all_unimplemented_message_round_trips() {
    let msg =
        common::catch_panic_msg(unimplemented_macro_rewritten::fixture).expect("expected panic");
    assert!(
        msg.contains("tantalum-shrew-2a9f51"),
        "unimplemented! panic lost the fixture text; got: {msg:?}",
    );
}

#[mask_all]
mod unreachable_macro_rewritten {
    pub fn fixture(x: u32) -> u32 {
        match x {
            0 => 0,
            _ => unreachable!("ruthenium-loris-3c8e74: x must be zero in this fixture, got {x}"),
        }
    }
}

#[test]
fn mask_all_unreachable_message_round_trips() {
    // Direct call with x != 0 trips the unreachable! and panics
    // with the masked message.
    let msg = common::catch_panic_msg(|| {
        let _ = unreachable_macro_rewritten::fixture(1);
    })
    .expect("expected panic");
    assert!(
        msg.contains("ruthenium-loris-3c8e74"),
        "unreachable! panic lost the fixture text; got: {msg:?}",
    );
}

// ── debug_assert family — masked like assert ─────────────────
//
// Debug binaries ship, and a release profile can enable debug
// assertions, so the walker masks the `debug_assert` family like the
// `assert` family. These tests pin that the panic message survives
// the rewrite in the debug profile `cargo test` uses.

#[mask_all]
mod debug_assert_masked {
    pub fn fixture_passing() {
        let x = 5;
        debug_assert!(x > 0, "x must be positive, got x={x}");
    }

    pub fn fixture_failing() {
        let x = 5;
        debug_assert!(x < 0, "x must be negative, got x={x}");
    }
}

#[test]
fn mask_all_debug_assert_keeps_its_message() {
    debug_assert_masked::fixture_passing();
    let msg = common::catch_panic_msg(debug_assert_masked::fixture_failing)
        .expect("expected panic in debug build");
    assert!(
        msg.contains("x must be negative, got x=5"),
        "debug_assert! panic message lost; got: {msg:?}",
    );
}

#[mask_all]
mod debug_assert_eq_masked {
    pub fn fixture_failing() {
        let x = 5;
        let y = 6;
        debug_assert_eq!(x, y, "expected equal, got x={x} y={y}");
    }
}

#[test]
fn mask_all_debug_assert_eq_keeps_its_message() {
    let msg = common::catch_panic_msg(debug_assert_eq_masked::fixture_failing)
        .expect("expected panic in debug build");
    assert!(
        msg.contains("expected equal, got x=5 y=6"),
        "debug_assert_eq! panic message lost; got: {msg:?}",
    );
}

#[mask_all]
mod debug_assert_ne_masked {
    pub fn fixture_failing() {
        let x = 5;
        let y = 5;
        debug_assert_ne!(x, y, "expected unequal, got x={x} y={y}");
    }
}

#[test]
fn mask_all_debug_assert_ne_keeps_its_message() {
    let msg = common::catch_panic_msg(debug_assert_ne_masked::fixture_failing)
        .expect("expected panic in debug build");
    assert!(
        msg.contains("expected unequal, got x=5 y=5"),
        "debug_assert_ne! panic message lost; got: {msg:?}",
    );
}

// ── Phase D: stdlib forms rewritten to dedicated mask_*! macros ──

#[mask_all]
mod include_bytes_rewritten {
    pub fn fixture() -> Vec<u8> {
        // mask_all rewrites `include_bytes!(...)` to
        // `mask_include_bytes!(...)` which returns `Vec<u8>` and
        // resolves the path relative to this source file.
        include_bytes!("../examples/fixtures/binary_blob.bin")
    }
}

#[test]
fn mask_all_rewrites_include_bytes_to_mask_include_bytes() {
    let bytes = include_bytes_rewritten::fixture();
    let s = std::str::from_utf8(&bytes).expect("fixture is UTF-8");
    assert!(s.contains("raw-bytes-on-the-lam"));
}

#[mask_all]
mod env_rewritten {
    pub fn fixture() -> String {
        // mask_all rewrites `env!(...)` to `mask_env!(...)`.
        env!("CARGO_PKG_NAME")
    }
}

#[test]
fn mask_all_rewrites_env_to_mask_env() {
    assert_eq!(env_rewritten::fixture(), "litmask");
}

#[mask_all]
mod option_env_rewritten {
    pub fn fixture_set() -> Option<String> {
        option_env!("CARGO_PKG_NAME")
    }

    pub fn fixture_unset() -> Option<String> {
        option_env!("LITMASK_TRYBUILD_DEFINITELY_UNSET_X9Z42")
    }
}

#[test]
fn mask_all_rewrites_option_env_to_mask_option_env() {
    assert_eq!(
        option_env_rewritten::fixture_set(),
        Some("litmask".to_string())
    );
    assert_eq!(option_env_rewritten::fixture_unset(), None);
}

#[mask_all]
mod file_rewritten {
    pub fn fixture() -> String {
        // mask_all rewrites `file!()` to `mask_file!()`.
        file!()
    }
}

#[test]
fn mask_all_rewrites_file_to_mask_file() {
    let s = file_rewritten::fixture();
    assert!(
        s.ends_with("tests/mask_all.rs"),
        "expected canonicalized path, got {s:?}",
    );
}

#[mask_all(strict)]
mod macro_operands {
    use std::fmt::Write as _;

    pub fn written() -> String {
        let mut out = String::new();
        writeln!(out, "{} {x}", format!("{}", "inner"), x = "named").unwrap();
        out
    }

    pub fn asserts(v: &str) {
        assert_eq!(v, "expected");
        assert_ne!(v, "other");
        assert!(v != "forbidden", "{}", concat!("custom ", "message"));
    }

    pub fn bare_assert(v: &str) {
        assert!(v != "forbidden");
    }

    // Masked operands keep the borrowed type of the literal they replace.
    pub fn borrowed_operands(opt: Option<&str>, owned: &String, bytes: &[u8]) {
        assert_eq!(opt, Some("expected"));
        assert!(owned.starts_with("exp"));
        assert_eq!(owned, "expected");
        assert_eq!(bytes, b"bytes");
        assert!(
            {
                let local = "block";
                local.len()
            } == 5
        );
        assert!((|| "closure")().len() == 7);
        assert!({ "tail" }.len() == 4);
        assert_eq!(
            match opt {
                Some(_) => "arm",
                None => {
                    "block arm"
                }
            },
            "arm"
        );
    }

    pub fn trailing_comma(v: &str) {
        assert!(v != "forbidden",);
    }

    /// Each message argument bumps `calls` when evaluated.
    pub fn lazy_messages(calls: &std::cell::Cell<u8>, ok: bool) {
        let note = || {
            calls.set(calls.get() + 1);
            "evaluated"
        };
        assert!(ok, "{} {}", note(), "assert");
        debug_assert!(ok, "{} {}", note(), "debug_assert");
        assert_eq!(ok, true, "{} {}", note(), "assert_eq");
        if !ok {
            panic!("{} {}", note(), "panic");
        }
    }

    #[litmask::unmasked_attrs]
    macro_rules! documented {
        ($name:ident) => {
            /// Generated.
            pub fn $name() -> u8 {
                1
            }
        };
    }
    documented!(generated);

    #[litmask::unmasked_attrs]
    thread_local! {
        /// Per-thread.
        pub static COUNTER: std::cell::Cell<u8> = const { std::cell::Cell::new(2) };
    }

    pub fn local_counter() -> u8 {
        #[litmask::unmasked_attrs]
        thread_local! {
            /// Per-thread, in a fn body.
            static LOCAL: std::cell::Cell<u8> = const { std::cell::Cell::new(3) };
        }
        LOCAL.with(std::cell::Cell::get)
    }

    pub fn mask_written() -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        litmask::mask_write!(&mut out, "w {}", "x").unwrap();
        litmask::mask_write!(&mut out, " {}", String::from("y")).unwrap();
        litmask::mask_writeln!(pick(&mut out, "z")).unwrap();
        out
    }

    fn pick<'a>(out: &'a mut String, tag: &str) -> &'a mut String {
        out.push_str(tag);
        out
    }

    /// The nested fn runs at runtime, so its literal is masked.
    pub const fn nested_in_const_fn() -> fn() -> String {
        fn inner() -> String {
            "nested".to_owned()
        }
        inner
    }
}

/// `assert!` evaluates its message arguments only when the assertion
/// fails; the masked rewrite must too.
#[test]
fn assert_message_arguments_stay_lazy() {
    let calls = std::cell::Cell::new(0);
    macro_operands::lazy_messages(&calls, true);
    assert_eq!(calls.get(), 0);
    let msg = common::assert_panic_msg(std::panic::AssertUnwindSafe(|| {
        macro_operands::lazy_messages(&calls, false);
    }));
    assert_eq!(msg, "evaluated assert");
    assert_eq!(calls.get(), 1);
}

#[test]
fn masked_operands_keep_borrowed_types() {
    macro_operands::borrowed_operands(Some("expected"), &"expected".to_owned(), b"bytes");
}

#[test]
fn assert_with_a_trailing_comma_keeps_its_panic_message() {
    macro_operands::trailing_comma("allowed");
    let msg = common::assert_panic_msg(|| macro_operands::trailing_comma("forbidden"));
    assert_eq!(msg, r#"assertion failed: v != "forbidden""#);
}

#[test]
fn macro_operands_keep_their_behavior_once_masked() {
    assert_eq!(macro_operands::written(), "inner named\n");
    macro_operands::asserts("expected");
    let msg = common::assert_panic_msg(|| macro_operands::asserts("forbidden"));
    assert!(msg.contains("forbidden"), "{msg}");
}

/// The masked replacement message matches the one `assert!` builds from
/// its condition's source text.
#[test]
fn bare_assert_with_a_literal_keeps_its_panic_message() {
    let msg = common::assert_panic_msg(|| macro_operands::bare_assert("forbidden"));
    assert_eq!(msg, r#"assertion failed: v != "forbidden""#);
}

/// A fn nested in a `const fn` is a runtime context: strict accepts it.
#[test]
fn fn_nested_in_const_fn_is_masked() {
    assert_eq!(macro_operands::nested_in_const_fn()(), "nested");
}

/// Under `#[unmasked_attrs]`, strict keeps doc comments in item macros.
#[test]
fn marked_item_macros_keep_their_docs() {
    assert_eq!(macro_operands::generated(), 1);
    assert_eq!(macro_operands::COUNTER.with(std::cell::Cell::get), 2);
    assert_eq!(macro_operands::local_counter(), 3);
}

/// litmask's write wrappers mask their own literals: strict accepts them.
#[test]
fn mask_write_in_strict_module() {
    assert_eq!(macro_operands::mask_written(), "w x yz\n");
}
