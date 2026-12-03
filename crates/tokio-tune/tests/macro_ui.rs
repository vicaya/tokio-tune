#![cfg(feature = "macros")]

#[test]
fn main_macro_ui_diagnostics() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui/pass_basic.rs");
    t.compile_fail("tests/ui/fail_not_async.rs");
    t.compile_fail("tests/ui/fail_unknown_attr.rs");
    t.compile_fail("tests/ui/fail_duplicate_attr.rs");
    t.compile_fail("tests/ui/fail_missing_embed.rs");
    t.compile_fail("tests/ui/fail_too_many_args.rs");
    t.compile_fail("tests/ui/fail_wrong_arg_type.rs");
}
