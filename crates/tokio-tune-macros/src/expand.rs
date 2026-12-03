//! Pure `proc_macro2` expansion logic for `#[tokio_tune::main]`, separated from
//! the `proc_macro` entry point so every validation and codegen path can be
//! directly unit-tested under `cargo coverage`.

use std::path::Path;

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::meta::ParseNestedMeta;
use syn::spanned::Spanned;
use syn::{FnArg, ItemFn, LitStr, Path as SynPath, Safety};

const DEFAULT_RUNTIME_NAME: &str = "main";

#[derive(Default)]
struct MainArgs {
    runtime: Option<LitStr>,
    embed: Option<LitStr>,
    crate_path: Option<SynPath>,
}

impl MainArgs {
    fn parse_attr(&mut self, meta: ParseNestedMeta<'_>) -> syn::Result<()> {
        if meta.path.is_ident("runtime") {
            if self.runtime.is_some() {
                return Err(meta.error("duplicate `runtime` attribute"));
            }
            let lit: LitStr = meta.value()?.parse()?;
            if lit.value().trim().is_empty() {
                return Err(syn::Error::new(
                    lit.span(),
                    "`runtime` name must not be empty",
                ));
            }
            self.runtime = Some(lit);
            Ok(())
        } else if meta.path.is_ident("embed") {
            if self.embed.is_some() {
                return Err(meta.error("duplicate `embed` attribute"));
            }
            let lit: LitStr = meta.value()?.parse()?;
            if lit.value().is_empty() {
                return Err(syn::Error::new(
                    lit.span(),
                    "`embed` path must not be empty",
                ));
            }
            self.embed = Some(lit);
            Ok(())
        } else if meta.path.is_ident("crate") {
            if self.crate_path.is_some() {
                return Err(meta.error("duplicate `crate` attribute"));
            }
            let value = meta.value()?;
            let path: SynPath = if value.peek(LitStr) {
                value.parse::<LitStr>()?.parse()?
            } else {
                value.parse()?
            };
            self.crate_path = Some(path);
            Ok(())
        } else {
            Err(meta.error(
                "unknown attribute argument; expected `runtime = \"...\"`, `embed = \"...\"`, or `crate = ...`",
            ))
        }
    }
}

pub(crate) fn expand_main(
    attr: TokenStream,
    item: TokenStream,
    manifest_dir: Option<&Path>,
) -> syn::Result<TokenStream> {
    let mut args = MainArgs::default();
    if !attr.is_empty() {
        let parser = syn::meta::parser(|meta| args.parse_attr(meta));
        syn::parse::Parser::parse2(parser, attr)?;
    }

    let func: ItemFn = syn::parse2(item)?;
    validate_signature(&func)?;

    let runtime_lit = args
        .runtime
        .unwrap_or_else(|| LitStr::new(DEFAULT_RUNTIME_NAME, Span::call_site()));

    let crate_path = match args.crate_path {
        Some(path) => quote!(#path),
        None => quote!(::tokio_tune),
    };

    let embed_expr = match args.embed {
        Some(embed_lit) => {
            let embed_str = embed_lit.value();
            let embed_path = Path::new(&embed_str);
            if let Some(dir) = manifest_dir {
                let resolved = if embed_path.is_absolute() {
                    embed_path.to_path_buf()
                } else {
                    dir.join(embed_path)
                };
                if !resolved.exists() {
                    return Err(syn::Error::new(
                        embed_lit.span(),
                        format!("embedded profile `{embed_str}` does not exist"),
                    ));
                }
                if !resolved.is_file() {
                    return Err(syn::Error::new(
                        embed_lit.span(),
                        format!("embedded profile `{embed_str}` is not a file"),
                    ));
                }
            }
            if embed_path.is_absolute() {
                quote!(::core::option::Option::Some(
                    ::core::include_str!(#embed_lit)
                ))
            } else {
                quote!(::core::option::Option::Some(::core::include_str!(
                    ::core::concat!(::core::env!("CARGO_MANIFEST_DIR"), "/", #embed_lit)
                )))
            }
        }
        None => quote!(::core::option::Option::None),
    };

    let attrs = &func.attrs;
    let vis = &func.vis;
    let ident = &func.sig.ident;
    let output = &func.sig.output;
    let block = &func.block;

    let ret_anchor = match return_anchor_type(output) {
        Some(anchor_ty) => quote! {
            #[allow(unreachable_code)]
            if false {
                let __tokio_tune_ret: #anchor_ty = loop {};
                return __tokio_tune_ret;
            }
        },
        None => quote!(),
    };

    let profile_binding = match func.sig.inputs.first() {
        None => quote!(),
        Some(FnArg::Typed(pat_type)) => {
            let param_attrs = &pat_type.attrs;
            let pat = &pat_type.pat;
            let ty = &pat_type.ty;
            quote! {
                #(#param_attrs)*
                let #pat: #ty = __tokio_tune_profile;
            }
        }
        Some(FnArg::Receiver(_)) => unreachable!("validated no `self` receiver"),
    };

    Ok(quote! {
        #(#attrs)*
        #vis fn #ident() #output {
            let (__tokio_tune_profile, _) = #crate_path::Profile::discover(#embed_expr)
                .unwrap_or_else(|err| {
                    ::core::panic!("tokio-tune failed to load profile: {err}")
                });
            let __tokio_tune_rt = __tokio_tune_profile
                .build_runtime(#runtime_lit)
                .unwrap_or_else(|err| {
                    ::core::panic!(
                        "tokio-tune failed to build runtime `{}`: {err}",
                        #runtime_lit
                    )
                });
            __tokio_tune_rt.block_on(async move {
                #ret_anchor
                #profile_binding
                #block
            })
        }
    })
}

/// Build the type used to anchor the generated `async move` block's return type
/// (so early `return Err(...)` and `?` conversions coerce against the declared
/// return type, including `Box<dyn Error>`). Any nested `impl Trait` positions
/// are replaced with `_`; if the entire return type is top-level `impl Trait`,
/// returns `None` so inference comes directly from the outer function.
fn return_anchor_type(output: &syn::ReturnType) -> Option<syn::Type> {
    match output {
        syn::ReturnType::Default => Some(syn::parse_quote!(())),
        syn::ReturnType::Type(_, ty) => {
            let mut cloned = (**ty).clone();
            erase_impl_trait(&mut cloned);
            if matches!(cloned, syn::Type::Infer(_)) {
                None
            } else {
                Some(cloned)
            }
        }
    }
}

fn erase_impl_trait(ty: &mut syn::Type) {
    match ty {
        syn::Type::ImplTrait(it) => {
            let span = it.impl_token.span;
            *ty = syn::parse_quote_spanned!(span => _);
        }
        syn::Type::Path(tp) => {
            if let Some(qself) = &mut tp.qself {
                erase_impl_trait(&mut qself.ty);
            }
            erase_impl_trait_in_path(&mut tp.path);
        }
        syn::Type::Reference(tr) => erase_impl_trait(&mut tr.elem),
        syn::Type::Tuple(tt) => {
            for elem in &mut tt.elems {
                erase_impl_trait(elem);
            }
        }
        syn::Type::Slice(ts) => erase_impl_trait(&mut ts.elem),
        syn::Type::Array(ta) => erase_impl_trait(&mut ta.elem),
        syn::Type::Ptr(tp) => erase_impl_trait(&mut tp.elem),
        syn::Type::Paren(tp) => erase_impl_trait(&mut tp.elem),
        syn::Type::Group(tg) => erase_impl_trait(&mut tg.elem),
        syn::Type::FnPtr(fp) => {
            for input in &mut fp.inputs {
                erase_impl_trait(&mut input.ty);
            }
            if let syn::ReturnType::Type(_, ret_ty) = &mut fp.output {
                erase_impl_trait(ret_ty);
            }
        }
        syn::Type::TraitObject(to) => {
            for bound in &mut to.bounds {
                if let syn::TypeParamBound::Trait(tb) = bound {
                    erase_impl_trait_in_path(&mut tb.path);
                }
            }
        }
        _ => {}
    }
}

fn erase_impl_trait_in_path(path: &mut syn::Path) {
    for seg in &mut path.segments {
        match &mut seg.arguments {
            syn::PathArguments::AngleBracketed(ab) => {
                for arg in &mut ab.args {
                    match arg {
                        syn::GenericArgument::Type(t) => erase_impl_trait(t),
                        syn::GenericArgument::AssocType(at) => erase_impl_trait(&mut at.ty),
                        _ => {}
                    }
                }
            }
            syn::PathArguments::Parenthesized(par) => {
                for input in &mut par.inputs {
                    erase_impl_trait(&mut input.ty);
                }
                if let syn::ReturnType::Type(_, ret_ty) = &mut par.output {
                    erase_impl_trait(ret_ty);
                }
            }
            syn::PathArguments::None => {}
        }
    }
}

fn validate_signature(func: &ItemFn) -> syn::Result<()> {
    let sig = &func.sig;

    if sig.asyncness.is_none() {
        return Err(syn::Error::new_spanned(
            sig.fn_token,
            "the `async` keyword is missing from the function declaration",
        ));
    }
    if let Some(const_tok) = sig.constness {
        return Err(syn::Error::new_spanned(
            const_tok,
            "#[tokio_tune::main] cannot be applied to a `const fn`",
        ));
    }
    if let Safety::Unsafe(unsafe_tok) = &sig.safety {
        return Err(syn::Error::new_spanned(
            unsafe_tok,
            "#[tokio_tune::main] cannot be applied to an `unsafe fn`",
        ));
    }
    if let Some(abi) = &sig.abi {
        return Err(syn::Error::new_spanned(
            abi,
            "#[tokio_tune::main] cannot be applied to an `extern fn`",
        ));
    }
    if !sig.generics.params.is_empty() || sig.generics.where_clause.is_some() {
        return Err(syn::Error::new_spanned(
            &sig.generics,
            "#[tokio_tune::main] does not support generic functions",
        ));
    }
    if let Some(variadic) = &sig.variadic {
        return Err(syn::Error::new_spanned(
            variadic,
            "#[tokio_tune::main] cannot be applied to a variadic function",
        ));
    }
    if sig.inputs.len() > 1 {
        return Err(syn::Error::new(
            sig.inputs.span(),
            "#[tokio_tune::main] accepts at most one parameter (`profile: tokio_tune::Profile`)",
        ));
    }
    if let Some(FnArg::Receiver(recv)) = sig.inputs.first() {
        return Err(syn::Error::new_spanned(
            recv,
            "#[tokio_tune::main] cannot be applied to a method with a `self` receiver",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use quote::quote;

    use super::expand_main;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tokio-tune-macros-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn expands_default_and_explicit_attributes() {
        // Bare attribute, zero parameters.
        let out = expand_main(
            quote!(),
            quote!(
                async fn main() {}
            ),
            None,
        )
        .unwrap();
        let text = out.to_string();
        assert!(text.contains("Profile :: discover"));
        assert!(text.contains("Option :: None"));
        assert!(text.contains("build_runtime (\"main\")"));
        assert!(text.contains("block_on (async move"));
        assert!(text.contains("let __tokio_tune_ret : () = loop { }"));

        // Explicit runtime, relative embed, crate path override, cfg-gated parameter, Self return.
        let dir = temp_dir("rel");
        let prof_rel = "tuning/api/profile.toml";
        let prof_abs = dir.join(prof_rel);
        fs::create_dir_all(prof_abs.parent().unwrap()).unwrap();
        fs::write(&prof_abs, "schema_version = 2\n").unwrap();

        let out = expand_main(
            quote!(
                runtime = "api",
                embed = "tuning/api/profile.toml",
                crate = my_tune
            ),
            quote!(
                /// Doc comment preserved.
                pub async fn main(#[cfg(unix)] profile: my_tune::Profile) -> Result<Self, String> {
                    let _ = profile;
                    Ok(Self)
                }
            ),
            Some(&dir),
        )
        .unwrap();
        let text = out.to_string();
        assert!(text.contains("my_tune :: Profile :: discover"));
        assert!(text.contains("CARGO_MANIFEST_DIR"));
        assert!(text.contains("tuning/api/profile.toml"));
        assert!(text.contains("build_runtime (\"api\")"));
        assert!(
            text.contains("# [cfg (unix)] let profile : my_tune :: Profile = __tokio_tune_profile")
        );
        assert!(text.contains("let __tokio_tune_ret : Result < Self , String > = loop { }"));

        // Top-level `impl Trait` omits the anchor; nested `impl Trait` erases only that position.
        let out_impl = expand_main(
            quote!(),
            quote!(
                async fn main() -> impl std::process::Termination {
                    std::process::ExitCode::SUCCESS
                }
            ),
            None,
        )
        .unwrap()
        .to_string();
        assert!(!out_impl.contains("__tokio_tune_ret"));

        let out_nested = expand_main(
            quote!(),
            quote!(
                async fn main() -> Result<impl std::fmt::Debug, Box<dyn std::error::Error>> {
                    Ok(42u32)
                }
            ),
            None,
        )
        .unwrap()
        .to_string();
        assert!(
            out_nested.contains(
                "let __tokio_tune_ret : Result < _ , Box < dyn std :: error :: Error > >"
            )
        );

        // Exercise erase_impl_trait across tuple/ref/slice/array/ptr/paren/fn/trait-object types.
        let out_complex = expand_main(
            quote!(),
            quote!(
                async fn main() -> (
                    &'static [impl Copy],
                    [impl Copy; 1],
                    *const (impl Copy),
                    fn(impl Copy) -> impl Copy,
                    Box<dyn Fn(impl Copy) -> impl Copy + Iterator<Item = impl Copy>>,
                ) {
                    loop {}
                }
            ),
            None,
        )
        .unwrap()
        .to_string();
        assert!(out_complex.contains("__tokio_tune_ret"));
        assert!(!out_complex.contains("let __tokio_tune_ret : ( & 'static [impl"));

        // String-form crate path + absolute embed path.
        let abs_str = prof_abs.to_str().unwrap();
        let out_abs = expand_main(
            quote!(embed = #abs_str, crate = "::custom_tune"),
            quote!(
                async fn main(profile: ::custom_tune::Profile) {}
            ),
            Some(&dir),
        )
        .unwrap();
        let abs_text = out_abs.to_string();
        assert!(abs_text.contains("custom_tune :: Profile :: discover"));
        assert!(!abs_text.contains("CARGO_MANIFEST_DIR"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_attributes_and_missing_embed() {
        let dir = temp_dir("err");
        fs::create_dir_all(dir.join("a_directory")).unwrap();

        let cases = [
            (quote!(unknown = "x"), "unknown attribute argument"),
            (quote!(runtime = ""), "`runtime` name must not be empty"),
            (quote!(runtime = "a", runtime = "b"), "duplicate `runtime`"),
            (quote!(embed = ""), "`embed` path must not be empty"),
            (quote!(embed = "a", embed = "b"), "duplicate `embed`"),
            (quote!(crate = a, crate = b), "duplicate `crate`"),
            (quote!(embed = "missing.toml"), "does not exist"),
            (quote!(embed = "a_directory"), "is not a file"),
            (quote!(runtime = 123), "expected string literal"),
        ];

        for (attr, expected_msg) in cases {
            let err = expand_main(
                attr,
                quote!(
                    async fn main() {}
                ),
                Some(&dir),
            )
            .expect_err("should fail");
            assert!(
                err.to_string().contains(expected_msg),
                "expected `{expected_msg}`, got `{err}`"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_function_signatures() {
        let cases = [
            (
                quote!(
                    fn main() {}
                ),
                "`async` keyword is missing",
            ),
            (
                quote!(
                    const async fn main() {}
                ),
                "`const fn`",
            ),
            (
                quote!(
                    async unsafe fn main() {}
                ),
                "`unsafe fn`",
            ),
            (
                quote!(
                    async extern "C" fn main() {}
                ),
                "`extern fn`",
            ),
            (
                quote!(
                    async fn main<T>() {}
                ),
                "generic functions",
            ),
            (
                quote!(
                    async fn main()
                    where
                        (): Sized,
                    {
                    }
                ),
                "generic functions",
            ),
            (
                quote!(
                    async fn main(&self) {}
                ),
                "`self` receiver",
            ),
            (
                quote!(
                    async fn main(a: Profile, b: usize) {}
                ),
                "at most one parameter",
            ),
        ];

        for (item, expected_msg) in cases {
            let err = expand_main(quote!(), item, None).expect_err("should fail");
            assert!(
                err.to_string().contains(expected_msg),
                "expected `{expected_msg}`, got `{err}`"
            );
        }
    }
}
