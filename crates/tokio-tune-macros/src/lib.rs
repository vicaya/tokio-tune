#![forbid(unsafe_code)]
//! Procedural macros for `tokio-tune`.
//!
//! Normally accessed via `tokio_tune::main` (re-exported behind the default
//! `macros` feature of `tokio-tune`).

mod expand;

use proc_macro::TokenStream;

/// Configure a Tokio runtime from a `tokio-tune` profile and execute an `async`
/// entry point (`docs/design.md` §4.2).
///
/// # Attributes
///
/// - `runtime = "<name>"` — `[runtime.<name>]` section to build (defaults to
///   `"main"`).
/// - `embed = "<path>"` — optional fallback `profile.toml` path (relative paths
///   resolve from `CARGO_MANIFEST_DIR`). At runtime, `TOKIO_TUNE_PROFILE`
///   always takes precedence over the embedded profile.
/// - `crate = path::to::tokio_tune` — optional override path to the
///   `tokio_tune` crate (defaults to `::tokio_tune`).
///
/// # Signature
///
/// The annotated function must be `async fn` with zero parameters or a single
/// `profile: tokio_tune::Profile` parameter. Any return type valid for the
/// enclosing function (e.g. `()`, `anyhow::Result<()>`, `Result<(), E>`) is
/// preserved.
///
/// ```ignore
/// #[tokio_tune::main(runtime = "main", embed = "tuning/api-server/profile.toml")]
/// async fn main(profile: tokio_tune::Profile) -> Result<(), Box<dyn std::error::Error>> {
///     let _sock = profile.udp_socket("quic_public", "127.0.0.1:0".parse()?)?;
///     Ok(())
/// }
/// ```
#[proc_macro_attribute]
pub fn main(attr: TokenStream, item: TokenStream) -> TokenStream {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").map(std::path::PathBuf::from);
    match expand::expand_main(attr.into(), item.into(), manifest_dir.as_deref()) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}
