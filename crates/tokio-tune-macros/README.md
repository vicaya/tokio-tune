# `tokio-tune-macros`

Procedural macros for [`tokio-tune`](https://github.com/vicaya/tokio-tune), providing `#[tokio_tune::main]`.

Users normally depend on `tokio-tune` directly (which re-exports `#[tokio_tune::main]` behind its default-enabled `macros` feature) rather than adding this crate manually.
