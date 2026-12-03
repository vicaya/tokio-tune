#![forbid(unsafe_code)]
//! `cargo-tokio-tune` CLI binary entry point.

use std::process::ExitCode;

fn main() -> ExitCode {
    cargo_tokio_tune::cli::run_from_env()
}
