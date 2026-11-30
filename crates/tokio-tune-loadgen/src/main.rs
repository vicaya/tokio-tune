//! `tokio-tune-loadgen` CLI binary entrypoint.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    tokio_tune_loadgen::cli::run_from_env().await
}
