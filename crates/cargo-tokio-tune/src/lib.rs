#![forbid(unsafe_code)]
//! Companion sysctl emitter, coherence checker, and tuning CLI for
//! [`tokio_tune`] (`docs/design.md` §7).

pub mod cli;
pub mod sysctl;
