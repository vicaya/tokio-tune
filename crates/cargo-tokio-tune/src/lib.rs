#![forbid(unsafe_code)]
//! Companion sysctl emitter, coherence checker, harness config, statistical
//! engine, and tuning CLI for [`tokio_tune`] (`docs/design.md` §6, §7, §8, §11).

pub mod cli;
pub mod harness_config;
pub mod stats;
pub mod sysctl;
