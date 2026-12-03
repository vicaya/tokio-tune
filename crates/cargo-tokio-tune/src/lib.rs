#![forbid(unsafe_code)]
//! Companion sysctl emitter, coherence checker, harness config, statistical
//! engine, provider abstraction, 3-netns local trial runner, and tuning CLI for
//! [`tokio_tune`] (`docs/design.md` §6, §7, §8, §10.2, §11).

pub mod cli;
pub mod harness_config;
pub mod netns_runner;
pub mod provider;
pub mod stats;
pub mod sysctl;
