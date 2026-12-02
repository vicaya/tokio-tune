#![forbid(unsafe_code)]
//! Companion sysctl emitter, coherence checker, harness config, statistical
//! engine, provider abstraction, 3-netns local trial runner, GHA fan-out
//! pipeline (`plan`, `explore`, `fit`, `confirm`, `emit`), and tuning CLI for
//! [`tokio_tune`] (`docs/design.md` §6, §7, §8, §9, §10.2, §11).

pub mod cli;
pub mod harness_config;
pub mod lightsail;
pub mod netns_runner;
pub mod pipeline;
pub mod prod_providers;
pub mod provider;
pub mod realpath;
pub mod stats;
pub mod sysctl;
pub mod topology;
