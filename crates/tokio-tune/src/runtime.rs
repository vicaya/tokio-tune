//! Tokio [`tokio::runtime::Builder`] construction from resolved profile sections
//! (`docs/design.md` §4.1, §4.2).

use std::fmt;

use serde::Serialize;
use tokio::runtime::{Builder, Runtime};

use crate::{AutoOr, Error, Profile, ResolvedProfile, ResolvedRuntime, RuntimeFlavor};

/// Non-fatal diagnostic emitted while configuring a Tokio runtime builder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeWarning {
    /// Name of the `[runtime.<name>]` section.
    pub runtime: String,
    /// Option name that triggered the warning.
    pub option: &'static str,
    /// Human-readable explanation.
    pub message: String,
}

impl fmt::Display for RuntimeWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "runtime.{}.{}: {}",
            self.runtime, self.option, self.message
        )
    }
}

impl ResolvedRuntime {
    /// Translate this resolved runtime configuration into a configured
    /// [`tokio::runtime::Builder`] with both I/O and timer drivers enabled
    /// (`Builder::enable_all`), returning any non-fatal diagnostics.
    ///
    /// - `global_queue_interval = "auto"` (or omitted) leaves Tokio's adaptive
    ///   default unset.
    /// - `disable_lifo_slot = true` is applied when compiled with
    ///   `RUSTFLAGS="--cfg tokio_unstable"`, and otherwise emits a
    ///   [`RuntimeWarning`] instead of failing startup.
    pub fn to_builder_with_warnings(
        &self,
        name: &str,
    ) -> Result<(Builder, Vec<RuntimeWarning>), Error> {
        let mut warnings = Vec::new();
        let mut builder = match self.flavor {
            RuntimeFlavor::MultiThread => Builder::new_multi_thread(),
            RuntimeFlavor::CurrentThread => {
                if self.worker_threads.is_some() {
                    return Err(Error::Validation {
                        field: format!("runtime.{name}.worker_threads"),
                        reason: "cannot set `worker_threads` on a `current_thread` runtime"
                            .to_owned(),
                    });
                }
                Builder::new_current_thread()
            }
        };

        builder.enable_all();

        if self.flavor == RuntimeFlavor::MultiThread
            && let Some(ref wt) = self.worker_threads
        {
            let threads = usize::try_from(wt.value.effective).map_err(|_| Error::Validation {
                field: format!("runtime.{name}.worker_threads"),
                reason: format!("worker_threads `{}` exceeds usize::MAX", wt.value.effective),
            })?;
            if threads == 0 {
                return Err(Error::Validation {
                    field: format!("runtime.{name}.worker_threads"),
                    reason: "worker_threads must be >= 1".to_owned(),
                });
            }
            builder.worker_threads(threads);
        }

        if let Some(max_blocking) = self.max_blocking_threads {
            if max_blocking == 0 {
                return Err(Error::Validation {
                    field: format!("runtime.{name}.max_blocking_threads"),
                    reason: "max_blocking_threads must be >= 1".to_owned(),
                });
            }
            builder.max_blocking_threads(max_blocking);
        }

        if let Some(event_interval) = self.event_interval {
            if event_interval == 0 {
                return Err(Error::Validation {
                    field: format!("runtime.{name}.event_interval"),
                    reason: "event_interval must be >= 1".to_owned(),
                });
            }
            builder.event_interval(event_interval);
        }

        if let Some(AutoOr::Value(interval)) = self.global_queue_interval {
            if interval == 0 {
                return Err(Error::Validation {
                    field: format!("runtime.{name}.global_queue_interval"),
                    reason: "global_queue_interval must be >= 1".to_owned(),
                });
            }
            builder.global_queue_interval(interval);
        }

        if let Some(max_io) = self.max_io_events_per_tick {
            if max_io == 0 {
                return Err(Error::Validation {
                    field: format!("runtime.{name}.max_io_events_per_tick"),
                    reason: "max_io_events_per_tick must be >= 1".to_owned(),
                });
            }
            builder.max_io_events_per_tick(max_io);
        }

        if self.disable_lifo_slot == Some(true) {
            apply_disable_lifo_slot(&mut builder, name, &mut warnings);
        }

        Ok((builder, warnings))
    }

    /// Translate this resolved runtime configuration into a
    /// [`tokio::runtime::Builder`], emitting any [`RuntimeWarning`] diagnostics
    /// to `stderr`.
    pub fn to_builder(&self, name: &str) -> Result<Builder, Error> {
        let (builder, warnings) = self.to_builder_with_warnings(name)?;
        for warning in warnings {
            eprintln!("tokio-tune WARNING: {warning}");
        }
        Ok(builder)
    }

    /// Build a live Tokio [`Runtime`] from this resolved runtime configuration.
    pub fn build(&self, name: &str) -> Result<Runtime, Error> {
        let mut builder = self.to_builder(name)?;
        builder.build().map_err(|source| Error::RuntimeBuild {
            name: name.to_owned(),
            source,
        })
    }
}

#[cfg(tokio_unstable)]
fn apply_disable_lifo_slot(
    builder: &mut Builder,
    _name: &str,
    _warnings: &mut Vec<RuntimeWarning>,
) {
    builder.disable_lifo_slot();
}

#[cfg(not(tokio_unstable))]
fn apply_disable_lifo_slot(_builder: &mut Builder, name: &str, warnings: &mut Vec<RuntimeWarning>) {
    warnings.push(RuntimeWarning {
        runtime: name.to_owned(),
        option: "disable_lifo_slot",
        message: "ignored because crate was compiled without `RUSTFLAGS=\"--cfg tokio_unstable\"`"
            .to_owned(),
    });
}

impl ResolvedProfile {
    /// Look up `[runtime.<name>]` and return a configured
    /// [`tokio::runtime::Builder`] plus any non-fatal warnings.
    pub fn runtime_builder_with_warnings(
        &self,
        name: &str,
    ) -> Result<(Builder, Vec<RuntimeWarning>), Error> {
        let rt = self
            .runtime
            .get(name)
            .ok_or_else(|| Error::UnknownSection {
                kind: "runtime",
                name: name.to_owned(),
            })?;
        rt.to_builder_with_warnings(name)
    }

    /// Look up `[runtime.<name>]` and return a configured
    /// [`tokio::runtime::Builder`], logging any warnings to `stderr`.
    pub fn runtime_builder(&self, name: &str) -> Result<Builder, Error> {
        let rt = self
            .runtime
            .get(name)
            .ok_or_else(|| Error::UnknownSection {
                kind: "runtime",
                name: name.to_owned(),
            })?;
        rt.to_builder(name)
    }

    /// Look up `[runtime.<name>]` and build a live Tokio [`Runtime`].
    pub fn build_runtime(&self, name: &str) -> Result<Runtime, Error> {
        let rt = self
            .runtime
            .get(name)
            .ok_or_else(|| Error::UnknownSection {
                kind: "runtime",
                name: name.to_owned(),
            })?;
        rt.build(name)
    }
}

impl Profile {
    /// Resolve this profile for the current host and return a configured
    /// [`tokio::runtime::Builder`] for `[runtime.<name>]`.
    pub fn runtime_builder(&self, name: &str) -> Result<Builder, Error> {
        let resolved = self.resolve_for_current_host()?;
        resolved.runtime_builder(name)
    }

    /// Resolve this profile for the current host and build a live Tokio
    /// [`Runtime`] for `[runtime.<name>]`.
    pub fn build_runtime(&self, name: &str) -> Result<Runtime, Error> {
        let resolved = self.resolve_for_current_host()?;
        resolved.build_runtime(name)
    }
}
