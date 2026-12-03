//! Error types for profile parsing, expression evaluation, and validation.

use std::path::PathBuf;

/// Errors returned when loading, parsing, validating, or evaluating a profile.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Failed to read a profile file from disk.
    #[error("failed to read profile `{path}`: {source}")]
    Io {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to deserialize profile TOML.
    #[error("failed to parse profile TOML: {0}")]
    Toml(#[from] toml::de::Error),

    /// No profile source was configured (neither `TOKIO_TUNE_PROFILE` nor an
    /// embedded fallback was supplied).
    #[error("no profile configured: set TOKIO_TUNE_PROFILE or embed a profile")]
    NoProfileConfigured,

    /// Unsupported `schema_version` value in `profile.toml`.
    #[error("unsupported schema_version {found}; expected {supported}")]
    UnsupportedSchemaVersion {
        /// Version present in the file.
        found: u32,
        /// Supported version.
        supported: u32,
    },

    /// Failed to parse a unit literal (duration, bandwidth, byte size, or percent).
    #[error("invalid {kind} `{input}`: {reason}")]
    InvalidUnit {
        /// Kind of unit (`duration`, `bandwidth`, `byte size`, `percent`).
        kind: &'static str,
        /// Original raw input.
        input: String,
        /// Specific reason parsing failed.
        reason: String,
    },

    /// Failed to parse or evaluate a tuning expression.
    #[error("invalid expression `{expr}`: {reason}")]
    InvalidExpr {
        /// Original expression text.
        expr: String,
        /// Failure explanation.
        reason: String,
    },

    /// An expression referenced `bdp` when `[network]` was not present.
    #[error("expression `{expr}` in `{field}` references `bdp`, but `[network]` is not configured")]
    MissingNetworkForBdp {
        /// Profile field path (e.g. `socket.quic_public.recv_buffer`).
        field: String,
        /// Original expression text.
        expr: String,
    },

    /// A section referenced another named section that does not exist.
    #[error("{section} references unknown socket `{socket}`")]
    UnknownSocketRef {
        /// Referring section (e.g. `quinn.public`).
        section: String,
        /// Missing socket section name.
        socket: String,
    },

    /// Invalid regex in a `[[...when]]` host matcher.
    #[error("invalid regex `{pattern}` in {context}: {source}")]
    InvalidRegex {
        /// Section/rule context.
        context: String,
        /// Invalid regex pattern.
        pattern: String,
        /// Underlying regex error.
        #[source]
        source: regex::Error,
    },

    /// Invalid semver requirement in a `[[...when]]` kernel matcher.
    #[error("invalid kernel semver range `{req}` in {context}: {source}")]
    InvalidKernelRange {
        /// Section/rule context.
        context: String,
        /// Invalid semver requirement string.
        req: String,
        /// Underlying semver parse error.
        #[source]
        source: semver::Error,
    },

    /// Generic semantic validation failure on a specific profile field.
    #[error("validation error in `{field}`: {reason}")]
    Validation {
        /// Profile field path.
        field: String,
        /// Why the value is invalid.
        reason: String,
    },

    /// A requested named section does not exist in the profile.
    #[error("unknown {kind} section `{name}`")]
    UnknownSection {
        /// Section kind (`runtime`, `socket`, `quinn`, `h2`, `http1`).
        kind: &'static str,
        /// Requested section name.
        name: String,
    },

    /// Failed to build a Tokio runtime from a resolved runtime section.
    #[error("failed to build Tokio runtime `{name}`: {source}")]
    RuntimeBuild {
        /// Runtime section name.
        name: String,
        /// Underlying Tokio builder I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to create, configure, bind, or inspect a socket.
    #[error("socket `{section}` {op} failed: {source}")]
    Socket {
        /// Socket section name.
        section: String,
        /// Failing socket operation (e.g. `create`, `SO_RCVBUF`, `bind`).
        op: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A configured socket option is unsupported on the current target OS.
    #[error("socket `{section}` option `{option}` is unsupported on this platform: {reason}")]
    UnsupportedOption {
        /// Socket section name.
        section: String,
        /// Option name.
        option: &'static str,
        /// Explanation.
        reason: String,
    },
}
