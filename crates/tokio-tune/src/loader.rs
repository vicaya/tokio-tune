//! Profile discovery and loading from `TOKIO_TUNE_PROFILE`, disk, or embedded TOML.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::{Error, Profile};

/// Environment variable checked first during profile discovery.
pub const ENV_PROFILE_PATH: &str = "TOKIO_TUNE_PROFILE";

/// Describes where a [`Profile`] was loaded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileSource {
    /// Loaded from the path specified in [`ENV_PROFILE_PATH`].
    EnvPath(PathBuf),
    /// Loaded from an explicit file path.
    File(PathBuf),
    /// Parsed from an embedded TOML string (e.g. `include_str!`).
    Embedded,
}

impl Profile {
    /// Parse and validate a `schema_version = 2` profile from TOML text.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, Error> {
        let profile: Self = toml::from_str(toml_str)?;
        profile.validate()?;
        Ok(profile)
    }

    /// Read, parse, and validate a profile from a file on disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let contents = fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&contents)
    }

    /// Discover a profile using the process environment:
    ///
    /// 1. If [`ENV_PROFILE_PATH`] (`TOKIO_TUNE_PROFILE`) is set and non-empty,
    ///    load and validate that OS path verbatim (preserving non-UTF-8 bytes
    ///    and any leading/trailing spaces).
    /// 2. Otherwise, if `embedded` is `Some(toml_str)`, parse and validate it.
    /// 3. Otherwise, return [`Error::NoProfileConfigured`].
    pub fn discover(embedded: Option<&str>) -> Result<(Self, ProfileSource), Error> {
        Self::discover_with_env(|key| std::env::var_os(key), embedded)
    }

    /// Same as [`Self::discover`], but reads environment variables through `get_env`
    /// so callers and tests can inject raw OS environment values without mutating
    /// process state.
    pub fn discover_with_env<F>(
        get_env: F,
        embedded: Option<&str>,
    ) -> Result<(Self, ProfileSource), Error>
    where
        F: FnOnce(&str) -> Option<OsString>,
    {
        if let Some(raw_path) = get_env(ENV_PROFILE_PATH)
            && !raw_path.is_empty()
        {
            let path = PathBuf::from(raw_path);
            let profile = Self::from_file(&path)?;
            return Ok((profile, ProfileSource::EnvPath(path)));
        }
        if let Some(toml_str) = embedded {
            let profile = Self::from_toml_str(toml_str)?;
            return Ok((profile, ProfileSource::Embedded));
        }
        Err(Error::NoProfileConfigured)
    }
}
