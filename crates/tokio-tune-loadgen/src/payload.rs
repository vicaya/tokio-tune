//! Payload size ranges (e.g. `"1KiB..64KiB"`, `"4KiB"`) and deterministic
//! payload generation.

use std::fmt;
use std::str::FromStr;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio_tune::ByteSize;

use crate::Error;

/// Inclusive payload byte-size range `[min_bytes, max_bytes]` matching
/// `tokio-tune.toml` (`payload = "1KiB..64KiB"`, §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadRange {
    /// Minimum payload size in bytes.
    pub min_bytes: usize,
    /// Maximum payload size in bytes (`>= min_bytes`).
    pub max_bytes: usize,
}

impl PayloadRange {
    /// Construct a validated inclusive payload range.
    pub fn new(min_bytes: usize, max_bytes: usize) -> Result<Self, Error> {
        if min_bytes > max_bytes {
            return Err(Error::InvalidConfig {
                field: "payload".to_owned(),
                reason: format!("min_bytes ({min_bytes}) must be <= max_bytes ({max_bytes})"),
            });
        }
        Ok(Self {
            min_bytes,
            max_bytes,
        })
    }

    /// Construct a fixed-size payload range (`size..=size`).
    #[must_use]
    pub const fn fixed(bytes: usize) -> Self {
        Self {
            min_bytes: bytes,
            max_bytes: bytes,
        }
    }

    /// Deterministically pick a payload size in `[min_bytes, max_bytes]` for
    /// sequence number `seq` and `seed`.
    #[must_use]
    pub fn size_for(&self, seed: u64, seq: u64) -> usize {
        if self.min_bytes == self.max_bytes {
            return self.min_bytes;
        }
        let span = (self.max_bytes - self.min_bytes) as u64;
        let mix = splitmix64(seed.wrapping_add(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        let offset = if span == u64::MAX {
            mix
        } else {
            mix % (span + 1)
        };
        self.min_bytes + (offset as usize)
    }

    /// Generate a deterministic non-all-zero payload for `(seed, seq)`.
    #[must_use]
    pub fn generate(&self, seed: u64, seq: u64) -> Bytes {
        let len = self.size_for(seed, seq);
        let mut buf = vec![0u8; len];
        let mut state = splitmix64(seed ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9));
        let (chunks, rem) = buf.as_chunks_mut::<8>();
        for chunk in chunks {
            state = splitmix64(state);
            *chunk = state.to_le_bytes();
        }
        if !rem.is_empty() {
            state = splitmix64(state);
            let tail = state.to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
        Bytes::from(buf)
    }
}

impl Default for PayloadRange {
    fn default() -> Self {
        Self::fixed(1024)
    }
}

impl fmt::Display for PayloadRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.min_bytes == self.max_bytes {
            write!(f, "{}B", self.min_bytes)
        } else {
            write!(f, "{}B..{}B", self.min_bytes, self.max_bytes)
        }
    }
}

impl FromStr for PayloadRange {
    type Err = Error;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidConfig {
                field: "payload".to_owned(),
                reason: "payload size cannot be empty".to_owned(),
            });
        }
        let split = trimmed
            .split_once("..=")
            .or_else(|| trimmed.split_once(".."));
        if let Some((min_s, max_s)) = split {
            let min = parse_byte_size_usize(min_s.trim(), "payload.min")?;
            let max = parse_byte_size_usize(max_s.trim(), "payload.max")?;
            Self::new(min, max)
        } else {
            let exact = parse_byte_size_usize(trimmed, "payload")?;
            Ok(Self::fixed(exact))
        }
    }
}

fn parse_byte_size_usize(s: &str, field: &str) -> Result<usize, Error> {
    let parsed: ByteSize = s.parse().map_err(|e| Error::InvalidConfig {
        field: field.to_owned(),
        reason: format!("invalid byte size `{s}`: {e}"),
    })?;
    usize::try_from(parsed.as_bytes()).map_err(|_| Error::InvalidConfig {
        field: field.to_owned(),
        reason: format!("byte size `{s}` exceeds platform usize"),
    })
}

#[inline]
pub(crate) fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}
