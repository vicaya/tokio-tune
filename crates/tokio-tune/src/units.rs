//! Human-readable unit types used in `profile.toml` (durations, bandwidths,
//! byte sizes, and percentages).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::Error;

/// Minimum safe clamped BDP (16 KiB).
pub const MIN_BDP_BYTES: u64 = 16 * 1024;
/// Maximum safe clamped BDP (256 MiB).
pub const MAX_BDP_BYTES: u64 = 256 * 1024 * 1024;

/// Parse a non-negative integer or decimal ASCII number into exact
/// `(integer_part, fractional_part, fractional_digits)` without floating-point
/// rounding. Rejects signs, underscores, empty strings, and >9 fractional digits.
pub(crate) fn split_decimal_and_suffix(input: &str) -> Result<(&str, &str), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty value".to_owned());
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut saw_dot = false;
    let mut saw_digit = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            i += 1;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return Err("expected a non-negative number".to_owned());
    }
    let num = &trimmed[..i];
    if num.starts_with('.') || num.ends_with('.') {
        return Err("malformed decimal number".to_owned());
    }
    let suffix = trimmed[i..].trim();
    Ok((num, suffix))
}

/// Multiply a non-negative decimal string by `multiplier` using exact `u128`
/// integer arithmetic, truncating toward zero only at the final unit scale.
pub(crate) fn scale_decimal_to_u64(num: &str, multiplier: u128) -> Result<u64, String> {
    let (int_str, frac_str) = match num.split_once('.') {
        Some((a, b)) => (a, b),
        None => (num, ""),
    };
    if frac_str.len() > 9 {
        return Err("at most 9 fractional digits are supported".to_owned());
    }
    let int_part: u128 = int_str
        .parse()
        .map_err(|_| "numeric value overflow".to_owned())?;
    let int_scaled = int_part
        .checked_mul(multiplier)
        .ok_or_else(|| "numeric value overflow".to_owned())?;

    let frac_scaled = if frac_str.is_empty() {
        0u128
    } else {
        let frac_part: u128 = frac_str
            .parse()
            .map_err(|_| "numeric value overflow".to_owned())?;
        let scale = 10u128.pow(u32::try_from(frac_str.len()).unwrap_or(9));
        frac_part
            .checked_mul(multiplier)
            .ok_or_else(|| "numeric value overflow".to_owned())?
            / scale
    };

    let total = int_scaled
        .checked_add(frac_scaled)
        .ok_or_else(|| "numeric value overflow".to_owned())?;
    u64::try_from(total).map_err(|_| "value exceeds u64 range".to_owned())
}

/// A human-readable duration such as `"80ms"`, `"15s"`, `"50us"`, or `"1.5s"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurationSpec(Duration);

impl DurationSpec {
    /// Construct from a standard library [`Duration`].
    #[must_use]
    pub const fn new(duration: Duration) -> Self {
        Self(duration)
    }

    /// Return the underlying [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        self.0
    }

    /// Return `true` when the duration is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0.is_zero()
    }
}

impl From<Duration> for DurationSpec {
    fn from(value: Duration) -> Self {
        Self(value)
    }
}

impl From<DurationSpec> for Duration {
    fn from(value: DurationSpec) -> Self {
        value.0
    }
}

impl FromStr for DurationSpec {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (num, suffix) =
            split_decimal_and_suffix(input).map_err(|reason| Error::InvalidUnit {
                kind: "duration",
                input: input.to_owned(),
                reason,
            })?;
        let ns_multiplier: u128 = match suffix {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            "" => {
                return Err(Error::InvalidUnit {
                    kind: "duration",
                    input: input.to_owned(),
                    reason: "missing duration unit (expected ns, us, ms, s, m, or h)".to_owned(),
                });
            }
            other => {
                return Err(Error::InvalidUnit {
                    kind: "duration",
                    input: input.to_owned(),
                    reason: format!("unknown duration unit `{other}`"),
                });
            }
        };
        let nanos =
            scale_decimal_to_u64(num, ns_multiplier).map_err(|reason| Error::InvalidUnit {
                kind: "duration",
                input: input.to_owned(),
                reason,
            })?;
        Ok(Self(Duration::from_nanos(nanos)))
    }
}

impl fmt::Display for DurationSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ns = self.0.as_nanos();
        if ns == 0 {
            write!(f, "0ms")
        } else if ns.is_multiple_of(3_600_000_000_000) {
            write!(f, "{}h", ns / 3_600_000_000_000)
        } else if ns.is_multiple_of(60_000_000_000) {
            write!(f, "{}m", ns / 60_000_000_000)
        } else if ns.is_multiple_of(1_000_000_000) {
            write!(f, "{}s", ns / 1_000_000_000)
        } else if ns.is_multiple_of(1_000_000) {
            write!(f, "{}ms", ns / 1_000_000)
        } else if ns.is_multiple_of(1_000) {
            write!(f, "{}us", ns / 1_000)
        } else {
            write!(f, "{ns}ns")
        }
    }
}

impl Serialize for DurationSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for DurationSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// Network bandwidth stored in bits per second (e.g. `"1Gbit"`, `"100Mbit"`, `"10Gbps"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bandwidth(u64);

impl Bandwidth {
    /// Construct from a raw bits-per-second value.
    #[must_use]
    pub const fn from_bits_per_sec(bps: u64) -> Self {
        Self(bps)
    }

    /// Return the bandwidth in bits per second.
    #[must_use]
    pub const fn bits_per_sec(self) -> u64 {
        self.0
    }

    /// Compute raw bandwidth-delay product in bytes:
    /// `floor(bits_per_sec * rtt_nanos / (8 * 10^9))`.
    #[must_use]
    pub fn raw_bdp_bytes(self, rtt: Duration) -> u64 {
        let bits = u128::from(self.0).saturating_mul(rtt.as_nanos());
        let bytes = bits / 8_000_000_000u128;
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }

    /// Compute the BDP in bytes clamped to [`MIN_BDP_BYTES`]..=[`MAX_BDP_BYTES`].
    #[must_use]
    pub fn clamped_bdp_bytes(self, rtt: Duration) -> u64 {
        self.raw_bdp_bytes(rtt).clamp(MIN_BDP_BYTES, MAX_BDP_BYTES)
    }
}

impl FromStr for Bandwidth {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (num, suffix) =
            split_decimal_and_suffix(input).map_err(|reason| Error::InvalidUnit {
                kind: "bandwidth",
                input: input.to_owned(),
                reason,
            })?;
        let bps_multiplier: u128 = match suffix {
            "bit" | "bps" | "bit/s" => 1,
            "kbit" | "Kbit" | "kbps" | "Kbps" | "kbit/s" | "Kbit/s" => 1_000,
            "Mbit" | "mbit" | "Mbps" | "mbps" | "Mbit/s" => 1_000_000,
            "Gbit" | "gbit" | "Gbps" | "gbps" | "Gbit/s" => 1_000_000_000,
            "Tbit" | "tbit" | "Tbps" | "tbps" | "Tbit/s" => 1_000_000_000_000,
            "B/s" => 8,
            "KB/s" | "kB/s" => 8 * 1_000,
            "MB/s" => 8 * 1_000_000,
            "GB/s" => 8 * 1_000_000_000,
            "KiB/s" => 8 * 1_024,
            "MiB/s" => 8 * 1_024 * 1_024,
            "GiB/s" => 8 * 1_024 * 1_024 * 1_024,
            "" => {
                return Err(Error::InvalidUnit {
                    kind: "bandwidth",
                    input: input.to_owned(),
                    reason: "missing bandwidth unit (e.g. Mbit, Gbit, Gbps)".to_owned(),
                });
            }
            other => {
                return Err(Error::InvalidUnit {
                    kind: "bandwidth",
                    input: input.to_owned(),
                    reason: format!("unknown bandwidth unit `{other}`"),
                });
            }
        };
        let bps =
            scale_decimal_to_u64(num, bps_multiplier).map_err(|reason| Error::InvalidUnit {
                kind: "bandwidth",
                input: input.to_owned(),
                reason,
            })?;
        Ok(Self(bps))
    }
}

impl fmt::Display for Bandwidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bps = self.0;
        if bps == 0 {
            write!(f, "0bit")
        } else if bps.is_multiple_of(1_000_000_000_000) {
            write!(f, "{}Tbit", bps / 1_000_000_000_000)
        } else if bps.is_multiple_of(1_000_000_000) {
            write!(f, "{}Gbit", bps / 1_000_000_000)
        } else if bps.is_multiple_of(1_000_000) {
            write!(f, "{}Mbit", bps / 1_000_000)
        } else if bps.is_multiple_of(1_000) {
            write!(f, "{}kbit", bps / 1_000)
        } else {
            write!(f, "{bps}bit")
        }
    }
}

impl Serialize for Bandwidth {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Bandwidth {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// A byte count parsed from either an integer or a suffixed string
/// (`B`, `KiB`, `MiB`, `GiB`, `TiB`, `KB`, `MB`, `GB`, `TB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteSize(u64);

impl ByteSize {
    /// Construct from a raw byte count.
    #[must_use]
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// Return the value in bytes.
    #[must_use]
    pub const fn as_bytes(self) -> u64 {
        self.0
    }
}

/// Return the byte multiplier for a byte-size unit suffix (`""`, `"B"`,
/// `"KiB"`, `"MiB"`, `"GiB"`, `"TiB"`, `"KB"`, `"kB"`, `"MB"`, `"GB"`, `"TB"`).
pub(crate) fn byte_unit_multiplier(suffix: &str) -> Result<u128, String> {
    match suffix {
        "" | "B" => Ok(1),
        "KiB" => Ok(1_024),
        "MiB" => Ok(1_024 * 1_024),
        "GiB" => Ok(1_024 * 1_024 * 1_024),
        "TiB" => Ok(1_024u128.pow(4)),
        "KB" | "kB" => Ok(1_000),
        "MB" => Ok(1_000 * 1_000),
        "GB" => Ok(1_000 * 1_000 * 1_000),
        "TB" => Ok(1_000u128.pow(4)),
        other => Err(format!("unknown byte size unit `{other}`")),
    }
}

impl FromStr for ByteSize {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (num, suffix) =
            split_decimal_and_suffix(input).map_err(|reason| Error::InvalidUnit {
                kind: "byte size",
                input: input.to_owned(),
                reason,
            })?;
        let mult = byte_unit_multiplier(suffix).map_err(|reason| Error::InvalidUnit {
            kind: "byte size",
            input: input.to_owned(),
            reason,
        })?;
        let bytes = scale_decimal_to_u64(num, mult).map_err(|reason| Error::InvalidUnit {
            kind: "byte size",
            input: input.to_owned(),
            reason,
        })?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        if b == 0 {
            write!(f, "0B")
        } else if b.is_multiple_of(1_024 * 1_024 * 1_024) {
            write!(f, "{}GiB", b / (1_024 * 1_024 * 1_024))
        } else if b.is_multiple_of(1_024 * 1_024) {
            write!(f, "{}MiB", b / (1_024 * 1_024))
        } else if b.is_multiple_of(1_024) {
            write!(f, "{}KiB", b / 1_024)
        } else {
            write!(f, "{b}B")
        }
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteSizeVisitor;

        impl de::Visitor<'_> for ByteSizeVisitor {
            type Value = ByteSize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a non-negative integer byte count or size string like `16KiB`")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(ByteSize(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom(format!("byte size must be non-negative, got {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_any(ByteSizeVisitor)
    }
}

/// A percentage value in `[0.0, 100.0]`, serialized as `"<value>%"` (e.g. `"0.01%"`).
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct Percent(f64);

impl Percent {
    /// Construct a percentage after checking it is finite and in `0.0..=100.0`.
    pub fn new(value: f64) -> Result<Self, Error> {
        if !value.is_finite() || !(0.0..=100.0).contains(&value) {
            return Err(Error::InvalidUnit {
                kind: "percent",
                input: value.to_string(),
                reason: "percent must be finite and within 0..=100".to_owned(),
            });
        }
        Ok(Self(value))
    }

    /// Return the percentage value in `0.0..=100.0`.
    #[must_use]
    pub const fn as_f64(self) -> f64 {
        self.0
    }
}

impl FromStr for Percent {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let trimmed = input.trim();
        let Some(num) = trimmed.strip_suffix('%') else {
            return Err(Error::InvalidUnit {
                kind: "percent",
                input: input.to_owned(),
                reason: "expected trailing `%`".to_owned(),
            });
        };
        let num = num.trim();
        if num.starts_with('+') || num.starts_with('-') {
            return Err(Error::InvalidUnit {
                kind: "percent",
                input: input.to_owned(),
                reason: "percent must be unsigned and within 0..=100".to_owned(),
            });
        }
        let value: f64 = num.parse().map_err(|_| Error::InvalidUnit {
            kind: "percent",
            input: input.to_owned(),
            reason: "invalid numeric percentage".to_owned(),
        })?;
        Self::new(value)
    }
}

impl fmt::Display for Percent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}%", self.0)
    }
}

impl Serialize for Percent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Percent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}
