//! Bounded expression parser and evaluator for tuning profile values
//! (`cgroup`, `bdp`, byte literals, arithmetic, `"auto"`, and safe bounds).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::Error;
use crate::units::byte_unit_multiplier;

/// Maximum byte length allowed for any expression string.
pub const MAX_EXPR_LEN: usize = 256;
/// Maximum recursion / parenthesization depth allowed while parsing.
pub const MAX_EXPR_DEPTH: usize = 16;

/// Inclusive bounds (`min <= max`) applied after evaluating an expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    min: u64,
    max: u64,
}

impl Bounds {
    /// Construct inclusive `[min, max]` bounds.
    ///
    /// # Panics
    ///
    /// Panics if `min > max`. For fallible construction from runtime values,
    /// use [`Self::try_new`].
    #[must_use]
    pub const fn new(min: u64, max: u64) -> Self {
        assert!(min <= max, "Bounds::new requires min <= max");
        Self { min, max }
    }

    /// Fallibly construct inclusive `[min, max]` bounds, returning an error if
    /// `min > max`.
    pub fn try_new(min: u64, max: u64) -> Result<Self, Error> {
        if min > max {
            return Err(Error::Validation {
                field: "bounds".to_owned(),
                reason: format!("min ({min}) must not exceed max ({max})"),
            });
        }
        Ok(Self { min, max })
    }

    /// Return the inclusive lower bound.
    #[must_use]
    pub const fn min(self) -> u64 {
        self.min
    }

    /// Return the inclusive upper bound.
    #[must_use]
    pub const fn max(self) -> u64 {
        self.max
    }

    /// Default bounds for thread counts (`1..=1024`).
    pub const WORKER_THREADS: Self = Self { min: 1, max: 1024 };

    /// Default bounds for socket/protocol byte buffers and windows (`16 KiB..=1 GiB`).
    pub const BUFFER_BYTES: Self = Self {
        min: 16 * 1024,
        max: 1024 * 1024 * 1024,
    };
}

/// Result of evaluating an expression with bounds applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EvaluatedValue {
    /// Value produced by the expression prior to clamping.
    pub raw: u64,
    /// Effective value after clamping into `Bounds`.
    pub effective: u64,
    /// Whether `raw` was clamped to `Bounds`.
    pub clamped: bool,
}

/// Host and network variables available during expression evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EvalContext {
    /// Available logical CPUs (respecting affinity and cgroup quotas).
    pub cgroup: usize,
    /// Clamped bandwidth-delay product in bytes from `[network]`, if present.
    pub bdp: Option<u64>,
}

/// Value that can either be `"auto"` (leave library adaptive default unset) or
/// a concrete integer `T`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoOr<T> {
    /// Defer to the underlying library's adaptive tuning.
    Auto,
    /// Explicit numeric setting.
    Value(T),
}

impl<T: Serialize> Serialize for AutoOr<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::Value(v) => v.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for AutoOr<u32> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AutoOrU32Visitor;

        impl de::Visitor<'_> for AutoOrU32Visitor {
            type Value = AutoOr<u32>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("`\"auto\"` or a non-negative integer")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(AutoOr::Value)
                    .map_err(|_| E::custom(format!("integer {v} out of u32 range")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(AutoOr::Value)
                    .map_err(|_| E::custom(format!("integer {v} out of u32 range")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.trim().eq_ignore_ascii_case("auto") {
                    Ok(AutoOr::Auto)
                } else {
                    Err(E::custom(format!(
                        "expected `\"auto\"` or an integer, got `{v}`"
                    )))
                }
            }
        }

        deserializer.deserialize_any(AutoOrU32Visitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExprKind {
    Count,
    Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Number(Rational),
    Var(Var),
    Plus,
    Minus,
    Star,
    Slash,
    LParen,
    RParen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Var {
    Cgroup,
    Bdp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ast {
    Literal(Rational),
    Var(Var),
    Binary {
        op: BinOp,
        left: Box<Self>,
        right: Box<Self>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
}

/// Exact rational number `num / den` (`den > 0`) with checked `i128` arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rational {
    num: i128,
    den: i128,
}

impl Rational {
    fn from_u64(v: u64) -> Self {
        Self {
            num: i128::from(v),
            den: 1,
        }
    }

    fn new(num: i128, den: i128) -> Result<Self, String> {
        if den == 0 {
            return Err("division by zero".to_owned());
        }
        let (num, den) = if den < 0 {
            (
                num.checked_neg().ok_or("numeric overflow")?,
                den.checked_neg().ok_or("numeric overflow")?,
            )
        } else {
            (num, den)
        };
        let g = gcd(num.unsigned_abs(), den.unsigned_abs());
        let g_i128 = i128::try_from(g).map_err(|_| "numeric overflow".to_owned())?;
        Ok(Self {
            num: num / g_i128,
            den: den / g_i128,
        })
    }

    fn parse_decimal(s: &str) -> Result<Self, String> {
        let (int_str, frac_str) = match s.split_once('.') {
            Some((a, b)) => (a, b),
            None => (s, ""),
        };
        if frac_str.len() > 9 {
            return Err("at most 9 fractional digits are supported".to_owned());
        }
        let int_part: i128 = int_str.parse().map_err(|_| "numeric literal overflow")?;
        if frac_str.is_empty() {
            return Ok(Self {
                num: int_part,
                den: 1,
            });
        }
        let scale = 10i128.pow(u32::try_from(frac_str.len()).unwrap_or(9));
        let frac_part: i128 = frac_str.parse().map_err(|_| "numeric literal overflow")?;
        let num = int_part
            .checked_mul(scale)
            .and_then(|v| v.checked_add(frac_part))
            .ok_or("numeric literal overflow")?;
        Self::new(num, scale)
    }

    fn checked_add(self, rhs: Self) -> Result<Self, String> {
        let num = self
            .num
            .checked_mul(rhs.den)
            .and_then(|a| rhs.num.checked_mul(self.den).and_then(|b| a.checked_add(b)))
            .ok_or("numeric overflow")?;
        let den = self.den.checked_mul(rhs.den).ok_or("numeric overflow")?;
        Self::new(num, den)
    }

    fn checked_sub(self, rhs: Self) -> Result<Self, String> {
        let num = self
            .num
            .checked_mul(rhs.den)
            .and_then(|a| rhs.num.checked_mul(self.den).and_then(|b| a.checked_sub(b)))
            .ok_or("numeric overflow")?;
        let den = self.den.checked_mul(rhs.den).ok_or("numeric overflow")?;
        Self::new(num, den)
    }

    fn checked_mul(self, rhs: Self) -> Result<Self, String> {
        let num = self.num.checked_mul(rhs.num).ok_or("numeric overflow")?;
        let den = self.den.checked_mul(rhs.den).ok_or("numeric overflow")?;
        Self::new(num, den)
    }

    fn checked_div(self, rhs: Self) -> Result<Self, String> {
        if rhs.num == 0 {
            return Err("division by zero".to_owned());
        }
        let num = self.num.checked_mul(rhs.den).ok_or("numeric overflow")?;
        let den = self.den.checked_mul(rhs.num).ok_or("numeric overflow")?;
        Self::new(num, den)
    }

    fn to_u64_floor(self) -> Result<u64, String> {
        if self.num < 0 {
            return Err("expression evaluated to a negative value".to_owned());
        }
        let q = self.num / self.den;
        u64::try_from(q).map_err(|_| "evaluated value exceeds u64 range".to_owned())
    }
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

fn tokenize(input: &str, kind: ExprKind) -> Result<Vec<Token>, Error> {
    if input.len() > MAX_EXPR_LEN {
        return Err(Error::InvalidExpr {
            expr: input.to_owned(),
            reason: format!("expression exceeds maximum length of {MAX_EXPR_LEN} bytes"),
        });
    }
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                let mut saw_dot = false;
                while i < bytes.len() {
                    if bytes[i].is_ascii_digit() {
                        i += 1;
                    } else if bytes[i] == b'.' && !saw_dot {
                        saw_dot = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                let num_end = i;
                if bytes[num_end - 1] == b'.' {
                    return Err(Error::InvalidExpr {
                        expr: input.to_owned(),
                        reason: format!("malformed decimal literal `{}`", &input[start..num_end]),
                    });
                }
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                if i > num_end {
                    if kind != ExprKind::Bytes {
                        return Err(Error::InvalidExpr {
                            expr: input.to_owned(),
                            reason: format!(
                                "byte size literal `{}` is not allowed in a count expression",
                                &input[start..i]
                            ),
                        });
                    }
                    let base =
                        Rational::parse_decimal(&input[start..num_end]).map_err(|reason| {
                            Error::InvalidExpr {
                                expr: input.to_owned(),
                                reason,
                            }
                        })?;
                    let mult = byte_unit_multiplier(&input[num_end..i]).map_err(|reason| {
                        Error::InvalidExpr {
                            expr: input.to_owned(),
                            reason,
                        }
                    })?;
                    let mult_i128 = i128::try_from(mult).map_err(|_| Error::InvalidExpr {
                        expr: input.to_owned(),
                        reason: "numeric overflow".to_owned(),
                    })?;
                    let r = base
                        .checked_mul(Rational {
                            num: mult_i128,
                            den: 1,
                        })
                        .map_err(|reason| Error::InvalidExpr {
                            expr: input.to_owned(),
                            reason,
                        })?;
                    tokens.push(Token::Number(r));
                } else {
                    let r = Rational::parse_decimal(&input[start..num_end]).map_err(|reason| {
                        Error::InvalidExpr {
                            expr: input.to_owned(),
                            reason,
                        }
                    })?;
                    tokens.push(Token::Number(r));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &input[start..i];
                let var = match ident {
                    "cgroup" => {
                        if kind != ExprKind::Count {
                            return Err(Error::InvalidExpr {
                                expr: input.to_owned(),
                                reason: "variable `cgroup` is not allowed in a byte expression"
                                    .to_owned(),
                            });
                        }
                        Var::Cgroup
                    }
                    "bdp" => {
                        if kind != ExprKind::Bytes {
                            return Err(Error::InvalidExpr {
                                expr: input.to_owned(),
                                reason: "variable `bdp` is not allowed in a count expression"
                                    .to_owned(),
                            });
                        }
                        Var::Bdp
                    }
                    other => {
                        return Err(Error::InvalidExpr {
                            expr: input.to_owned(),
                            reason: format!("unknown variable `{other}`"),
                        });
                    }
                };
                tokens.push(Token::Var(var));
            }
            _ => {
                return Err(Error::InvalidExpr {
                    expr: input.to_owned(),
                    reason: format!(
                        "unexpected character `{}`",
                        input[i..].chars().next().unwrap_or('?')
                    ),
                });
            }
        }
    }
    if tokens.is_empty() {
        return Err(Error::InvalidExpr {
            expr: input.to_owned(),
            reason: "empty expression".to_owned(),
        });
    }
    Ok(tokens)
}

struct Parser<'a> {
    raw: &'a str,
    tokens: Vec<Token>,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(raw: &'a str, kind: ExprKind) -> Result<Ast, Error> {
        let tokens = tokenize(raw, kind)?;
        let mut parser = Self {
            raw,
            tokens,
            pos: 0,
        };
        let ast = parser.parse_additive(0)?;
        if parser.pos < parser.tokens.len() {
            return Err(Error::InvalidExpr {
                expr: raw.to_owned(),
                reason: "unexpected trailing tokens".to_owned(),
            });
        }
        ast.validate_static(raw)?;
        Ok(ast)
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn parse_additive(&mut self, depth: usize) -> Result<Ast, Error> {
        let mut lhs = self.parse_multiplicative(depth)?;
        while let Some(op) = match self.peek() {
            Some(Token::Plus) => Some(BinOp::Add),
            Some(Token::Minus) => Some(BinOp::Sub),
            _ => None,
        } {
            self.pos += 1;
            let rhs = self.parse_multiplicative(depth)?;
            lhs = Ast::Binary {
                op,
                left: Box::new(lhs),
                right: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self, depth: usize) -> Result<Ast, Error> {
        let mut lhs = self.parse_primary(depth)?;
        while let Some(op) = match self.peek() {
            Some(Token::Star) => Some(BinOp::Mul),
            Some(Token::Slash) => Some(BinOp::Div),
            _ => None,
        } {
            self.pos += 1;
            let rhs = self.parse_primary(depth)?;
            lhs = Ast::Binary {
                op,
                left: Box::new(lhs),
                right: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Ast, Error> {
        if depth > MAX_EXPR_DEPTH {
            return Err(Error::InvalidExpr {
                expr: self.raw.to_owned(),
                reason: format!("expression nesting exceeds maximum depth of {MAX_EXPR_DEPTH}"),
            });
        }
        match self.peek().cloned() {
            Some(Token::Number(r)) => {
                self.pos += 1;
                Ok(Ast::Literal(r))
            }
            Some(Token::Var(v)) => {
                self.pos += 1;
                Ok(Ast::Var(v))
            }
            Some(Token::LParen) => {
                self.pos += 1;
                let inner = self.parse_additive(depth + 1)?;
                match self.peek() {
                    Some(Token::RParen) => {
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => Err(Error::InvalidExpr {
                        expr: self.raw.to_owned(),
                        reason: "unclosed parenthesis".to_owned(),
                    }),
                }
            }
            _ => Err(Error::InvalidExpr {
                expr: self.raw.to_owned(),
                reason: "expected a number, variable, or `(`".to_owned(),
            }),
        }
    }
}

impl Ast {
    fn uses_bdp(&self) -> bool {
        match self {
            Self::Literal(_) => false,
            Self::Var(Var::Bdp) => true,
            Self::Var(Var::Cgroup) => false,
            Self::Binary { left, right, .. } => left.uses_bdp() || right.uses_bdp(),
        }
    }

    fn validate_static(&self, raw: &str) -> Result<(), Error> {
        if let Some(r) = self.eval_const(raw)? {
            r.to_u64_floor().map_err(|reason| Error::InvalidExpr {
                expr: raw.to_owned(),
                reason,
            })?;
        }
        Ok(())
    }

    fn eval_const(&self, raw: &str) -> Result<Option<Rational>, Error> {
        match self {
            Self::Literal(r) => Ok(Some(*r)),
            Self::Var(_) => Ok(None),
            Self::Binary { op, left, right } => {
                let l = left.eval_const(raw)?;
                let r = right.eval_const(raw)?;
                if matches!(op, BinOp::Div) && r.is_some_and(|rv| rv.num == 0) {
                    return Err(Error::InvalidExpr {
                        expr: raw.to_owned(),
                        reason: "division by zero".to_owned(),
                    });
                }
                match (l, r) {
                    (Some(lv), Some(rv)) => {
                        let res = match op {
                            BinOp::Add => lv.checked_add(rv),
                            BinOp::Sub => lv.checked_sub(rv),
                            BinOp::Mul => lv.checked_mul(rv),
                            BinOp::Div => lv.checked_div(rv),
                        };
                        res.map(Some).map_err(|reason| Error::InvalidExpr {
                            expr: raw.to_owned(),
                            reason,
                        })
                    }
                    _ => Ok(None),
                }
            }
        }
    }

    fn eval(&self, raw: &str, ctx: &EvalContext) -> Result<Rational, Error> {
        match self {
            Self::Literal(r) => Ok(*r),
            Self::Var(Var::Cgroup) => {
                let cgroup = u64::try_from(ctx.cgroup).map_err(|_| Error::InvalidExpr {
                    expr: raw.to_owned(),
                    reason: "cgroup value exceeds u64 range".to_owned(),
                })?;
                Ok(Rational::from_u64(cgroup))
            }
            Self::Var(Var::Bdp) => {
                let bdp = ctx.bdp.ok_or_else(|| Error::InvalidExpr {
                    expr: raw.to_owned(),
                    reason: "`bdp` is unavailable because `[network]` is not configured".to_owned(),
                })?;
                Ok(Rational::from_u64(bdp))
            }
            Self::Binary { op, left, right } => {
                let l = left.eval(raw, ctx)?;
                let r = right.eval(raw, ctx)?;
                let res = match op {
                    BinOp::Add => l.checked_add(r),
                    BinOp::Sub => l.checked_sub(r),
                    BinOp::Mul => l.checked_mul(r),
                    BinOp::Div => l.checked_div(r),
                };
                res.map_err(|reason| Error::InvalidExpr {
                    expr: raw.to_owned(),
                    reason,
                })
            }
        }
    }
}

/// An expression that evaluates to a count (e.g. `4`, `"cgroup"`, `"cgroup / 2"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountExpr {
    raw: String,
    ast: Ast,
}

impl CountExpr {
    /// Construct a constant count expression from an integer.
    #[must_use]
    pub fn from_u64(value: u64) -> Self {
        Self {
            raw: value.to_string(),
            ast: Ast::Literal(Rational::from_u64(value)),
        }
    }

    /// Original expression string (or decimal integer text).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Evaluate the expression against `ctx` and clamp the result to `bounds`.
    pub fn evaluate(&self, ctx: &EvalContext, bounds: Bounds) -> Result<EvaluatedValue, Error> {
        let rational = self.ast.eval(&self.raw, ctx)?;
        let raw = rational
            .to_u64_floor()
            .map_err(|reason| Error::InvalidExpr {
                expr: self.raw.clone(),
                reason,
            })?;
        let effective = raw.clamp(bounds.min, bounds.max);
        Ok(EvaluatedValue {
            raw,
            effective,
            clamped: effective != raw,
        })
    }
}

impl FromStr for CountExpr {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ast = Parser::parse(s, ExprKind::Count)?;
        Ok(Self {
            raw: s.trim().to_owned(),
            ast,
        })
    }
}

impl fmt::Display for CountExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for CountExpr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for CountExpr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CountExprVisitor;

        impl de::Visitor<'_> for CountExprVisitor {
            type Value = CountExpr;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a non-negative integer or expression such as `\"cgroup\"`")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(CountExpr::from_u64(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map(CountExpr::from_u64)
                    .map_err(|_| E::custom(format!("count must be non-negative, got {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_any(CountExprVisitor)
    }
}

/// An expression that evaluates to a byte size (e.g. `1048576`, `"16KiB"`,
/// `"bdp"`, `"bdp * 2"`, `"bdp * 4"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteExpr {
    raw: String,
    ast: Ast,
}

impl ByteExpr {
    /// Construct a constant byte expression from an integer byte count.
    #[must_use]
    pub fn from_bytes(bytes: u64) -> Self {
        Self {
            raw: bytes.to_string(),
            ast: Ast::Literal(Rational::from_u64(bytes)),
        }
    }

    /// Original expression string (or decimal integer text).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Return `true` if the expression references `bdp`.
    #[must_use]
    pub fn uses_bdp(&self) -> bool {
        self.ast.uses_bdp()
    }

    /// Evaluate the expression against `ctx` and clamp the result to `bounds`.
    pub fn evaluate(&self, ctx: &EvalContext, bounds: Bounds) -> Result<EvaluatedValue, Error> {
        let rational = self.ast.eval(&self.raw, ctx)?;
        let raw = rational
            .to_u64_floor()
            .map_err(|reason| Error::InvalidExpr {
                expr: self.raw.clone(),
                reason,
            })?;
        let effective = raw.clamp(bounds.min, bounds.max);
        Ok(EvaluatedValue {
            raw,
            effective,
            clamped: effective != raw,
        })
    }
}

impl FromStr for ByteExpr {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ast = Parser::parse(s, ExprKind::Bytes)?;
        Ok(Self {
            raw: s.trim().to_owned(),
            ast,
        })
    }
}

impl fmt::Display for ByteExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for ByteExpr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for ByteExpr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteExprVisitor;

        impl de::Visitor<'_> for ByteExprVisitor {
            type Value = ByteExpr;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a non-negative integer, size literal, or `bdp` expression")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(ByteExpr::from_bytes(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v).map(ByteExpr::from_bytes).map_err(|_| {
                    E::custom(format!("byte expression must be non-negative, got {v}"))
                })
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_any(ByteExprVisitor)
    }
}
