//! Value types, values and the conditions scans and filters test them with.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use crate::error::{Error, ParseError, Result};

/// The type read at each address, in native byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueType {
    /// A signed 8-bit integer.
    I8,
    /// A signed 16-bit integer.
    I16,
    /// A signed 32-bit integer.
    I32,
    /// A signed 64-bit integer.
    I64,
    /// An unsigned 8-bit integer.
    U8,
    /// An unsigned 16-bit integer.
    U16,
    /// An unsigned 32-bit integer.
    U32,
    /// An unsigned 64-bit integer.
    U64,
    /// A 32-bit float.
    F32,
    /// A 64-bit float.
    F64,
}

impl ValueType {
    /// Every value type, integers first.
    pub const ALL: [ValueType; 10] = [
        ValueType::I8,
        ValueType::I16,
        ValueType::I32,
        ValueType::I64,
        ValueType::U8,
        ValueType::U16,
        ValueType::U32,
        ValueType::U64,
        ValueType::F32,
        ValueType::F64,
    ];

    /// Returns the size in bytes.
    pub fn size(self) -> usize {
        match self {
            ValueType::I8 | ValueType::U8 => 1,
            ValueType::I16 | ValueType::U16 => 2,
            ValueType::I32 | ValueType::U32 | ValueType::F32 => 4,
            ValueType::I64 | ValueType::U64 | ValueType::F64 => 8,
        }
    }

    /// Returns the Rust name, such as `f32`.
    pub fn name(self) -> &'static str {
        match self {
            ValueType::I8 => "i8",
            ValueType::I16 => "i16",
            ValueType::I32 => "i32",
            ValueType::I64 => "i64",
            ValueType::U8 => "u8",
            ValueType::U16 => "u16",
            ValueType::U32 => "u32",
            ValueType::U64 => "u64",
            ValueType::F32 => "f32",
            ValueType::F64 => "f64",
        }
    }

    /// Returns whether this is `f32` or `f64`.
    pub fn is_float(self) -> bool {
        matches!(self, ValueType::F32 | ValueType::F64)
    }

    /// Returns at least half the gap between floats of this type near `x`, the most that rounding a sum to it adds.
    fn half_step(self, x: f64) -> f64 {
        let epsilon = match self {
            ValueType::F32 => f32::EPSILON.into(),
            _ => f64::EPSILON,
        };
        x * epsilon / 2.0
    }

    /// Decodes a value of this type from the start of `b`, in native byte order.
    ///
    /// # Panics
    ///
    /// Panics if `b` is shorter than [`ValueType::size`].
    pub fn decode(self, b: &[u8]) -> Value {
        use bytemuck::pod_read_unaligned as at;
        let b = &b[..self.size()];
        match self {
            ValueType::I8 => Value::I8(at(b)),
            ValueType::I16 => Value::I16(at(b)),
            ValueType::I32 => Value::I32(at(b)),
            ValueType::I64 => Value::I64(at(b)),
            ValueType::U8 => Value::U8(at(b)),
            ValueType::U16 => Value::U16(at(b)),
            ValueType::U32 => Value::U32(at(b)),
            ValueType::U64 => Value::U64(at(b)),
            ValueType::F32 => Value::F32(at(b)),
            ValueType::F64 => Value::F64(at(b)),
        }
    }

    /// Parses a value of this type from decimal, `0x` hex, or negative integers.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] for text that is not a number or does not fit this type.
    pub fn parse(self, s: &str) -> Result<Value, ParseError> {
        let bad = |reason: String| ParseError::new(s, reason);
        let out = || bad(format!("out of range for {}", self.name()));
        if self.is_float() {
            let v = self.parse_float(s)?;
            // Only a number that is too large has digits, unlike `inf`.
            let is_too_large = matches!(v.num(), Num::Float(x) if x.is_infinite())
                && s.contains(|c: char| c.is_ascii_digit());
            return if is_too_large { Err(out()) } else { Ok(v) };
        }
        let neg = s.starts_with('-');
        let unsigned = s.strip_prefix(['-', '+']).unwrap_or(s);
        let hex = (unsigned.strip_prefix("0x")).or_else(|| unsigned.strip_prefix("0X"));
        let (digits, radix) = hex.map_or((unsigned, 10), |hex| (hex, 16));
        // The parser below takes a sign itself, so `--5` would read as 5.
        if digits.starts_with(['-', '+']) {
            return Err(bad(format!("not a {}: misplaced sign", self.name())));
        }
        let mag = i128::from_str_radix(digits, radix)
            .map_err(|e| bad(format!("not a {}: {e}", self.name())))?;
        let v = if neg { -mag } else { mag };
        Ok(match self {
            ValueType::I8 => Value::I8(v.try_into().map_err(|_| out())?),
            ValueType::I16 => Value::I16(v.try_into().map_err(|_| out())?),
            ValueType::I32 => Value::I32(v.try_into().map_err(|_| out())?),
            ValueType::I64 => Value::I64(v.try_into().map_err(|_| out())?),
            ValueType::U8 => Value::U8(v.try_into().map_err(|_| out())?),
            ValueType::U16 => Value::U16(v.try_into().map_err(|_| out())?),
            ValueType::U32 => Value::U32(v.try_into().map_err(|_| out())?),
            ValueType::U64 => Value::U64(v.try_into().map_err(|_| out())?),
            ValueType::F32 | ValueType::F64 => unreachable!("floats returned above"),
        })
    }

    /// Parses a float as Rust does, which turns a number too large for the type into infinity.
    fn parse_float(self, s: &str) -> Result<Value, ParseError> {
        let bad = |e| ParseError::new(s, format!("not a {}: {e}", self.name()));
        Ok(match self {
            ValueType::F32 => Value::F32(s.parse().map_err(bad)?),
            _ => Value::F64(s.parse().map_err(bad)?),
        })
    }
}

impl ValueType {
    /// Parses as [`ValueType::parse`] does, but a negative integer wraps for unsigned types.
    ///
    /// Wrapping matches subtraction, so a delta of -1 works for a u8.
    /// A number whose size does not fit the type is still an error.
    ///
    /// # Errors
    ///
    /// Fails as [`ValueType::parse`] does.
    pub fn parse_wrapping(self, s: &str) -> Result<Value, ParseError> {
        self.parse(s).or_else(|e| {
            let size = s.strip_prefix('-').and_then(|size| self.parse(size).ok());
            Ok(match size {
                Some(Value::U8(v)) => Value::U8(v.wrapping_neg()),
                Some(Value::U16(v)) => Value::U16(v.wrapping_neg()),
                Some(Value::U32(v)) => Value::U32(v.wrapping_neg()),
                Some(Value::U64(v)) => Value::U64(v.wrapping_neg()),
                _ => return Err(e),
            })
        })
    }
}

impl FromStr for ValueType {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        ValueType::ALL
            .into_iter()
            .find(|t| t.name().eq_ignore_ascii_case(s))
            .ok_or_else(|| {
                ParseError::new(
                    s,
                    "expected i8, i16, i32, i64, u8, u16, u32, u64, f32 or f64",
                )
            })
    }
}

impl fmt::Display for ValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A value of one [`ValueType`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    /// A signed 8-bit integer.
    I8(i8),
    /// A signed 16-bit integer.
    I16(i16),
    /// A signed 32-bit integer.
    I32(i32),
    /// A signed 64-bit integer.
    I64(i64),
    /// An unsigned 8-bit integer.
    U8(u8),
    /// An unsigned 16-bit integer.
    U16(u16),
    /// An unsigned 32-bit integer.
    U32(u32),
    /// An unsigned 64-bit integer.
    U64(u64),
    /// A 32-bit float.
    F32(f32),
    /// A 64-bit float.
    F64(f64),
}

/// Serializes integers and finite floats as numbers, and NaN and infinities as strings such as `NaN`.
///
/// A float is written as its shortest decimal, so an `f32` such as 0.1 stays 0.1.
#[cfg(feature = "serde")]
impl serde::Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match *self {
            Value::I8(v) => s.serialize_i8(v),
            Value::I16(v) => s.serialize_i16(v),
            Value::I32(v) => s.serialize_i32(v),
            Value::I64(v) => s.serialize_i64(v),
            Value::U8(v) => s.serialize_u8(v),
            Value::U16(v) => s.serialize_u16(v),
            Value::U32(v) => s.serialize_u32(v),
            Value::U64(v) => s.serialize_u64(v),
            Value::F32(_) | Value::F64(_) => {
                let text = self.to_string();
                // Parsing the shortest decimal fails only for NaN and infinities.
                match text.parse::<f64>() {
                    Ok(x) if x.is_finite() => s.serialize_f64(x),
                    _ => s.serialize_str(&text),
                }
            }
        }
    }
}

/// A value widened for comparison.
///
/// Every integer fits an i128.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Num {
    Int(i128),
    Float(f64),
}

impl Value {
    /// Returns the value's type.
    pub fn ty(self) -> ValueType {
        match self {
            Value::I8(_) => ValueType::I8,
            Value::I16(_) => ValueType::I16,
            Value::I32(_) => ValueType::I32,
            Value::I64(_) => ValueType::I64,
            Value::U8(_) => ValueType::U8,
            Value::U16(_) => ValueType::U16,
            Value::U32(_) => ValueType::U32,
            Value::U64(_) => ValueType::U64,
            Value::F32(_) => ValueType::F32,
            Value::F64(_) => ValueType::F64,
        }
    }

    /// Returns the value's bytes in native byte order.
    pub fn to_bytes(self) -> Vec<u8> {
        match self {
            Value::I8(v) => v.to_ne_bytes().to_vec(),
            Value::I16(v) => v.to_ne_bytes().to_vec(),
            Value::I32(v) => v.to_ne_bytes().to_vec(),
            Value::I64(v) => v.to_ne_bytes().to_vec(),
            Value::U8(v) => v.to_ne_bytes().to_vec(),
            Value::U16(v) => v.to_ne_bytes().to_vec(),
            Value::U32(v) => v.to_ne_bytes().to_vec(),
            Value::U64(v) => v.to_ne_bytes().to_vec(),
            Value::F32(v) => v.to_ne_bytes().to_vec(),
            Value::F64(v) => v.to_ne_bytes().to_vec(),
        }
    }

    fn num(self) -> Num {
        match self {
            Value::I8(v) => Num::Int(v.into()),
            Value::I16(v) => Num::Int(v.into()),
            Value::I32(v) => Num::Int(v.into()),
            Value::I64(v) => Num::Int(v.into()),
            Value::U8(v) => Num::Int(v.into()),
            Value::U16(v) => Num::Int(v.into()),
            Value::U32(v) => Num::Int(v.into()),
            Value::U64(v) => Num::Int(v.into()),
            Value::F32(v) => Num::Float(v.into()),
            Value::F64(v) => Num::Float(v),
        }
    }

    /// Returns bitwise equality, so NaN equals itself and 0.0 differs from -0.0.
    fn same_bits(self, other: Value) -> bool {
        match (self, other) {
            (Value::F32(a), Value::F32(b)) => a.to_bits() == b.to_bits(),
            (Value::F64(a), Value::F64(b)) => a.to_bits() == b.to_bits(),
            _ => self == other,
        }
    }

    fn partial_cmp_num(self, other: Value) -> Option<Ordering> {
        self.num().partial_cmp(&other.num())
    }
}

/// Returns whether `x` has so many zeros before or after its digits that an exponent reads better.
fn is_far_from_one(x: f64) -> bool {
    /// Where Rust's own debug output switches too.
    const PLAIN: std::ops::Range<f64> = 1e-5..1e16;
    x.is_finite() && x != 0.0 && !PLAIN.contains(&x.abs())
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Value::I8(v) => v.fmt(f),
            Value::I16(v) => v.fmt(f),
            Value::I32(v) => v.fmt(f),
            Value::I64(v) => v.fmt(f),
            Value::U8(v) => v.fmt(f),
            Value::U16(v) => v.fmt(f),
            Value::U32(v) => v.fmt(f),
            Value::U64(v) => v.fmt(f),
            // Both ways of writing a float read back exactly.
            Value::F32(v) if is_far_from_one(v.into()) => write!(f, "{v:e}"),
            Value::F64(v) if is_far_from_one(v) => write!(f, "{v:e}"),
            Value::F32(v) => v.fmt(f),
            Value::F64(v) => v.fmt(f),
        }
    }
}

/// How far a float delta may stray, relative to the delta or to 1, whichever is larger.
// A target may add a delta in several rounded steps, and 0.01% still tells close values apart.
const DELTA_TOLERANCE: f64 = 1e-4;

/// A condition on a candidate's previous and current value.
#[derive(Clone, Copy, Debug)]
pub enum Cond {
    /// Value now equals this numerically (NaN never matches).
    Eq(Value),
    /// Value is now in [min, max].
    Range {
        /// The lowest value that matches.
        min: Value,
        /// The highest value that matches.
        max: Value,
    },
    /// Value now differs from this numerically.
    Ne(Value),
    /// Value is now larger than this.
    Gt(Value),
    /// Value is now smaller than this.
    Lt(Value),
    /// Value's bits differ from the last scan/filter.
    Changed,
    /// Value's bits are the same as at the last scan/filter.
    Unchanged,
    /// Value is larger than at the last scan/filter.
    Increased,
    /// Value is smaller than at the last scan/filter.
    Decreased,
    /// Value is the last value plus this, wrapping for integers.
    ///
    /// Floats match within 0.01%, or within the rounding of a value too large to hold the sum exactly.
    Delta(Value),
}

impl Cond {
    /// Builds `Eq` on `value`, or with a `tolerance` a range around it, which only floats allow.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parse`] for a bad value and [`Error::Invalid`] for a tolerance on an integer type.
    pub fn near(ty: ValueType, value: &str, tolerance: Option<f64>) -> Result<Cond> {
        let v = ty.parse(value)?;
        let Some(t) = tolerance else {
            return Ok(Cond::Eq(v));
        };
        if !ty.is_float() {
            return Err(Error::Invalid(format!(
                "a tolerance only applies to f32 and f64, not {ty}"
            )));
        }
        let x: f64 = value
            .parse()
            .map_err(|e| ParseError::new(value, format!("{e}")))?;
        // A bound past the largest float becomes infinity, which leaves every float inside.
        Ok(Cond::Range {
            min: ty.parse_float(&(x - t).to_string())?,
            max: ty.parse_float(&(x + t).to_string())?,
        })
    }

    /// Returns whether the condition needs a previous value.
    pub fn needs_old(&self) -> bool {
        !matches!(
            self,
            Cond::Eq(_) | Cond::Range { .. } | Cond::Ne(_) | Cond::Gt(_) | Cond::Lt(_)
        )
    }

    /// Checks value types and that a range is not empty.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a value of another type, a NaN bound, an empty range or a delta that is not finite.
    pub fn validate(&self, ty: ValueType) -> Result<()> {
        let check = |v: &Value| {
            if v.ty() == ty {
                Ok(())
            } else {
                Err(Error::Invalid(format!("{v} is a {}, not a {ty}", v.ty())))
            }
        };
        match self {
            Cond::Eq(v) => check(v),
            Cond::Delta(v) => {
                check(v)?;
                match v.num() {
                    Num::Float(d) if !d.is_finite() => {
                        Err(Error::Invalid(format!("{v} can't be a delta")))
                    }
                    _ => Ok(()),
                }
            }
            Cond::Ne(v) | Cond::Gt(v) | Cond::Lt(v) => {
                check(v)?;
                match v.partial_cmp_num(*v) {
                    Some(_) => Ok(()),
                    // Only NaN fails to compare.
                    None => Err(Error::Invalid(format!("{v} can't be compared"))),
                }
            }
            Cond::Range { min, max } => {
                check(min)?;
                check(max)?;
                match min.partial_cmp_num(*max) {
                    Some(Ordering::Less | Ordering::Equal) => Ok(()),
                    // A NaN bound also lands here.
                    _ => Err(Error::Invalid(format!("empty range [{min}, {max}]"))),
                }
            }
            _ => Ok(()),
        }
    }

    /// Returns whether `new` meets the condition.
    ///
    /// `old` is only used when [`Cond::needs_old`].
    pub fn matches(&self, old: Option<Value>, new: Value) -> bool {
        let ord = |o: Value| new.partial_cmp_num(o);
        match (self, old) {
            (Cond::Eq(v), _) => ord(*v) == Some(Ordering::Equal),
            (Cond::Range { min, max }, _) => {
                matches!(ord(*min), Some(Ordering::Greater | Ordering::Equal))
                    && matches!(ord(*max), Some(Ordering::Less | Ordering::Equal))
            }
            (Cond::Ne(v), _) => ord(*v) != Some(Ordering::Equal),
            (Cond::Gt(v), _) => ord(*v) == Some(Ordering::Greater),
            (Cond::Lt(v), _) => ord(*v) == Some(Ordering::Less),
            (Cond::Changed, Some(o)) => !new.same_bits(o),
            (Cond::Unchanged, Some(o)) => new.same_bits(o),
            (Cond::Increased, Some(o)) => ord(o) == Some(Ordering::Greater),
            (Cond::Decreased, Some(o)) => ord(o) == Some(Ordering::Less),
            (Cond::Delta(d), Some(o)) => match (new.num(), o.num(), d.num()) {
                (Num::Int(n), Num::Int(o), Num::Int(d)) => {
                    // Modulo the type's width, so u8 255 means minus one.
                    (n - o - d).rem_euclid(1i128 << (8 * new.ty().size())) == 0
                }
                (Num::Float(n), Num::Float(o), Num::Float(d)) => {
                    // The last value and the delta rarely add up to a value the type can hold.
                    let rounding = new.ty().half_step(n.abs().max(o.abs()));
                    // Half the delta keeps a tiny one apart from no change at all.
                    let drift = (d.abs().max(1.0) * DELTA_TOLERANCE).min(d.abs() / 2.0);
                    n.is_finite() && o.is_finite() && ((n - o) - d).abs() <= drift.max(rounding)
                }
                _ => false,
            },
            (_, None) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_print_short_and_read_back() {
        for (x, text) in [
            (1e-40f32, "1e-40"),
            (-2.5e20, "-2.5e20"),
            (100.0, "100"),
            (0.001, "0.001"),
            (0.0, "0"),
            (f32::INFINITY, "inf"),
        ] {
            assert_eq!(Value::F32(x).to_string(), text);
            assert_eq!(ValueType::F32.parse(text).unwrap(), Value::F32(x));
        }
        let tiny = Value::F64(f64::from_bits(1));
        assert_eq!(ValueType::F64.parse(&tiny.to_string()).unwrap(), tiny);
    }

    #[test]
    fn parses_decodes_and_compares_every_type() {
        for ty in ValueType::ALL {
            let v = ty.parse("42").unwrap();
            assert_eq!(ty.decode(&v.to_bytes()), v);
            assert_eq!(v.to_string().parse::<f64>().unwrap(), 42.0);
            assert_eq!(ty.name().parse::<ValueType>().unwrap(), ty);
            assert!(Cond::Eq(v).matches(None, ty.parse("42").unwrap()));
        }
        assert_eq!(ValueType::I16.parse("-0x10").unwrap(), Value::I16(-16));
        assert!(ValueType::U8.parse("256").is_err());
        assert_eq!(ValueType::I32.parse("+5").unwrap(), Value::I32(5));
        for bad in ["--5", "-+5", "+-5", "0x-5", "-0x-5", "0x+5", "-", "0x", ""] {
            assert!(ValueType::I32.parse(bad).is_err(), "{bad:?} parsed");
        }
        // Parsed as f32 directly, so the shortest text of an f32 reads back as that f32.
        for x in [0.1f32, 16777217.0, f32::MIN_POSITIVE, 3.4028235e38] {
            assert_eq!(ValueType::F32.parse(&x.to_string()).unwrap(), Value::F32(x));
        }
        assert!(ValueType::U32.parse("-1").is_err());
        assert!("f16".parse::<ValueType>().is_err());

        let (one, two) = (Value::I32(1), Value::I32(2));
        assert!(Cond::Increased.matches(Some(one), two));
        assert!(Cond::Delta(Value::I32(-1)).matches(Some(two), one));
        assert!(Cond::Delta(Value::U8(255)).matches(Some(Value::U8(5)), Value::U8(4)));
        assert!(!Cond::Delta(Value::U8(1)).matches(Some(Value::U8(5)), Value::U8(4)));
        assert!(Cond::Delta(Value::F32(0.1)).matches(Some(Value::F32(1.0)), Value::F32(1.1)));
        let nan = Value::F32(f32::NAN);
        // Bitwise, so NaN equals NaN here and the two zeros differ.
        assert!(Cond::Unchanged.matches(Some(nan), nan));
        assert!(Cond::Changed.matches(Some(Value::F64(0.0)), Value::F64(-0.0)));
        assert!(!Cond::Eq(nan).matches(None, nan));
        let range = |a, b| Cond::Range { min: a, max: b };
        assert!(range(two, one).validate(ValueType::I32).is_err());
        assert!(
            range(nan, Value::F32(1.0))
                .validate(ValueType::F32)
                .is_err()
        );
        assert!(Cond::Eq(one).validate(ValueType::U32).is_err());
        assert!(range(one, two).matches(None, two));
        assert_eq!(ValueType::U8.parse_wrapping("-1").unwrap(), Value::U8(255));
        assert!(ValueType::U8.parse_wrapping("x").is_err());
        let near = Cond::near(ValueType::F32, "10", Some(0.5)).unwrap();
        assert!(near.matches(None, Value::F32(10.4)) && !near.matches(None, Value::F32(10.6)));
        assert!(Cond::near(ValueType::I32, "10", Some(1.0)).is_err());
        assert!(Cond::Ne(one).matches(None, two) && !Cond::Ne(one).matches(None, one));
        assert!(Cond::Gt(one).matches(None, two) && !Cond::Gt(two).matches(None, two));
        assert!(Cond::Lt(two).matches(None, one) && !Cond::Lt(one).matches(None, one));
        assert!(!Cond::Ne(one).needs_old() && !Cond::Lt(one).needs_old());
        assert!(Cond::Ne(nan).validate(ValueType::F32).is_err());
        assert!(Cond::Gt(Value::F32(1.0)).validate(ValueType::F32).is_ok());
        assert!(!Cond::Gt(Value::F32(1.0)).matches(None, nan));
    }

    #[test]
    fn floats_too_large_for_the_type_are_refused() {
        let (single, double) = (ValueType::F32, ValueType::F64);
        for (ty, text) in [(single, "1e39"), (single, "-1e39"), (double, "1e400")] {
            let err = ty.parse(text).unwrap_err();
            assert!(err.reason().contains("out of range"), "{text}: {err}");
        }
        assert_eq!(double.parse("1e39").unwrap(), Value::F64(1e39));
        // Infinity still has a name, and a session file holds it.
        for text in ["inf", "-inf", "infinity"] {
            assert!(single.parse(text).is_ok(), "{text}");
        }
        let near = Cond::near(single, "3.4e38", Some(1e38)).unwrap();
        assert!(near.matches(None, Value::F32(f32::MAX)));
    }

    #[test]
    fn only_negative_numbers_that_fit_wrap() {
        let wrap = |ty: ValueType, s| ty.parse_wrapping(s);
        assert_eq!(wrap(ValueType::U8, "-0x1").unwrap(), Value::U8(255));
        assert_eq!(wrap(ValueType::U16, "-65535").unwrap(), Value::U16(1));
        assert_eq!(wrap(ValueType::U64, "-1").unwrap(), Value::U64(u64::MAX));
        for bad in ["256", "300", "-256", "-300", "--1", "x"] {
            assert!(wrap(ValueType::U8, bad).is_err(), "{bad} wrapped");
        }
        assert!(wrap(ValueType::I8, "-129").is_err());
        assert_eq!(wrap(ValueType::I8, "-128").unwrap(), Value::I8(-128));
    }

    #[test]
    fn float_deltas_match_rounded_sums_but_not_unchanged_values() {
        for delta in [0.1f32, -0.1, 0.25, 1.0, -37.5, 0.00005] {
            let cond = Cond::Delta(Value::F32(delta));
            for old in [0.3f32, 100.7, 8192.0, 12345.678, 400_000.03] {
                let (new, old_value) = (old + delta, Value::F32(old));
                let changed = cond.matches(Some(old_value), Value::F32(new));
                assert!(changed, "{old} + {delta}");
                if new != old {
                    let same = cond.matches(Some(old_value), old_value);
                    assert!(!same, "{old} matched {delta} unchanged");
                }
            }
        }
        let tenth = Cond::Delta(Value::F64(0.1));
        assert!(tenth.matches(Some(Value::F64(1e12)), Value::F64(1e12 + 0.1)));
        for (old, new) in [(5.0, f64::INFINITY), (f64::INFINITY, 5.0)] {
            assert!(!tenth.matches(Some(Value::F64(old)), Value::F64(new)));
        }
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let cond = Cond::Delta(Value::F32(bad));
            assert!(cond.validate(ValueType::F32).is_err(), "{bad}");
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn values_serialize_as_json_numbers_where_they_can() {
        use serde_json::{json, to_value};
        assert_eq!(to_value(Value::I64(-5)).unwrap(), json!(-5));
        assert_eq!(to_value(Value::U64(u64::MAX)).unwrap(), json!(u64::MAX));
        assert_eq!(to_value(Value::F32(1.5)).unwrap(), json!(1.5));
        assert_eq!(to_value(Value::F32(0.1)).unwrap(), json!(0.1));
        assert_eq!(to_value(Value::F32(f32::NAN)).unwrap(), json!("NaN"));
        assert_eq!(to_value(Value::F64(f64::INFINITY)).unwrap(), json!("inf"));
    }
}
