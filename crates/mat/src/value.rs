use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// The type read at each address, in native byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueType {
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
}

impl ValueType {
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

    pub fn size(self) -> usize {
        match self {
            ValueType::I8 | ValueType::U8 => 1,
            ValueType::I16 | ValueType::U16 => 2,
            ValueType::I32 | ValueType::U32 | ValueType::F32 => 4,
            ValueType::I64 | ValueType::U64 | ValueType::F64 => 8,
        }
    }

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

    pub fn is_float(self) -> bool {
        matches!(self, ValueType::F32 | ValueType::F64)
    }

    pub fn decode(self, b: &[u8]) -> Value {
        fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
            b[..N].try_into().unwrap()
        }
        match self {
            ValueType::I8 => Value::I8(b[0] as i8),
            ValueType::I16 => Value::I16(i16::from_ne_bytes(arr(b))),
            ValueType::I32 => Value::I32(i32::from_ne_bytes(arr(b))),
            ValueType::I64 => Value::I64(i64::from_ne_bytes(arr(b))),
            ValueType::U8 => Value::U8(b[0]),
            ValueType::U16 => Value::U16(u16::from_ne_bytes(arr(b))),
            ValueType::U32 => Value::U32(u32::from_ne_bytes(arr(b))),
            ValueType::U64 => Value::U64(u64::from_ne_bytes(arr(b))),
            ValueType::F32 => Value::F32(f32::from_ne_bytes(arr(b))),
            ValueType::F64 => Value::F64(f64::from_ne_bytes(arr(b))),
        }
    }

    /// Parses decimal, `0x` hex, or negative integers.
    pub fn parse(self, s: &str) -> Result<Value> {
        let bad = |reason: String| Error::Parse {
            input: s.to_owned(),
            reason,
        };
        let not = |e: std::num::ParseFloatError| bad(format!("not a {}: {e}", self.name()));
        match self {
            ValueType::F32 => return Ok(Value::F32(s.parse().map_err(not)?)),
            ValueType::F64 => return Ok(Value::F64(s.parse().map_err(not)?)),
            _ => {}
        }
        let (neg, digits) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let mag = match digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
        {
            Some(hex) => i128::from_str_radix(hex, 16),
            None => digits.parse::<i128>(),
        }
        .map_err(|e| bad(format!("not a {}: {e}", self.name())))?;
        let v = if neg { -mag } else { mag };
        let out = || bad(format!("out of range for {}", self.name()));
        Ok(match self {
            ValueType::I8 => Value::I8(v.try_into().map_err(|_| out())?),
            ValueType::I16 => Value::I16(v.try_into().map_err(|_| out())?),
            ValueType::I32 => Value::I32(v.try_into().map_err(|_| out())?),
            ValueType::I64 => Value::I64(v.try_into().map_err(|_| out())?),
            ValueType::U8 => Value::U8(v.try_into().map_err(|_| out())?),
            ValueType::U16 => Value::U16(v.try_into().map_err(|_| out())?),
            ValueType::U32 => Value::U32(v.try_into().map_err(|_| out())?),
            ValueType::U64 => Value::U64(v.try_into().map_err(|_| out())?),
            ValueType::F32 | ValueType::F64 => unreachable!(),
        })
    }
}

impl ValueType {
    /// [`ValueType::parse`], but a negative integer wraps for unsigned types, as subtraction does, so a delta of -1 works for a u8.
    pub fn parse_wrapping(self, s: &str) -> Result<Value> {
        self.parse(s).or_else(|e| {
            let neg: i128 = s.parse().map_err(|_| e)?;
            let bits = (neg as u64) & (u64::MAX >> (64 - 8 * self.size()));
            self.parse(&bits.to_string())
        })
    }
}

impl FromStr for ValueType {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        ValueType::ALL
            .into_iter()
            .find(|t| t.name().eq_ignore_ascii_case(s))
            .ok_or_else(|| Error::Parse {
                input: s.to_owned(),
                reason: "expected i8, i16, i32, i64, u8, u16, u32, u64, f32 or f64".into(),
            })
    }
}

impl fmt::Display for ValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    F32(f32),
    F64(f64),
}

/// Widened for comparison. Every integer fits an i128.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Num {
    Int(i128),
    Float(f64),
}

impl Value {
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

    /// Bitwise equality, so NaN equals itself and 0.0 differs from -0.0.
    fn same_bits(self, other: Value) -> bool {
        self.to_bytes() == other.to_bytes()
    }

    fn partial_cmp_num(self, other: Value) -> Option<Ordering> {
        self.num().partial_cmp(&other.num())
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::I8(v) => v.fmt(f),
            Value::I16(v) => v.fmt(f),
            Value::I32(v) => v.fmt(f),
            Value::I64(v) => v.fmt(f),
            Value::U8(v) => v.fmt(f),
            Value::U16(v) => v.fmt(f),
            Value::U32(v) => v.fmt(f),
            Value::U64(v) => v.fmt(f),
            Value::F32(v) => v.fmt(f), // Display round-trips exactly
            Value::F64(v) => v.fmt(f),
        }
    }
}

/// A condition on a candidate's previous and current value.
#[derive(Clone, Copy, Debug)]
pub enum Cond {
    /// Value now equals this numerically (NaN never matches)
    Eq(Value),
    /// Value is now in [min, max]
    Range { min: Value, max: Value },
    /// Value now differs from this numerically
    Ne(Value),
    /// Value is now larger than this
    Gt(Value),
    /// Value is now smaller than this
    Lt(Value),
    /// Value's bits differ from the last scan/filter
    Changed,
    /// Value's bits are the same as at the last scan/filter
    Unchanged,
    /// Value is larger than at the last scan/filter
    Increased,
    /// Value is smaller than at the last scan/filter
    Decreased,
    /// Value is the last value plus this, wrapping for integers. Floats match within 0.01%
    Delta(Value),
}

impl Cond {
    /// `Eq` on `value`, or with a `tolerance` a range around it, which only floats allow.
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
        let x: f64 = value.parse().map_err(|e| Error::Parse {
            input: value.to_owned(),
            reason: format!("{e}"),
        })?;
        Ok(Cond::Range {
            min: ty.parse(&(x - t).to_string())?,
            max: ty.parse(&(x + t).to_string())?,
        })
    }

    /// Whether the condition needs a previous value.
    pub fn needs_old(&self) -> bool {
        !matches!(
            self,
            Cond::Eq(_) | Cond::Range { .. } | Cond::Ne(_) | Cond::Gt(_) | Cond::Lt(_)
        )
    }

    /// Checks value types and that a range is not empty.
    pub fn validate(&self, ty: ValueType) -> Result<()> {
        let check = |v: &Value| {
            if v.ty() == ty {
                Ok(())
            } else {
                Err(Error::Invalid(format!("{v} is a {}, not a {ty}", v.ty())))
            }
        };
        match self {
            Cond::Eq(v) | Cond::Delta(v) => check(v),
            Cond::Ne(v) | Cond::Gt(v) | Cond::Lt(v) => {
                check(v)?;
                match v.partial_cmp_num(*v) {
                    Some(_) => Ok(()),
                    None => Err(Error::Invalid(format!("{v} can't be compared"))), // NaN
                }
            }
            Cond::Range { min, max } => {
                check(min)?;
                check(max)?;
                match min.partial_cmp_num(*max) {
                    Some(Ordering::Less | Ordering::Equal) => Ok(()),
                    _ => Err(Error::Invalid(format!("empty range [{min}, {max}]"))), // also NaN
                }
            }
            _ => Ok(()),
        }
    }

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
                    // modulo the type's width, so u8 255 means minus one
                    (n - o - d).rem_euclid(1i128 << (8 * new.ty().size())) == 0
                }
                (Num::Float(n), Num::Float(o), Num::Float(d)) => {
                    ((n - o) - d).abs() <= d.abs().max(1.0) * 1e-4
                }
                _ => false,
            },
            (_, None) => false,
        }
    }
}

/// An address and its value at the last scan or filter.
pub type Cand = (usize, Value);

#[cfg(test)]
mod tests {
    use super::*;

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
        // parsed as f32 directly, so the shortest text of an f32 reads back as that f32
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
        assert!(Cond::Unchanged.matches(Some(nan), nan)); // bitwise, so NaN == NaN here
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
}
