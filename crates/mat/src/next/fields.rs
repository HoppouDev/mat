//! Values at fixed distances from each other, to find a struct by what some of its fields hold.

use std::fmt;
use std::str::FromStr;

use super::Pattern;
use crate::{Cond, ParseError, Value, ValueType};

/// Fields in a row, some of them with a known value or range.
///
/// It is written as `i32:5 *8 f32:1..2 u8:*`, where `*8` skips eight bytes and `u8:*` any value.
#[derive(Clone, Debug)]
pub struct Fields {
    text: String,
    /// Each condition with its offset and type.
    tests: Vec<(usize, ValueType, Cond)>,
    len: usize,
    /// The largest field, which a compiler aligns the struct to.
    align: usize,
    /// The fields with one exact value, for a fast search.
    fixed: Option<Pattern>,
}

impl Fields {
    /// Parses fields such as `i32:5 *8 f32:1..2`.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] that names the first field that is wrong, or when no field has a value.
    pub fn parse(s: &str) -> Result<Self, ParseError> {
        let bad = |reason: String| ParseError::new(s, reason);
        let (mut tests, mut len, mut align) = (Vec::new(), 0usize, 1);
        for token in s.split_whitespace() {
            if let Some(skip) = token.strip_prefix('*') {
                let skip = super::parse_number(skip).ok().filter(|&n| n < 1 << 20);
                let skip = skip.ok_or_else(|| bad(format!("{token} skips no number of bytes")))?;
                len += skip as usize;
                continue;
            }
            let (ty, value) = token
                .split_once(':')
                .ok_or_else(|| bad(format!("{token} is not written as type:value")))?;
            let ty: ValueType = ty.parse()?;
            if value != "*" {
                let cond = match value.split_once("..") {
                    Some((min, max)) => Cond::Range {
                        min: ty.parse(min)?,
                        max: ty.parse(max)?,
                    },
                    None => Cond::Eq(ty.parse(value)?),
                };
                cond.validate(ty)
                    .map_err(|e| bad(format!("{token}: {e}")))?;
                tests.push((len, ty, cond));
            }
            len += ty.size();
            align = align.max(ty.size());
        }
        if tests.is_empty() {
            return Err(bad("needs at least one field with a value".into()));
        }
        Ok(Fields {
            text: s.to_owned(),
            fixed: fixed(&tests, len),
            tests,
            len,
            align,
        })
    }

    /// Returns how many bytes the fields span, which is never zero.
    #[expect(clippy::len_without_is_empty, reason = "there is always a field")]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns the alignment a compiler gives a struct with these fields.
    pub fn align(&self) -> usize {
        self.align
    }

    /// Returns whether `b` starts with fields that fit.
    pub fn matches(&self, b: &[u8]) -> bool {
        let fits =
            |(at, ty, cond): &(usize, ValueType, Cond)| cond.matches(None, ty.decode(&b[*at..]));
        b.len() >= self.len && self.tests.iter().all(fits)
    }

    /// Returns the fields with one exact value as a pattern, if there are any.
    pub(crate) fn fixed(&self) -> Option<&Pattern> {
        self.fixed.as_ref()
    }
}

/// Builds a pattern out of the fields whose bytes are known.
fn fixed(tests: &[(usize, ValueType, Cond)], len: usize) -> Option<Pattern> {
    let mut pairs = vec![(0, 0); len];
    for (at, _, cond) in tests {
        let Cond::Eq(v) = cond else { continue };
        // Zero equals negative zero, which has other bytes, and NaN equals nothing.
        let is_exact = match v {
            Value::F32(x) => *x != 0.0 && !x.is_nan(),
            Value::F64(x) => *x != 0.0 && !x.is_nan(),
            _ => true,
        };
        if is_exact {
            for (pair, b) in pairs[*at..].iter_mut().zip(v.to_bytes()) {
                *pair = (b, u8::MAX);
            }
        }
    }
    Pattern::masked(pairs)
}

impl FromStr for Fields {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        Fields::parse(s)
    }
}

impl fmt::Display for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_fit_values_ranges_and_gaps() {
        let f: Fields = "i32:-5 *4 f32:1..2 u8:* u8:0x10".parse().unwrap();
        assert_eq!((f.len(), f.align()), (14, 4));
        let mut b = [(-5i32).to_le_bytes(), [9; 4], 1.5f32.to_le_bytes()].concat();
        b.extend([77, 0x10]);
        assert!(f.matches(&b) && !f.matches(&b[..13]));
        assert_eq!(
            f.fixed().unwrap().to_string(),
            "FB FF FF FF ?? ?? ?? ?? ?? ?? ?? ?? ?? 10"
        );
        b[13] = 0x11;
        assert!(!f.matches(&b));
        // Zero as a float has two encodings, so no byte of it is fixed.
        let zero: Fields = "f32:0".parse().unwrap();
        assert!(zero.fixed().is_none() && zero.matches(&(-0.0f32).to_le_bytes()));
    }

    #[test]
    fn fields_without_sense_are_refused() {
        for bad in [
            "", "i32:*", "*4", "i32", "i33:1", "u8:300", "i32:5..1", "* i32:1", "*x i32:1",
        ] {
            assert!(Fields::parse(bad).is_err(), "{bad:?} parsed");
        }
    }
}
