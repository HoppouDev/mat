//! What a scan looks for, as a user writes it.

use std::fmt;
use std::str::FromStr;

use super::Query;
use crate::{Case, Cond, Encoding, Error, ParseError, Pattern, Result, ValueType};

/// The number types of [`ScanType::Any`], each size once unless its values don't fit the first.
const ANY: [&[ValueType]; 6] = [
    &[ValueType::I8, ValueType::U8],
    &[ValueType::I16, ValueType::U16],
    &[ValueType::I32, ValueType::U32],
    &[ValueType::I64, ValueType::U64],
    &[ValueType::F32],
    &[ValueType::F64],
];

/// The kind of value a scan looks for.
///
/// It is written as `any`, as one or more number types such as `f32,i32`, or as `text`, `utf16` or `bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanType {
    /// Integers and floats of every size.
    Any,
    /// Numbers of these types.
    Numbers(Vec<ValueType>),
    /// Text in this encoding.
    Text(Encoding),
    /// Bytes, written as in [`Pattern::parse_hex`].
    Bytes,
}

impl ScanType {
    /// Returns the scan for an unknown value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for text and bytes, which are only found by what they are.
    pub fn unknown(&self) -> Result<Query> {
        match self {
            ScanType::Any => Ok(Query::Unknown(ANY.iter().map(|same| same[0]).collect())),
            ScanType::Numbers(types) => Ok(Query::Unknown(types.clone())),
            ScanType::Text(_) | ScanType::Bytes => Err(self.needs_eq()),
        }
    }

    /// Returns the scan for numbers that meet the condition `cond` gives for their type.
    ///
    /// For [`ScanType::Any`] the types that `cond` doesn't fit are left out, such as integers for 1.5.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for text and bytes, and the error of `cond` when it fits no type.
    pub fn numbers(&self, cond: impl Fn(ValueType) -> Result<Cond>) -> Result<Query> {
        let conds = match self {
            ScanType::Any => {
                let (mut fitting, mut failed) = (Vec::new(), None);
                for same in ANY {
                    let mut tried = same.iter().map(|&ty| cond(ty));
                    match tried.find(Result::is_ok) {
                        Some(cond) => fitting.push(cond?),
                        None => failed = Some(cond(same[0])),
                    }
                }
                if let (true, Some(failed)) = (fitting.is_empty(), failed) {
                    fitting.push(failed?);
                }
                fitting
            }
            ScanType::Numbers(types) => types.iter().map(|&ty| cond(ty)).collect::<Result<_>>()?,
            ScanType::Text(_) | ScanType::Bytes => return Err(self.needs_eq()),
        };
        Ok(Query::Numbers(conds))
    }

    /// Returns the bytes that `value` stands for, or `None` for a type of numbers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parse`] for bytes that are not written as hex, or [`Error::Invalid`] for an empty text.
    pub fn pattern(&self, value: &str, case: Case) -> Result<Option<Pattern>> {
        Ok(match self {
            ScanType::Any | ScanType::Numbers(_) => None,
            ScanType::Text(encoding) => {
                let pattern = Pattern::text(value, *encoding, case);
                Some(pattern.ok_or_else(|| Error::Invalid("the text is empty".into()))?)
            }
            ScanType::Bytes => Some(Pattern::parse_hex(value)?),
        })
    }

    fn needs_eq(&self) -> Error {
        Error::Invalid(format!("a scan for {self} needs the value to look for"))
    }
}

impl FromStr for ScanType {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        Ok(match s {
            "any" => ScanType::Any,
            "text" => ScanType::Text(Encoding::Utf8),
            "utf16" => ScanType::Text(Encoding::Utf16),
            "bytes" => ScanType::Bytes,
            _ => {
                let mut types: Vec<ValueType> = Vec::new();
                for name in s.split(',') {
                    let ty = name.trim().parse().map_err(|_| {
                        ParseError::new(
                            s,
                            "expected any, text, utf16, bytes, or types such as f32,i32",
                        )
                    })?;
                    if !types.contains(&ty) {
                        types.push(ty);
                    }
                }
                ScanType::Numbers(types)
            }
        })
    }
}

impl fmt::Display for ScanType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanType::Any => f.write_str("any"),
            ScanType::Numbers(types) => {
                let names: Vec<&str> = types.iter().map(|ty| ty.name()).collect();
                f.write_str(&names.join(","))
            }
            ScanType::Text(Encoding::Utf8) => f.write_str("text"),
            ScanType::Text(Encoding::Utf16) => f.write_str("utf16"),
            ScanType::Bytes => f.write_str("bytes"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn types(query: Query) -> Vec<ValueType> {
        match query {
            Query::Unknown(types) => types,
            Query::Numbers(conds) => {
                let ty = |cond: &Cond| match cond {
                    Cond::Eq(v) => v.ty(),
                    cond => panic!("{cond:?} is not what was asked for"),
                };
                conds.iter().map(ty).collect()
            }
            query => panic!("{query:?} is no scan for numbers"),
        }
    }

    #[test]
    fn names_read_back_and_wrong_ones_are_refused() {
        for name in ["any", "text", "utf16", "bytes", "f32", "f32,i32"] {
            assert_eq!(name.parse::<ScanType>().unwrap().to_string(), name);
        }
        let twice: ScanType = "u8, u8".parse().unwrap();
        assert_eq!(twice, ScanType::Numbers(vec![ValueType::U8]));
        for bad in ["", "f16", "f32,", "any,f32"] {
            assert!(bad.parse::<ScanType>().is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn any_scans_the_types_a_value_fits() {
        use ValueType::{F32, F64, I16, I32, I64, U8, U16};
        let eq = |ty: &str, value: &str| {
            let ty: ScanType = ty.parse().unwrap();
            let found = ty.numbers(|ty| Ok(Cond::Eq(ty.parse(value)?)));
            found.map(types)
        };
        assert_eq!(eq("any", "200").unwrap(), [U8, I16, I32, I64, F32, F64]);
        assert_eq!(eq("any", "40000").unwrap(), [U16, I32, I64, F32, F64]);
        assert_eq!(eq("any", "1.5").unwrap(), [F32, F64]);
        assert!(eq("any", "many").is_err());
        // A type that was asked for by name is not left out silently.
        assert!(eq("f32,i32", "1.5").is_err());
        assert_eq!(types(ScanType::Any.unknown().unwrap()).len(), ANY.len());
        assert!(eq("text", "1").is_err() && ScanType::Bytes.unknown().is_err());
    }

    #[test]
    fn text_and_bytes_become_patterns() {
        let pattern = |ty: &str, value: &str| {
            let ty: ScanType = ty.parse().unwrap();
            ty.pattern(value, Case::Exact)
        };
        let shown = |ty, value| pattern(ty, value).unwrap().unwrap().to_string();
        assert_eq!(shown("text", "hi"), "68 69");
        assert_eq!(shown("utf16", "hi"), "68 00 69 00");
        assert_eq!(shown("bytes", "68 ?? 6?"), "68 ?? 6?");
        assert!(pattern("f32", "1").unwrap().is_none());
        assert!(pattern("text", "").is_err() && pattern("bytes", "hi").is_err());
    }
}
