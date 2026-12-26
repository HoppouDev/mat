//! What a scan or filter asks of a value, as a user writes it, before the type of the value is known.

use std::borrow::Cow;

use super::{Kind, Query, ScanType, Test};
use crate::{Case, Cond, Error, Fields, Result, ValueType};

/// A condition whose values are still text.
#[derive(Clone, Debug)]
pub enum Condition<'a> {
    /// Every value, to compare later ones with, which only a first scan takes.
    Unknown,
    /// The value, or within a tolerance of it for floats.
    Eq(Cow<'a, str>, Option<f64>),
    /// From the first value to the second.
    Range(Cow<'a, str>, Cow<'a, str>),
    /// Any other value.
    Ne(Cow<'a, str>),
    /// Larger than the value.
    Gt(Cow<'a, str>),
    /// Smaller than the value.
    Lt(Cow<'a, str>),
    /// Changed by exactly this since an earlier step.
    Delta(Cow<'a, str>),
    /// Different from an earlier step.
    Changed,
    /// The same as at an earlier step.
    Unchanged,
    /// Larger than at an earlier step.
    Increased,
    /// Smaller than at an earlier step.
    Decreased,
    /// A struct with these fields.
    Fields(Fields),
}

impl Condition<'_> {
    /// Returns whether it compares with an earlier value.
    pub fn compares(&self) -> bool {
        use Condition::{Changed, Decreased, Delta, Increased, Unchanged};
        matches!(self, Changed | Unchanged | Increased | Decreased | Delta(_))
    }

    /// Returns the condition for values of `ty`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parse`] for a value that is none of `ty`, or [`Error::Invalid`] when this is no condition for a number.
    pub fn cond(&self, ty: ValueType) -> Result<Cond> {
        Ok(match self {
            Condition::Eq(value, tolerance) => Cond::near(ty, value, *tolerance)?,
            Condition::Range(min, max) => Cond::Range {
                min: ty.parse(min)?,
                max: ty.parse(max)?,
            },
            Condition::Ne(value) => Cond::Ne(ty.parse(value)?),
            Condition::Gt(value) => Cond::Gt(ty.parse(value)?),
            Condition::Lt(value) => Cond::Lt(ty.parse(value)?),
            Condition::Delta(value) => Cond::Delta(ty.parse_wrapping(value)?),
            Condition::Changed => Cond::Changed,
            Condition::Unchanged => Cond::Unchanged,
            Condition::Increased => Cond::Increased,
            Condition::Decreased => Cond::Decreased,
            Condition::Unknown | Condition::Fields(_) => {
                return Err(Error::Invalid("this is no condition for a number".into()));
            }
        })
    }

    /// Returns what a first scan for `ty` looks for, with `case` for text.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parse`] for a value that does not fit `ty`, or [`Error::Invalid`] when `ty` does not take the condition.
    pub fn query(&self, ty: &ScanType, case: Case) -> Result<Query> {
        Ok(match self {
            Condition::Fields(fields) => Query::Fields(fields.clone()),
            Condition::Unknown => ty.unknown()?,
            Condition::Eq(value, _) if let Some(pattern) = ty.pattern(value, case)? => {
                Query::Bytes(pattern)
            }
            _ => ty.numbers(|ty| self.cond(ty))?,
        })
    }

    /// Returns what a filter keeps of candidates of `kind`, where `ty` and `case` say how bytes or text are written.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parse`] or [`Error::Invalid`] when the condition does not fit `kind`.
    pub fn test(&self, kind: Kind, ty: &ScanType, case: Case) -> Result<Test> {
        match (kind, self) {
            (_, Condition::Fields(fields)) => Ok(Test::Fields(fields.clone())),
            (Kind::Number(ty), _) => Ok(Test::Number(self.cond(ty)?)),
            (Kind::Bytes(_), Condition::Eq(value, _)) => {
                let wrong = || Error::Invalid(format!("the scan was not for {ty}"));
                ty.pattern(value, case)?.map(Test::Bytes).ok_or_else(wrong)
            }
            (Kind::Bytes(_), Condition::Changed) => Ok(Test::Number(Cond::Changed)),
            (Kind::Bytes(_), Condition::Unchanged) => Ok(Test::Number(Cond::Unchanged)),
            (Kind::Bytes(_), _) => Err(Error::Invalid(
                "text, bytes and fields can only be filtered with eq, changed, unchanged or fields"
                    .into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_fits_what_the_scan_was_for() {
        let text: ScanType = "text".parse().unwrap();
        let (any, exact) = (ScanType::Any, Case::Exact);
        let eq = |value: &'static str| Condition::Eq(value.into(), None);
        assert!(matches!(eq("hi").query(&text, exact), Ok(Query::Bytes(_))));
        assert!(matches!(eq("5").query(&any, exact), Ok(Query::Numbers(_))));
        assert!(Condition::Unknown.query(&text, exact).is_err());
        assert!(Condition::Gt("5".into()).query(&text, exact).is_err());
        let number = Kind::Number(ValueType::I32);
        assert!(matches!(
            eq("5").test(number, &text, exact),
            Ok(Test::Number(Cond::Eq(_)))
        ));
        assert!(matches!(
            eq("hi").test(Kind::Bytes(2), &text, exact),
            Ok(Test::Bytes(_))
        ));
        for wrong in [Condition::Increased, Condition::Delta("1".into())] {
            assert!(wrong.compares() && wrong.test(Kind::Bytes(2), &text, exact).is_err());
        }
        assert!(eq("5").test(Kind::Bytes(2), &any, exact).is_err());
        assert!(!eq("5").compares() && Condition::Unknown.cond(ValueType::I32).is_err());
    }
}
