//! Process ids.

use std::fmt;
use std::str::FromStr;

use crate::error::ParseError;

/// A process id, which is always positive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pid(i32);

impl Pid {
    /// Returns the pid `raw`, or `None` unless it is positive.
    pub fn new(raw: i32) -> Option<Self> {
        (raw > 0).then_some(Pid(raw))
    }

    /// Returns this process's pid.
    ///
    /// # Panics
    ///
    /// Panics if the OS gives a pid above `i32::MAX`, which no supported platform does.
    pub fn current() -> Self {
        let raw = i32::try_from(std::process::id())
            .expect("Linux and Windows pids fit in an i32, as Linux's pid_t does");
        Pid(raw)
    }

    /// Returns the raw id.
    pub fn as_raw(self) -> i32 {
        self.0
    }
}

impl fmt::Display for Pid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for Pid {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        s.parse()
            .ok()
            .and_then(Pid::new)
            .ok_or_else(|| ParseError::new(s, "expected a positive process id"))
    }
}

/// Serializes as the plain number.
#[cfg(feature = "serde")]
impl serde::Serialize for Pid {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_i32(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_positive_ids_are_pids() {
        assert_eq!("4242".parse::<Pid>().unwrap().as_raw(), 4242);
        for bad in ["0", "-1", "", "app", "99999999999"] {
            assert!(bad.parse::<Pid>().is_err(), "{bad:?} parsed");
        }
        assert!(Pid::new(0).is_none());
        assert_eq!(Pid::current().to_string(), std::process::id().to_string());
    }
}
