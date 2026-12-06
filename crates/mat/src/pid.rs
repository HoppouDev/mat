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

    /// Returns this process's pid, or `None` when it is too large for a `Pid`.
    ///
    /// Linux pids always fit, while a Windows id is a `u32` that could exceed `i32::MAX`.
    pub fn current() -> Option<Self> {
        i32::try_from(std::process::id()).ok().and_then(Pid::new)
    }

    /// Reads a target given as text, which is a pid when it is a number and a process name otherwise.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] for a number that is no valid pid, such as `0` or `-1`.
    pub fn from_target(s: &str) -> Result<Option<Self>, ParseError> {
        match s.parse::<Pid>() {
            Ok(pid) => Ok(Some(pid)),
            // A number that is no valid pid is a mistake, not a process name.
            Err(e) if s.parse::<i128>().is_ok() => Err(e),
            Err(_) => Ok(None),
        }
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
        let me = Pid::current().unwrap();
        assert_eq!(me.to_string(), std::process::id().to_string());
        assert_eq!(Pid::from_target("4242").unwrap(), Pid::new(4242));
        assert_eq!(Pid::from_target("app").unwrap(), None);
        assert_eq!(Pid::from_target("7z.exe").unwrap(), None);
        for bad in ["0", "-1", "99999999999"] {
            assert!(Pid::from_target(bad).is_err(), "{bad:?} read as a target");
        }
    }
}
