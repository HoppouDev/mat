//! Changes to a program's code that are checked first and can be undone.

use crate::{Addr, Error, Memory, ParseError, Pattern, Process, Result};

/// Bytes to replace in a process, all of them or none.
///
/// It writes through [`Process::patch_bytes`], so it works on read-only code, and only on Linux.
/// The target keeps running meanwhile, so replace whole instructions and expect the target to run them while they change.
///
/// ```no_run
/// # use mat::{Patch, Process, Scope, SearchOptions, find};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let game = Process::find("app")?;
/// let code = SearchOptions { scope: Scope::Module("app".into()), ..Default::default() };
/// let at = find(&game, &"74 05 E8 ?? ?? ?? ??".parse()?, &code)?[0];
/// let patch = Patch::new().replace(at, &[0x74, 0x05], &[0x90, 0x90])?;
/// patch.apply(&game)?;
/// patch.undo(&game)?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Patch {
    /// The parts, which don't overlap.
    parts: Vec<Part>,
}

/// One stretch of bytes to replace.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    at: Addr,
    old: Vec<u8>,
    new: Vec<u8>,
}

impl Part {
    /// Returns the bytes to replace and those that replace them, which trade places for an undo.
    fn change(&self, way: Way) -> (&[u8], &[u8]) {
        match way {
            Way::Apply => (&self.old, &self.new),
            Way::Undo => (&self.new, &self.old),
        }
    }
}

/// Which way a patch changes the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Apply,
    Undo,
}

impl Patch {
    /// Starts a patch that changes nothing.
    pub fn new() -> Self {
        Patch::default()
    }

    /// Adds bytes to replace at `at`, where the target must hold `old`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `new` is not as long as `old` or another part replaces the same bytes, or [`Error::Overflow`] when they run past the address space.
    pub fn replace(mut self, at: impl Into<Addr>, old: &[u8], new: &[u8]) -> Result<Self> {
        let at = at.into();
        if old.len() != new.len() {
            return Err(Error::Invalid(format!(
                "{} bytes can't replace {} at {at}",
                new.len(),
                old.len()
            )));
        }
        let end = (at.checked_add(old.len() as u64))
            .ok_or_else(|| Error::Overflow(format!("{at} + {} bytes", old.len())))?;
        let overlaps = |p: &Part| p.at < end && at < p.at + p.old.len() as u64;
        if self.parts.iter().any(overlaps) {
            return Err(Error::Invalid(format!(
                "the bytes at {at} are replaced twice"
            )));
        }
        self.parts.push(Part {
            at,
            old: old.to_vec(),
            new: new.to_vec(),
        });
        Ok(self)
    }

    /// Adds bytes to replace at `at`, both written as hex such as `74 05`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parse`] for text that is no hex or has a wildcard, and otherwise fails as [`Patch::replace`] does.
    pub fn replace_hex(self, at: impl Into<Addr>, old: &str, new: &str) -> Result<Self> {
        let exact = |text: &str| {
            let bytes = Pattern::parse_hex(text)?.exact().map(<[u8]>::to_vec);
            bytes.ok_or_else(|| ParseError::new(text, "a patch takes no wildcards"))
        };
        self.replace(at, &exact(old)?, &exact(new)?)
    }

    /// Replaces the old bytes with the new ones, after checking that all of them are there.
    ///
    /// Only bytes that differ are written.
    /// When a write fails, those before it are undone.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Mismatch`] or [`Error::Unreadable`] when the target holds something else, and otherwise fails as [`Process::patch_bytes`] does.
    pub fn apply(&self, target: &Process) -> Result<()> {
        self.change(target, Way::Apply)
    }

    /// Puts the old bytes back, after checking that all the new ones are still there.
    ///
    /// # Errors
    ///
    /// Fails as [`Patch::apply`] does.
    pub fn undo(&self, target: &Process) -> Result<()> {
        self.change(target, Way::Undo)
    }

    fn change(&self, target: &Process, way: Way) -> Result<()> {
        for part in &self.parts {
            let (from, _) = part.change(way);
            if target.read_bytes(part.at, from.len())? != from {
                return Err(Error::Mismatch { at: part.at });
            }
        }
        let writes: Vec<_> = (self.parts.iter())
            .flat_map(|part| differing(part.at, part.change(way)))
            .collect();
        for (done, (at, _, to)) in writes.iter().enumerate() {
            if let Err(e) = target.patch_bytes(*at, to) {
                for (at, from, _) in writes[..done].iter().rev() {
                    // The first failure tells more than one of the way back.
                    if let Err(e) = target.patch_bytes(*at, from) {
                        tracing::warn!("{at} stays patched: {e}");
                    }
                }
                return Err(e);
            }
        }
        Ok(())
    }
}

/// Returns each run of bytes that differ, with its address, the bytes there and those to write.
fn differing<'a>(at: Addr, (from, to): (&'a [u8], &'a [u8])) -> Vec<(Addr, &'a [u8], &'a [u8])> {
    let (mut runs, mut start) = (Vec::new(), 0);
    let differs = |i: usize| from[i] != to[i];
    while let Some(first) = (start..from.len()).find(|&i| differs(i)) {
        let end = (first..from.len()).find(|&i| !differs(i));
        let end = end.unwrap_or(from.len());
        runs.push((at + first as u64, &from[first..end], &to[first..end]));
        start = end;
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_runs_of_bytes_that_differ_are_written() {
        let at = Addr::new(0x1000);
        let runs = differing(at, (&[1, 2, 3, 4, 5], &[1, 9, 9, 4, 9]));
        let expected: [(Addr, &[u8], &[u8]); 2] =
            [(at + 1, &[2, 3], &[9, 9]), (at + 4, &[5], &[9])];
        assert_eq!(runs, expected);
        assert!(differing(at, (&[1, 2], &[1, 2])).is_empty());
    }

    #[test]
    fn parts_that_do_not_fit_are_refused() {
        let patch = Patch::new().replace(0x1000u64, &[1, 2], &[3, 4]).unwrap();
        let add = |at: u64, old: &[u8], new: &[u8]| patch.clone().replace(at, old, new);
        assert!(add(0x1002, &[1], &[2]).is_ok() && add(0xfff, &[1], &[2]).is_ok());
        assert!(add(0x1001, &[1], &[2]).is_err() && add(0xfff, &[1; 9], &[2; 9]).is_err());
        assert!(add(0x2000, &[1], &[2, 3]).is_err());
        assert!(matches!(
            add(u64::MAX, &[1; 2], &[2; 2]),
            Err(Error::Overflow(_))
        ));
    }

    #[test]
    fn hex_is_taken_without_wildcards() {
        let at = 0x1000u64;
        let hex = Patch::new().replace_hex(at, "74 05", "90 90").unwrap();
        assert_eq!(
            hex,
            Patch::new().replace(at, &[0x74, 5], &[0x90; 2]).unwrap()
        );
        for (old, new) in [
            ("74 ??", "90 90"),
            ("74 05", "9? 90"),
            ("74 05", ""),
            ("x", "90"),
        ] {
            let error = Patch::new().replace_hex(at, old, new).unwrap_err();
            assert!(matches!(error, Error::Parse(_)), "{old} {new}: {error}");
        }
        assert!(Patch::new().replace_hex(at, "74 05", "90").is_err());
    }
}
