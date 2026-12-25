//! Byte patterns with wildcards, for pattern, text and signature searches.

use std::fmt;
use std::ops::Range;
use std::str::FromStr;

use memchr::memmem::Finder;

use crate::ParseError;

/// The bit that tells an ASCII letter's upper case from its lower case.
const CASE_BIT: u8 = 0x20;

/// Bytes to find, each with the bits of it that count.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pattern {
    /// The bits to find, which are zero where `mask` is.
    bytes: Vec<u8>,
    /// The bits that count, all of them for a fixed byte and none for a wildcard.
    mask: Vec<u8>,
}

/// How a text's characters are stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Encoding {
    /// UTF-8, which is also ASCII.
    #[default]
    Utf8,
    /// UTF-16 in little-endian order, as Windows programs use it.
    Utf16,
}

/// Whether upper and lower case differ in a text search.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Case {
    /// Only the same letters match.
    #[default]
    Exact,
    /// ASCII letters match in either case.
    Ignore,
}

impl Pattern {
    /// Parses hex bytes such as `"48 8B ?? B?"`, with `?` for any half of a byte and one `?` for a whole one.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] for a token that is not two hex digits, or when every byte is a wildcard.
    pub fn parse_hex(s: &str) -> Result<Self, ParseError> {
        let bad = |reason: &str| ParseError::new(s, reason);
        let half = |c: char| match c {
            '?' => Some((0, 0)),
            c => Some((c.to_digit(16)? as u8, 0xf)),
        };
        let byte = |token: &str| {
            let mut halves = token.chars().map(half);
            let (high, low) = match token {
                "?" => (Some((0, 0)), Some((0, 0))),
                _ => (halves.next()?, halves.next()?),
            };
            let ((h, hm), (l, lm)) = (high?, low?);
            let is_whole = token == "?" || token.chars().count() == 2;
            is_whole.then_some((h << 4 | l, hm << 4 | lm))
        };
        let bytes: Option<Vec<(u8, u8)>> = s.split_whitespace().map(byte).collect();
        let bytes = bytes.ok_or_else(|| bad("expected two hex digits or ??"))?;
        Pattern::masked(bytes).ok_or_else(|| bad("needs at least one byte that is no wildcard"))
    }

    /// Builds a pattern that matches exactly `bytes`, or `None` when there are none.
    pub fn bytes(bytes: &[u8]) -> Option<Self> {
        Pattern::masked(bytes.iter().map(|&b| (b, u8::MAX)).collect())
    }

    /// Builds a pattern that matches `text`, or `None` when it is empty.
    pub fn text(text: &str, encoding: Encoding, case: Case) -> Option<Self> {
        let bytes = match encoding {
            Encoding::Utf8 => text.as_bytes().to_vec(),
            Encoding::Utf16 => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        };
        let mut pattern = Pattern::bytes(&bytes)?;
        if case == Case::Ignore {
            let step = if encoding == Encoding::Utf16 { 2 } else { 1 };
            // The high byte of a UTF-16 unit is zero for every ASCII letter.
            let is_letter = |i: usize| {
                let is_narrow = step == 1 || (i.is_multiple_of(2) && bytes[i + 1] == 0);
                is_narrow && bytes[i].is_ascii_alphabetic()
            };
            for i in (0..bytes.len()).filter(|&i| is_letter(i)) {
                pattern.mask[i] = !CASE_BIT;
                pattern.bytes[i] &= !CASE_BIT;
            }
        }
        Some(pattern)
    }

    /// Builds a pattern from (byte, mask) pairs, or `None` when nothing in them is fixed.
    pub fn masked(pairs: Vec<(u8, u8)>) -> Option<Self> {
        let is_any_fixed = pairs.iter().any(|&(_, mask)| mask != 0);
        let (bytes, mask) = pairs.into_iter().map(|(b, m)| (b & m, m)).unzip();
        is_any_fixed.then_some(Pattern { bytes, mask })
    }

    /// Returns the pattern's length in bytes, which is never zero.
    #[expect(clippy::len_without_is_empty, reason = "a pattern is never empty")]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns the bytes that the pattern stands for, or `None` when it has a wildcard.
    pub fn exact(&self) -> Option<&[u8]> {
        let is_exact = self.mask.iter().all(|&m| m == u8::MAX);
        is_exact.then_some(&self.bytes)
    }

    /// Returns whether `b` starts with bytes that fit the pattern.
    pub fn matches(&self, b: &[u8]) -> bool {
        let fits = |((b, m), v): ((&u8, &u8), &u8)| b & m == *v;
        b.len() >= self.len() && b.iter().zip(&self.mask).zip(&self.bytes).all(fits)
    }

    /// Returns the longest run of bytes that are fixed as a whole, not counting common filler.
    fn fixed_run(&self) -> Range<usize> {
        // Zeros and 0xff fill much of a program's memory, so they tell little.
        let weight = |r: &Range<usize>| {
            let telling = |b: &&u8| !matches!(b, 0 | 0xff);
            (
                self.bytes[r.clone()].iter().filter(telling).count(),
                r.len(),
            )
        };
        let mut runs: Vec<Range<usize>> = Vec::new();
        for i in (0..self.len()).filter(|&i| self.mask[i] == u8::MAX) {
            match runs.last_mut() {
                Some(run) if run.end == i => run.end = i + 1,
                _ => runs.push(i..i + 1),
            }
        }
        runs.into_iter().max_by_key(weight).unwrap_or(0..0)
    }

    /// Prepares the pattern for many searches.
    pub(crate) fn searcher(&self) -> Searcher<'_> {
        let run = self.fixed_run();
        Searcher {
            pattern: self,
            offset: run.start,
            fixed: (!run.is_empty()).then(|| Finder::new(&self.bytes[run])),
        }
    }
}

/// A pattern ready to be searched for.
pub(crate) struct Searcher<'p> {
    pattern: &'p Pattern,
    /// Where the fixed run starts in the pattern.
    offset: usize,
    /// Finds the fixed run, if there is one.
    fixed: Option<Finder<'p>>,
}

impl Searcher<'_> {
    /// Calls `hit` with the start of every match in `b`, in order.
    pub(crate) fn each(&self, b: &[u8], mut hit: impl FnMut(usize)) {
        let Some(last) = b.len().checked_sub(self.pattern.len()) else {
            return;
        };
        let Some(fixed) = &self.fixed else {
            for i in (0..=last).filter(|&i| self.pattern.matches(&b[i..])) {
                hit(i);
            }
            return;
        };
        let mut from = self.offset;
        while let Some(at) = b.get(from..).and_then(|rest| fixed.find(rest)) {
            let start = from + at - self.offset;
            if start > last {
                return;
            }
            if self.pattern.matches(&b[start..]) {
                hit(start);
            }
            from += at + 1;
        }
    }
}

impl FromStr for Pattern {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        Pattern::parse_hex(s)
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (b, m)) in self.bytes.iter().zip(&self.mask).enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            for shift in [4, 0] {
                match m >> shift & 0xf {
                    0xf => write!(f, "{:X}", b >> shift & 0xf)?,
                    _ => f.write_str("?")?,
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn starts(p: &Pattern, b: &[u8]) -> Vec<usize> {
        let mut found = Vec::new();
        p.searcher().each(b, |i| found.push(i));
        found
    }

    #[test]
    fn parses_whole_and_half_wildcards() {
        let p: Pattern = "48 8b ? ?? B? ?5".parse().unwrap();
        assert_eq!(p.to_string(), "48 8B ?? ?? B? ?5");
        assert!(p.matches(&[0x48, 0x8b, 1, 2, 0xb7, 0x15, 9]));
        assert!(!p.matches(&[0x48, 0x8b, 1, 2, 0xc7, 0x15]));
        assert!(!p.matches(&[0x48, 0x8b, 1, 2, 0xb7]));
        for bad in ["", "?? ??", "4", "zz", "123", "+5", "4é"] {
            assert!(Pattern::parse_hex(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn finds_every_match_even_overlapping_ones() {
        let hay = [0, 1, 1, 1, 2, 0, 1, 1];
        for (text, expected) in [
            ("01 01", vec![1, 2, 6]),
            ("?? 01", vec![0, 1, 2, 5, 6]),
            ("01 ?? 02", vec![2]),
            ("0? 02", vec![3]),
            ("?1", vec![1, 2, 3, 6, 7]),
            ("01 01 01 01", vec![]),
        ] {
            let p: Pattern = text.parse().unwrap();
            assert_eq!(starts(&p, &hay), expected, "{text}");
        }
        let long: Pattern = "00 00 00 00 00 00 00 00 00".parse().unwrap();
        assert!(starts(&long, &hay).is_empty());
    }

    #[test]
    fn text_can_ignore_case_in_both_encodings() {
        let hay = b"..Name..nAmE..n\0A\0m\0e\0";
        let find = |encoding, case| starts(&Pattern::text("name", encoding, case).unwrap(), hay);
        assert!(find(Encoding::Utf8, Case::Exact).is_empty());
        assert_eq!(find(Encoding::Utf8, Case::Ignore), [2, 8]);
        assert_eq!(find(Encoding::Utf16, Case::Ignore), [14]);
        // Only letters lose their case, so `@` does not match a backtick.
        let at = Pattern::text("@", Encoding::Utf8, Case::Ignore).unwrap();
        assert!(at.matches(b"@") && !at.matches(b"`"));
        assert_eq!(Pattern::text("", Encoding::Utf8, Case::Exact), None);
    }
}
