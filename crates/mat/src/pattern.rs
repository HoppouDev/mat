//! Byte patterns with wildcards, for pattern and signature searches.

use std::fmt;
use std::ops::Range;
use std::str::FromStr;

use crate::error::ParseError;

/// Bytes to find, with at least one that is not a wildcard.
///
/// `None` matches any byte.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pattern(pub(crate) Vec<Option<u8>>);

impl Pattern {
    /// Parses hex bytes such as `"48 8B 05 ?? ?? ?? ??"`, with `??` or `?` for any byte.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] for a token that is not two hex digits, or when every byte is a wildcard.
    pub fn parse_hex(s: &str) -> Result<Self, ParseError> {
        let bad = |reason: &str| ParseError::new(s, reason);
        let bytes = s
            .split_whitespace()
            .map(|t| match t {
                "?" | "??" => Ok(None),
                t if t.len() == 2 => u8::from_str_radix(t, 16)
                    .map(Some)
                    .map_err(|_| bad("expected two hex digits or ??")),
                _ => Err(bad("expected two hex digits or ??")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Pattern::new(bytes).ok_or_else(|| bad("needs at least one non-wildcard byte"))
    }

    /// Builds a pattern that matches `b` exactly.
    pub fn bytes(b: &[u8]) -> Self {
        Pattern(b.iter().copied().map(Some).collect())
    }

    /// Builds a pattern that matches `s` as UTF-16LE text.
    pub fn utf16(s: &str) -> Self {
        Pattern::bytes(
            &s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        )
    }

    fn new(bytes: Vec<Option<u8>>) -> Option<Self> {
        bytes.iter().any(Option::is_some).then_some(Pattern(bytes))
    }

    /// Returns the bytes, with `None` for each wildcard.
    pub fn as_slice(&self) -> &[Option<u8>] {
        &self.0
    }

    /// Returns the pattern's length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the pattern has no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns whether `b` starts with bytes that fit the pattern.
    pub fn matches(&self, b: &[u8]) -> bool {
        fits(&self.0, b)
    }

    /// Returns the match starts in `b` that lie in `starts`, every `align` bytes from its first.
    pub(crate) fn find_all(&self, b: &[u8], starts: Range<usize>, align: usize) -> Vec<usize> {
        // Anchoring on the first fixed byte rejects most positions with one compare.
        let (anchor, byte) = self
            .0
            .iter()
            .enumerate()
            .find_map(|(i, p)| Some((i, (*p)?)))
            .expect("Pattern::parse_hex and find_pattern reject all-wildcard patterns");
        let mut hits = Vec::new();
        let mut i = starts.start;
        while i < starts.end && i + self.0.len() <= b.len() {
            if b[i + anchor] == byte && self.matches(&b[i..]) {
                hits.push(i);
            }
            i += align;
        }
        hits
    }
}

/// Returns whether `b` starts with bytes that fit `mask`, where `None` fits any byte.
pub(crate) fn fits(mask: &[Option<u8>], b: &[u8]) -> bool {
    b.len() >= mask.len() && mask.iter().zip(b).all(|(m, b)| m.is_none_or(|m| m == *b))
}

impl FromStr for Pattern {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        Pattern::parse_hex(s)
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|b| b.map_or_else(|| "??".into(), |b| format!("{b:02X}")))
            .collect();
        f.write_str(&parts.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_with_wildcards() {
        let p = Pattern::parse_hex("48 8b ?? 05").unwrap();
        assert_eq!(p.to_string(), "48 8B ?? 05");
        assert!(p.matches(&[0x48, 0x8b, 0xff, 0x05, 0x00]));
        assert!(!p.matches(&[0x48, 0x8b, 0xff]));
        let hay = [0, 0x48, 0x8b, 1, 5, 0x48, 0x8b, 2, 5];
        assert_eq!(p.find_all(&hay, 0..hay.len(), 1), vec![1, 5]);
        assert_eq!(p.find_all(&hay, 0..5, 1), vec![1]);
        for bad in ["", "?? ??", "4", "zz", "123"] {
            assert!(Pattern::parse_hex(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            Pattern::utf16("hi").0,
            [Some(b'h'), Some(0), Some(b'i'), Some(0)]
        );
    }
}
