//! Byte patterns with wildcards, for signature and string search.

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// Bytes to find; `None` matches any byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern(pub Vec<Option<u8>>);

impl Pattern {
    /// `"48 8B 05 ?? ?? ?? ??"`: hex bytes separated by spaces; `??` or `?` is a wildcard.
    pub fn parse_hex(s: &str) -> Result<Self> {
        let bad = |reason: &str| Error::Parse {
            input: s.to_owned(),
            reason: reason.to_owned(),
        };
        let bytes = s
            .split_whitespace()
            .map(|t| match t {
                "?" | "??" => Ok(None),
                t if t.len() == 2 => u8::from_str_radix(t, 16)
                    .map(Some)
                    .map_err(|_| bad("expected two hex digits or ??")),
                _ => Err(bad("expected two hex digits or ??")),
            })
            .collect::<Result<Vec<_>>>()?;
        Pattern::new(bytes).ok_or_else(|| bad("needs at least one non-wildcard byte"))
    }

    /// Exact bytes, such as UTF-8 text.
    pub fn bytes(b: &[u8]) -> Self {
        Pattern(b.iter().copied().map(Some).collect())
    }

    /// Text as UTF-16 (little-endian, as Windows stores it).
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

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the pattern matches at the start of `b`.
    pub fn matches(&self, b: &[u8]) -> bool {
        b.len() >= self.0.len() && self.0.iter().zip(b).all(|(p, b)| p.is_none_or(|p| p == *b))
    }

    /// Offsets in `b` where a match starts, for starts below `limit`.
    pub(crate) fn find_all(&self, b: &[u8], limit: usize, align: usize) -> Vec<usize> {
        // anchor on the first fixed byte so most positions are rejected by one compare
        let (anchor, byte) = self
            .0
            .iter()
            .enumerate()
            .find_map(|(i, p)| Some((i, (*p)?)))
            .expect("a pattern has a fixed byte");
        let mut hits = Vec::new();
        let mut i = 0;
        while i < limit && i + self.0.len() <= b.len() {
            if b[i + anchor] == byte && self.matches(&b[i..]) {
                hits.push(i);
            }
            i += align;
        }
        hits
    }
}

impl FromStr for Pattern {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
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
        assert_eq!(p.find_all(&hay, hay.len(), 1), vec![1, 5]);
        assert_eq!(p.find_all(&hay, 5, 1), vec![1]);
        for bad in ["", "?? ??", "4", "zz", "123"] {
            assert!(Pattern::parse_hex(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            Pattern::utf16("hi").0,
            [Some(b'h'), Some(0), Some(b'i'), Some(0)]
        );
    }
}
