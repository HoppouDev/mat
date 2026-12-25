//! One bit for each slot of a piece of memory.

/// Which slots are kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bits {
    words: Vec<u64>,
    len: usize,
}

impl Bits {
    /// Returns `len` slots of which none is kept.
    pub(crate) fn none(len: usize) -> Self {
        Bits {
            words: vec![0; len.div_ceil(64)],
            len,
        }
    }

    /// Returns `len` slots that are all kept.
    pub(crate) fn all(len: usize) -> Self {
        let mut bits = Bits {
            words: vec![u64::MAX; len.div_ceil(64)],
            len,
        };
        bits.trim();
        bits
    }

    /// Returns the slots whose bits are set in `bytes`, eight to a byte.
    pub(crate) fn from_bytes(bytes: &[u8], len: usize) -> Self {
        let mut bits = Bits::none(len);
        for (i, b) in bytes.iter().enumerate().take(bits.words.len() * 8) {
            bits.words[i / 8] |= u64::from(*b) << (i % 8 * 8);
        }
        bits.trim();
        bits
    }

    /// Returns the bits, eight to a byte.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes: Vec<u8> = self.words.iter().flat_map(|w| w.to_le_bytes()).collect();
        bytes.truncate(self.len.div_ceil(8));
        bytes
    }

    /// Clears the bits past the last slot.
    fn trim(&mut self) {
        let extra = self.words.len() * 64 - self.len;
        if let Some(last) = self.words.last_mut().filter(|_| extra > 0) {
            *last &= u64::MAX >> extra;
        }
    }

    /// Returns how many slots there are.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Returns how many slots are kept.
    pub(crate) fn count(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Returns whether `slot` is kept.
    #[cfg(test)]
    pub(crate) fn has(&self, slot: usize) -> bool {
        self.words[slot / 64] >> (slot % 64) & 1 != 0
    }

    /// Keeps `slot`, if there is one.
    pub(crate) fn set(&mut self, slot: usize) {
        if slot < self.len {
            self.words[slot / 64] |= 1 << (slot % 64);
        }
    }

    /// Keeps the slots `row + (first + i) * stride` for each bit `i` of `marks`.
    pub(crate) fn put(&mut self, row: usize, stride: usize, first: usize, marks: u64) {
        // Whole words only line up when the slots are as far apart as the values are long.
        if stride == 1 && first.is_multiple_of(64) && first + 64 <= self.len {
            self.words[first / 64] |= marks;
            return;
        }
        let mut left = marks;
        while left != 0 {
            let i = left.trailing_zeros() as usize;
            self.set(row + (first + i) * stride);
            left &= left - 1;
        }
    }

    /// Drops every slot that `other` does not keep.
    pub(crate) fn and(&mut self, other: &Bits) {
        for (w, o) in self.words.iter_mut().zip(&other.words) {
            *w &= o;
        }
    }

    /// Drops the slots in `range`.
    pub(crate) fn clear(&mut self, range: std::ops::Range<usize>) {
        for slot in range.start..range.end.min(self.len) {
            self.words[slot / 64] &= !(1 << (slot % 64));
        }
    }

    /// Returns the kept slots, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = usize> {
        self.words.iter().enumerate().flat_map(|(i, &word)| {
            let next = |left: &u64| Some(left & (left - 1)).filter(|left| *left != 0);
            let first = Some(word).filter(|w| *w != 0);
            std::iter::successors(first, next).map(move |w| i * 64 + w.trailing_zeros() as usize)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_keep_what_was_set() {
        let mut bits = Bits::none(130);
        for slot in [0, 63, 64, 129, 500] {
            bits.set(slot);
        }
        assert_eq!(bits.iter().collect::<Vec<_>>(), [0, 63, 64, 129]);
        assert_eq!((bits.count(), bits.len()), (4, 130));
        assert_eq!(Bits::from_bytes(&bits.to_bytes(), 130), bits);
        bits.clear(60..65);
        assert_eq!(bits.iter().collect::<Vec<_>>(), [0, 129]);
        assert_eq!(Bits::all(130).count(), 130);
        // Bits past the last slot in a damaged file must not count.
        assert_eq!(Bits::from_bytes(&[0xff; 24], 130).count(), 130);
    }

    #[test]
    fn marks_go_to_their_row() {
        let mut bits = Bits::none(256);
        bits.put(0, 1, 64, 0b101);
        bits.put(1, 4, 2, 0b11);
        assert_eq!(bits.iter().collect::<Vec<_>>(), [9, 13, 64, 66]);
    }
}
