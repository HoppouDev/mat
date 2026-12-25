//! Many reads of different types in one system call.

use std::marker::PhantomData;
use std::ops::Range;

use bytemuck::AnyBitPattern;

use super::memory::zeroed;
use super::{Addr, Error, Memory, ReadAt, Result};

/// Reads collected to run together, made by [`Memory::batch`].
///
/// ```no_run
/// # use mat::next::{Addr, Memory, Process};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let (target, object) = (Process::open("4242".parse()?)?, Addr::new(0x7f00));
/// let mut batch = target.batch();
/// let position = batch.add::<[f32; 3]>(object + 0x10);
/// let count = batch.add::<i32>(object + 0x40);
/// let read = batch.read()?;
/// println!("{:?} {}", read.get(position)?, read.get(count)?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Batch<'m, M> {
    mem: &'m M,
    /// Each read's address and where its bytes go in the buffer.
    reads: Vec<(Addr, Range<usize>)>,
    len: usize,
}

/// Where a batch puts the value of one read.
pub struct Slot<T> {
    index: usize,
    kind: PhantomData<fn() -> T>,
}

// Derives would ask for the same traits of `T`.
impl<T> Clone for Slot<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Slot<T> {}

impl<T> std::fmt::Debug for Slot<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Slot({})", self.index)
    }
}

impl<'m, M: Memory> Batch<'m, M> {
    pub(crate) fn new(mem: &'m M) -> Self {
        Batch {
            mem,
            reads: Vec::new(),
            len: 0,
        }
    }

    /// Adds a read of one `T` at `at` and returns where its value will be.
    pub fn add<T: AnyBitPattern>(&mut self, at: impl Into<Addr>) -> Slot<T> {
        let from = self.len;
        self.len += size_of::<T>();
        self.reads.push((at.into(), from..self.len));
        Slot {
            index: self.reads.len() - 1,
            kind: PhantomData,
        }
    }

    /// Runs every read.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the whole target is out of reach, while an unreadable address only fails its own read.
    pub fn read(self) -> Result<Results> {
        let mut bytes = zeroed(self.len)?;
        let mut rest = bytes.as_mut_slice();
        let mut requests = Vec::with_capacity(self.reads.len());
        for (at, range) in &self.reads {
            let (into, after) = rest.split_at_mut(range.len());
            requests.push(ReadAt::new(*at, into));
            rest = after;
        }
        self.mem.read_many(&mut requests)?;
        let done: Vec<usize> = requests.iter().map(|r| r.done).collect();
        Ok(Results {
            bytes,
            reads: self.reads,
            done,
        })
    }
}

/// The values a [`Batch`] read.
#[derive(Debug)]
pub struct Results {
    bytes: Vec<u8>,
    reads: Vec<(Addr, Range<usize>)>,
    /// How many bytes of each read were readable.
    done: Vec<usize>,
}

impl Results {
    /// Returns the value of one read.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] unless all of it was readable.
    ///
    /// # Panics
    ///
    /// Panics for a slot of another batch.
    pub fn get<T: AnyBitPattern>(&self, slot: Slot<T>) -> Result<T> {
        let (at, range) = &self.reads[slot.index];
        let got = self.done[slot.index];
        if got < range.len() {
            return Err(Error::Unreadable {
                at: *at,
                got,
                want: range.len(),
            });
        }
        Ok(bytemuck::pod_read_unaligned(&self.bytes[range.clone()]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::fixture::Fixture;

    #[test]
    fn a_batch_reads_mixed_types_and_fails_one_by_one() {
        let page: Vec<u8> = (0..0x1000u32).map(|i| i as u8).collect();
        let mem = Fixture::new().data(0x1000, &page);
        let mut batch = mem.batch();
        let byte = batch.add::<u8>(Addr::new(0x1005));
        let hole = batch.add::<u32>(Addr::new(0x5000));
        let pair = batch.add::<[u16; 2]>(Addr::new(0x1000));
        let cut = batch.add::<u64>(Addr::new(0x1ffe));
        let read = batch.read().unwrap();
        assert_eq!(read.get(byte).unwrap(), 5);
        assert_eq!(read.get(pair).unwrap(), [0x100, 0x302]);
        assert!(matches!(
            read.get(hole),
            Err(Error::Unreadable { got: 0, .. })
        ));
        assert!(matches!(
            read.get(cut),
            Err(Error::Unreadable { got: 2, .. })
        ));
    }
}
