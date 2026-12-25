//! The one interface everything that reads a target goes through.

use std::ops::Range;

use bytemuck::AnyBitPattern;

use crate::{Addr, Batch, Error, Map, PAGE, Region, Result, Run, Value, ValueType, Width};

/// A target whose memory can be read, such as a running process or a saved dump.
///
/// It has no way to write, so whatever takes a `Memory` can't change the target.
pub trait Memory: Sync {
    /// Fills each request as far as it is readable from its start, in as few system calls as possible.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the whole target is out of reach, and never one for a single address.
    fn read_many(&self, reads: &mut [ReadAt<'_>]) -> Result<()>;

    /// Returns every mapped region, by address.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the whole target is out of reach.
    fn regions(&self) -> Result<Vec<Region>>;

    /// Returns how wide the target's pointers are.
    fn width(&self) -> Width;

    /// Returns which run of which process this is.
    fn run(&self) -> &Run;

    /// Returns the parts of `range` that may hold something other than zeros, or `None` when that is unknown.
    ///
    /// Only private memory that no file backs starts as zeros, so the answer means nothing for other regions.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the whole target is out of reach.
    fn touched(&self, range: Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
        let _ = range;
        Ok(None)
    }

    /// Fills `into` from `at`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] unless all of it is readable, or a fatal error.
    fn read_into(&self, at: impl Into<Addr>, into: &mut [u8]) -> Result<()>
    where
        Self: Sized,
    {
        let mut read = [ReadAt::new(at.into(), into)];
        self.read_many(&mut read)?;
        read[0].whole()
    }

    /// Reads exactly `len` bytes at `at`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] unless all of them are readable, [`Error::Invalid`] for more than fit in memory, or a fatal error.
    fn read_bytes(&self, at: impl Into<Addr>, len: usize) -> Result<Vec<u8>>
    where
        Self: Sized,
    {
        let mut bytes = zeroed(len)?;
        self.read_into(at, &mut bytes)?;
        Ok(bytes)
    }

    /// Reads one `T` at `at`, aligned or not.
    ///
    /// # Errors
    ///
    /// Fails as [`Memory::read_bytes`] does.
    fn read<T: AnyBitPattern>(&self, at: impl Into<Addr>) -> Result<T>
    where
        Self: Sized,
    {
        let bytes = self.read_bytes(at, size_of::<T>())?;
        Ok(bytemuck::pod_read_unaligned(&bytes))
    }

    /// Reads `count` consecutive `T`s at `at`.
    ///
    /// # Errors
    ///
    /// Fails as [`Memory::read_bytes`] does.
    fn read_vec<T: AnyBitPattern>(&self, at: impl Into<Addr>, count: usize) -> Result<Vec<T>>
    where
        Self: Sized,
    {
        if size_of::<T>() == 0 {
            return Err(Error::Invalid("a type without bytes can't be read".into()));
        }
        let bytes = self.read_bytes(at, size_of::<T>().saturating_mul(count))?;
        let items = bytes.chunks_exact(size_of::<T>());
        Ok(items.map(bytemuck::pod_read_unaligned).collect())
    }

    /// Reads `count` consecutive values of a type that is only known while the program runs.
    ///
    /// # Errors
    ///
    /// Fails as [`Memory::read_bytes`] does.
    fn read_values(&self, at: impl Into<Addr>, ty: ValueType, count: usize) -> Result<Vec<Value>>
    where
        Self: Sized,
    {
        let bytes = self.read_bytes(at, ty.size().saturating_mul(count))?;
        Ok(bytes
            .chunks_exact(ty.size())
            .map(|b| ty.decode(b))
            .collect())
    }

    /// Reads a pointer as wide as the target's.
    ///
    /// # Errors
    ///
    /// Fails as [`Memory::read_bytes`] does.
    fn read_ptr(&self, at: impl Into<Addr>) -> Result<Addr>
    where
        Self: Sized,
    {
        let mut slot = [0; 8];
        let slot = &mut slot[..self.width().bytes()];
        self.read_into(at, slot)?;
        Ok(self.width().decode(slot))
    }

    /// Reads UTF-8 text up to a NUL, or `max` bytes of it when none comes first.
    ///
    /// Bytes that are not UTF-8 become `\u{fffd}`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] when the text runs into unreadable memory, or a fatal error.
    fn read_text(&self, at: impl Into<Addr>, max: usize) -> Result<String>
    where
        Self: Sized,
    {
        let bytes = until_nul::<_, u8>(self, at.into(), max)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Reads UTF-16 text up to a NUL, or `max` units of it when none comes first.
    ///
    /// # Errors
    ///
    /// Fails as [`Memory::read_text`] does.
    fn read_wide_text(&self, at: impl Into<Addr>, max: usize) -> Result<String>
    where
        Self: Sized,
    {
        let units = until_nul::<_, u16>(self, at.into(), max)?;
        Ok(String::from_utf16_lossy(&units))
    }

    /// Reads `len` bytes around the pages that are unreadable, for views that show holes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for more bytes than fit in memory, or a fatal error.
    fn read_holes(&self, at: impl Into<Addr>, len: usize) -> Result<Holes>
    where
        Self: Sized,
    {
        let mut holes = Holes {
            at: at.into(),
            bytes: zeroed(len)?,
            readable: Vec::new(),
        };
        holes.fill(self)?;
        Ok(holes)
    }

    /// Reads a `T` again until two reads in a row agree, or gives `None` after `tries` more reads that did not.
    ///
    /// The target keeps running, so one read of a large value can catch it half changed.
    ///
    /// # Errors
    ///
    /// Fails as [`Memory::read_bytes`] does.
    fn read_stable<T: AnyBitPattern>(&self, at: impl Into<Addr>, tries: usize) -> Result<Option<T>>
    where
        Self: Sized,
    {
        let at = at.into();
        let mut last = self.read_bytes(at, size_of::<T>())?;
        for _ in 0..tries {
            let now = self.read_bytes(at, size_of::<T>())?;
            if now == last {
                return Ok(Some(bytemuck::pod_read_unaligned(&now)));
            }
            last = now;
        }
        Ok(None)
    }

    /// Starts a batch, which reads values of different types in one go.
    fn batch(&self) -> Batch<'_, Self>
    where
        Self: Sized,
    {
        Batch::new(self)
    }

    /// Returns the regions and modules as they are now.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the whole target is out of reach.
    fn map(&self) -> Result<Map>
    where
        Self: Sized,
    {
        Map::of(self)
    }
}

impl<M: Memory + ?Sized> Memory for &M {
    fn read_many(&self, reads: &mut [ReadAt<'_>]) -> Result<()> {
        (**self).read_many(reads)
    }
    fn regions(&self) -> Result<Vec<Region>> {
        (**self).regions()
    }
    fn width(&self) -> Width {
        (**self).width()
    }
    fn run(&self) -> &Run {
        (**self).run()
    }
    fn touched(&self, range: Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
        (**self).touched(range)
    }
}

/// One request to [`Memory::read_many`].
#[derive(Debug)]
pub struct ReadAt<'a> {
    /// Where to read.
    pub at: Addr,
    /// Where the bytes go.
    pub into: &'a mut [u8],
    /// How many bytes from the start were read.
    pub done: usize,
}

impl<'a> ReadAt<'a> {
    /// Asks for as many bytes at `at` as `into` holds.
    pub fn new(at: Addr, into: &'a mut [u8]) -> Self {
        ReadAt { at, into, done: 0 }
    }

    /// Fails unless every byte was read.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] with how many bytes were.
    pub fn whole(&self) -> Result<()> {
        if self.done < self.into.len() {
            return Err(Error::Unreadable {
                at: self.at,
                got: self.done,
                want: self.into.len(),
            });
        }
        Ok(())
    }
}

/// Bytes read around unreadable pages, which are zeros.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holes {
    /// Where the bytes start.
    pub at: Addr,
    /// The bytes, with zeros where nothing could be read.
    pub bytes: Vec<u8>,
    /// The offsets in `bytes` that could be read, in order.
    pub readable: Vec<Range<usize>>,
}

impl Holes {
    /// Returns whether the byte at offset `i` could be read.
    pub fn is_readable(&self, i: usize) -> bool {
        let next = self.readable.partition_point(|r| r.end <= i);
        self.readable.get(next).is_some_and(|r| r.start <= i)
    }

    /// Returns whether all bytes at the offsets in `range` could be read.
    pub fn are_readable(&self, range: &Range<usize>) -> bool {
        let next = self.readable.partition_point(|r| r.end < range.end);
        (self.readable.get(next)).is_some_and(|r| r.start <= range.start)
    }

    /// Returns an empty buffer for [`Holes::refill`].
    pub(crate) fn new() -> Self {
        Holes {
            at: Addr::default(),
            bytes: Vec::new(),
            readable: Vec::new(),
        }
    }

    /// Reads `len` bytes at `at` into the same buffer, which saves allocating one for each piece of a scan.
    pub(crate) fn refill(&mut self, mem: &impl Memory, at: Addr, len: usize) -> Result<()> {
        self.at = at;
        self.bytes.resize(len, 0);
        self.fill(mem)
    }

    fn fill(&mut self, mem: &impl Memory) -> Result<()> {
        self.readable.clear();
        let mut from = 0;
        while from < self.bytes.len() {
            let at = self.at + from as u64;
            let mut read = [ReadAt::new(at, &mut self.bytes[from..])];
            mem.read_many(&mut read)?;
            let done = read[0].done;
            if done > 0 {
                self.readable.push(from..from + done);
            }
            from += done;
            // The page that stopped the read is a hole.
            let stopped = at + done as u64;
            let page = (PAGE - (stopped - stopped.page())) as usize;
            let end = self.bytes.len().min(from + page);
            self.bytes[from..end].fill(0);
            from = end;
        }
        Ok(())
    }
}

/// Reads up to `max` units at `at` and returns those before a zero, if one comes first.
fn until_nul<M: Memory, T: AnyBitPattern + PartialEq>(
    mem: &M,
    at: Addr,
    max: usize,
) -> Result<Vec<T>> {
    let mut bytes = zeroed(size_of::<T>().saturating_mul(max))?;
    let mut read = [ReadAt::new(at, &mut bytes)];
    mem.read_many(&mut read)?;
    let (done, whole) = (read[0].done, read[0].whole());
    let units = bytes[..done].chunks_exact(size_of::<T>());
    let mut units: Vec<T> = units.map(bytemuck::pod_read_unaligned).collect();
    match units.iter().position(|u| *u == T::zeroed()) {
        Some(nul) => units.truncate(nul),
        // Text can end right before a hole, but then a NUL marks its end.
        None => whole?,
    }
    Ok(units)
}

/// Returns `len` zeros, or an error when they do not fit in memory.
pub(crate) fn zeroed(len: usize) -> Result<Vec<u8>> {
    // Tried first, because an allocation that fails ends the program.
    Vec::<u8>::new()
        .try_reserve_exact(len)
        .map_err(|_| Error::Invalid(format!("{len} bytes do not fit in memory")))?;
    Ok(vec![0; len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;

    /// A page of counting bytes at 0x1000, a hole, and another such page at 0x3000.
    fn target() -> Fixture {
        let page: Vec<u8> = (0..0x1000u32).map(|i| i as u8).collect();
        Fixture::new().data(0x1000, &page).data(0x3000, &page)
    }

    #[test]
    fn a_read_is_whole_or_says_how_much_was_there() {
        let mem = target();
        assert_eq!(mem.read::<u32>(Addr::new(0x1004)).unwrap(), 0x0706_0504);
        assert_eq!(
            mem.read_vec::<u16>(Addr::new(0x1002), 2).unwrap(),
            [0x302, 0x504]
        );
        let values = mem.read_values(0x1002u64, ValueType::U8, 2).unwrap();
        assert_eq!(values, [Value::U8(2), Value::U8(3)]);
        let err = mem.read::<u64>(Addr::new(0x1ffc)).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Unreadable {
                    got: 4,
                    want: 8,
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(err.to_string(), "0x1ffc: only 4 of 8 bytes are readable");
        let err = mem.read::<u8>(Addr::new(0x2000)).unwrap_err();
        assert_eq!(err.to_string(), "0x2000 is not readable");
        assert!(mem.read_bytes(Addr::new(0x1000), usize::MAX).is_err());
        assert!(mem.read_vec::<()>(Addr::new(0x1000), 2).is_err());
    }

    #[test]
    fn holes_are_read_around() {
        let holes = target().read_holes(Addr::new(0x1ff0), 0x1020).unwrap();
        assert_eq!(holes.readable, [0..0x10, 0x1010..0x1020]);
        assert_eq!(holes.bytes[0xf], 0xff);
        assert_eq!(holes.bytes[0x1011], 1);
        assert!(holes.is_readable(0xf) && !holes.is_readable(0x10) && holes.is_readable(0x1010));
        assert!(holes.are_readable(&(0..0x10)) && !holes.are_readable(&(0..0x11)));
        assert!(!holes.are_readable(&(0x100f..0x1012)));
        // A page can go while its region is still listed.
        let mut freed = target();
        freed.lose(0x1000);
        let holes = freed.read_holes(Addr::new(0x1ff0), 0x1020).unwrap();
        assert!(!holes.is_readable(0xf) && holes.are_readable(&(0x1010..0x1020)));
    }

    #[test]
    fn text_ends_at_a_nul_or_at_the_limit() {
        let mut page = vec![b'x'; 0x1000];
        page[..6].copy_from_slice(b"name\0x");
        page[0x10..0x16].copy_from_slice(&[b'h', 0, b'i', 0, 0, 0]);
        page[0xffd..].copy_from_slice(b"at\0");
        let mem = Fixture::new().data(0x1000, &page);
        assert_eq!(mem.read_text(Addr::new(0x1000), 64).unwrap(), "name");
        assert_eq!(mem.read_text(Addr::new(0x1000), 2).unwrap(), "na");
        assert_eq!(mem.read_wide_text(Addr::new(0x1010), 64).unwrap(), "hi");
        // A NUL right before a hole ends the text, although the limit lies past it.
        assert_eq!(mem.read_text(Addr::new(0x1ffd), 64).unwrap(), "at");
        assert!(
            mem.read_text(Addr::new(0x1f00), 0x200)
                .is_ok_and(|t| t.ends_with("at"))
        );
        assert!(mem.read_text(Addr::new(0x2000), 4).is_err());
    }

    #[test]
    fn pointers_are_as_wide_as_the_targets() {
        let mem = target();
        assert_eq!(
            mem.read_ptr(Addr::new(0x1000)).unwrap().get(),
            0x0706_0504_0302_0100
        );
        let narrow = target().width_of(Width::W32);
        assert_eq!(
            narrow.read_ptr(Addr::new(0x1000)).unwrap().get(),
            0x0302_0100
        );
        // It also works through a trait object.
        let any: &dyn Memory = &narrow;
        let first = |mem: &dyn Memory| Memory::read_ptr(&mem, Addr::new(0x1000));
        assert_eq!(first(any).unwrap().get(), 0x0302_0100);
    }

    #[test]
    fn a_value_that_keeps_changing_is_not_stable() {
        let mem = target();
        let at = Addr::new(0x1000);
        assert_eq!(mem.read_stable::<u8>(at, 3).unwrap(), Some(0));
        let mem = target().changing();
        assert_eq!(mem.read_stable::<u8>(at, 3).unwrap(), None);
    }
}
