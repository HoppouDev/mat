//! A target's memory saved to a file, which can be read like the target itself.

use std::fs::File;
use std::ops::Range;
use std::path::Path;

use crate::pieces::{Piece, pieces};
use crate::progress::tick;
use crate::store::{Content, Decoder, Encoder, Store, damaged};
use crate::{
    Addr, Backing, Error, Memory, PAGE, Pid, Progress, ReadAt, Region, Result, Run, Scope, Width,
};

/// Consecutive readable bytes, and where the file has them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    at: Addr,
    len: u64,
    /// The offset in the file, or `None` for zeros, which are not written.
    offset: Option<u64>,
}

/// A saved copy of a target's memory, with its regions.
///
/// Everything that reads a running process works on it too.
#[derive(Debug)]
pub struct Dump {
    store: Store,
    run: Run,
    width: Width,
    regions: Vec<Region>,
    /// Sorted by address.
    parts: Vec<Part>,
}

impl Dump {
    /// Writes the memory of `mem` in `scope` to `file` and returns how many bytes were readable.
    ///
    /// The list of regions is saved whole, so the dump knows every module even when it holds only some memory.
    /// It is saved in whole pages, so a scope that starts or ends inside one brings the rest of it.
    /// Unreadable pages are left out, and pages the target never touched take no space.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the target is out of reach, [`Error::NoModule`] for a missing module, [`Error::Cancelled`], or [`Error::Io`] when `file` can't be written.
    pub fn write(
        mem: &impl Memory,
        file: File,
        scope: &Scope,
        progress: Option<&Progress>,
    ) -> Result<u64> {
        let map = mem.map()?;
        let mut regions = map.in_scope(scope)?;
        // Whatever reads around holes takes them to be whole pages.
        for r in &mut regions {
            (r.start, r.end) = (r.start.page(), r.end.saturating_add(PAGE - 1).page());
        }
        let mut store = Store::create(file, Content::Dump)?;
        if let Some(p) = progress {
            p.start(regions.iter().map(Region::size).sum());
        }
        let mut parts: Vec<Part> = Vec::new();
        for r in &regions {
            for Piece { range, is_zero } in pieces(mem, r, 0)? {
                let len = range.end - range.start;
                if is_zero {
                    parts.push(Part {
                        at: range.start,
                        len,
                        offset: None,
                    });
                } else {
                    save(mem, &store, &range, &mut parts)?;
                }
                tick(progress, len)?;
            }
        }
        store.commit(&encode(mem, map.regions(), &parts))?;
        if let Some(p) = progress {
            p.finish();
        }
        Ok(parts.iter().map(|p| p.len).sum())
    }

    /// Opens the dump at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the file can't be read, or [`Error::BadFile`] when it is no finished dump of this version.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Dump::read_from(File::open(path)?)
    }

    pub(crate) fn read_from(file: File) -> Result<Self> {
        let (store, index) = Store::open(file, Content::Dump)?;
        let mut d = Decoder(&index);
        let (run, width) = decode_target(&mut d)?;
        let regions = d.list(decode_region)?;
        let parts = d.list(|d| {
            Ok(Part {
                at: Addr::new(d.num()?),
                len: d.num()?,
                offset: d.maybe()?,
            })
        })?;
        // Lookups rely on the order.
        let sorted = |w: &[Part]| {
            w[0].at
                .checked_add(w[0].len)
                .is_some_and(|end| end <= w[1].at)
        };
        if !parts.windows(2).all(sorted) {
            return Err(damaged());
        }
        Ok(Dump {
            store,
            run,
            width,
            regions,
            parts,
        })
    }

    /// Returns the address in the target whose byte is at `offset` in the file, as a hex editor shows it.
    pub fn address_of(&self, offset: u64) -> Option<Addr> {
        self.parts.iter().find_map(|p| {
            let into = offset.checked_sub(p.offset?)?;
            (into < p.len).then_some(p.at + into)
        })
    }

    /// Returns the part that holds `at`.
    fn part_at(&self, at: Addr) -> Option<&Part> {
        let next = self.parts.partition_point(|p| p.at <= at);
        let p = self.parts.get(next.checked_sub(1)?)?;
        (at - p.at < p.len).then_some(p)
    }

    /// Fills one read up to the first byte the dump does not have.
    fn fill(&self, r: &mut ReadAt<'_>) -> Result<()> {
        while r.done < r.into.len() {
            let at = r.at + r.done as u64;
            let Some(p) = self.part_at(at) else {
                break;
            };
            let skip = at - p.at;
            let left = usize::try_from(p.len - skip).unwrap_or(usize::MAX);
            let len = left.min(r.into.len() - r.done);
            let into = &mut r.into[r.done..][..len];
            match p.offset {
                Some(offset) => self.store.read(into, offset + skip)?,
                None => into.fill(0),
            }
            r.done += len;
        }
        Ok(())
    }
}

impl Memory for Dump {
    fn read_many(&self, reads: &mut [ReadAt<'_>]) -> Result<()> {
        reads.iter_mut().try_for_each(|r| self.fill(r))
    }

    fn regions(&self) -> Result<Vec<Region>> {
        Ok(self.regions.clone())
    }

    fn width(&self) -> Width {
        self.width
    }

    fn run(&self) -> &Run {
        &self.run
    }

    fn touched(&self, range: Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
        let mut found: Vec<Range<Addr>> = Vec::new();
        let mut at = range.start;
        // What the dump does not have counts as touched, because it is no zero either.
        for p in self.parts.iter().filter(|p| p.offset.is_none()) {
            let zeros = p.at.max(range.start)..p.at.saturating_add(p.len).min(range.end);
            if zeros.start < zeros.end {
                found.extend((at < zeros.start).then_some(at..zeros.start));
                at = zeros.end;
            }
        }
        found.extend((at < range.end).then_some(at..range.end));
        Ok(Some(found))
    }
}

/// Writes the readable bytes of `range` to `store` and adds where they are to `parts`.
fn save(
    mem: &impl Memory,
    store: &Store,
    range: &Range<Addr>,
    parts: &mut Vec<Part>,
) -> Result<()> {
    let read = mem.read_holes(range.start, (range.end - range.start) as usize)?;
    for run in &read.readable {
        let block = store.put(&read.bytes[run.clone()])?;
        let (at, len) = (range.start + run.start as u64, run.len() as u64);
        match parts.last_mut() {
            // Pieces of one region follow each other in the file too.
            Some(p) if p.at + p.len == at && p.offset.map(|o| o + p.len) == Some(block.start) => {
                p.len += len;
            }
            _ => parts.push(Part {
                at,
                len,
                offset: Some(block.start),
            }),
        }
    }
    Ok(())
}

/// Adds which target a file belongs to.
pub(crate) fn encode_target(e: &mut Encoder, run: &Run, width: Width) {
    e.num(run.pid.as_raw() as u64);
    e.maybe(run.started);
    e.text(run.program.as_deref().unwrap_or_default());
    e.num(width.bytes() as u64);
}

/// Reads back what [`encode_target`] added.
pub(crate) fn decode_target(d: &mut Decoder<'_>) -> Result<(Run, Width)> {
    let pid = i32::try_from(d.num()?).ok().and_then(Pid::new);
    let run = Run {
        pid: pid.ok_or_else(damaged)?,
        started: d.maybe()?,
        program: Some(d.text()?).filter(|p| !p.is_empty()),
    };
    let width = Width::from_bytes(d.num()? as usize).ok_or_else(damaged)?;
    Ok((run, width))
}

fn encode(mem: &impl Memory, regions: &[Region], parts: &[Part]) -> Vec<u8> {
    let mut e = Encoder::default();
    encode_target(&mut e, mem.run(), mem.width());
    e.num(regions.len() as u64);
    for r in regions {
        e.num(r.start.get());
        e.num(r.end.get());
        for flag in [r.readable, r.writable, r.executable, r.shared] {
            e.num(flag.into());
        }
        e.num(match r.backing {
            Backing::Private => 0,
            Backing::File(_) => 1,
            Backing::Other => 2,
        });
        let path = r.backing.path().map(|p| p.to_string_lossy());
        e.text(path.as_deref().unwrap_or_default());
        e.text(&r.name);
    }
    e.num(parts.len() as u64);
    for p in parts {
        e.num(p.at.get());
        e.num(p.len);
        e.maybe(p.offset);
    }
    e.0
}

fn decode_region(d: &mut Decoder<'_>) -> Result<Region> {
    let (start, end) = (Addr::new(d.num()?), Addr::new(d.num()?));
    let mut flag = || Ok::<_, Error>(d.num()? != 0);
    let (readable, writable, executable, shared) = (flag()?, flag()?, flag()?, flag()?);
    let (kind, path) = (d.num()?, d.text()?);
    if end < start {
        return Err(damaged());
    }
    Ok(Region {
        start,
        end,
        readable,
        writable,
        executable,
        shared,
        backing: match kind {
            0 => Backing::Private,
            1 => Backing::File(path.into()),
            _ => Backing::Other,
        },
        name: d.text()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{Fixture, pe_file};
    use crate::store::tests::temp_file;
    use crate::{Pattern, SearchOptions, find};

    /// A target with a DLL, a heap with a hole, and memory that was never touched.
    fn target() -> Fixture {
        let heap: Vec<u8> = (0..0x3000u32).map(|i| (i / 7) as u8).collect();
        let dll = Backing::File("/x/module.dll".into());
        let mut mem = Fixture::new()
            .region(0x2_0000, &pe_file(Width::W64), "r--", dll)
            .region(0x2_1000, &[0x90; 0x1000], "r-x", Backing::Private)
            .data(0x5_0000, &heap)
            .untouched(0x10_0000, 0x4000_0000)
            .width_of(Width::W32);
        mem.lose(0x5_1000);
        mem.put(0x20_0000, b"late");
        mem
    }

    fn dumped(name: &str, scope: &Scope) -> (Dump, u64) {
        let file = temp_file(name);
        let len = Dump::write(&target(), file.try_clone().unwrap(), scope, None).unwrap();
        (Dump::read_from(file).unwrap(), len)
    }

    #[test]
    fn a_dump_reads_like_its_target() {
        let (mem, (dump, len)) = (target(), dumped("dump-same", &Scope::All));
        assert_eq!(len, 0x1000 + 0x1000 + 0x2000 + 0x4000_0000);
        assert_eq!((dump.width(), dump.run()), (mem.width(), mem.run()));
        assert_eq!(dump.regions().unwrap(), mem.regions().unwrap());
        let (a, b) = (dump.map().unwrap(), mem.map().unwrap());
        assert_eq!(a.modules(), b.modules());
        for (at, len) in [(0x5_0000, 0x3000), (0x1f_f000, 0x3000), (0x2_0f00, 0x2000)] {
            let at = Addr::new(at);
            assert_eq!(
                dump.read_holes(at, len).unwrap(),
                mem.read_holes(at, len).unwrap()
            );
        }
        // A gigabyte of untouched memory takes next to no space.
        let written = dump.parts.iter().filter(|p| p.offset.is_some());
        assert!(written.map(|p| p.len).sum::<u64>() < 0x2_0000);
    }

    #[test]
    fn part_of_a_page_is_saved_with_the_rest_of_it() {
        let part = Scope::Range(Addr::new(0x5_0010)..Addr::new(0x5_0014));
        let (dump, len) = dumped("dump-part", &part);
        assert_eq!(len, 0x1000);
        let fives = Pattern::bytes(&[5; 7]).unwrap();
        let find = |mem: &dyn Memory| find(&mem, &fives, &SearchOptions::default()).unwrap()[0];
        assert_eq!(find(&dump), find(&target()));
    }

    #[test]
    fn file_offsets_lead_back_to_addresses() {
        let (dump, _) = dumped("dump-offsets", &Scope::Writable);
        let part = dump
            .parts
            .iter()
            .find(|p| p.at == Addr::new(0x5_2000))
            .unwrap();
        let offset = part.offset.unwrap();
        assert_eq!(dump.address_of(offset + 5), Some(Addr::new(0x5_2005)));
        assert_eq!(dump.address_of(0), None);
        assert_eq!(dump.address_of(u64::MAX), None);
        // The DLL is known although its memory was not in scope.
        assert_eq!(dump.regions().unwrap().len(), 4);
        assert!(dump.read::<u8>(Addr::new(0x2_0000)).is_err());
    }

    #[test]
    fn untouched_memory_stays_known_as_zeros() {
        let (dump, _) = dumped("dump-touched", &Scope::All);
        let range = Addr::new(0x10_0000)..Addr::new(0x4010_0000);
        let touched = dump.touched(range).unwrap().unwrap();
        let expected = Addr::new(0x20_0000)..Addr::new(0x20_1000);
        assert_eq!(touched, std::slice::from_ref(&expected));
    }

    #[test]
    fn a_cancelled_dump_is_no_dump() {
        let (file, progress) = (temp_file("dump-cancel"), Progress::default());
        progress.cancel();
        let err = Dump::write(
            &target(),
            file.try_clone().unwrap(),
            &Scope::All,
            Some(&progress),
        );
        assert!(matches!(err, Err(Error::Cancelled)));
        let err = Dump::read_from(file).unwrap_err();
        assert!(err.to_string().contains("never finished"), "{err}");
    }
}
