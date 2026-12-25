//! A made-up target for tests, which needs no process and never changes unless asked to.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::atomic::{AtomicU8, Ordering};

use super::{Addr, Backing, Memory, PAGE, ReadAt, Region, Result, Run, Width};
use crate::Pid;

/// Whole pages of memory at chosen addresses.
pub(crate) struct Fixture {
    regions: Vec<Region>,
    pages: BTreeMap<u64, Vec<u8>>,
    width: Width,
    run: Run,
    /// Whether pages missing in an untouched region are zeros, by its range.
    untouched: Vec<Range<u64>>,
    /// Added to every byte and raised by each read when the memory should keep changing.
    drift: Option<AtomicU8>,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Fixture {
            regions: Vec::new(),
            pages: BTreeMap::new(),
            width: Width::W64,
            run: Run {
                pid: Pid::new(42).expect("42 is a pid"),
                started: Some(1),
                program: None,
            },
            untouched: Vec::new(),
            drift: None,
        }
    }

    /// Adds a private read-write region at `at`, filled up to whole pages with zeros.
    pub(crate) fn data(self, at: u64, bytes: &[u8]) -> Self {
        self.region(at, bytes, "rw-", Backing::Private)
    }

    /// Adds a region at `at` with the permissions `perms`.
    pub(crate) fn region(mut self, at: u64, bytes: &[u8], perms: &str, backing: Backing) -> Self {
        assert_eq!(at % PAGE, 0, "regions start at a page");
        self.put(at, bytes);
        let end = at + (bytes.len() as u64).next_multiple_of(PAGE);
        self.regions.push(Region {
            start: Addr::new(at),
            end: Addr::new(end),
            readable: perms.contains('r'),
            writable: perms.contains('w'),
            executable: perms.contains('x'),
            shared: false,
            name: backing
                .path()
                .map_or_else(String::new, |p| p.display().to_string()),
            backing,
        });
        self.regions.sort_by_key(|r| r.start);
        self
    }

    /// Adds a private region of `len` bytes at `at` that the target never touched.
    pub(crate) fn untouched(mut self, at: u64, len: u64) -> Self {
        self = self.data(at, &[]);
        let region = self.regions.iter_mut().find(|r| r.start == Addr::new(at));
        region.expect("it was just added").end = Addr::new(at + len);
        self.untouched.push(at..at + len);
        self
    }

    /// Writes `bytes` at `at`, as the target itself would.
    pub(crate) fn put(&mut self, at: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let at = at + i as u64;
            let page = self
                .pages
                .entry(at / PAGE)
                .or_insert_with(|| vec![0; PAGE as usize]);
            page[(at % PAGE) as usize] = b;
        }
    }

    /// Makes the page at `at` unreadable while its region stays listed, as when it is freed during a scan.
    pub(crate) fn lose(&mut self, at: u64) {
        self.pages.remove(&(at / PAGE));
    }

    pub(crate) fn width_of(mut self, width: Width) -> Self {
        self.width = width;
        self
    }

    /// Makes it another run of the same process.
    pub(crate) fn started(mut self, at: u64) -> Self {
        self.run.started = Some(at);
        self
    }

    /// Makes every read see other bytes than the one before.
    pub(crate) fn changing(mut self) -> Self {
        self.drift = Some(AtomicU8::new(0));
        self
    }
}

impl Memory for Fixture {
    fn read_many(&self, reads: &mut [ReadAt<'_>]) -> Result<()> {
        let drift = (self.drift.as_ref()).map_or(0, |d| d.fetch_add(1, Ordering::Relaxed));
        for r in reads {
            while r.done < r.into.len() {
                let at = (r.at + r.done as u64).get();
                let zeros = self.untouched.iter().any(|u| u.contains(&at));
                let page = match self.pages.get(&(at / PAGE)) {
                    Some(page) => page,
                    None if zeros => &vec![0; PAGE as usize],
                    None => break,
                };
                let page = &page[(at % PAGE) as usize..];
                let len = page.len().min(r.into.len() - r.done);
                for (to, from) in r.into[r.done..][..len].iter_mut().zip(page) {
                    *to = from.wrapping_add(drift);
                }
                r.done += len;
            }
        }
        Ok(())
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
        // Of other memory nothing is known, as on a system that can't tell.
        let known = |u: &Range<u64>| u.start <= range.start.get() && range.end.get() <= u.end;
        if !self.untouched.iter().any(known) {
            return Ok(None);
        }
        let pages = range.start.get() / PAGE..range.end.get().div_ceil(PAGE);
        let touched = self.pages.range(pages);
        let page = |(p, _): (&u64, _)| Addr::new(p * PAGE)..Addr::new((p + 1) * PAGE);
        Ok(Some(touched.map(page).collect()))
    }
}

/// Returns the headers of a PE file two pages long, with one code section that is loaded at 0x1000 in an image of 0x8000 bytes.
///
/// Its machine type is i386, which any-CPU programs keep when they run as 64-bit ones.
pub(crate) fn pe_file(width: Width) -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let word = |v: u32| v.to_le_bytes();
    put(0, b"MZ");
    put(0x3c, &word(0x80));
    put(0x80, b"PE\0\0");
    put(0x84, &[0x4c, 0x01]);
    // One section, and an optional header of 0xf0 bytes before the section table.
    put(0x86, &[1, 0]);
    put(0x94, &[0xf0, 0]);
    let magic: u16 = match width {
        Width::W32 => 0x10b,
        Width::W64 => 0x20b,
    };
    put(0x98, &magic.to_le_bytes());
    put(0xd0, &word(0x8000));
    let section = 0x80 + 0x18 + 0xf0;
    // Its address once loaded, its length and offset in the file, and the flag for code.
    for (at, v) in [(12, 0x1000), (16, 0x1c00), (20, 0x400), (36, 0x2000_0000)] {
        put(section + at, &word(v));
    }
    b
}
