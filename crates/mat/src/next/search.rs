//! Searches for patterns, fields and pointers that return every match at once.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::pieces::{Piece, on_all_cores, pieces};
use super::{Addr, Error, Fields, Holes, Memory, Pattern, Region, Result, Scope, tick};
use crate::Progress;

/// The most matches a search returns unless asked for more.
// Ten million addresses take 80 MB, and nobody reads more than that.
const DEFAULT_LIMIT: usize = 10_000_000;

/// Where and how a search looks.
#[derive(Clone, Debug)]
pub struct SearchOptions<'p> {
    /// The memory to read.
    pub scope: Scope,
    /// Only addresses that are a multiple of this count, or those a compiler would choose when `None`.
    pub align: Option<u64>,
    /// The most matches before the search fails with [`Error::TooMany`].
    pub limit: usize,
    /// Counts the bytes read and lets another thread cancel.
    pub progress: Option<&'p Progress>,
}

impl Default for SearchOptions<'_> {
    fn default() -> Self {
        SearchOptions {
            scope: Scope::default(),
            align: None,
            limit: DEFAULT_LIMIT,
            progress: None,
        }
    }
}

/// Returns where `pattern` matches in `mem`, at every byte unless `opts` asks for an alignment.
///
/// # Errors
///
/// Returns [`Error::TooMany`], [`Error::Cancelled`], [`Error::NoModule`] for a missing scope module, or a fatal error.
pub fn find(mem: &impl Memory, pattern: &Pattern, opts: &SearchOptions<'_>) -> Result<Vec<Addr>> {
    find_in(mem, &mem.map()?.in_scope(&opts.scope)?, pattern, opts)
}

/// Searches as [`find`] does, in regions the caller already has.
pub(crate) fn find_in(
    mem: &impl Memory,
    regions: &[Region],
    pattern: &Pattern,
    opts: &SearchOptions<'_>,
) -> Result<Vec<Addr>> {
    let searcher = pattern.searcher();
    let align = opts.align.unwrap_or(1);
    let can_be_zeros = pattern.matches(&vec![0; pattern.len()]);
    search(
        mem,
        regions,
        opts,
        pattern.len(),
        can_be_zeros,
        |at, bytes, hits| {
            searcher.each(bytes, |i| {
                let hit = at + i as u64;
                hits.extend(hit.get().is_multiple_of(align).then_some(hit));
            });
        },
    )
}

/// Returns where `fields` match in `mem`, at the alignment a compiler gives such a struct unless `opts` asks for another.
///
/// # Errors
///
/// Fails as [`find`] does.
pub fn find_fields(
    mem: &impl Memory,
    fields: &Fields,
    opts: &SearchOptions<'_>,
) -> Result<Vec<Addr>> {
    let regions = mem.map()?.in_scope(&opts.scope)?;
    let align = opts.align.unwrap_or(fields.align() as u64);
    let can_be_zeros = fields.matches(&vec![0; fields.len()]);
    search(
        mem,
        &regions,
        opts,
        fields.len(),
        can_be_zeros,
        |at, bytes, hits| {
            each_fields(fields, at, bytes, align, |i| hits.push(at + i as u64));
        },
    )
}

/// Calls `hit` with each offset in `bytes`, which start at `at`, where `fields` match at a multiple of `align`.
pub(crate) fn each_fields(
    fields: &Fields,
    at: Addr,
    bytes: &[u8],
    align: u64,
    mut hit: impl FnMut(usize),
) {
    let is_aligned = |i: usize| (at + i as u64).get().is_multiple_of(align);
    if let Some(fixed) = fields.fixed() {
        fixed.searcher().each(bytes, |i| {
            if is_aligned(i) && fields.matches(&bytes[i..]) {
                hit(i);
            }
        });
        return;
    }
    let first = (at.get().next_multiple_of(align) - at.get()) as usize;
    for i in (first..bytes.len()).step_by(align as usize) {
        if fields.matches(&bytes[i..]) {
            hit(i);
        }
    }
}

/// Returns the pointers into the `max_offset` bytes up to `target`, each with the address it holds.
///
/// # Errors
///
/// Fails as [`find`] does.
pub fn refs(
    mem: &impl Memory,
    target: Addr,
    max_offset: u64,
    opts: &SearchOptions<'_>,
) -> Result<Vec<(Addr, Addr)>> {
    let lowest = Addr::new(target.get().saturating_sub(max_offset));
    let (width, size) = (mem.width(), mem.width().bytes());
    let regions = mem.map()?.in_scope(&opts.scope)?;
    let can_be_zeros = lowest == Addr::default();
    search(
        mem,
        &regions,
        opts,
        size,
        can_be_zeros,
        |at, bytes, hits| {
            let skip = (at.get().next_multiple_of(size as u64) - at.get()) as usize;
            let slots = bytes.get(skip..).unwrap_or_default().chunks_exact(size);
            for (i, slot) in slots.enumerate() {
                let to = width.decode(slot);
                if (lowest..=target).contains(&to) {
                    hits.push((at + (skip + i * size) as u64, to));
                }
            }
        },
    )
}

/// Calls `find` for each readable stretch of `regions` and collects what it adds to its list.
///
/// A match is `len` bytes long and may reach past a piece, which gets that many more bytes to look at.
pub(crate) fn search<T: Send + HasAddr>(
    mem: &impl Memory,
    regions: &[Region],
    opts: &SearchOptions<'_>,
    len: usize,
    can_be_zeros: bool,
    find: impl Fn(Addr, &[u8], &mut Vec<T>) + Sync,
) -> Result<Vec<T>> {
    let work = plan(mem, regions, len, can_be_zeros)?;
    if let Some(p) = opts.progress {
        p.start(size_of_all(&work));
    }
    let found = search_pieces(mem, &work, opts, len, find)?;
    if let Some(p) = opts.progress {
        p.finish();
    }
    Ok(found)
}

/// Returns the pieces of `regions` to read for matches of `len` bytes.
pub(crate) fn plan(
    mem: &impl Memory,
    regions: &[Region],
    len: usize,
    can_be_zeros: bool,
) -> Result<Vec<Piece>> {
    let mut work: Vec<Piece> = Vec::new();
    for r in regions {
        let all = pieces(mem, r, len as u64 - 1)?;
        // Matches of zeros are found by reading them, which only a search for zeros has to do.
        work.extend(all.into_iter().filter(|p| !p.is_zero || can_be_zeros));
    }
    Ok(work)
}

/// Returns how many bytes `work` covers.
pub(crate) fn size_of_all(work: &[Piece]) -> u64 {
    work.iter().map(|p| p.range.end - p.range.start).sum()
}

/// Searches as [`search`] does, in pieces from [`plan`], and leaves starting the progress to the caller.
pub(crate) fn search_pieces<T: Send + HasAddr>(
    mem: &impl Memory,
    work: &[Piece],
    opts: &SearchOptions<'_>,
    len: usize,
    find: impl Fn(Addr, &[u8], &mut Vec<T>) + Sync,
) -> Result<Vec<T>> {
    let tail = len as u64 - 1;
    let count = AtomicUsize::new(0);
    let found = on_all_cores(work, Holes::new, |read, piece| {
        let (mut all, mut at) = (Vec::new(), piece.range.start);
        while at < piece.range.end {
            let size = (piece.range.end - at).min(super::pieces::PIECE);
            read.refill(mem, at, (size + tail) as usize)?;
            for run in &read.readable {
                let from = all.len();
                let start = at + run.start as u64;
                find(start, &read.bytes[run.clone()], &mut all);
                // The tail belongs to the next piece.
                let extra = all[from..]
                    .iter()
                    .rev()
                    .take_while(|hit| hit.addr() >= at + size);
                all.truncate(all.len() - extra.count());
            }
            tick(opts.progress, size)?;
            at = at + size;
        }
        if count.fetch_add(all.len(), Ordering::Relaxed) + all.len() > opts.limit {
            return Err(Error::TooMany { limit: opts.limit });
        }
        Ok(all)
    })?;
    Ok(found.concat())
}

/// A match with the address it starts at.
pub(crate) trait HasAddr: Clone {
    fn addr(&self) -> Addr;
}

impl HasAddr for Addr {
    fn addr(&self) -> Addr {
        *self
    }
}

impl<T: Clone> HasAddr for (Addr, T) {
    fn addr(&self) -> Addr {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::Width;
    use crate::next::fixture::Fixture;

    fn addrs(found: Result<Vec<Addr>>) -> Vec<u64> {
        found.unwrap().into_iter().map(Addr::get).collect()
    }

    #[test]
    fn matches_across_pieces_and_regions_are_found_once() {
        let mut mem = Fixture::new()
            .data(0x10_0000, &vec![1; 0x18_0000])
            .data(0x28_0000, &[1; 0x1000])
            .untouched(0x100_0000, 0x40_0000);
        // Across two pieces, across two regions, and starting in memory that was never touched.
        for at in [0x1f_fffe, 0x27_fffd, 0x11_f000 + 0xffd, 0x111_ffff] {
            mem.put(at, b"needle");
        }
        let needle = Pattern::bytes(b"needle").unwrap();
        let opts = SearchOptions::default();
        let all = [0x11_fffd, 0x1f_fffe, 0x27_fffd, 0x111_ffff];
        assert_eq!(addrs(find(&mem, &needle, &opts)), all);
        let zeros = Pattern::parse_hex("00 00 00 6E 65").unwrap();
        assert_eq!(addrs(find(&mem, &zeros, &opts)), [0x111_fffc]);
        let even = SearchOptions {
            align: Some(2),
            ..opts.clone()
        };
        assert_eq!(addrs(find(&mem, &needle, &even)), [0x1f_fffe]);
        let few = SearchOptions { limit: 3, ..opts };
        assert!(matches!(
            find(&mem, &needle, &few),
            Err(Error::TooMany { limit: 3 })
        ));
    }

    #[test]
    fn a_page_freed_during_the_search_hides_only_itself() {
        let mut mem = Fixture::new().data(0x10_0000, &[7; 0x3000]);
        mem.lose(0x10_0000);
        let seven = Pattern::bytes(&[7; 8]).unwrap();
        let found = addrs(find(&mem, &seven, &SearchOptions::default()));
        assert_eq!((found[0], found.len()), (0x10_1000, 0x2000 - 7));
    }

    #[test]
    fn fields_are_found_at_their_alignment() {
        let mut mem = Fixture::new().data(0x10_0000, &[0xee; 0x1000]);
        for at in [0x10_0010, 0x10_0102] {
            mem.put(at, &[5i32.to_le_bytes(), 1.5f32.to_le_bytes()].concat());
        }
        let exact: Fields = "i32:5 f32:1..2".parse().unwrap();
        let ranges: Fields = "i32:4..6 f32:1..2".parse().unwrap();
        for fields in [exact, ranges] {
            let opts = SearchOptions::default();
            assert_eq!(addrs(find_fields(&mem, &fields, &opts)), [0x10_0010]);
            let every = SearchOptions {
                align: Some(1),
                ..opts
            };
            assert_eq!(
                addrs(find_fields(&mem, &fields, &every)),
                [0x10_0010, 0x10_0102]
            );
        }
    }

    #[test]
    fn pointers_into_a_range_are_found_in_either_width() {
        for width in [Width::W32, Width::W64] {
            let mut mem = Fixture::new().data(0x10_0000, &[0; 0x1000]).width_of(width);
            for (at, to) in [
                (0x10_0010, 0x5000u64),
                (0x10_0020, 0x5010),
                (0x10_0030, 0x5011),
            ] {
                mem.put(at, &to.to_le_bytes()[..width.bytes()]);
            }
            let found = refs(&mem, Addr::new(0x5010), 0x10, &SearchOptions::default());
            let expected = [(0x10_0010, 0x5000), (0x10_0020, 0x5010)];
            assert_eq!(
                found.unwrap(),
                expected.map(|(a, b)| (Addr::new(a), Addr::new(b)))
            );
        }
    }

    #[test]
    fn a_cancelled_search_stops() {
        let progress = Progress::default();
        progress.cancel();
        let opts = SearchOptions {
            progress: Some(&progress),
            ..Default::default()
        };
        let mem = Fixture::new().data(0x10_0000, &[1; 0x1000]);
        let one = Pattern::bytes(&[1]).unwrap();
        assert!(matches!(find(&mem, &one, &opts), Err(Error::Cancelled)));
    }
}
