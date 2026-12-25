//! Splits regions into the pieces that scans, searches and dumps work through.

use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::{Addr, Backing, Memory, PAGE, Region, Result};

/// Bytes of a target read at once, so huge regions don't need huge buffers and every core gets a share of them.
pub(crate) const PIECE: u64 = 1 << 20;
/// Untouched memory shorter than this is read like the rest, so the pieces stay few.
const ZEROS_LEAST: u64 = 16 * PAGE;

/// A part of a region, no longer than [`PIECE`] unless it is known to be zeros.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Piece {
    pub range: Range<Addr>,
    /// Whether the target never touched it, so it holds zeros and needs no read.
    pub is_zero: bool,
}

/// Splits `r` into pieces, in order.
///
/// What starts in a piece of zeros is zeros for `tail` more bytes, even right before memory that is not.
pub(crate) fn pieces(mem: &impl Memory, r: &Region, tail: u64) -> Result<Vec<Piece>> {
    let touched = match r.backing {
        Backing::Private if !r.shared => mem.touched(r.start..r.end)?,
        _ => None,
    };
    let Some(touched) = touched else {
        return Ok(to_read(r.start..r.end).collect());
    };
    let least = ZEROS_LEAST + tail;
    let (mut found, mut at) = (Vec::new(), r.start);
    let mut busy: Option<Range<Addr>> = None;
    // The end of the region counts as touched, so that zeros before it keep their distance too.
    for t in touched.into_iter().chain([r.end..r.end]) {
        let t = t.start.max(at)..t.end.min(r.end);
        let before = busy.as_ref().map_or(r.start, |b| b.end);
        if t.start - before < least {
            let start = busy.map_or(r.start, |b| b.start);
            busy = Some(start..t.end.max(before));
        } else {
            found.extend(busy.into_iter().flat_map(to_read));
            // The last bytes of the gap are read together with what follows.
            let end = (t.start - tail).page();
            found.push(Piece {
                range: before..end,
                is_zero: true,
            });
            busy = Some(end..t.end);
        }
        at = t.end.max(at);
    }
    found.extend(busy.into_iter().flat_map(to_read));
    Ok(found)
}

/// Cuts `range` into pieces to read.
fn to_read(range: Range<Addr>) -> impl Iterator<Item = Piece> {
    let count = (range.end - range.start).div_ceil(PIECE);
    (0..count).map(move |i| {
        let start = range.start + i * PIECE;
        Piece {
            range: start..start.saturating_add(PIECE).min(range.end),
            is_zero: false,
        }
    })
}

/// Runs `f` on every item, on all cores, and returns the results in the items' order.
///
/// Each thread passes its own `W` to `f`, for buffers worth keeping.
/// The first error stops the others at their next item.
pub(crate) fn on_all_cores<I: Sync, W, T: Send>(
    items: &[I],
    worker: impl Fn() -> W + Sync,
    f: impl Fn(&mut W, &I) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, Result<T>)>> = Mutex::new(Vec::with_capacity(items.len()));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads.min(items.len()) {
            s.spawn(|| {
                let mut own = worker();
                while let Some((i, item)) = take(items, &next) {
                    let result = f(&mut own, item);
                    if result.is_err() {
                        // No thread takes another item after this.
                        next.store(items.len(), Ordering::Relaxed);
                    }
                    // A panicking thread ends the scope with its panic, so poisoned results are never used.
                    let mut done = done.lock().unwrap_or_else(PoisonError::into_inner);
                    done.push((i, result));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
    done.sort_unstable_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, result)| result).collect()
}

/// Returns the next item that no thread has taken yet.
fn take<'i, I>(items: &'i [I], next: &AtomicUsize) -> Option<(usize, &'i I)> {
    let i = next.fetch_add(1, Ordering::Relaxed);
    Some((i, items.get(i)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next::Error;
    use crate::next::fixture::Fixture;

    fn split(touched: &[u64], tail: u64) -> Vec<(u64, u64, bool)> {
        let mut mem = Fixture::new().untouched(0x10_0000, 0x30_0000);
        for at in touched {
            mem.put(*at, &[1]);
        }
        let regions = mem.regions().unwrap();
        let found = pieces(&mem, &regions[0], tail).unwrap();
        let known = |p: &Piece| (p.range.start.get(), p.range.end.get(), p.is_zero);
        found.iter().map(known).collect()
    }

    #[test]
    fn untouched_memory_is_split_off() {
        assert_eq!(split(&[], 0), [(0x10_0000, 0x40_0000, true)]);
        let one = [
            (0x10_0000, 0x20_0000, true),
            (0x20_0000, 0x20_1000, false),
            (0x20_1000, 0x40_0000, true),
        ];
        assert_eq!(split(&[0x20_0000], 0), one);
        // A short gap is read with its neighbours, also at the region's start.
        let near = [(0x10_0000, 0x10_4000, false), (0x10_4000, 0x40_0000, true)];
        assert_eq!(split(&[0x10_1000, 0x10_3000], 0), near);
        // What starts in the zeros must end in them, so their last page is read.
        let with_tail = [
            (0x10_0000, 0x1f_f000, true),
            (0x1f_f000, 0x20_1000, false),
            (0x20_1000, 0x3f_f000, true),
            (0x3f_f000, 0x40_0000, false),
        ];
        assert_eq!(split(&[0x20_0000], 7), with_tail);
    }

    #[test]
    fn long_memory_is_cut_and_nothing_is_lost() {
        let mem = Fixture::new().data(0x10_0000, &vec![1; 0x24_0000]);
        let regions = mem.regions().unwrap();
        let found = pieces(&mem, &regions[0], 0).unwrap();
        assert_eq!(found.len(), 3);
        assert!(found.windows(2).all(|w| w[0].range.end == w[1].range.start));
        assert_eq!(found[2].range.end, regions[0].end);
    }

    #[test]
    fn results_keep_their_order_and_an_error_ends_the_work() {
        let items: Vec<usize> = (0..1000).collect();
        let doubled = on_all_cores(&items, || (), |(), i| Ok(i * 2)).unwrap();
        assert!(doubled.iter().enumerate().all(|(i, d)| *d == i * 2));
        let failed = on_all_cores(
            &items,
            || (),
            |(), i| match i {
                500 => Err(Error::Cancelled),
                i => Ok(*i),
            },
        );
        assert!(matches!(failed, Err(Error::Cancelled)));
    }
}
