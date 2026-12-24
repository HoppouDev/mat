//! Unknown-value scans.
//!
//! A snapshot is a dump whose records are runs of candidate slots, so millions of candidates stay compact.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use crate::dump::{RECORD_HEADER_LEN, parse_record_header, write_record_header};
use crate::error::{Error, Result};
use crate::progress::{self, tick};
use crate::scan::{CHUNK, FirstPage, ScanOptions, read_chunk};
use crate::value::{Cand, Cond, ValueType};
use crate::{PAGE, Process};

/// The most candidates a snapshot keeps before callers list them one by one.
// A list this long still loads in well under a second, while a snapshot stays compact for millions.
pub const SNAPSHOT_LIST_MAX: u64 = 100_000;

/// A record's body offset in the file, its address and its length.
type Record = (u64, usize, usize);

/// Returns each record of a snapshot.
fn records(f: &mut File) -> Result<Vec<Record>> {
    let size = f.metadata()?.len();
    f.rewind()?;
    // Buffered, because after a few filters most records hold a single value.
    let mut f = BufReader::new(f);
    let mut out = Vec::new();
    let mut pos = 0u64;
    let mut header = [0u8; RECORD_HEADER_LEN as usize];
    while pos < size {
        f.read_exact(&mut header)
            .map_err(|_| Error::BadDump("truncated record header".into()))?;
        let (start, len) = parse_record_header(header);
        let body = pos + RECORD_HEADER_LEN;
        pos = body
            .checked_add(len)
            .filter(|&end| end <= size)
            .ok_or_else(|| Error::BadDump("record runs past the end of the file".into()))?;
        f.seek_relative((pos - body) as i64)?;
        out.push((body, start as usize, len as usize));
    }
    Ok(out)
}

/// Returns the offsets of the candidate slots in a record of `len` bytes.
fn slots(len: usize, size: usize, align: usize) -> impl Iterator<Item = usize> {
    (0..len.saturating_sub(size - 1)).step_by(align)
}

/// Memory of the target read at once for several records.
#[derive(Default)]
struct Window {
    start: usize,
    bytes: Vec<u8>,
    /// The readable (from, to) offsets in `bytes`.
    readable: Vec<(usize, usize)>,
}

impl Window {
    /// Returns the offset of the `len` bytes at `addr`, or `None` when they are not all in the window.
    fn offset_of(&self, addr: usize, len: usize) -> Option<usize> {
        let from = addr.checked_sub(self.start)?;
        (from + len <= self.bytes.len()).then_some(from)
    }

    /// Returns whether all `len` bytes at offset `from` could be read.
    fn is_readable(&self, from: usize, len: usize) -> bool {
        // The runs are sorted, so only the last one that starts early enough can hold them.
        let i = self.readable.partition_point(|&(a, _)| a <= from);
        i > 0 && from + len <= self.readable[i - 1].1
    }
}

/// Returns the end of a window from `start` that must reach `end` and takes in the `later` records close behind.
fn window_end(start: usize, mut end: usize, later: &[Record]) -> usize {
    for &(_, addr, len) in later {
        // Reading a gap of up to a page costs less than another call.
        let is_near = (start..=end.saturating_add(PAGE)).contains(&addr);
        let to = addr.saturating_add(len);
        if !is_near || to - start > CHUNK {
            break;
        }
        end = end.max(to);
    }
    end
}

/// A run of kept slots, written as one record.
struct Run {
    start: usize,
    next_slot: usize,
    bytes: Vec<u8>,
}

/// Writes the run, if any, as one record.
fn flush(run: &mut Option<Run>, out: &mut impl Write) -> Result<()> {
    if let Some(r) = run.take() {
        write_record_header(out, r.start, r.bytes.len())?;
        out.write_all(&r.bytes)?;
    }
    Ok(())
}

impl Process {
    /// Writes the snapshot slots matching `cond` against current memory to `out`, with their current values.
    ///
    /// Returns how many were kept.
    /// Only `opts.align` and `opts.progress` apply, since the snapshot already fixes the scope.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a bad condition or alignment, [`Error::BadDump`] for a malformed snapshot, a fatal error, [`Error::Cancelled`] or [`Error::Io`].
    pub fn filter_snapshot(
        &self,
        ty: ValueType,
        opts: &ScanOptions,
        cond: &Cond,
        input: &mut File,
        out: &mut File,
    ) -> Result<u64> {
        cond.validate(ty)?;
        let size = ty.size();
        let align = opts.align_for(size)?;
        let recs = records(input)?;
        progress::start(opts.progress(), recs.iter().map(|&(_, _, len)| len).sum());
        let mut w = BufWriter::new(out);
        let mut input = BufReader::with_capacity(CHUNK, input);
        // Relative seeks keep what is buffered, so the position is tracked here.
        let mut pos = input.seek(SeekFrom::Start(0))?;
        let mut kept = 0u64;
        let (mut old, mut window) = (Vec::new(), Window::default());
        for (n, &(body, start, len)) in recs.iter().enumerate() {
            let mut run = None;
            let mut off = 0;
            while off + size <= len {
                let step = CHUNK.min(len - off);
                let want = (step + size - 1).min(len - off);
                old.resize(want, 0);
                let from = body + off as u64;
                input.seek_relative(from.wrapping_sub(pos) as i64)?;
                input.read_exact(&mut old)?;
                pos = from + want as u64;
                let base = start + off;
                let at = match window.offset_of(base, want) {
                    Some(at) => at,
                    None => {
                        let end = window_end(base, base + want, &recs[n + 1..]);
                        let (bytes, readable) =
                            read_chunk(self, base, end - base, FirstPage::MayFail)?;
                        window = Window {
                            start: base,
                            bytes,
                            readable,
                        };
                        0
                    }
                };
                let new = &window.bytes[at..at + want];
                let mut s = 0;
                while s < step && s + size <= want {
                    let keep = window.is_readable(at + s, size)
                        && cond.matches(Some(ty.decode(&old[s..])), ty.decode(&new[s..]));
                    let addr = base + s;
                    if !keep {
                        flush(&mut run, &mut w)?;
                    } else {
                        kept += 1;
                        match &mut run {
                            Some(r) if r.next_slot == addr && r.bytes.len() < CHUNK => {
                                // Slots overlap when the alignment is below the size.
                                let from = r.start + r.bytes.len() - base;
                                r.bytes.extend_from_slice(&new[from..s + size]);
                                r.next_slot = addr + align;
                            }
                            _ => {
                                flush(&mut run, &mut w)?;
                                run = Some(Run {
                                    start: addr,
                                    next_slot: addr + align,
                                    bytes: new[s..s + size].to_vec(),
                                });
                            }
                        }
                    }
                    s += align;
                }
                tick(opts.progress(), s)?;
                off += s;
            }
            flush(&mut run, &mut w)?;
        }
        w.flush()?;
        progress::finish(opts.progress());
        Ok(kept)
    }
}

/// Counts the candidate slots in a snapshot.
///
/// # Errors
///
/// Returns [`Error::Invalid`] for a bad alignment, [`Error::BadDump`] for a malformed snapshot or [`Error::Io`].
pub fn snapshot_len(input: &mut File, ty: ValueType, align: Option<usize>) -> Result<u64> {
    let size = ty.size();
    let align = ScanOptions {
        align,
        ..Default::default()
    }
    .align_for(size)?;
    Ok(records(input)?
        .iter()
        .map(|&(_, _, len)| slots(len, size, align).count() as u64)
        .sum())
}

/// Returns a snapshot's candidates with their saved values.
///
/// # Errors
///
/// Fails as [`snapshot_len`] does.
pub fn snapshot_cands(input: &mut File, ty: ValueType, align: Option<usize>) -> Result<Vec<Cand>> {
    let size = ty.size();
    let align = ScanOptions {
        align,
        ..Default::default()
    }
    .align_for(size)?;
    let mut cands = Vec::new();
    for (body, start, len) in records(input)? {
        let mut bytes = vec![0u8; len];
        input.seek(SeekFrom::Start(body))?;
        input.read_exact(&mut bytes)?;
        cands.extend(slots(len, size, align).map(|s| (start + s, ty.decode(&bytes[s..]))));
    }
    Ok(cands)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_takes_in_near_records_and_stops_at_a_gap() {
        let end = |later: &[Record]| window_end(0x1000, 0x1004, later);
        assert_eq!(end(&[]), 0x1004);
        assert_eq!(end(&[(0, 0x1100, 4), (0, 0x2000, 8)]), 0x2008);
        // Records overlap when the alignment is below the value size.
        assert_eq!(end(&[(0, 0x1002, 4), (0, 0x9000, 4)]), 0x1006);
        // A malformed file can go backwards or reach the end of the address space.
        assert_eq!(end(&[(0, 0x10, 4)]), 0x1004);
        assert_eq!(end(&[(0, 0x1004, usize::MAX)]), 0x1004);
        assert_eq!(end(&[(0, 0x1004, CHUNK)]), 0x1004);
    }

    #[test]
    fn a_window_knows_its_holes() {
        let w = Window {
            start: 0x1000,
            bytes: vec![0; 0x30],
            readable: vec![(0, 0x10), (0x20, 0x30)],
        };
        assert_eq!(w.offset_of(0x1010, 0x20), Some(0x10));
        assert_eq!(w.offset_of(0x1010, 0x21), None);
        assert_eq!(w.offset_of(0xfff, 1), None);
        assert!(w.is_readable(0xc, 4) && w.is_readable(0x20, 0x10));
        assert!(!w.is_readable(0xd, 4) && !w.is_readable(0x10, 1) && !w.is_readable(0x1f, 2));
    }
}
