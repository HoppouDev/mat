//! Unknown-value scans.
//!
//! A snapshot is a dump whose records are runs of candidate slots, so millions of candidates stay compact.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};

use crate::Process;
use crate::dump::{RECORD_HEADER_LEN, parse_record_header, write_record_header};
use crate::error::{Error, Result};
use crate::progress::{self, tick};
use crate::scan::{CHUNK, FirstPage, ScanOptions, read_chunk};
use crate::value::{Cand, Cond, ValueType};

/// The most candidates a snapshot keeps before callers list them one by one.
// A list this long still loads in well under a second, while a snapshot stays compact for millions.
pub const SNAPSHOT_LIST_MAX: u64 = 100_000;

/// Returns the body offset, address and length of each record.
fn records(f: &mut File) -> Result<Vec<(u64, usize, usize)>> {
    let size = f.metadata()?.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    let mut header = [0u8; RECORD_HEADER_LEN as usize];
    while pos < size {
        f.seek(SeekFrom::Start(pos))?;
        f.read_exact(&mut header)
            .map_err(|_| Error::BadDump("truncated record header".into()))?;
        let (start, len) = parse_record_header(header);
        let body = pos + RECORD_HEADER_LEN;
        pos = body
            .checked_add(len)
            .filter(|&end| end <= size)
            .ok_or_else(|| Error::BadDump("record runs past the end of the file".into()))?;
        out.push((body, start as usize, len as usize));
    }
    Ok(out)
}

/// Returns the offsets of the candidate slots in a record of `len` bytes.
fn slots(len: usize, size: usize, align: usize) -> impl Iterator<Item = usize> {
    (0..len.saturating_sub(size - 1)).step_by(align)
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
        let mut kept = 0u64;
        let mut old = Vec::new();
        for (body, start, len) in recs {
            let mut run = None;
            let mut off = 0;
            while off + size <= len {
                let step = CHUNK.min(len - off);
                let want = (step + size - 1).min(len - off);
                old.resize(want, 0);
                input.seek(SeekFrom::Start(body + off as u64))?;
                input.read_exact(&mut old)?;
                let base = start + off;
                let (new, readable) = read_chunk(self, base, want, FirstPage::MayFail)?;
                let mut s = 0;
                while s < step && s + size <= want {
                    let whole = readable.iter().any(|&(a, b)| a <= s && s + size <= b);
                    let keep =
                        whole && cond.matches(Some(ty.decode(&old[s..])), ty.decode(&new[s..]));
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
