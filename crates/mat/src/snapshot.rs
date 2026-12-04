//! Unknown-initial-value scans: a snapshot in the dump format, narrowed by each filter.
//!
//! A snapshot file is a dump whose records are runs of consecutive candidate slots (`align` bytes
//! apart) with their last values. The first snapshot holds whole regions, so every slot is a
//! candidate; each [`Process::filter_snapshot`] writes only the runs that still match, which stays
//! compact while there are millions of candidates.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};

use crate::Process;
use crate::error::{Error, Result};
use crate::scan::{CHUNK, ScanOptions};
use crate::value::{Cand, Cond, ValueType};

/// (file offset of the record's bytes, address, length) for each record of a dump.
fn records(f: &mut File) -> Result<Vec<(u64, usize, usize)>> {
    let size = f.metadata()?.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    let mut header = [0u8; 16];
    while pos < size {
        f.seek(SeekFrom::Start(pos))?;
        f.read_exact(&mut header)
            .map_err(|_| Error::BadDump("truncated record header".into()))?;
        let start = u64::from_le_bytes(header[..8].try_into().unwrap());
        let len = u64::from_le_bytes(header[8..].try_into().unwrap());
        let body = pos + 16;
        pos = body
            .checked_add(len)
            .filter(|&end| end <= size)
            .ok_or_else(|| Error::BadDump("record runs past the end of the file".into()))?;
        out.push((body, start as usize, len as usize));
    }
    Ok(out)
}

/// Slot offsets in a record of `len` bytes.
fn slots(len: usize, size: usize, align: usize) -> impl Iterator<Item = usize> {
    (0..len.saturating_sub(size - 1)).step_by(align)
}

/// A run of consecutive kept slots, written out as one record when it ends.
struct Run {
    start: usize,
    next_slot: usize,
    bytes: Vec<u8>,
}

fn flush(run: &mut Option<Run>, out: &mut impl Write) -> Result<()> {
    if let Some(r) = run.take() {
        out.write_all(&(r.start as u64).to_le_bytes())?;
        out.write_all(&(r.bytes.len() as u64).to_le_bytes())?;
        out.write_all(&r.bytes)?;
    }
    Ok(())
}

impl Process {
    /// Saves the memory in `opts.scope` to `out` for an unknown-value scan; returns bytes saved.
    pub fn snapshot(&self, opts: &ScanOptions, out: &mut File) -> Result<usize> {
        self.dump_regions(&self.scope_regions(&opts.scope)?, out)
    }

    /// Compares every slot in the snapshot `input` with the target's current memory and writes
    /// the slots matching `cond` (with their current values) to `out`; returns how many were
    /// kept. Slots that became unreadable are dropped; a lost process aborts.
    pub fn filter_snapshot(
        &self,
        ty: ValueType,
        align: Option<usize>,
        cond: &Cond,
        input: &mut File,
        out: &mut File,
    ) -> Result<u64> {
        cond.validate(ty)?;
        let size = ty.size();
        let align = ScanOptions {
            align,
            ..Default::default()
        }
        .align_for(size)?;
        let mut w = BufWriter::new(out);
        let mut kept = 0u64;
        let mut old = Vec::new();
        for (body, start, len) in records(input)? {
            let mut run = None;
            let mut off = 0;
            while off + size <= len {
                let step = CHUNK.min(len - off);
                let want = (step + size - 1).min(len - off);
                old.resize(want, 0);
                input.seek(SeekFrom::Start(body + off as u64))?;
                input.read_exact(&mut old)?;
                let base = start + off;
                let new = match self.read_bytes(base, want) {
                    Ok(b) => b,
                    Err(e) if e.is_fatal() => return Err(e),
                    Err(_) => Vec::new(),
                };
                let mut s = 0;
                while s < step && s + size <= want {
                    let keep = s + size <= new.len()
                        && cond.matches(Some(ty.decode(&old[s..])), ty.decode(&new[s..]));
                    let addr = base + s;
                    if !keep {
                        flush(&mut run, &mut w)?;
                    } else {
                        kept += 1;
                        match &mut run {
                            Some(r) if r.next_slot == addr && r.bytes.len() < CHUNK => {
                                let from = r.start + r.bytes.len() - base; // overlap when align < size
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
                off += s;
            }
            flush(&mut run, &mut w)?;
        }
        w.flush()?;
        Ok(kept)
    }
}

/// How many candidate slots a snapshot holds.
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

/// The candidates in a snapshot, with their saved values.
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
