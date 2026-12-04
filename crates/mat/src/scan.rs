//! Scanning memory for values and pointers, and re-checking candidates.

use crate::error::{Error, Result};
use crate::{Process, sys};

/// Bytes read per call while scanning or dumping, so huge regions don't need a huge buffer.
const CHUNK: usize = 1 << 20;

/// A condition `filter` checks against each candidate's old and new value.
#[derive(Clone, Copy, Debug)]
pub enum Cond {
    /// Value is now in [min, max]
    Range { min: f32, max: f32 },
    /// Value differs from the last scan/filter
    Changed,
    /// Value is the same as the last scan/filter
    Unchanged,
    /// Value is larger than at the last scan/filter
    Increased,
    /// Value is smaller than at the last scan/filter
    Decreased,
}

impl Cond {
    pub fn matches(self, old: f32, new: f32) -> bool {
        match self {
            Cond::Range { min, max } => (min..=max).contains(&new),
            Cond::Changed => old.to_bits() != new.to_bits(),
            Cond::Unchanged => old.to_bits() == new.to_bits(),
            Cond::Increased => new > old,
            Cond::Decreased => new < old,
        }
    }
}

/// A candidate address and the f32 it held at the last scan/filter.
pub type Cand = (usize, f32);

/// Reads [start, end) in CHUNK-sized pieces, calling `f(addr, bytes)` for each; returns bytes
/// read. Stops early at the first unreadable byte; errors only if nothing at all could be read
/// (`Error::Unreadable`), the process is out of reach, or `f` fails.
pub(crate) fn read_region(
    p: &Process,
    start: usize,
    end: usize,
    mut f: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<usize> {
    let mut addr = start;
    while addr < end {
        let len = CHUNK.min(end - addr);
        let buf = match p.read_bytes(addr, len) {
            Ok(buf) => buf,
            Err(e) if addr == start || e.is_fatal() => return Err(e),
            Err(_) => break,
        };
        f(addr, &buf)?;
        addr += buf.len();
        if buf.len() < len {
            break;
        }
    }
    Ok(addr - start)
}

impl Process {
    /// Calls `f(addr, bytes)` over all readable memory. Unreadable regions are skipped; a lost
    /// process aborts.
    fn for_each_readable(&self, mut f: impl FnMut(usize, &[u8]) -> Result<()>) -> Result<()> {
        for r in self.readable_regions()? {
            match read_region(self, r.start, r.end, &mut f) {
                Ok(_) => {}
                Err(e @ Error::Unreadable { .. }) => {
                    tracing::debug!("{:#x}-{:#x} {}: {e}", r.start, r.end, r.name)
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Every 4-byte-aligned f32 in [min, max].
    pub fn scan(&self, min: f32, max: f32) -> Result<Vec<Cand>> {
        if !(min <= max) {
            return Err(Error::Invalid(format!("empty range [{min}, {max}]"))); // also NaN
        }
        let mut hits = Vec::new();
        // regions are page-aligned and CHUNK is a multiple of 8, so no value straddles two chunks
        self.for_each_readable(|base, buf| {
            for (i, b) in buf.chunks_exact(4).enumerate() {
                let v = f32::from_ne_bytes(b.try_into().unwrap());
                if (min..=max).contains(&v) {
                    hits.push((base + i * 4, v));
                }
            }
            Ok(())
        })?;
        Ok(hits)
    }

    /// Pointer-aligned pointers into [target - max_off, target]: (where the pointer is, its value).
    pub fn refs(&self, target: usize, max_off: usize) -> Result<Vec<(usize, usize)>> {
        let lo = target.saturating_sub(max_off);
        let size = self.ptr_size;
        let mut hits = Vec::new();
        self.for_each_readable(|base, buf| {
            for (i, b) in buf.chunks_exact(size).enumerate() {
                let v = match size {
                    4 => u32::from_ne_bytes(b.try_into().unwrap()) as usize,
                    _ => u64::from_ne_bytes(b.try_into().unwrap()) as usize,
                };
                if (lo..=target).contains(&v) {
                    hits.push((base + i * size, v));
                }
            }
            Ok(())
        })?;
        Ok(hits)
    }

    /// Keeps candidates that are still readable and match `cond`, updated to their current value.
    pub fn filter(&self, cands: Vec<Cand>, cond: Cond) -> Result<Vec<Cand>> {
        if let Cond::Range { min, max } = cond
            && !(min <= max)
        {
            return Err(Error::Invalid(format!("empty range [{min}, {max}]")));
        }
        let mut kept = Vec::new();
        let mut rest = &cands[..];
        while !rest.is_empty() {
            // one syscall per batch on Linux (IOV_MAX remote iovecs); reading stops at the first
            // unreadable one
            let batch = &rest[..rest.len().min(1024)];
            let addrs: Vec<usize> = batch.iter().map(|&(a, _)| a).collect();
            let mut buf = vec![0u8; batch.len() * 4];
            let n = match sys::read_batch(self.pid, &addrs, 4, &mut buf) {
                Ok(n) => n,
                Err(e) => match Error::from_os(self.pid, addrs[0], e) {
                    // fatal errors abort before the caller overwrites its candidates
                    e if e.is_fatal() => return Err(e),
                    _ => 0, // the first candidate is unreadable
                },
            };
            let ok = n / 4;
            for (&(addr, old), b) in batch[..ok].iter().zip(buf.chunks_exact(4)) {
                let new = f32::from_ne_bytes(b.try_into().unwrap());
                if cond.matches(old, new) {
                    kept.push((addr, new));
                }
            }
            rest = &rest[(ok + 1).min(batch.len())..]; // skip the unreadable one, if any
        }
        Ok(kept)
    }
}
