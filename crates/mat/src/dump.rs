//! Dump files: one `start: u64 LE | len: u64 LE | len bytes` record per readable region.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::progress::{self, Progress};
use crate::scan::{self, ScanOptions};
use crate::{Process, Region};

impl Process {
    /// Writes the readable regions in `opts.scope` to `out` and returns the bytes written. Unreadable regions are skipped. Also the snapshot for an unknown-value scan.
    pub fn dump(&self, opts: &ScanOptions, out: &mut File) -> Result<usize> {
        self.dump_regions(&self.scope_regions(&opts.scope)?, out, opts.progress())
    }

    pub(crate) fn dump_regions(
        &self,
        regions: &[Region],
        out: &mut File,
        progress: Option<&Progress>,
    ) -> Result<usize> {
        progress::start(progress, scan::region_bytes(regions));
        let mut total = 0;
        for r in regions {
            // one record per readable run, so a hole in the region starts a new record
            let mut rec: Option<(u64, usize, usize)> = None; // (header position, start, end)
            let read = scan::read_region(self, r.start, r.end, progress, |addr, buf| {
                if rec.is_none_or(|(_, _, end)| end != addr) {
                    finish(out, rec.take())?;
                    rec = Some((out.stream_position()?, addr, addr));
                    out.write_all(&(addr as u64).to_le_bytes())?;
                    out.write_all(&0u64.to_le_bytes())?; // len, patched by finish
                }
                out.write_all(buf)?;
                if let Some(rec) = &mut rec {
                    rec.2 = addr + buf.len();
                }
                Ok(())
            });
            finish(out, rec)?;
            match read {
                Ok(n) => {
                    if n < r.end - r.start {
                        tracing::warn!(
                            "{:#x}-{:#x} {}: only {n} of {} bytes readable",
                            r.start,
                            r.end,
                            r.name,
                            r.end - r.start
                        );
                    }
                    total += n;
                }
                Err(e @ Error::Unreadable { .. }) => {
                    // e.g. [vvar] and guard pages
                    tracing::warn!("{:#x}-{:#x} {}: {e}", r.start, r.end, r.name);
                }
                Err(e) => return Err(e),
            }
        }
        progress::finish(progress);
        Ok(total)
    }
}

/// Patches the length of the record `rec` once all its bytes are written.
fn finish(out: &mut File, rec: Option<(u64, usize, usize)>) -> Result<()> {
    if let Some((header, start, end)) = rec {
        out.seek(SeekFrom::Start(header + 8))?;
        out.write_all(&((end - start) as u64).to_le_bytes())?;
        out.seek(SeekFrom::End(0))?;
    }
    Ok(())
}

/// Converts a file offset in a dump to the process address it holds.
pub fn offset_to_addr(dump: &mut (impl Read + Seek), offset: u64) -> Result<u64> {
    let mut pos = 0;
    let mut header = [0u8; 16];
    loop {
        dump.seek(SeekFrom::Start(pos))?;
        if let Err(e) = dump.read_exact(&mut header) {
            return Err(Error::Invalid(format!(
                "offset {offset:#x} is past the end of the dump ({e})"
            )));
        }
        let start = u64::from_le_bytes(header[..8].try_into().unwrap());
        let len = u64::from_le_bytes(header[8..].try_into().unwrap());
        let body = pos + 16;
        let next = body
            .checked_add(len)
            .ok_or_else(|| Error::BadDump("record length overflows".into()))?;
        if offset < body {
            return Err(Error::Invalid(format!(
                "offset {offset:#x} is inside the header of region {start:#x}"
            )));
        }
        if offset < next {
            return start
                .checked_add(offset - body)
                .ok_or_else(|| Error::BadDump("address overflows".into()));
        }
        pos = next;
    }
}
