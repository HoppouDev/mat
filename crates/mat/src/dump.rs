//! Dump files: one `start: u64 LE | len: u64 LE | len bytes` record per readable region.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::{Process, Region, scan};

impl Process {
    /// Writes every readable region to `out` and returns the bytes written. Unreadable regions are skipped.
    pub fn dump(&self, out: &mut File) -> Result<usize> {
        self.dump_regions(&self.readable_regions()?, out)
    }

    pub(crate) fn dump_regions(&self, regions: &[Region], out: &mut File) -> Result<usize> {
        let mut total = 0;
        for r in regions {
            let header = out.stream_position()?;
            out.write_all(&(r.start as u64).to_le_bytes())?;
            out.write_all(&0u64.to_le_bytes())?; // len, patched below
            match scan::read_region(self, r.start, r.end, |_, buf| Ok(out.write_all(buf)?)) {
                Ok(n) => {
                    out.seek(SeekFrom::Start(header + 8))?;
                    out.write_all(&(n as u64).to_le_bytes())?;
                    out.seek(SeekFrom::End(0))?;
                    if n < r.end - r.start {
                        tracing::warn!(
                            "{:#x}-{:#x} {}: short read, {n} of {} bytes",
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
                    out.seek(SeekFrom::Start(header))?; // drop the header
                }
                Err(e) => return Err(e),
            }
        }
        let end = out.stream_position()?;
        out.set_len(end)?; // drop a dangling header
        Ok(total)
    }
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
