//! Dump files, with one `start: u64 LE | len: u64 LE | len bytes` record per readable run.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::progress::{self, Progress};
use crate::scan::{self, ScanOptions};
use crate::{Process, Region, ValueType};

/// Bytes of a record header, the start address and the length.
pub(crate) const RECORD_HEADER_LEN: u64 = 16;

/// Writes a record header for `len` bytes at `start`.
pub(crate) fn write_record_header(out: &mut impl Write, start: usize, len: usize) -> Result<()> {
    out.write_all(&(start as u64).to_le_bytes())?;
    out.write_all(&(len as u64).to_le_bytes())?;
    Ok(())
}

/// Splits a record header into its start address and length.
pub(crate) fn parse_record_header(header: [u8; RECORD_HEADER_LEN as usize]) -> (u64, u64) {
    let [start, len] = bytemuck::cast::<_, [[u8; 8]; 2]>(header).map(u64::from_le_bytes);
    (start, len)
}

impl Process {
    /// Writes the readable regions in `opts.scope` to `out` and returns the bytes written.
    ///
    /// Unreadable regions are skipped.
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the process is out of reach, [`Error::Cancelled`], or [`Error::Io`] when writing `out` fails.
    pub fn dump(&self, opts: &ScanOptions, out: &mut File) -> Result<usize> {
        self.dump_regions(&self.scope_regions(&opts.scope)?, out, opts.progress())
    }

    /// Dumps as [`Process::dump`] does, to start a scan for an unknown value of `ty` that [`Process::filter_snapshot`] narrows.
    ///
    /// # Errors
    ///
    /// Fails as [`Process::dump`] does, or with [`Error::Invalid`] for an alignment that `ty` can't have, before anything is written.
    pub fn snapshot(&self, ty: ValueType, opts: &ScanOptions, out: &mut File) -> Result<usize> {
        opts.align_for(ty.size())?;
        self.dump(opts, out)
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
            // The open record's header position, start and end, so a hole starts a new record.
            let mut rec: Option<(u64, usize, usize)> = None;
            let read = scan::read_region(self, r, progress, |addr, buf| {
                if rec.is_none_or(|(_, _, end)| end != addr) {
                    finish(out, rec.take())?;
                    rec = Some((out.stream_position()?, addr, addr));
                    // The length is patched by `finish`.
                    write_record_header(out, addr, 0)?;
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
                    // Device mappings are often readable only by the program itself.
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
        // The length follows the 8-byte start address.
        out.seek(SeekFrom::Start(header + 8))?;
        out.write_all(&((end - start) as u64).to_le_bytes())?;
        out.seek(SeekFrom::End(0))?;
    }
    Ok(())
}

/// Converts a file offset in a dump to the process address it holds.
///
/// # Errors
///
/// Returns [`Error::Invalid`] for an offset past the end or inside a header, and [`Error::BadDump`] for a malformed record.
pub fn offset_to_addr(dump: &mut (impl Read + Seek), offset: u64) -> Result<u64> {
    let mut pos = 0;
    let mut header = [0u8; RECORD_HEADER_LEN as usize];
    loop {
        dump.seek(SeekFrom::Start(pos))?;
        if let Err(e) = dump.read_exact(&mut header) {
            return Err(Error::Invalid(format!(
                "offset {offset:#x} is past the end of the dump ({e})"
            )));
        }
        let (start, len) = parse_record_header(header);
        let body = pos + RECORD_HEADER_LEN;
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
