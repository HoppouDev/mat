//! Scanning memory for values, patterns and pointers, and re-checking candidates.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::{Error, Result};
use crate::pattern::Pattern;
use crate::value::{Cand, Cond, ValueType};
use crate::{Process, Region, find_module, sys};

/// Bytes read per call while scanning or dumping, so huge regions don't need a huge buffer.
pub(crate) const CHUNK: usize = 1 << 20;

/// Which memory a scan covers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// Readable and writable regions: where live values are, and much less to read.
    #[default]
    Writable,
    /// Every readable region.
    All,
    /// Every readable region inside this module's image.
    Module(String),
}

/// How a scan walks memory.
#[derive(Clone, Debug, Default)]
pub struct ScanOptions {
    pub scope: Scope,
    /// Bytes between candidate addresses; `None` means the value's own size (aligned values).
    pub align: Option<usize>,
}

impl ScanOptions {
    pub(crate) fn align_for(&self, size: usize) -> Result<usize> {
        let align = self.align.unwrap_or(size);
        if align == 0 || align > size {
            return Err(Error::Invalid(format!(
                "alignment must be between 1 and the value size ({size}), not {align}"
            )));
        }
        Ok(align)
    }
}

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

/// Like [`read_region`], but each piece also holds the `overlap` bytes after it, so a value or
/// pattern that starts in one piece and ends in the next is still whole. `f(addr, bytes, starts)`
/// should only report matches that start below `starts`.
fn read_windows(
    p: &Process,
    r: &Region,
    overlap: usize,
    mut f: impl FnMut(usize, &[u8], usize),
) -> Result<()> {
    let mut addr = r.start;
    while addr < r.end {
        let step = CHUNK.min(r.end - addr);
        let len = (step + overlap).min(r.end - addr);
        let buf = match p.read_bytes(addr, len) {
            Ok(buf) => buf,
            Err(e) if addr == r.start || e.is_fatal() => return Err(e),
            Err(_) => break,
        };
        f(addr, &buf, step.min(buf.len()));
        if buf.len() < len {
            break;
        }
        addr += step;
    }
    Ok(())
}

impl Process {
    /// The readable regions `scope` covers, clipped to the module for [`Scope::Module`].
    pub fn scope_regions(&self, scope: &Scope) -> Result<Vec<Region>> {
        let regions = self.readable_regions()?;
        Ok(match scope {
            Scope::All => regions,
            Scope::Writable => regions.into_iter().filter(|r| r.writable).collect(),
            Scope::Module(name) => {
                let mods = self.modules()?;
                let md = find_module(&mods, name)?;
                regions
                    .into_iter()
                    .filter(|r| r.start < md.end && md.base < r.end)
                    .map(|r| Region {
                        start: r.start.max(md.base),
                        end: r.end.min(md.end),
                        ..r
                    })
                    .collect()
            }
        })
    }

    /// Runs `f` on each region on all cores and concatenates the results in region order.
    /// Unreadable regions are skipped; any other error stops the scan.
    pub(crate) fn par_regions<T: Send>(
        &self,
        regions: &[Region],
        f: impl Fn(&Region) -> Result<Vec<T>> + Sync,
    ) -> Result<Vec<T>> {
        let next = AtomicUsize::new(0);
        let done: Mutex<Vec<(usize, Vec<T>)>> = Mutex::new(Vec::new());
        let failed: Mutex<Option<Error>> = Mutex::new(None);
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        std::thread::scope(|s| {
            for _ in 0..threads.min(regions.len()) {
                s.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= regions.len() || failed.lock().unwrap().is_some() {
                            return;
                        }
                        let r = &regions[i];
                        match f(r) {
                            Ok(v) => done.lock().unwrap().push((i, v)),
                            Err(e @ Error::Unreadable { .. }) => {
                                tracing::debug!("{:#x}-{:#x} {}: {e}", r.start, r.end, r.name)
                            }
                            Err(e) => {
                                failed.lock().unwrap().get_or_insert(e);
                                return;
                            }
                        }
                    }
                });
            }
        });
        if let Some(e) = failed.into_inner().unwrap() {
            return Err(e);
        }
        let mut done = done.into_inner().unwrap();
        done.sort_unstable_by_key(|(i, _)| *i);
        Ok(done.into_iter().flat_map(|(_, v)| v).collect())
    }

    /// Every value of type `ty` matching `cond` (`Eq` or `Range`; the others need a previous
    /// value, see [`Process::snapshot`]).
    pub fn scan(&self, ty: ValueType, cond: &Cond, opts: &ScanOptions) -> Result<Vec<Cand>> {
        cond.validate(ty)?;
        if cond.needs_old() {
            return Err(Error::Invalid(
                "a first scan needs a value or range; take a snapshot to compare later".into(),
            ));
        }
        let (size, align) = (ty.size(), opts.align_for(ty.size())?);
        let regions = self.scope_regions(&opts.scope)?;
        self.par_regions(&regions, |r| {
            let mut hits = Vec::new();
            read_windows(self, r, size - 1, |base, buf, starts| {
                let mut i = 0;
                while i < starts && i + size <= buf.len() {
                    let v = ty.decode(&buf[i..]);
                    if cond.matches(None, v) {
                        hits.push((base + i, v));
                    }
                    i += align;
                }
            })?;
            Ok(hits)
        })
    }

    /// Addresses where `pattern` occurs, at multiples of `opts.align` (default 1).
    pub fn find_pattern(&self, pattern: &Pattern, opts: &ScanOptions) -> Result<Vec<usize>> {
        let align = opts.align.unwrap_or(1).max(1);
        let regions = self.scope_regions(&opts.scope)?;
        self.par_regions(&regions, |r| {
            let mut hits = Vec::new();
            read_windows(self, r, pattern.len() - 1, |base, buf, starts| {
                // region starts are page-aligned, so offsets that are multiples of align are too
                hits.extend(
                    pattern
                        .find_all(buf, starts, align)
                        .into_iter()
                        .map(|i| base + i),
                );
            })?;
            Ok(hits)
        })
    }

    /// [`Process::find_pattern`] inside one module's image, such as a code signature.
    pub fn find_signature(&self, module: &str, pattern: &Pattern) -> Result<Vec<usize>> {
        let opts = ScanOptions {
            scope: Scope::Module(module.to_owned()),
            align: Some(1),
        };
        self.find_pattern(pattern, &opts)
    }

    /// The target of an x86-64 RIP-relative operand: the instruction at `insn` is `insn_len`
    /// bytes long and holds a signed 32-bit displacement at `insn + disp_off`.
    pub fn rip_target(&self, insn: usize, disp_off: usize, insn_len: usize) -> Result<usize> {
        let disp = self.read::<i32>(insn + disp_off)? as isize;
        (insn + insn_len)
            .checked_add_signed(disp)
            .ok_or_else(|| Error::Overflow(format!("{insn:#x} + {insn_len} + {disp:#x}")))
    }

    /// Pointer-aligned pointers into [target - max_off, target]: (where the pointer is, its
    /// value).
    pub fn refs(
        &self,
        target: usize,
        max_off: usize,
        scope: &Scope,
    ) -> Result<Vec<(usize, usize)>> {
        let lo = target.saturating_sub(max_off);
        let size = self.ptr_size;
        let regions = self.scope_regions(scope)?;
        self.par_regions(&regions, |r| {
            let mut hits = Vec::new();
            read_region(self, r.start, r.end, |base, buf| {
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
        })
    }

    /// Keeps candidates that are still readable and match `cond`, updated to their current
    /// value. All candidates must have one type.
    pub fn filter(&self, cands: Vec<Cand>, cond: &Cond) -> Result<Vec<Cand>> {
        let Some(ty) = cands.first().map(|(_, v)| v.ty()) else {
            return Ok(cands);
        };
        if cands.iter().any(|(_, v)| v.ty() != ty) {
            return Err(Error::Invalid("candidates have mixed types".into()));
        }
        cond.validate(ty)?;
        let size = ty.size();
        let mut kept = Vec::new();
        let mut rest = &cands[..];
        while !rest.is_empty() {
            // one syscall per batch on Linux (IOV_MAX remote iovecs); reading stops at the first
            // unreadable one
            let batch = &rest[..rest.len().min(1024)];
            let addrs: Vec<usize> = batch.iter().map(|&(a, _)| a).collect();
            let mut buf = vec![0u8; batch.len() * size];
            let n = match sys::read_batch(self.pid, &addrs, size, &mut buf) {
                Ok(n) => n,
                Err(e) => match Error::from_os(self.pid, addrs[0], e) {
                    // fatal errors abort before the caller overwrites its candidates
                    e if e.is_fatal() => return Err(e),
                    _ => 0, // the first candidate is unreadable
                },
            };
            let ok = n / size;
            for (&(addr, old), b) in batch[..ok].iter().zip(buf.chunks_exact(size)) {
                let new = ty.decode(b);
                if cond.matches(Some(old), new) {
                    kept.push((addr, new));
                }
            }
            rest = &rest[(ok + 1).min(batch.len())..]; // skip the unreadable one, if any
        }
        Ok(kept)
    }
}
