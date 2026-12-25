//! Value scans, pattern searches and pointer references, one region per thread.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::error::{Error, Result};
use crate::pattern::Pattern;
use crate::progress::{self, Progress, tick};
use crate::value::{Cand, Cond, ValueType};
use crate::{Module, PAGE, Process, Region, decode_ptr, find_module, zeroed};

/// Bytes per read, so huge regions don't need huge buffers.
pub(crate) const CHUNK: usize = 1 << 20;

/// The default [`ScanOptions::limit`].
// Ten million hits of 24 bytes each stay well under a gigabyte.
pub(crate) const DEFAULT_LIMIT: usize = 10_000_000;

/// Which regions a scan reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// Writable regions, where live values are.
    #[default]
    Writable,
    /// Every readable region.
    All,
    /// Readable regions inside this module.
    Module(String),
}

/// Settings shared by scans, pattern searches and dumps.
#[derive(Clone, Debug)]
pub struct ScanOptions {
    /// The regions to read.
    pub scope: Scope,
    /// Bytes between candidates, or the value's size when `None`.
    pub align: Option<usize>,
    /// Most hits a scan, pattern search or refs may return before failing with [`Error::TooMany`].
    pub limit: usize,
    /// Counts bytes read and lets another thread cancel.
    pub progress: Option<Arc<Progress>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            scope: Scope::Writable,
            align: None,
            limit: DEFAULT_LIMIT,
            progress: None,
        }
    }
}

/// Counts `n` more hits across all threads and returns whether that makes more than `limit`.
pub(crate) fn exceeds(found: &AtomicUsize, n: usize, limit: usize) -> bool {
    found.fetch_add(n, Ordering::Relaxed) + n > limit
}

/// Fails once more than `limit` hits were found across all threads.
fn count_hits(found: &AtomicUsize, n: usize, limit: usize) -> Result<()> {
    if exceeds(found, n, limit) {
        return Err(Error::TooMany { limit });
    }
    Ok(())
}

/// Returns the total bytes in `regions`.
pub(crate) fn region_bytes(regions: &[Region]) -> usize {
    regions.iter().map(|r| r.end - r.start).sum()
}

/// Locks `m`, ignoring poison.
// A panicking scan thread re-panics when its scope ends, so poisoned data is never used.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What [`read_chunk`] does when the first page is unreadable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirstPage {
    /// Fails the whole read, so a large device mapping is skipped after two syscalls.
    MustRead,
    /// Reads around it like any other hole.
    MayFail,
}

impl FirstPage {
    /// Returns [`FirstPage::MustRead`] for the first piece of a region that maps a file or device.
    // Other memory can lose its first page while a scan runs, which must not hide the rest of the region.
    fn at(addr: usize, r: &Region) -> Self {
        if addr == r.start && r.path.is_some() {
            FirstPage::MustRead
        } else {
            FirstPage::MayFail
        }
    }
}

impl ScanOptions {
    pub(crate) fn progress(&self) -> Option<&Progress> {
        self.progress.as_deref()
    }

    pub(crate) fn align_for(&self, size: usize) -> Result<usize> {
        let align = self.align.unwrap_or(size);
        // Another step would not divide a page, so candidates would shift at each piece of a region.
        if !align.is_power_of_two() || align > size {
            return Err(Error::Invalid(format!(
                "alignment must be a power of two up to the value size ({size}), not {align}"
            )));
        }
        Ok(align)
    }
}

/// Bytes read, with zeros where unreadable, and the readable (from, to) offsets in them.
pub type Runs = (Vec<u8>, Vec<(usize, usize)>);

/// Reads `len` bytes at `addr` and returns them with the readable (from, to) offsets.
///
/// A hole, such as memory freed or protected since the regions were listed, is read around page by page.
pub(crate) fn read_chunk(p: &Process, addr: usize, len: usize, first: FirstPage) -> Result<Runs> {
    // Windows fails the whole read if any page is unreadable, so only the first page decides.
    let mut failed = match p.read_bytes(addr, len) {
        Ok(b) if b.len() == len => return Ok((b, vec![(0, len)])),
        Err(e) if e.is_fatal() => return Err(e),
        Err(e) => Some(e),
        Ok(_) => None,
    };
    let mut buf = zeroed(len)?;
    let mut ok: Vec<(usize, usize)> = Vec::new();
    let mut from = 0;
    while from < len {
        let to = ((addr + from) / PAGE + 1) * PAGE - addr;
        let to = to.min(len);
        match p.read_bytes(addr + from, to - from) {
            Ok(b) if b.len() == to - from => {
                buf[from..to].copy_from_slice(&b);
                match ok.last_mut() {
                    Some(run) if run.1 == from => run.1 = to,
                    _ => ok.push((from, to)),
                }
            }
            Err(e) if e.is_fatal() => return Err(e),
            Err(e) if first == FirstPage::MustRead && from == 0 => {
                return Err(failed.take().unwrap_or(e));
            }
            _ => {}
        }
        from = to;
    }
    Ok((buf, ok))
}

/// Reads `r` in [`CHUNK`] pieces, calling `f` for each readable run, and returns the bytes read.
///
/// It fails only if `r` maps a file or device whose first page is unreadable, the process is gone, `progress` was cancelled or `f` fails.
pub(crate) fn read_region(
    p: &Process,
    r: &Region,
    progress: Option<&Progress>,
    mut f: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<usize> {
    let (mut addr, mut total) = (r.start, 0);
    while addr < r.end {
        let len = CHUNK.min(r.end - addr);
        let (buf, ok) = read_chunk(p, addr, len, FirstPage::at(addr, r))?;
        for (from, to) in ok {
            f(addr + from, &buf[from..to])?;
            total += to - from;
        }
        tick(progress, len)?;
        addr += len;
    }
    Ok(total)
}

/// Reads a region as [`read_region`] does, with `overlap` extra bytes per piece.
///
/// The overlap means nothing straddling two pieces is missed.
/// `f` reports only matches starting below `starts`.
pub(crate) fn read_windows(
    p: &Process,
    r: &Region,
    overlap: usize,
    progress: Option<&Progress>,
    mut f: impl FnMut(usize, &[u8], usize) -> Result<()>,
) -> Result<()> {
    let mut addr = r.start;
    while addr < r.end {
        let step = CHUNK.min(r.end - addr);
        let len = (step + overlap).min(r.end - addr);
        let (buf, ok) = read_chunk(p, addr, len, FirstPage::at(addr, r))?;
        for (from, to) in ok.into_iter().filter(|&(from, _)| from < step) {
            f(addr + from, &buf[from..to], (step - from).min(to - from))?;
        }
        tick(progress, step)?;
        addr += step;
    }
    Ok(())
}

impl Process {
    /// Reads `len` bytes around unreadable pages, for views that show holes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Overflow`] when the range runs past the address space, [`Error::Invalid`] for more bytes than fit in memory, or a fatal error when the process is out of reach.
    pub fn read_runs(&self, addr: usize, len: usize) -> Result<Runs> {
        if addr
            .checked_add(len)
            .is_none_or(|end| end > usize::MAX - PAGE)
        {
            return Err(Error::Overflow(format!("{addr:#x} + {len} bytes")));
        }
        read_chunk(self, addr, len, FirstPage::MayFail)
    }

    /// Returns the readable regions in `scope`, clipped to the module for [`Scope::Module`].
    ///
    /// # Errors
    ///
    /// Returns a fatal error when the process is out of reach, or [`Error::NoModule`] for a missing module.
    pub fn scope_regions(&self, scope: &Scope) -> Result<Vec<Region>> {
        match scope {
            Scope::All => self.readable_regions(),
            Scope::Writable => Ok((self.readable_regions()?.into_iter())
                .filter(|r| r.writable)
                .collect()),
            Scope::Module(name) => self.module_regions(find_module(&self.modules()?, name)?),
        }
    }

    /// Returns the readable regions clipped to `md`'s image.
    pub(crate) fn module_regions(&self, md: &Module) -> Result<Vec<Region>> {
        Ok((self.readable_regions()?.into_iter())
            .filter(|r| r.start < md.end && md.base < r.end)
            .map(|r| Region {
                start: r.start.max(md.base),
                end: r.end.min(md.end),
                ..r
            })
            .collect())
    }

    /// Runs `f` on each region in parallel and joins the results in region order.
    ///
    /// Unreadable regions are skipped.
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
                        if i >= regions.len() || lock(&failed).is_some() {
                            return;
                        }
                        let r = &regions[i];
                        match f(r) {
                            Ok(v) => lock(&done).push((i, v)),
                            Err(e @ Error::Unreadable { .. }) => {
                                tracing::debug!("{:#x}-{:#x} {}: {e}", r.start, r.end, r.name);
                            }
                            Err(e) => {
                                lock(&failed).get_or_insert(e);
                                return;
                            }
                        }
                    }
                });
            }
        });
        if let Some(e) = failed.into_inner().unwrap_or_else(PoisonError::into_inner) {
            return Err(e);
        }
        let mut done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
        done.sort_unstable_by_key(|(i, _)| *i);
        Ok(done.into_iter().flat_map(|(_, v)| v).collect())
    }

    /// Returns the values matching `cond`, which must not need a previous value.
    ///
    /// The conditions that qualify are `Eq`, `Range`, `Ne`, `Gt` and `Lt`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a bad condition, [`Error::TooMany`], [`Error::Cancelled`] or a fatal error.
    pub fn scan(&self, ty: ValueType, cond: &Cond, opts: &ScanOptions) -> Result<Vec<Cand>> {
        cond.validate(ty)?;
        if cond.needs_old() {
            return Err(Error::Invalid(
                "a first scan needs a value or range; take a snapshot to compare later".into(),
            ));
        }
        let (size, align) = (ty.size(), opts.align_for(ty.size())?);
        let regions = self.scope_regions(&opts.scope)?;
        let found = AtomicUsize::new(0);
        progress::start(opts.progress(), region_bytes(&regions));
        let hits = self.par_regions(&regions, |r| {
            let mut hits = Vec::new();
            read_windows(self, r, size - 1, opts.progress(), |base, buf, starts| {
                let before = hits.len();
                let mut i = 0;
                while i < starts && i + size <= buf.len() {
                    let v = ty.decode(&buf[i..]);
                    if cond.matches(None, v) {
                        hits.push((base + i, v));
                    }
                    i += align;
                }
                count_hits(&found, hits.len() - before, opts.limit)
            })?;
            Ok(hits)
        })?;
        progress::finish(opts.progress());
        Ok(hits)
    }

    /// Returns the addresses of `pattern`, at multiples of `opts.align`, which defaults to 1.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for an all-wildcard pattern, [`Error::TooMany`], [`Error::Cancelled`] or a fatal error.
    pub fn find_pattern(&self, pattern: &Pattern, opts: &ScanOptions) -> Result<Vec<usize>> {
        if !pattern.0.iter().any(Option::is_some) {
            return Err(Error::Invalid(
                "a pattern needs at least one fixed byte".into(),
            ));
        }
        self.find_in(pattern, &self.scope_regions(&opts.scope)?, opts)
    }

    /// Searches as [`Process::find_pattern`] does over regions the caller already has, ignoring `opts.scope`.
    pub(crate) fn find_in(
        &self,
        pattern: &Pattern,
        regions: &[Region],
        opts: &ScanOptions,
    ) -> Result<Vec<usize>> {
        let align = opts.align.unwrap_or(1).max(1);
        let found = AtomicUsize::new(0);
        progress::start(opts.progress(), region_bytes(regions));
        let hits = self.par_regions(regions, |r| {
            let mut hits = Vec::new();
            read_windows(
                self,
                r,
                pattern.len() - 1,
                opts.progress(),
                |base, buf, starts| {
                    let before = hits.len();
                    let Some(aligned) = base.checked_next_multiple_of(align) else {
                        return Ok(());
                    };
                    hits.extend(
                        pattern
                            .find_all(buf, aligned - base..starts, align)
                            .into_iter()
                            .map(|i| base + i),
                    );
                    count_hits(&found, hits.len() - before, opts.limit)
                },
            )?;
            Ok(hits)
        })?;
        progress::finish(opts.progress());
        Ok(hits)
    }

    /// Searches for `pattern` within one module, at every byte.
    ///
    /// # Errors
    ///
    /// Fails as [`Process::find_pattern`] does, or with [`Error::NoModule`].
    pub fn find_signature(&self, module: &str, pattern: &Pattern) -> Result<Vec<usize>> {
        let opts = ScanOptions {
            scope: Scope::Module(module.to_owned()),
            align: Some(1),
            ..Default::default()
        };
        self.find_pattern(pattern, &opts)
    }

    /// Returns the target of the x86-64 RIP-relative operand at `insn + disp_off`, for an `insn_len`-byte instruction.
    ///
    /// # Errors
    ///
    /// Returns a read error or [`Error::Overflow`].
    pub fn rip_target(&self, insn: usize, disp_off: usize, insn_len: usize) -> Result<usize> {
        let field = (insn.checked_add(disp_off))
            .ok_or_else(|| Error::Overflow(format!("{insn:#x} + {disp_off:#x}")))?;
        let disp = self.read::<i32>(field)? as isize;
        (insn.checked_add(insn_len))
            .and_then(|next| next.checked_add_signed(disp))
            .ok_or_else(|| Error::Overflow(format!("{insn:#x} + {insn_len} + {disp:#x}")))
    }

    /// Returns the pointers in `opts.scope` into [target - max_off, target], as (location, value).
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooMany`], [`Error::Cancelled`] or a fatal error.
    pub fn refs(
        &self,
        target: usize,
        max_off: usize,
        opts: &ScanOptions,
    ) -> Result<Vec<(usize, usize)>> {
        let lo = target.saturating_sub(max_off);
        let size = self.ptr_size;
        let regions = self.scope_regions(&opts.scope)?;
        let found = AtomicUsize::new(0);
        progress::start(opts.progress(), region_bytes(&regions));
        let hits = self.par_regions(&regions, |r| {
            let mut hits = Vec::new();
            read_region(self, r, opts.progress(), |base, buf| {
                let before = hits.len();
                for (i, b) in buf.chunks_exact(size).enumerate() {
                    let v = decode_ptr(b);
                    if (lo..=target).contains(&v) {
                        hits.push((base + i * size, v));
                    }
                }
                count_hits(&found, hits.len() - before, opts.limit)
            })?;
            Ok(hits)
        })?;
        progress::finish(opts.progress());
        Ok(hits)
    }

    /// Returns the candidates still readable and matching `cond`, with their current values.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a bad condition or candidate type, or a fatal error.
    pub fn filter(&self, ty: ValueType, cands: &[Cand], cond: &Cond) -> Result<Vec<Cand>> {
        cond.validate(ty)?;
        if let Some((addr, v)) = cands.iter().find(|(_, v)| v.ty() != ty) {
            return Err(Error::Invalid(format!(
                "candidate {addr:#x} holds a {}, not a {ty}",
                v.ty()
            )));
        }
        let addrs: Vec<usize> = cands.iter().map(|&(a, _)| a).collect();
        let now = self.read_values(&addrs, ty)?;
        Ok(cands
            .iter()
            .zip(now)
            .filter_map(|(&(addr, old), new)| {
                let new = new?;
                cond.matches(Some(old), new).then_some((addr, new))
            })
            .collect())
    }
}
