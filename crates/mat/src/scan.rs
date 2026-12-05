use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{Error, Result};
use crate::pattern::Pattern;
use crate::progress::{self, Progress, tick};
use crate::value::{Cand, Cond, ValueType};
use crate::{Process, Region, find_module, sys};

/// Bytes per read, so huge regions don't need huge buffers.
pub(crate) const CHUNK: usize = 1 << 20;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// Writable regions, where live values are.
    #[default]
    Writable,
    All,
    /// Readable regions inside this module.
    Module(String),
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub scope: Scope,
    /// Bytes between candidates. `None` means the value's size.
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
            limit: 10_000_000,
            progress: None,
        }
    }
}

/// Fails once more than `limit` hits were found across all threads.
fn count_hits(found: &AtomicUsize, n: usize, limit: usize) -> Result<()> {
    if found.fetch_add(n, Ordering::Relaxed) + n > limit {
        return Err(Error::TooMany { limit });
    }
    Ok(())
}

/// Total bytes in `regions`.
pub(crate) fn region_bytes(regions: &[Region]) -> usize {
    regions.iter().map(|r| r.end - r.start).sum()
}

impl ScanOptions {
    pub(crate) fn progress(&self) -> Option<&Progress> {
        self.progress.as_deref()
    }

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

const PAGE: usize = 0x1000;

/// Bytes read, and the readable (from, to) offsets in them.
pub(crate) type Runs = (Vec<u8>, Vec<(usize, usize)>);

/// Reads `len` bytes at `addr` and returns them with the readable (from, to) offsets. A hole (memory freed or protected since the regions were listed) is read around page by page. With `first`, an unreadable first page fails the whole read, so a region like [vvar] is skipped after two syscalls.
pub(crate) fn read_chunk(p: &Process, addr: usize, len: usize, first: bool) -> Result<Runs> {
    // Windows fails the whole read if any page is unreadable, so only the first page decides
    let mut failed = match p.read_bytes(addr, len) {
        Ok(b) if b.len() == len => return Ok((b, vec![(0, len)])),
        Err(e) if e.is_fatal() => return Err(e),
        Err(e) => Some(e),
        Ok(_) => None,
    };
    let mut buf = vec![0u8; len];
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
            Err(e) if first && from == 0 => return Err(failed.take().unwrap_or(e)),
            _ => {}
        }
        from = to;
    }
    Ok((buf, ok))
}

/// Reads [start, end) in CHUNK pieces, calling `f` for each readable run, and returns the bytes read. Errors only if the first byte is unreadable, the process is gone, `progress` was cancelled or `f` fails.
pub(crate) fn read_region(
    p: &Process,
    start: usize,
    end: usize,
    progress: Option<&Progress>,
    mut f: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<usize> {
    let (mut addr, mut total) = (start, 0);
    while addr < end {
        let len = CHUNK.min(end - addr);
        let (buf, ok) = read_chunk(p, addr, len, addr == start)?;
        for (from, to) in ok {
            f(addr + from, &buf[from..to])?;
            total += to - from;
        }
        tick(progress, len)?;
        addr += len;
    }
    Ok(total)
}

/// [`read_region`] with `overlap` extra bytes per piece, so nothing straddling two pieces is missed. `f` reports only matches starting below `starts`.
fn read_windows(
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
        let (buf, ok) = read_chunk(p, addr, len, addr == r.start)?;
        for (from, to) in ok.into_iter().filter(|&(from, _)| from < step) {
            f(addr + from, &buf[from..to], (step - from).min(to - from))?;
        }
        tick(progress, step)?;
        addr += step;
    }
    Ok(())
}

impl Process {
    /// Readable regions in `scope`, clipped to the module for [`Scope::Module`].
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

    /// Runs `f` on each region in parallel and joins the results in region order. Skips unreadable regions.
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

    /// Values matching `cond`, which must be `Eq` or `Range`.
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

    /// Addresses of `pattern`, at multiples of `opts.align` (default 1).
    pub fn find_pattern(&self, pattern: &Pattern, opts: &ScanOptions) -> Result<Vec<usize>> {
        if !pattern.0.iter().any(Option::is_some) {
            return Err(Error::Invalid(
                "a pattern needs at least one fixed byte".into(),
            ));
        }
        let align = opts.align.unwrap_or(1).max(1);
        let regions = self.scope_regions(&opts.scope)?;
        let found = AtomicUsize::new(0);
        progress::start(opts.progress(), region_bytes(&regions));
        let hits = self.par_regions(&regions, |r| {
            let mut hits = Vec::new();
            read_windows(
                self,
                r,
                pattern.len() - 1,
                opts.progress(),
                |base, buf, starts| {
                    // regions are page-aligned
                    let before = hits.len();
                    hits.extend(
                        pattern
                            .find_all(buf, starts, align)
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

    /// [`Process::find_pattern`] within one module.
    pub fn find_signature(&self, module: &str, pattern: &Pattern) -> Result<Vec<usize>> {
        let opts = ScanOptions {
            scope: Scope::Module(module.to_owned()),
            align: Some(1),
            ..Default::default()
        };
        self.find_pattern(pattern, &opts)
    }

    /// Target of the x86-64 RIP-relative operand at `insn + disp_off`, for an `insn_len`-byte instruction.
    pub fn rip_target(&self, insn: usize, disp_off: usize, insn_len: usize) -> Result<usize> {
        let disp = self.read::<i32>(insn + disp_off)? as isize;
        (insn + insn_len)
            .checked_add_signed(disp)
            .ok_or_else(|| Error::Overflow(format!("{insn:#x} + {insn_len} + {disp:#x}")))
    }

    /// Pointers in `opts.scope` into [target - max_off, target], as (location, value).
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
            read_region(self, r.start, r.end, opts.progress(), |base, buf| {
                let before = hits.len();
                for (i, b) in buf.chunks_exact(size).enumerate() {
                    let v = match size {
                        4 => u32::from_ne_bytes(b.try_into().unwrap()) as usize,
                        _ => u64::from_ne_bytes(b.try_into().unwrap()) as usize,
                    };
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

    /// Candidates still readable and matching `cond`, with their current values.
    pub fn filter(&self, ty: ValueType, cands: Vec<Cand>, cond: &Cond) -> Result<Vec<Cand>> {
        cond.validate(ty)?;
        if let Some((addr, v)) = cands.iter().find(|(_, v)| v.ty() != ty) {
            return Err(Error::Invalid(format!(
                "candidate {addr:#x} holds a {}, not a {ty}",
                v.ty()
            )));
        }
        let size = ty.size();
        let mut kept = Vec::new();
        let mut rest = &cands[..];
        while !rest.is_empty() {
            // one syscall per batch on Linux, stopping at the first unreadable candidate
            let batch = &rest[..rest.len().min(1024)];
            let addrs: Vec<usize> = batch.iter().map(|&(a, _)| a).collect();
            let mut buf = vec![0u8; batch.len() * size];
            let n = match sys::read_batch(self.pid, &addrs, size, &mut buf) {
                Ok(n) => n,
                Err(e) => match Error::from_os(self.pid, addrs[0], e) {
                    // abort before the caller overwrites its candidates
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
            rest = &rest[(ok + 1).min(batch.len())..]; // skip the unreadable one
        }
        Ok(kept)
    }
}
