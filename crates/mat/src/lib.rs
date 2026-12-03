//! mat: read another process's memory without attaching (no ptrace stop, no debugger).
//!
//! On Linux memory is read with `process_vm_readv`, written with `process_vm_writev`, and region
//! info comes from `/proc/<pid>/maps`; on Windows the same roles go to `ReadProcessMemory`,
//! `WriteProcessMemory` and `VirtualQueryEx`. Writes happen only in `write_mem`, `write_f32` and
//! `write_struct`. Nothing here stops, signals, or traces the target, and writes only go to memory
//! the target already has mapped writable.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use anyhow::Context;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod sys;
#[cfg(windows)]
#[path = "windows.rs"]
mod sys;

/// Re-exported so users can derive `Pod`/`Zeroable` for `read_struct`/`write_struct` without
/// their own dependency: add `#[bytemuck(crate = "mat::bytemuck")]` next to the derive.
pub use bytemuck;

/// Bytes read per read call while dumping, so huge regions don't need a huge buffer.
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

/// One mapped region of the target: `/proc/<pid>/maps` on Linux, a committed `VirtualQueryEx`
/// region on Windows (guard pages count as neither readable nor writable).
pub struct Region {
    pub start: usize,
    pub end: usize,
    pub readable: bool,
    pub writable: bool,
    /// The mapped file, if any; only these can be modules.
    pub path: Option<PathBuf>,
    /// For display: the path, or a kind such as `Heap`/`Stack` on Linux.
    pub name: String,
}

pub fn readable_maps(pid: i32) -> anyhow::Result<Vec<Region>> {
    Ok(sys::regions(pid)?
        .into_iter()
        .filter(|r| r.readable)
        .collect())
}

pub fn read_mem(pid: i32, addr: usize, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = sys::read(pid, addr, &mut buf)?;
    buf.truncate(n); // short read if the range crosses into unmapped memory
    Ok(buf)
}

/// Writes `data` at `addr` in `pid` (`process_vm_writev` on Linux, `WriteProcessMemory` on Windows).
///
/// The whole range must already be mapped writable in the target (checked against
/// `/proc/<pid>/maps` or `VirtualQueryEx` first), so a bad address fails before any byte changes
/// instead of leaving a half-written value, and no page protection is ever changed. The target is
/// not stopped or notified.
pub fn write_mem(pid: i32, addr: usize, data: &[u8]) -> anyhow::Result<()> {
    let end = addr
        .checked_add(data.len())
        .context("address range overflows")?;
    let mut covered = addr;
    for r in sys::regions(pid)? {
        let (start, stop) = (r.start, r.end);
        if start <= covered && covered < stop {
            anyhow::ensure!(r.writable, "{start:#x}-{stop:#x} is not writable");
            covered = stop;
        }
        if covered >= end {
            break;
        }
    }
    anyhow::ensure!(
        covered >= end || data.is_empty(),
        "{covered:#x} is not mapped (writing {} bytes at {addr:#x})",
        data.len()
    );
    let n = sys::write(pid, addr, data)
        .with_context(|| format!("writing {} bytes at {addr:#x}", data.len()))?;
    // only possible if the target unmapped memory between the check and the write
    anyhow::ensure!(
        n == data.len(),
        "short write at {addr:#x}: {n} of {} bytes written",
        data.len()
    );
    Ok(())
}

/// Writes one f32 at `addr` (native byte order, like `read_f32`).
pub fn write_f32(pid: i32, addr: usize, value: f32) -> anyhow::Result<()> {
    write_struct(pid, addr, &value)
}

/// Reads a `T` at `addr`: any integer or float, an array of them, or a `#[repr(C)]` struct with
/// `#[derive(Pod, Zeroable)]` (the derive rejects padding and fields not valid for every byte
/// pattern). Errors if fewer than `size_of::<T>()` bytes are readable. `addr` need not be aligned.
pub fn read_struct<T: bytemuck::AnyBitPattern>(pid: i32, addr: usize) -> anyhow::Result<T> {
    let len = size_of::<T>();
    let buf =
        read_mem(pid, addr, len).with_context(|| format!("reading {len} bytes at {addr:#x}"))?;
    anyhow::ensure!(
        buf.len() == len,
        "{addr:#x}: only {} of {len} bytes readable",
        buf.len()
    );
    Ok(bytemuck::pod_read_unaligned(&buf))
}

/// Writes `value`'s bytes at `addr` through `write_mem` (same checks: the whole range must
/// already be mapped writable). `T` is any type `read_struct` accepts.
pub fn write_struct<T: bytemuck::NoUninit>(pid: i32, addr: usize, value: &T) -> anyhow::Result<()> {
    write_mem(pid, addr, bytemuck::bytes_of(value))
}

/// Reads [start, end) in CHUNK-sized pieces, calling `f(addr, bytes)` for each; returns bytes read.
/// Stops early at the first unreadable byte; errors only if nothing at all could be read.
fn read_region(
    pid: i32,
    start: usize,
    end: usize,
    mut f: impl FnMut(usize, &[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<usize> {
    let mut addr = start;
    while addr < end {
        let len = CHUNK.min(end - addr);
        let buf = match read_mem(pid, addr, len) {
            Ok(buf) => buf,
            Err(e) if addr == start || sys::is_fatal(&e) => return Err(ReadFailed(e).into()),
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

/// Writes every readable region of `pid` to `out` as records of
/// `start: u64 LE, len: u64 LE, [len bytes]`; returns total region bytes written.
pub fn dump(pid: i32, out: &mut File) -> anyhow::Result<usize> {
    let mut total = 0;
    for m in readable_maps(pid)? {
        let (start, end) = (m.start, m.end);
        let header = out.stream_position()?;
        out.write_all(&(start as u64).to_le_bytes())?;
        out.write_all(&0u64.to_le_bytes())?; // len, patched once we know how much was readable
        match read_region(pid, start, end, |_, buf| Ok(out.write_all(buf)?)) {
            Ok(n) => {
                out.seek(SeekFrom::Start(header + 8))?;
                out.write_all(&(n as u64).to_le_bytes())?;
                out.seek(SeekFrom::End(0))?;
                if n < end - start {
                    tracing::warn!(
                        "{start:#x}-{end:#x} {}: short read, {n} of {} bytes",
                        m.name,
                        end - start
                    );
                }
                total += n;
            }
            Err(e) if region_unreadable(&e) => {
                // e.g. [vvar] and guard pages refuse reads; skip them rather than abort the dump
                tracing::warn!("{start:#x}-{end:#x} {}: {e}", m.name);
                out.seek(SeekFrom::Start(header))?; // drop the header; the next record overwrites it
            }
            Err(e) => return Err(e.context(format!("dumping process {pid}"))),
        }
    }
    let end = out.stream_position()?;
    out.set_len(end)?; // cut a dangling header left by an unreadable last region
    Ok(total)
}

/// Walks the record headers of a dump to find which region `offset` falls in; returns its address.
pub fn offset_to_addr(dump: &mut (impl Read + Seek), offset: u64) -> anyhow::Result<u64> {
    let mut pos = 0;
    let mut header = [0u8; 16];
    loop {
        dump.seek(SeekFrom::Start(pos))?;
        if let Err(e) = dump.read_exact(&mut header) {
            anyhow::bail!("offset {offset:#x} is past the end of the dump ({e})");
        }
        let start = u64::from_le_bytes(header[..8].try_into().unwrap());
        let len = u64::from_le_bytes(header[8..].try_into().unwrap());
        let body = pos + 16; // pos is a seekable offset, far below u64::MAX
        let next = body
            .checked_add(len)
            .context("not a mat dump: record length overflows")?;
        if offset < body {
            anyhow::bail!("offset {offset:#x} is inside the header of region {start:#x}");
        }
        if offset < next {
            return start
                .checked_add(offset - body)
                .context("not a mat dump: address overflows");
        }
        pos = next;
    }
}

/// Whether a `read_region` error only means that region is unreadable, so it can be skipped;
/// fatal errors (no permission, process gone) and errors from the callback (e.g. writing the
/// dump) are not.
fn region_unreadable(e: &anyhow::Error) -> bool {
    e.downcast_ref::<ReadFailed>()
        .is_some_and(|e| !sys::is_fatal(&e.0))
}

/// A failed read of the target, kept apart from callback errors such as a failed dump write,
/// which are `io::Error`s too and must abort rather than skip the region.
#[derive(Debug)]
struct ReadFailed(io::Error);

impl std::fmt::Display for ReadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ReadFailed {}

/// `Ok(None)` if `addr` is no longer readable; `Err` only for fatal errors.
pub fn read_f32(pid: i32, addr: usize) -> io::Result<Option<f32>> {
    match read_mem(pid, addr, 4) {
        Ok(buf) => Ok(buf.try_into().ok().map(f32::from_ne_bytes)),
        Err(e) if sys::is_fatal(&e) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Calls `f(addr, bytes)` over all readable memory. Unreadable regions are skipped;
/// fatal errors (no permission, process gone) abort.
fn for_each_readable(
    pid: i32,
    mut f: impl FnMut(usize, &[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    for m in readable_maps(pid)? {
        let (start, end) = (m.start, m.end);
        if let Err(e) = read_region(pid, start, end, &mut f) {
            if !region_unreadable(&e) {
                return Err(e.context(format!("reading process {pid}")));
            }
            tracing::debug!("{start:#x}-{end:#x} {}: {e}", m.name);
        }
    }
    Ok(())
}

pub fn scan(pid: i32, min: f32, max: f32) -> anyhow::Result<Vec<Cand>> {
    anyhow::ensure!(min <= max, "empty range [{min}, {max}]"); // also rejects NaN
    let mut hits = Vec::new();
    // regions are page-aligned and CHUNK is a multiple of 8, so no value straddles two chunks
    for_each_readable(pid, |base, buf| {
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

/// Finds 8-byte-aligned pointers into [target - max_off, target]: (where the pointer is, its value).
pub fn refs(pid: i32, target: usize, max_off: usize) -> anyhow::Result<Vec<(usize, usize)>> {
    let lo = target.saturating_sub(max_off);
    let mut hits = Vec::new();
    for_each_readable(pid, |base, buf| {
        for (i, b) in buf.chunks_exact(8).enumerate() {
            let v = usize::from_ne_bytes(b.try_into().unwrap());
            if (lo..=target).contains(&v) {
                hits.push((base + i * 8, v));
            }
        }
        Ok(())
    })?;
    Ok(hits)
}

/// A loaded executable or library: its file name and the address range of its image.
pub struct Module {
    pub path: PathBuf,
    pub base: usize,
    pub end: usize,
}

impl Module {
    pub fn name(&self) -> String {
        self.path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    }
}

/// SizeOfImage from a PE header at `base` (Windows modules under Wine/Proton), if there is one.
fn pe_image_size(pid: i32, base: usize) -> Option<usize> {
    let dos = read_mem(pid, base, 0x40).ok()?;
    if dos.len() < 0x40 || &dos[..2] != b"MZ" {
        return None;
    }
    let nt_off = u32::from_le_bytes(dos[0x3c..0x40].try_into().unwrap()) as usize;
    let nt = read_mem(pid, base + nt_off, 0x54).ok()?;
    if nt.len() < 0x54 || &nt[..4] != b"PE\0\0" {
        return None;
    }
    // OptionalHeader starts at +0x18; SizeOfImage is at +0x38 in both PE32 and PE32+
    Some(u32::from_le_bytes(nt[0x50..0x54].try_into().unwrap()) as usize)
}

/// End of a 64-bit ELF image loaded at `base`: the highest `p_vaddr + p_memsz` over its PT_LOAD
/// segments, which includes `.bss`. `None` if there is no readable 64-bit ELF header there.
fn elf_image_end(pid: i32, base: usize) -> Option<usize> {
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as usize;
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) as usize;
    let eh = read_mem(pid, base, 0x40).ok()?;
    // shortcut: only ELFCLASS64 little-endian; 32-bit targets keep their file-backed span
    if eh.len() < 0x40 || &eh[..4] != b"\x7fELF" || eh[4] != 2 || eh[5] != 1 {
        return None;
    }
    let (phoff, phentsize, phnum) = (u64_at(&eh, 0x20), u16_at(&eh, 0x36), u16_at(&eh, 0x38));
    if phentsize < 0x38 || phnum == 0 {
        return None;
    }
    let ph = read_mem(pid, base + phoff, phentsize * phnum).ok()?;
    let loads: Vec<(usize, usize)> = ph
        .chunks_exact(phentsize)
        .filter(|p| u32::from_le_bytes(p[..4].try_into().unwrap()) == 1) // PT_LOAD
        .map(|p| (u64_at(p, 0x10), u64_at(p, 0x28))) // p_vaddr, p_memsz
        .collect();
    // the lowest segment is mapped at `base` (page-aligned), which gives the load bias
    let first = loads.iter().map(|&(vaddr, _)| vaddr).min()? & !0xfff;
    let last = loads.iter().map(|&(vaddr, memsz)| vaddr + memsz).max()?;
    Some(base + (last - first).next_multiple_of(0x1000))
}

pub fn modules(pid: i32) -> anyhow::Result<Vec<Module>> {
    let mut mods: Vec<Module> = Vec::new();
    for m in sys::regions(pid)? {
        let (start, end) = (m.start, m.end);
        if let Some(path) = m.path {
            match mods.iter_mut().find(|md| md.path == path) {
                Some(md) => md.end = md.end.max(end),
                None => mods.push(Module {
                    path,
                    base: start,
                    end,
                }),
            }
        }
    }
    // The real extent comes from the image's own header, never from neighbouring anonymous
    // mappings (that could be heap). Only ELF/PE images are modules; mapped data files (fonts,
    // Wine memfds) can be mapped many times far apart, which would stretch one "module" over heap.
    mods.retain_mut(|md| {
        if let Some(size) = pe_image_size(pid, md.base) {
            md.end = md.base + size;
            return true;
        }
        if !read_mem(pid, md.base, 4).is_ok_and(|h| h == b"\x7fELF") {
            return false;
        }
        if let Some(end) = elf_image_end(pid, md.base) {
            md.end = end;
        }
        true
    });
    Ok(mods)
}

/// The module whose image contains `addr`, and `addr`'s offset from its base.
pub fn module_offset(mods: &[Module], addr: usize) -> Option<(&Module, usize)> {
    let md = mods.iter().find(|md| (md.base..md.end).contains(&addr))?;
    Some((md, addr - md.base))
}

/// The one module whose file name is `name` (case-insensitive, as on Windows).
pub fn find_module<'a>(mods: &'a [Module], name: &str) -> anyhow::Result<&'a Module> {
    let matching: Vec<&Module> = mods
        .iter()
        .filter(|md| md.name().eq_ignore_ascii_case(name))
        .collect();
    match matching.as_slice() {
        [md] => Ok(md),
        [] => anyhow::bail!("no module named {name}"),
        _ => anyhow::bail!("{name} matches {} modules", matching.len()),
    }
}

pub fn read_ptr(pid: i32, addr: usize) -> anyhow::Result<usize> {
    read_struct(pid, addr).with_context(|| format!("reading pointer at {addr:#x}"))
}

/// Starting at `start`, for each offset reads the pointer at the current address and adds the
/// offset. Returns every address visited; the last is the result.
pub fn resolve_chain(pid: i32, start: usize, offsets: &[usize]) -> anyhow::Result<Vec<usize>> {
    let mut addr = start;
    let mut path = vec![addr];
    for &off in offsets {
        let ptr = read_ptr(pid, addr)?;
        addr = ptr
            .checked_add(off)
            .with_context(|| format!("pointer {ptr:#x} + {off:#x} overflows"))?;
        path.push(addr);
    }
    Ok(path)
}

/// Keeps candidates that are still readable and match `cond`, updated to their current value.
pub fn filter(pid: i32, cands: Vec<Cand>, cond: Cond) -> anyhow::Result<Vec<Cand>> {
    if let Cond::Range { min, max } = cond {
        anyhow::ensure!(min <= max, "empty range [{min}, {max}]"); // also rejects NaN
    }
    let mut kept = Vec::new();
    let mut rest = &cands[..];
    while !rest.is_empty() {
        // one syscall per batch on Linux (IOV_MAX remote iovecs); reading stops at the first
        // unreadable one
        let batch = &rest[..rest.len().min(1024)];
        let addrs: Vec<usize> = batch.iter().map(|&(a, _)| a).collect();
        let mut buf = vec![0u8; batch.len() * 4];
        let n = match sys::read_batch(pid, &addrs, &mut buf) {
            Ok(n) => n,
            // fatal errors abort before the caller overwrites the candidates file
            Err(e) if sys::is_fatal(&e) => {
                return Err(e).with_context(|| format!("reading process {pid}"));
            }
            Err(_) => 0, // the first candidate is unreadable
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static MARKER: [u8; 16] = *b"mat-dump-marker!";

    #[test]
    fn dump_round_trips_own_memory() {
        let path = std::env::temp_dir().join(format!("mat-test-{}.bin", std::process::id()));
        let mut file = File::create(&path).unwrap();
        let total = dump(std::process::id() as i32, &mut file).unwrap();
        drop(file);
        let data = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let want = MARKER.as_ptr() as usize;
        let (mut pos, mut sum, mut found) = (0, 0, false);
        while pos < data.len() {
            let start = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as usize;
            let len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
            let body = &data[pos + 16..pos + 16 + len];
            if (start..start + len).contains(&want) {
                assert_eq!(&body[want - start..want - start + 16], &MARKER);
                let file_offset = (pos + 16 + want - start) as u64;
                let mut cur = std::io::Cursor::new(&data);
                assert_eq!(offset_to_addr(&mut cur, file_offset).unwrap(), want as u64);
                assert!(offset_to_addr(&mut cur, pos as u64).is_err()); // header byte
                found = true;
            }
            sum += len;
            pos += 16 + len;
        }
        assert_eq!(pos, data.len());
        let mut cur = std::io::Cursor::new(&data);
        assert!(offset_to_addr(&mut cur, data.len() as u64).is_err()); // past end
        assert_eq!(sum, total);
        assert!(found);
    }

    #[test]
    fn scan_and_filter_track_a_changing_value() {
        let pid = std::process::id() as i32;
        let mut v = Box::new(4242.4242f32);
        let addr = &*v as *const f32 as usize;

        let hits = scan(pid, 4242.42, 4242.43).unwrap();
        assert!(hits.iter().any(|&(a, _)| a == addr));

        unsafe { std::ptr::write_volatile(&mut *v, 5000.5) };
        // unreadable candidates (first and mid-batch) are dropped, the rest still read
        let mixed = vec![(0x10, 0.0), (addr, 0.0), (0x20, 0.0), (addr, 0.0)];
        let both = filter(pid, mixed, Cond::Changed).unwrap();
        assert_eq!(both, vec![(addr, 5000.5); 2]);
        assert!(scan(pid, 2.0, 1.0).is_err());
        assert!(
            filter(
                pid,
                vec![],
                Cond::Range {
                    min: f32::NAN,
                    max: 1.0
                }
            )
            .is_err()
        );

        let kept = filter(pid, hits, Cond::Increased).unwrap();
        assert!(kept.contains(&(addr, 5000.5)));
        let kept = filter(
            pid,
            kept,
            Cond::Range {
                min: 5000.0,
                max: 5001.0,
            },
        )
        .unwrap();
        assert!(kept.contains(&(addr, 5000.5)));
        assert!(
            filter(pid, kept, Cond::Changed)
                .unwrap()
                .iter()
                .all(|&(a, _)| a != addr)
        );
        assert!(Cond::Unchanged.matches(f32::NAN, f32::NAN)); // bitwise, so NaN == NaN here
    }

    // non-zero init puts this in .data (file-backed); zero init puts the other in .bss (anonymous)
    static PTR_DATA: AtomicUsize = AtomicUsize::new(1);
    static PTR_BSS: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn refs_and_chain_find_static_pointers() {
        let pid = std::process::id() as i32;
        let obj = Box::new([0u8; 0x40]);
        let field = obj.as_ptr() as usize + 0x20;
        PTR_DATA.store(obj.as_ptr() as usize, Ordering::SeqCst);
        PTR_BSS.store(obj.as_ptr() as usize, Ordering::SeqCst);

        let mods = modules(pid).unwrap();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.file_name().unwrap().to_str().unwrap();
        let hits = refs(pid, field, 0x100).unwrap();
        for stat in [&PTR_DATA, &PTR_BSS] {
            let loc = stat.as_ptr() as usize;
            assert!(hits.contains(&(loc, obj.as_ptr() as usize)));
            let (md, off) = module_offset(&mods, loc).expect("static should be inside the exe");
            assert_eq!(md.name(), exe);

            let base = find_module(&mods, exe).unwrap().base;
            assert_eq!(base, md.base);
            let path = resolve_chain(pid, base + off, &[0x20]).unwrap();
            assert_eq!(path, vec![loc, field]);
        }
        assert!(find_module(&mods, "no-such-module").is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn mapped_data_file_is_not_a_module() {
        use nix::sys::mman::{MapFlags, ProtFlags, mmap, munmap};
        use std::num::NonZeroUsize;
        let path = std::env::temp_dir().join(format!("mat-test-{}.dat", std::process::id()));
        std::fs::write(&path, [0x42u8; 4096]).unwrap();
        let file = File::open(&path).unwrap();
        let len = NonZeroUsize::new(4096).unwrap();
        // two separate mappings, like a font Wine maps more than once
        let maps: Vec<_> = (0..2)
            .map(|_| unsafe {
                mmap(
                    None,
                    len,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE,
                    &file,
                    0,
                )
                .unwrap()
            })
            .collect();
        let mods = modules(std::process::id() as i32).unwrap();
        for p in maps {
            unsafe { munmap(p, 4096).unwrap() };
        }
        std::fs::remove_file(&path).unwrap();
        assert!(mods.iter().all(|md| md.path != path));
        assert!(!mods.is_empty()); // the test binary itself is still a module
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn anonymous_mapping_after_a_module_is_not_part_of_it() {
        use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, munmap};
        use std::num::NonZeroUsize;
        let pid = std::process::id() as i32;
        let page = NonZeroUsize::new(4096).unwrap();
        // like a heap arena that happens to land right after a library's last segment
        let (md_path, p) = modules(pid)
            .unwrap()
            .into_iter()
            .find_map(|md| {
                let at = NonZeroUsize::new(md.end)?;
                let flags = MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE;
                let p = unsafe { mmap_anonymous(Some(at), page, ProtFlags::PROT_READ, flags) };
                Some((md.path, p.ok()?))
            })
            .expect("some module should have a free page after it");
        let mods = modules(pid).unwrap();
        let addr = p.as_ptr() as usize;
        let label = module_offset(&mods, addr).map(|(md, _)| md.path.clone());
        unsafe { munmap(p, 4096).unwrap() };
        assert_eq!(
            label,
            None,
            "{addr:#x} after {} was labelled",
            md_path.display()
        );
    }

    // what a user would write, with `mat::bytemuck` in place of `crate::bytemuck`
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, bytemuck::Pod, bytemuck::Zeroable)]
    #[bytemuck(crate = "crate::bytemuck")]
    struct Player {
        pos: [f32; 3],
        health: i32,
        id: u64,
    }

    #[test]
    fn read_and_write_structs_and_plain_types() {
        let pid = std::process::id() as i32;
        let p = Box::new(Player {
            pos: [1454.416, -18.48, -12735.97],
            health: 100,
            id: 7,
        });
        let addr = &*p as *const Player as usize;
        assert_eq!(read_struct::<Player>(pid, addr).unwrap(), *p);

        let new = Player {
            pos: [1.0, 2.0, 3.0],
            health: -5,
            id: u64::MAX,
        };
        write_struct(pid, addr, &new).unwrap();
        assert_eq!(unsafe { std::ptr::read_volatile(&*p) }, new);

        // unaligned: a Player one byte into a byte buffer
        let buf = Box::new([0u8; 32]);
        let at = buf.as_ptr() as usize + 1;
        write_struct(pid, at, &new).unwrap();
        assert_eq!(read_struct::<Player>(pid, at).unwrap(), new);

        // other plain types share the same two functions
        write_struct(pid, at, &-12345i16).unwrap();
        assert_eq!(read_struct::<i16>(pid, at).unwrap(), -12345);
        write_struct(pid, at, &0xdead_beef_cafe_f00du64).unwrap();
        assert_eq!(read_struct::<u64>(pid, at).unwrap(), 0xdead_beef_cafe_f00d);
        write_struct(pid, at, &std::f64::consts::PI).unwrap();
        assert_eq!(read_struct::<f64>(pid, at).unwrap(), std::f64::consts::PI);
        write_struct(pid, at, b"mat!").unwrap();
        assert_eq!(&read_struct::<[u8; 4]>(pid, at).unwrap(), b"mat!");

        assert!(read_struct::<Player>(pid, 0x10).is_err());
    }

    #[test]
    fn write_f32_changes_the_value_in_place() {
        let pid = std::process::id() as i32;
        let pos = Box::new([-12161.199f32, 512.5, 64.0]);
        let addr = pos.as_ptr() as usize;
        write_f32(pid, addr + 4, 1000.25).unwrap();
        let after: [f32; 3] = unsafe { std::ptr::read_volatile(&*pos) };
        assert_eq!(after, [-12161.199, 1000.25, 64.0]); // only y changed
        assert_eq!(read_f32(pid, addr + 4).unwrap(), Some(1000.25));
    }

    /// Two read-write pages with the second made read-only, in this process; returns the base.
    #[cfg(target_os = "linux")]
    fn rw_then_ro_pages() -> usize {
        use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, mprotect};
        let two = std::num::NonZeroUsize::new(8192).unwrap();
        let rw = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
        let p = unsafe { mmap_anonymous(None, two, rw, MapFlags::MAP_PRIVATE).unwrap() };
        unsafe { mprotect(p.byte_add(4096), 4096, ProtFlags::PROT_READ).unwrap() };
        p.as_ptr() as usize
    }

    #[cfg(target_os = "linux")]
    fn unmap_pages(base: usize) {
        let p = std::ptr::NonNull::new(base as *mut std::ffi::c_void).unwrap();
        unsafe { nix::sys::mman::munmap(p, 8192).unwrap() };
    }

    #[cfg(windows)]
    fn rw_then_ro_pages() -> usize {
        use windows_sys::Win32::System::Memory::*;
        let p = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                8192,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!p.is_null());
        let mut old = 0;
        assert_ne!(
            unsafe { VirtualProtect(p.byte_add(4096), 4096, PAGE_READONLY, &mut old) },
            0
        );
        p as usize
    }

    #[cfg(windows)]
    fn unmap_pages(base: usize) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
        assert_ne!(unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) }, 0);
    }

    #[test]
    fn write_refuses_read_only_and_unmapped_memory_without_partial_writes() {
        let pid = std::process::id() as i32;
        let base = rw_then_ro_pages();
        // a write spanning both pages must not touch the first page
        let err = write_mem(pid, base + 4094, &[1, 2, 3, 4]).unwrap_err();
        assert!(err.to_string().contains("not writable"), "{err}");
        assert_eq!(read_mem(pid, base + 4094, 2).unwrap(), [0, 0]);
        assert!(write_mem(pid, base + 4096, &[1]).is_err());
        assert_eq!(read_mem(pid, base + 4096, 1).unwrap(), [0]);

        unmap_pages(base);
        let err = write_mem(pid, base, &[1]).unwrap_err();
        assert!(err.to_string().contains("not mapped"), "{err}");
    }

    #[test]
    #[cfg(windows)]
    fn guard_pages_are_not_writable() {
        use windows_sys::Win32::System::Memory::*;
        let pid = std::process::id() as i32;
        let prot = PAGE_READWRITE | PAGE_GUARD;
        let p = unsafe { VirtualAlloc(std::ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, prot) };
        assert!(!p.is_null());
        let err = write_mem(pid, p as usize, &[1]).unwrap_err();
        assert!(err.to_string().contains("not writable"), "{err}");
        assert!(
            readable_maps(pid)
                .unwrap()
                .iter()
                .all(|r| r.start != p as usize)
        );
        unmap_pages(p as usize);
    }

    #[test]
    #[cfg(windows)]
    fn data_view_of_the_exe_is_not_part_of_its_module() {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::*;
        let pid = std::process::id() as i32;
        let exe = std::env::current_exe().unwrap();
        let file = File::open(&exe).unwrap();
        let null = std::ptr::null();
        let map = unsafe {
            CreateFileMappingW(
                file.as_raw_handle(),
                null,
                PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            )
        };
        assert!(!map.is_null());
        let view = unsafe { MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0) };
        let at = view.Value as usize;
        let mods = modules(pid).unwrap();
        unsafe { UnmapViewOfFile(view) };
        unsafe { CloseHandle(map) };
        assert_ne!(at, 0);
        assert!(
            module_offset(&mods, at).is_none(),
            "data view at {at:#x} labelled"
        );
        let name = exe.file_name().unwrap().to_str().unwrap();
        let md = find_module(&mods, name).unwrap();
        assert!((md.base..md.end).contains(&(PTR_DATA.as_ptr() as usize)));
    }

    #[test]
    fn unreadable_process_is_an_error_not_zero_results() {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
                return; // root can read pid 1
            }
        }
        // on Windows there is no pid 1 (ids are multiples of 4), which must fail the same way
        assert!(scan(1, 0.0, 1.0).is_err());
        assert!(filter(1, vec![(0x1000, 0.0)], Cond::Changed).is_err());
    }
}
