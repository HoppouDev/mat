//! Reads and writes another process's memory without attaching to it.
//!
//! Open a target with [`Process::open`] or [`Process::find`], then read, scan and resolve [`Expr`] pointer chains.
//! Writes only go to memory the target already has mapped writable.

use std::borrow::Cow;
use std::path::PathBuf;

use image::Image;

#[cfg(feature = "disasm")]
mod disasm;
mod dump;
mod error;
mod expr;
mod image;
mod inspect;
#[doc(hidden)]
pub mod next;
mod pattern;
mod pid;
mod procs;
mod progress;
mod ptrscan;
mod scan;
#[cfg(feature = "disasm")]
mod signature;
mod snapshot;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod sys;
#[cfg(windows)]
#[path = "windows.rs"]
mod sys;
#[cfg(test)]
mod tests;
mod value;

/// Addresses one Linux read batch covers.
// It is the kernel's `IOV_MAX`, the most iovecs one `process_vm_readv` call accepts.
pub(crate) const READ_BATCH: usize = 1024;

/// The smallest unit memory is mapped and protected in, on every supported platform.
pub(crate) const PAGE: usize = 0x1000;

/// Runs the README's Rust examples as doctests.
#[doc = include_str!("../../../README.md")]
#[cfg(doctest)]
pub struct ReadmeDoctests;

/// Re-exported for deriving `Pod` with `#[bytemuck(crate = "mat::bytemuck")]`.
pub use bytemuck;
#[cfg(feature = "disasm")]
pub use disasm::{Insn, MAX_INSN_LEN};
pub use dump::offset_to_addr;
pub use error::{Error, ParseError, Result};
pub use expr::{Expr, parse_number};
pub use inspect::Guess;
pub use pattern::Pattern;
pub use pid::Pid;
pub use procs::{ProcessInfo, processes};
pub use progress::Progress;
pub use ptrscan::PtrScanOptions;
pub use scan::{Runs, ScanOptions, Scope};
#[cfg(feature = "disasm")]
pub use signature::{CODE_SIG_LEN, CodeRef, REF_SIG_LEN, Resolve, Signature};
pub use snapshot::{SNAPSHOT_LIST_MAX, snapshot_cands, snapshot_len};
pub use value::{Cand, Cond, Value, ValueType};

/// One mapped region.
///
/// Guard pages count as neither readable nor writable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    /// The first address.
    pub start: usize,
    /// The address one past the last.
    pub end: usize,
    /// Whether the pages can be read.
    pub readable: bool,
    /// Whether the pages can be written.
    pub writable: bool,
    /// Whether the pages can run code.
    pub executable: bool,
    /// Whether the mapping is shared with other processes or a file, so writes reach them too.
    pub shared: bool,
    /// The mapped file, which only modules have, by the name it had when it was mapped.
    pub path: Option<PathBuf>,
    /// The path, or a kind such as `Heap` on Linux.
    pub name: String,
}

impl Region {
    /// Returns the permissions as `rwx`, with `-` for each one missing.
    pub fn perms(&self) -> String {
        let flag = |on, c| if on { c } else { '-' };
        [
            flag(self.readable, 'r'),
            flag(self.writable, 'w'),
            flag(self.executable, 'x'),
        ]
        .into_iter()
        .collect()
    }
}

/// A loaded ELF or PE image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// The mapped file.
    pub path: PathBuf,
    /// The address of its header, which offsets count from.
    pub base: usize,
    /// The address one past its image, sized from its own header, or past the mapping of a file that is only mapped as data.
    pub end: usize,
}

impl Module {
    /// Returns the file name, borrowed from the path unless it isn't valid UTF-8.
    pub fn name(&self) -> Cow<'_, str> {
        match self.path.to_string_lossy() {
            Cow::Borrowed(s) => Cow::Borrowed(base_name(s)),
            Cow::Owned(s) => Cow::Owned(base_name(&s).to_owned()),
        }
    }
}

/// Returns the last component of a path in either separator style.
// Both styles count because Windows paths show up under Wine.
fn base_name(s: &str) -> &str {
    s.rsplit(['/', '\\']).next().unwrap_or_default()
}

fn file_name(path: &std::path::Path) -> String {
    base_name(&path.to_string_lossy()).to_owned()
}

/// Formats an address as `0x` hex.
pub fn hex(addr: usize) -> String {
    format!("{addr:#x}")
}

/// Returns `len` zeros, or an error when they do not fit in memory.
fn zeroed(len: usize) -> Result<Vec<u8>> {
    // Tried first, because an allocation that fails ends the program.
    Vec::<u8>::new()
        .try_reserve_exact(len)
        .map_err(|_| Error::Invalid(format!("{len} bytes do not fit in memory")))?;
    Ok(vec![0; len])
}

/// Returns whether `len` bytes at `addr` lie within one page and are not empty.
fn within_one_page(addr: usize, len: usize) -> bool {
    len != 0
        && addr
            .checked_add(len - 1)
            .is_some_and(|last| addr / PAGE == last / PAGE)
}

/// Fails unless a write at `addr` wrote all `want` bytes.
fn all_written(addr: usize, done: usize, want: usize) -> Result<()> {
    if done != want {
        return Err(Error::ShortWrite { addr, done, want });
    }
    Ok(())
}

/// Decodes a native-endian pointer from a 4 or 8 byte slot.
pub(crate) fn decode_ptr(slot: &[u8]) -> usize {
    match slot.len() {
        4 => bytemuck::pod_read_unaligned::<u32>(slot) as usize,
        _ => bytemuck::pod_read_unaligned::<u64>(slot) as usize,
    }
}

/// Returns the module containing `addr`, and the offset into it.
pub fn module_offset(mods: &[Module], addr: usize) -> Option<(&Module, usize)> {
    let md = mods.iter().find(|md| (md.base..md.end).contains(&addr))?;
    Some((md, addr - md.base))
}

/// Returns `addr` as `module+0x10` when it lies in a module.
///
/// The label is an [`Expr`], so a name such as `my module.dll` is quoted.
pub fn module_label(mods: &[Module], addr: usize) -> Option<String> {
    let (md, off) = module_offset(mods, addr)?;
    Some(format!("{}+{off:#x}", Expr::Module(md.name().into_owned())))
}

/// Returns the one module named `name`, ignoring case.
///
/// # Errors
///
/// Returns [`Error::NoModule`] or [`Error::AmbiguousModule`] unless exactly one module has that name.
pub fn find_module<'a>(mods: &'a [Module], name: &str) -> Result<&'a Module> {
    let matching: Vec<&Module> = mods
        .iter()
        .filter(|md| md.name().eq_ignore_ascii_case(name))
        .collect();
    match matching.as_slice() {
        [md] => Ok(md),
        [] => Err(Error::NoModule(name.to_owned())),
        _ => Err(Error::AmbiguousModule {
            name: name.to_owned(),
            count: matching.len(),
        }),
    }
}

/// Where an [`Expr`] led.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolved {
    /// Every address a `[x]` read a pointer from, in order.
    pub reads: Vec<usize>,
    /// The final address.
    pub addr: usize,
}

/// A target process.
///
/// No OS handle stays open between calls.
#[derive(Clone, Debug)]
pub struct Process {
    pid: Pid,
    ptr_size: usize,
    start: Option<u64>,
    /// The main program's file.
    program: Option<PathBuf>,
}

impl Process {
    /// Opens `pid` and detects its pointer width from the main executable.
    ///
    /// A process whose regions can be listed but not read still opens, and reading it then fails with [`Error::Denied`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn open(pid: Pid) -> Result<Self> {
        let mut p = Process {
            pid,
            ptr_size: size_of::<usize>(),
            start: sys::start_time(pid),
            program: None,
        };
        let regions = p.regions()?;
        // Listing regions needs less permission than reading, so `mat maps` works without it.
        if let Ok(Some((r, image))) = p.main_image(&regions) {
            p.ptr_size = image.ptr_size.unwrap_or(p.ptr_size);
            p.program.clone_from(&r.path);
        }
        Ok(p)
    }

    /// Opens the one process named `name`, ignoring case.
    ///
    /// Linux matches comm, exe and `argv[0]`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoProcess`] or [`Error::AmbiguousProcess`] unless exactly one process has that name.
    pub fn find(name: &str) -> Result<Self> {
        match procs::find_pids(name)?.as_slice() {
            [pid] => Process::open(*pid),
            [] => Err(Error::NoProcess(name.to_owned())),
            pids => Err(Error::AmbiguousProcess {
                name: name.to_owned(),
                pids: pids.to_vec(),
            }),
        }
    }

    /// Returns the process's names and arguments, as [`processes`] lists them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] on Windows, or [`Error::Gone`] when the process exited.
    pub fn info(&self) -> Result<ProcessInfo> {
        sys::process_info(self.pid)
    }

    /// Overrides the detected pointer width with `n` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] unless `n` is 4 or 8.
    pub fn with_ptr_size(mut self, n: usize) -> Result<Self> {
        if n != 4 && n != 8 {
            return Err(Error::Invalid(format!(
                "pointer size must be 4 or 8, not {n}"
            )));
        }
        self.ptr_size = n;
        Ok(self)
    }

    /// Returns the process id.
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// Returns when this run started, to tell a reused pid apart.
    ///
    /// It is `None` where the platform can't tell.
    pub fn start_time(&self) -> Option<u64> {
        self.start
    }

    /// Returns whether this is the run that started at `start`, which holds when either time is unknown.
    ///
    /// A different start time means a new process reused the pid.
    pub fn is_run_started_at(&self, start: Option<u64>) -> bool {
        self.start.zip(start).is_none_or(|(now, then)| now == then)
    }

    /// Returns whether `other` is the same run of the same process, opened at another time.
    ///
    /// Where start times are unknown, as on Windows, the program's file decides, so another program with the pid is told apart but not a new run of the same one.
    pub fn is_same_run_as(&self, other: &Process) -> bool {
        self.pid == other.pid
            && match (self.start, other.start) {
                (Some(a), Some(b)) => a == b,
                _ => self.program == other.program,
            }
    }

    /// Returns whether the pid still belongs to the run that was opened, which holds where the platform can't tell.
    ///
    /// Reads and writes don't check this, so a program that keeps a `Process` for long asks before it writes.
    pub fn is_same_run(&self) -> bool {
        self.is_run_started_at(sys::start_time(self.pid))
    }

    /// Returns the pointer width in bytes.
    pub fn ptr_size(&self) -> usize {
        self.ptr_size
    }

    /// Returns the region with the main program's header and what the header says, without reading every module's.
    fn main_image<'a>(&self, regions: &'a [Region]) -> Result<Option<(&'a Region, Image)>> {
        let name = |r: &Region| r.path.as_deref().map(file_name);
        for r in regions {
            // A runtime such as Mono maps a program's file only as data, and the program runs as wide as the runtime.
            if name(r).is_some_and(|n| n.to_ascii_lowercase().ends_with(".exe"))
                && let Some(image) = image::at(self, regions, r)?
                && image.is_loaded
            {
                return Ok(Some((r, image)));
            }
        }
        let exe = sys::exe_name(self.pid);
        let Some(r) = regions.iter().find(|r| exe.is_some() && name(r) == exe) else {
            return Ok(None);
        };
        Ok(image::at(self, regions, r)?.map(|image| (r, image)))
    }

    /// Returns every mapped region.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn regions(&self) -> Result<Vec<Region>> {
        sys::regions(self.pid)
    }

    /// Returns the readable regions.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn readable_regions(&self) -> Result<Vec<Region>> {
        Ok(self.regions()?.into_iter().filter(|r| r.readable).collect())
    }

    /// Reads up to `len` bytes.
    ///
    /// The result is short if the range runs into unmapped memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] when the first byte is unreadable, [`Error::Invalid`] for more bytes than fit in memory, or a fatal error when the process is out of reach.
    pub fn read_bytes(&self, addr: usize, len: usize) -> Result<Vec<u8>> {
        let mut buf = zeroed(len)?;
        let n = sys::read(self.pid, addr, &mut buf).map_err(|e| self.os_error(addr, e))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads any `Pod` type at `addr`, aligned or not.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] or [`Error::ShortRead`] unless all of it is readable.
    pub fn read<T: bytemuck::AnyBitPattern>(&self, addr: usize) -> Result<T> {
        let want = size_of::<T>();
        let buf = self.read_bytes(addr, want)?;
        if buf.len() != want {
            return Err(Error::ShortRead {
                addr,
                got: buf.len(),
                want,
            });
        }
        Ok(bytemuck::pod_read_unaligned(&buf))
    }

    /// Reads a pointer as wide as the target's.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] or [`Error::ShortRead`] unless all of it is readable.
    pub fn read_ptr(&self, addr: usize) -> Result<usize> {
        Ok(match self.ptr_size {
            4 => self.read::<u32>(addr)? as usize,
            _ => self.read::<u64>(addr)? as usize,
        })
    }

    /// Reads one value of `ty` at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] or [`Error::ShortRead`] unless all of it is readable.
    pub fn read_value(&self, addr: usize, ty: ValueType) -> Result<Value> {
        let buf = self.read_bytes(addr, ty.size())?;
        if buf.len() < ty.size() {
            return Err(Error::ShortRead {
                addr,
                got: buf.len(),
                want: ty.size(),
            });
        }
        Ok(ty.decode(&buf))
    }

    /// Reads `count` consecutive values of `ty` at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unreadable`] or [`Error::ShortRead`] unless all of them are readable.
    pub fn read_array(&self, addr: usize, ty: ValueType, count: usize) -> Result<Vec<Value>> {
        let want = ty.size().saturating_mul(count);
        let buf = self.read_bytes(addr, want)?;
        if buf.len() < want {
            return Err(Error::ShortRead {
                addr,
                got: buf.len(),
                want,
            });
        }
        Ok(buf.chunks_exact(ty.size()).map(|b| ty.decode(b)).collect())
    }

    /// Returns the value of `ty` at each of `addrs`, `None` where unreadable.
    ///
    /// Linux makes one syscall per 1024 addresses.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn read_values(&self, addrs: &[usize], ty: ValueType) -> Result<Vec<Option<Value>>> {
        let mut out = Vec::with_capacity(addrs.len());
        self.read_each(addrs, ty.size(), |_, b| out.push(b.map(|b| ty.decode(b))))?;
        Ok(out)
    }

    /// Passes each index of `addrs` with the `size` bytes there, `None` where unreadable.
    pub(crate) fn read_each(
        &self,
        addrs: &[usize],
        size: usize,
        mut f: impl FnMut(usize, Option<&[u8]>),
    ) -> Result<()> {
        let mut buf = vec![0u8; addrs.len().min(READ_BATCH) * size];
        let mut done = 0;
        while done < addrs.len() {
            let batch = &addrs[done..addrs.len().min(done + READ_BATCH)];
            let bytes = &mut buf[..batch.len() * size];
            let n = match sys::read_batch(self.pid, batch, size, bytes) {
                Ok(n) => n,
                Err(e) => match Error::from_os(self.pid, batch[0], e) {
                    e if e.is_fatal() => return Err(e),
                    // The first address is unreadable.
                    _ => 0,
                },
            };
            // A partial read can split one element at a page boundary, so a partly read one counts as unreadable.
            let ok = n / size;
            for (i, b) in bytes[..ok * size].chunks_exact(size).enumerate() {
                f(done + i, Some(b));
            }
            if ok < batch.len() {
                f(done + ok, None);
            }
            done += (ok + 1).min(batch.len());
        }
        Ok(())
    }

    /// Writes `data` at `addr` only if the whole range is already mapped writable.
    ///
    /// A check of the target's regions means nothing is half-written and no page protection changes.
    /// On Linux a write within one page skips that check, because `process_vm_writev` refuses a page that is not writable and one page cannot be half-written, and the check then runs only to explain a failure.
    /// Nothing checks that the pid still belongs to the same run, so call [`Process::is_same_run`] first when `self` was opened long ago.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotWritable`] or [`Error::NotMapped`] when part of the range is not writable, and [`Error::ShortWrite`] when the target unmapped it meanwhile.
    /// Returns [`Error::Overflow`] when the range runs past the address space, and [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn write_bytes(&self, addr: usize, data: &[u8]) -> Result<()> {
        // Windows hard rule 1 requires the check before every write, so only Linux takes the fast path.
        if cfg!(target_os = "linux") && within_one_page(addr, data.len()) {
            return match sys::write(self.pid, addr, data) {
                Ok(done) => all_written(addr, done, data.len()),
                Err(e) => match self.os_error(addr, e) {
                    fatal if fatal.is_fatal() => Err(fatal),
                    refused => {
                        self.check_writable(addr, data.len())?;
                        // The range became writable after the write failed, so report the failure itself.
                        Err(refused)
                    }
                },
            };
        }
        self.check_writable(addr, data.len())?;
        let done = sys::write(self.pid, addr, data).map_err(|e| self.os_error(addr, e))?;
        all_written(addr, done, data.len())
    }

    /// Fails unless the whole range is already mapped writable.
    fn check_writable(&self, addr: usize, len: usize) -> Result<()> {
        self.check_range(addr, len, |r| match r.writable {
            true => Ok(()),
            false => Err(Error::NotWritable {
                start: r.start,
                end: r.end,
            }),
        })
    }

    /// Writes `data` at `addr` even where the pages are read-only, such as a module's code.
    ///
    /// The write goes through `/proc/<pid>/mem`, where the kernel forces it into each page without changing its protection.
    /// In a private mapping the kernel gives the target its own copy of each page written, so a module's file stays untouched.
    /// The target keeps running meanwhile, so patch whole instructions and expect the target to run them while they change.
    /// Use [`Process::write_bytes`] for data, which refuses read-only memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Shared`] for a shared mapping, whose writes could reach a file or another process, [`Error::Inaccessible`] for a guard page, [`Error::NotMapped`] for a gap in the range, and [`Error::ShortWrite`] when the target unmapped it meanwhile.
    /// Returns [`Error::NotWritable`] when the kernel refuses the forced write, as it does when booted with `proc_mem.force_override=never`.
    /// Returns [`Error::Overflow`] when the range runs past the address space, and [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    /// Returns [`Error::Unsupported`] on Windows, whose hard rules do not allow this write.
    pub fn patch_bytes(&self, addr: usize, data: &[u8]) -> Result<()> {
        self.check_range(addr, data.len(), |r| {
            let (start, end) = (r.start, r.end);
            if r.shared {
                return Err(Error::Shared { start, end });
            }
            if !r.readable && !r.writable {
                return Err(Error::Inaccessible { start, end });
            }
            Ok(())
        })?;
        // shortcut: the target can remap the range between this check and the write, which only stopping it would close, and hard rule 2 forbids that.
        let done = sys::patch(self.pid, addr, data)?;
        all_written(addr, done, data.len())
    }

    /// Fails unless every region under `len` bytes at `addr` passes `check` and no gap breaks the range.
    fn check_range(
        &self,
        addr: usize,
        len: usize,
        check: impl Fn(&Region) -> Result<()>,
    ) -> Result<()> {
        let end = addr
            .checked_add(len)
            .ok_or_else(|| Error::Overflow(format!("{addr:#x} + {len} bytes")))?;
        let mut covered = addr;
        for r in sys::regions_in(self.pid, addr, end)? {
            if r.start <= covered && covered < r.end {
                check(&r)?;
                covered = r.end;
            }
            if covered >= end {
                break;
            }
        }
        if covered < end && len != 0 {
            return Err(Error::NotMapped { addr: covered });
        }
        Ok(())
    }

    /// Writes any `Pod` value with [`Process::write_bytes`].
    ///
    /// # Errors
    ///
    /// Fails as [`Process::write_bytes`] does.
    pub fn write<T: bytemuck::NoUninit>(&self, addr: usize, value: &T) -> Result<()> {
        self.write_bytes(addr, bytemuck::bytes_of(value))
    }

    /// Returns the ELF and PE images by address, sized from their own headers.
    ///
    /// A file that is loaded and also mapped as data counts once, where it is loaded.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn modules(&self) -> Result<Vec<Module>> {
        self.modules_in(&self.regions()?)
    }

    /// Returns the images in `regions`, as [`Process::modules`] does.
    fn modules_in(&self, regions: &[Region]) -> Result<Vec<Module>> {
        // One module per path, and whether it is loaded.
        let mut found: Vec<(Module, bool)> = Vec::new();
        for r in regions {
            let Some(path) = &r.path else { continue };
            let known = found.iter_mut().find(|(md, _)| md.path == *path);
            // Managed runtimes map the header a second time inside the loaded image.
            if matches!(known, Some((_, true))) {
                continue;
            }
            let Some(image) = image::at(self, regions, r)? else {
                continue;
            };
            let md = Module {
                path: path.clone(),
                base: r.start,
                end: image.end,
            };
            match known {
                Some(copy) if image.is_loaded => *copy = (md, true),
                Some(_) => {}
                None => found.push((md, image.is_loaded)),
            }
        }
        let mut mods: Vec<Module> = found.into_iter().map(|(md, _)| md).collect();
        mods.sort_by_key(|md| md.base);
        Ok(mods)
    }

    /// Evaluates `expr` and returns every address it read a pointer from, then the result.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoModule`], [`Error::Overflow`] or a read error when a step fails.
    pub fn resolve(&self, expr: &Expr) -> Result<Resolved> {
        let mods = if expr.uses_modules() {
            self.modules()?
        } else {
            Vec::new()
        };
        self.resolve_with(&mods, expr)
    }

    /// Evaluates `expr` as [`Process::resolve`] does, with a module list loaded once.
    ///
    /// # Errors
    ///
    /// Fails as [`Process::resolve`] does.
    pub fn resolve_with(&self, mods: &[Module], expr: &Expr) -> Result<Resolved> {
        let mut reads = Vec::new();
        let addr = expr.eval(self, mods, &mut reads)?;
        Ok(Resolved { reads, addr })
    }

    /// Evaluates `expr` as [`Process::resolve_with`] does, loading `mods` when it is empty.
    ///
    /// It reloads `mods` once when a module is missing, so a module loaded later is found.
    ///
    /// # Errors
    ///
    /// Fails as [`Process::resolve`] does.
    pub fn resolve_cached(&self, mods: &mut Vec<Module>, expr: &Expr) -> Result<Resolved> {
        let fresh = mods.is_empty() && expr.uses_modules();
        if fresh {
            *mods = self.modules()?;
        }
        match self.resolve_with(mods, expr) {
            Err(Error::NoModule(_)) if !fresh => {
                *mods = self.modules()?;
                self.resolve_with(mods, expr)
            }
            r => r,
        }
    }

    /// Returns the `chains` that lead to `target` now, in their order.
    ///
    /// A chain with a missing module or an unreadable pointer leads nowhere.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Denied`] or [`Error::Gone`] when the process is out of reach, which says nothing about the chains.
    pub fn verify_chains(&self, chains: &[Expr], target: usize) -> Result<Vec<Expr>> {
        let mods = match chains.iter().any(Expr::uses_modules) {
            true => self.modules()?,
            false => Vec::new(),
        };
        let mut kept = Vec::new();
        for chain in chains {
            match self.resolve_with(&mods, chain) {
                Ok(to) if to.addr == target => kept.push(chain.clone()),
                Err(e) if e.is_fatal() => return Err(e),
                _ => {}
            }
        }
        Ok(kept)
    }

    fn os_error(&self, addr: usize, e: std::io::Error) -> Error {
        Error::from_os(self.pid, addr, e)
    }
}
