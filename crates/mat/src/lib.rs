//! Read and write another process's memory without attaching to it. Open a target with [`Process::open`] or [`Process::find`], then read, scan and resolve [`Expr`] pointer chains. Writes only go to memory the target already has mapped writable.

use std::borrow::Cow;
use std::path::PathBuf;

#[cfg(feature = "disasm")]
mod disasm;
mod dump;
mod error;
mod expr;
mod image;
mod inspect;
mod pattern;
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

/// Re-exported for deriving `Pod` with `#[bytemuck(crate = "mat::bytemuck")]`.
pub use bytemuck;
#[cfg(feature = "disasm")]
pub use disasm::Insn;
pub use dump::offset_to_addr;
pub use error::{Error, Result};
pub use expr::Expr;
pub use inspect::Guess;
pub use pattern::Pattern;
pub use procs::{ProcessInfo, processes};
pub use progress::Progress;
pub use ptrscan::PtrScanOptions;
pub use scan::{Runs, ScanOptions, Scope};
#[cfg(feature = "disasm")]
pub use signature::{CODE_SIG_LEN, CodeRef, REF_SIG_LEN, Resolve, Signature};
pub use snapshot::{snapshot_cands, snapshot_len};
pub use value::{Cand, Cond, Value, ValueType};

/// One mapped region. Guard pages count as neither readable nor writable.
#[derive(Clone, Debug)]
pub struct Region {
    pub start: usize,
    pub end: usize,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    /// The mapped file. Only these can be modules.
    pub path: Option<PathBuf>,
    /// The path, or a kind such as `Heap` on Linux.
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Module {
    pub path: PathBuf,
    pub base: usize,
    pub end: usize,
}

impl Module {
    /// The file name, borrowed from the path unless it isn't valid UTF-8.
    pub fn name(&self) -> Cow<'_, str> {
        match self.path.to_string_lossy() {
            Cow::Borrowed(s) => Cow::Borrowed(base_name(s)),
            Cow::Owned(s) => Cow::Owned(base_name(&s).to_owned()),
        }
    }
}

/// The last component of a path in either separator style, since Windows paths show up under Wine.
fn base_name(s: &str) -> &str {
    s.rsplit(['/', '\\']).next().unwrap_or_default()
}

fn file_name(path: &std::path::Path) -> String {
    base_name(&path.to_string_lossy()).to_owned()
}

/// The module containing `addr`, and the offset into it.
pub fn module_offset(mods: &[Module], addr: usize) -> Option<(&Module, usize)> {
    let md = mods.iter().find(|md| (md.base..md.end).contains(&addr))?;
    Some((md, addr - md.base))
}

/// `addr` as `module+0x10` when it lies in a module.
pub fn module_label(mods: &[Module], addr: usize) -> Option<String> {
    let (md, off) = module_offset(mods, addr)?;
    Some(format!("{}+{off:#x}", md.name()))
}

/// The one module named `name`, ignoring case.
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

/// A target process. No OS handle stays open between calls.
#[derive(Clone, Debug)]
pub struct Process {
    pid: i32,
    ptr_size: usize,
    start: Option<u64>,
}

impl Process {
    /// Opens `pid` and detects its pointer width from the main executable.
    pub fn open(pid: i32) -> Result<Self> {
        let mut p = Process {
            pid,
            ptr_size: size_of::<usize>(),
            start: sys::start_time(pid),
        };
        let regions = p.regions()?;
        if let Some(n) = p.detect_ptr_size(&regions) {
            p.ptr_size = n;
        }
        Ok(p)
    }

    /// Opens the one process named `name`, ignoring case. Linux matches comm, exe and `argv[0]`.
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

    pub fn with_ptr_size(mut self, n: usize) -> Result<Self> {
        if n != 4 && n != 8 {
            return Err(Error::Invalid(format!(
                "pointer size must be 4 or 8, not {n}"
            )));
        }
        self.ptr_size = n;
        Ok(self)
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// When this run started, to tell a reused pid apart. `None` where the platform can't tell.
    pub fn start_time(&self) -> Option<u64> {
        self.start
    }

    pub fn ptr_size(&self) -> usize {
        self.ptr_size
    }

    /// Reads only the main executable's header, not every module's.
    fn detect_ptr_size(&self, regions: &[Region]) -> Option<usize> {
        let name = |r: &Region| r.path.as_deref().map(file_name);
        let exe = regions
            .iter()
            .filter(|r| name(r).is_some_and(|n| n.to_ascii_lowercase().ends_with(".exe")))
            .find_map(|r| image::pe_ptr_size(self, r.start));
        exe.or_else(|| {
            let exe = sys::exe_name(self.pid)?;
            let r = regions
                .iter()
                .find(|r| name(r).as_deref() == Some(exe.as_str()))?;
            image::elf_ptr_size(self, r.start)
        })
    }

    pub fn regions(&self) -> Result<Vec<Region>> {
        sys::regions(self.pid)
    }

    pub fn readable_regions(&self) -> Result<Vec<Region>> {
        Ok(self.regions()?.into_iter().filter(|r| r.readable).collect())
    }

    /// Reads up to `len` bytes. The result is short if the range runs into unmapped memory.
    pub fn read_bytes(&self, addr: usize, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let n = sys::read(self.pid, addr, &mut buf).map_err(|e| self.os_error(addr, e))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads any `Pod` type at `addr`, aligned or not. Fails unless all of it is readable.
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

    pub fn read_ptr(&self, addr: usize) -> Result<usize> {
        Ok(match self.ptr_size {
            4 => self.read::<u32>(addr)? as usize,
            _ => self.read::<u64>(addr)? as usize,
        })
    }

    /// The value of `ty` at each of `addrs`, `None` where unreadable. One syscall per 1024 addresses on Linux. Only fatal errors fail.
    pub fn read_values(&self, addrs: &[usize], ty: ValueType) -> Result<Vec<Option<Value>>> {
        let mut out = Vec::with_capacity(addrs.len());
        self.read_each(addrs, ty.size(), |_, b| out.push(b.map(|b| ty.decode(b))))?;
        Ok(out)
    }

    /// Reads `size` bytes at each of `addrs` in order and passes each index with its bytes, `None` where unreadable. One syscall per 1024 addresses on Linux. Only fatal errors fail.
    pub(crate) fn read_each(
        &self,
        addrs: &[usize],
        size: usize,
        mut f: impl FnMut(usize, Option<&[u8]>),
    ) -> Result<()> {
        const BATCH: usize = 1024;
        let mut buf = vec![0u8; addrs.len().min(BATCH) * size];
        let mut done = 0;
        while done < addrs.len() {
            let batch = &addrs[done..addrs.len().min(done + BATCH)];
            let bytes = &mut buf[..batch.len() * size];
            let n = match sys::read_batch(self.pid, batch, size, bytes) {
                Ok(n) => n,
                Err(e) => match Error::from_os(self.pid, batch[0], e) {
                    e if e.is_fatal() => return Err(e),
                    _ => 0, // the first address is unreadable
                },
            };
            // a partial read can split one element at a page boundary, so a partly read one counts as unreadable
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

    /// Writes `data` at `addr` only if the whole range is already mapped writable, so nothing is half-written and no page protection changes.
    pub fn write_bytes(&self, addr: usize, data: &[u8]) -> Result<()> {
        let end = addr
            .checked_add(data.len())
            .ok_or_else(|| Error::Overflow(format!("{addr:#x} + {} bytes", data.len())))?;
        let mut covered = addr;
        for r in sys::regions_in(self.pid, addr, end)? {
            if r.start <= covered && covered < r.end {
                if !r.writable {
                    return Err(Error::NotWritable {
                        start: r.start,
                        end: r.end,
                    });
                }
                covered = r.end;
            }
            if covered >= end {
                break;
            }
        }
        if covered < end && !data.is_empty() {
            return Err(Error::NotMapped { addr: covered });
        }
        let done = sys::write(self.pid, addr, data).map_err(|e| self.os_error(addr, e))?;
        if done != data.len() {
            return Err(Error::ShortWrite {
                addr,
                done,
                want: data.len(),
            });
        }
        Ok(())
    }

    /// [`Process::write_bytes`] for any `Pod` value.
    pub fn write<T: bytemuck::NoUninit>(&self, addr: usize, value: &T) -> Result<()> {
        self.write_bytes(addr, bytemuck::bytes_of(value))
    }

    /// Loaded ELF and PE images, sized from their own headers.
    pub fn modules(&self) -> Result<Vec<Module>> {
        let mut mods: Vec<Module> = Vec::new();
        for r in self.regions()? {
            if let Some(path) = r.path {
                match mods.iter_mut().find(|md| md.path == path) {
                    Some(md) => md.end = md.end.max(r.end),
                    None => mods.push(Module {
                        path,
                        base: r.start,
                        end: r.end,
                    }),
                }
            }
        }
        // data files (fonts, Wine memfds) can be mapped far apart and would span heap
        mods.retain_mut(|md| {
            if let Some(size) = image::pe_image_size(self, md.base) {
                md.end = md.base + size;
                return true;
            }
            if !image::is_elf(self, md.base) {
                return false;
            }
            if let Some(end) = image::elf_image_end(self, md.base) {
                md.end = end;
            }
            true
        });
        Ok(mods)
    }

    /// Evaluates `expr`. Returns every dereferenced address, then the result.
    pub fn resolve(&self, expr: &Expr) -> Result<Vec<usize>> {
        let mods = if expr.uses_modules() {
            self.modules()?
        } else {
            Vec::new()
        };
        self.resolve_with(&mods, expr)
    }

    /// [`Process::resolve`] with a module list loaded once.
    pub fn resolve_with(&self, mods: &[Module], expr: &Expr) -> Result<Vec<usize>> {
        let mut path = Vec::new();
        let addr = expr.eval(self, mods, &mut path)?;
        path.push(addr);
        Ok(path)
    }

    /// [`Process::resolve_with`] that loads `mods` when it is empty and reloads it once when a module is missing, so a module loaded later is found.
    pub fn resolve_cached(&self, mods: &mut Vec<Module>, expr: &Expr) -> Result<Vec<usize>> {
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

    fn os_error(&self, addr: usize, e: std::io::Error) -> Error {
        Error::from_os(self.pid, addr, e)
    }
}
