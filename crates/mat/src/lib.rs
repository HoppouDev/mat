//! mat: read another process's memory without attaching (no ptrace stop, no debugger).
//!
//! Open a target with [`Process::open`] (or [`Process::find`] by name), then read, scan, and
//! resolve [`Expr`] pointer chains through it. On Linux memory is read with `process_vm_readv`,
//! written with `process_vm_writev`, and region info comes from `/proc/<pid>/maps`; on Windows the
//! same roles go to `ReadProcessMemory`, `WriteProcessMemory` and `VirtualQueryEx`. Writes happen
//! only in [`Process::write_bytes`] and [`Process::write`]. Nothing here stops, signals, or traces
//! the target, and writes only go to memory the target already has mapped writable.

use std::path::PathBuf;

mod dump;
mod error;
mod expr;
mod image;
mod pattern;
mod ptrscan;
mod scan;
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

/// Re-exported so users can derive `Pod`/`Zeroable` for [`Process::read`]/[`Process::write`]
/// without their own dependency: add `#[bytemuck(crate = "mat::bytemuck")]` next to the derive.
pub use bytemuck;
pub use dump::offset_to_addr;
pub use error::{Error, Result};
pub use expr::Expr;
pub use pattern::Pattern;
pub use ptrscan::PtrScanOptions;
pub use scan::{ScanOptions, Scope};
pub use snapshot::{snapshot_cands, snapshot_len};
pub use value::{Cand, Cond, Value, ValueType};

/// One mapped region of the target: `/proc/<pid>/maps` on Linux, a committed `VirtualQueryEx`
/// region on Windows (guard pages count as neither readable nor writable).
#[derive(Clone, Debug)]
pub struct Region {
    pub start: usize,
    pub end: usize,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    /// The mapped file, if any; only these can be modules.
    pub path: Option<PathBuf>,
    /// For display: the path, or a kind such as `Heap`/`Stack` on Linux.
    pub name: String,
}

/// A loaded executable or library: its file name and the address range of its image.
#[derive(Clone, Debug)]
pub struct Module {
    pub path: PathBuf,
    pub base: usize,
    pub end: usize,
}

impl Module {
    pub fn name(&self) -> String {
        // file_name splits on '/' only off Windows; Windows paths can show up under Wine
        let s = self.path.to_string_lossy();
        s.rsplit(['/', '\\']).next().unwrap_or_default().to_owned()
    }
}

/// The module whose image contains `addr`, and `addr`'s offset from its base.
pub fn module_offset(mods: &[Module], addr: usize) -> Option<(&Module, usize)> {
    let md = mods.iter().find(|md| (md.base..md.end).contains(&addr))?;
    Some((md, addr - md.base))
}

/// The one module whose file name is `name` (case-insensitive, as on Windows).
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

/// A target process. Holds only plain values (no OS handle stays open between calls).
#[derive(Clone, Debug)]
pub struct Process {
    pid: i32,
    ptr_size: usize,
    start: Option<u64>,
}

impl Process {
    /// Opens `pid`, checking that its memory map is readable, and detects its pointer width from
    /// its main executable (a 32-bit Windows program under Wine has 4-byte pointers).
    pub fn open(pid: i32) -> Result<Self> {
        let mut p = Process {
            pid,
            ptr_size: size_of::<usize>(),
            start: sys::start_time(pid),
        };
        let mods = p.modules()?;
        if let Some(n) = p.detect_ptr_size(&mods) {
            p.ptr_size = n;
        }
        Ok(p)
    }

    /// Opens the one process whose name is `name` (case-insensitive). Linux matches the command
    /// name, the executable's file name and `argv[0]`'s file name.
    pub fn find(name: &str) -> Result<Self> {
        match sys::find_pids(name)?.as_slice() {
            [pid] => Process::open(*pid),
            [] => Err(Error::NoProcess(name.to_owned())),
            pids => Err(Error::AmbiguousProcess {
                name: name.to_owned(),
                pids: pids.to_vec(),
            }),
        }
    }

    /// Overrides the detected pointer width (4 or 8 bytes).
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

    /// When this run of the process started (Linux: clock ticks since boot), so a saved pid can
    /// be told apart from a new process that reused it. `None` where the platform can't tell.
    pub fn start_time(&self) -> Option<u64> {
        self.start
    }

    /// Bytes per pointer in the target.
    pub fn ptr_size(&self) -> usize {
        self.ptr_size
    }

    fn detect_ptr_size(&self, mods: &[Module]) -> Option<usize> {
        let exe = mods
            .iter()
            .filter(|m| m.name().to_ascii_lowercase().ends_with(".exe"))
            .find_map(|m| image::pe_ptr_size(self, m.base));
        exe.or_else(|| {
            let name = sys::exe_name(self.pid)?;
            let md = mods.iter().find(|m| m.name() == name)?;
            image::elf_ptr_size(self, md.base)
        })
    }

    /// Every mapped region, readable or not.
    pub fn regions(&self) -> Result<Vec<Region>> {
        sys::regions(self.pid)
    }

    pub fn readable_regions(&self) -> Result<Vec<Region>> {
        Ok(self.regions()?.into_iter().filter(|r| r.readable).collect())
    }

    /// Reads up to `len` bytes; the result is short if the range runs into unmapped memory.
    pub fn read_bytes(&self, addr: usize, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let n = sys::read(self.pid, addr, &mut buf).map_err(|e| self.os_error(addr, e))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads a `T` at `addr`: any integer or float, an array of them, or a `#[repr(C)]` struct
    /// with `#[derive(Pod, Zeroable)]` (the derive rejects padding and fields not valid for every
    /// byte pattern). Errors unless all `size_of::<T>()` bytes are readable. `addr` need not be
    /// aligned.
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

    /// Reads a pointer as wide as the target's pointers.
    pub fn read_ptr(&self, addr: usize) -> Result<usize> {
        Ok(match self.ptr_size {
            4 => self.read::<u32>(addr)? as usize,
            _ => self.read::<u64>(addr)? as usize,
        })
    }

    /// Writes `data` at `addr` (`process_vm_writev` on Linux, `WriteProcessMemory` on Windows).
    ///
    /// The whole range must already be mapped writable in the target (checked against
    /// `/proc/<pid>/maps` or `VirtualQueryEx` first), so a bad address fails before any byte
    /// changes instead of leaving a half-written value, and no page protection is ever changed.
    /// The target is not stopped or notified.
    pub fn write_bytes(&self, addr: usize, data: &[u8]) -> Result<()> {
        let end = addr
            .checked_add(data.len())
            .ok_or_else(|| Error::Overflow(format!("{addr:#x} + {} bytes", data.len())))?;
        let mut covered = addr;
        for r in self.regions()? {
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

    /// Writes `value`'s bytes at `addr` through [`Process::write_bytes`] (same checks). `T` is
    /// any type [`Process::read`] accepts.
    pub fn write<T: bytemuck::NoUninit>(&self, addr: usize, value: &T) -> Result<()> {
        self.write_bytes(addr, bytemuck::bytes_of(value))
    }

    /// Loaded executables and libraries. Only mapped files with an ELF or PE header count; the
    /// range comes from the image's own header, never from neighbouring anonymous mappings (they
    /// could be heap).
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
        // mapped data files (fonts, Wine memfds) can be mapped many times far apart, which would
        // stretch one "module" over heap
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

    /// Evaluates `expr`; returns every address that was dereferenced, then the result.
    pub fn resolve(&self, expr: &Expr) -> Result<Vec<usize>> {
        let mods = if expr.uses_modules() {
            self.modules()?
        } else {
            Vec::new()
        };
        self.resolve_with(&mods, expr)
    }

    /// [`Process::resolve`] with an already-loaded module list, for resolving repeatedly.
    pub fn resolve_with(&self, mods: &[Module], expr: &Expr) -> Result<Vec<usize>> {
        let mut path = Vec::new();
        let addr = expr.eval(self, mods, &mut path)?;
        path.push(addr);
        Ok(path)
    }

    fn os_error(&self, addr: usize, e: std::io::Error) -> Error {
        Error::from_os(self.pid, addr, e)
    }
}
