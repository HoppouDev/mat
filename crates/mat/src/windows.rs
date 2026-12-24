//! Windows backend, held to the Windows hard rules in AGENTS.md.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY, VirtualQueryEx,
};
use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

use crate::error::{Error, Fatal, Result};
use crate::{Pid, ProcessInfo, Region};

/// The only rights a read opens the target with.
const READ_ACCESS: u32 = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
/// The rights a write adds, which `WriteProcessMemory` needs.
// WriteProcessMemory queries protections itself and may change them without query rights.
const WRITE_ACCESS: u32 = READ_ACCESS | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
/// Protections that allow writing.
const WRITABLE: u32 =
    PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
/// Protections that allow reading.
const READABLE: u32 = WRITABLE | PAGE_READONLY | PAGE_EXECUTE_READ;
/// Protections that allow running code.
const EXECUTABLE: u32 =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// A process handle, closed on drop so no handle outlives its call.
struct Handle(HANDLE);

/// The longest NT path in UTF-16 units.
const MAX_NT_PATH: usize = 32768;

/// Whether [`query`] looks up the file each region maps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    Lookup,
    Skip,
}

impl Handle {
    /// Opens `pid` with only `access`.
    fn open(pid: Pid, access: u32) -> io::Result<Self> {
        // SAFETY: OpenProcess takes plain values and returns null on failure, which is checked below.
        let h = unsafe { OpenProcess(access, 0, pid.as_raw() as u32) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle(h))
    }

    /// Reads into `buf` from `addr` and returns the bytes read.
    fn read(&self, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        // SAFETY: `buf` is valid for `buf.len()` bytes of writes, `n` outlives the call, and the remote address is only read by the OS.
        let ok = unsafe {
            ReadProcessMemory(
                self.0,
                addr as *const _,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut n,
            )
        };
        if ok == 0 && n == 0 {
            return Err(io::Error::last_os_error());
        }
        // A partial copy is a short read, as with process_vm_readv.
        Ok(n)
    }

    /// Returns the file mapped at `addr`, if any.
    fn mapped_file(&self, addr: usize) -> Option<PathBuf> {
        let mut buf = vec![0u16; MAX_NT_PATH];
        // SAFETY: `buf` is valid for `buf.len()` UTF-16 units of writes, and the remote address is only queried.
        let n = unsafe {
            GetMappedFileNameW(self.0, addr as *const _, buf.as_mut_ptr(), buf.len() as u32)
        };
        (n > 0).then(|| OsString::from_wide(&buf[..n as usize]).into())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: The handle came from a successful OpenProcess and is closed only here.
        unsafe { CloseHandle(self.0) };
    }
}

/// Returns the committed regions.
pub(crate) fn regions(pid: Pid) -> Result<Vec<Region>> {
    query(pid, 0, usize::MAX, Names::Lookup)
}

/// Returns the regions overlapping [start, end), without file names, so a write check stays cheap.
pub(crate) fn regions_in(pid: Pid, start: usize, end: usize) -> Result<Vec<Region>> {
    query(pid, start, end, Names::Skip)
}

/// Returns the committed regions from `from` until one starts at or past `until`.
fn query(pid: Pid, from: usize, until: usize, names: Names) -> Result<Vec<Region>> {
    let h = Handle::open(pid, READ_ACCESS).map_err(|e| Error::from_os_process(pid, e))?;
    let mut out = Vec::new();
    let mut addr = from;
    // Sections of one image share a file, so its name is looked up once.
    let mut last: Option<(usize, Option<PathBuf>)> = None;
    loop {
        // SAFETY: MEMORY_BASIC_INFORMATION is plain integers and pointers, for which all zeros is valid.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `mbi` is valid for `size_of_val(&mbi)` bytes of writes, and the remote address is only queried.
        let n = unsafe { VirtualQueryEx(h.0, addr as *const _, &mut mbi, size_of_val(&mbi)) };
        // Zero means the query passed the highest user address.
        if n == 0 || mbi.RegionSize == 0 {
            break;
        }
        let (start, end) = (
            mbi.BaseAddress as usize,
            mbi.BaseAddress as usize + mbi.RegionSize,
        );
        if start >= until {
            break;
        }
        if mbi.State == MEM_COMMIT {
            // Touching a guard page changes the target's state.
            let p = if mbi.Protect & PAGE_GUARD != 0 {
                0
            } else {
                mbi.Protect
            };
            let file = if names == Names::Lookup && [MEM_IMAGE, MEM_MAPPED].contains(&mbi.Type) {
                let alloc = mbi.AllocationBase as usize;
                if last.as_ref().is_none_or(|(a, _)| *a != alloc) {
                    last = Some((alloc, h.mapped_file(alloc)));
                }
                last.as_ref().and_then(|(_, f)| f.clone())
            } else {
                None
            };
            out.push(Region {
                start,
                end,
                readable: p & READABLE != 0,
                writable: p & WRITABLE != 0,
                executable: p & EXECUTABLE != 0,
                // A mapped view reaches its section, and so other views and the file, unless it is copy-on-write.
                shared: mbi.Type == MEM_MAPPED
                    && p & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY) == 0,
                name: file
                    .as_ref()
                    .map_or_else(String::new, |p| p.display().to_string()),
                // Data views of a DLL also start with MZ, but only the loaded image is a module.
                path: file.filter(|_| mbi.Type == MEM_IMAGE),
            });
        }
        addr = end;
    }
    Ok(out)
}

/// Reads into `buf` from `addr` and returns the bytes read.
pub(crate) fn read(pid: Pid, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
    Handle::open(pid, READ_ACCESS)?.read(addr, buf)
}

/// Reads `size` bytes at each of `addrs`, stopping at the first unreadable one.
pub(crate) fn read_batch(
    pid: Pid,
    addrs: &[usize],
    size: usize,
    buf: &mut [u8],
) -> io::Result<usize> {
    let h = Handle::open(pid, READ_ACCESS)?;
    for (i, (&addr, out)) in addrs.iter().zip(buf.chunks_exact_mut(size)).enumerate() {
        if h.read(addr, out).ok() != Some(size) {
            return Ok(i * size);
        }
    }
    Ok(addrs.len() * size)
}

/// Writes `data` at `addr` and returns the bytes written.
///
/// `Process::write_bytes` has checked every page is writable, so `WriteProcessMemory` never changes a protection.
// shortcut: a page made read-only after the check is made writable again by the write, upgrade if the Windows rules ever allow `NtWriteVirtualMemory`.
pub(crate) fn write(pid: Pid, addr: usize, data: &[u8]) -> io::Result<usize> {
    let h = Handle::open(pid, WRITE_ACCESS)?;
    let mut n = 0;
    // SAFETY: `data` is valid for `data.len()` bytes of reads and `n` outlives the call.
    let ok = unsafe {
        WriteProcessMemory(
            h.0,
            addr as *const _,
            data.as_ptr().cast(),
            data.len(),
            &mut n,
        )
    };
    if ok == 0 && n == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n)
}

/// Fails, because the Windows hard rules allow no write into read-only memory.
pub(crate) fn patch(_pid: Pid, _addr: usize, _data: &[u8]) -> Result<usize> {
    Err(Error::Unsupported("patching read-only memory"))
}

/// Returns whether `e` puts the whole process out of reach.
///
/// OpenProcess reports a missing process as an invalid parameter.
pub(crate) fn fatal(e: &io::Error) -> Option<Fatal> {
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_ACCESS_DENIED) => Some(Fatal::Denied),
        Some(ERROR_INVALID_PARAMETER) => Some(Fatal::Gone),
        _ => None,
    }
}

/// Returns nothing, because it needs `GetProcessTimes`, which the Windows hard rules do not allow yet.
pub(crate) fn start_time(_pid: Pid) -> Option<u64> {
    None
}

/// Returns nothing, because the main executable is found from its PE header instead.
pub(crate) fn exe_name(_pid: Pid) -> Option<String> {
    None
}

/// Fails, because naming a process needs calls the Windows hard rules do not allow yet.
pub(crate) fn process_info(_pid: Pid) -> Result<ProcessInfo> {
    Err(Error::Unsupported("naming a process"))
}

/// Fails, because it needs `CreateToolhelp32Snapshot`, which the Windows hard rules do not allow yet.
pub(crate) fn processes() -> Result<Vec<ProcessInfo>> {
    Err(Error::Unsupported("listing processes"))
}
