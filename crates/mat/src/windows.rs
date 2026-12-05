//! Windows backend. See the Windows hard rules in AGENTS.md.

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
use crate::{ProcessInfo, Region};

const READ_ACCESS: u32 = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
// WriteProcessMemory queries protections itself and may change them without query rights
const WRITE_ACCESS: u32 = READ_ACCESS | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
const WRITABLE: u32 =
    PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
const READABLE: u32 = WRITABLE | PAGE_READONLY | PAGE_EXECUTE_READ;
const EXECUTABLE: u32 =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// Closed on drop, so no handle outlives its call.
struct Handle(HANDLE);

impl Handle {
    fn open(pid: i32, access: u32) -> io::Result<Self> {
        let h = unsafe { OpenProcess(access, 0, pid as u32) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle(h))
    }

    fn read(&self, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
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
        Ok(n) // a partial copy is a short read, as with process_vm_readv
    }

    fn mapped_file(&self, addr: usize) -> Option<PathBuf> {
        let mut buf = vec![0u16; 32768]; // the longest NT path
        let n = unsafe {
            GetMappedFileNameW(self.0, addr as *const _, buf.as_mut_ptr(), buf.len() as u32)
        };
        (n > 0).then(|| OsString::from_wide(&buf[..n as usize]).into())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Committed regions only.
pub fn regions(pid: i32) -> Result<Vec<Region>> {
    query(pid, 0, usize::MAX, true)
}

/// Regions overlapping [start, end), without file names, so a write check stays cheap.
pub fn regions_in(pid: i32, start: usize, end: usize) -> Result<Vec<Region>> {
    query(pid, start, end, false)
}

fn query(pid: i32, from: usize, until: usize, names: bool) -> Result<Vec<Region>> {
    let h = Handle::open(pid, READ_ACCESS).map_err(|e| Error::from_os_process(pid, e))?;
    let mut out = Vec::new();
    let mut addr = from;
    // sections of one image share a file, so look its name up once
    let mut last: Option<(usize, Option<PathBuf>)> = None;
    loop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let n = unsafe { VirtualQueryEx(h.0, addr as *const _, &mut mbi, size_of_val(&mbi)) };
        if n == 0 || mbi.RegionSize == 0 {
            break; // past the highest user address
        }
        let (start, end) = (
            mbi.BaseAddress as usize,
            mbi.BaseAddress as usize + mbi.RegionSize,
        );
        if start >= until {
            break;
        }
        if mbi.State == MEM_COMMIT {
            // touching a guard page changes the target's state
            let p = if mbi.Protect & PAGE_GUARD != 0 {
                0
            } else {
                mbi.Protect
            };
            let file = if names && [MEM_IMAGE, MEM_MAPPED].contains(&mbi.Type) {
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
                name: file
                    .as_ref()
                    .map_or_else(String::new, |p| p.display().to_string()),
                // data views of a DLL also start with MZ, but only the loaded image is a module
                path: file.filter(|_| mbi.Type == MEM_IMAGE),
            });
        }
        addr = end;
    }
    Ok(out)
}

pub fn read(pid: i32, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
    Handle::open(pid, READ_ACCESS)?.read(addr, buf)
}

/// Reads `size` bytes at each of `addrs`, stopping at the first unreadable one.
pub fn read_batch(pid: i32, addrs: &[usize], size: usize, buf: &mut [u8]) -> io::Result<usize> {
    let h = Handle::open(pid, READ_ACCESS)?;
    for (i, (&addr, out)) in addrs.iter().zip(buf.chunks_exact_mut(size)).enumerate() {
        if h.read(addr, out).ok() != Some(size) {
            return Ok(i * size);
        }
    }
    Ok(addrs.len() * size)
}

/// `Process::write_bytes` has checked every page is writable, so `WriteProcessMemory` never changes a protection. shortcut: a page made read-only after the check is made writable again by the write, upgrade if the Windows rules ever allow `NtWriteVirtualMemory`.
pub fn write(pid: i32, addr: usize, data: &[u8]) -> io::Result<usize> {
    let h = Handle::open(pid, WRITE_ACCESS)?;
    let mut n = 0;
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

/// OpenProcess reports a missing process as an invalid parameter.
pub(crate) fn fatal(e: &io::Error) -> Option<Fatal> {
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_ACCESS_DENIED) => Some(Fatal::Denied),
        Some(ERROR_INVALID_PARAMETER) => Some(Fatal::Gone),
        _ => None,
    }
}

/// Needs `GetProcessTimes`, not allowed by the Windows hard rules yet.
pub fn start_time(_pid: i32) -> Option<u64> {
    None
}

pub fn exe_name(_pid: i32) -> Option<String> {
    None
}

/// Needs `CreateToolhelp32Snapshot`, not allowed by the Windows hard rules yet.
pub fn processes() -> Result<Vec<ProcessInfo>> {
    Err(Error::Unsupported("listing processes"))
}
