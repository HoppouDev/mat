//! Windows backend, held to the Windows hard rules in AGENTS.md.

use std::ffi::OsString;
use std::io;
use std::ops::Range;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
};
use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

use crate::error::Fatal;
use crate::next::{Addr, Backing, Error, PAGE, ReadAt, Region, Result};
use crate::{Pid, ProcessInfo};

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

/// A process or snapshot handle, closed on drop so no handle outlives its call.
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

    /// Reads into `buf` from `at` and returns the bytes read.
    fn read(&self, at: Addr, buf: &mut [u8]) -> usize {
        let Ok(at) = usize::try_from(at.get()) else {
            return 0;
        };
        let mut n = 0;
        // SAFETY: `buf` is valid for `buf.len()` bytes of writes, `n` outlives the call, and the remote address is only read by the OS.
        let ok = unsafe {
            ReadProcessMemory(
                self.0,
                at as *const _,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut n,
            )
        };
        if ok == 0 { n.min(buf.len()) } else { buf.len() }
    }

    /// Reads into `buf` from `at` up to the first unreadable page and returns the bytes read.
    fn read_prefix(&self, at: Addr, buf: &mut [u8]) -> usize {
        // Windows may fail a whole read because of one page at its end, so the pages are then read one by one.
        let mut done = self.read(at, buf);
        while done < buf.len() {
            let from = at + done as u64;
            let page = (PAGE - (from - from.page())) as usize;
            let len = page.min(buf.len() - done);
            let got = self.read(from, &mut buf[done..][..len]);
            done += got;
            if got < len {
                break;
            }
        }
        done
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

/// Returns the regions overlapping `range`, without file names, so a write check stays cheap.
pub(crate) fn regions_in(pid: Pid, range: &Range<Addr>) -> Result<Vec<Region>> {
    // Above the host's own address space nothing is mapped.
    let host = |at: Addr| usize::try_from(at.get()).unwrap_or(usize::MAX);
    query(pid, host(range.start), host(range.end), Names::Skip)
}

/// Returns the committed regions from `from` until one starts at or past `until`.
fn query(pid: Pid, from: usize, until: usize, names: Names) -> Result<Vec<Region>> {
    let h = Handle::open(pid, READ_ACCESS).map_err(|e| Error::from_os(pid, e))?;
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
                start: Addr::new(start as u64),
                end: Addr::new(end as u64),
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
                backing: match file {
                    Some(file) if mbi.Type == MEM_IMAGE => Backing::File(file),
                    _ if mbi.Type == MEM_PRIVATE => Backing::Private,
                    _ => Backing::Other,
                },
            });
        }
        addr = end;
    }
    Ok(out)
}

/// Returns nothing, because the Windows hard rules allow no query for it.
pub(crate) fn touched(_pid: Pid, _range: &Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
    Ok(None)
}

/// Fills each of `reads` up to its first unreadable byte.
pub(crate) fn read_many(pid: Pid, reads: &mut [ReadAt<'_>]) -> io::Result<()> {
    let h = Handle::open(pid, READ_ACCESS)?;
    for r in reads {
        r.done = h.read_prefix(r.at, r.into);
    }
    Ok(())
}

/// Writes `data` at `at` and returns the bytes written.
///
/// `Process::write_bytes` has checked every page is writable, so `WriteProcessMemory` never changes a protection.
// shortcut: a page made read-only after the check is made writable again by the write, upgrade if the Windows rules ever allow `NtWriteVirtualMemory`.
pub(crate) fn write(pid: Pid, at: Addr, data: &[u8]) -> io::Result<usize> {
    let at = usize::try_from(at.get()).map_err(io::Error::other)?;
    let h = Handle::open(pid, WRITE_ACCESS)?;
    let mut n = 0;
    // SAFETY: `data` is valid for `data.len()` bytes of reads and `n` outlives the call.
    let ok = unsafe {
        WriteProcessMemory(
            h.0,
            at as *const _,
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
pub(crate) fn patch(_pid: Pid, _at: Addr, _data: &[u8]) -> Result<usize> {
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

/// Returns the start time in units of 100 ns, or `None` when the process can't be opened.
pub(crate) fn start_time(pid: Pid) -> Option<u64> {
    let h = Handle::open(pid, READ_ACCESS).ok()?;
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: The handle is open and each time is valid for writes during the call.
    let ok = unsafe { GetProcessTimes(h.0, created, exited, kernel, user) };
    let created = times[0];
    let time = u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
    (ok != 0).then_some(time)
}

/// Returns nothing, because the main program is found from its PE header instead.
pub(crate) fn exe_name(_pid: Pid) -> Option<String> {
    None
}

/// Returns the process `pid` as [`processes`] lists it.
pub(crate) fn process_info(pid: Pid) -> Result<ProcessInfo> {
    let mut all = processes()?.into_iter();
    all.find(|p| p.pid == pid).ok_or(Error::Gone { pid })
}

/// Returns every process with its program's file name.
pub(crate) fn processes() -> Result<Vec<ProcessInfo>> {
    // SAFETY: It takes plain values, and the flag asks for the process list alone.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let snapshot = Handle(snapshot);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut all = Vec::new();
    // SAFETY: The snapshot is open, and `entry` is valid for writes and has its size set.
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while more != 0 {
        let name = entry.szExeFile;
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        let name = String::from_utf16_lossy(&name[..len]);
        // The idle process has pid 0, which is no target.
        let pid = i32::try_from(entry.th32ProcessID).ok().and_then(Pid::new);
        all.extend(pid.map(|pid| ProcessInfo {
            pid,
            exe: Some(name.clone()),
            name,
            cmdline: Vec::new(),
        }));
        // SAFETY: The snapshot is open, and `entry` is valid for writes and has its size set.
        more = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    Ok(all)
}
