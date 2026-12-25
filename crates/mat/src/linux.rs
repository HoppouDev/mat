//! Linux backend, which reads `/proc` and calls `process_vm_readv` and `process_vm_writev`.

use std::fs::OpenOptions;
use std::io::{self, IoSlice, IoSliceMut, Read};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::sys::uio::{RemoteIoVec, process_vm_readv, process_vm_writev};
use nix::unistd::Pid as RawPid;
use procfs::process::{MMPermissions, MMapPath, MemoryMaps, Process};
use procfs::{FromRead, ProcError, ProcResult};

use crate::error::{Error, Fatal, Result};
use crate::{Pid, ProcessInfo, Region};

/// Maps a `procfs` error for `pid`.
fn proc_error(pid: Pid, e: ProcError) -> Error {
    match e {
        ProcError::PermissionDenied(_) => Error::Denied { pid },
        ProcError::NotFound(_) => Error::Gone { pid },
        ProcError::Io(e, _) => Error::from_os_process(pid, e),
        e => Error::Io(io::Error::other(e)),
    }
}

/// Returns the text of `file` in the process's `/proc` directory, with `\u{fffd}` for bytes that are not UTF-8.
// A name can hold any bytes, and the kernel cuts a long process name even inside a letter.
fn read_lossy(p: &Process, file: &str) -> ProcResult<String> {
    let mut bytes = Vec::new();
    p.open_relative(file)?.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Returns the file a link or mapping names, without the marker the kernel adds once that file was deleted or replaced.
fn file_of(path: &Path) -> PathBuf {
    let path = path.to_string_lossy();
    path.strip_suffix(" (deleted)").unwrap_or(&path).into()
}

/// Returns every region in `/proc/<pid>/maps`.
pub(crate) fn regions(pid: Pid) -> Result<Vec<Region>> {
    let maps = Process::new(pid.as_raw())
        .and_then(|p| read_lossy(&p, "maps"))
        .and_then(|text| MemoryMaps::from_read(text.as_bytes()))
        .map_err(|e| proc_error(pid, e))?;
    Ok(maps
        .0
        .into_iter()
        .map(|m| Region {
            start: m.address.0 as usize,
            end: m.address.1 as usize,
            readable: m.perms.contains(MMPermissions::READ),
            writable: m.perms.contains(MMPermissions::WRITE),
            executable: m.perms.contains(MMPermissions::EXECUTE),
            shared: m.perms.contains(MMPermissions::SHARED),
            name: match &m.pathname {
                MMapPath::Path(p) => p.display().to_string(),
                other => format!("{other:?}"),
            },
            path: match m.pathname {
                MMapPath::Path(p) => Some(file_of(&p)),
                _ => None,
            },
        })
        .collect())
}

/// Reads into `buf` from `addr` and returns the bytes read.
pub(crate) fn read(pid: Pid, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
    let len = buf.len();
    Ok(process_vm_readv(
        RawPid::from_raw(pid.as_raw()),
        &mut [IoSliceMut::new(buf)],
        &[RemoteIoVec { base: addr, len }],
    )?)
}

/// Returns the regions overlapping [start, end).
///
/// The maps file is read whole either way.
pub(crate) fn regions_in(pid: Pid, start: usize, end: usize) -> Result<Vec<Region>> {
    let all = regions(pid)?;
    Ok(all
        .into_iter()
        .filter(|r| r.start < end && start < r.end)
        .collect())
}

/// Reads `size` bytes at each of `addrs` in one syscall, stopping at the first unreadable one.
pub(crate) fn read_batch(
    pid: Pid,
    addrs: &[usize],
    size: usize,
    buf: &mut [u8],
) -> io::Result<usize> {
    let remote: Vec<_> = addrs
        .iter()
        .map(|&base| RemoteIoVec { base, len: size })
        .collect();
    Ok(process_vm_readv(
        RawPid::from_raw(pid.as_raw()),
        &mut [IoSliceMut::new(buf)],
        &remote,
    )?)
}

/// Writes `data` at `addr` and returns the bytes written.
pub(crate) fn write(pid: Pid, addr: usize, data: &[u8]) -> io::Result<usize> {
    Ok(process_vm_writev(
        RawPid::from_raw(pid.as_raw()),
        &[IoSlice::new(data)],
        &[RemoteIoVec {
            base: addr,
            len: data.len(),
        }],
    )?)
}

/// Writes `data` at `addr` through `/proc/<pid>/mem`, even into read-only pages, and returns the bytes written.
///
/// Only `Process::patch_bytes` calls this, as hard rules 1 and 3 require.
pub(crate) fn patch(pid: Pid, addr: usize, data: &[u8]) -> Result<usize> {
    // Write-only, and dropped before returning, so no handle outlives the call.
    let mem = OpenOptions::new()
        .write(true)
        .open(Path::new("/proc").join(pid.to_string()).join("mem"))
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Gone { pid },
            io::ErrorKind::PermissionDenied => Error::Denied { pid },
            _ => Error::Io(e),
        })?;
    // A non-fatal failure here means the kernel refused the forced write or the page vanished.
    mem.write_at(data, addr as u64)
        .map_err(|e| match Error::from_os(pid, addr, e) {
            Error::Unreadable { .. } => Error::NotWritable {
                start: addr,
                end: addr.saturating_add(data.len()),
            },
            fatal => fatal,
        })
}

/// Returns whether `e` puts the whole process out of reach.
pub(crate) fn fatal(e: &io::Error) -> Option<Fatal> {
    match e.raw_os_error().map(Errno::from_raw) {
        Some(Errno::EPERM) => Some(Fatal::Denied),
        Some(Errno::ESRCH) => Some(Fatal::Gone),
        _ => None,
    }
}

/// Returns the start time in clock ticks since boot.
pub(crate) fn start_time(pid: Pid) -> Option<u64> {
    Process::new(pid.as_raw())
        .and_then(|p| p.stat())
        .ok()
        .map(|s| s.starttime)
}

/// Returns the executable's file name.
pub(crate) fn exe_name(pid: Pid) -> Option<String> {
    let exe = Process::new(pid.as_raw()).and_then(|p| p.exe()).ok()?;
    Some(file_of(&exe).file_name()?.to_string_lossy().into_owned())
}

/// Returns every process in `/proc` with its comm, exe file name and arguments.
pub(crate) fn processes() -> Result<Vec<ProcessInfo>> {
    let all = procfs::process::all_processes().map_err(|e| Error::Io(io::Error::other(e)))?;
    Ok(all
        .flatten()
        .filter_map(|p| describe(Pid::new(p.pid)?, &p))
        .collect())
}

/// Returns the process `pid` as [`processes`] lists it.
pub(crate) fn process_info(pid: Pid) -> Result<ProcessInfo> {
    let p = Process::new(pid.as_raw()).map_err(|e| proc_error(pid, e))?;
    describe(pid, &p).ok_or(Error::Gone { pid })
}

/// Returns what is known about `p`, or `None` when it has exited.
fn describe(pid: Pid, p: &Process) -> Option<ProcessInfo> {
    // An exited process keeps its name until its parent collects it, but has no memory to read.
    if !p.is_alive() {
        return None;
    }
    let name = read_lossy(p, "comm").ok()?.trim_end().to_owned();
    let args = read_lossy(p, "cmdline").unwrap_or_default();
    let args = args.split('\0').filter(|a| !a.is_empty());
    Some(ProcessInfo {
        pid,
        name,
        exe: exe_name(pid),
        cmdline: args.map(str::to_owned).collect(),
    })
}
