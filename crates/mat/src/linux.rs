//! Linux backend, which reads `/proc` and calls `process_vm_readv` and `process_vm_writev`.

use std::io::{self, IoSlice, IoSliceMut};
use std::path::Path;

use nix::errno::Errno;
use nix::sys::uio::{RemoteIoVec, process_vm_readv, process_vm_writev};
use nix::unistd::Pid;
use procfs::ProcError;
use procfs::process::{MMPermissions, MMapPath, Process};

use crate::error::{Error, Fatal, Result};
use crate::{ProcessInfo, Region};

/// Maps a `procfs` error for `pid`.
fn proc_error(pid: i32, e: ProcError) -> Error {
    match e {
        ProcError::PermissionDenied(_) => Error::Denied { pid },
        ProcError::NotFound(_) => Error::Gone { pid },
        ProcError::Io(e, _) => Error::from_os_process(pid, e),
        e => Error::Io(io::Error::other(e)),
    }
}

/// Returns every region in `/proc/<pid>/maps`.
pub(crate) fn regions(pid: i32) -> Result<Vec<Region>> {
    let maps = Process::new(pid)
        .and_then(|p| p.maps())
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
            name: match &m.pathname {
                MMapPath::Path(p) => p.display().to_string(),
                other => format!("{other:?}"),
            },
            path: match m.pathname {
                MMapPath::Path(p) => Some(p),
                _ => None,
            },
        })
        .collect())
}

/// Reads into `buf` from `addr` and returns the bytes read.
pub(crate) fn read(pid: i32, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
    let len = buf.len();
    Ok(process_vm_readv(
        Pid::from_raw(pid),
        &mut [IoSliceMut::new(buf)],
        &[RemoteIoVec { base: addr, len }],
    )?)
}

/// Returns the regions overlapping [start, end).
///
/// The maps file is read whole either way.
pub(crate) fn regions_in(pid: i32, start: usize, end: usize) -> Result<Vec<Region>> {
    let all = regions(pid)?;
    Ok(all
        .into_iter()
        .filter(|r| r.start < end && start < r.end)
        .collect())
}

/// Reads `size` bytes at each of `addrs` in one syscall, stopping at the first unreadable one.
pub(crate) fn read_batch(
    pid: i32,
    addrs: &[usize],
    size: usize,
    buf: &mut [u8],
) -> io::Result<usize> {
    let remote: Vec<_> = addrs
        .iter()
        .map(|&base| RemoteIoVec { base, len: size })
        .collect();
    Ok(process_vm_readv(
        Pid::from_raw(pid),
        &mut [IoSliceMut::new(buf)],
        &remote,
    )?)
}

/// Writes `data` at `addr` and returns the bytes written.
pub(crate) fn write(pid: i32, addr: usize, data: &[u8]) -> io::Result<usize> {
    Ok(process_vm_writev(
        Pid::from_raw(pid),
        &[IoSlice::new(data)],
        &[RemoteIoVec {
            base: addr,
            len: data.len(),
        }],
    )?)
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
pub(crate) fn start_time(pid: i32) -> Option<u64> {
    Process::new(pid)
        .and_then(|p| p.stat())
        .ok()
        .map(|s| s.starttime)
}

/// Returns the executable's file name.
pub(crate) fn exe_name(pid: i32) -> Option<String> {
    let exe = Process::new(pid).and_then(|p| p.exe()).ok()?;
    Some(exe.file_name()?.to_string_lossy().into_owned())
}

/// Returns every process in `/proc` with its comm, exe file name and arguments.
pub(crate) fn processes() -> Result<Vec<ProcessInfo>> {
    let all = procfs::process::all_processes().map_err(|e| Error::Io(io::Error::other(e)))?;
    Ok(all
        .flatten()
        .filter_map(|p| {
            // A process that exited meanwhile has no comm left.
            let comm = Path::new("/proc").join(p.pid.to_string()).join("comm");
            let name = std::fs::read_to_string(comm).ok()?.trim_end().to_owned();
            Some(ProcessInfo {
                pid: p.pid,
                name,
                exe: exe_name(p.pid),
                cmdline: p.cmdline().unwrap_or_default(),
            })
        })
        .collect())
}
