//! Linux backend: `process_vm_readv`/`process_vm_writev` and `/proc` reads.

use std::io::{self, IoSlice, IoSliceMut};
use std::path::Path;

use nix::errno::Errno;
use nix::sys::uio::{RemoteIoVec, process_vm_readv, process_vm_writev};
use nix::unistd::Pid;
use procfs::ProcError;
use procfs::process::{MMPermissions, MMapPath, Process};

use crate::Region;
use crate::error::{Error, Fatal, Result};

fn proc_error(pid: i32, e: ProcError) -> Error {
    match e {
        ProcError::PermissionDenied(_) => Error::Denied { pid },
        ProcError::NotFound(_) => Error::Gone { pid },
        ProcError::Io(e, _) => Error::from_os(pid, 0, e),
        e => Error::Io(io::Error::other(e)),
    }
}

pub fn regions(pid: i32) -> Result<Vec<Region>> {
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

/// Reads into `buf`; returns bytes read (short if the range crosses into unmapped memory).
pub fn read(pid: i32, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
    let len = buf.len();
    Ok(process_vm_readv(
        Pid::from_raw(pid),
        &mut [IoSliceMut::new(buf)],
        &[RemoteIoVec { base: addr, len }],
    )?)
}

/// Reads `size` bytes from each of `addrs` into `buf` in one syscall; returns bytes read, which
/// stops at the first unreadable address.
pub fn read_batch(pid: i32, addrs: &[usize], size: usize, buf: &mut [u8]) -> io::Result<usize> {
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

/// Writes `data` at `addr`; `Process::write_bytes` has already checked the range is mapped
/// writable.
pub fn write(pid: i32, addr: usize, data: &[u8]) -> io::Result<usize> {
    Ok(process_vm_writev(
        Pid::from_raw(pid),
        &[IoSlice::new(data)],
        &[RemoteIoVec {
            base: addr,
            len: data.len(),
        }],
    )?)
}

pub(crate) fn fatal(e: &io::Error) -> Option<Fatal> {
    match e.raw_os_error().map(Errno::from_raw) {
        Some(Errno::EPERM) => Some(Fatal::Denied),
        Some(Errno::ESRCH) => Some(Fatal::Gone),
        _ => None,
    }
}

/// When the process started, in clock ticks since boot; with the pid it identifies one run.
pub fn start_time(pid: i32) -> Option<u64> {
    Process::new(pid)
        .and_then(|p| p.stat())
        .ok()
        .map(|s| s.starttime)
}

/// File name of the process's executable, if `/proc/<pid>/exe` is readable.
pub fn exe_name(pid: i32) -> Option<String> {
    let exe = Process::new(pid).and_then(|p| p.exe()).ok()?;
    Some(exe.file_name()?.to_string_lossy().into_owned())
}

/// Processes whose `comm`, executable name or `argv[0]` file name is `name` (ignoring case).
/// `argv[0]` covers Windows programs under Wine, whose executable is the Wine loader.
pub fn find_pids(name: &str) -> Result<Vec<i32>> {
    let base = |s: &str| s.rsplit(['/', '\\']).next().unwrap_or(s).to_owned();
    let all = procfs::process::all_processes().map_err(|e| Error::Io(io::Error::other(e)))?;
    let mut pids = Vec::new();
    for p in all.flatten() {
        let comm = std::fs::read_to_string(Path::new("/proc").join(p.pid.to_string()).join("comm"))
            .map(|c| c.trim_end().to_owned())
            .ok();
        let argv0 = p
            .cmdline()
            .ok()
            .and_then(|a| a.into_iter().next())
            .map(|a| base(&a));
        let found = [comm, exe_name(p.pid), argv0]
            .into_iter()
            .flatten()
            .any(|n| n.eq_ignore_ascii_case(name));
        if found && p.pid != std::process::id() as i32 {
            pids.push(p.pid);
        }
    }
    Ok(pids)
}
