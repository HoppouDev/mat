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
        ProcError::Io(e, _) => Error::from_os_process(pid, e),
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

pub fn read(pid: i32, addr: usize, buf: &mut [u8]) -> io::Result<usize> {
    let len = buf.len();
    Ok(process_vm_readv(
        Pid::from_raw(pid),
        &mut [IoSliceMut::new(buf)],
        &[RemoteIoVec { base: addr, len }],
    )?)
}

/// Regions overlapping [start, end). The maps file is read whole either way.
pub fn regions_in(pid: i32, start: usize, end: usize) -> Result<Vec<Region>> {
    let all = regions(pid)?;
    Ok(all
        .into_iter()
        .filter(|r| r.start < end && start < r.end)
        .collect())
}

/// Reads `size` bytes at each of `addrs` in one syscall, stopping at the first unreadable one.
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

/// Start time in clock ticks since boot.
pub fn start_time(pid: i32) -> Option<u64> {
    Process::new(pid)
        .and_then(|p| p.stat())
        .ok()
        .map(|s| s.starttime)
}

pub fn exe_name(pid: i32) -> Option<String> {
    let exe = Process::new(pid).and_then(|p| p.exe()).ok()?;
    Some(exe.file_name()?.to_string_lossy().into_owned())
}

/// Pids whose comm, exe or `argv[0]` file name is `name`. `argv[0]` catches Wine programs.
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
