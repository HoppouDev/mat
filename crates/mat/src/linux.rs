//! Linux backend: `process_vm_readv`/`process_vm_writev` and `/proc/<pid>/maps`.

use std::io::{self, IoSlice, IoSliceMut};

use anyhow::Context;
use nix::errno::Errno;
use nix::sys::uio::{RemoteIoVec, process_vm_readv, process_vm_writev};
use nix::unistd::Pid;
use procfs::process::{MMPermissions, MMapPath, Process};

use crate::Region;

pub fn regions(pid: i32) -> anyhow::Result<Vec<Region>> {
    let maps = Process::new(pid)
        .and_then(|p| p.maps())
        .with_context(|| format!("reading /proc/{pid}/maps"))?;
    Ok(maps
        .0
        .into_iter()
        .map(|m| Region {
            start: m.address.0 as usize,
            end: m.address.1 as usize,
            readable: m.perms.contains(MMPermissions::READ),
            writable: m.perms.contains(MMPermissions::WRITE),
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

/// Reads 4 bytes from each of `addrs` into `buf` in one syscall; returns bytes read, which stops
/// at the first unreadable address.
pub fn read_batch(pid: i32, addrs: &[usize], buf: &mut [u8]) -> io::Result<usize> {
    let remote: Vec<_> = addrs
        .iter()
        .map(|&base| RemoteIoVec { base, len: 4 })
        .collect();
    Ok(process_vm_readv(
        Pid::from_raw(pid),
        &mut [IoSliceMut::new(buf)],
        &remote,
    )?)
}

/// Writes `data` at `addr`; `write_mem` has already checked the range is mapped writable.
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

/// No permission, or the process exited.
pub fn is_fatal(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error().map(Errno::from_raw),
        Some(Errno::EPERM | Errno::ESRCH)
    )
}
