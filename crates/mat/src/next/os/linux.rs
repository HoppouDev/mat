//! Linux backend, which reads `/proc` and calls `process_vm_readv` and `process_vm_writev`.

use std::fs::OpenOptions;
use std::io::{self, IoSlice, IoSliceMut, Read};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::sys::uio::{RemoteIoVec, process_vm_readv, process_vm_writev};
use nix::unistd::Pid as RawPid;
use procfs::process::{MMPermissions, MMapPath, MemoryMaps, Process};
use procfs::{FromRead, ProcError, ProcResult};

use crate::error::Fatal;
use crate::next::{Addr, Backing, Error, ReadAt, Region, Result};
use crate::{Pid, ProcessInfo};

#[path = "query.rs"]
mod query;

/// Requests one system call covers.
// It is the kernel's `IOV_MAX`, the most iovecs `process_vm_readv` accepts.
const READ_BATCH: usize = 1024;
/// Bytes one system call covers.
// The kernel moves at most 2 GiB at once, and a read it cut there must not look like one that hit a hole.
const READ_MOST: usize = 1 << 30;

/// Maps a `procfs` error for `pid`.
fn proc_error(pid: Pid, e: ProcError) -> Error {
    match e {
        ProcError::PermissionDenied(_) => Error::Denied { pid },
        ProcError::NotFound(_) => Error::Gone { pid },
        ProcError::Io(e, _) => Error::from_os(pid, e),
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
            start: Addr::new(m.address.0),
            end: Addr::new(m.address.1),
            readable: m.perms.contains(MMPermissions::READ),
            writable: m.perms.contains(MMPermissions::WRITE),
            executable: m.perms.contains(MMPermissions::EXECUTE),
            shared: m.perms.contains(MMPermissions::SHARED),
            name: name_of(&m.pathname),
            backing: backing_of(&m.pathname),
        })
        .collect())
}

/// Returns a mapping's name as `/proc/<pid>/maps` writes it.
fn name_of(path: &MMapPath) -> String {
    match path {
        MMapPath::Path(p) => p.display().to_string(),
        MMapPath::Anonymous => String::new(),
        MMapPath::Heap => "[heap]".into(),
        MMapPath::Stack | MMapPath::TStack(_) => "[stack]".into(),
        MMapPath::Other(name) => format!("[{name}]"),
        other => format!("[{}]", format!("{other:?}").to_lowercase()),
    }
}

/// Returns what backs a mapping with this path.
fn backing_of(path: &MMapPath) -> Backing {
    match path {
        MMapPath::Path(p) => Backing::File(file_of(p)),
        MMapPath::Anonymous | MMapPath::Heap | MMapPath::Stack | MMapPath::TStack(_) => {
            Backing::Private
        }
        // Programs name their own private memory with `prctl`.
        MMapPath::Other(name) if name.starts_with("anon:") => Backing::Private,
        _ => Backing::Other,
    }
}

/// Fills each of `reads` up to its first unreadable byte, with one system call per 1024 where nothing is unreadable.
pub(crate) fn read_many(pid: Pid, reads: &mut [ReadAt<'_>]) -> io::Result<()> {
    let mut next = 0;
    while next < reads.len() {
        let (mut local, mut remote, mut asked) = (Vec::new(), Vec::new(), 0);
        for r in reads[next..].iter_mut().take(READ_BATCH) {
            let at = r.at + r.done as u64;
            let len = (r.into.len() - r.done).min(READ_MOST - asked);
            asked += len;
            remote.push(RemoteIoVec {
                base: at.get() as usize,
                len,
            });
            local.push(IoSliceMut::new(&mut r.into[r.done..][..len]));
            if asked == READ_MOST {
                break;
            }
        }
        let covered = remote.len();
        let got = process_vm_readv(RawPid::from_raw(pid.as_raw()), &mut local, &remote);
        let mut got = match got.map_err(io::Error::from) {
            Ok(got) => got,
            Err(e) if fatal(&e).is_some() => return Err(e),
            // The first address is unreadable.
            Err(_) => 0,
        };
        let is_cut = got == asked && asked == READ_MOST;
        for r in &mut reads[next..next + covered] {
            let done = got.min(r.into.len() - r.done);
            (r.done, got) = (r.done + done, got - done);
            if r.done < r.into.len() {
                // A hole ends this read, while one that was only cut goes on.
                next += usize::from(!is_cut);
                break;
            }
            next += 1;
        }
    }
    Ok(())
}

/// Returns the regions overlapping `range`, without names where the kernel can look them up one by one.
pub(crate) fn regions_in(pid: Pid, range: &Range<Addr>) -> Result<Vec<Region>> {
    let maps = Process::new(pid.as_raw())
        .and_then(|p| p.open_relative("maps"))
        .map_err(|e| proc_error(pid, e))?;
    if let Some(found) = query::regions_in(&maps, range).map_err(|e| Error::from_os(pid, e))? {
        return Ok(found);
    }
    let mut all = regions(pid)?;
    all.retain(|r| r.start < range.end && range.start < r.end);
    Ok(all)
}

/// Returns the parts of `range` with pages the target has touched, or `None` when the kernel can't tell.
pub(crate) fn touched(pid: Pid, range: &Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
    let pagemap = Process::new(pid.as_raw()).and_then(|p| p.open_relative("pagemap"));
    // Without the file the pages are read instead, which reports a process that is gone.
    let Ok(pagemap) = pagemap else {
        return Ok(None);
    };
    query::touched(&pagemap, range).map_err(|e| Error::from_os(pid, e))
}

/// Writes `data` at `at` and returns the bytes written.
pub(crate) fn write(pid: Pid, at: Addr, data: &[u8]) -> io::Result<usize> {
    Ok(process_vm_writev(
        RawPid::from_raw(pid.as_raw()),
        &[IoSlice::new(data)],
        &[RemoteIoVec {
            base: at.get() as usize,
            len: data.len(),
        }],
    )?)
}

/// Writes `data` at `at` through `/proc/<pid>/mem`, even into read-only pages, and returns the bytes written.
///
/// Only `Process::patch_bytes` calls this, as hard rules 1 and 3 require.
pub(crate) fn patch(pid: Pid, at: Addr, data: &[u8]) -> Result<usize> {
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
    mem.write_at(data, at.get()).map_err(|e| {
        Error::fatal(pid, &e).unwrap_or(Error::NotWritable {
            start: at,
            end: at.saturating_add(data.len() as u64),
        })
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

/// Returns the start time in clock ticks since boot, or `None` once the process has exited.
pub(crate) fn start_time(pid: Pid) -> Option<u64> {
    let p = Process::new(pid.as_raw()).ok()?;
    let stat = p.stat().ok()?;
    p.is_alive().then_some(stat.starttime)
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
