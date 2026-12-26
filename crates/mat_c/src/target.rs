//! Running processes and dumps, and what they hold.

use std::ffi::{c_char, c_void};
use std::mem::MaybeUninit;
use std::ops::Range;
use std::sync::{Arc, Mutex, PoisonError};

use mat::{
    Addr, Dump, Error, Memory, Patch, Pid, Process, ReadAt, Region, Resolver, Result, Run, Target,
    Width,
};

use crate::give::{
    MatAddrs, MatList, MatOwner, addrs, buffer, give_text, given, items, items_mut, text,
};
use crate::status::{MatStatus, attempt};

/// A target that its resolver shares.
#[derive(Clone, Debug)]
pub(crate) struct Shared(Arc<Target>);

impl Memory for Shared {
    fn read_many(&self, reads: &mut [ReadAt<'_>]) -> Result<()> {
        self.0.read_many(reads)
    }
    fn regions(&self) -> Result<Vec<Region>> {
        self.0.regions()
    }
    fn width(&self) -> Width {
        self.0.width()
    }
    fn run(&self) -> &Run {
        self.0.run()
    }
    fn touched(&self, range: Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
        self.0.touched(range)
    }
}

/// A running process, or a dump of one.
#[derive(Debug)]
pub struct MatTarget {
    pub(crate) mem: Shared,
    resolver: Mutex<Resolver<Shared>>,
}

impl MatTarget {
    fn new(target: Target) -> Box<Self> {
        let mem = Shared(Arc::new(target));
        Box::new(MatTarget {
            resolver: Mutex::new(Resolver::new(mem.clone())),
            mem,
        })
    }

    /// Returns the process, or an error for a dump.
    fn live(&self) -> Result<&Process> {
        let live = self.mem.0.live();
        live.ok_or(Error::Unsupported("changing a dump"))
    }

    fn resolve(&self, expr: &str) -> Result<mat::Resolved> {
        let expr = expr.parse()?;
        // A panic would have ended the program, so nothing is left half done.
        let mut resolver = self.resolver.lock().unwrap_or_else(PoisonError::into_inner);
        resolver.resolve(&expr)
    }

    /// Returns the dump, or `None` for a process.
    pub(crate) fn dump(&self) -> Option<&Dump> {
        match &*self.mem.0 {
            Target::Live(_) => None,
            Target::Saved(dump) => Some(dump),
        }
    }
}

/// Opens the process `pid` without attaching to it.
#[unsafe(no_mangle)]
pub extern "C" fn mat_open_process(
    pid: i32,
    out: Option<&mut MaybeUninit<Box<MatTarget>>>,
) -> MatStatus {
    attempt(|| {
        let out = given(out, "out")?;
        let pid = Pid::new(pid).ok_or_else(|| Error::Invalid(format!("{pid} is no pid")))?;
        out.write(MatTarget::new(Target::Live(Process::open(pid)?)));
        Ok(())
    })
}

/// Opens the one process called `name`, ignoring case.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_find_process(
    name: *const c_char,
    out: Option<&mut MaybeUninit<Box<MatTarget>>>,
) -> MatStatus {
    attempt(|| {
        let out = given(out, "out")?;
        // SAFETY: C passes a text or null.
        let name = unsafe { text(name, "name") }?;
        out.write(MatTarget::new(Target::Live(Process::find(name)?)));
        Ok(())
    })
}

/// Opens the dump in the file `path`, which everything that only reads takes like a process.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_open_dump(
    path: *const c_char,
    out: Option<&mut MaybeUninit<Box<MatTarget>>>,
) -> MatStatus {
    attempt(|| {
        let out = given(out, "out")?;
        // SAFETY: C passes a text or null.
        let path = unsafe { text(path, "path") }?;
        out.write(MatTarget::new(Target::Saved(Dump::open(path)?)));
        Ok(())
    })
}

/// Frees a target.
#[unsafe(no_mangle)]
pub extern "C" fn mat_target_free(target: Option<Box<MatTarget>>) {
    drop(target);
}

/// Returns the pid of the process, or of the one a dump was made of, and 0 for null.
#[unsafe(no_mangle)]
pub extern "C" fn mat_target_pid(target: Option<&MatTarget>) -> i32 {
    target.map_or(0, |t| t.mem.run().pid.as_raw())
}

/// Returns the bytes of a pointer in the target, 4 or 8, and 0 for null.
#[unsafe(no_mangle)]
pub extern "C" fn mat_target_pointer_size(target: Option<&MatTarget>) -> usize {
    target.map_or(0, |t| t.mem.width().bytes())
}

/// Returns whether the process still runs, which a dump does not.
#[unsafe(no_mangle)]
pub extern "C" fn mat_target_is_running(target: Option<&MatTarget>) -> bool {
    target.is_some_and(|t| t.mem.0.live().is_some_and(Process::is_running))
}

/// Takes the pointers of a process to have `size` bytes, 4 or 8, when it was not told right.
///
/// No other thread may use the target meanwhile.
#[unsafe(no_mangle)]
pub extern "C" fn mat_target_set_pointer_size(
    target: Option<&mut MatTarget>,
    size: usize,
) -> MatStatus {
    attempt(|| {
        let target = given(target, "target")?;
        let width = Width::from_bytes(size);
        let width = width.ok_or_else(|| Error::Invalid(format!("{size} is neither 4 nor 8")))?;
        let process = target.live()?.clone().with_width(width);
        *target = *MatTarget::new(Target::Live(process));
        Ok(())
    })
}

/// A running process.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatProcess {
    /// The process id.
    pub pid: i32,
    /// The system's short name.
    pub name: *const c_char,
    /// The program's file name, or null when it is unknown.
    pub exe: *const c_char,
}

/// Running processes.
pub type MatProcesses = MatList<MatProcess>;

/// Lists the running processes.
#[unsafe(no_mangle)]
pub extern "C" fn mat_processes(out: Option<&mut MaybeUninit<Box<MatProcesses>>>) -> MatStatus {
    attempt(|| {
        let out = given(out, "out")?;
        let mut owner = MatOwner::default();
        let process = |p: &mat::ProcessInfo| MatProcess {
            pid: p.pid.as_raw(),
            name: owner.text(&p.name),
            exe: owner.maybe(p.exe.as_deref()),
        };
        let all = Process::list()?.iter().map(process).collect();
        out.write(MatList::new(all, owner));
        Ok(())
    })
}

/// Frees a list of processes.
#[unsafe(no_mangle)]
pub extern "C" fn mat_processes_free(list: Option<Box<MatProcesses>>) {
    drop(list);
}

/// Fills all `len` bytes of `into` from `at`, or fails when some are unreadable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_read(
    target: Option<&MatTarget>,
    at: u64,
    into: *mut c_void,
    len: usize,
) -> MatStatus {
    attempt(|| {
        let target = given(target, "target")?;
        // SAFETY: C passes `len` bytes of its own or null.
        let into = unsafe { buffer(into, len, "into") }?;
        target.mem.read_into(at, into)
    })
}

/// Fills `into` from `at` as far as it is readable, with zeros in the gaps.
///
/// `readable` tells for each byte whether it could be read, and may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_read_holes(
    target: Option<&MatTarget>,
    at: u64,
    into: *mut c_void,
    readable: *mut bool,
    len: usize,
) -> MatStatus {
    attempt(|| {
        let target = given(target, "target")?;
        // SAFETY: C passes `len` bytes of its own or null.
        let into = unsafe { buffer(into, len, "into") }?;
        let read = target.mem.read_holes(at, len)?;
        into.copy_from_slice(&read.bytes);
        if !readable.is_null() {
            // SAFETY: C passes `len` flags of its own, of which zero is a valid value.
            let flags = unsafe { buffer(readable.cast(), len, "readable") }?;
            for run in read.readable {
                flags[run].fill(1);
            }
        }
        Ok(())
    })
}

/// One of several reads.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatRead {
    /// Where to read.
    pub at: u64,
    /// Where the bytes go.
    pub into: *mut c_void,
    /// How many bytes to read.
    pub len: usize,
    /// How many of them were read, which the call fills in.
    pub done: usize,
}

/// Fills each of `count` reads as far as it is readable from its start, in few system calls.
///
/// Memory that can't be read is no failure, so look at `done`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_read_many(
    target: Option<&MatTarget>,
    reads: *mut MatRead,
    count: usize,
) -> MatStatus {
    attempt(|| {
        let target = given(target, "target")?;
        // SAFETY: C passes `count` reads of its own or null.
        let reads = unsafe { items_mut(reads, count, "reads") }?;
        let ask = |r: &MatRead| {
            // SAFETY: C passes `len` bytes of its own for each read, or null.
            let into = unsafe { buffer(r.into, r.len, "into") }?;
            Ok(ReadAt::new(Addr::new(r.at), into))
        };
        let mut asked = reads.iter().map(ask).collect::<Result<Vec<_>>>()?;
        target.mem.read_many(&mut asked)?;
        for (read, asked) in reads.iter_mut().zip(asked) {
            read.done = asked.done;
        }
        Ok(())
    })
}

/// Reads a pointer as wide as the target's.
#[unsafe(no_mangle)]
pub extern "C" fn mat_read_pointer(
    target: Option<&MatTarget>,
    at: u64,
    out: Option<&mut MaybeUninit<u64>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        out.write(target.mem.read_ptr(at)?.get());
        Ok(())
    })
}

/// Reads UTF-8 text up to a NUL, or `max` bytes of it, which `mat_text_free` frees.
#[unsafe(no_mangle)]
pub extern "C" fn mat_read_text(
    target: Option<&MatTarget>,
    at: u64,
    max: usize,
    out: Option<&mut MaybeUninit<*mut c_char>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        give_text(out, &target.mem.read_text(at, max)?);
        Ok(())
    })
}

/// Reads UTF-16 text up to a NUL, or `max` units of it, as UTF-8, which `mat_text_free` frees.
#[unsafe(no_mangle)]
pub extern "C" fn mat_read_wide_text(
    target: Option<&MatTarget>,
    at: u64,
    max: usize,
    out: Option<&mut MaybeUninit<*mut c_char>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        give_text(out, &target.mem.read_wide_text(at, max)?);
        Ok(())
    })
}

/// Returns the address that an expression such as `[[module.dll+0x10]+0x8]+0x48` leads to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_resolve(
    target: Option<&MatTarget>,
    expr: *const c_char,
    out: Option<&mut MaybeUninit<u64>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes a text or null.
        let expr = unsafe { text(expr, "expr") }?;
        out.write(target.resolve(expr)?.at.get());
        Ok(())
    })
}

/// Returns every address where an expression reads a pointer, and then the one it leads to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_resolve_path(
    target: Option<&MatTarget>,
    expr: *const c_char,
    out: Option<&mut MaybeUninit<Box<MatAddrs>>>,
) -> MatStatus {
    attempt(|| {
        let (target, out) = (given(target, "target")?, given(out, "out")?);
        // SAFETY: C passes a text or null.
        let expr = unsafe { text(expr, "expr") }?;
        let led = target.resolve(expr)?;
        out.write(addrs(led.reads.into_iter().chain([led.at]).collect()));
        Ok(())
    })
}

/// Writes `len` bytes to `at`, only where the process has the memory mapped writable.
///
/// The process is not stopped, and this changes it at once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_write(
    target: Option<&MatTarget>,
    at: u64,
    from: *const c_void,
    len: usize,
) -> MatStatus {
    attempt(|| {
        let target = given(target, "target")?;
        // SAFETY: C passes `len` bytes or null.
        let from = unsafe { items(from.cast::<u8>(), len, "from") }?;
        target.live()?.write_bytes(at, from)
    })
}

/// Bytes to replace, and those that replace them.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MatPatch {
    /// Where they are.
    pub at: u64,
    /// The bytes that must be there.
    pub old_bytes: *const u8,
    /// The bytes to put there.
    pub new_bytes: *const u8,
    /// How many of each.
    pub len: usize,
}

/// Replaces the bytes of `count` parts, all of them or none, also in read-only memory such as code.
///
/// It fails with `MAT_MISMATCH` unless all the old bytes are there, and swapping old and new undoes it.
/// The process keeps running meanwhile, so replace whole instructions.
/// It works on Linux only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mat_patch(
    target: Option<&MatTarget>,
    parts: *const MatPatch,
    count: usize,
) -> MatStatus {
    attempt(|| {
        let target = given(target, "target")?;
        // SAFETY: C passes `count` parts or null.
        let parts = unsafe { items(parts, count, "parts") }?;
        let mut patch = Patch::new();
        for part in parts {
            // SAFETY: C passes `len` bytes or null.
            let old = unsafe { items(part.old_bytes, part.len, "old_bytes") }?;
            // SAFETY: C passes `len` bytes or null.
            let new = unsafe { items(part.new_bytes, part.len, "new_bytes") }?;
            patch = patch.replace(part.at, old, new)?;
        }
        patch.apply(target.live()?)
    })
}
