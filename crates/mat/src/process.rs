//! A running process as a target, and the only code that writes to one.

use std::ops::Range;

use bytemuck::NoUninit;

use crate::map::base_name;
use crate::{Addr, Error, Memory, Pid, ProcessInfo, ReadAt, Region, Result, Width, image, os};

/// Which run of which program a target is, to tell a reused pid apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// The process id.
    pub pid: Pid,
    /// When it started, in a unit that only compares on the same machine, or `None` where that is unknown.
    pub started: Option<u64>,
    /// The main program's file.
    pub program: Option<String>,
}

impl Run {
    /// Returns whether `other` is the same run, seen at another time.
    ///
    /// Without start times the program's file decides, so a new run of the same program is not told apart.
    pub fn is_same(&self, other: &Run) -> bool {
        self.pid == other.pid
            && match (self.started, other.started) {
                (Some(a), Some(b)) => a == b,
                _ => self.program == other.program,
            }
    }
}

/// A running process.
///
/// No OS handle stays open between calls, and the process is never attached to or stopped.
#[derive(Clone, Debug)]
pub struct Process {
    run: Run,
    width: Width,
}

impl Process {
    /// Opens `pid` and detects its pointer width from the main program.
    ///
    /// A process whose regions can be listed but not read still opens, and reading it then fails with [`Error::Denied`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn open(pid: Pid) -> Result<Self> {
        let mut p = Process {
            run: Run {
                pid,
                started: os::start_time(pid),
                program: None,
            },
            width: Width::HOST,
        };
        let regions = p.regions()?;
        // Listing regions needs less permission than reading, so that much works without it.
        if let Ok(Some((program, width))) = main_program(&p, os::exe_name(pid).as_deref(), &regions)
        {
            p.run.program = Some(program);
            p.width = width.unwrap_or(p.width);
        }
        Ok(p)
    }

    /// Opens the one process named `name`, ignoring case, but never this one.
    ///
    /// Linux matches the command name, the program's file and `argv[0]`, and Windows the program's file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoProcess`] or [`Error::AmbiguousProcess`] unless exactly one process has that name.
    pub fn find(name: &str) -> Result<Self> {
        let me = Pid::current();
        let mut named = Process::list()?;
        named.retain(|p| Some(p.pid) != me && p.is_named(name));
        match named.as_slice() {
            [p] => Process::open(p.pid),
            [] => Err(Error::NoProcess(name.to_owned())),
            _ => Err(Error::AmbiguousProcess {
                name: name.to_owned(),
                pids: named.iter().map(|p| p.pid).collect(),
            }),
        }
    }

    /// Returns every running process.
    ///
    /// Processes that have exited are left out, even while their parent has not collected them yet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the system's list can't be read.
    pub fn list() -> Result<Vec<ProcessInfo>> {
        os::processes()
    }

    /// Returns the process's names and arguments, as [`Process::list`] gives them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Gone`] when the process exited.
    pub fn info(&self) -> Result<ProcessInfo> {
        os::process_info(self.pid())
    }

    /// Returns the process id.
    pub fn pid(&self) -> Pid {
        self.run.pid
    }

    /// Reads pointers as `width` wide, instead of the detected width.
    #[must_use]
    pub fn with_width(mut self, width: Width) -> Self {
        self.width = width;
        self
    }

    /// Returns whether the run that was opened is still going.
    ///
    /// Reads and writes don't check this, so a program that keeps a `Process` for long asks before it writes.
    pub fn is_running(&self) -> bool {
        match self.run.started {
            Some(started) => os::start_time(self.pid()) == Some(started),
            None => self.regions().is_ok(),
        }
    }

    /// Writes `data` at `at` only if the whole range is already mapped writable.
    ///
    /// A check of the target's regions means nothing is half-written and no page protection changes.
    /// On Linux a write within one page skips that check, because `process_vm_writev` refuses a page that is not writable and one page cannot be half-written, and the check then runs only to explain a failure.
    /// Nothing checks that the pid still belongs to the same run, so call [`Process::is_running`] first when `self` was opened long ago.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotWritable`] or [`Error::NotMapped`] when part of the range is not writable, and [`Error::ShortWrite`] when the target unmapped it meanwhile.
    /// Returns [`Error::Overflow`] when the range runs past the address space, and [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    pub fn write_bytes(&self, at: impl Into<Addr>, data: &[u8]) -> Result<()> {
        let at = at.into();
        // Windows hard rule 1 requires the check before every write, so only Linux takes the fast path.
        let is_checked = !cfg!(target_os = "linux") || !within_one_page(at, data.len());
        if is_checked {
            self.check_writable(at, data.len())?;
        }
        match os::write(self.pid(), at, data) {
            Ok(done) => all_written(at, done, data.len()),
            Err(e) => Err(match Error::fatal(self.pid(), &e) {
                Some(fatal) => fatal,
                None => {
                    self.check_writable(at, data.len())?;
                    // The range became writable after the write failed, so report the failure itself.
                    Error::Io(e)
                }
            }),
        }
    }

    /// Writes any plain value with [`Process::write_bytes`].
    ///
    /// # Errors
    ///
    /// Fails as [`Process::write_bytes`] does.
    pub fn write<T: NoUninit>(&self, at: impl Into<Addr>, value: &T) -> Result<()> {
        self.write_bytes(at, bytemuck::bytes_of(value))
    }

    /// Fails unless the whole range is already mapped writable.
    fn check_writable(&self, at: Addr, len: usize) -> Result<()> {
        self.check_range(at, len, |r| match r.writable {
            true => Ok(()),
            false => Err(Error::NotWritable {
                start: r.start,
                end: r.end,
            }),
        })
    }

    /// Writes `data` at `at` even where the pages are read-only, such as a module's code.
    ///
    /// The write goes through `/proc/<pid>/mem`, where the kernel forces it into each page without changing its protection.
    /// In a private mapping the kernel gives the target its own copy of each page written, so a module's file stays untouched.
    /// The target keeps running meanwhile, so patch whole instructions and expect the target to run them while they change.
    /// Use [`Process::write_bytes`] for data, which refuses read-only memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Shared`] for a shared mapping, whose writes could reach a file or another process, [`Error::Inaccessible`] for a guard page, [`Error::NotMapped`] for a gap in the range, and [`Error::ShortWrite`] when the target unmapped it meanwhile.
    /// Returns [`Error::NotWritable`] when the kernel refuses the forced write, as it does when booted with `proc_mem.force_override=never`.
    /// Returns [`Error::Overflow`] when the range runs past the address space, and [`Error::Denied`] or [`Error::Gone`] when the process is out of reach.
    /// Returns [`Error::Unsupported`] on Windows, whose hard rules do not allow this write.
    pub fn patch_bytes(&self, at: impl Into<Addr>, data: &[u8]) -> Result<()> {
        let at = at.into();
        self.check_range(at, data.len(), |r| {
            let (start, end) = (r.start, r.end);
            if r.shared {
                return Err(Error::Shared { start, end });
            }
            if !r.readable && !r.writable {
                return Err(Error::Inaccessible { start, end });
            }
            Ok(())
        })?;
        // shortcut: the target can remap the range between this check and the write, which only stopping it would close, and hard rule 2 forbids that.
        let done = os::patch(self.pid(), at, data)?;
        all_written(at, done, data.len())
    }

    /// Fails unless every region under `len` bytes at `at` passes `check` and no gap breaks the range.
    fn check_range(
        &self,
        at: Addr,
        len: usize,
        check: impl Fn(&Region) -> Result<()>,
    ) -> Result<()> {
        let end = at
            .checked_add(len as u64)
            .ok_or_else(|| Error::Overflow(format!("{at} + {len} bytes")))?;
        let mut covered = at;
        for r in os::regions_in(self.pid(), &(at..end))? {
            if r.contains(covered) {
                check(&r)?;
                covered = r.end;
            }
            if covered >= end {
                break;
            }
        }
        if covered < end {
            return Err(Error::NotMapped { at: covered });
        }
        Ok(())
    }
}

impl Memory for Process {
    fn read_many(&self, reads: &mut [ReadAt<'_>]) -> Result<()> {
        let read = os::read_many(self.pid(), reads);
        read.map_err(|e| Error::from_os(self.pid(), e))
    }

    fn regions(&self) -> Result<Vec<Region>> {
        os::regions(self.pid())
    }

    fn width(&self) -> Width {
        self.width
    }

    fn run(&self) -> &Run {
        &self.run
    }

    fn touched(&self, range: Range<Addr>) -> Result<Option<Vec<Range<Addr>>>> {
        os::touched(self.pid(), &range)
    }
}

/// Returns the main program's file and pointer width, reading only its header and not every module's.
fn main_program(
    mem: &impl Memory,
    exe: Option<&str>,
    regions: &[Region],
) -> Result<Option<(String, Option<Width>)>> {
    let named = |r: &Region| Some(r.backing.path()?.to_string_lossy().into_owned());
    for r in regions {
        // A runtime such as Mono maps a program's file only as data, and the program runs as wide as the runtime.
        if let Some(path) = named(r)
            && path.to_ascii_lowercase().ends_with(".exe")
            && let Some(image) = image::at(mem, regions, r)?
            && image.is_loaded
        {
            return Ok(Some((path, image.width)));
        }
    }
    let is_exe = |path: &String| exe == Some(base_name(path));
    let mut mapped = regions.iter().filter_map(|r| Some((r, named(r)?)));
    let Some((r, path)) = mapped.find(|(_, path)| is_exe(path)) else {
        return Ok(None);
    };
    let image = image::at(mem, regions, r)?;
    Ok(Some((path, image.and_then(|image| image.width))))
}

/// Returns whether `len` bytes at `at` lie within one page and are not empty.
fn within_one_page(at: Addr, len: usize) -> bool {
    len != 0
        && at
            .checked_add(len as u64 - 1)
            .is_some_and(|last| at.page() == last.page())
}

/// Fails unless a write at `at` wrote all `want` bytes.
fn all_written(at: Addr, done: usize, want: usize) -> Result<()> {
    if done != want {
        return Err(Error::ShortWrite { at, done, want });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{Fixture, pe_file};
    use crate::store::tests::temp_file;
    use crate::{
        Backing, Expr, Pattern, Query, ScanOptions, SearchOptions, Session, ValueType, find,
        verify_chains,
    };

    #[test]
    fn a_run_is_told_apart_by_its_start_or_else_by_its_program() {
        let run = |started, program: &str| Run {
            started,
            program: Some(program.into()),
            pid: Pid::new(42).unwrap(),
        };
        assert!(run(Some(1), "/x/sh").is_same(&run(Some(1), "/x/app")));
        assert!(!run(Some(1), "/x/app").is_same(&run(Some(2), "/x/app")));
        assert!(run(None, "/x/app").is_same(&run(Some(2), "/x/app")));
        assert!(!run(None, "/x/app").is_same(&run(None, "/x/other")));
    }

    #[test]
    fn a_process_out_of_reach_is_an_error_and_no_empty_result() {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
                // Root can read pid 1.
                return;
            }
        }
        // Windows has no pid 1.
        let pid = Pid::new(1).unwrap();
        assert!(Process::open(pid).unwrap_err().is_fatal());
        let p = Process {
            run: Run {
                pid,
                started: None,
                program: None,
            },
            width: Width::W64,
        };
        let opts = SearchOptions::default();
        let one = Pattern::bytes(&[1]).unwrap();
        assert!(find(&p, &one, &opts).unwrap_err().is_fatal());
        assert!(p.read_holes(0x1000u64, 8).unwrap_err().is_fatal());
        let mut session = Session::open(temp_file("process-denied")).unwrap();
        let query = Query::Unknown(vec![ValueType::U32]);
        let started = session.start(&p, &query, &ScanOptions::default());
        assert!(started.unwrap_err().is_fatal());
        let chain = [Expr::chain(Expr::Num(0x1000), &[0x10])];
        let kept = verify_chains(&p, &chain, Addr::new(0x10));
        assert!(kept.unwrap_err().is_fatal());
    }

    #[test]
    fn pointers_are_as_wide_as_in_the_program_that_runs() {
        let file = |name: &str| Backing::File(format!("/x/{name}").into());
        for width in [Width::W32, Width::W64] {
            let program = Fixture::new()
                .region(0x2_0000, &pe_file(width), "r--", file("program.exe"))
                .region(0x2_1000, &[0x90], "r-x", Backing::Private);
            let found = main_program(&program, None, &program.regions().unwrap());
            let expected = ("/x/program.exe".to_owned(), Some(width));
            assert_eq!(found.unwrap(), Some(expected));
        }
        // Only a data copy of a 32-bit program, so the runtime that maps it counts.
        let mut copy = pe_file(Width::W32);
        copy.resize(0x2000, 0);
        let elf = [b"\x7fELF\x02\x01".as_slice(), &[0; 58]].concat();
        let hosted = Fixture::new()
            .region(0x1_0000, &copy, "r--", file("program.exe"))
            .region(0x5_0000, &elf, "r--", file("runtime"));
        let regions = hosted.regions().unwrap();
        let found = main_program(&hosted, Some("runtime"), &regions);
        let expected = ("/x/runtime".to_owned(), Some(Width::W64));
        assert_eq!(found.unwrap(), Some(expected));
    }

    #[test]
    fn only_writes_inside_one_page_skip_the_region_check() {
        let within = |at, len| within_one_page(Addr::new(at), len);
        assert!(within(0x1000, 1) && within(0x1000, 0x1000) && within(0x1ffc, 4));
        assert!(!within(0x1ffc, 5) && !within(0x1000, 0x1001) && !within(0x1000, 0));
        assert!(!within(u64::MAX, 2) && within(u64::MAX, 1));
    }
}
