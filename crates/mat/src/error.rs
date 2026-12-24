//! Error types for reading a process and for parsing text.

use std::io;

use crate::Pid;

/// What a user can do about [`Error::Denied`].
#[cfg(not(windows))]
const ACCESS_NEEDS: &str = "root or CAP_SYS_PTRACE";
/// What a user can do about [`Error::Denied`].
#[cfg(windows)]
const ACCESS_NEEDS: &str = "an elevated prompt";

/// A failure to reach, read or write a target, or to use a local file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The OS refused access to the whole process.
    #[error("no permission to access process {pid}, which needs {ACCESS_NEEDS}")]
    Denied {
        /// The process id.
        pid: Pid,
    },
    /// The process exited.
    #[error("process {pid} does not exist or exited")]
    Gone {
        /// The process id.
        pid: Pid,
    },
    /// One address is unreadable.
    #[error("{addr:#x} is not readable")]
    Unreadable {
        /// The first address that failed.
        addr: usize,
        /// The OS error.
        #[source]
        source: io::Error,
    },
    /// Only part of a typed value could be read.
    #[error("{addr:#x}: only {got} of {want} bytes readable")]
    ShortRead {
        /// The value's address.
        addr: usize,
        /// The bytes read.
        got: usize,
        /// The value's size.
        want: usize,
    },
    /// A write would touch a region that is not writable.
    #[error("{start:#x}-{end:#x} is not writable")]
    NotWritable {
        /// The region's first address.
        start: usize,
        /// The address one past the region.
        end: usize,
    },
    /// A write would touch unmapped memory.
    #[error("{addr:#x} is not mapped")]
    NotMapped {
        /// The first unmapped address.
        addr: usize,
    },
    /// A patch would touch a mapping shared with other processes or a file.
    #[error("{start:#x}-{end:#x} is a shared mapping")]
    Shared {
        /// The region's first address.
        start: usize,
        /// The address one past the region.
        end: usize,
    },
    /// A patch would touch a guard page or other memory that is neither readable nor writable.
    #[error("{start:#x}-{end:#x} is neither readable nor writable")]
    Inaccessible {
        /// The region's first address.
        start: usize,
        /// The address one past the region.
        end: usize,
    },
    /// The target unmapped memory between the check and the write.
    #[error("short write at {addr:#x}: {done} of {want} bytes written")]
    ShortWrite {
        /// The write's address.
        addr: usize,
        /// The bytes written.
        done: usize,
        /// The bytes asked for.
        want: usize,
    },
    /// Address arithmetic left the address space.
    #[error("{0} overflows")]
    Overflow(String),
    /// No loaded module has this name.
    #[error("no module named {0}")]
    NoModule(String),
    /// Several loaded modules have this name.
    #[error("{name} matches {count} modules")]
    AmbiguousModule {
        /// The name asked for.
        name: String,
        /// How many modules have it.
        count: usize,
    },
    /// No running process has this name.
    #[error("no process named {0}")]
    NoProcess(String),
    /// Several running processes have this name.
    #[error("{name} matches several processes: {}", list(pids))]
    AmbiguousProcess {
        /// The name asked for.
        name: String,
        /// The processes that have it.
        pids: Vec<Pid>,
    },
    /// Text that does not parse.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// A bad argument, such as an empty range.
    #[error("{0}")]
    Invalid(String),
    /// A file that is not in the dump format.
    #[error("not a mat dump: {0}")]
    BadDump(String),
    /// A feature this platform does not offer.
    #[error("{0} is not supported on this platform")]
    Unsupported(&'static str),
    /// No pattern from `addr` within `max_len` bytes matches only there.
    #[error("no signature at {addr:#x} within {max_len} bytes matches only once")]
    NotUnique {
        /// The signature's anchor.
        addr: usize,
        /// The longest pattern tried.
        max_len: usize,
    },
    /// A [`crate::Progress`] was cancelled.
    #[error("cancelled")]
    Cancelled,
    /// More hits than `ScanOptions::limit`.
    #[error(
        "more than {limit} hits, so take a snapshot (`scan … unknown`) and narrow it with `filter`, or scan a smaller scope"
    )]
    TooMany {
        /// The limit that was passed.
        limit: usize,
    },
    /// More pointers than `PtrScanOptions::max_pointers`.
    #[error(
        "more than {limit} pointers by level {level} of the pointer scan, so use a lower depth or a smaller largest offset"
    )]
    TooManyPointers {
        /// The limit that was passed.
        limit: usize,
        /// How many pointers the chains of that level follow.
        level: usize,
    },
    /// A local file error, not a problem with the target.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Error {
    /// Returns whether the whole process is out of reach.
    pub fn is_fatal(&self) -> bool {
        matches!(self, Error::Denied { .. } | Error::Gone { .. })
    }

    /// Maps an OS error that is not tied to an address, such as from listing regions.
    pub(crate) fn from_os_process(pid: Pid, e: io::Error) -> Self {
        match crate::sys::fatal(&e) {
            Some(Fatal::Denied) => Error::Denied { pid },
            Some(Fatal::Gone) => Error::Gone { pid },
            None => Error::Io(e),
        }
    }

    /// Maps an OS error from reading or writing at `addr`.
    pub(crate) fn from_os(pid: Pid, addr: usize, e: io::Error) -> Self {
        match crate::sys::fatal(&e) {
            Some(Fatal::Denied) => Error::Denied { pid },
            Some(Fatal::Gone) => Error::Gone { pid },
            None => Error::Unreadable { addr, source: e },
        }
    }
}

/// Text that does not parse as an address, a value, a value type or a pattern.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cannot parse {input:?}: {reason}")]
pub struct ParseError {
    input: String,
    reason: String,
}

impl ParseError {
    /// Builds the error for `input`.
    pub(crate) fn new(input: &str, reason: impl Into<String>) -> Self {
        ParseError {
            input: input.to_owned(),
            reason: reason.into(),
        }
    }

    /// Returns the text that failed to parse.
    pub fn input(&self) -> &str {
        &self.input
    }

    /// Returns why it failed, such as `missing ]`.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Lists pids as `1, 2`.
fn list(pids: &[Pid]) -> String {
    let pids: Vec<String> = pids.iter().map(Pid::to_string).collect();
    pids.join(", ")
}

/// The OS errors that put a whole process out of reach.
pub(crate) enum Fatal {
    Denied,
    Gone,
}

/// A [`std::result::Result`] that fails with [`Error`] by default.
pub type Result<T, E = Error> = std::result::Result<T, E>;
