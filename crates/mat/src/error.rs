//! The library's error type: callers can tell a lost process from one bad address.

use std::io;

/// Everything a `mat` call can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The caller may not read (or write) this process; see the crate's permission notes.
    #[error("no permission to access process {pid}")]
    Denied { pid: i32 },
    /// No such process, or it exited.
    #[error("process {pid} does not exist (or exited)")]
    Gone { pid: i32 },
    /// One address range could not be read; the process itself is still there.
    #[error("{addr:#x} is not readable")]
    Unreadable {
        addr: usize,
        #[source]
        source: io::Error,
    },
    #[error("{addr:#x}: only {got} of {want} bytes readable")]
    ShortRead {
        addr: usize,
        got: usize,
        want: usize,
    },
    #[error("{start:#x}-{end:#x} is not writable")]
    NotWritable { start: usize, end: usize },
    #[error("{addr:#x} is not mapped")]
    NotMapped { addr: usize },
    /// Only possible if the target unmapped memory between the writability check and the write.
    #[error("short write at {addr:#x}: {done} of {want} bytes written")]
    ShortWrite {
        addr: usize,
        done: usize,
        want: usize,
    },
    #[error("{0} overflows")]
    Overflow(String),
    #[error("no module named {0}")]
    NoModule(String),
    #[error("{name} matches {count} modules")]
    AmbiguousModule { name: String, count: usize },
    #[error("no process named {0}")]
    NoProcess(String),
    #[error("{name} matches several processes: {pids:?}")]
    AmbiguousProcess { name: String, pids: Vec<i32> },
    #[error("cannot parse {input:?}: {reason}")]
    Parse { input: String, reason: String },
    /// A bad argument, such as an empty range.
    #[error("{0}")]
    Invalid(String),
    #[error("not a mat dump: {0}")]
    BadDump(String),
    #[error("{0} is not supported on this platform")]
    Unsupported(&'static str),
    /// A local file error (e.g. writing a dump), not a problem with the target.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Error {
    /// True when the whole process is out of reach, so a partial result would be misleading.
    pub fn is_fatal(&self) -> bool {
        matches!(self, Error::Denied { .. } | Error::Gone { .. })
    }

    /// Classifies an OS error from reading or writing the target at `addr`.
    pub(crate) fn from_os(pid: i32, addr: usize, e: io::Error) -> Self {
        match crate::sys::fatal(&e) {
            Some(Fatal::Denied) => Error::Denied { pid },
            Some(Fatal::Gone) => Error::Gone { pid },
            None => Error::Unreadable { addr, source: e },
        }
    }
}

/// The OS errors that mean the whole process is unreachable, as each backend reports them.
pub(crate) enum Fatal {
    Denied,
    Gone,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
