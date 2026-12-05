use std::io;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("no permission to access process {pid}")]
    Denied { pid: i32 },
    #[error("process {pid} does not exist (or exited)")]
    Gone { pid: i32 },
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
    /// The target unmapped memory between the check and the write.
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
    /// No pattern from `addr` within `max_len` bytes matches only there.
    #[error("no signature at {addr:#x} within {max_len} bytes matches only once")]
    NotUnique { addr: usize, max_len: usize },
    #[error("cancelled")]
    Cancelled,
    /// More hits than `ScanOptions::limit`.
    #[error(
        "more than {limit} hits, so take a snapshot (`scan … unknown`) and narrow it with `filter`, or scan a smaller scope"
    )]
    TooMany { limit: usize },
    /// A local file error, not a problem with the target.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Error {
    /// True when the whole process is out of reach.
    pub fn is_fatal(&self) -> bool {
        matches!(self, Error::Denied { .. } | Error::Gone { .. })
    }

    /// For errors not tied to an address, such as listing regions.
    pub(crate) fn from_os_process(pid: i32, e: io::Error) -> Self {
        match crate::sys::fatal(&e) {
            Some(Fatal::Denied) => Error::Denied { pid },
            Some(Fatal::Gone) => Error::Gone { pid },
            None => Error::Io(e),
        }
    }

    pub(crate) fn from_os(pid: i32, addr: usize, e: io::Error) -> Self {
        match crate::sys::fatal(&e) {
            Some(Fatal::Denied) => Error::Denied { pid },
            Some(Fatal::Gone) => Error::Gone { pid },
            None => Error::Unreadable { addr, source: e },
        }
    }
}

pub(crate) enum Fatal {
    Denied,
    Gone,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
