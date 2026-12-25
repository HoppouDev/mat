//! What can go wrong when reading a target or parsing text.

use std::io;

use crate::{Addr, Pid};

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
    /// Another run of the pid than the one asked for.
    #[error("process {pid} is not the run this belongs to, because a new process reused its pid")]
    OtherRun {
        /// The process id.
        pid: Pid,
    },
    /// Some of the bytes asked for could not be read.
    #[error("{}", unreadable(*at, *got, *want))]
    Unreadable {
        /// Where the read started.
        at: Addr,
        /// The bytes that were readable from there.
        got: usize,
        /// The bytes asked for.
        want: usize,
    },
    /// A write would touch a region that is not writable.
    #[error("{start}-{end} is not writable")]
    NotWritable {
        /// The region's first address.
        start: Addr,
        /// The address one past the region.
        end: Addr,
    },
    /// A write would touch unmapped memory.
    #[error("{at} is not mapped")]
    NotMapped {
        /// The first unmapped address.
        at: Addr,
    },
    /// A patch would touch a mapping shared with other processes or a file.
    #[error("{start}-{end} is a shared mapping")]
    Shared {
        /// The region's first address.
        start: Addr,
        /// The address one past the region.
        end: Addr,
    },
    /// A patch would touch a guard page or other memory that is neither readable nor writable.
    #[error("{start}-{end} is neither readable nor writable")]
    Inaccessible {
        /// The region's first address.
        start: Addr,
        /// The address one past the region.
        end: Addr,
    },
    /// The target unmapped memory between the check and the write.
    #[error("short write at {at}: {done} of {want} bytes written")]
    ShortWrite {
        /// The write's address.
        at: Addr,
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
    /// The module exports no symbol with this name.
    #[error("no symbol {name} in {module}")]
    NoSymbol {
        /// The module's name.
        module: String,
        /// The name asked for.
        name: String,
    },
    /// The name of a class or field in a Mono or .NET program that leads nowhere at the moment, such as past a null reference.
    #[error("{0}")]
    NoObject(String),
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
    /// More hits than the limit of a search.
    #[error("more than {limit} hits, so narrow the search or raise the limit")]
    TooMany {
        /// The limit that was passed.
        limit: usize,
    },
    /// More pointers than [`crate::ChainSearch::max_pointers`].
    #[error(
        "more than {limit} pointers by level {level} of the chain search, so use a lower depth or a smaller largest offset"
    )]
    TooManyPointers {
        /// The limit that was passed.
        limit: usize,
        /// How many pointers the chains of that level follow.
        level: usize,
    },
    /// No pattern from `at` within `max_len` bytes matches only there.
    #[error("no signature at {at} within {max_len} bytes matches only once")]
    NotUnique {
        /// The signature's anchor.
        at: Addr,
        /// The longest pattern tried.
        max_len: usize,
    },
    /// The bytes a patch would replace are not the ones it expects.
    #[error("{at} does not hold the bytes the patch expects")]
    Mismatch {
        /// Where the bytes start.
        at: Addr,
    },
    /// A file that is no dump or session of this version.
    #[error("{0}")]
    BadFile(String),
    /// A feature this platform does not offer.
    #[error("{0} is not supported on this platform")]
    Unsupported(&'static str),
    /// A [`crate::Progress`] was cancelled.
    #[error("cancelled")]
    Cancelled,
    /// A local file error, not a problem with the target.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Error {
    /// Returns whether the whole target is out of reach, so that no other read can work either.
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            Error::Denied { .. } | Error::Gone { .. } | Error::OtherRun { .. }
        )
    }

    /// Returns the error for an OS error that puts the whole process out of reach.
    pub(crate) fn fatal(pid: Pid, e: &io::Error) -> Option<Self> {
        Some(match crate::os::fatal(e)? {
            Fatal::Denied => Error::Denied { pid },
            Fatal::Gone => Error::Gone { pid },
        })
    }

    /// Maps an OS error that is not tied to an address, such as from listing regions.
    pub(crate) fn from_os(pid: Pid, e: io::Error) -> Self {
        Error::fatal(pid, &e).unwrap_or(Error::Io(e))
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

/// The OS errors that put a whole process out of reach.
pub(crate) enum Fatal {
    Denied,
    Gone,
}

/// Describes a read of `want` bytes at `at` that got only `got`.
fn unreadable(at: Addr, got: usize, want: usize) -> String {
    match got {
        0 => format!("{at} is not readable"),
        _ => format!("{at}: only {got} of {want} bytes are readable"),
    }
}

/// Lists pids as `1, 2`.
fn list(pids: &[Pid]) -> String {
    let pids: Vec<String> = pids.iter().map(Pid::to_string).collect();
    pids.join(", ")
}

/// A [`std::result::Result`] that fails with [`Error`] by default.
pub type Result<T, E = Error> = std::result::Result<T, E>;
