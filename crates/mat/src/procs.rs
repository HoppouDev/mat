//! Listing processes and finding one by name.

use crate::error::Result;
use crate::{Pid, sys};

/// A running process.
///
/// Fields the platform can't tell are empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    /// The process id.
    pub pid: Pid,
    /// The kernel's short name (comm on Linux).
    pub name: String,
    /// The executable's file name.
    pub exe: Option<String>,
    /// The arguments, `argv[0]` first.
    pub cmdline: Vec<String>,
}

impl ProcessInfo {
    /// Returns whether `name` is its short name, exe file name or `argv[0]` file name, ignoring case.
    ///
    /// `argv[0]` catches Wine programs.
    pub fn is_named(&self, name: &str) -> bool {
        let argv0 = self
            .cmdline
            .first()
            .map(|a| a.rsplit(['/', '\\']).next().unwrap_or(a));
        [Some(self.name.as_str()), self.exe.as_deref(), argv0]
            .into_iter()
            .flatten()
            .any(|n| n.eq_ignore_ascii_case(name))
    }
}

/// Returns every process this platform lists.
///
/// Processes that have exited are left out, even while their parent has not collected them yet.
///
/// # Errors
///
/// Returns [`crate::Error::Unsupported`] on Windows, or [`crate::Error::Io`] when `/proc` can't be listed.
pub fn processes() -> Result<Vec<ProcessInfo>> {
    sys::processes()
}

/// Returns the pids of the processes named `name`, except this one.
pub(crate) fn find_pids(name: &str) -> Result<Vec<Pid>> {
    let me = Pid::current();
    Ok(processes()?
        .iter()
        .filter(|p| Some(p.pid) != me && p.is_named(name))
        .map(|p| p.pid)
        .collect())
}
