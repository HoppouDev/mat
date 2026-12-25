//! What is known about a running process.

use crate::Pid;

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
