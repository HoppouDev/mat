//! Which processes a client may read, set by the user when the server starts.

use anyhow::{Context, bail};
use mat::{Pid, Process, ProcessInfo};

/// How the server is started.
const USAGE: &str = "usage: mat-mcp --allow <pid or name> [--allow <pid or name>]..., or mat-mcp --allow-any to let the client read every process you can";

/// One process the user allowed.
#[derive(Debug)]
pub(crate) enum Entry {
    /// The run of a pid that was alive when the server started, so a reused pid is not allowed.
    Run(Process),
    /// Every process with this name, so it may start later or restart.
    Name(String),
}

/// The processes a client may read.
#[derive(Debug)]
pub(crate) enum Allow {
    /// Every process the user can read.
    Any,
    /// Only these.
    Only(Vec<Entry>),
}

impl Allow {
    /// Reads the server's arguments, which must allow something.
    pub(crate) fn from_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<Self> {
        let mut args = args.into_iter();
        let mut entries = Vec::new();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--allow-any" => return Ok(Allow::Any),
                "--allow" => {
                    let target = args.next().context(USAGE)?;
                    entries.push(match Pid::from_target(&target)? {
                        Some(pid) => Entry::Run(Process::open(pid)?),
                        None => Entry::Name(target),
                    });
                }
                _ => bail!("unknown argument {arg}, {USAGE}"),
            }
        }
        if entries.is_empty() {
            bail!(USAGE);
        }
        Ok(Allow::Only(entries))
    }

    /// Opens the process `target` names, a pid or a name, if the user allowed it.
    pub(crate) fn open(&self, target: &str) -> anyhow::Result<Process> {
        let p = match Pid::from_target(target)? {
            Some(pid) => Process::open(pid)?,
            None => Process::find(target)?,
        };
        if !self.permits(&p)? {
            bail!("{target} is not a process the user allowed with --allow");
        }
        Ok(p)
    }

    /// Returns whether the user allowed `p`.
    fn permits(&self, p: &Process) -> anyhow::Result<bool> {
        let Allow::Only(entries) = self else {
            return Ok(true);
        };
        let mut has_names = false;
        for e in entries {
            match e {
                Entry::Run(run) if run.pid() == p.pid() => {
                    if run.is_run_started_at(p.start_time()) {
                        return Ok(true);
                    }
                }
                Entry::Run(_) => {}
                Entry::Name(_) => has_names = true,
            }
        }
        // The name is read only when it matters, because Windows can't tell it.
        let info = if has_names { Some(p.info()?) } else { None };
        Ok(info.is_some_and(|info| {
            (entries.iter()).any(|e| matches!(e, Entry::Name(name) if info.is_named(name)))
        }))
    }

    /// Returns whether a list of processes shows `info`, by its pid or its name.
    pub(crate) fn lists(&self, info: &ProcessInfo) -> bool {
        match self {
            Allow::Any => true,
            Allow::Only(entries) => entries.iter().any(|e| match e {
                Entry::Run(run) => run.pid() == info.pid,
                Entry::Name(name) => info.is_named(name),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(args: &[&str]) -> anyhow::Result<Allow> {
        Allow::from_args(args.iter().map(|&a| a.to_owned()))
    }

    #[test]
    fn a_server_needs_to_be_told_what_it_may_read() {
        for bad in [&[] as &[&str], &["--allow"], &["app"], &["--allow", "0"]] {
            assert!(allow(bad).is_err(), "{bad:?} was accepted");
        }
        assert!(matches!(allow(&["--allow-any"]).unwrap(), Allow::Any));
    }

    #[test]
    fn only_allowed_processes_open() {
        let me = std::process::id().to_string();
        assert!(allow(&["--allow", &me]).unwrap().open(&me).is_ok());
        assert!(allow(&["--allow-any"]).unwrap().open(&me).is_ok());
        #[cfg(target_os = "linux")]
        {
            let other = allow(&["--allow", "no-such-app"]).unwrap();
            let err = other.open(&me).unwrap_err();
            assert!(err.to_string().contains("--allow"), "{err}");
            let exe = std::env::current_exe().unwrap();
            let name = exe.file_name().unwrap().to_str().unwrap();
            let named = allow(&["--allow", "no-such-app", "--allow", name]).unwrap();
            assert!(named.open(&me).is_ok());
            let all = mat::processes().unwrap();
            assert!(
                all.iter()
                    .filter(|p| named.lists(p))
                    .all(|p| p.is_named(name))
            );
            assert!(!all.iter().any(|p| other.lists(p)));
        }
    }
}
