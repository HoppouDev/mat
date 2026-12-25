//! Which processes a client may read, set by the user when the server starts.

use anyhow::{Context, anyhow, bail};
use mat::{Error, Pid, Process, ProcessInfo};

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
    ///
    /// Every other target gets the same answer whether or not it runs, so a client can't find out what else does.
    pub(crate) fn open(&self, target: &str) -> anyhow::Result<Process> {
        let pid = Pid::from_target(target)?;
        let Allow::Only(entries) = self else {
            return Ok(match pid {
                Some(pid) => Process::open(pid)?,
                None => Process::find(target)?,
            });
        };
        let refused = || anyhow!("{target} is not a process the user allowed with --allow");
        let found = match pid {
            Some(pid) => self.allows_pid(entries, pid)?.then_some(pid),
            None => self.find(entries, target)?,
        };
        let p = Process::open(found.ok_or_else(refused)?)?;
        // Another process can take the pid between the two looks.
        if !self.permits(&p)? {
            return Err(refused());
        }
        Ok(p)
    }

    /// Returns whether the user allowed the process with `pid`, by its pid or its name.
    fn allows_pid(&self, entries: &[Entry], pid: Pid) -> anyhow::Result<bool> {
        let is_run =
            |e: &Entry| matches!(e, Entry::Run(run) if run.pid() == pid && run.is_same_run());
        if entries.iter().any(is_run) {
            return Ok(true);
        }
        // Names are looked up only when they matter, because Windows can't tell them.
        let has_names = entries.iter().any(|e| matches!(e, Entry::Name(_)));
        Ok(has_names && (mat::processes()?.iter()).any(|p| p.pid == pid && self.lists(p)))
    }

    /// Returns the pid of the one allowed process named `name`, or `None` for a name that says nothing about allowed ones.
    fn find(&self, entries: &[Entry], name: &str) -> anyhow::Result<Option<Pid>> {
        let all = mat::processes()?;
        let named = all.iter().filter(|p| self.lists(p) && p.is_named(name));
        let pids: Vec<Pid> = named.map(|p| p.pid).collect();
        let is_allowed = |e: &Entry| matches!(e, Entry::Name(n) if n.eq_ignore_ascii_case(name));
        match pids.as_slice() {
            [pid] => Ok(Some(*pid)),
            [] if entries.iter().any(is_allowed) => Err(Error::NoProcess(name.to_owned()).into()),
            [] => Ok(None),
            _ => Err(Error::AmbiguousProcess {
                name: name.to_owned(),
                pids,
            }
            .into()),
        }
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
                Entry::Run(run) => run.pid() == info.pid && run.is_same_run(),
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

    #[test]
    #[cfg(target_os = "linux")]
    fn a_refusal_does_not_tell_whether_the_process_runs() {
        let only_me = allow(&["--allow", &std::process::id().to_string()]).unwrap();
        let answer = |allow: &Allow, target: &str| {
            let err = allow.open(target).unwrap_err().to_string();
            err.replace(target, "<target>")
        };
        // Pid 1 always runs, and no pid is this large.
        let running = std::fs::read_to_string("/proc/1/comm").unwrap();
        let refused = answer(&only_me, "1");
        assert!(refused.contains("--allow"), "{refused}");
        for target in ["2147483647", running.trim_end(), "no-such-app"] {
            assert_eq!(answer(&only_me, target), refused, "{target}");
        }
        // The user's own names still get a useful answer.
        let named = allow(&["--allow", "no-such-app"]).unwrap();
        let missing = answer(&named, "no-such-app");
        assert!(missing.contains("no process named"), "{missing}");
        assert_eq!(answer(&named, "1"), refused);
    }
}
