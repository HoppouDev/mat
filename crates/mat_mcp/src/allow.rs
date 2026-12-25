//! Which processes and dumps a client may reach, set by the user when the server starts.

use anyhow::{Context, anyhow, bail};
use mat::{Dump, Error, Memory, Pid, Process, ProcessInfo, Target};

/// How the server is started.
const USAGE: &str = "usage: mat-mcp [--allow <pid, name or @dump file>]..., where any --allow leaves out every other process unless --allow-any is there too";

/// One target the user allowed.
#[derive(Debug)]
enum Entry {
    /// The run of a pid that was alive when the server started, so another program that gets the pid is not allowed.
    Run(Process),
    /// Every process with this name, so it may start later or restart.
    Name(String),
    /// A dump, by its file as the user wrote it.
    Dump(String),
}

/// The targets a client may read and change.
#[derive(Debug, Default)]
pub(crate) struct Allow {
    /// Whether every process the user can reach is allowed, but still only the dumps that were named.
    any: bool,
    entries: Vec<Entry>,
}

impl Allow {
    /// Reads the server's arguments, which allow every process unless they name some.
    pub(crate) fn from_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<Self> {
        let mut args = args.into_iter();
        let mut allow = Allow::default();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--allow-any" => allow.any = true,
                "--allow" => {
                    let target = args.next().context(USAGE)?;
                    allow.entries.push(entry(target)?);
                }
                _ => bail!("unknown argument {arg}, {USAGE}"),
            }
        }
        allow.any |= allow.entries.is_empty();
        Ok(allow)
    }

    /// Opens what `target` names, a pid, a process name or `@` and a dump's file, if the user allowed it.
    ///
    /// Every other target gets the same answer whether or not it exists, so a client can't find out what else does.
    pub(crate) fn open(&self, target: &str) -> anyhow::Result<Target> {
        let refused = || anyhow!("{target} is not a process or dump the user allowed with --allow");
        if let Some(file) = target.strip_prefix('@') {
            let is_allowed = self.dumps().any(|allowed| allowed == file);
            return match is_allowed {
                true => Ok(Target::Saved(open_dump(file)?)),
                false => Err(refused()),
            };
        }
        let pid = Pid::from_target(target)?;
        if self.any {
            return Ok(Target::Live(match pid {
                Some(pid) => Process::open(pid)?,
                None => Process::find(target)?,
            }));
        }
        let found = match pid {
            Some(pid) => self.allows_pid(pid)?.then_some(pid),
            None => self.find(target)?,
        };
        let p = Process::open(found.ok_or_else(refused)?)?;
        // Another process can take the pid between the two looks.
        if !self.permits(&p)? {
            return Err(refused());
        }
        Ok(Target::Live(p))
    }

    /// Returns the files of the dumps the user allowed.
    pub(crate) fn dumps(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().filter_map(|e| match e {
            Entry::Dump(file) => Some(file.as_str()),
            _ => None,
        })
    }

    /// Returns whether the user allowed the process with `pid`, by its pid or its name.
    fn allows_pid(&self, pid: Pid) -> anyhow::Result<bool> {
        let is_run =
            |e: &Entry| matches!(e, Entry::Run(run) if run.pid() == pid && run.is_running());
        if self.entries.iter().any(is_run) {
            return Ok(true);
        }
        Ok((Process::list()?.iter()).any(|p| p.pid == pid && self.lists(p)))
    }

    /// Returns the pid of the one allowed process named `name`, or `None` for a name that says nothing about allowed ones.
    fn find(&self, name: &str) -> anyhow::Result<Option<Pid>> {
        let all = Process::list()?;
        let named = all.iter().filter(|p| self.lists(p) && p.is_named(name));
        let pids: Vec<Pid> = named.map(|p| p.pid).collect();
        let is_allowed = |e: &Entry| matches!(e, Entry::Name(n) if n.eq_ignore_ascii_case(name));
        match pids.as_slice() {
            [pid] => Ok(Some(*pid)),
            [] if self.entries.iter().any(is_allowed) => {
                Err(Error::NoProcess(name.to_owned()).into())
            }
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
        let is_run = |e: &Entry| matches!(e, Entry::Run(run) if run.run().is_same(p.run()));
        if self.entries.iter().any(is_run) {
            return Ok(true);
        }
        let info = p.info()?;
        let is_named = |e: &Entry| matches!(e, Entry::Name(name) if info.is_named(name));
        Ok(self.entries.iter().any(is_named))
    }

    /// Returns whether a list of processes shows `info`, by its pid or its name.
    pub(crate) fn lists(&self, info: &ProcessInfo) -> bool {
        let is_shown = |e: &Entry| match e {
            Entry::Run(run) => run.pid() == info.pid && run.is_running(),
            Entry::Name(name) => info.is_named(name),
            Entry::Dump(_) => false,
        };
        self.any || self.entries.iter().any(is_shown)
    }
}

/// Reads one `--allow`, which must name a process that runs or a dump that opens unless it is a name.
fn entry(target: String) -> anyhow::Result<Entry> {
    if let Some(file) = target.strip_prefix('@') {
        open_dump(file)?;
        return Ok(Entry::Dump(file.to_owned()));
    }
    Ok(match Pid::from_target(&target)? {
        Some(pid) => Entry::Run(Process::open(pid)?),
        None => Entry::Name(target),
    })
}

fn open_dump(file: &str) -> anyhow::Result<Dump> {
    Dump::open(file).with_context(|| format!("opening {file}"))
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use super::*;
    use mat::{Addr, Scope};

    fn allow(args: &[&str]) -> anyhow::Result<Allow> {
        Allow::from_args(args.iter().map(|&a| a.to_owned()))
    }

    #[test]
    fn every_process_is_allowed_unless_some_are_named() {
        for bad in [&["--allow"] as &[&str], &["app"], &["--allow", "0"]] {
            assert!(allow(bad).is_err(), "{bad:?} was accepted");
        }
        for any in [
            &[] as &[&str],
            &["--allow-any"],
            &["--allow", "app", "--allow-any"],
        ] {
            assert!(allow(any).unwrap().any, "{any:?}");
        }
        assert!(!allow(&["--allow", "app"]).unwrap().any);
    }

    #[test]
    fn only_allowed_processes_open() {
        let me = std::process::id().to_string();
        assert!(allow(&["--allow", &me]).unwrap().open(&me).is_ok());
        assert!(allow(&["--allow-any"]).unwrap().open(&me).is_ok());
        let other = allow(&["--allow", "no-such-app"]).unwrap();
        let err = other.open(&me).unwrap_err();
        assert!(err.to_string().contains("--allow"), "{err}");
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap();
        let named = allow(&["--allow", "no-such-app", "--allow", name]).unwrap();
        assert!(named.open(&me).is_ok());
        let all = Process::list().unwrap();
        let mut listed = all.iter().filter(|p| named.lists(p));
        assert!(listed.all(|p| p.is_named(name)));
        assert!(!all.iter().any(|p| other.lists(p)));
    }

    #[test]
    fn only_dumps_that_were_named_open_even_when_every_process_may() {
        let path = std::env::temp_dir().join(format!("mat-mcp-allow-{}.bin", std::process::id()));
        let me = Process::open(Pid::current().unwrap()).unwrap();
        let nothing = Scope::Range(Addr::new(0)..Addr::new(0));
        Dump::write(&me, File::create_new(&path).unwrap(), &nothing, None).unwrap();
        let dump = format!("@{}", path.display());
        let named = allow(&["--allow-any", "--allow", &dump]).unwrap();
        let opened = named.open(&dump).is_ok_and(|t| t.live().is_none());
        let refused = |allow: &Allow, target: &str| {
            let err = allow.open(target).unwrap_err().to_string();
            err.replace(target, "<target>")
        };
        let any = allow(&["--allow-any"]).unwrap();
        // The answer does not tell whether the file is there.
        let (there, missing) = (refused(&any, &dump), refused(&any, "@/no/such/file"));
        std::fs::remove_file(&path).unwrap();
        assert!(opened && there.contains("--allow"), "{there}");
        assert_eq!(there, missing);
        assert!(allow(&["--allow", &dump]).is_err());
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
