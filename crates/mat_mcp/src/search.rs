//! The scan between calls, with the current step and five to undo.
//!
//! Each step is a candidate list or a snapshot file.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, bail};
use mat::{Cand, Cond, Pid, Process, Progress, SNAPSHOT_LIST_MAX, ScanOptions, ValueType};

/// Steps kept for undo besides the current one.
// Five steps cover a typical scan, filter, filter, filter, filter run.
const HISTORY: usize = 5;

/// A snapshot file, whose contents are gone with its step.
struct Snapshot {
    file: File,
    path: PathBuf,
}

impl Snapshot {
    /// Creates an empty snapshot at `path`.
    fn create(path: PathBuf) -> anyhow::Result<Self> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        let file = (opts.open(&path)).with_context(|| format!("creating {}", path.display()))?;
        // Without a name the file is gone even when the server is killed, which only Unix allows.
        #[cfg(unix)]
        std::fs::remove_file(&path)?;
        Ok(Snapshot { file, path })
    }

    /// Returns the open file for a call that reads or writes it.
    fn file(&self) -> std::io::Result<File> {
        self.file.try_clone()
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        // A file that is already gone needs no cleanup.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// One step of a scan.
pub(crate) struct Step {
    /// The scanned process.
    pub pid: Pid,
    /// Start time of the scanned run, to catch a reused pid.
    start: Option<u64>,
    /// The scanned value type.
    pub ty: ValueType,
    /// Bytes between candidates, or the value size when unset.
    align: Option<usize>,
    /// Candidates kept as a snapshot instead of `cands`.
    snapshot: Option<Snapshot>,
    /// The candidates and their values at this step.
    pub cands: Vec<Cand>,
}

impl Step {
    /// Returns whether the candidates are still a snapshot.
    pub(crate) fn is_snapshot(&self) -> bool {
        self.snapshot.is_some()
    }

    /// Opens the scanned process, refused when a new process has reused its pid.
    pub(crate) fn open(&self) -> anyhow::Result<Process> {
        let p = Process::open(self.pid)?;
        if !p.is_run_started_at(self.start) {
            bail!(
                "process {} restarted since the scan because a new process reused its pid, so scan again",
                self.pid
            );
        }
        Ok(p)
    }

    /// Counts the candidates, reading the snapshot if there is one.
    pub(crate) fn count(&self) -> anyhow::Result<u64> {
        Ok(match &self.snapshot {
            Some(s) => mat::snapshot_len(&mut s.file()?, self.ty, self.align)?,
            None => self.cands.len() as u64,
        })
    }
}

/// The scan's steps and the private dir their snapshots live in.
#[derive(Default)]
pub(crate) struct Search {
    steps: Vec<Step>,
    dir: Option<PathBuf>,
    /// Snapshot files made so far, for unique names.
    made: usize,
}

impl Drop for Search {
    fn drop(&mut self) {
        self.steps.clear();
        if let Some(dir) = &self.dir {
            // A dir that is already gone needs no cleanup.
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl Search {
    /// Returns the current step.
    pub(crate) fn current(&self) -> anyhow::Result<&Step> {
        self.steps
            .last()
            .context("no scan yet, so start one with scan_start")
    }

    /// Makes `step` the only one, since undo must not lead back to another scan.
    fn replace(&mut self, step: Step) -> anyhow::Result<&Step> {
        self.steps.clear();
        self.push(step)
    }

    /// Makes `step` current, dropping the oldest beyond the history.
    fn push(&mut self, step: Step) -> anyhow::Result<&Step> {
        self.steps.push(step);
        if self.steps.len() > HISTORY + 1 {
            self.steps.remove(0);
        }
        self.current()
    }

    /// Drops the current step.
    pub(crate) fn undo(&mut self) -> anyhow::Result<&Step> {
        if self.steps.len() < 2 {
            bail!("nothing to undo");
        }
        self.steps.pop();
        self.current()
    }

    /// Returns a fresh path in this server's private temp dir, which only the user can read.
    fn snapshot_path(&mut self) -> anyhow::Result<PathBuf> {
        let dir = match &self.dir {
            Some(dir) => dir,
            None => {
                // One dir per search, so two searches in one process never share files.
                static SEARCHES: AtomicUsize = AtomicUsize::new(0);
                let n = SEARCHES.fetch_add(1, Ordering::Relaxed);
                let name = format!("mat-mcp-{}-{n}", std::process::id());
                let dir = std::env::temp_dir().join(name);
                private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
                self.dir.insert(dir)
            }
        };
        self.made += 1;
        Ok(dir.join(format!("snap-{}", self.made)))
    }

    /// Replaces the scan with a new one: the values matching `cond`, or a snapshot when there is none.
    pub(crate) fn start(
        &mut self,
        p: &Process,
        ty: ValueType,
        cond: Option<Cond>,
        opts: &ScanOptions,
    ) -> anyhow::Result<&Step> {
        let mut step = Step {
            pid: p.pid(),
            start: p.start_time(),
            ty,
            align: opts.align,
            snapshot: None,
            cands: Vec::new(),
        };
        match cond {
            Some(c) => step.cands = p.scan(ty, &c, opts)?,
            None => {
                let snap = Snapshot::create(self.snapshot_path()?)?;
                p.snapshot(ty, opts, &mut snap.file()?)?;
                step.snapshot = Some(snap);
            }
        }
        not_cancelled(opts.progress.as_deref())?;
        self.replace(step)
    }

    /// Narrows the current step into a new one.
    pub(crate) fn filter(
        &mut self,
        cond: &Cond,
        progress: &Arc<Progress>,
    ) -> anyhow::Result<&Step> {
        let next = self.snapshot_path()?;
        let cur = self.current()?;
        let p = cur.open()?;
        let mut step = Step {
            pid: cur.pid,
            start: cur.start,
            ty: cur.ty,
            align: cur.align,
            snapshot: None,
            cands: Vec::new(),
        };
        match &cur.snapshot {
            None => step.cands = p.filter(cur.ty, &cur.cands, cond)?,
            Some(snap) => {
                let opts = ScanOptions {
                    align: cur.align,
                    progress: Some(Arc::clone(progress)),
                    ..Default::default()
                };
                let next = Snapshot::create(next)?;
                let kept =
                    p.filter_snapshot(cur.ty, &opts, cond, &mut snap.file()?, &mut next.file()?)?;
                if kept <= SNAPSHOT_LIST_MAX {
                    step.cands = mat::snapshot_cands(&mut next.file()?, cur.ty, cur.align)?;
                } else {
                    step.snapshot = Some(next);
                }
            }
        }
        not_cancelled(Some(progress))?;
        self.push(step)
    }
}

/// Fails once the call was cancelled, because the client gets no reply that tells it about a new step.
fn not_cancelled(progress: Option<&Progress>) -> anyhow::Result<()> {
    if progress.is_some_and(Progress::is_cancelled) {
        bail!("cancelled");
    }
    Ok(())
}

/// Creates `dir` readable only by the user.
#[cfg(unix)]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

/// Creates `dir`, since the temp dir is already per user on Windows.
#[cfg(not(unix))]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};

    #[test]
    fn a_snapshot_reads_back_and_leaves_no_file() {
        let path = std::env::temp_dir().join(format!("mat-mcp-snap-{}", std::process::id()));
        let snap = Snapshot::create(path.clone()).unwrap();
        // A killed server would leave this name behind.
        assert_eq!(path.exists(), cfg!(windows));
        snap.file().unwrap().write_all(b"memory").unwrap();
        let mut file = snap.file().unwrap();
        file.rewind().unwrap();
        let mut back = String::new();
        file.read_to_string(&mut back).unwrap();
        assert_eq!(back, "memory");
        drop((file, snap));
        assert!(!path.exists());
    }
}
