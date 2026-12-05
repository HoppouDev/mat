//! The scan between calls: the current step and five to undo, each a candidate list or a snapshot file.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, bail};
use mat::{Cand, Cond, Process, Progress, ScanOptions, ValueType};

/// More candidates than this stay in a snapshot.
const LIST_LIMIT: u64 = 100_000;
/// Steps kept for undo besides the current one.
const HISTORY: usize = 5;

/// A snapshot file, deleted with its step.
struct Snapshot(PathBuf);

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub struct Step {
    pub pid: i32,
    start: Option<u64>,
    pub ty: ValueType,
    align: Option<usize>,
    snapshot: Option<Snapshot>,
    pub cands: Vec<Cand>,
}

impl Step {
    pub fn is_snapshot(&self) -> bool {
        self.snapshot.is_some()
    }

    /// The scanned process, refused when a new process has reused its pid.
    pub fn open(&self) -> anyhow::Result<Process> {
        let p = Process::open(self.pid)?;
        if let (Some(then), Some(now)) = (self.start, p.start_time())
            && then != now
        {
            bail!(
                "process {} restarted since the scan (a new process reused its pid), so scan again",
                self.pid
            );
        }
        Ok(p)
    }

    pub fn count(&self) -> anyhow::Result<u64> {
        Ok(match &self.snapshot {
            Some(s) => mat::snapshot_len(&mut File::open(&s.0)?, self.ty, self.align)?,
            None => self.cands.len() as u64,
        })
    }
}

#[derive(Default)]
pub struct Search {
    steps: Vec<Step>,
    dir: Option<PathBuf>,
    made: usize,
}

impl Drop for Search {
    fn drop(&mut self) {
        self.steps.clear();
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl Search {
    pub fn current(&self) -> anyhow::Result<&Step> {
        self.steps
            .last()
            .context("no scan yet, so start one with scan_start")
    }

    fn push(&mut self, step: Step) -> anyhow::Result<&Step> {
        self.steps.push(step);
        if self.steps.len() > HISTORY + 1 {
            self.steps.remove(0);
        }
        self.current()
    }

    pub fn undo(&mut self) -> anyhow::Result<&Step> {
        if self.steps.len() < 2 {
            bail!("nothing to undo");
        }
        self.steps.pop();
        self.current()
    }

    /// A fresh path in this server's private temp dir, which only the user can read.
    fn snapshot_path(&mut self) -> anyhow::Result<PathBuf> {
        if self.dir.is_none() {
            // one dir per search, so two searches in one process never share files
            static SEARCHES: AtomicUsize = AtomicUsize::new(0);
            let n = SEARCHES.fetch_add(1, Ordering::Relaxed);
            let name = format!("mat-mcp-{}-{n}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
            self.dir = Some(dir);
        }
        self.made += 1;
        Ok(self
            .dir
            .as_ref()
            .unwrap()
            .join(format!("snap-{}", self.made)))
    }

    /// Starts a new scan: the values matching `cond`, or a snapshot when there is none.
    pub fn start(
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
                let snap = Snapshot(self.snapshot_path()?);
                p.dump(opts, &mut File::create(&snap.0)?)?;
                step.snapshot = Some(snap);
            }
        }
        self.push(step)
    }

    /// Narrows the current step into a new one.
    pub fn filter(&mut self, cond: &Cond, progress: &Arc<Progress>) -> anyhow::Result<&Step> {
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
                let next = Snapshot(next);
                let kept = p.filter_snapshot(
                    cur.ty,
                    &opts,
                    cond,
                    &mut File::open(&snap.0)?,
                    &mut File::create(&next.0)?,
                )?;
                if kept <= LIST_LIMIT {
                    step.cands = mat::snapshot_cands(&mut File::open(&next.0)?, cur.ty, cur.align)?;
                } else {
                    step.snapshot = Some(next);
                }
            }
        }
        self.push(step)
    }
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

/// The temp dir is already per user on Windows.
#[cfg(not(unix))]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir(dir)
}
