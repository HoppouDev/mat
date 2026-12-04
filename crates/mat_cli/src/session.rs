//! The session file `scan` starts and `filter` narrows: a header naming the process and value
//! type, then one `<hex addr> <value>` line per candidate. For an unknown-value scan the
//! candidates live in a snapshot file next to it until there are few enough to list.
//! Each change moves the previous session to `<file>.1` … `<file>.5`, so `mat undo` can step back.

use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use mat::{Cand, ValueType};

const MAGIC: &str = "# mat 2";
const HISTORY: usize = 5;

#[derive(Debug, PartialEq)]
pub struct Session {
    pub pid: i32,
    /// The process's start time (`Process::start_time`), to notice a restart that reused the pid.
    pub start: Option<u64>,
    pub ty: ValueType,
    pub align: Option<usize>,
    /// Candidates kept as a snapshot (unknown-value scan) instead of `cands`.
    pub snapshot: Option<PathBuf>,
    pub cands: Vec<Cand>,
}

/// `<path>` + `suffix`, e.g. `cands.txt.snap`.
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

impl Session {
    /// Written to `<path>.tmp` and renamed over, so a failed write keeps the old session.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let tmp = with_suffix(path, ".tmp");
        let file = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        let mut out = BufWriter::new(file);
        write!(out, "{MAGIC} pid={} type={}", self.pid, self.ty)?;
        if let Some(t) = self.start {
            write!(out, " start={t}")?;
        }
        if let Some(a) = self.align {
            write!(out, " align={a}")?;
        }
        if let Some(s) = &self.snapshot {
            // the snapshot sits next to the session; store its file name only
            let name = s.file_name().context("snapshot path has no file name")?;
            write!(out, " snapshot={}", name.to_string_lossy())?;
        }
        writeln!(out)?;
        for (addr, v) in &self.cands {
            writeln!(out, "{addr:#x} {v}")?;
        }
        out.flush()?;
        std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    }

    pub fn load(path: &Path) -> anyhow::Result<Session> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Session::parse(&text, path).with_context(|| format!("parsing {}", path.display()))
    }

    fn parse(text: &str, path: &Path) -> anyhow::Result<Session> {
        let mut lines = text.lines();
        let header = lines.next().unwrap_or_default();
        let Some(fields) = header.strip_prefix(MAGIC) else {
            bail!("not a mat session (files from older versions of mat need a new scan)");
        };
        let (mut pid, mut start, mut ty, mut align, mut snapshot) = (None, None, None, None, None);
        for field in fields.split_whitespace() {
            let (k, v) = field.split_once('=').context("expected key=value")?;
            match k {
                "pid" => pid = Some(v.parse()?),
                "start" => start = Some(v.parse()?),
                "type" => ty = Some(v.parse::<ValueType>()?),
                "align" => align = Some(v.parse()?),
                "snapshot" => snapshot = Some(path.with_file_name(v)),
                _ => {} // written by a newer mat; ignore
            }
        }
        let ty = ty.context("header has no type=")?;
        let cands = lines
            .map(|line| {
                let (addr, v) = line.split_once(' ').context("expected `<addr> <value>`")?;
                let addr = addr.strip_prefix("0x").context("address must be 0x hex")?;
                Ok((usize::from_str_radix(addr, 16)?, ty.parse(v)?))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Session {
            pid: pid.context("header has no pid=")?,
            start,
            ty,
            align,
            snapshot,
            cands,
        })
    }

    /// Refuses a process that is not the run this session was scanned in.
    pub fn check_same_run(&self, start: Option<u64>) -> anyhow::Result<()> {
        if let (Some(then), Some(now)) = (self.start, start)
            && then != now
        {
            bail!(
                "process {} has restarted since the scan (a new process reused its pid); scan again",
                self.pid
            );
        }
        Ok(())
    }

    pub fn len(&self) -> anyhow::Result<u64> {
        Ok(match &self.snapshot {
            Some(s) => mat::snapshot_len(&mut File::open(s)?, self.ty, self.align)?,
            None => self.cands.len() as u64,
        })
    }
}

/// A snapshot file name next to `path` that no session uses yet.
pub fn new_snapshot_path(path: &Path) -> PathBuf {
    (0..)
        .map(|n| with_suffix(path, &format!(".snap-{n}")))
        .find(|p| !p.exists())
        .unwrap()
}

fn generation(path: &Path, n: usize) -> PathBuf {
    with_suffix(path, &format!(".{n}"))
}

/// The snapshot a session file refers to, reading only its header.
fn snapshot_of(path: &Path) -> Option<PathBuf> {
    let mut header = String::new();
    BufReader::new(File::open(path).ok()?)
        .read_line(&mut header)
        .ok()?;
    let fields = header.trim_end().strip_prefix(MAGIC)?;
    let name = fields
        .split_whitespace()
        .find_map(|f| f.strip_prefix("snapshot="))?;
    Some(path.with_file_name(name))
}

/// Deletes `snap` unless the session or one of its history generations still uses it.
fn remove_if_unused(path: &Path, snap: Option<PathBuf>) -> anyhow::Result<()> {
    let Some(snap) = snap else { return Ok(()) };
    let mut sessions =
        std::iter::once(path.to_owned()).chain((1..=HISTORY).map(|n| generation(path, n)));
    if !sessions.any(|s| snapshot_of(&s).as_ref() == Some(&snap)) && snap.exists() {
        std::fs::remove_file(&snap).with_context(|| format!("removing {}", snap.display()))?;
    }
    Ok(())
}

/// Moves the current session (if any) to `<path>.1`, shifting older ones down and dropping the
/// oldest, before a new session is saved at `path`.
pub fn push_history(path: &Path) -> anyhow::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let oldest = generation(path, HISTORY);
    if oldest.exists() {
        let snap = snapshot_of(&oldest);
        std::fs::remove_file(&oldest)?;
        remove_if_unused(path, snap)?;
    }
    for n in (1..HISTORY).rev() {
        let from = generation(path, n);
        if from.exists() {
            std::fs::rename(&from, generation(path, n + 1))?;
        }
    }
    std::fs::rename(path, generation(path, 1))?;
    Ok(())
}

/// Replaces the session with `<path>.1`, the one before the last scan or filter.
pub fn undo(path: &Path) -> anyhow::Result<()> {
    let prev = generation(path, 1);
    if !prev.exists() {
        bail!("nothing to undo ({} does not exist)", prev.display());
    }
    let snap = snapshot_of(path);
    std::fs::rename(&prev, path)?;
    for n in 2..=HISTORY {
        let from = generation(path, n);
        if from.exists() {
            std::fs::rename(&from, generation(path, n - 1))?;
        }
    }
    remove_if_unused(path, snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mat::Value;

    #[test]
    fn round_trips_values_exactly() {
        let path = std::env::temp_dir().join(format!("mat-cli-test-{}.txt", std::process::id()));
        let s = Session {
            pid: 42,
            start: Some(123456),
            ty: ValueType::F32,
            align: Some(1),
            snapshot: Some(with_suffix(&path, ".snap")),
            cands: vec![
                (0x7f00_0000_1234, Value::F32(-12161.199)),
                (16, Value::F32(f32::MIN_POSITIVE)),
            ],
        };
        s.save(&path).unwrap();
        let back = Session::load(&path).unwrap();
        std::fs::write(&path, "0x10 1.5\n").unwrap();
        let old = Session::load(&path).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(back, s);
        assert!(format!("{old:#}").contains("older versions"), "{old:#}");
        let ints = Session::parse("# mat 2 pid=1 type=i64\n0x10 -5\n", &path).unwrap();
        assert_eq!(ints.cands, vec![(0x10, Value::I64(-5))]);
        assert!(Session::parse("# mat 2 pid=1 type=u8\n0x10 300\n", &path).is_err());
        assert!(s.check_same_run(Some(123456)).is_ok());
        assert!(s.check_same_run(None).is_ok()); // platforms without start times can't tell
        assert!(s.check_same_run(Some(1)).is_err());
    }

    #[test]
    fn history_undoes_and_drops_unused_snapshots() {
        let dir = std::env::temp_dir().join(format!("mat-cli-hist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cands.txt");
        let session = |pid, snapshot: Option<PathBuf>| Session {
            pid,
            start: None,
            ty: ValueType::U32,
            align: None,
            snapshot,
            cands: vec![],
        };
        // generation 0 uses a snapshot; later ones are lists
        let snap = new_snapshot_path(&path);
        std::fs::write(&snap, b"").unwrap();
        session(0, Some(snap.clone())).save(&path).unwrap();
        for pid in 1..=3 {
            push_history(&path).unwrap();
            session(pid, None).save(&path).unwrap();
        }
        undo(&path).unwrap();
        undo(&path).unwrap();
        assert_eq!(Session::load(&path).unwrap().pid, 1);
        undo(&path).unwrap();
        assert_eq!(Session::load(&path).unwrap().snapshot, Some(snap.clone()));
        assert!(undo(&path).is_err()); // history is used up
        // pushing past the history depth drops generation 0 and, with it, its snapshot
        for pid in 1..=HISTORY as i32 + 1 {
            push_history(&path).unwrap();
            session(pid, None).save(&path).unwrap();
            assert_eq!(snap.exists(), pid <= HISTORY as i32, "after {pid} pushes");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
